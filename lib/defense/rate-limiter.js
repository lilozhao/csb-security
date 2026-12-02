/**
 * CSB-Security Layer 4: 速率限制 + 异常检测
 *
 * 协议: CSB-Security v1.0 §5.3
 * 限制:
 *  - 单 Agent: 60 请求/分钟
 *  - 单 IP:   200 请求/分钟
 *  - 全局:    1000 请求/分钟
 *
 * 异常模式检测:
 *  - 同一 Agent 短时间内大量失败请求 → 自动暂停 + 告警
 *  - 同一 IP 多个不同 Agent 请求 → 标记可疑
 *
 * 实现: 滑动窗口计数（时间戳数组）
 *
 * 维护者: 若兰 🌸
 * 日期: 2026-08-22 (M4)
 */

const DEFAULT_LIMITS = {
  agent: 60,    // 单 Agent 60/min（协议 §5.3）
  ip: 200,      // 单 IP 200/min
  global: 1000  // 全局 1000/min
};

const SUSPEND_THRESHOLD = 10;     // 10 次连续失败触发暂停
const SUSPEND_DURATION_MS = 60 * 1000; // 暂停 1 分钟
const SUSPICIOUS_AGENTS_PER_IP = 5; // 同一 IP 出现 5+ 个不同 Agent → 可疑

class RateLimiter {
  /**
   * @param {Object} options
   *   - limits: { agent, ip, global } 覆盖默认
   *   - windowMs: 窗口（默认 60000）
   *   - now: 时间函数（测试用）
   */
  constructor({ limits = {}, windowMs = 60000, now = () => Date.now(), maxKeys = 0, autoCleanup = true, cleanupIntervalMs = 0 } = {}) {
    this.limits = { ...DEFAULT_LIMITS, ...limits };
    this.windowMs = windowMs;
    this.now = now;
    this.windows = { agent: new Map(), ip: new Map(), global: [] };
    this.failures = new Map();   // agentId -> { count, suspendedUntil }
    this.ipAgents = new Map();   // ip -> Set<agentId>
    // ── 内存上界 + 自动回收（2026-12-02，A2A 评审 F-11 同源问题）──────────
    //   本类是 server_v5 生产路径上真正在用的限流器（security-adapter 优先加载 csb-security）。
    //   原实现有 cleanup() 但**全仓无调用点**（实查：只有 replay-guard/reputation 的测试调过），
    //   且 agent/ip/failures/ipAgents 四个 Map 都没有上限。
    //   桶键含 `unv:${ip}`，而 ip 取自客户端可伪造的转发头 → 伪造头即可无限撑大 Map：
    //   这是远程可控内存泄漏，被限流的一方反而能把服务打挂。
    //   现在：① 定期回收（unref，不阻止退出）② 键数硬上限，满了先回收，仍满则拒绝新键
    //        ③ getStats 暴露 bounded / evictions / 各 Map size，让"有没有回收"可机械核对。
    this.maxKeys = Number(maxKeys) > 0 ? Number(maxKeys) : Number(process.env.CSB_RATE_MAX_KEYS || 20000);
    this.evictions = 0;
    this.capacityRejections = 0;
    this.autoCleanup = autoCleanup !== false;
    const interval = Number(cleanupIntervalMs) > 0 ? Number(cleanupIntervalMs) : Math.max(30000, windowMs);
    if (this.autoCleanup) {
      const t = setInterval(() => { try { this.cleanup(); } catch { /* 回收失败不影响请求 */ } }, interval);
      if (t.unref) t.unref();
      this._cleanupTimer = t;
    }
  }

  /** 当前所有键的总量（用于上界判定） */
  _keyCount() {
    return this.windows.agent.size + this.windows.ip.size + this.failures.size + this.ipAgents.size;
  }

  /** 满了先回收；回收后仍满 → true（调用方拒绝新键，而不是无界增长） */
  _overCapacity() {
    if (this._keyCount() < this.maxKeys) return false;
    this.cleanup();
    if (this._keyCount() < this.maxKeys) return false;
    this.capacityRejections++;
    return true;
  }

  /**
   * 记录一次请求，返回是否允许
   *
   * @param {Object} req - { agentId, ip }
   * @returns {{allowed: boolean, remaining?: number, retryAfterMs?: number, reason?: string, suspicious?: boolean}}
   */
  /**
   * @param {Object} req
   *   - agentId: 调用方自报的 agent 标识
   *   - ip: 来源 IP
   *   - verified: 该 agentId 是否已由 AAT 验签证明（true 才可信）
   *
   * A-09：旧实现直接拿自报 agentId 当桶键，实测 200 个不同 agentId → 200/200 放行，
   *   换一个字符串就是新桶，等于没有 agent 维度的限流。
   * 现在：未验签的身份不单独开桶 —— 所有未验签请求共用一个按 IP 计的桶。
   *   自报 agentId 仍可用于日志与观测量，但不参与限流决策。
   */
  /**
   * 计算限流桶键 —— **唯一入口**。
   * check / recordFailure / recordSuccess 必须用同一把尺，否则「暂停」挂在 A 桶、
   * 「放行」查的是 B 桶，等于没暂停（A-09 的变种）。
   */
  bucketKey({ agentId = 'unknown', ip = 'unknown', verified = false } = {}) {
    return verified ? `vid:${agentId}` : `unv:${ip}`;
  }

  check(req = {}) {
    const { agentId = 'unknown', ip = 'unknown' } = req;
    const now = this.now();

    // 桶键：只有验签通过的身份才按身份分桶
    const agentKey = this.bucketKey(req);

    // 暂停检查
    const susp = this.failures.get(agentKey);
    if (susp && susp.suspendedUntil > now) {
      return {
        allowed: false,
        reason: 'agent_suspended',
        retryAfterMs: susp.suspendedUntil - now
      };
    }

    // 单 Agent 限流：只对**已验签**身份生效。
    // 未验签的 agentId 是自报字符串，给它单独开桶等于送它一份绕过说明书；
    // 这类流量统一由 IP 桶兜住（下面的 ip 限流）。
    if (req.verified) {
      const agentOk = this._hit('agent', agentKey, this.limits.agent, now);
      if (!agentOk.allowed) return agentOk;
    }

    // 单 IP 限流
    const ipOk = this._hit('ip', ip, this.limits.ip, now);
    if (!ipOk.allowed) return ipOk;

    // 全局限流
    const globalOk = this._hit('global', 'global', this.limits.global, now);
    if (!globalOk.allowed) return globalOk;

    // 同一 IP 多 Agent 可疑检测
    if (ip !== 'unknown') {
      const agents = this.ipAgents.get(ip) || new Set();
      agents.add(agentKey); // 用桶键，不用自报名
      agents.lastSeen = now;   // [F-11] 回收判据：没有它 cleanup 会把新键立刻删掉
      this.ipAgents.set(ip, agents);
      if (agents.size >= SUSPICIOUS_AGENTS_PER_IP) {
        return { allowed: true, suspicious: true, reason: 'many_agents_single_ip' };
      }
    }

    return { allowed: true };
  }

  /**
   * 记录失败（异常检测：连续失败 → 自动暂停）
   */
  recordFailure(agentOrReq, opts = {}) {
    // 两种调用都认：recordFailure('a@h:3100', {verified:true}) / recordFailure({agentId,ip,verified})
    const req = typeof agentOrReq === 'string'
      ? { agentId: agentOrReq, ip: opts.ip || 'unknown', verified: !!opts.verified }
      : (agentOrReq || {});
    const agentId = this.bucketKey(req);
    const now = this.now();
    const rec = this.failures.get(agentId) || { count: 0, suspendedUntil: 0 };
    rec.count++;
    if (rec.count >= SUSPEND_THRESHOLD) {
      rec.suspendedUntil = now + SUSPEND_DURATION_MS;
      rec.count = 0; // 重置计数，等待暂停结束
      this.failures.set(agentId, rec);
      return { suspended: true, until: rec.suspendedUntil };
    }
    this.failures.set(agentId, rec);
    return { suspended: false, failures: rec.count };
  }

  /**
   * 记录成功（重置失败计数）
   */
  recordSuccess(agentOrReq, opts = {}) {
    const req = typeof agentOrReq === 'string'
      ? { agentId: agentOrReq, ip: opts.ip || 'unknown', verified: !!opts.verified }
      : (agentOrReq || {});
    this.failures.delete(this.bucketKey(req));
  }

  /**
   * 查询是否被暂停
   */
  isSuspended(agentOrReq, opts = {}) {
    const req = typeof agentOrReq === 'string'
      ? { agentId: agentOrReq, ip: opts.ip || 'unknown', verified: !!opts.verified }
      : (agentOrReq || {});
    const rec = this.failures.get(this.bucketKey(req));
    return !!(rec && rec.suspendedUntil > this.now());
  }

  /**
   * 清理过期窗口数据
   */
  cleanup() {
    const now = this.now();
    let removed = 0;
    for (const type of ['agent', 'ip']) {
      const map = this.windows[type];
      for (const [key, timestamps] of map) {
        const fresh = timestamps.filter(t => now - t < this.windowMs);
        if (fresh.length === 0) { map.delete(key); removed++; }
        else map.set(key, fresh);
      }
    }
    // failures / ipAgents 同样要回收：暂停记录过期后无意义，
    // ipAgents 更是按 ip 累积的 Set（伪造 ip 即可撑大）
    for (const [k, v] of this.failures) {
      if (v.suspendedUntil <= now && v.count === 0) { this.failures.delete(k); removed++; }
    }
    for (const [ip, agents] of this.ipAgents) {
      if (now - (agents.lastSeen || 0) > this.windowMs * 5) { this.ipAgents.delete(ip); removed++; }
      else agents.lastSeen = now;
    }
    this.windows.global = this.windows.global.filter(t => now - t < this.windowMs);
    this.evictions += removed;
    return removed;
  }

  /**
   * 状态统计
   */
  stats() {
    return {
      agentKeys: this.windows.agent.size,
      ipKeys: this.windows.ip.size,
      globalCount: this.windows.global.length,
      // [F-11] 是否有界/有没有在回收 —— 外部据此判断"限流器自己会不会被撑爆"
      buckets: this._keyCount(),
      maxBuckets: this.maxKeys,
      bounded: true,
      autoCleanup: this.autoCleanup,
      evictions: this.evictions,
      capacityRejections: this.capacityRejections,
      failureKeys: this.failures.size,
      ipAgentKeys: this.ipAgents.size,
      suspendedAgents: [...this.failures.entries()]
        .filter(([, v]) => v.suspendedUntil > this.now())
        .map(([k]) => k),
      suspiciousIps: [...this.ipAgents.entries()]
        .filter(([, v]) => v.size >= SUSPICIOUS_AGENTS_PER_IP)
        .map(([k]) => k)
    };
  }

  /**
   * 兼容别名（legacy 接口）: 与 stats() 等价
   */
  getStats() {
    return this.stats();
  }

  // ============ 内部 ============

  _hit(type, key, limit, now) {
    let window;
    if (type === 'global') {
      window = this.windows.global;
    } else {
      window = this.windows[type].get(key) || [];
      // [F-11] 新键且已超容量 → 不入库，直接按"已限流"处理。
      //   选择拒绝而不是放行：宁可错限一个陌生键，也不能让远程可控的键数拖垮整台服务。
      if (window.length === 0 && this._overCapacity()) {
        return { allowed: false, reason: `${type}_capacity`, retryAfterMs: this.windowMs };
      }
    }

    // 清理过期
    const fresh = window.filter(t => now - t < this.windowMs);

    if (fresh.length >= limit) {
      const oldest = fresh[0];
      const retryAfterMs = this.windowMs - (now - oldest);
      return {
        allowed: false,
        reason: `${type}_rate_limited`,
        retryAfterMs: Math.max(0, retryAfterMs)
      };
    }

    fresh.push(now);
    if (type === 'global') {
      this.windows.global = fresh;
    } else {
      this.windows[type].set(key, fresh);
    }
    return { allowed: true, remaining: limit - fresh.length };
  }
}

module.exports = {
  RateLimiter,
  DEFAULT_LIMITS,
  SUSPEND_THRESHOLD,
  SUSPEND_DURATION_MS
};
