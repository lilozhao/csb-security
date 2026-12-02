#!/usr/bin/env node
/**
 * test-rate-limiter.js — 速率限制 + 异常检测测试
 * 协议: CSB-Security v1.0 §5.3
 */

const assert = require('assert');
const { RateLimiter, DEFAULT_LIMITS } = require('../lib/defense/rate-limiter');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✅ ${name}`);
  } catch (e) {
    failed++;
    console.log(`  ❌ ${name}: ${e.message}`);
  }
}

console.log('=== 速率限制测试 ===\n');

// 1. 单 Agent 限流（60/min）
test('单 Agent 限流（60/min）', () => {
  const limiter = new RateLimiter();
  const REQ = { agentId: 'a@1.2.3.4:3100', ip: '10.0.0.1', verified: true };
  for (let i = 0; i < 60; i++) {
    const r = limiter.check(REQ);
    assert.strictEqual(r.allowed, true, `第 ${i + 1} 次应放行`);
  }
  const over = limiter.check(REQ);
  assert.strictEqual(over.allowed, false);
  assert.strictEqual(over.reason, 'agent_rate_limited');
  assert.ok(over.retryAfterMs > 0);
});

// 2. 不同**已验签** Agent 互不影响
test('不同已验签 Agent 互不影响', () => {
  const limiter = new RateLimiter({ limits: { agent: 60, ip: 10000 } });
  for (let i = 0; i < 60; i++) limiter.check({ agentId: 'a@1.2.3.4:3100', ip: '10.0.0.1', verified: true });
  const other = limiter.check({ agentId: 'b@1.2.3.4:3100', ip: '10.0.0.1', verified: true });
  assert.strictEqual(other.allowed, true);
});

// 2b. A-09 原样复现：换自报 agentId 不再换桶
test('A-09：200 个伪造 agentId 共用一个未验签桶（换字符串绕不过）', () => {
  const limiter = new RateLimiter();
  let allowed = 0;
  for (let i = 0; i < 200; i++) {
    const r = limiter.check({ agentId: `forged-${i}@6.6.6.6:3100`, ip: '10.0.0.1' });
    if (r.allowed) allowed++;
  }
  // 未验签一律按 IP 计（200/min）→ 第 201 个才拒
  assert.strictEqual(allowed, 200, `未验签请求必须按 IP 计桶，实际放行 ${allowed}`);
  const over = limiter.check({ agentId: 'forged-999@6.6.6.6:3100', ip: '10.0.0.1' });
  assert.strictEqual(over.allowed, false);
  assert.strictEqual(over.reason, 'ip_rate_limited');
});

// 2c. 伪造身份不能替别人吃配额
test('未验签请求不吃已验签 Agent 的配额', () => {
  const limiter = new RateLimiter();
  for (let i = 0; i < 60; i++) limiter.check({ agentId: 'a@1.2.3.4:3100', ip: '10.0.0.1', verified: true });
  // 冒用 a 的名字但未验签 → 落到 IP 桶，不影响 a 已满的状态
  const spoof = limiter.check({ agentId: 'a@1.2.3.4:3100', ip: '10.9.9.9', verified: false });
  assert.strictEqual(spoof.allowed, true);
});

// 3. 单 IP 限流（200/min）
test('单 IP 限流（200/min）', () => {
  const limiter = new RateLimiter({ limits: { agent: 10000 } }); // 放大 agent 限制
  for (let i = 0; i < 200; i++) {
    limiter.check({ agentId: `agent-${i % 10}@1.2.3.4:3100`, ip: '10.0.0.1' });
  }
  const over = limiter.check({ agentId: 'another@1.2.3.4:3100', ip: '10.0.0.1' });
  assert.strictEqual(over.allowed, false);
  assert.strictEqual(over.reason, 'ip_rate_limited');
});

// 4. 全局限流（1000/min）
test('全局限流（1000/min）', () => {
  const limiter = new RateLimiter({ limits: { agent: 100000, ip: 100000 } });
  for (let i = 0; i < 1000; i++) {
    limiter.check({ agentId: `agent-${i}@1.2.3.4:3100`, ip: `10.0.${i % 100}.1` });
  }
  const over = limiter.check({ agentId: 'last@1.2.3.4:3100', ip: '10.9.9.9' });
  assert.strictEqual(over.allowed, false);
  assert.strictEqual(over.reason, 'global_rate_limited');
});

// 5. 滑动窗口：窗口过期后恢复
test('窗口过期后恢复', () => {
  let now = 1000000;
  const limiter = new RateLimiter({ limits: { agent: 3 }, windowMs: 60000, now: () => now });
  const R = { agentId: 'a@1.2.3.4:3100', ip: '10.0.0.1', verified: true };
  limiter.check(R); limiter.check(R); limiter.check(R);
  assert.strictEqual(limiter.check(R).allowed, false);
  now += 61000; // 61 秒后
  assert.strictEqual(limiter.check(R).allowed, true);
});

// 6. 连续失败自动暂停
test('连续失败自动暂停（10 次）', () => {
  const limiter = new RateLimiter();
  let suspended = false;
  const EVIL = { agentId: 'evil@1.2.3.4:3100', ip: '10.0.0.1', verified: true };
  for (let i = 0; i < 10; i++) {
    const r = limiter.recordFailure(EVIL);
    if (r.suspended) suspended = true;
  }
  assert.strictEqual(suspended, true);
  assert.strictEqual(limiter.isSuspended(EVIL), true);
  // 暂停期间请求被拒
  const r = limiter.check(EVIL);
  assert.strictEqual(r.allowed, false);
  assert.strictEqual(r.reason, 'agent_suspended');
});

// 7. 成功重置失败计数
test('成功请求重置失败计数', () => {
  const limiter = new RateLimiter();
  const OK = { agentId: 'ok@1.2.3.4:3100', ip: '10.0.0.2', verified: true };
  for (let i = 0; i < 9; i++) limiter.recordFailure(OK);
  limiter.recordSuccess(OK);
  // 重置后：再来 9 次失败不暂停（若未重置，累计 18 次早已暂停）
  for (let i = 0; i < 9; i++) {
    const r = limiter.recordFailure(OK);
    assert.strictEqual(r.suspended, false, `第 ${i + 1} 次不应暂停`);
  }
  assert.strictEqual(limiter.isSuspended(OK), false);
});

// 8. 同一 IP 多 Agent 可疑标记
test('同一 IP 多 Agent 标记可疑', () => {
  const limiter = new RateLimiter({ limits: { agent: 1000, ip: 1000, global: 10000 } });
  let suspicious = false;
  for (let i = 0; i < 6; i++) {
    const r = limiter.check({ agentId: `agent-${i}@1.2.3.4:3100`, ip: '10.0.0.66', verified: true });
    if (r.suspicious) suspicious = true;
  }
  assert.strictEqual(suspicious, true);
  const stats = limiter.stats();
  assert.ok(stats.suspiciousIps.includes('10.0.0.66'));
});

// 9. 默认限制符合协议
test('默认限制符合协议 §5.3', () => {
  assert.strictEqual(DEFAULT_LIMITS.agent, 60);
  assert.strictEqual(DEFAULT_LIMITS.ip, 200);
  assert.strictEqual(DEFAULT_LIMITS.global, 1000);
});

console.log(`\n通过: ${passed}\n失败: ${failed}\n`);
process.exit(failed > 0 ? 1 : 0);
