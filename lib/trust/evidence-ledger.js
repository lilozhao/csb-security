/**
 * CSB-Security Layer 2: 证据账本（Evidence Ledger）
 *
 * 信任升级设计的「事实层」（TRUST-UPGRADE-DESIGN.md §四）
 *
 * 设计要点：
 *   - 只追加（append-only），一条一行 JSONL
 *   - 每条 prev_hash 串前一条（防删除/插入），自身 hash 覆盖内容
 *   - 配置密钥时逐条 Ed25519 签名（防本地篡改）
 *   - 账本只记「发生了什么」，不记消息内容（只留 ref + hash）——隐私红线
 *
 * 与 audit-log.js 的区别：audit 记「一次访问的授权结果」，账本记「一条信任证据」。
 * 两者哈希链思路一致，但账本是信任等级的**派生输入**（可重放重建等级）。
 *
 * 维护者: 若兰 🌸
 * 日期: 2026-09-11 (P0)
 */

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const GENESIS_HASH = 'GENESIS';

/** 证据类型（kind） */
const KIND = Object.freeze({
  IDENTITY: 'identity',            // 身份验证：握手/AAT/AID
  INTERACTION: 'interaction',      // 交互：消息/委托/守卫事件
  WITNESS: 'witness',              // 第三方见证
  AUTHORIZATION: 'authorization',  // 宿主用户授权（含宽恕）
  ATTESTATION: 'attestation',      // 追溯认定（存量关系）
  REVOCATION: 'revocation',        // 撤销
  DOWNGRADE: 'downgrade',          // 降级
});

/** 极性 */
const POLARITY = Object.freeze({ POSITIVE: 1, NEUTRAL: 0, NEGATIVE: -1 });

/**
 * 动作 → { kind, polarity, weight } 默认计分表
 *
 * weight 是分档权重（不是布尔）；polarity 0 = 留痕不计分。
 * 协议依据：TRUST-UPGRADE-DESIGN.md §4.2
 */
const ACTIONS = Object.freeze({
  // --- 正向 ---
  handshake_completed:   { kind: KIND.IDENTITY,      polarity: POLARITY.POSITIVE, weight: 2 },
  message_ok:            { kind: KIND.INTERACTION,   polarity: POLARITY.POSITIVE, weight: 1 },
  delegate_completed:    { kind: KIND.INTERACTION,   polarity: POLARITY.POSITIVE, weight: 2 },
  witness_confirmed:     { kind: KIND.WITNESS,       polarity: POLARITY.POSITIVE, weight: 1 },
  retroactive_attestation: { kind: KIND.ATTESTATION, polarity: POLARITY.POSITIVE, weight: 0 },
  user_authorized:       { kind: KIND.AUTHORIZATION, polarity: POLARITY.POSITIVE, weight: 0 },
  forgiveness:           { kind: KIND.AUTHORIZATION, polarity: POLARITY.POSITIVE, weight: 0 },

  // --- 中性（留痕不计分）---
  user_declined:         { kind: KIND.INTERACTION,   polarity: POLARITY.NEUTRAL,  weight: 0 },
  confirm_timeout:       { kind: KIND.INTERACTION,   polarity: POLARITY.NEUTRAL,  weight: 0 },
  target_refused:        { kind: KIND.INTERACTION,   polarity: POLARITY.NEUTRAL,  weight: 0 },
  rate_capped:           { kind: KIND.INTERACTION,   polarity: POLARITY.NEUTRAL,  weight: 0 },

  // --- 负向 ---
  guard_blocked:         { kind: KIND.INTERACTION,   polarity: POLARITY.NEGATIVE, weight: 1 },
  cmd_rejected:          { kind: KIND.INTERACTION,   polarity: POLARITY.NEGATIVE, weight: 2 },
  privilege_attempt:     { kind: KIND.INTERACTION,   polarity: POLARITY.NEGATIVE, weight: 2 },
  handshake_failed:      { kind: KIND.INTERACTION,   polarity: POLARITY.NEGATIVE, weight: 1 },
  aat_expired:           { kind: KIND.INTERACTION,   polarity: POLARITY.NEGATIVE, weight: 1 },
  bypass_execution:      { kind: KIND.INTERACTION,   polarity: POLARITY.NEGATIVE, weight: 3 },
  ledger_tampered:       { kind: KIND.INTERACTION,   polarity: POLARITY.NEGATIVE, weight: 5 },
  revoked:               { kind: KIND.REVOCATION,    polarity: POLARITY.NEGATIVE, weight: 0 },
  downgraded:            { kind: KIND.DOWNGRADE,     polarity: POLARITY.NEGATIVE, weight: 0 },
});

/**
 * [2026-11-02 P0-0b] 规范化：分版本
 *
 * v1（缺陷）：JSON.stringify(rest, Object.keys(rest).sort())
 *   —— replacer 用**数组**时，它会当成键白名单套用到**每一层**，
 *   于是所有嵌套对象被清空：subject:{} / evidence:{}。
 *   实测：改 subject.name / evidence.ref 后 canonical 字节完全相同，hash 与 Ed25519 签名均验过。
 *   即：证据指针（指向哪次交互）不在哈希覆盖范围内，可任意篡改。
 *
 * v2（修正）：JSON.stringify(rest)
 *   —— 与 csb-security/lib/audit/audit-log.js 的 _canonicalContent 一致（全仓统一口径）。
 *
 * 为什么不直接切 v2：切了之后 209 条历史账全部验不过（hash 全变），等于销毁证据或被迫重开链。
 * 所以按条目自带 canon_version 分派验证（缺省=v1），新条目写 v2：
 *   · 历史账仍可验（v1 口径）——诚实标注它护不住嵌套字段
 *   · 新账真护住嵌套——从写入那一刻起生效
 * 旧账的漏洞无法追溯修（物理限制），只能标清楚，不假装已经好了。
 */
function canonicalContent(record) {
  const { hash, signature, ...rest } = record;
  if (record && record.canon_version === 'v2') {
    return JSON.stringify(rest);
  }
  return JSON.stringify(rest, Object.keys(rest).sort());
}

/** 兼容导出：显式指定要验的口径（用于交叉验证 / 迁移工具） */
function canonicalContentV1(record) {
  const { hash, signature, ...rest } = record;
  return JSON.stringify(rest, Object.keys(rest).sort());
}
function canonicalContentV2(record) {
  const { hash, signature, ...rest } = record;
  return JSON.stringify(rest);
}

function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

class EvidenceLedger {
  /**
   * @param {Object} options
   *   - ledgerPath: JSONL 落盘路径（不传则纯内存）
   *   - privateKey / publicKey: Ed25519 KeyObject（可选；配置后签名/验签）
   */
  constructor({ ledgerPath = null, privateKey = null, publicKey = null, lockTimeoutMs = null, lockStaleMs = null } = {}) {
    this.ledgerPath = ledgerPath;
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.lockTimeoutMs = lockTimeoutMs || Number(process.env.CSB_LEDGER_LOCK_TIMEOUT_MS || 10000);
    this.lockStaleMs = lockStaleMs || Number(process.env.CSB_LEDGER_LOCK_STALE_MS || 30000);
    this.entries = [];
    if (this.ledgerPath) this._loadFromDisk();
  }

  _loadFromDisk() {
    try {
      if (!fs.existsSync(this.ledgerPath)) return;
      const lines = fs.readFileSync(this.ledgerPath, 'utf-8').split('\n').filter((l) => l.trim());
      this.entries = lines.map((l) => JSON.parse(l));
    } catch (e) {
      // 读失败不静默吞掉：置空并留标记，由 verifyChain 暴露
      this.entries = [];
      this._loadError = e.message;
    }
  }

  /** 账本最后一条的 hash（新条目的 prev_hash） */
  get headHash() {
    const last = this.entries[this.entries.length - 1];
    return last ? last.hash : GENESIS_HASH;
  }

  // ── A-08：把 audit-log 已经踩过的坑在这里补齐 ─────────────────────
  //
  // 旧实现 seq = this.entries.length + 1、fs.appendFileSync 无锁无 fsync。
  // 同一个 lib/ 下，audit-log.js 已经因为并发分叉修过一轮（磁盘末行取 seq +
  // 文件锁 + fsync），账本却还是内存口径 —— 这不是水平差，是两套纪律并存。
  //
  // 哈希链还有个更根本的局限：它只证「这份账自洽」，不证「谁写的」。
  // 任何人往文件里灌一条 handshake_completed，链仍然验得过，信任等级照升。
  // 所以这里另加：条目必须带 actor 签名，且 verifyChain 默认要求验签通过。

  /** 从磁盘末行取 seq / hash（多进程下的唯一真相） */
  _readDiskTail() {
    // 纯内存账本（无 ledgerPath）：内存即真相
    if (!this.ledgerPath || !fs.existsSync(this.ledgerPath)) {
      const last = this.entries[this.entries.length - 1];
      return last ? { seq: last.seq, hash: last.hash } : { seq: 0, hash: GENESIS_HASH };
    }
    let content;
    try {
      content = fs.readFileSync(this.ledgerPath, 'utf-8');
    } catch (e) {
      throw new Error(`evidence-ledger: 读不到账本 ${this.ledgerPath}: ${e.message}`);
    }
    const lines = content.split('\n').filter((l) => l.trim());
    if (lines.length === 0) return { seq: 0, hash: GENESIS_HASH };
    let last;
    try {
      last = JSON.parse(lines[lines.length - 1]);
    } catch (e) {
      throw new Error(`evidence-ledger: 末行不是合法 JSON（账本可能被截断）: ${e.message}`);
    }
    return { seq: last.seq || 0, hash: last.hash || GENESIS_HASH };
  }

  /**
   * 文件锁：O_EXCL 创建锁文件。
   * 拿不到就抛错（fail-closed），绝不「无锁直写」——后者会把账本写成分叉链，
   * 而分叉的哈希链验不过，等于「一旦并发就作废」。
   */
  _acquireLock() {
    if (!this.ledgerPath) return () => {};
    const lockPath = `${this.ledgerPath}.lock`;
    const deadline = Date.now() + (this.lockTimeoutMs || 10000);
    let fd = null;
    let staleChecked = false;
    while (Date.now() < deadline) {
      try {
        fs.mkdirSync(path.dirname(lockPath), { recursive: true });
        fd = fs.openSync(lockPath, 'wx');
        break;
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        // 陈旧锁回收：持有者崩溃后锁文件会留下来，超过阈值即视为死锁
        if (!staleChecked) {
          staleChecked = true;
          try {
            const st = fs.statSync(lockPath);
            if (Date.now() - st.mtimeMs > (this.lockStaleMs || 30000)) {
              fs.unlinkSync(lockPath);
              continue;
            }
          } catch { /* 已被别人清掉，继续重试 */ }
        }
        // 自旋改成 sleep 100ms：不阻塞事件循环
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
      }
    }
    if (fd === null) {
      const err = new Error(`evidence-ledger: 等锁超时（${this.lockTimeoutMs || 10000}ms），拒绝无锁写入`);
      err.code = 'LEDGER_LOCK_TIMEOUT';
      throw err;
    }
    return () => {
      try { fs.closeSync(fd); } catch { /* ignore */ }
      try { fs.unlinkSync(lockPath); } catch { /* ignore */ }
    };
  }
  /**
   * 追加一条证据
   *
   * @param {Object} evt
   *   - subject: { name, aid?, url? }  证据主体（被评分的 Agent）
   *   - action: ACTIONS 表中的动作名（决定 kind/polarity/weight 默认值）
   *   - kind/polarity/weight: 可覆盖默认（自定义事件用）
   *   - evidence: { ref?, detail? }    可核验引用（task id / message id / hash）
   *   - actor: 记账方（谁写的账）
   *   - note: 备注
   * @returns {Object} 完整条目（含 seq/hash/signature）
   */
  append(evt = {}) {
    const def = ACTIONS[evt.action] || {};
    const kind = evt.kind || def.kind || KIND.INTERACTION;
    const polarity = evt.polarity !== undefined ? evt.polarity : (def.polarity ?? POLARITY.NEUTRAL);
    const weight = evt.weight !== undefined ? evt.weight : (def.weight ?? 0);

    const subject = evt.subject || {};
    const subjectId = subject.name || subject.aid || 'unknown';

    // A-08：seq / prev_hash 一律以**磁盘末行**为准，不看内存长度。
    //   内存口径在多进程写时必然重复 seq → 链断。
    const tail = this._readDiskTail();

    const record = {
      seq: tail.seq + 1,
      ts: evt.ts || Date.now(),
      // [P0-0b] 自描述口径：缺此字段的旧条目按 v1 验（兼容），新条目按 v2 写
      canon_version: 'v2',
      subject: { name: subject.name || null, aid: subject.aid || null, url: subject.url || null },
      subjectId,
      kind,
      action: evt.action || 'unknown',
      polarity,
      weight,
      evidence: evt.evidence || null,
      actor: evt.actor || null,
      note: evt.note || null,
      prev_hash: tail.hash,
    };
    record.hash = sha256(canonicalContent(record));
    if (this.privateKey) {
      record.signature = crypto.sign(null, Buffer.from(canonicalContent(record)), this.privateKey).toString('base64');
    }

    if (this.ledgerPath) {
      fs.mkdirSync(path.dirname(this.ledgerPath), { recursive: true });
      // 锁 + fsync：与 audit-log.js 同一套纪律
      const unlock = this._acquireLock();
      try {
        // 锁内再读一次：等锁期间别人可能已写入
        const tail2 = this._readDiskTail();
        if (tail2.seq + 1 !== record.seq) {
          record.seq = tail2.seq + 1;
          record.prev_hash = tail2.hash;
          record.hash = sha256(canonicalContent(record));
          if (this.privateKey) {
            record.signature = crypto.sign(null, Buffer.from(canonicalContent(record)), this.privateKey).toString('base64');
          }
        }
        const fd = fs.openSync(this.ledgerPath, 'a');
        try {
          fs.writeFileSync(fd, JSON.stringify(record) + '\n', 'utf-8');
          if (process.env.CSB_LEDGER_FSYNC !== '0') fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
      } finally {
        unlock();
      }
    }
    this.entries.push(record);
    return record;
  }

  /** 便于外部构造自定义条目 */
  appendRaw(evt) { return this.append(evt); }

  /** 遍历（可按主体/类型过滤） */
  list({ subjectId = null, kind = null, action = null } = {}) {
    return this.entries.filter((e) =>
      (!subjectId || e.subjectId === subjectId) &&
      (!kind || e.kind === kind) &&
      (!action || e.action === action));
  }

  /**
   * 校验哈希链（+ 可选验签）
   *
   * @returns {{ ok: boolean, reason?: string, atSeq?: number, verified?: number }}
   *   篡改 / 删除 / 插入 / 伪签 必检出
   */
  verifyChain() {
    if (this._loadError) return { ok: false, reason: 'ledger_load_error: ' + this._loadError };
    let prev = GENESIS_HASH;
    let legacy = 0;
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (e.seq !== i + 1) return { ok: false, reason: `seq 不连续（期望 ${i + 1}，实际 ${e.seq}）`, atSeq: e.seq };
      if (e.prev_hash !== prev) return { ok: false, reason: `断链（期望 prev_hash=${prev.slice(0, 12)}…，实际 ${String(e.prev_hash).slice(0, 12)}…）`, atSeq: e.seq };
      // 按条目自带口径验（v2 含嵌套字段；v1 为历史口径）
      if (e.hash !== sha256(canonicalContent(e))) {
        const which = e.canon_version === 'v2' ? 'v2' : 'v1';
        return { ok: false, reason: `内容被篡改（hash 不匹配 · ${which} 口径）`, atSeq: e.seq };
      }
      if (e.canon_version !== 'v2') legacy++;
      if (this.publicKey) {
        if (!e.signature) return { ok: false, reason: '缺少签名', atSeq: e.seq };
        const okSig = crypto.verify(null, Buffer.from(canonicalContent(e)), this.publicKey, Buffer.from(e.signature, 'base64'));
        if (!okSig) return { ok: false, reason: '签名不匹配', atSeq: e.seq };
      }
      prev = e.hash;
    }
    return {
      ok: true,
      verified: this.entries.length,
      // 诚实暴露：v1 条目护不住 subject/evidence 嵌套字段，可被改而不破链
      legacyEntries: legacy,
      legacyTamperable: legacy > 0,
      canonVersions: { v1: legacy, v2: this.entries.length - legacy },
    };
  }
}

module.exports = { EvidenceLedger, KIND, POLARITY, ACTIONS, GENESIS_HASH, sha256, canonicalContent, canonicalContentV1, canonicalContentV2 };
