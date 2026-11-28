#!/usr/bin/env node
/**
 * test/test-audit-lock-failclosed.js — 锁超时必须「拒写」而不是「静默无锁直写」
 * ------------------------------------------------------------------
 * 这段测试是 2026-11-28 那条 P1 的反例：
 *   旧实现 `_acquireLock()` 等 2000ms 拿不到锁就 `return null`，
 *   append 继续无锁直写 → 哈希链分叉，而调用方毫不知情。
 *
 * 判据（本文件要能红，才证明改动有效）：
 *   T1 锁被长期占住 + 超时设短 → append 必须抛 AUDIT_LOCK_TIMEOUT（旧代码：静默成功）
 *   T2 显式 CSB_AUDIT_LOCK_DEGRADE=1 → 退回旧行为（写下 + console.error），不抛
 *   T3 正常情况（无竞争）→ 照常写入，不误伤
 *   T4 抛错之后，账本里**不能**多出这条记录（拒绝要真拒绝，不是「报了错还写了」）
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { AuditLog } = require('../lib/audit/audit-log');

let pass = 0, fail = 0;
function ok(name, fn) {
  try { fn(); console.log('  ✅ ' + name); pass++; }
  catch (e) { console.log('  ❌ ' + name + ' → ' + e.message); fail++; }
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-lock-'));
const logPath = path.join(tmpDir, 'audit.log');
fs.writeFileSync(logPath, '');

console.log('=== T1 锁被占住 → 必须拒写 ===');
ok('T1 append 抛 AUDIT_LOCK_TIMEOUT', () => {
  const lockPath = logPath + '.lock';
  fs.writeFileSync(lockPath, '99999');           // 假装别的进程一直占着
  process.env.CSB_AUDIT_LOCK_TIMEOUT_MS = '300';  // 别真等 10 秒
  try {
    const log = new AuditLog({ logPath });
    let threw = null;
    try {
      log.append({ event_type: 'test.t1', caller_id: 'a', callee_id: 'b' });
    } catch (e) { threw = e; }
    assert.ok(threw, '旧行为：没有抛错 = 静默无锁直写（这就是要修的那个洞）');
    assert.strictEqual(threw.code, 'AUDIT_LOCK_TIMEOUT', '错误码应可机械识别，实际=' + threw.code);
  } finally {
    try { fs.unlinkSync(lockPath); } catch { /* ignore */ }
  }
});

console.log('=== T4 拒写后账本不应多出记录 ===');
ok('T4 磁盘上仍是 0 行', () => {
  const lines = fs.readFileSync(logPath, 'utf8').split('\n').filter(Boolean);
  assert.strictEqual(lines.length, 0, '拒写却落盘了 ' + lines.length + ' 行');
});

console.log('=== T2 显式降级开关仍可用（不误删逃生通道） ===');
ok('T2 CSB_AUDIT_LOCK_DEGRADE=1 → 不抛，照写', () => {
  const lockPath = logPath + '.lock';
  fs.writeFileSync(lockPath, '99999');
  process.env.CSB_AUDIT_LOCK_TIMEOUT_MS = '200';
  process.env.CSB_AUDIT_LOCK_DEGRADE = '1';
  try {
    const log = new AuditLog({ logPath });
    const rec = log.append({ event_type: 'test.t2', caller_id: 'a', callee_id: 'b' });
    assert.ok(rec && rec.seq >= 1, '降级模式下应仍能写入');
  } finally {
    try { fs.unlinkSync(lockPath); } catch { /* ignore */ }
    delete process.env.CSB_AUDIT_LOCK_DEGRADE;
  }
});

console.log('=== T3 无竞争 → 不误伤 ===');
ok('T3 正常追加 3 条，链完整', () => {
  process.env.CSB_AUDIT_LOCK_TIMEOUT_MS = '3000';
  const log = new AuditLog({ logPath });
  for (let i = 0; i < 3; i++) log.append({ event_type: 'test.t3.' + i, caller_id: 'a', callee_id: 'b' });
  const v = log.verifyChain();
  assert.strictEqual(v.valid, true, '链应完整: ' + JSON.stringify(v.reason || ''));
  delete process.env.CSB_AUDIT_LOCK_TIMEOUT_MS;
});

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(`\n通过: ${pass}\n失败: ${fail}`);
process.exit(fail === 0 ? 0 : 1);
