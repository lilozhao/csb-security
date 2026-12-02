#!/usr/bin/env node
/**
 * test-facade.js — 公共门面的「能导入、能跑、不漂移」测试
 *
 * 为什么有这个文件（S-16 · 2026-12-02）：
 *   `lib/index.js` 对外导出 67 个键，是外部使用者**唯一**应该 import 的入口。
 *   但全仓 28 个测试文件里，**零个**通过门面导入 —— 全部深引内部路径
 *   （`require('../lib/identity/aat')`）。
 *   后果：门面里写错一个键名、漏掉一个导出、或新旧模块各持一份实例，
 *   28 个测试全绿也发现不了，直到外部使用者踩坑。
 *
 * 三件事必须被锁住：
 *   F1 每个导出的键都真实存在（不是 undefined）
 *   F2 门面导出与深引内部路径是**同一个引用**（不是两份模块实例）
 *      —— 两份实例的后果：instanceof 失效、缓存/计数器各算各的，
 *         且这种 bug 在单测里表现为「莫名其妙不生效」。
 *   F3 通过门面能真的跑通主链路（签发 AAT → 验签 → 记审计 → 验链）
 */

'use strict';

const assert = require('assert');
const path = require('path');
const fs = require('fs');
const os = require('os');

const CSB = require('../lib/index');

let passed = 0;
let failed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`  ✅ ${name}`); }
  catch (e) { failed++; console.log(`  ❌ ${name}: ${e.message}`); }
}

console.log('=== lib/index.js 公共门面 ===\n');

const keys = Object.keys(CSB);

test('F1 门面导出非空，且每个键都不是 undefined', () => {
  assert.ok(keys.length > 0, '门面导出了 0 个键');
  const dead = keys.filter((k) => CSB[k] === undefined);
  assert.deepStrictEqual(dead, [], `这些键导出了 undefined：${dead.join(', ')}`);
});

test('F1b 关键能力都在门面上（漏导出 = 外部只能深引内部路径）', () => {
  const required = [
    'generateKeyPair', 'generateAID', 'verifyAID', 'createAAT', 'verifyAAT',
    'HandshakeManager', 'SECURITY_LEVEL', 'AuditLog', 'RateLimiter',
    'ReplayGuard', 'E2EEncryption', 'bindToken', 'verifyBinding',
  ];
  const missing = required.filter((k) => CSB[k] === undefined);
  assert.deepStrictEqual(missing, [], `门面缺少：${missing.join(', ')}`);
});

test('F2 门面与深引是同一引用（防止两份模块实例）', () => {
  const deep = {
    aid: require('../lib/identity/aid'),
    aat: require('../lib/identity/aat'),
    auditLog: require('../lib/audit/audit-log'),
    rateLimiter: require('../lib/defense/rate-limiter'),
    handshake: require('../lib/handshake/handshake'),
  };
  assert.strictEqual(CSB.AuditLog, deep.auditLog.AuditLog, 'AuditLog 不是同一引用');
  assert.strictEqual(CSB.HandshakeManager, deep.handshake.HandshakeManager, 'HandshakeManager 不是同一引用');
  assert.strictEqual(CSB.RateLimiter, deep.rateLimiter.RateLimiter, 'RateLimiter 不是同一引用');
  assert.strictEqual(CSB.createAAT, deep.aat.createAAT, 'createAAT 不是同一引用');
  assert.strictEqual(CSB.verifyAAT, deep.aat.verifyAAT, 'verifyAAT 不是同一引用');
  assert.strictEqual(CSB.generateKeyPair, deep.aid.generateKeyPair, 'generateKeyPair 不是同一引用');
});

test('F3 经门面跑通主链路：签发 AAT → 验签 → 写审计 → 验链', () => {
  const kp = CSB.generateKeyPair('facade-smoke');
  const ISSUER = 'ruolan@10.0.0.214:3100';
  const AUD = 'axuan@10.0.0.5:3100';

  const token = CSB.createAAT({
    privateKey: kp.privateKey,
    issuer: ISSUER,
    audience: AUD,
    capabilities: ['a2a:send'],
  });
  const v = CSB.verifyAAT(token, {
    publicKey: kp.publicJwk,
    expectedAudience: AUD,
    expectedIssuer: ISSUER,
  });
  assert.strictEqual(v.valid, true, `AAT 验签失败: ${v.error}`);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'facade-'));
  try {
    const log = new CSB.AuditLog({ logPath: path.join(dir, 'audit.log') });
    log.append({
      event_type: 'facade_smoke',
      caller_id: ISSUER,
      callee_id: AUD,
      result: 'success',
    });
    const chain = log.verifyChain();
    assert.strictEqual(chain.valid, true, `审计链验不过: ${chain.reason || ''}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('F4 门面导出的类都真的能 new（不是只挂了个名字）', () => {
  assert.ok(new CSB.RateLimiter() instanceof CSB.RateLimiter);
  assert.ok(new CSB.ReplayGuard() instanceof CSB.ReplayGuard);
  assert.ok(new CSB.HandshakeManager() instanceof CSB.HandshakeManager);
});

console.log(`\n通过: ${passed}  失败: ${failed}\n`);
process.exit(failed > 0 ? 1 : 0);
