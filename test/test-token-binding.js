#!/usr/bin/env node
/**
 * test-token-binding.js — Token 绑定测试
 * 协议: CSB-Security v1.0 §4.3
 */

const assert = require('assert');
const { bindToken, verifyBinding, createBoundToken } = require('../lib/transport/token-binding');
const pkce = require('../lib/transport/pkce');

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

console.log('=== Token 绑定测试 ===\n');

const BINDING = {
  callerId: 'ruolan@172.28.0.214:3100',
  userId: 'user-yilan@csb',
  calleeId: 'axuan@172.28.0.5:3100',
  scopes: ['chat', 'memory:read']
};

const SECRET = 'unit-test-secret-do-not-use';

// 1. 绑定标识确定性
test('绑定标识确定性（同元组同 secret 同结果）', () => {
  const b1 = bindToken({ ...BINDING, secret: SECRET });
  const b2 = bindToken({ ...BINDING, secret: SECRET });
  assert.strictEqual(b1, b2);
});

// 1b. A-06：无 secret 不允许叫「绑定」
test('bindToken 缺 secret → 抛错（公开元组哈希不是绑定）', () => {
  assert.throws(() => bindToken(BINDING), /secret 必填/);
});

// 2. 匹配验证通过
test('匹配元组验证通过', () => {
  const token = bindToken({ ...BINDING, secret: SECRET });
  assert.strictEqual(verifyBinding(token, BINDING, SECRET).valid, true);
});

// 2b. A-06：verifyBinding 缺 secret 必须判不通过（旧实现丢 secret → 自己都验不过）
test('verifyBinding 缺 secret → valid:false', () => {
  const token = bindToken({ ...BINDING, secret: SECRET });
  const r = verifyBinding(token, BINDING);
  assert.strictEqual(r.valid, false);
  assert.strictEqual(r.error, 'missing_secret');
});

// 2c. A-06：不同 secret 不能验过
test('不同 secret → 验不过', () => {
  const token = bindToken({ ...BINDING, secret: SECRET });
  assert.strictEqual(verifyBinding(token, BINDING, 'another-secret').valid, false);
});

// 3. caller 不同拒绝（Token 不能被别的 Agent 用）
test('caller 不同拒绝', () => {
  const token = bindToken({ ...BINDING, secret: SECRET });
  const r = verifyBinding(token, { ...BINDING, callerId: 'axuan@172.28.0.5:3100' }, SECRET);
  assert.strictEqual(r.valid, false);
});

// 4. callee 不同拒绝
test('callee 不同拒绝', () => {
  const token = bindToken({ ...BINDING, secret: SECRET });
  const r = verifyBinding(token, { ...BINDING, calleeId: 'other@1.2.3.4:3100' }, SECRET);
  assert.strictEqual(r.valid, false);
});

// 5. user 不同拒绝
test('user 不同拒绝', () => {
  const token = bindToken({ ...BINDING, secret: SECRET });
  const r = verifyBinding(token, { ...BINDING, userId: 'user-other' }, SECRET);
  assert.strictEqual(r.valid, false);
});

// 6. scope 集合顺序无关
test('scope 顺序无关（排序后参与计算）', () => {
  const a = bindToken({ ...BINDING, scopes: ['chat', 'memory:read'], secret: SECRET });
  const b = bindToken({ ...BINDING, scopes: ['memory:read', 'chat'], secret: SECRET });
  assert.strictEqual(a, b);
});

// 7. 篡改绑定值拒绝
test('篡改绑定值拒绝', () => {
  const token = bindToken({ ...BINDING, secret: SECRET });
  const tampered = Buffer.from(token, 'base64');
  tampered[0] ^= 0xff;
  const r = verifyBinding(tampered.toString('base64'), BINDING, SECRET);
  assert.strictEqual(r.valid, false);
});

// 8. createBoundToken 携带元数据
test('createBoundToken 携带元数据且 scopes 已排序', () => {
  const bt = createBoundToken(BINDING, SECRET);
  assert.ok(bt.binding);
  assert.deepStrictEqual(bt.bound_to.scopes, ['chat', 'memory:read']);
});

// 8b. A-06：createBoundToken 缺 secret 抛错
test('createBoundToken 缺 secret → 抛错', () => {
  assert.throws(() => createBoundToken(BINDING), /secret 必填/);
});

// 9. PKCE 基本性质（保留原有覆盖）
test('PKCE: S256 challenge 稳定', () => {
  const v = pkce.generateVerifier();
  assert.strictEqual(pkce.generateChallenge(v), pkce.generateChallenge(v));
});

console.log(`\n通过: ${passed}\n失败: ${failed}\n`);
process.exit(failed > 0 ? 1 : 0);
