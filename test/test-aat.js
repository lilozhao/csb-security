#!/usr/bin/env node
/**
 * test-aat.js — AAT (Agent Attestation Token) 测试
 * 协议: CSB-Security v1.0 §2.2
 */

const assert = require('assert');
const crypto = require('crypto');
const aat = require('../lib/identity/aat');
const aid = require('../lib/identity/aid');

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

console.log('=== AAT 测试 ===\n');

const { publicJwk, privateKey } = aid.generateKeyPair('key-test-02');
const ISSUER = 'ruolan@172.28.0.214:3100';
const AUDIENCE = 'axuan@172.28.0.5:3100';

// 1. 签发 AAT
test('签发 AAT 返回 JWT 三段式', () => {
  const token = aat.createAAT({
    privateKey, issuer: ISSUER, audience: AUDIENCE,
    capabilities: ['chat', 'memory:read']
  });
  assert.strictEqual(token.split('.').length, 3);
  const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
  assert.strictEqual(header.alg, 'EdDSA');
  assert.strictEqual(header.typ, 'JWT');
});

// 2. 验证通过
test('验证合法 AAT 通过', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  const result = aat.verifyAAT(token, { publicKey: publicJwk, expectedAudience: AUDIENCE });
  assert.strictEqual(result.valid, true);
  assert.strictEqual(result.payload.iss, ISSUER);
  assert.strictEqual(result.payload.aud, AUDIENCE);
});

// 3. 过期拒绝
test('过期 AAT 拒绝', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE, ttl: 5 });
  // 模拟 10 分钟后验证
  const result = aat.verifyAAT(token, {
    publicKey: publicJwk, expectedAudience: AUDIENCE,
    now: Date.now() + 10 * 60 * 1000
  });
  assert.strictEqual(result.valid, false);
  assert.strictEqual(result.error, 'expired');
});

// 4. aud 不匹配拒绝
test('aud 不匹配拒绝', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  const result = aat.verifyAAT(token, {
    publicKey: publicJwk, expectedAudience: 'jeason@172.28.0.6:3300'
  });
  assert.strictEqual(result.valid, false);
  assert.strictEqual(result.error, 'audience_mismatch');
});

// 5. iat 漂移拒绝
test('iat 时间漂移拒绝', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  // 模拟 10 分钟前签发，现在验证（漂移 > 5 分钟）
  const result = aat.verifyAAT(token, {
    publicKey: publicJwk, expectedAudience: AUDIENCE,
    now: Date.now() + 10 * 60 * 1000
  });
  // 此时 exp(5min) 已过期，先命中 expired 也 OK；单独测漂移用 ttl 长的
  if (result.valid !== false) throw new Error('应拒绝');
});

test('iat 漂移拒绝（ttl 足够长时命中 time_drift）', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE, ttl: 3600 });
  const result = aat.verifyAAT(token, {
    publicKey: publicJwk, expectedAudience: AUDIENCE,
    now: Date.now() + 10 * 60 * 1000
  });
  assert.strictEqual(result.valid, false);
  assert.strictEqual(result.error, 'time_drift');
});

// 6. 签名篡改拒绝
test('签名篡改拒绝', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  const parts = token.split('.');
  const tampered = `${parts[0]}.${parts[1]}.${Buffer.from('tampered').toString('base64url')}`;
  const result = aat.verifyAAT(tampered, { publicKey: publicJwk, expectedAudience: AUDIENCE });
  assert.strictEqual(result.valid, false);
  assert.strictEqual(result.error, 'bad_signature');
});

// 7. payload 篡改拒绝（改 aud）
test('payload 篡改拒绝', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  const [h, p] = token.split('.');
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
  payload.aud = 'jeason@172.28.0.6:3300';
  const tampered = `${h}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${token.split('.')[2]}`;
  const result = aat.verifyAAT(tampered, { publicKey: publicJwk, expectedAudience: AUDIENCE });
  assert.strictEqual(result.valid, false);
});

// 8. jti 重放拒绝
test('jti 重放拒绝', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  const jtiCache = new Set();
  const first = aat.verifyAAT(token, { publicKey: publicJwk, expectedAudience: AUDIENCE, jtiCache });
  assert.strictEqual(first.valid, true);
  const replay = aat.verifyAAT(token, { publicKey: publicJwk, expectedAudience: AUDIENCE, jtiCache });
  assert.strictEqual(replay.valid, false);
  assert.strictEqual(replay.error, 'replay_detected');
});

// 9. 错误公钥拒绝
test('错误公钥验证拒绝', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  const other = aid.generateKeyPair('key-other');
  const result = aat.verifyAAT(token, { publicKey: other.publicJwk, expectedAudience: AUDIENCE });
  assert.strictEqual(result.valid, false);
});

// 10. 通配符 aud（A-03 修复后：签署与校验两侧都拒绝）
//   旧用例断言「* 接受」—— 它把漏洞固化成了规格，属 A-12 同类。
test('aud="*" 签发即拒绝（受众必须锚定具体实例）', () => {
  assert.throws(
    () => aat.createAAT({ privateKey, issuer: ISSUER, audience: '*' }),
    /audience 不允许为/
  );
});

test('外来令牌（手工签的 aud="*"）校验时也拒绝', () => {
  // 模拟别的实现绕过 createAAT 直接签一枚 aud='*' —— 校验侧必须同样拦住
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(JSON.stringify({
    iss: ISSUER, sub: ISSUER, aud: '*', iat: now, exp: now + 300,
    jti: 'forged-wildcard', capabilities: []
  })).toString('base64url');
  const sig = crypto.sign(null, Buffer.from(`${header}.${payload}`), privateKey).toString('base64url');
  const token = `${header}.${payload}.${sig}`;
  const r = aat.verifyAAT(token, { publicKey: publicJwk, expectedAudience: AUDIENCE });
  assert.strictEqual(r.valid, false);
  assert.strictEqual(r.error, 'audience_wildcard_forbidden');
});

// 10b. TTL 上限（A-03）
test('ttl 超上限签发即拒绝', () => {
  assert.throws(
    () => aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE, ttl: 315360000 }),
    /ttl 超过上限/
  );
});

test('外来长 TTL 令牌校验时拒绝（ttl_too_long）', () => {
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(JSON.stringify({
    iss: ISSUER, sub: ISSUER, aud: AUDIENCE, iat: now, exp: now + 315360000,
    jti: 'forged-long-ttl', capabilities: []
  })).toString('base64url');
  const sig = crypto.sign(null, Buffer.from(`${header}.${payload}`), privateKey).toString('base64url');
  const token = `${header}.${payload}.${sig}`;
  const r = aat.verifyAAT(token, { publicKey: publicJwk, expectedAudience: AUDIENCE });
  assert.strictEqual(r.valid, false);
  assert.strictEqual(r.error, 'ttl_too_long');
});

// 10c. iss 绑定（A-02/A-03）
test('expectedIssuer 不符 → issuer_mismatch', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  const r = aat.verifyAAT(token, {
    publicKey: publicJwk, expectedAudience: AUDIENCE, expectedIssuer: 'someone-else@1.1.1.1:3100'
  });
  assert.strictEqual(r.valid, false);
  assert.strictEqual(r.error, 'issuer_mismatch');
});

test('expectedIssuer 相符 → 通过', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE });
  const r = aat.verifyAAT(token, {
    publicKey: publicJwk, expectedAudience: AUDIENCE, expectedIssuer: ISSUER
  });
  assert.strictEqual(r.valid, true);
});

// 11. nonce 支持
test('AAT 支持 nonce 挑战', () => {
  const token = aat.createAAT({ privateKey, issuer: ISSUER, audience: AUDIENCE, nonce: 'challenge-abc123' });
  const result = aat.verifyAAT(token, { publicKey: publicJwk, expectedAudience: AUDIENCE });
  assert.strictEqual(result.valid, true);
  assert.strictEqual(result.payload.nonce, 'challenge-abc123');
});

console.log(`\n通过: ${passed}\n失败: ${failed}\n`);
process.exit(failed > 0 ? 1 : 0);
