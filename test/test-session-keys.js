#!/usr/bin/env node
/**
 * test-session-keys.js — 会话密钥协商测试（ECDH-P256）
 * 协议: CSB-Security v1.0 §4.2
 */

const assert = require('assert');
const {
  generateEphemeralKeyPair,
  computeSharedSecret,
  deriveSessionKey,
  SessionKeyNegotiator,
  buildConfirm,
  processConfirmV2,
  encodePublicKey
} = require('../lib/transport/session-keys');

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

console.log('=== 会话密钥协商测试 ===\n');

const CALLER = 'ruolan@172.28.0.214:3100';
const CALLEE = 'axuan@172.28.0.5:3100';

// 1. 完整协商流程（双方密钥一致）
test('完整 ECDH 协商双方密钥一致', () => {
  const callerKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();

  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  const response = neg.processRequest(request, { calleeKeyPair: calleeKp });
  const { confirm, sessionKey: callerKey } = neg.processResponse(request, response, { callerKeyPair: callerKp });
  const { sessionKey: calleeKey } = processConfirmV2(confirm, calleeKp);

  assert.ok(callerKey.equals(calleeKey), '双方会话密钥应一致');
  assert.strictEqual(callerKey.length, 32);
});

// 2. 会话密钥确定性（相同输入相同输出）
test('会话密钥 HKDF 确定性', () => {
  const kp1 = generateEphemeralKeyPair();
  const kp2 = generateEphemeralKeyPair();
  const shared = computeSharedSecret(kp1.privateKey, kp2.publicKey);
  const k1 = deriveSessionKey(shared, 'nonce-a', 'nonce-b');
  const k2 = deriveSessionKey(shared, 'nonce-a', 'nonce-b');
  assert.ok(k1.equals(k2));
  // 不同 nonce → 不同密钥
  const k3 = deriveSessionKey(shared, 'nonce-a', 'nonce-c');
  assert.ok(!k1.equals(k3));
});

// 3. sign_nonce_a 伪造拒绝
test('sign_nonce_a 伪造拒绝', () => {
  const callerKp = generateEphemeralKeyPair();
  const attackerKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();

  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  // 攻击者响应：声称自己是 callee（公钥换成合法 callee 的），但签名用攻击者私钥
  const response = neg.processRequest(request, { calleeKeyPair: attackerKp });
  response.callee_pubkey = encodePublicKey(calleeKp.publicJwk);
  assert.throws(() => neg.processResponse(request, response, { callerKeyPair: callerKp }),
    /sign_nonce_a verification failed/);
});

// 4. sign_nonce_b 伪造拒绝
test('sign_nonce_b 伪造拒绝', () => {
  const callerKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();

  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  const response = neg.processRequest(request, { calleeKeyPair: calleeKp });
  const { confirm } = neg.processResponse(request, response, { callerKeyPair: callerKp });

  // 篡改 sign_nonce_b（用攻击者密钥重签）
  const attackerKp = generateEphemeralKeyPair();
  const { signNonce } = require('../lib/transport/session-keys');
  confirm.sign_nonce_b = signNonce(response.nonce_b, attackerKp.privateKey);
  assert.throws(() => processConfirmV2(confirm, calleeKp),
    /sign_nonce_b verification failed/);
});

// 5. 中间人：不同密钥对 → 不同会话密钥
test('不同密钥对推导出不同会话密钥', () => {
  const callerKp = generateEphemeralKeyPair();
  const calleeKp1 = generateEphemeralKeyPair();
  const calleeKp2 = generateEphemeralKeyPair();
  const shared1 = computeSharedSecret(callerKp.privateKey, calleeKp1.publicKey);
  const shared2 = computeSharedSecret(callerKp.privateKey, calleeKp2.publicKey);
  assert.ok(!shared1.equals(shared2));
  const k1 = deriveSessionKey(shared1, 'a', 'b');
  const k2 = deriveSessionKey(shared2, 'a', 'b');
  assert.ok(!k1.equals(k2));
});

// 6. 会话密钥实际用于加解密
test('会话密钥用于 AES-GCM 加解密', () => {
  const callerKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();
  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  const response = neg.processRequest(request, { calleeKeyPair: calleeKp });
  const { confirm, sessionKey: callerKey } = neg.processResponse(request, response, { callerKeyPair: callerKp });
  const { sessionKey: calleeKey } = processConfirmV2(confirm, calleeKp);

  const { E2EEncryption } = require('../lib/transport/e2e-encryption');
  const e2e = new E2EEncryption({ masterKey: 'x' });
  const enc = e2e.encryptWithKey('会话建立后的秘密消息', callerKey);
  const plain = e2e.decryptWithKey(enc, calleeKey);
  assert.strictEqual(plain, '会话建立后的秘密消息');
});

// 7. nonce 重放防护
test('key_exchange_request nonce 重放拒绝', () => {
  const neg = new SessionKeyNegotiator();
  const callerKp = generateEphemeralKeyPair();
  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  neg.processRequest(request, { calleeKeyPair: generateEphemeralKeyPair() });
  assert.throws(() => neg.processRequest(request, { calleeKeyPair: generateEphemeralKeyPair() }),
    /nonce replay detected/);
});

// 8. confirm nonce_b 重放防护
test('confirm nonce_b 重放拒绝', () => {
  const callerKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();
  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  const response = neg.processRequest(request, { calleeKeyPair: calleeKp });
  const { confirm } = neg.processResponse(request, response, { callerKeyPair: callerKp });

  const seen = new Set();
  processConfirmV2(confirm, calleeKp, { seenNonces: seen });
  assert.throws(() => processConfirmV2(confirm, calleeKp, { seenNonces: seen }),
    /nonce replay detected/);
});

// 9. 消息类型校验
test('错误消息类型拒绝', () => {
  const neg = new SessionKeyNegotiator();
  assert.throws(() => neg.processRequest({ type: 'evil' }, {}), /expected key_exchange_request/);
  assert.throws(() => neg.processResponse({}, { type: 'evil' }, {}), /expected key_exchange_response/);
  assert.throws(() => processConfirmV2({ type: 'evil' }, generateEphemeralKeyPair()), /expected key_exchange_confirm/);
});


// ══ A-07：身份绑定（transcript 签名） ══════════════════════════════
const crypto = require('crypto');
const { buildTranscript, signTranscript } = require('../lib/transport/session-keys');

function mkId() {
  const kp = crypto.generateKeyPairSync('ed25519');
  return { privateKey: kp.privateKey, publicJwk: kp.publicKey.export({ format: 'jwk' }) };
}

test('A-07：带长期身份钥签名 → 双方协商成功且身份校验通过', () => {
  const callerId = mkId();
  const calleeId = mkId();
  const callerKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();

  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  const response = neg.processRequest(request, { calleeKeyPair: calleeKp, identityPrivateKey: calleeId.privateKey });
  const { confirm, sessionKey: callerKey } = neg.processResponse(request, response, {
    callerKeyPair: callerKp, identityPrivateKey: callerId.privateKey
  });
  const { sessionKey: calleeKey } = processConfirmV2(confirm, calleeKp, {
    callerIdentityPublicKey: callerId.publicJwk,
    requireIdentityBinding: true,
  });
  assert.ok(callerKey.equals(calleeKey));
});

test('A-07：中间人换掉 caller 公钥 → transcript_sig 验不过（旧实现这里会通过）', () => {
  const callerId = mkId();
  const calleeId = mkId();
  const callerKp = generateEphemeralKeyPair();
  const mitmKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();

  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  const response = neg.processRequest(request, { calleeKeyPair: calleeKp, identityPrivateKey: calleeId.privateKey });
  const { confirm } = neg.processResponse(request, response, {
    callerKeyPair: callerKp, identityPrivateKey: callerId.privateKey
  });

  // MITM 把 caller 的临时公钥换成自己的（想接管会话密钥）
  confirm.caller_pubkey = encodePublicKey(mitmKp.publicJwk);
  // 两条路都会拒：换公钥后 sign_nonce_b 先验不过；即便签名协议改了，
  // transcript_sig 也一定验不过。这里接受任一拒绝，但必须**抛错**。
  assert.throws(
    () => processConfirmV2(confirm, calleeKp, { callerIdentityPublicKey: callerId.publicJwk, requireIdentityBinding: true }),
    /identity_binding_failed|sign_nonce_b verification failed/
  );
});

test('A-07：换公钥但重签 sign_nonce_b → 仍被 transcript_sig 拦住（证明身份绑定独立生效）', () => {
  const callerId = mkId();
  const calleeId = mkId();
  const callerKp = generateEphemeralKeyPair();
  const mitmKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();
  const { signNonce } = require('../lib/transport/session-keys');

  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  const response = neg.processRequest(request, { calleeKeyPair: calleeKp, identityPrivateKey: calleeId.privateKey });
  const { confirm } = neg.processResponse(request, response, {
    callerKeyPair: callerKp, identityPrivateKey: callerId.privateKey
  });

  // MITM 换成自己的公钥，并用自己私钥补一个合法的 sign_nonce_b
  confirm.caller_pubkey = encodePublicKey(mitmKp.publicJwk);
  confirm.sign_nonce_b = signNonce(confirm.nonce_b, mitmKp.privateKey);

  assert.throws(
    () => processConfirmV2(confirm, calleeKp, { callerIdentityPublicKey: callerId.publicJwk, requireIdentityBinding: true }),
    /identity_binding_failed/
  );
});

test('A-07：requireIdentityBinding=true 但没签名 → 拒绝（不允许静默降级）', () => {
  const callerKp = generateEphemeralKeyPair();
  const calleeKp = generateEphemeralKeyPair();
  const neg = new SessionKeyNegotiator();
  const request = neg.initiate({ callerId: CALLER, calleeId: CALLEE, callerKeyPair: callerKp });
  const response = neg.processRequest(request, { calleeKeyPair: calleeKp });
  const { confirm } = neg.processResponse(request, response, { callerKeyPair: callerKp });
  assert.throws(
    () => processConfirmV2(confirm, calleeKp, { callerIdentityPublicKey: mkId().publicJwk, requireIdentityBinding: true }),
    /identity_binding_required/
  );
});

test('A-07：transcript 对身份名敏感（换 caller_id 即失效）', () => {
  const callerId = mkId();
  const a = buildTranscript({ callerId: CALLER, calleeId: CALLEE, nonceA: 'a', nonceB: 'b', callerPubkey: 'k1', calleePubkey: 'k2' });
  const b = buildTranscript({ callerId: 'victim@1.1.1.1:3100', calleeId: CALLEE, nonceA: 'a', nonceB: 'b', callerPubkey: 'k1', calleePubkey: 'k2' });
  assert.notStrictEqual(a, b);
});

console.log(`\n通过: ${passed}\n失败: ${failed}\n`);
process.exit(failed > 0 ? 1 : 0);
