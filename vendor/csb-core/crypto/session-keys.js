const { cstNow } = require('../cst/index.js');   // CST-01 (2026-12-02) 落盘时间一律 CST
/**
 * CSB-Security Layer 3: 会话密钥协商（ECDH-P256 双向）
 *
 * 协议: CSB-Security v1.0 §4.2
 *
 * 流程:
 *   Caller → Callee: key_exchange_request(caller_pubkey, nonce_a)
 *   Callee → Caller: key_exchange_response(callee_pubkey, nonce_b, sign(nonce_a))
 *   Caller → Callee: key_exchange_confirm(sign(nonce_b))
 *   Session Key = HKDF(caller_pubkey, callee_pubkey, "csb-session-key")
 *
 * 实现: KeyObject (generateKeyPairSync ec) + crypto.diffieHellman
 * 传输: 公钥以 JWK base64 传递（JSON 可序列化）
 *
 * 维护者: 若兰 🌸
 * 日期: 2026-08-22 (M3)
 */

const crypto = require('crypto');

const CURVE = 'prime256v1';
const HKDF_INFO = 'csb-session-key';
const SESSION_KEY_LENGTH = 32; // AES-256

/**
 * 生成 ECDH-P256 临时密钥对
 * @returns {{ publicKey: KeyObject, privateKey: KeyObject, publicJwk: object }}
 */
function generateEphemeralKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: CURVE });
  return {
    publicKey,
    privateKey,
    publicJwk: publicKey.export({ format: 'jwk' })
  };
}

/**
 * 计算 ECDH 共享密钥
 * @param {KeyObject} privateKey
 * @param {object|KeyObject} peerPublicKey JWK 对象或 KeyObject
 * @returns {Buffer}
 */
function computeSharedSecret(privateKey, peerPublicKey) {
  const peer = peerPublicKey instanceof crypto.KeyObject
    ? peerPublicKey
    : crypto.createPublicKey({ key: peerPublicKey, format: 'jwk' });
  return crypto.diffieHellman({ privateKey, publicKey: peer });
}

/**
 * 派生会话密钥: HKDF-SHA256(shared_secret, salt=sha256(nonce_a:nonce_b), info="csb-session-key")
 * @returns {Buffer} 32 字节
 */
function deriveSessionKey(sharedSecret, nonceA, nonceB, info = HKDF_INFO) {
  const salt = crypto.createHash('sha256').update(`${nonceA}:${nonceB}`).digest();
  const derived = crypto.hkdfSync('sha256', sharedSecret, salt, info, SESSION_KEY_LENGTH);
  return Buffer.from(derived); // 确保 Buffer 类型（兼容不同 Node 版本返回类型）
}

/**
 * 签名 nonce（KeyObject 私钥）
 */
function signNonce(nonce, privateKey) {
  return crypto.sign(null, Buffer.from(nonce), privateKey).toString('base64');
}

/**
 * 验证 nonce 签名（JWK 公钥或 KeyObject）
 */
function verifyNonceSignature(signatureB64, nonce, publicKey) {
  try {
    const pub = publicKey instanceof crypto.KeyObject
      ? publicKey
      : crypto.createPublicKey({ key: publicKey, format: 'jwk' });
    return crypto.verify(null, Buffer.from(nonce), pub, Buffer.from(signatureB64, 'base64'));
  } catch (e) {
    return false;
  }
}

/**
 * 序列化公钥为传输格式（base64 JWK）
 */
function encodePublicKey(publicKey) {
  const jwk = publicKey instanceof crypto.KeyObject
    ? publicKey.export({ format: 'jwk' })
    : publicKey;
  return Buffer.from(JSON.stringify(jwk)).toString('base64');
}

/**
 * 解析传输格式公钥为 JWK
 */
function decodePublicKey(b64) {
  return JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
}

class SessionKeyNegotiator {
  /**
   * @param {Object} options - { seenNonces: Set }
   */
  constructor({ seenNonces = new Set() } = {}) {
    this.seenNonces = seenNonces;
  }

  /**
   * Caller: 发起密钥交换请求
   */
  initiate({ callerId, calleeId, callerKeyPair = null } = {}) {
    const kp = callerKeyPair || generateEphemeralKeyPair();
    return {
      type: 'key_exchange_request',
      caller_id: callerId,
      callee_id: calleeId,
      caller_pubkey: encodePublicKey(kp.publicJwk),
      nonce_a: crypto.randomBytes(32).toString('hex'),
      timestamp: cstNow()
    };
  }

  /**
   * Callee: 处理请求，返回响应（含 sign(nonce_a)）
   */
  processRequest(request, { calleeKeyPair = null, identityPrivateKey = null } = {}) {
    if (!request || request.type !== 'key_exchange_request') {
      throw new Error('expected key_exchange_request');
    }
    if (this.seenNonces.has(request.nonce_a)) {
      throw new Error('nonce replay detected');
    }
    this.seenNonces.add(request.nonce_a);

    const kp = calleeKeyPair || generateEphemeralKeyPair();
    const nonceB = crypto.randomBytes(32).toString('hex');

    const calleePubkey = encodePublicKey(kp.publicJwk);
    const out = {
      type: 'key_exchange_response',
      caller_id: request.caller_id,
      callee_id: request.callee_id,
      callee_pubkey: calleePubkey,
      nonce_b: nonceB,
      sign_nonce_a: signNonce(request.nonce_a, kp.privateKey),
      timestamp: cstNow()
    };

    // A-07：callee 侧对自己的身份 + 双方公钥签 transcript。
    // 注意此时还没有 caller 的 confirm（含 caller_pubkey），所以 callee 先签
    // 「自己这段」，caller 收到后把自己的公钥填进 transcript 一并验 call+f 全段。
    if (identityPrivateKey) {
      out.transcript_sig = signTranscript(
        buildTranscript({
          callerId: request.caller_id, calleeId: request.callee_id,
          nonceA: request.nonce_a, nonceB,
          callerPubkey: request.caller_pubkey, calleePubkey,
        }),
        identityPrivateKey
      );
    }
    return out;
  }

  /**
   * Caller: 处理响应 → 验证 sign(nonce_a) → 生成 confirm + 会话密钥
   */
  processResponse(request, response, { callerKeyPair, identityPrivateKey = null }) {
    if (!response || response.type !== 'key_exchange_response') {
      throw new Error('expected key_exchange_response');
    }
    const calleeJwk = decodePublicKey(response.callee_pubkey);

    // 验证 callee 签名了我们的 nonce_a
    if (!verifyNonceSignature(response.sign_nonce_a, request.nonce_a, calleeJwk)) {
      throw new Error('sign_nonce_a verification failed');
    }

    return buildConfirm(request, response, callerKeyPair, { identityPrivateKey });
  }
}

/**
 * 生成 confirm + 会话密钥（Caller 侧，无状态）
 */
function buildConfirm(request, response, callerKeyPair, { identityPrivateKey = null } = {}) {
  const calleeJwk = decodePublicKey(response.callee_pubkey);
  const shared = computeSharedSecret(callerKeyPair.privateKey, calleeJwk);
  const sessionKey = deriveSessionKey(shared, request.nonce_a, response.nonce_b);

  const callerPubkey = encodePublicKey(callerKeyPair.publicJwk);
  const calleePubkey = response.callee_pubkey;

  const confirm = {
    type: 'key_exchange_confirm',
    caller_id: request.caller_id,
    callee_id: request.callee_id,
    caller_pubkey: callerPubkey,
    nonce_a: request.nonce_a,
    nonce_b: response.nonce_b,
    sign_nonce_b: signNonce(response.nonce_b, callerKeyPair.privateKey),
    timestamp: cstNow()
  };

  // A-07：给了长期私钥就签 transcript；这是会话密钥与身份的唯一绑定
  if (identityPrivateKey) {
    confirm.transcript_sig = signTranscript(
      buildTranscript({
        callerId: request.caller_id, calleeId: request.callee_id,
        nonceA: request.nonce_a, nonceB: response.nonce_b,
        callerPubkey, calleePubkey,
      }),
      identityPrivateKey
    );
  }

  return { confirm, sessionKey };
}

/**
 * 处理 confirm，得到会话密钥（Callee 侧，无状态）
 */
function processConfirmV2(confirm, calleeKeyPair, {
  seenNonces = new Set(),
  callerIdentityPublicKey = null,
  calleeIdentityPublicKey = null,
  requireIdentityBinding = false,
} = {}) {
  if (!confirm || confirm.type !== 'key_exchange_confirm') {
    throw new Error('expected key_exchange_confirm');
  }
  if (seenNonces.has(confirm.nonce_b)) {
    throw new Error('nonce replay detected');
  }
  seenNonces.add(confirm.nonce_b);

  const callerJwk = decodePublicKey(confirm.caller_pubkey);

  if (!verifyNonceSignature(confirm.sign_nonce_b, confirm.nonce_b, callerJwk)) {
    throw new Error('sign_nonce_b verification failed');
  }

  // A-07：身份绑定。给了公钥就必须验过；requireIdentityBinding 时缺签名也拒。
  if (requireIdentityBinding || callerIdentityPublicKey) {
    if (!confirm.transcript_sig) {
      throw new Error('identity_binding_required: confirm 缺少 transcript_sig');
    }
    const ok = verifyTranscript(
      buildTranscript({
        callerId: confirm.caller_id, calleeId: confirm.callee_id,
        nonceA: confirm.nonce_a, nonceB: confirm.nonce_b,
        callerPubkey: confirm.caller_pubkey, calleePubkey: encodePublicKey(calleeKeyPair.publicJwk),
      }),
      confirm.transcript_sig,
      callerIdentityPublicKey
    );
    if (!ok) throw new Error('identity_binding_failed: transcript_sig 验不过（可能被中间人换过公钥或身份名）');
  }

  const shared = computeSharedSecret(calleeKeyPair.privateKey, callerJwk);
  return { sessionKey: deriveSessionKey(shared, confirm.nonce_a, confirm.nonce_b) };
}

// ══════════════════════════════════════════════════════════════════
// A-07：会话密钥的**身份绑定** —— 让 MITM 必须伪造长期私钥
// ══════════════════════════════════════════════════════════════════
//
// 旧实现在密钥交换里只签对方给的 nonce：
//   callee 签 nonce_a、caller 签 nonce_b，两端验签都能过。
// 中间人各跑一段 ECDH 也都能过 —— 因为签名只证明「这个临时钥见过那个 nonce」，
// 不证明「这个临时钥属于 caller_id / callee_id 这个身份」。
//
// 修法：用双方 **AID 长期私钥** 对整段 transcript 签名：
//   transcript = canonicalJSON({ caller_id, callee_id, nonce_a, nonce_b, caller_pubkey, callee_pubkey })
// 任何一方换掉 pubkey 或身份名，签名即验不过。长期私钥不在交换里传输，
// MITM 要过这一关只能拿到真身份的私钥。

/** 交易 transcript 的规范化编码（键排序、字段固定，缺一即报错） */
function buildTranscript({ callerId, calleeId, nonceA, nonceB, callerPubkey, calleePubkey } = {}) {
  const required = { callerId, calleeId, nonceA, nonceB, callerPubkey, calleePubkey };
  for (const [k, v] of Object.entries(required)) {
    if (!v) throw new Error(`buildTranscript: 缺少字段 ${k}`);
  }
  const obj = {
    callee_id: calleeId,
    callee_pubkey: calleePubkey,
    caller_id: callerId,
    caller_pubkey: callerPubkey,
    nonce_a: nonceA,
    nonce_b: nonceB,
  };
  const keys = Object.keys(obj).sort();
  return JSON.stringify(keys.map((k) => [k, obj[k]]));
}

/** 用长身私钥签 transcript（Ed25519） */
function signTranscript(transcript, identityPrivateKey) {
  if (!identityPrivateKey) throw new Error('signTranscript: identityPrivateKey 必填（身份绑定不可省略）');
  return crypto.sign(null, Buffer.from(transcript), identityPrivateKey).toString('base64');
}

/** 用对方 AID 公钥验 transcript 签名 */
function verifyTranscript(transcript, signature, identityPublicJwk) {
  if (!identityPublicJwk) return false;
  try {
    return crypto.verify(
      null,
      Buffer.from(transcript),
      crypto.createPublicKey({ key: identityPublicJwk, format: 'jwk' }),
      Buffer.from(String(signature), 'base64')
    );
  } catch (e) {
    return false;
  }
}

module.exports = {
  CURVE,
  HKDF_INFO,
  SESSION_KEY_LENGTH,
  generateEphemeralKeyPair,
  computeSharedSecret,
  deriveSessionKey,
  signNonce,
  verifyNonceSignature,
  encodePublicKey,
  decodePublicKey,
  SessionKeyNegotiator,
  buildConfirm,
  processConfirmV2,
  buildTranscript,
  signTranscript,
  verifyTranscript,
};
