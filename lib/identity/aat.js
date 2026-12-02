/**
 * CSB-Security Layer 1: AAT (Agent Attestation Token)
 *
 * 协议: CSB-Security v1.0 §2.2
 * 功能: AAT 签发、验证（JWT 格式 + EdDSA 签名）
 *
 * 验证规则（协议 §2.2 必填声明）：
 *  - iss 必须与 AID 文档 agent_id 一致
 *  - aud 必须匹配响应方身份
 *  - iat 与当前时间偏差 ≤ 5 分钟
 *  - exp 必须存在且 > iat
 *  - jti 唯一标识，防重放（验证方维护已见 jti 缓存）
 *
 * 维护者: 若兰 🌸
 * 日期: 2026-08-22 (M1)
 */

const crypto = require('crypto');

const DEFAULT_TTL = 300; // 5 分钟
const MAX_TIME_DRIFT = 300; // iat 偏差 ≤ 5 分钟（秒）

/**
 * 令牌有效期上限（秒）。
 *
 * 为什么要有：知薇 2026-11-29 报告 A-03 实测「签发 10 年有效期的 AAT 仍通过校验」。
 *   TTL 由调用方随意给、且无上限时，一枚泄露的令牌等于永久凭据 —— 轮换、撤销、
 *   jti 缓存都失去意义。默认 3600s，需要更长请显式改这里（改代码=可审计的动作，
 *   而不是运行时传个数字就绕过去）。
 */
const MAX_TTL = 3600;

/**
 * 签发 AAT，返回 JWT 字符串
 */
function createAAT({ privateKey, issuer, audience, capabilities = [], ttl = DEFAULT_TTL, kid = null, nonce = null }) {
  if (!privateKey) throw new Error('privateKey is required');
  if (!issuer) throw new Error('issuer is required');
  if (!audience) throw new Error('audience is required');

  // A-03：受众必须锚定到具体实例。'*' 让一枚令牌可用于任意收件方，受众隔离直接失效。
  if (audience === '*') {
    throw new Error('audience 不允许为 "*"（受众必须锚定到具体实例；广域投递请用 aud_scope 字段）');
  }

  // A-03：TTL 上限。负数/非数字同样拒绝，避免 NaN 被写进 exp。
  if (typeof ttl !== 'number' || !Number.isFinite(ttl) || ttl <= 0) {
    throw new Error(`ttl 必须是正数（收到 ${ttl}）`);
  }
  if (ttl > MAX_TTL) {
    throw new Error(`ttl 超过上限 ${MAX_TTL}s（收到 ${ttl}s）`);
  }

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'EdDSA', typ: 'JWT' };
  if (kid) header.kid = kid;

  const payload = {
    iss: issuer,
    sub: issuer,
    aud: audience,
    iat: now,
    exp: now + ttl,
    jti: `aat-${now}-${crypto.randomBytes(8).toString('hex')}`,
    capabilities
  };
  if (nonce) payload.nonce = nonce;

  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;
  const signature = crypto.sign(null, Buffer.from(signingInput), privateKey);

  return `${signingInput}.${signature.toString('base64url')}`;
}

/**
 * 验证 AAT
 *
 * @param {string} token JWT 字符串
 * @param {Object} options
 *   - publicKey: JWK 格式公钥（来自 AID）
 *   - expectedAudience: 期望受众（响应方 Agent ID）
 *   - jtiCache: Set，已见 jti（防重放），可选
 *   - now: 当前时间戳（毫秒），可选
 * @returns {{valid: boolean, error?: string, payload?: object}}
 */
function verifyAAT(token, {
  publicKey,
  expectedAudience,
  expectedIssuer = null,
  jtiCache = null,
  now = Date.now(),
  maxTtl = MAX_TTL,
} = {}) {
  if (!token || typeof token !== 'string') return { valid: false, error: 'missing_token' };
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, error: 'malformed' };

  const [headerB64, payloadB64, signatureB64] = parts;
  const signingInput = `${headerB64}.${payloadB64}`;

  // 1. 签名验证
  try {
    const pub = crypto.createPublicKey({ key: publicKey, format: 'jwk' });
    const ok = crypto.verify(null, Buffer.from(signingInput), pub, Buffer.from(signatureB64, 'base64url'));
    if (!ok) return { valid: false, error: 'bad_signature' };
  } catch (e) {
    return { valid: false, error: 'bad_public_key' };
  }

  // 2. 解析 payload
  let payload;
  try {
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch (e) {
    return { valid: false, error: 'malformed_payload' };
  }

  const nowSec = Math.floor(now / 1000);

  // 3. exp 必须存在且 > iat
  if (!payload.exp) return { valid: false, error: 'missing_exp' };
  if (payload.exp <= payload.iat) return { valid: false, error: 'invalid_exp' };
  if (payload.exp < nowSec) return { valid: false, error: 'expired' };

  // 3b. 有效期上限（A-03）：签发侧已经卡住，校验侧同样卡 ——
  //     否则别人用自己的实现签一枚 10 年的令牌，这里照样放行。
  if (Number.isFinite(maxTtl) && maxTtl > 0) {
    const span = payload.exp - payload.iat;
    if (!Number.isFinite(span) || span > maxTtl) {
      return { valid: false, error: 'ttl_too_long' };
    }
  }

  // 4. iat 偏差 ≤ 5 分钟
  if (Math.abs(payload.iat - nowSec) > MAX_TIME_DRIFT) return { valid: false, error: 'time_drift' };

  // 5. aud 必须精确匹配（A-03）：删掉 '*' 通配放行。
  if (payload.aud === '*') return { valid: false, error: 'audience_wildcard_forbidden' };
  if (!expectedAudience) return { valid: false, error: 'missing_expected_audience' };
  if (payload.aud !== expectedAudience) {
    return { valid: false, error: 'audience_mismatch' };
  }

  // 6. iss 绑定（A-02/A-03）：令牌必须由「声称的呼叫方」签发。
  //    调用方给了 expectedIssuer 就必须相符；这是「这枚令牌是谁签的」唯一的落地检查。
  if (expectedIssuer && payload.iss !== expectedIssuer) {
    return { valid: false, error: 'issuer_mismatch' };
  }

  // 7. jti 防重放
  if (jtiCache) {
    if (!payload.jti) return { valid: false, error: 'missing_jti' };
    if (jtiCache.has(payload.jti)) return { valid: false, error: 'replay_detected' };
    jtiCache.add(payload.jti);
  }

  return { valid: true, payload };
}

/**
 * 从 AID 文档中提取公钥并验证 AAT
 */
function verifyAATWithAID(token, aid, options = {}) {
  const structure = validateAIDShape(aid);
  if (!structure.valid) return { valid: false, error: structure.error };
  return verifyAAT(token, { ...options, publicKey: aid.public_key });
}

function validateAIDShape(aid) {
  if (!aid || !aid.public_key || !aid.public_key.x) return { valid: false, error: 'missing_public_key' };
  return { valid: true };
}

function base64url(str) {
  return Buffer.from(str).toString('base64url');
}

module.exports = {
  DEFAULT_TTL,
  MAX_TTL,
  MAX_TIME_DRIFT,
  createAAT,
  verifyAAT,
  verifyAATWithAID
};
