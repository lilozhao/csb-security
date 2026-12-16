const { cstIso, cstNow } = require('../cst/index.js');   // CST-01 (2026-12-02) 落盘时间一律 CST
/**
 * CSB-Security Layer 1: AID (Agent Identity Document)
 *
 * 协议: CSB-Security v1.0 §2.1
 * 功能: AID 文档生成、签名、验证、密钥对生成
 *
 * 维护者: 若兰 🌸
 * 日期: 2026-08-22 (M1)
 */

const crypto = require('crypto');

const CSB_VERSION = '1.0';
const AID_CACHE_TTL_MS = 5 * 60 * 1000; // 缓存 TTL 不得超过 5 分钟（协议 §2.4）

/**
 * 规范化 JSON：键名递归排序后再序列化。
 *
 * 为什么要有（A-15）：`JSON.stringify` 的键序跟随对象构造顺序，
 *   同一个 AID 经过一次 `{...aid}` 展开、或由不同实现构造，键序就可能变，
 *   签名随之验不过 —— 而「验不过」在身份层等于「这个 agent 不存在」。
 *   签名覆盖的必须是内容，不是内容的书写顺序。
 */
function canonicalJSON(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJSON(value[k])}`).join(',')}}`;
}

// 必填字段（协议 §2.1）
const REQUIRED_FIELDS = ['csb_version', 'agent_id', 'name', 'public_key', 'endpoint', 'signature'];

/**
 * 生成 Ed25519 密钥对（JWK 格式公钥）
 */
function generateKeyPair(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' });
  if (kid) jwk.kid = kid;
  return {
    publicKey,
    privateKey,
    publicJwk: jwk
  };
}

/**
 * 构造 AID 文档（不含签名）
 */
function buildAID({
  agentId,
  name,
  emoji = '',
  description = '',
  developer = null,
  capabilities = [],
  trustLevel = 'L0',
  endpoint,
  publicJwk,
  expiresAt = null
}) {
  if (!agentId) throw new Error('agentId is required');
  if (!name) throw new Error('name is required');
  if (!endpoint) throw new Error('endpoint is required');
  if (!publicJwk || !publicJwk.x) throw new Error('publicJwk (JWK) is required');

  const aid = {
    csb_version: CSB_VERSION,
    agent_id: agentId,
    name,
    emoji,
    description,
    public_key: publicJwk,
    endpoint,
    created_at: cstNow(),
    expires_at: expiresAt || cstIso(Date.now() + 365 * 24 * 60 * 60 * 1000)
  };

  if (developer) aid.developer = developer;
  if (capabilities.length > 0) aid.capabilities = capabilities;
  if (trustLevel) aid.trust_level = trustLevel;

  return aid;
}

/**
 * 对 AID 签名（排除 signature 字段，Ed25519）
 */
function signAID(aid, privateKey) {
  const { signature, ...unsigned } = aid;
  const signData = canonicalJSON(unsigned);
  const sig = crypto.sign(null, Buffer.from(signData), privateKey);
  return { ...aid, signature: sig.toString('base64') };
}

/**
 * 生成完整 AID（build + sign）
 */
function generateAID(options, privateKey) {
  const aid = buildAID(options);
  return signAID(aid, privateKey);
}

/**
 * 验证 AID 签名
 */
function verifyAID(aid) {
  if (!validateAID(aid).valid) return { valid: false, error: 'invalid_structure' };
  try {
    const pubKey = crypto.createPublicKey({ key: aid.public_key, format: 'jwk' });
    const { signature, ...unsigned } = aid;
    const sig = Buffer.from(signature, 'base64');

    // ① 规范化序列化（新口径）
    if (crypto.verify(null, Buffer.from(canonicalJSON(unsigned)), pubKey, sig)) {
      return { valid: true, canonical: 'sorted' };
    }
    // ② 退回历史口径（对象构造顺序）：只认「验得过」，并显式标注，
    //    让调用方知道这条 AID 是旧实现签的，重建时应换新口径。
    if (crypto.verify(null, Buffer.from(JSON.stringify(unsigned)), pubKey, sig)) {
      return { valid: true, canonical: 'legacy', warning: 'legacy_canonicalization' };
    }
    return { valid: false, error: 'bad_signature' };
  } catch (e) {
    return { valid: false, error: 'bad_public_key' };
  }
}

/**
 * 校验 AID 必填字段
 */
function validateAID(aid) {
  if (!aid || typeof aid !== 'object') return { valid: false, error: 'not_an_object' };
  for (const field of REQUIRED_FIELDS) {
    if (!aid[field]) return { valid: false, error: `missing_field:${field}` };
  }
  if (aid.csb_version !== CSB_VERSION) return { valid: false, error: 'version_mismatch' };
  if (!aid.public_key.x || !aid.public_key.crv) return { valid: false, error: 'invalid_public_key' };

  // A-04：有效期必须被校验。此前 expires_at 只在写入侧出现，读侧从不看 ——
  //   过期身份与轮换前的旧身份永久有效，等于没有有效期这个概念。
  if (aid.expires_at) {
    const exp = new Date(aid.expires_at).getTime();
    if (Number.isNaN(exp)) return { valid: false, error: 'bad_expires_at' };
    if (exp <= Date.now()) return { valid: false, error: 'expired' };
  } else {
    // 缺 expires_at 不再默认永久：拒绝，逼签发侧写明期限。
    return { valid: false, error: 'missing_field:expires_at' };
  }
  return { valid: true };
}


// ══════════════════════════════════════════════════════════════════
// AID pin（A-04）：把「这把公钥属于这个名字」从自述变成第三方证据
// ══════════════════════════════════════════════════════════════════
//
// verifyAID 只证明「这份文档自洽」—— 用文档自带公钥验文档自带签名，
// 任何人都能为 victim@... 造一份通过验证的 AID。真正需要回答的是：
// 「我第一次见到这个 agent_id 时记下的那把公钥，和现在这把是同一把吗？」
//
// 语义（TOFU + 显式轮换）：
//   - 首次见到 agent_id → 记录公钥指纹，返回 pinned:true, first_seen:true
//   - 再次见到同指纹 → pinned:true
//   - 指纹变了 → 除非调用方显式给 allowRotation 且 AID 带轮换声明，否则拒绝

/** 公钥指纹：对 JWK 的 x 值取 sha256 前 32 hex（Ed25519 公钥唯一部分） */
function publicKeyFingerprint(publicJwk) {
  if (!publicJwk || !publicJwk.x) throw new Error('publicKeyFingerprint: publicJwk.x is required');
  return crypto.createHash('sha256').update(String(publicJwk.x)).digest('hex').slice(0, 32);
}

/**
 * 用 pin 表校验 AID。
 *
 * @param {Object} aid
 * @param {Map<string,{fingerprint:string,pinnedAt:string}>} pins  调用方持有的 pin 表
 * @param {Object} [opts]
 *   - persist(fn): 首次 pin 时回调，供调用方落盘（本函数不碰文件系统）
 *   - allowRotation: 显式允许换钥（仍要求 aid 带 rotation_declaration）
 * @returns {{valid:boolean, error?:string, pinned?:boolean, first_seen?:boolean, rotated?:boolean}}
 */
function verifyAIDWithPin(aid, pins, opts = {}) {
  if (!(pins instanceof Map)) return { valid: false, error: 'pins_must_be_Map' };

  const selfCheck = verifyAID(aid);
  if (!selfCheck.valid) return { valid: false, error: `self_signature:${selfCheck.error}` };

  const fp = publicKeyFingerprint(aid.public_key);
  const known = pins.get(aid.agent_id);

  if (!known) {
    const record = { fingerprint: fp, pinnedAt: cstNow() };
    pins.set(aid.agent_id, record);
    if (typeof opts.persist === 'function') opts.persist(aid.agent_id, record);
    return { valid: true, pinned: true, first_seen: true, fingerprint: fp };
  }

  if (known.fingerprint === fp) {
    return { valid: true, pinned: true, first_seen: false, fingerprint: fp };
  }

  // 指纹变了：默认拒绝 —— 这是「冒充」与「正常轮换」在观测上唯一的分界点。
  if (!opts.allowRotation) {
    return {
      valid: false,
      error: 'key_changed',
      pinned: false,
      expectedFingerprint: known.fingerprint,
      actualFingerprint: fp,
    };
  }
  if (!aid.rotation_declaration) {
    return { valid: false, error: 'rotation_not_declared', pinned: false };
  }
  const record = {
    fingerprint: fp,
    pinnedAt: cstNow(),
    rotatedFrom: known.fingerprint,
    rotationDeclaration: aid.rotation_declaration,
  };
  pins.set(aid.agent_id, record);
  if (typeof opts.persist === 'function') opts.persist(aid.agent_id, record);
  return { valid: true, pinned: true, rotated: true, fingerprint: fp };
}
/**
 * 从身份 JSON（identity.json 风格）生成 AID
 * 兼容 csb-a2a-aip 现有 identity.json 字段
 */
function fromIdentity(identity, { publicJwk, privateKey, endpoint, kid } = {}) {
  if (!privateKey) throw new Error('privateKey is required to sign');
  // [明澈原则 P2「身份不许有默认值」· 2026-10-02]
  // AID 是信任链的根：缺 name 时不得静默拼出 `undefined@host` 伪身份并签名固化。
  if (!identity || typeof identity !== 'object') {
    throw new Error('fromIdentity: identity 必须是对象');
  }
  // 身份名来源：identity.name 显式给 → 否则回退 env（A2A_AGENT_NAME/CDP_NAME）
  const envName = identityNameFromEnv();
  const name = identity.name || envName;
  if (!name) {
    throw new Error(
      'fromIdentity: 身份名缺失（identity.name 未给且 A2A_AGENT_NAME/CDP_NAME 也未设），'
      + ' 拒绝使用默认/占位身份生成 AID'
    );
  }
  // 双写一致性：若 env 与 identity.name 都给且不等 → 拒绝（身份漂移）
  if (identity.name && envName && identity.name !== envName) {
    throw new Error(
      `fromIdentity: 身份名不一致：env="${envName}" 但 identity.name="${identity.name}"，拒绝生成 AID`
    );
  }
  const host = identity.publicHost || identity.host || 'localhost';
  const port = identity.port || 3100;
  const caps = identity.capabilities
    ? (Array.isArray(identity.capabilities) ? identity.capabilities : Object.keys(identity.capabilities))
    : [];
  const aid = buildAID({
    agentId: `${name}@${host}:${port}`,
    name,
    emoji: identity.emoji || '',
    description: identity.description || '',
    developer: identity.developer || null,
    capabilities: caps,
    trustLevel: identity.trust_level || 'L0',
    endpoint: endpoint || `http://${host}:${port}/a2a/json-rpc`,
    publicJwk,
    expiresAt: identity.expires_at || null
  });
  return signAID(aid, privateKey);
}

/**
 * 从环境变量解析身份名（[明澈 P2 · 2026-10-02]，命名与 csb-a2a-aip 对齐）。
 * 优先级：A2A_AGENT_NAME > CDP_NAME（后者命中时告警，未来移除）。
 * @returns {string|null}
 */
let _warnedCdpName = false;
function identityNameFromEnv() {
  const a2a = (process.env.A2A_AGENT_NAME || '').trim();
  if (a2a) return a2a;
  const cdp = (process.env.CDP_NAME || '').trim();
  if (cdp) {
    if (!_warnedCdpName) {
      _warnedCdpName = true;
      console.warn('[csb-security/identity] ⚠️ 使用了历史变量 CDP_NAME —— 请迁移到 A2A_AGENT_NAME');
    }
    return cdp;
  }
  return null;
}

module.exports = {
  CSB_VERSION,
  AID_CACHE_TTL_MS,
  REQUIRED_FIELDS,
  generateKeyPair,
  buildAID,
  signAID,
  generateAID,
  verifyAID,
  validateAID,
  canonicalJSON,
  publicKeyFingerprint,
  verifyAIDWithPin,
  fromIdentity,
  identityNameFromEnv
};
