'use strict';
/**
 * test/parity/batch2-parity.js —— Batch 2 行为一致性对照（新旧实现）
 *
 * Batch 2 与 Batch 1 的区别：**改了 require 路径**，所以不能比字节，只能比行为。
 *
 * 三级判据（越靠后越硬）：
 *   ① 同输入同输出（剔除时间/随机量后逐字节比）
 *   ② 交叉验证：旧签的 → 新验；新签的 → 旧验（证明线格式兼容，不是各自自洽）
 *   ③ 错误路径一致：该拒的都得拒，且错误码相同
 *
 * 时间相关模块用 withFixedNow() 钉死 Date.now()，否则两条用例必然差几毫秒。
 */
const path = require('path');
const crypto = require('crypto');

const WS = path.join(__dirname, '..', '..', '..');
const OLD = (p) => path.join(WS, p);

// [12-08] 独立 clone 守卫：对照测试需要原仓库作比较对象，缺了就 exit 3（未运行 ≠ 通过）
const { guardSiblings } = require(path.join(__dirname, '..', 'lib', 'needs-siblings.js'));
guardSiblings(WS, ['csb-a2a-aip', 'csb-security', 'csb-memory'], 'Batch2 行为对照');
const NEW = (p) => path.join(WS, 'csb-core', p);

let pass = 0, fail = 0;
const failures = [];

function eq(label, a, b) {
  const sa = JSON.stringify(a); const sb = JSON.stringify(b);
  if (sa === sb) { pass++; return true; }
  fail++;
  failures.push(`${label}\n    old: ${String(sa).slice(0, 260)}\n    new: ${String(sb).slice(0, 260)}`);
  return false;
}

const FIXED_NOW = Date.parse('2026-12-07T08:00:00.000Z');
function withFixedNow(fn) {
  const real = Date.now;
  Date.now = () => FIXED_NOW;
  try { return fn(); } finally { Date.now = real; }
}

// 固定密钥：Ed25519（AID 签名）+ P-256（会话密钥）
const ed = crypto.generateKeyPairSync('ed25519');
const edJwk = ed.publicKey.export({ format: 'jwk' });
const ecA = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const ecB = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

const oldAid = require(OLD('csb-security/lib/identity/aid.js'));
const newAid = require(NEW('protocol/identity.js'));

console.log('🔬 Batch 2 行为一致性对照');
console.log('────────────────────────────────────────────');

/* ───────── 1. protocol/identity.js（AID） ───────── */
{
  eq('aid · canonicalJSON 键序', oldAid.canonicalJSON({ b: 1, a: { d: 2, c: [3, { f: 4, e: 5 }] } }),
                                newAid.canonicalJSON({ b: 1, a: { d: 2, c: [3, { f: 4, e: 5 }] } }));
  eq('aid · 常量', { v: oldAid.CSB_VERSION, t: oldAid.AID_CACHE_TTL_MS, r: oldAid.REQUIRED_FIELDS },
                   { v: newAid.CSB_VERSION, t: newAid.AID_CACHE_TTL_MS, r: newAid.REQUIRED_FIELDS });

  const opts = { agentId: 'aid:test', name: '若兰', endpoint: 'http://x:1', publicJwk: edJwk, capabilities: ['read'] };
  const a1 = withFixedNow(() => oldAid.buildAID(opts));
  const a2 = withFixedNow(() => newAid.buildAID(opts));
  eq('aid · buildAID 结构', a1, a2);

  // ② 交叉验证（最硬的一条）
  const signedOld = oldAid.signAID(a1, ed.privateKey);
  const signedNew = newAid.signAID(a2, ed.privateKey);
  eq('aid · 同输入签名逐字节相同', signedOld.signature, signedNew.signature);
  eq('aid · 旧签→新验', newAid.verifyAID(signedOld).valid, true);
  eq('aid · 新签→旧验', oldAid.verifyAID(signedNew).valid, true);
  eq('aid · 验签结果', oldAid.verifyAID(signedOld), newAid.verifyAID(signedNew));

  // ③ 错误路径
  const tampered = { ...signedOld, name: '改一下' };
  eq('aid · 篡改必须拒', { o: oldAid.verifyAID(tampered), n: newAid.verifyAID(tampered) }.o,
                         { o: oldAid.verifyAID(tampered), n: newAid.verifyAID(tampered) }.n);
  eq('aid · 篡改 error 码', oldAid.verifyAID(tampered).error, newAid.verifyAID(tampered).error);
  eq('aid · 缺字段必须拒', oldAid.verifyAID({}).error, newAid.verifyAID({}).error);
  eq('aid · validateAID', oldAid.validateAID(signedOld), newAid.validateAID(signedOld));
  eq('aid · validateAID 空', oldAid.validateAID(null), newAid.validateAID(null));

  eq('aid · publicKeyFingerprint', oldAid.publicKeyFingerprint(edJwk), newAid.publicKeyFingerprint(edJwk));

  const pins = { 'aid:test': oldAid.publicKeyFingerprint(edJwk) };
  eq('aid · verifyAIDWithPin 命中', oldAid.verifyAIDWithPin(signedOld, pins).valid,
                                    newAid.verifyAIDWithPin(signedOld, pins).valid);
  const badPins = { 'aid:test': 'wrong-fp' };
  eq('aid · verifyAIDWithPin 错 pin',
     { v: oldAid.verifyAIDWithPin(signedOld, badPins).valid, e: oldAid.verifyAIDWithPin(signedOld, badPins).error },
     { v: newAid.verifyAIDWithPin(signedOld, badPins).valid, e: newAid.verifyAIDWithPin(signedOld, badPins).error });

  eq('aid · fromIdentity', withFixedNow(() => oldAid.fromIdentity({ name: '若兰', endpoint: 'http://e:1', capabilities: ['a'] }, { publicJwk: edJwk, privateKey: ed.privateKey })),
                           withFixedNow(() => newAid.fromIdentity({ name: '若兰', endpoint: 'http://e:1', capabilities: ['a'] }, { publicJwk: edJwk, privateKey: ed.privateKey })));

  const savedEnv = process.env.A2A_AGENT_NAME;
  process.env.A2A_AGENT_NAME = '';
  eq('aid · identityNameFromEnv 空', oldAid.identityNameFromEnv(), newAid.identityNameFromEnv());
  process.env.A2A_AGENT_NAME = '若兰';
  eq('aid · identityNameFromEnv 有值', oldAid.identityNameFromEnv(), newAid.identityNameFromEnv());
  if (savedEnv === undefined) delete process.env.A2A_AGENT_NAME; else process.env.A2A_AGENT_NAME = savedEnv;

  eq('aid · generateKeyPair 结构', Object.keys(oldAid.generateKeyPair('k1')).sort(),
                                  Object.keys(newAid.generateKeyPair('k1')).sort());
}

/* ───────── 2. crypto/verify.js（原 verify-signature.js） ───────── */
{
  const oldV = require(OLD('csb-security/lib/verify/verify-signature.js'));
  const newV = require(NEW('crypto/verify.js'));

  eq('verify · canonicalize', oldV.canonicalize({ z: 1, a: [1, { y: 2, b: 3 }] }),
                              newV.canonicalize({ z: 1, a: [1, { y: 2, b: 3 }] }));

  const claim = {
    csb_version: '1.0', type: 'verification',
    subject_id: 'aid:t1', producer_id: 'aid:p1', validator_id: 'aid:v1',
    verdict: 'passed', ts: '2026-12-07T00:00:00.000+08:00',
  };
  eq('verify · sigHash', oldV.sigHash(claim), newV.sigHash(claim));

  const so = oldV.signVerification(claim, ed.privateKey);
  const sn = newV.signVerification(claim, ed.privateKey);
  eq('verify · 同输入同签名', so.signature, sn.signature);
  eq('verify · sig_hash 一致', so.sig_hash, sn.sig_hash);

  const validatorAid = { agent_id: 'aid:v1', public_key: edJwk };
  const vOld = oldV.verifyVerificationRecord(claim, so.signature, validatorAid);
  const vNew = newV.verifyVerificationRecord(claim, so.signature, validatorAid);
  eq('verify · 验签结果一致', vOld, vNew);
  eq('verify · 旧签→新验', newV.verifyVerificationRecord(claim, so.signature, validatorAid).valid, true);
  eq('verify · 新签→旧验', oldV.verifyVerificationRecord(claim, sn.signature, validatorAid).valid, true);

  const badClaim = { ...claim, verdict: 'failed' };
  eq('verify · 篡改必须拒', oldV.verifyVerificationRecord(badClaim, so.signature, validatorAid).error,
                             newV.verifyVerificationRecord(badClaim, so.signature, validatorAid).error);
  // 防自证：producer === validator 必须拒
  const selfClaim = { ...claim, validator_id: 'aid:p1' };
  eq('verify · 防自证', oldV.verifyVerificationRecord(selfClaim, so.signature, validatorAid).error,
                        newV.verifyVerificationRecord(selfClaim, so.signature, validatorAid).error);
}

/* ───────── 3. crypto/token-binding.js ───────── */
{
  const oldT = require(OLD('csb-security/lib/transport/token-binding.js'));
  const newT = require(NEW('crypto/token-binding.js'));
  const SECRET = Buffer.from('fixed-secret-for-parity-test');

  eq('binding · bindToken', oldT.bindToken({ callerId: 'a', userId: 'u', calleeId: 'b', scopes: ['write', 'read'], secret: SECRET }),
                            newT.bindToken({ callerId: 'a', userId: 'u', calleeId: 'b', scopes: ['write', 'read'], secret: SECRET }));
  // scopes 顺序不应影响结果（排序后参与计算）
  eq('binding · scopes 顺序无关',
     oldT.bindToken({ callerId: 'a', userId: 'u', calleeId: 'b', scopes: ['read', 'write'], secret: SECRET }),
     newT.bindToken({ callerId: 'a', userId: 'u', calleeId: 'b', scopes: ['write', 'read'], secret: SECRET }));

  const bt = newT.bindToken({ callerId: 'a', userId: 'u', calleeId: 'b', scopes: [], secret: SECRET });
  eq('binding · verify 命中', oldT.verifyBinding(bt, { callerId: 'a', userId: 'u', calleeId: 'b', scopes: [] }, SECRET),
                             newT.verifyBinding(bt, { callerId: 'a', userId: 'u', calleeId: 'b', scopes: [] }, SECRET));
  eq('binding · 无 secret 必须拒', oldT.verifyBinding(bt, { callerId: 'a', userId: 'u', calleeId: 'b' }, null),
                                  newT.verifyBinding(bt, { callerId: 'a', userId: 'u', calleeId: 'b' }, null));
  eq('binding · 错 secret 必须拒', oldT.verifyBinding(bt, { callerId: 'a', userId: 'u', calleeId: 'b', scopes: [] }, Buffer.from('other')).valid,
                                  newT.verifyBinding(bt, { callerId: 'a', userId: 'u', calleeId: 'b', scopes: [] }, Buffer.from('other')).valid);
  // created_at 走 cstNow()→Date.now()，两侧需钉同一时刻，否则偶发差 1ms 假红
  eq('binding · createBoundToken',
     withFixedNow(() => oldT.createBoundToken({ callerId: 'a', userId: 'u', calleeId: 'b', scopes: ['read'] }, Buffer.from('k'))),
     withFixedNow(() => newT.createBoundToken({ callerId: 'a', userId: 'u', calleeId: 'b', scopes: ['read'] }, Buffer.from('k'))));
}

/* ───────── 4. crypto/session-keys.js ───────── */
{
  const oldS = require(OLD('csb-security/lib/transport/session-keys.js'));
  const newS = require(NEW('crypto/session-keys.js'));

  eq('session · 常量', { c: oldS.CURVE, h: oldS.HKDF_INFO, l: oldS.SESSION_KEY_LENGTH },
                       { c: newS.CURVE, h: newS.HKDF_INFO, l: newS.SESSION_KEY_LENGTH });

  const jwkA = ecA.publicKey.export({ format: 'jwk' });
  const jwkB = ecB.publicKey.export({ format: 'jwk' });
  const so = oldS.computeSharedSecret(ecA.privateKey, jwkB);
  const sn = newS.computeSharedSecret(ecA.privateKey, jwkB);
  eq('session · 共享密钥', so.toString('hex'), sn.toString('hex'));

  const ko = oldS.deriveSessionKey(so, jwkA, jwkB);
  const kn = newS.deriveSessionKey(sn, jwkA, jwkB);
  eq('session · 派生会话密钥', Buffer.from(ko).toString('hex'), Buffer.from(kn).toString('hex'));

  eq('session · encodePublicKey', oldS.encodePublicKey(jwkA), newS.encodePublicKey(jwkA));
  eq('session · decode 往返', oldS.decodePublicKey(newS.encodePublicKey(jwkA)).x, newS.decodePublicKey(newS.encodePublicKey(jwkA)).x);

  const NONCE = 'fixed-nonce-12345';
  const sigO = oldS.signNonce(NONCE, ecA.privateKey);
  const sigN = newS.signNonce(NONCE, ecA.privateKey);
  // ECDSA 签名带随机 k，**同一输入每次签名都不同** → 不能比字节，只能交叉验签
  eq('session · signNonce 编码格式', /^[A-Za-z0-9+/]+=*$/.test(sigN), /^[A-Za-z0-9+/]+=*$/.test(sigO));
  eq('session · signNonce 长度量级', Math.abs(sigO.length - sigN.length) <= 4, true);
  // 注意参数顺序：verifyNonceSignature(signature, nonce, publicKey)
  eq('session · 旧签→新验', newS.verifyNonceSignature(sigO, NONCE, jwkA), true);
  eq('session · 新签→旧验', oldS.verifyNonceSignature(sigN, NONCE, jwkA), true);
  eq('session · 错 nonce 必须拒', newS.verifyNonceSignature(sigO, 'other', jwkA), false);
  eq('session · 错钥必须拒', newS.verifyNonceSignature(sigO, NONCE, jwkB), false);

  const TX = {
    callerId: 'aid:c', calleeId: 'aid:e', nonceA: 'n-a', nonceB: 'n-b',
    callerPubkey: jwkA, calleePubkey: jwkB,
  };
  eq('session · buildTranscript', oldS.buildTranscript(TX), newS.buildTranscript(TX));
  const tx = newS.buildTranscript(TX);
  const tsO = oldS.signTranscript(tx, ed.privateKey);
  const tsN = newS.signTranscript(tx, ed.privateKey);
  // Ed25519 是确定性签名 → 同输入同输出，可以字节比
  eq('session · signTranscript', tsO, tsN);
  // 交叉验签（身份绑定）
  eq('session · transcript 旧签→新验', newS.verifyTranscript(tx, tsO, edJwk), true);
  eq('session · transcript 新签→旧验', oldS.verifyTranscript(tx, tsN, edJwk), true);
  // 换身份名 → 验不过（A-07 的核心断言）
  const txBad = newS.buildTranscript({ ...TX, calleeId: 'aid:evil' });
  eq('session · transcript 换身份必须拒', newS.verifyTranscript(txBad, tsN, edJwk), false);
}

/* ───────── 6. crypto/validator-reputation.js ───────── */
{
  const oldR = require(OLD('csb-security/lib/verify/validator-reputation.js'));
  const newR = require(NEW('crypto/validator-reputation.js'));
  eq('validatorRep · 常量', {
      s: oldR.FAULT_WEIGHT_STEP, f: oldR.FREEZE_STRIKES, m: oldR.FREEZE_MS,
      rl: oldR.RECOVER_LINEAR_MS, rc: oldR.RECOVER_CLEAN_MS, w: oldR.FREEZE_WEIGHT,
    }, {
      s: newR.FAULT_WEIGHT_STEP, f: newR.FREEZE_STRIKES, m: newR.FREEZE_MS,
      rl: newR.RECOVER_LINEAR_MS, rc: newR.RECOVER_CLEAN_MS, w: newR.FREEZE_WEIGHT,
    });
  const run = (M) => {
    const v = new M.ValidatorReputation({ nowFn: () => FIXED_NOW });
    const out = { k: Object.keys(v).sort() };
    out.s0 = v.status('aid:v1');
    out.c0 = v.canSign('aid:v1');
    // 双证强制：缺 logRef/reviewRef 必须拒（明德条款）—— 这是行为，要一起比
    try { v.recordFault('aid:v1', { note: 'no-evidence' }); out.noEvidence = 'NO_THROW'; }
    catch (e) { out.noEvidence = e.message; }
    v.recordFault('aid:v1', { logRef: 'seq:1', reviewRef: 'review:1', note: 'parity' });
    out.s1 = v.status('aid:v1');
    out.c1 = v.canSign('aid:v1');
    out.export = v.exportAll();
    return out;
  };
  eq('validatorRep · 状态机', run(oldR), run(newR));
}

/* ───────── 7. criteria/trust-level.js ───────── */
{
  const oldT = require(OLD('csb-security/lib/authz/trust-level.js'));
  const newT = require(NEW('criteria/trust-level.js'));
  eq('trustLevel · 常量', { l: oldT.TRUST_LEVELS, o: oldT.LEVEL_ORDER }, { l: newT.TRUST_LEVELS, o: newT.LEVEL_ORDER });
  const run = (M) => {
    // 必须钉死 Date.now：trust-level 用日期填 since，两次运行差几毫秒就会假红
    return withFixedNow(() => {
      const m = new M.TrustLevelManager();
      const out = { k: Object.keys(m).sort(), l0: m.getTrustLevel('aid:v1') };
      m.setTrustLevel('aid:v1', 'L1', 'parity');
      out.l1 = m.getTrustLevel('aid:v1');
      out.perm = m.hasPermission('L1', 'read');
      out.stats = m.getStats();
      return out;
    });
  };
  eq('trustLevel · 管理器', run(oldT), run(newT));
  // 同目录依赖：trust-level 依赖 reputation，必须仍解析到 core 内那一份
  eq('trustLevel · 依赖的 ReputationStore 与 core 同一实例',
     newT.ReputationStore === require(NEW('criteria/reputation.js')).ReputationStore, true);
}

/* ───────── 5. crypto/key-rotation.js（异步，放最后）───────── */
const asyncSection = (async () => {
  const oldK = require(OLD('csb-security/lib/identity/key-rotation.js'));
  const newK = require(NEW('crypto/key-rotation.js'));
  const mk = (M) => new M.KeyRotationManager({ aidFetcher: async (id) => ({ agent_id: id, name: 'test' }) });

  const ko = mk(oldK); const kn = mk(newK);
  eq('keyRotation · getAID 首次', await ko.getAID('aid:x'), await kn.getAID('aid:x'));
  eq('keyRotation · 缓存命中（取同一对象）',
     (await ko.getAID('aid:x')) === (await ko.getAID('aid:x')),
     (await kn.getAID('aid:x')) === (await kn.getAID('aid:x')));
  eq('keyRotation · invalidate 后仍可取', (ko.invalidate('aid:x'), (await ko.getAID('aid:x')).agent_id),
                                         (kn.invalidate('aid:x'), (await kn.getAID('aid:x')).agent_id));

  // 强制重新获取 1 分钟内只许一次 → 第二次必须限流
  const limitCase = async (m) => {
    await m.getAID('aid:y', { force: true });
    try { await m.getAID('aid:y', { force: true }); return 'NO_THROW'; }
    catch (e) { return e.code || e.message; }
  };
  eq('keyRotation · 1/min 限流', await limitCase(ko), await limitCase(kn));
  eq('keyRotation · stats 结构', Object.keys(ko.stats()).sort(), Object.keys(kn.stats()).sort());
})();

asyncSection.then(() => {
  console.log('────────────────────────────────────────────');
  if (fail === 0) {
    console.log(`✅ PASS · ${pass}/${pass + fail} 项一致（含交叉验签）`);
    process.exit(0);
  }
  console.log(`❌ FAIL · ${fail} 项不一致`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}).catch((e) => {
  console.log(`❌ 异步区块异常: ${e.message}`);
  process.exit(1);
});
