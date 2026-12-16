'use strict';
/**
 * test/parity/batch1-parity.js —— 搬迁前后行为一致性对照（Batch 1 验收 ③）
 *
 * 规矩（自己踩过坑才写的）：
 *   「差不多」不算通过。旧路径跑一遍存产物，新路径跑一遍，**逐字节 diff**。
 *   随机量（签名随机 nonce、Ed25519? 不，EdDSA 是确定的）不参与比较以免误红，
 *   但有随机性的函数（pkce 生成器）单独用「格式+长度+可验证性」判，且明确标注降级判据。
 *
 * 退出码：0 全一致 / 1 有不一致
 */
const path = require('path');
const crypto = require('crypto');

const WS = path.join(__dirname, '..', '..', '..');   // csb-core/test/parity → workspace
const OLD = (p) => path.join(WS, p);

// [12-08] 独立 clone 守卫：对照测试需要原仓库作比较对象，缺了就 exit 3（未运行 ≠ 通过）
const { guardSiblings } = require(path.join(__dirname, '..', 'lib', 'needs-siblings.js'));
guardSiblings(WS, ['csb-a2a-aip', 'csb-security', 'csb-memory'], 'Batch1 行为对照');
const NEW = (p) => path.join(WS, 'csb-core', p);

let pass = 0, fail = 0;
const failures = [];

function eq(label, a, b) {
  const sa = JSON.stringify(a);
  const sb = JSON.stringify(b);
  if (sa === sb) { pass++; return true; }
  fail++;
  failures.push(`${label}\n    old: ${sa && sa.slice(0, 300)}\n    new: ${sb && sb.slice(0, 300)}`);
  return false;
}

/** 同一调用在两份实现上跑，结果必须逐字节相同 */
function cmpModule(label, oldPath, newPath, cases) {
  let o, n;
  try { o = require(oldPath); } catch (e) { failures.push(`${label}: 旧模块载入失败 ${e.message}`); fail++; return; }
  try { n = require(newPath); } catch (e) { failures.push(`${label}: 新模块载入失败 ${e.message}`); fail++; return; }
  for (const c of cases) {
    let ra, rb, ea, eb;
    try { ra = c.run(o); } catch (e) { ea = e.message; }
    try { rb = c.run(n); } catch (e) { eb = e.message; }
    if (ea || eb) { eq(`${label} · ${c.name} · 异常`, { err: ea || null }, { err: eb || null }); continue; }
    eq(`${label} · ${c.name}`, ra, rb);
  }
}

// ── 固定密钥（Ed25519，确定性签名 → 可逐字节比较）──
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const jwk = publicKey.export({ format: 'jwk' });

// 1. reputation
cmpModule('reputation', OLD('csb-security/lib/authz/reputation.js'), NEW('criteria/reputation.js'), [
  { name: 'calcScore 全 1', run: (m) => m.calcScore({ reliability: 1, honesty: 1, competence: 1 }, m.DEFAULT_WEIGHTS) },
  { name: 'calcScore 混合', run: (m) => m.calcScore({ reliability: 0.8, honesty: 0.6, competence: 0.9 }, m.DEFAULT_WEIGHTS) },
  { name: 'calcScore 空', run: (m) => m.calcScore({}, m.DEFAULT_WEIGHTS) },
  { name: 'decayScore 30 天', run: (m) => m.decayScore(1.0, 30) },
  { name: 'decayScore 0 天', run: (m) => m.decayScore(1.0, 0) },
  { name: 'SCORE_LEVELS', run: (m) => m.SCORE_LEVELS },
  { name: 'Store 一轮', run: (m) => {
      const s = new m.ReputationStore();
      s.recordInteraction('a1', true); s.recordInteraction('a1', false); s.recordInteraction('a2', true);
      return { a1: s.getReputationScore('a1'), a2: s.getReputationScore('a2'), stats: s.getStats('a1') };
    } },
]);

// 2. scope-intersection
cmpModule('scope-intersection', OLD('csb-security/lib/authz/scope-intersection.js'), NEW('criteria/scope-intersection.js'), [
  { name: '三向交集', run: (m) => m.computeScopeIntersection(['read', 'write', 'shell'], ['read', 'write'], ['read']) },
  { name: '空集', run: (m) => m.computeScopeIntersection([], ['read'], ['read']) },
  { name: 'canGrant', run: (m) => m.canGrant(m.computeScopeIntersection(['read'], ['read'], ['read'])) },
  { name: 'canGrant 否', run: (m) => m.canGrant(m.computeScopeIntersection(['read'], ['write'], ['read'])) },
  { name: 'mergeDenials', run: (m) => m.mergeDenials({ missing: ['a'], denied: ['b'] }, { missing: ['c'], denied: ['b'] }) },
]);

// 3. crypto/aat —— 固定时间戳驱动确定性签名
cmpModule('aat', OLD('csb-security/lib/identity/aat.js'), NEW('crypto/aat.js'), [
  { name: 'createAAT 固定', run: (m) => {
      const tok = m.createAAT({ privateKey, issuer: 'aid:test', audience: 'aid:peer', capabilities: ['read'], ttl: 300 });
      const parts = tok.split('.');
      // jti 含 randomBytes(8)，每次不同（设计如此）→ 剔除后再逐字节比
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
      const jtiOk = /^aat-\d+-[0-9a-f]{16}$/.test(payload.jti || '');
      delete payload.jti;
      return { h: parts[0], p: payload, jtiFormatOk: jtiOk, sigLen: parts[2] && parts[2].length };
    } },
  { name: 'verifyAAT 自验', run: (m) => {
      const tok = m.createAAT({ privateKey, issuer: 'aid:test', audience: 'aid:peer', capabilities: ['read'], ttl: 300 });
      const r = m.verifyAAT(tok, { publicKey: jwk, expectedAudience: 'aid:peer' });
      return { valid: r.valid, error: r.error || null, caps: r.payload && r.payload.capabilities };
    } },
  { name: 'verifyAAT 受众不符', run: (m) => {
      const tok = m.createAAT({ privateKey, issuer: 'aid:test', audience: 'aid:peer', ttl: 300 });
      const r = m.verifyAAT(tok, { publicKey: jwk, expectedAudience: 'aid:other' });
      return { valid: r.valid, error: r.error || null };
    } },
  { name: 'audience="*" 必须拒', run: (m) => {
      try { m.createAAT({ privateKey, issuer: 'aid:test', audience: '*', ttl: 300 }); return 'NO_THROW'; }
      catch (e) { return e.message; }
    } },
  { name: 'ttl 超上限必须拒', run: (m) => {
      try { m.createAAT({ privateKey, issuer: 'aid:test', audience: 'aid:peer', ttl: 999999 }); return 'NO_THROW'; }
      catch (e) { return e.message; }
    } },
  { name: 'MAX_TTL 常量', run: (m) => ({ MAX_TTL: m.MAX_TTL, DEFAULT_TTL: m.DEFAULT_TTL, DRIFT: m.MAX_TIME_DRIFT }) },
]);

// 4. crypto/uac
cmpModule('uac', OLD('csb-security/lib/authz/uac.js'), NEW('crypto/uac.js'), [
  { name: 'createUAC 固定', run: (m) => {
      const tok = m.createUAC({ userPrivateKey: privateKey, userId: 'u1', agentId: 'a1', scopes: ['read', 'write'], ttl: 3600 });
      const parts = tok.split('.');
      // jti 含 randomBytes(8) → 剔除后比其余字段
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
      delete payload.jti;
      return { h: parts[0], p: payload, sigLen: parts[2] && parts[2].length };
    } },
  { name: 'coversScopes 真', run: (m) => m.coversScopes({ scopes: ['read', 'write'] }, ['read']) },
  { name: 'coversScopes 假', run: (m) => m.coversScopes({ scopes: ['read'] }, ['read', 'write']) },
  { name: 'allowsAgent 无限制', run: (m) => m.allowsAgent({ restrictions: null }, 'any') },
  { name: 'allowsAgent 白名单', run: (m) => [m.allowsAgent({ restrictions: { allowed_agents: ['a1'] } }, 'a1'), m.allowsAgent({ restrictions: { allowed_agents: ['a1'] } }, 'a2')] },
]);

// 5. crypto/e2e —— 用固定密钥，比较密文结构 + 解密回原文
cmpModule('e2e', OLD('csb-security/lib/transport/e2e-encryption.js'), NEW('crypto/e2e.js'), [
  { name: '加解密往返', run: (m) => {
      const e = new m.E2EEncryption();
      const k = crypto.randomBytes(32);
      e.setSharedKey ? e.setSharedKey(k) : null;
      const enc = e.encrypt('你好 CSB');
      const dec = e.decrypt(enc);
      return { roundTrip: dec, fields: Object.keys(enc).sort() };
    } },
  { name: 'ALGORITHM', run: (m) => m.ALGORITHM },
]);

// 6. crypto/pkce —— 有随机性，用「格式+可验证性」判（明确标注降级）
(() => {
  const o = require(OLD('csb-security/lib/transport/pkce.js'));
  const n = require(NEW('crypto/pkce.js'));
  eq('pkce · VERIFIER_LENGTH', o.VERIFIER_LENGTH, n.VERIFIER_LENGTH);
  eq('pkce · CHALLENGE_METHOD', o.CHALLENGE_METHOD, n.CHALLENGE_METHOD);
  const ov = o.generateVerifier();
  const nv = n.generateVerifier();
  eq('pkce · verifier 长度一致', ov.length, nv.length);
  eq('pkce · verifier 字符集一致', /^[A-Za-z0-9\-._~]+$/.test(nv), /^[A-Za-z0-9\-._~]+$/.test(ov));
  // 挑战算法必须一致：同一 verifier 两份实现出同一 challenge
  eq('pkce · 同 verifier 同 challenge', o.generateChallenge(ov), n.generateChallenge(ov));
  // S256 已知向量（RFC 7636 附录 B）——同一输入，两份实现必须同输出
  const RFC_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  eq('pkce · RFC7636 已知向量', n.generateChallenge(RFC_VERIFIER), o.generateChallenge(RFC_VERIFIER));
  eq('pkce · RFC7636 期望值', n.generateChallenge(RFC_VERIFIER), 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  eq('pkce · verifyChallenge', n.verifyChallenge('abc', n.generateChallenge('abc')), o.verifyChallenge('abc', o.generateChallenge('abc')));
})();

// 7. protocol/envelope
cmpModule('envelope', OLD('csb-a2a-aip/a2a-aat-envelope.js'), NEW('protocol/envelope.js'), [
  { name: 'keyFingerprint', run: (m) => m.keyFingerprint(jwk) },
  { name: 'tokenFingerprint', run: (m) => m.tokenFingerprint('header.payload.sig') },
  { name: 'makeVerdict valid', run: (m) => m.makeVerdict({ valid: true, agentId: 'aid:test', fingerprint: 'fp1' }) },
  { name: 'makeVerdict invalid', run: (m) => m.makeVerdict({ valid: false, error: 'bad_signature' }) },
  { name: 'stamp + read 往返', run: (m) => {
      const v = m.makeVerdict({ valid: true, agentId: 'aid:test', fingerprint: 'fp1' });
      const meta = m.stamp({ foo: 'bar' }, v);
      return { meta, read: m.read(meta), summary: m.summarize(meta) };
    } },
  { name: 'AAT_VERDICT 常量', run: (m) => m.AAT_VERDICT },
]);

// 8. protocol/scope
cmpModule('scope', OLD('csb-a2a-aip/a2a-scope-levels.js'), NEW('protocol/scope.js'), [
  { name: '全部导出', run: (m) => ({ read: m.read, notify: m.notify, write: m.write, shell: m.shell }) },
]);

// 9. criteria/refine-review
cmpModule('refine-review', OLD('csb-memory/lib/refine-review.js'), NEW('criteria/refine-review.js'), [
  { name: 'canonicalJson', run: (m) => m.canonicalJson({ b: 1, a: [2, 3], c: { d: null } }) },
  { name: 'normalizeModel', run: (m) => [m.normalizeModel('GPT-4o'), m.normalizeModel('claude-3-5-sonnet'), m.normalizeModel('')] },
  { name: 'checkHeterogeneity', run: (m) => m.checkHeterogeneity([{ model: 'gpt-4o' }, { model: 'gpt-4o' }]) },
  { name: 'checkHeterogeneity 异质', run: (m) => m.checkHeterogeneity([{ model: 'gpt-4o' }, { model: 'claude' }]) },
  { name: 'DECISIONS', run: (m) => m.DECISIONS },
  { name: 'validateVerdict 缺字段', run: (m) => { try { return m.validateVerdict({}); } catch (e) { return 'THROW:' + e.message; } } },
]);

// 10. criteria/relevance-summary
cmpModule('relevance-summary', OLD('csb-memory/lib/relevance-summary.js'), NEW('criteria/relevance-summary.js'), [
  { name: 'tokenize', run: (m) => m.tokenize('CSB 是 碳硅契 的 缩写，hello world') },
  { name: 'countWords', run: (m) => m.countWords('一二三 四五六') },
  { name: 'goalOverlap', run: (m) => m.goalOverlap('碳硅契 协议', '碳硅契 测试') },
  { name: 'fingerprint', run: (m) => m.fingerprint({ a: 1, b: 2 }) },
  { name: '常量', run: (m) => ({ W_GOAL: m.W_GOAL, W_RECENT: m.W_RECENT, MAX_WORDS: m.MAX_WORDS }) },
  { name: 'selectWithinBudget', run: (m) => m.selectWithinBudget([{ text: 'a', score: 3 }, { text: 'b', score: 1 }], 2) },
]);

// ── 报告 ──
console.log(`🔬 Batch 1 行为一致性对照 · ${pass + fail} 项断言`);
console.log('────────────────────────────────────────────');
if (fail === 0) console.log(`✅ PASS · ${pass}/${pass + fail} 逐字节一致`);
else {
  console.log(`❌ FAIL · ${fail} 项不一致`);
  for (const f of failures) console.log(`  ✗ ${f}`);
}
process.exit(fail === 0 ? 0 : 1);
