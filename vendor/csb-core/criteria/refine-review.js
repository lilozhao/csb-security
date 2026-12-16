'use strict';
/**
 * lib/refine-review.js — W2 异构评审闸门（判定逻辑，纯函数）
 *
 * 设计冻结：docs/csb-refine-w1-schema-freeze.md（D3/D4）
 *   D3：W2 默认 shadow（只记不拦），两周后转 enforce
 *   D4：「异构」最低标准 = **不同模型权重**；报告须带 provider 返回的 model id、
 *       宿主标识、评审者签名 —— 否则技术上无法证明
 *
 * 三条规则（来自提案 W2，接 R1/R4）：
 *   R1 信息剥夺：评审者先看证据原件，后看提案者自评；自评只能当「待核对主张」
 *   R4 先自证伪：给 shouldRefine=true 前必须回答「如果这条不该沉淀，最可能的形态是什么」
 *   异构：同模型自评不算数
 *
 * 出口语义：pass / reject / unverified / invalid
 *   unverified 不得累计成通过（调用方必须显式处理，不许兜底成 pass）
 *
 * [2026-12-02 若兰] 本文件只做判定，不落盘。落盘由 refine.js 决定。
 */

const crypto = require('crypto');

const DECISIONS = ['pass', 'reject', 'unverified', 'invalid'];

/** 递归键排序 + 无空格的规范 JSON（签名与摘要共用，保证两端一致） */
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function sha256(s) {
  return crypto.createHash('sha256').update(String(s)).digest('hex');
}

function proposalDigest(proposal) {
  return sha256(canonicalJson(proposal));
}

/** 模型标识归一：去空格、去 provider 前缀大小写差异、去版本后缀噪声？不做模糊匹配 */
function normalizeModel(m) {
  return String(m || '').trim().toLowerCase();
}

/**
 * 异构判据（D4）：
 *   ① 模型标识必须不同（不同权重）
 *   ② providerModelId 必须存在（provider 返回的 id，不是自报）
 *   ③ 宿主标识必须存在
 *   ④ 签名必须能验（评别人的前提是能证明是谁评的）
 * 同权重不同实例 = 隔离，不是异构 → 不通过。
 */
function checkHeterogeneity(verifier, proposer) {
  const errors = [];
  if (!proposer || !proposer.model) {
    errors.push({ code: 'E_NO_PROPOSER_MODEL', message: '提案未声明 proposer.model，无法判定异构（禁止默认值）' });
  }
  if (!verifier || typeof verifier !== 'object') {
    errors.push({ code: 'E_NO_VERIFIER', message: '缺少 verifier 对象' });
    return errors;
  }
  if (!verifier.model) errors.push({ code: 'E_NO_VERIFIER_MODEL', message: 'verifier.model 必填' });
  if (!verifier.providerModelId) {
    errors.push({ code: 'E_NO_PROVIDER_MODEL_ID', message: 'verifier.providerModelId 必填（须为 provider 返回的 id，自报不算）' });
  }
  if (!verifier.host) errors.push({ code: 'E_NO_VERIFIER_HOST', message: 'verifier.host 必填（宿主标识）' });
  if (!verifier.publicKey) errors.push({ code: 'E_NO_VERIFIER_KEY', message: 'verifier.publicKey 必填（Ed25519 PEM）' });
  if (!verifier.signature) errors.push({ code: 'E_NO_VERIFIER_SIGNATURE', message: 'verifier.signature 必填' });

  if (proposer && proposer.model && verifier.model &&
      normalizeModel(proposer.model) === normalizeModel(verifier.model)) {
    errors.push({
      code: 'E_SAME_MODEL',
      message: `同模型自评不算数（proposer=${proposer.model} verifier=${verifier.model}）；同权重不同实例只是隔离，不是异构`,
    });
  }
  return errors;
}

/** 签名载荷：只覆盖判定结论本身，不覆盖 verifier 字段（否则自我指涉） */
function signaturePayload(verdict) {
  return canonicalJson({
    proposalDigest: verdict.proposalDigest,
    shouldRefine: verdict.shouldRefine,
    rationale: verdict.rationale || '',
    instructions: verdict.instructions || '',
    evidence: Array.isArray(verdict.evidence) ? verdict.evidence : [],
    falsification: verdict.falsification || '',
    readingOrder: Array.isArray(verdict.readingOrder) ? verdict.readingOrder : [],
  });
}

function verifySignature(verifier, verdict) {
  try {
    const key = crypto.createPublicKey(verifier.publicKey);
    // Ed25519 只能配 ed25519 公钥
    if (key.asymmetricKeyType !== 'ed25519') {
      return { ok: false, reason: `公钥类型 ${key.asymmetricKeyType}，要求 ed25519` };
    }
    const ok = crypto.verify(null, Buffer.from(signaturePayload(verdict), 'utf8'), key,
      Buffer.from(verifier.signature, 'base64'));
    return { ok, reason: ok ? null : 'signature mismatch' };
  } catch (e) {
    return { ok: false, reason: e.message };
  }
}

/**
 * @param {object} verdict  评审结论
 * @param {object} proposal W1 提案事件（被评审对象）
 * @returns {{decision:string, errors:Array, warnings:Array}}
 */
function validateVerdict(verdict, proposal) {
  const errors = [];
  const warnings = [];

  if (!verdict || typeof verdict !== 'object') {
    return { decision: 'invalid', errors: [{ code: 'E_BAD_VERDICT', message: 'verdict 必须是 JSON 对象' }], warnings };
  }
  if (!proposal || typeof proposal !== 'object') {
    return { decision: 'invalid', errors: [{ code: 'E_BAD_PROPOSAL', message: 'proposal 必须是 JSON 对象' }], warnings };
  }

  // ① 绑定：结论必须指向这份提案（防张冠李戴复用旧评审）
  const digest = proposalDigest(proposal);
  if (!verdict.proposalDigest) {
    errors.push({ code: 'E_NO_DIGEST', message: 'verdict.proposalDigest 必填' });
  } else if (verdict.proposalDigest !== digest) {
    errors.push({
      code: 'E_DIGEST_MISMATCH',
      message: `评审绑定的是另一份提案（期望 ${digest.slice(0, 12)}… 实际 ${String(verdict.proposalDigest).slice(0, 12)}…）`,
    });
  }

  // ② 出口语义：三值，不许「空 = 通过」
  const s = verdict.shouldRefine;
  if (!(s === true || s === false || s === 'unverified')) {
    errors.push({ code: 'E_BAD_DECISION', message: "shouldRefine 必须是 true / false / \"unverified\"" });
  }

  // ③ R1 信息剥夺：先证据、后自评。顺序必须显式声明，不认隐含
  const order = Array.isArray(verdict.readingOrder) ? verdict.readingOrder : [];
  if (order.indexOf('evidence') < 0) {
    errors.push({ code: 'E_R1_NO_EVIDENCE_READ', message: 'R1：readingOrder 必须包含 "evidence"（先看证据原件）' });
  }
  if (order.indexOf('proposal_self_assessment') >= 0 && order.indexOf('evidence') > order.indexOf('proposal_self_assessment')) {
    errors.push({ code: 'E_R1_ORDER', message: 'R1：证据必须在自评之前读，顺序不能倒' });
  }

  // ④ 证据覆盖：提案的每个证据锚，评审者都得看过
  const proposalEvidence = Array.isArray(proposal.evidence) ? proposal.evidence : [];
  const reviewed = Array.isArray(verdict.evidence) ? verdict.evidence : [];
  const missingAnchors = proposalEvidence.filter((e) => reviewed.indexOf(e) < 0);
  if (proposalEvidence.length === 0) {
    // 提案本身没证据 → 任何 true 都不成立（负例）
    if (s === true) {
      errors.push({ code: 'E_NO_EVIDENCE_FOR_TRUE', message: '提案无证据却给 true：无证据只能 false 或 unverified' });
    }
  } else if (missingAnchors.length) {
    errors.push({
      code: 'E_EVIDENCE_NOT_COVERED',
      message: `评审未覆盖全部证据锚：缺 ${missingAnchors.join(', ')}`,
    });
  }

  // ⑤ R4 先自证伪：给 true 之前必须回答「最可能错在哪」
  if (s === true) {
    if (!verdict.falsification || String(verdict.falsification).trim().length < 8) {
      errors.push({ code: 'E_R4_NO_FALSIFICATION', message: 'R4：给 true 前必须回答「如果这条不该沉淀，最可能的形态是什么」（≥8 字）' });
    }
    if (!verdict.rationale || String(verdict.rationale).trim().length < 8) {
      errors.push({ code: 'E_NO_RATIONALE', message: 'shouldRefine=true 时 rationale 必填且需引用证据' });
    }
  }

  // ⑥ 自评与证据冲突 → 只能 unverified，不许 true
  if (verdict.conflictsWithEvidence === true && s === true) {
    errors.push({ code: 'E_CONFLICT_WITH_TRUE', message: '自评与证据冲突时不得给 true，只能 false 或 unverified' });
  }

  // ⑦ 异构（D4）
  errors.push(...checkHeterogeneity(verdict.verifier, proposal.proposer));

  // ⑧ 签名（在其它校验都过之后再做，避免给无效结论验签）
  if (errors.length === 0 && verdict.verifier) {
    const sig = verifySignature(verdict.verifier, verdict);
    if (!sig.ok) {
      errors.push({ code: 'E_BAD_SIGNATURE', message: `评审者签名无效：${sig.reason}` });
    }
  }

  if (errors.length) return { decision: 'invalid', errors, warnings };
  if (s === true) return { decision: 'pass', errors, warnings };
  if (s === false) return { decision: 'reject', errors, warnings };
  return { decision: 'unverified', errors, warnings };
}

/** 生成签名（评审者侧用；私钥不入库） */
function signVerdict(verdict, privateKeyPem) {
  const payload = signaturePayload(verdict);
  return crypto.sign(null, Buffer.from(payload, 'utf8'), crypto.createPrivateKey(privateKeyPem)).toString('base64');
}

module.exports = {
  DECISIONS,
  canonicalJson,
  proposalDigest,
  normalizeModel,
  checkHeterogeneity,
  signaturePayload,
  signVerdict,
  verifySignature,
  validateVerdict,
};
