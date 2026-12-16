'use strict';
/**
 * csb-core —— CSB 契约内核（可嵌入库 · 零 npm 依赖）
 *
 * 硬约束：package.json 的 dependencies 必须为 {}。
 * 出现任何外部依赖、HTTP server、数据库连接、模型调用 → 边界破了，提交打回。
 *
 * 内部禁止 require('csb-core') 自引用包名（只许相对路径）——
 * 否则 npm link 会出双实例，哈希链指纹对不上。闸门：scripts/closure-gate.js
 *
 * 分层（v1.2 D/R 双轴，详见 docs/csb-core-design-v1.2.md）：
 *   cst       时间口径（CST-01 唯一实现）
 *   protocol  身份与封装：identity（AID）、envelope、scope
 *   crypto    密码学原语：aat / uac / e2e / pkce / verify / session-keys
 *             token-binding / key-rotation / validator-reputation
 *   criteria  判定：reputation / trust-level / scope-intersection
 *             refine-review / relevance-summary
 *
 * 不进 core（明确写清，防蔓延）：fs/网络/DB 落盘、限流重放、审计存储、CLI、HTTP server。
 */

const cst = require('./cst');

const identity = require('./protocol/identity');
const envelope = require('./protocol/envelope');
const scope = require('./protocol/scope');

const aat = require('./crypto/aat');
const uac = require('./crypto/uac');
const e2e = require('./crypto/e2e');
const pkce = require('./crypto/pkce');
const verify = require('./crypto/verify');
const sessionKeys = require('./crypto/session-keys');
const tokenBinding = require('./crypto/token-binding');
const keyRotation = require('./crypto/key-rotation');
const validatorReputation = require('./crypto/validator-reputation');

const reputation = require('./criteria/reputation');
const trustLevel = require('./criteria/trust-level');
const scopeIntersection = require('./criteria/scope-intersection');
const refineReview = require('./criteria/refine-review');
const relevanceSummary = require('./criteria/relevance-summary');

const VERSION = require('./package.json').version;

/**
 * 依赖契约 · 版本核验（§9 第 2 条：版本不匹配 → 显式失败，不许静默降级）
 *
 * 为什么必须是抛错，而不是返回 false / 返回默认值：
 *   调用方拿到 false 最自然的写法是 `if (!ok) { /* 继续用 *\/ }` —— 于是不匹配
 *   又变成一次静默降级，和 P2「身份不许有默认值」是同一个病：**缺省即放行**。
 *   这里只提供两个出口：通过（返回核验凭据），或抛错（带 expected/actual/who）。
 *
 * 版本写法（只认这两种，别的一律抛错，不做宽松解析）：
 *   "0.1"    只锁主次版本，补丁号可不同（兼容性声明）
 *   "0.1.0"  逐字相等（可复算的精确锁定）
 *
 * @param {string} expected 调用方要求的版本（必填，无默认值）
 * @param {{who?: string}} [opts] who 写进错误信息，便于定位是哪个子系统没对齐
 * @returns {{ok:true, actual:string, expected:string, who:string|null, match:'minor'|'exact'}}
 */
function assertCompat(expected, opts = {}) {
  const who = typeof opts.who === 'string' && opts.who ? opts.who : null;
  const fail = (code, message) => {
    const e = new Error(message);
    e.code = code;
    e.actual = VERSION;
    e.expected = expected === undefined ? null : expected;
    e.who = who;
    throw e;
  };

  if (expected === undefined || expected === null || expected === '') {
    fail('CSB_CORE_VERSION_MISSING',
      `未声明需要的内核版本（expected 为空）${who ? ` · 调用方 ${who}` : ''}`
      + ` —— 不允许「不写就默认最新」，请显式写 "x.y" 或 "x.y.z"`);
  }
  if (typeof expected !== 'string' || !/^\d+\.\d+(\.\d+)?$/.test(expected.trim())) {
    fail('CSB_CORE_VERSION_BAD_EXPECTED',
      `期望版本格式非法：${JSON.stringify(expected)} —— 只接受 "x.y" 或 "x.y.z"`);
  }

  const exp = expected.trim();
  const actualParts = VERSION.split('.');
  const expParts = exp.split('.');
  const match = expParts.length === 2 ? 'minor' : 'exact';

  const same = match === 'minor'
    ? actualParts[0] === expParts[0] && actualParts[1] === expParts[1]
    : actualParts[0] === expParts[0] && actualParts[1] === expParts[1] && actualParts[2] === expParts[2];

  if (!same) {
    fail('CSB_CORE_VERSION_MISMATCH',
      `内核版本不匹配：需要 ${exp}（${match === 'minor' ? '主次版本' : '逐字'}），实际 ${VERSION}`
      + `${who ? ` · 调用方 ${who}` : ''}`
      + ' —— 禁止继续运行：同一条判据在两个版本上可能给出不同答案，静默降级会把「版本差」伪装成「判据错」');
  }

  return { ok: true, actual: VERSION, expected: exp, who, match };
}

module.exports = {
  // 时间口径（CST-01 唯一实现）
  cst,

  protocol: { identity, envelope, scope },

  crypto: {
    aat, uac, e2e, pkce, verify, sessionKeys, tokenBinding, keyRotation, validatorReputation,
  },

  criteria: { reputation, trustLevel, scopeIntersection, refineReview, relevanceSummary },

  VERSION,

  // 依赖契约 · 唯一入口（§9）：通过返回凭据，不匹配抛错
  assertCompat,
};
