/**
 * CSB-Security 统一入口
 *
 * CSB-Security v1.0 落地实现（M1: 身份层 + 信任等级 · M2: 握手 + 授权）
 *
 * 维护者: 若兰 🌸
 * 日期: 2026-08-22
 */

// csb-core 依赖契约（§9 · 2026-12-16 接线）：启动即声明版本，不匹配就抛错 —— 不许静默降级。
const csbCore = require('../vendor/csb-core');
const _coreCompat = csbCore.assertCompat('0.1', { who: 'csb-security' });
console.log(`[csb-security] ✅ csb-core ${_coreCompat.actual} 兼容通过（expected ${_coreCompat.expected} · match ${_coreCompat.match}）`);

// Layer 1: 身份安全
const aid = require('./identity/aid');
const aat = require('./identity/aat');
const { KeyRotationManager } = require('./identity/key-rotation');

// Layer 2: 授权控制
const trust = require('./authz/trust-level');
const uac = require('./authz/uac');
const scopeIntersection = require('./authz/scope-intersection');
const reputation = require('./authz/reputation');

// 核心: 五步对等握手
const handshake = require('./handshake/handshake');

// Layer 3: 传输安全
const e2eEncryption = require('./transport/e2e-encryption');
const sessionKeys = require('./transport/session-keys');
const tokenBinding = require('./transport/token-binding');
const pkce = require('./transport/pkce');

// Layer 4: 防攻击
const replayGuard = require('./defense/replay-guard');
const rateLimiter = require('./defense/rate-limiter');
const anomalyDetector = require('./defense/anomaly-detector');

// 宪章第十四条落地（2026-10-21 · Harness² 对照表 P0 #3）
// 只读区段清单 + 自我修改审计：只判不写，不改现有护栏
const protectedSegments = require('./defense/protected-segments');
const selfModAudit = require('./defense/self-mod-audit');

// Layer 5: 审计追踪
const auditLog = require('./audit/audit-log');
const auditQuery = require('./audit/audit-query');
const tamperCheck = require('./audit/tamper-check');

// Layer 2 扩展: 信任升级（P0 骨架 · 2026-09-11）
//   账本是事实，等级是派生：EvidenceLedger(追加+哈希链+签名) → TrustStore(重放派生)
const evidenceLedger = require('./trust/evidence-ledger');
const trustStore = require('./trust/trust-store');
const collector = require('./trust/collector');

// P0-3 D1: 验证签名（约束-验证分离）
const verification = require('./verify/verify-signature');
const { VerifLog } = require('./verify/verif-log');
const { ValidatorReputation } = require('./verify/validator-reputation');

module.exports = {
  // Layer 1
  aid,
  aat,
  KeyRotationManager,

  // Layer 2
  trust,
  uac,
  scopeIntersection,
  reputation,
  ReputationStore: reputation.ReputationStore,
  calcScore: reputation.calcScore,
  decayScore: reputation.decayScore,

  // Layer 2 扩展: 信任升级（P0 骨架）
  EvidenceLedger: evidenceLedger.EvidenceLedger,
  EVIDENCE_KIND: evidenceLedger.KIND,
  EVIDENCE_ACTIONS: evidenceLedger.ACTIONS,
  TrustStore: trustStore.TrustStore,
  TRUST_STORE_DEFAULTS: trustStore.DEFAULTS,
  EvidenceCollector: collector.EvidenceCollector,

  // 握手
  handshake,
  HandshakeManager: handshake.HandshakeManager,
  HandshakeError: handshake.HandshakeError,
  SECURITY_LEVEL: handshake.SECURITY_LEVEL,

  // Layer 3
  e2eEncryption,
  E2EEncryption: e2eEncryption.E2EEncryption,
  sessionKeys,
  SessionKeyNegotiator: sessionKeys.SessionKeyNegotiator,
  buildConfirm: sessionKeys.buildConfirm,
  processConfirmV2: sessionKeys.processConfirmV2,
  tokenBinding,
  bindToken: tokenBinding.bindToken,
  verifyBinding: tokenBinding.verifyBinding,
  pkce,

  // Layer 4
  replayGuard,
  ReplayGuard: replayGuard.ReplayGuard,
  rateLimiter,
  RateLimiter: rateLimiter.RateLimiter,
  anomalyDetector,
  AnomalyDetector: anomalyDetector.AnomalyDetector,

  // 宪章 14.1/14.2 只读区段 + 12.9/14.10/14.12 自我修改审计
  protectedSegments,
  SelfModAudit: selfModAudit.SelfModAudit,
  SELF_MOD_EVENTS: selfModAudit.EVENTS,
  EVIDENCE_GRADE: selfModAudit.EVIDENCE_GRADE,

  // Layer 5
  auditLog,
  AuditLog: auditLog.AuditLog,
  auditQuery,
  AuditQuery: auditQuery.AuditQuery,
  tamperCheck,
  verifyAuditChain: tamperCheck.verifyEntries,
  checkAuditFile: tamperCheck.checkAuditFile,

  // P0-3 D1: 验证签名（约束-验证分离 · author ≠ validator）
  verification,
  canonicalize: verification.canonicalize,
  signVerification: verification.signVerification,
  verifyVerificationRecord: verification.verifyVerificationRecord,
  sigHash: verification.sigHash,

  // P0-3 D1: 验证记录上链存证（verif-log · 不可篡改可追溯）
  VerifLog,

  // P0-3 D4: 验证者信誉衰减（双证失准追责 + 冻结 + 复权）
  ValidatorReputation,

  // 便捷引用
  TRUST_LEVELS: trust.TRUST_LEVELS,
  TrustLevelManager: trust.TrustLevelManager,
  TrustChainVerifier: trust.TrustChainVerifier,
  WoTCertifier: trust.WoTCertifier,
  UAC_TTL: uac.UAC_TTL,

  generateKeyPair: aid.generateKeyPair,
  generateAID: aid.generateAID,
  verifyAID: aid.verifyAID,
  createAAT: aat.createAAT,
  verifyAAT: aat.verifyAAT,
  createUAC: uac.createUAC,
  verifyUAC: uac.verifyUAC,
  computeScopeIntersection: scopeIntersection.computeScopeIntersection
};
