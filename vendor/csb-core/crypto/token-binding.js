const { cstNow } = require('../cst/index.js');   // CST-01 (2026-12-02) 落盘时间一律 CST
/**
 * CSB-Security Layer 3: Token 绑定
 *
 * 协议: CSB-Security v1.0 §4.3
 * token_bound_to = (caller_id, user_id, callee_id, scopes)
 *
 * 规则:
 *  - 一个 Agent 获取的 Token 不得被另一个 Agent 使用（caller_id 绑定）
 *  - 一个用户授权的 Token 不得被另一个用户使用（user_id 绑定）
 *  - 绑定元组任一变化 → Token 失效
 *
 * 维护者: 若兰 🌸
 * 日期: 2026-08-22 (M3)
 */

const crypto = require('crypto');

/**
 * 计算 Token 绑定标识（HMAC-SHA256）
 *
 * @param {Object} binding
 *   - callerId: 发起方 Agent ID
 *   - userId: 用户标识
 *   - calleeId: 响应方 Agent ID
 *   - scopes: 权限范围（排序后参与计算）
 *   - secret: HMAC 密钥（可选，默认派生自元组本身）
 * @returns {string} base64 绑定标识
 */
function bindToken({ callerId, userId, calleeId, scopes = [], secret = null }) {
  if (!callerId || !userId || !calleeId) {
    throw new Error('callerId, userId, calleeId are required');
  }
  // A-06：绑定值必须是「只有持有秘密的一方能算出的值」。
  // 无 secret 时退回裸 sha256(公开元组)，任何人可重算 —— 那不是绑定，是标签。
  if (!secret) {
    throw new Error('bindToken: secret 必填（无 secret 的绑定值等于公开元组哈希，任何人可重算）');
  }
  const canonicalScopes = [...scopes].sort().join(',');
  const tuple = [callerId, userId, calleeId, canonicalScopes].join('|');
  return crypto.createHmac('sha256', secret).update(tuple).digest('base64');
}

/**
 * 验证 Token 绑定
 * @returns {{valid: boolean, error?: string}}
 */
function verifyBinding(tokenBinding, expected, secret = null) {
  // A-06：旧实现调 bindToken(expected) 时把 secret 丢了 —— 于是
  //   · 无 secret 签的绑定：任何人可重算（绑定无效）
  //   · 有 secret 签的绑定：自己都验不过（永远 false）
  //   两种行为方向相反，说明这条路径从没被真实使用过。
  // 现在：secret 必须由调用方透传；缺失直接判不通过，禁止无密钥降级。
  if (!secret) return { valid: false, error: 'missing_secret' };
  if (!tokenBinding || typeof tokenBinding !== 'string') return { valid: false, error: 'missing_binding' };

  let expectedBinding;
  try {
    expectedBinding = bindToken({ ...expected, secret });
  } catch (e) {
    return { valid: false, error: `bad_expected:${e.message}` };
  }
  const a = Buffer.from(tokenBinding);
  const b = Buffer.from(expectedBinding);
  if (a.length !== b.length) return { valid: false, error: 'binding_mismatch' };
  return crypto.timingSafeEqual(a, b)
    ? { valid: true }
    : { valid: false, error: 'binding_mismatch' };
}

/**
 * 生成绑定 Token（含元数据，便于调试）
 */
function createBoundToken(binding, secret = null) {
  // 与 bindToken 保持一致：不允许无 secret 生成"绑定"（A-06）
  if (!secret) {
    throw new Error('createBoundToken: secret 必填（无 secret 的绑定值可被任何人重算）');
  }
  return {
    binding: bindToken({ ...binding, secret }),
    bound_to: {
      caller_id: binding.callerId,
      user_id: binding.userId,
      callee_id: binding.calleeId,
      scopes: [...binding.scopes].sort()
    },
    created_at: cstNow()
  };
}

module.exports = { bindToken, verifyBinding, createBoundToken };
