'use strict';
/**
 * lib/relevance-summary.js —— W6 相关性摘要注入（P5，可选）
 *
 * 要解决的问题：常驻上下文里塞的是「全量记忆」，但当前这一刻只有一个目标。
 * 全量常驻 = 每次调用都为用不上的内容付钱。
 *
 * 排序口径（提案原文，不改）：
 *   · goal objective 权重 3.0
 *   · 最近 4 条文本权重 2.0 → 1.0 递减
 *   · 最多 48 词
 *
 * 冷边界注入：会话开始 / 恢复 / 压缩头。带状态指纹防重复。
 *
 * 三条纪律：
 *   ① **指纹相同不重注入** —— 重复注入 = 同样的字付两次钱
 *   ② **截断要标出来** —— 悄悄砍掉的摘要会被当成完整事实使用
 *   ③ **排序可解释** —— 每条都带 score 拆分，便于回答「为什么这条进来了」
 *
 * 维护：若兰 · 2026-12-02（W6）
 */

const crypto = require('crypto');

const W_GOAL = 3.0;
const W_RECENT = [2.0, 5 / 3, 4 / 3, 1.0]; // 最近 4 条，2.0 → 1.0 递减
const MAX_WORDS = 48;

/**
 * 分词：CJK 用**二元组**（连续汉字取相邻两字），ASCII/数字按词。
 *
 * 为什么不是逐字：单字做 token 会让「的 / 了 / 在」这类高频虚字命中一切，
 *   goal「完全无关的词汇」也能骗到 0.75 的覆盖率（实测踩到）。
 *   二元组是中文检索的惯用折中——不引入词典，又能压掉大部分虚词噪声。
 * 单字兜底：整个目标只有一个汉字时，二元组为空，此时退回单字。
 */
function tokenize(text) {
  const s = String(text || '').toLowerCase();
  const CJK = /[\u4e00-\u9fff\u3400-\u4dbf]/;
  const tokens = [];
  let cjkRun = '';
  let buf = '';

  const flushCjk = () => {
    if (!cjkRun) return;
    if (cjkRun.length === 1) tokens.push(cjkRun);
    else for (let i = 0; i < cjkRun.length - 1; i++) tokens.push(cjkRun.slice(i, i + 2));
    cjkRun = '';
  };
  const flushBuf = () => { if (buf) { tokens.push(buf); buf = ''; } };

  for (const ch of s) {
    if (CJK.test(ch)) { flushBuf(); cjkRun += ch; }
    else if (/[a-z0-9]/.test(ch)) { flushCjk(); buf += ch; }
    else { flushCjk(); flushBuf(); }
  }
  flushCjk(); flushBuf();
  return tokens;
}

const CJK_CHAR = /[\u4e00-\u9fff\u3400-\u4dbf]/;

/**
 * 词数：CJK **逐字**计 1，ASCII/数字连续段计 1。
 * 注意与 tokenize 分开——tokenize 用二元组是为了算相关性，
 * 但「48 词」的预算必须按字计，否则二元组会把预算放大近一倍。
 */
function countWords(text) {
  let count = 0;
  let inAscii = false;
  for (const ch of String(text || '')) {
    if (CJK_CHAR.test(ch)) { count++; inAscii = false; }
    else if (/[a-z0-9]/i.test(ch)) { if (!inAscii) { count++; inAscii = true; } }
    else inAscii = false;
  }
  return count;
}

/** 按词预算切前 n 词；不切半个 ASCII 词（宁可少一个词） */
function sliceWords(text, n) {
  const s = String(text || '');
  let count = 0;
  let i = 0;
  for (; i < s.length; i++) {
    const ch = s[i];
    if (CJK_CHAR.test(ch)) {
      if (count + 1 > n) break;
      count++;
    } else if (/[a-z0-9]/i.test(ch)) {
      const prev = i > 0 ? s[i - 1] : '';
      const startsNew = !/[a-z0-9]/i.test(prev);
      if (startsNew) {
        if (count + 1 > n) break;
        count++;
      }
    }
  }
  return s.slice(0, i);
}

/** goal 覆盖率：goal token 在文本中出现的比例（去重后按 goal 侧计） */
function goalOverlap(goalTokens, textTokens) {
  const uniq = [...new Set(goalTokens)];
  if (!uniq.length) return 0;
  const set = new Set(textTokens);
  let hit = 0;
  for (const t of uniq) if (set.has(t)) hit++;
  return hit / uniq.length;
}

/**
 * 低价值条目：注入它们等于往上下文里塞指令/元数据，不是记忆。
 * 实测踩到：cron 任务提示词（`[cron:...]`）与长命令串会被当成「相关记忆」选中。
 * 只挡高置信度的两种，不做通用「重要性判断」——那需要模型，不是本层的事。
 */
const LOW_VALUE = [
  { reason: 'cron_prompt', re: /^\[cron[:\]]/ },
  { reason: 'command_blob', re: /^(node|npm|bash|curl|git)\s+\/\S+/ },
];

function lowValueReason(text) {
  for (const { reason, re } of LOW_VALUE) if (re.test(text)) return reason;
  return null;
}

function tsOf(e) {
  const t = Date.parse(e && (e.ts || e.timestamp || e.at));
  return Number.isFinite(t) ? t : 0;
}

/**
 * 给候选打分。返回 {entries:[{id,text,score,goalScore,recencyScore,rank}], ...}
 * rank 按 ts 倒序（0 起）；rank ≥ 4 无新鲜度权重（但 goal 命中仍可入榜）。
 */
function rankCandidates(entries, goal) {
  const goalTokens = tokenize(goal);
  const sorted = [...entries].sort((a, b) => tsOf(b) - tsOf(a));

  const skipped = [];
  const scored = sorted.map((e, idx) => {
    // 去掉 raw 条目自带的 `[sessionId/role]` 前缀与多余空白：它们是元数据，不是内容
    const rawText = String(e.content || e.lesson || e.summary || '');
    const text = rawText
      .replace(/^\s*\[(?!cron[:\]])[^\]]{1,60}\]\s*/, '')
      .replace(/\s+/g, ' ')
      .trim();
    const lv = lowValueReason(text);
    if (lv) {
      skipped.push({ id: e.id || `anon_${idx}`, reason: lv });
      return { id: e.id || `anon_${idx}`, ts: e.ts || null, text, goalScore: 0, recencyScore: 0, score: 0, rank: idx, skipped: lv };
    }
    const textTokens = tokenize(text);
    const g = goalOverlap(goalTokens, textTokens);
    const r = idx < W_RECENT.length ? W_RECENT[idx] : 0;
    return {
      id: e.id || `anon_${idx}`,
      ts: e.ts || null,
      text,
      goalScore: +(g * W_GOAL).toFixed(3),
      recencyScore: +r.toFixed(3),
      score: +(g * W_GOAL + r).toFixed(3),
      rank: idx,
    };
  });

  scored.sort((a, b) => (b.score - a.score) || (a.rank - b.rank));
  return { goalTokens, scored, skipped };
}

/** 按词数预算取条目；超预算的截断并标记 truncated */
function selectWithinBudget(scored, maxWords) {
  const picked = [];
  let used = 0;
  let truncated = false;

  for (const c of scored) {
    if (c.score <= 0) continue; // 既不沾目标、也不在最近 4 条 → 不进摘要
    const words = countWords(c.text);
    const room = maxWords - used;
    if (room <= 0) { truncated = true; break; }
    if (words <= room) {
      picked.push({ ...c, outText: c.text });
      used += words;
    } else {
      // 截断：按字/词边界切（不能用 tokenize 拼回去——二元组会重复字符）
      const head = sliceWords(c.text, room - 1);
      picked.push({ ...c, outText: head + '…', truncated: true });
      used += countWords(head + '…');
      truncated = true;
      break;
    }
  }
  return { picked, used, truncated };
}

function stateDigest(entries) {
  const keys = entries
    .map((e) => `${e.id || ''}|${e.ts || ''}|${String(e.content || e.lesson || '').slice(0, 64)}`)
    .sort()
    .join('\n');
  return crypto.createHash('sha256').update(keys).digest('hex').slice(0, 16);
}

/**
 * 指纹 = goal + 状态摘要 + 选中的条目 id 序列。
 * 三者任一变化都该重注入；三者都一样 → 注入是纯浪费。
 */
function fingerprint(goal, digest, pickedIds) {
  const payload = JSON.stringify({
    goal: String(goal || '').trim(),
    state: digest,
    ids: pickedIds,
  });
  return crypto.createHash('sha256').update(payload).digest('hex').slice(0, 24);
}

/**
 * 主入口：生成摘要（不负责落盘/去重）
 * @returns {{text:string, words:number, truncated:boolean, picked:Array, digest:string, fp:string}}
 */
function buildSummary(entries, opts = {}) {
  const goal = String(opts.goal || '');
  const maxWords = Number.isFinite(opts.maxWords) ? opts.maxWords : MAX_WORDS;

  const { scored, skipped } = rankCandidates(entries || [], goal);
  const { picked, used, truncated } = selectWithinBudget(scored, maxWords);
  const digest = stateDigest(entries || []);
  const fp = fingerprint(goal, digest, picked.map((p) => p.id));

  const text = picked.map((p) => p.outText).join(' / ');
  return {
    text,
    words: used,
    maxWords,
    truncated,
    goal,
    picked: picked.map((p) => ({
      id: p.id, ts: p.ts, score: p.score, goalScore: p.goalScore,
      recencyScore: p.recencyScore, rank: p.rank, truncated: !!p.truncated,
    })),
    digest,
    fp,
    skipped,
  };
}

module.exports = {
  W_GOAL,
  W_RECENT,
  MAX_WORDS,
  tokenize,
  countWords,
  sliceWords,
  goalOverlap,
  rankCandidates,
  lowValueReason,
  selectWithinBudget,
  stateDigest,
  fingerprint,
  buildSummary,
};
