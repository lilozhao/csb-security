'use strict';
/**
 * csb-core/cst/index.js —— CST（UTC+8）时间口径的**唯一实现**（CST-01）
 *
 * 来源：三份实现的行为并集，逐行核对后合并（2026-12-07 · Batch 0）
 *   scripts/lib/cst.js                 70 行 md5 52c08d7e  ← 主导实现
 *   csb-aep/lib/cst.js                 70 行 md5 52c08d7e  ← 与上者逐字节相同
 *   csb-security/lib/cst.js            70 行 md5 52c08d7e  ← 与上者逐字节相同
 *   csb-awakening-standard/lib/cst.js  63 行 md5 11975283  ← **不同 API 面**
 *   csb-a2a-aip/lib/a2a-cst.js         77 行 md5 1de51e8c  ← 语义等价，文档更厚
 *
 * ── 合并时做的两处决策（都有实测依据，不是取舍口味）──
 *
 * ① **awakening 那份不是"旧版"，是另一套 API**。它的导出是
 *    { OFFSET_MS, OFFSET_LABEL, DAY_MS, businessDay, cstIso, cstNow, toCstIso, partsOf }
 *    与主导实现只交集 3 个（businessDay / cstIso / cstNow）。
 *    实测全工作区检索：`toCstIso` / `partsOf` / `OFFSET_MS` / `OFFSET_LABEL` / `DAY_MS`
 *    **零个调用点**（除定义处自身）。
 *    → 处置：**不带进 core**（死导出）。它的两个真实调用方
 *      （`scripts/relay-watchdog.js`、`scripts/shadow.js`）只用 businessDay / cstNow，
 *      两者本文件都有。若将来需要 partsOf，再显式加，不预留。
 *
 * ② **环境变量优先级两版相反**：主导实现读 `CSB_BUSINESS_TZ_OFFSET` 优先，
 *    a2a 版读 `A2A_BUSINESS_TZ_OFFSET` 优先。两个变量同时设置且值不同时行为不同——
 *    这是**真语义漂移**，不是排版差异。
 *    → 处置：**CSB_ 优先**（协议级命名，比 A2A 这个单一传输更普适），A2A_ 作兼容别名。
 *      并在 cst-drift-gate 里加一条：两变量冲突时以 CSB_ 为准，写进真值表。
 *
 * ── 铁律（照搬原注释，因为它是这套代码存在的理由）──
 * 不能用 `new Date().toISOString()`：它是 UTC，北京 00:00–08:00 会归到前一天。
 * 不能用 `getTimezoneOffset()` 自己换算：正确性取决于进程 TZ，同一行代码两个答案。
 * 偏移**写死** +08:00，不读进程时区，不依赖系统 tzdata。
 */

const DEFAULT_OFFSET_MINUTES = 8 * 60;

function offsetMs() {
  // ② 的落地：CSB_ 优先，A2A_ 兼容
  const env = process.env.CSB_BUSINESS_TZ_OFFSET || process.env.A2A_BUSINESS_TZ_OFFSET;
  if (!env) return DEFAULT_OFFSET_MINUTES * 60000;
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(String(env).trim());
  if (!m) return DEFAULT_OFFSET_MINUTES * 60000;
  const sign = m[1] === '-' ? -1 : 1;
  return sign * (Number(m[2]) * 60 + Number(m[3])) * 60000;
}

function offsetLabel() {
  const ms = offsetMs();
  const sign = ms < 0 ? '-' : '+';
  const abs = Math.abs(ms);
  const hh = String(Math.floor(abs / 3600000)).padStart(2, '0');
  const mm = String(Math.floor((abs % 3600000) / 60000)).padStart(2, '0');
  return `${sign}${hh}:${mm}`;
}

function toMs(when) {
  if (when instanceof Date) return when.getTime();
  if (typeof when === 'number') return when;
  const ms = Date.parse(when);
  if (Number.isNaN(ms)) throw new Error(`cst: 无法解析时间 ${when}`);
  return ms;
}

/** 给定时刻的 CST ISO（带 +08:00，不是 Z） */
function cstIso(when = Date.now()) {
  return new Date(toMs(when) + offsetMs()).toISOString().slice(0, -1) + offsetLabel();
}

function cstNow() { return cstIso(Date.now()); }

/** 业务日 YYYY-MM-DD（按 CST 切，不按 UTC） */
function businessDayOf(when = Date.now()) {
  // cst-ok: 偏移已加上，此处 ISO 只为取日期部分（纯日历运算）
  return new Date(toMs(when) + offsetMs()).toISOString().slice(0, 10);
}

function businessDay() { return businessDayOf(Date.now()); }

/** 业务月 YYYY-MM */
function businessMonthOf(when = Date.now()) { return businessDayOf(when).slice(0, 7); }
function businessMonth() { return businessMonthOf(Date.now()); }

/** 文件名紧凑时间戳 YYYYMMDD-HHmmss */
function cstStamp(when = Date.now()) {
  const iso = cstIso(when);
  return iso.slice(0, 10).replace(/-/g, '') + '-' + iso.slice(11, 19).replace(/:/g, '');
}

module.exports = {
  cstIso, cstNow, cstStamp,
  businessDay, businessDayOf, businessMonth, businessMonthOf,
  offsetLabel,
};
