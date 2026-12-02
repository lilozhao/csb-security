'use strict';
/**
 * scripts/lib/cst.js — 工作区脚本的 CST 时间入口（CST-01 · 2026-12-02 一澜定）
 *
 * 规则：CSB 一切落盘时间与日切用 CST（UTC+8），**禁止 UTC**。
 *
 * 为什么需要这一份：workspace 根下的 scripts/ tools/ skills/ 不属于任何 CSB 子系统仓，
 * 装不了 csb-memory 的 lib/core/business-day.js，也 require 不到 csb-a2a-aip 的 lib/a2a-cst.js。
 * 但同类错误一样会发生 —— `new Date(Date.now() - new Date().getTimezoneOffset()*60000)`
 * 的正确性取决于进程 TZ：TZ=Asia/Shanghai 时对，TZ=UTC 时比真实时刻早 8 小时。
 * 偏移在这里写死 +08:00，不读进程时区。
 *
 * 闸门：node csb-a2a-aip/scripts/check-cst-timezone.js --root .
 * 判据可直接复制到别的仓，不需要装任何代码。
 */

const DEFAULT_OFFSET_MINUTES = 8 * 60;

function offsetMs() {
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

module.exports = { cstIso, cstNow, cstStamp, businessDay, businessDayOf, businessMonth, businessMonthOf, offsetLabel };
