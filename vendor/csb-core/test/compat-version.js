#!/usr/bin/env node
'use strict';
/**
 * test/compat-version.js —— §9 依赖契约第 2 条：版本不匹配必须显式失败
 *
 * 这份测试要证明的不是「函数能用」，是**它不能静默放行**：
 *   ① 匹配 → 返回凭据（ok:true + actual/expected）
 *   ② 主次不同 / 补丁不同（精确模式）→ 抛错，且错误里带 expected/actual/who
 *   ③ 没写 expected → 抛错（不许「不写就默认最新」）
 *   ④ 格式非法 → 抛错（不许宽松解析）
 *
 * 判据：任何一条「本该抛错却没抛」都算失败 —— 那正是它要防的静默降级。
 *
 * 用法: node test/compat-version.js
 */
const path = require('path');
const core = require(path.join(__dirname, '..', 'index.js'));

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log(`  ✅ ${name}`); }
  else { fail++; console.log(`  ❌ ${name}${detail ? ` — ${detail}` : ''}`); }
}
function expectThrow(name, fn, code) {
  try {
    fn();
    ok(name, false, '没有抛错（静默放行）');
  } catch (e) {
    ok(name, e.code === code, `错误码 ${e.code}，期望 ${code}`);
  }
}

console.log('§9 依赖契约 · 版本核验');

ok('VERSION 是 x.y.z', /^\d+\.\d+\.\d+$/.test(core.VERSION), core.VERSION);

const minor = core.assertCompat('0.1', { who: 'test/a2a' });
ok('主次匹配 → 返回凭据', minor.ok === true && minor.match === 'minor');
ok('凭据带 actual 与 who', minor.actual === core.VERSION && minor.who === 'test/a2a');

const exact = core.assertCompat(core.VERSION, { who: 'test/a2a' });
ok('逐字匹配 → 返回凭据', exact.ok === true && exact.match === 'exact');

expectThrow('主版本不同 → 抛 MISMATCH', () => core.assertCompat('1.0', { who: 'test/x' }), 'CSB_CORE_VERSION_MISMATCH');
const otherPatch = core.VERSION.split('.');
otherPatch[2] = String(Number(otherPatch[2]) + 1);
expectThrow('补丁不同（精确模式）→ 抛 MISMATCH', () => core.assertCompat(otherPatch.join('.'), { who: 'test/x' }), 'CSB_CORE_VERSION_MISMATCH');
expectThrow('未声明版本 → 抛 MISSING', () => core.assertCompat(undefined, { who: 'test/x' }), 'CSB_CORE_VERSION_MISSING');
expectThrow('空串 → 抛 MISSING', () => core.assertCompat('', { who: 'test/x' }), 'CSB_CORE_VERSION_MISSING');
expectThrow('格式非法 → 抛 BAD_EXPECTED', () => core.assertCompat('latest', { who: 'test/x' }), 'CSB_CORE_VERSION_BAD_EXPECTED');
expectThrow('四段版本 → 抛 BAD_EXPECTED', () => core.assertCompat('0.1.0.9', { who: 'test/x' }), 'CSB_CORE_VERSION_BAD_EXPECTED');

// 错误对象必须能定位：谁、要什么、实际什么。缺一项就算不合格。
try {
  core.assertCompat('9.9', { who: 'csb-memory' });
  ok('错误对象字段完整', false, '没有抛错');
} catch (e) {
  ok('错误对象字段完整（who/expected/actual）',
    e.who === 'csb-memory' && e.expected === '9.9' && e.actual === core.VERSION,
    JSON.stringify({ who: e.who, expected: e.expected, actual: e.actual }));
}

console.log(`\n${fail === 0 ? '✅ PASS' : '🚨 FAIL'} · ${pass} pass / ${fail} fail`);
process.exit(fail === 0 ? 0 : 1);
