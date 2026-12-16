#!/usr/bin/env node
'use strict';
/**
 * test/red/compat-must-throw.js —— 反例测试：证明「版本核验」不是假绿
 *
 * 规矩：没被反例证明过的测试，等于没测。
 * 做法：把 csb-core 整棵小树复制到临时目录，只改一处 ——
 *   不匹配时 `throw` 改成 `return false`（正是第 2 条要防的静默降级）。
 * 然后用 compat-version.js 同款判据去验这个弱化版：
 *   若判据有效 → 它必须发现「本该抛错却没抛」→ 判据变红（本脚本 PASS）
 *   若弱化版也能过 → 原判据是假绿（本脚本 FAIL）
 *
 * 为什么不在现场改：core 目录受 core-drift-gate 扫描，临时落一个 .js 会被
 *   记成「未登记文件」；复制到 tmp 再改，仓库一个字节都不动。
 *
 * 用法: node test/red/compat-must-throw.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');

const CORE = path.join(__dirname, '..', '..');
const SRC = path.join(CORE, 'index.js');
const source = fs.readFileSync(SRC, 'utf8');

const FROM = `  if (!same) {
    fail('CSB_CORE_VERSION_MISMATCH',`;
const TO = `  if (!same) {
    return { ok: false, actual: VERSION, expected: exp, who, match };
    // eslint-disable-next-line no-unreachable
    fail('CSB_CORE_VERSION_MISMATCH',`;

if (!source.includes(FROM)) {
  console.log('⚠️ 变异未生效：index.js 里找不到 mismatch 分支原文');
  console.log('   变异规则过期 → 需同步本脚本（exit 1）');
  process.exit(1);
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'csb-core-red-compat-'));
for (const entry of ['package.json', 'cst', 'protocol', 'crypto', 'criteria']) {
  const from = path.join(CORE, entry);
  const to = path.join(tmp, entry);
  fs.cpSync(from, to, { recursive: true });
}
fs.writeFileSync(path.join(tmp, 'index.js'), source.replace(FROM, TO));

let mutant;
try {
  mutant = require(path.join(tmp, 'index.js'));
} catch (e) {
  console.log(`⚠️ 变异体加载失败：${e.message}（exit 1）`);
  process.exit(1);
}

const cases = [
  ['主版本不同', '9.9'],
  ['补丁不同（精确模式）', '0.1.999'],
];

let detected = 0;
for (const [name, expected] of cases) {
  let threw = false;
  try { mutant.assertCompat(expected, { who: 'red' }); } catch { threw = true; }
  if (threw) {
    console.log(`  ❌ 弱化版仍抛错（${name}）—— 变异没打中目标分支`);
  } else {
    detected++;
    console.log(`  ✅ 判据抓到静默放行：${name}（本该抛错，却只是返回 false）`);
  }
}

if (detected === cases.length) {
  console.log('\n✅ PASS · 弱化版全部被抓到 → 原测试的「必须抛错」判据确实会红');
  process.exit(0);
}
console.log('\n🚨 FAIL · 有弱化没被抓到，反例无效');
process.exit(1);
