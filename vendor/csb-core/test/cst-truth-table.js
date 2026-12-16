'use strict';
/**
 * test/cst-truth-table.js —— 正向测试：csb-core/cst 必须过真值表
 *
 * 退出码：0 全过 / 1 有不符
 */
const path = require('path');
const { check, CASES, ENV_CASE } = require('./lib/truth-table');

const mod = require(path.join(__dirname, '..', 'cst'));

const r = check(mod);

console.log(`🔍 CST 真值表 · ${CASES.length + 1} 组 / ${r.checked} 项断言`);
console.log('────────────────────────────────────────────');
for (const c of CASES) console.log(`  · ${c.name}`);
console.log(`  · ${ENV_CASE.name}`);
console.log('────────────────────────────────────────────');

if (r.ok) {
  console.log(`✅ PASS · ${r.checked}/${r.checked}`);
  process.exit(0);
}
console.log(`❌ FAIL · ${r.failures.length} 项不符`);
for (const f of r.failures) console.log(`   ✗ ${f}`);
process.exit(1);
