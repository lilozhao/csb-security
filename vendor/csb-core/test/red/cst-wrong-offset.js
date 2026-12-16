'use strict';
/**
 * test/red/cst-wrong-offset.js —— 反例测试：证明真值表**能红**
 *
 * 我们定的规矩：没被反例证明过的测试，等于没测。
 * 这个脚本故意造两个坏版本，断言真值表**必须**把它们照出来：
 *   变异 A：偏移 8h → 0h        （模拟「把 +08:00 改成 +00:00」）
 *   变异 B：env 优先级对调       （模拟漂移的 a2a 版：A2A_ 优先）
 *
 * 三种结果：
 *   ✅ 两个变异都被抓到        → 真值表有效（exit 0）
 *   ❌ 有变异没被抓到          → **真值表是假绿**，必须修（exit 1）
 *   ⚠️ 变异没生成（源文件改了） → 说明变异规则过期，也要修（exit 1）
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { check } = require('../lib/truth-table');

const SRC = path.join(__dirname, '..', '..', 'cst', 'index.js');
const source = fs.readFileSync(SRC, 'utf8');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'csb-core-red-'));

function loadMutant(tag, from, to) {
  if (!source.includes(from)) {
    console.log(`⚠️ 变异 ${tag} 未生效：源文件里找不到「${from.slice(0, 60)}」`);
    return null;
  }
  const dir = path.join(tmp, tag);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'index.js'), source.replace(from, to));
  return require(path.join(dir, 'index.js'));
}

const mutants = [
  {
    tag: 'A-offset-zero',
    desc: '偏移 8h → 0h（等价于把 +08:00 写成 +00:00）',
    from: 'const DEFAULT_OFFSET_MINUTES = 8 * 60;',
    to: 'const DEFAULT_OFFSET_MINUTES = 0 * 60;',
    expectFailures: '>0',
  },
  {
    tag: 'B-env-priority',
    desc: 'env 优先级对调（A2A_ 优先于 CSB_）',
    from: 'process.env.CSB_BUSINESS_TZ_OFFSET || process.env.A2A_BUSINESS_TZ_OFFSET',
    to: 'process.env.A2A_BUSINESS_TZ_OFFSET || process.env.CSB_BUSINESS_TZ_OFFSET',
    expectFailures: '>0',
  },
];

console.log(`🔴 反例测试 · 真值表能否照出坏版本（变异数 ${mutants.length}）`);
console.log('────────────────────────────────────────────');

let bad = 0;
for (const m of mutants) {
  const mod = loadMutant(m.tag, m.from, m.to);
  if (!mod) { bad++; continue; }
  const r = check(mod);
  if (r.ok) {
    console.log(`  ❌ ${m.tag} · ${m.desc}`);
    console.log(`     → 真值表仍报 PASS = **假绿**，这条断言是装饰品`);
    bad++;
  } else {
    console.log(`  ✅ ${m.tag} · ${m.desc}`);
    console.log(`     → 抓到 ${r.failures.length} 项，首条：${r.failures[0]}`);
  }
}

console.log('────────────────────────────────────────────');

// 清理
try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* 忽略 */ }

if (bad === 0) {
  console.log(`✅ PASS · ${mutants.length}/${mutants.length} 个变异全部被抓到，真值表有效`);
  process.exit(0);
}
console.log(`❌ FAIL · ${bad} 个变异未被抓到 → 真值表有假绿，必须修`);
process.exit(1);
