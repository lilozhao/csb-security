#!/usr/bin/env node
'use strict';
/**
 * batch2-red.js —— 证明 Batch 2 行为对照**能红**
 *
 * 做法：在真实模块上造变异 → 跑对照 → 断言必须失败 → finally 还原 → 校验还原。
 *
 * 安全网：还原失败/进程被杀时，`core-drift-gate` 会因 md5 不符报红，
 *   所以「变异残留」不会被静默吞掉（这是选它做 mutate-in-place 的前提）。
 *
 * 变异：
 *   A · canonicalize 不排序键（签名口径变了 → 交叉验签必须失败）
 *   B · bindToken 把 scopes 不排序（绑定值变了 → 新旧比对必须失败）
 *
 * 退出码：0 两个变异都被抓到 / 1 有漏网 / 2 还原失败
 */
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const WS = path.join(__dirname, '..', '..', '..');
const PARITY = path.join(WS, 'csb-core', 'test', 'parity', 'batch2-parity.js');

// [12-08] 独立 clone 守卫：对照测试需要原仓库作比较对象，缺了就 exit 3（未运行 ≠ 通过）
const { guardSiblings } = require(path.join(__dirname, '..', 'lib', 'needs-siblings.js'));
guardSiblings(WS, ['csb-a2a-aip', 'csb-security', 'csb-memory'], 'Batch2 能红自证');

const mutants = [
  {
    name: 'A-canonicalize-unsorted',
    file: path.join(WS, 'csb-core', 'crypto', 'verify.js'),
    from: '  const keys = Object.keys(value).sort();',
    to: '  const keys = Object.keys(value);',
  },
  {
    name: 'B-bindToken-scopes-unsorted',
    file: path.join(WS, 'csb-core', 'crypto', 'token-binding.js'),
    from: "  const canonicalScopes = [...scopes].sort().join(',');",
    to: "  const canonicalScopes = [...scopes].join(',');",
  },
];

function runParity() {
  try {
    execFileSync('node', [PARITY], { encoding: 'utf8', timeout: 60000, stdio: 'pipe' });
    return 0;
  } catch (e) { return e.status || 1; }
}

console.log(`🔴 Batch 2 对照自证 · ${mutants.length} 个变异`);
console.log('────────────────────────────────────────────');

// 基线：先确认未变异时是绿的（否则"能红"可能是别的原因）
const base = runParity();
if (base !== 0) {
  console.log(`🚨 基线已红（exit=${base}）→ 无法判断变异是否被抓到，先修对照`);
  process.exit(1);
}
console.log('  ✅ 基线（未变异）exit=0');

let bad = 0;
let restoreFailed = false;

for (const m of mutants) {
  const original = fs.readFileSync(m.file, 'utf8');
  if (!original.includes(m.from)) {
    console.log(`  ⚠️ ${m.name} · 变异点不存在（规则过期，需更新）`);
    bad++;
    continue;
  }
  let code;
  try {
    fs.writeFileSync(m.file, original.replace(m.from, m.to));
    code = runParity();
  } finally {
    fs.writeFileSync(m.file, original);
    const back = fs.readFileSync(m.file, 'utf8');
    if (back !== original) { restoreFailed = true; console.log(`  🚨 ${m.name} 还原失败！`); }
  }
  if (code !== 0) {
    console.log(`  ✅ ${m.name} · 被抓到（exit=${code}）`);
  } else {
    console.log(`  ❌ ${m.name} · 变异后对照仍 PASS = 假绿`);
    bad++;
  }
}

console.log('────────────────────────────────────────────');
if (restoreFailed) { console.log('🚨 有文件未还原，立即人工检查'); process.exit(2); }
if (bad === 0) { console.log(`✅ PASS · ${mutants.length}/${mutants.length} 变异均被抓到`); process.exit(0); }
console.log(`❌ FAIL · ${bad} 个变异未被抓到`); process.exit(1);
