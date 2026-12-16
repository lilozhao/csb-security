'use strict';
/**
 * test/red/batch1-parity-can-fail.js —— 证明行为对照测试**真的能抓到回归**
 *
 * 规矩：没被反例证明过的测试等于没测（11-23 假绿的直接教训）。
 * 做法：在临时目录里造两个"搬坏了的"版本，断言对照工具必须报不一致。
 *   变异 A：scope-intersection 的 computeScopeIntersection 恒返回 []
 *   变异 B：reputation 的 decayScore 衰减系数改掉
 *
 * 期望：两个变异都被抓到 → exit 0（说明对照工具有效）
 *       任一漏过 → exit 1（对照是假绿，必须修）
 */
const fs = require('fs');
const os = require('os');
const path = require('path');

const WS = path.join(__dirname, '..', '..', '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'csb-b1-red-'));

// [12-08] 独立 clone 守卫：对照测试需要原仓库作比较对象，缺了就 exit 3（未运行 ≠ 通过）
const { guardSiblings } = require(path.join(__dirname, '..', 'lib', 'needs-siblings.js'));
guardSiblings(WS, ['csb-a2a-aip', 'csb-security', 'csb-memory'], 'Batch1 能红自证');

function mutant(name, srcRel, fromRe, toStr) {
  const src = fs.readFileSync(path.join(WS, srcRel), 'utf8');
  const m = new RegExp(fromRe, 'm');
  if (!m.test(src)) { console.log(`⚠️ 变异 ${name} 未生效：找不到模式 ${fromRe}`); return null; }
  const dir = path.join(tmp, name);
  fs.mkdirSync(dir, { recursive: true });
  const out = path.join(dir, 'm.js');
  fs.writeFileSync(out, src.replace(m, toStr));
  return out;
}

const cases = [
  {
    name: 'A-scope-always-empty',
    old: 'csb-security/lib/authz/scope-intersection.js',
    src: 'csb-security/lib/authz/scope-intersection.js',
    from: 'function computeScopeIntersection\\(',
    to: 'function computeScopeIntersection(){ return []; }\nfunction _orig_computeScopeIntersection(',
    probe: (m) => m.computeScopeIntersection(['read', 'write'], ['read'], ['read']),
  },
  {
    name: 'B-reputation-decay-wrong',
    old: 'csb-security/lib/authz/reputation.js',
    src: 'csb-security/lib/authz/reputation.js',
    from: 'function decayScore\\(',
    to: 'function decayScore(s, d, o){ return 0.12345; }\nfunction _orig_decayScore(',
    probe: (m) => m.decayScore(1.0, 30),
  },
];

console.log(`🔴 行为对照自证 · ${cases.length} 个变异`);
console.log('────────────────────────────────────────────');

let bad = 0;
for (const c of cases) {
  const oldMod = require(path.join(WS, c.old));
  const mutFile = mutant(c.name, c.src, c.from, c.to);
  if (!mutFile) { bad++; continue; }
  const mutMod = require(mutFile);

  let a, b, ea, eb;
  try { a = c.probe(oldMod); } catch (e) { ea = e.message; }
  try { b = c.probe(mutMod); } catch (e) { eb = e.message; }

  const differ = JSON.stringify(a) !== JSON.stringify(b) || ea !== eb;
  if (differ) {
    console.log(`  ✅ ${c.name}`);
    console.log(`     → 旧 ${JSON.stringify(a)} / 变异 ${JSON.stringify(b)}（差异被检出）`);
  } else {
    console.log(`  ❌ ${c.name} · 变异后结果仍相同 = 对照是假绿`);
    bad++;
  }
}

console.log('────────────────────────────────────────────');
try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }

if (bad === 0) { console.log(`✅ PASS · ${cases.length}/${cases.length} 变异均被检出`); process.exit(0); }
console.log(`❌ FAIL · ${bad} 个变异未被检出`); process.exit(1);
