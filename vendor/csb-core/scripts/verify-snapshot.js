#!/usr/bin/env node
'use strict';
/**
 * verify-snapshot.js —— 便携快照门禁：这份 csb-core（或 vendor/csb-core）是不是官方发布体
 *
 * 为什么（2026-12-16）：
 *   明德、墨丘 都问了同一句：「通知第 3 步的 core-drift-gate / closure-gate 找不到」。
 *   答：那两条在若兰工作区、依赖她这边的 manifest，搬不过来。于是补这一条**随包走**的：
 *   清单 snapshot-manifest.json（发布体每个文件的 md5）就在包里，任何宿主仓 git pull 即有，
 *   不需要若兰的工作区、不需要网络、不需要 npm install。
 *
 * 判据（三条，全部机械）：
 *   ① 清单里的每个文件都在，且 md5 与清单逐字一致（改一个字节就红）
 *   ② 多出来的文件（清单里没有的）也报红 —— 快照被掺了私货同样算漂移
 *   ③ version 交叉核对：清单 version == package.json version（防止「换了内容忘了升版」）
 *
 * 用法：
 *   node scripts/verify-snapshot.js                  # 校验本目录（脚本所在包的根）
 *   node vendor/csb-core/scripts/verify-snapshot.js  # 从宿主仓校验 vendor 快照
 *   node scripts/verify-snapshot.js --root <dir>     # 指定目录
 *   node scripts/verify-snapshot.js --quiet          # 只出结论行
 *
 * 退出码：0 通过 / 1 不一致 / 2 读不到清单或用法错
 * 忽略：.git/ · node_modules/ · test/conformance/artifacts/（运行产物，不入清单）
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const argRoot = (() => {
  const i = process.argv.indexOf('--root');
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : null;
})();
const ROOT = argRoot ? path.resolve(argRoot) : path.resolve(__dirname, '..');
const QUIET = process.argv.includes('--quiet');
const MANIFEST = path.join(ROOT, 'snapshot-manifest.json');
const SKIP_DIRS = new Set(['.git', 'node_modules']);
const SKIP_PATH_PREFIXES = ['test/conformance/artifacts/'];

const md5 = (f) => crypto.createHash('md5').update(fs.readFileSync(f)).digest('hex');
const rel = (p) => path.relative(ROOT, p).split(path.sep).join('/');

if (!fs.existsSync(MANIFEST)) {
  console.error(`❌ 读不到清单：${MANIFEST}\n   这份快照缺 snapshot-manifest.json（或 --root 指错了）。`);
  process.exit(2);
}

let manifest;
try {
  manifest = JSON.parse(fs.readFileSync(MANIFEST, 'utf8'));
} catch (e) {
  console.error(`❌ 清单不是合法 JSON：${e.message}`);
  process.exit(2);
}
if (!manifest.files || typeof manifest.files !== 'object') {
  console.error('❌ 清单缺 files 字段');
  process.exit(2);
}

function walk(dir, out) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.isDirectory()) {
      if (SKIP_DIRS.has(ent.name)) continue;
      walk(path.join(dir, ent.name), out);
    } else if (ent.isFile()) {
      out.push(path.join(dir, ent.name));
    }
  }
}

const actual = [];
walk(ROOT, actual);
const actualMap = {};
for (const f of actual) {
  const r = rel(f);
  if (r === 'snapshot-manifest.json') continue;
  if (SKIP_PATH_PREFIXES.some((p) => r.startsWith(p))) continue;
  if (r.endsWith('.log') || r.endsWith('.DS_Store')) continue;
  actualMap[r] = md5(f);
}

const missing = [], changed = [], extra = [];
for (const [r, want] of Object.entries(manifest.files)) {
  if (!(r in actualMap)) missing.push(r);
  else if (actualMap[r] !== want) changed.push({ r, want, got: actualMap[r] });
}
for (const r of Object.keys(actualMap)) {
  if (!(r in manifest.files)) extra.push(r);
}

let versionNote = '';
let versionOk = true;
try {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  if (pkg.version !== manifest.version) {
    versionOk = false;
    versionNote = `清单 version=${manifest.version} ≠ package.json version=${pkg.version}`;
  }
} catch (e) {
  versionOk = false;
  versionNote = `读不到 package.json：${e.message}`;
}

const ok = missing.length === 0 && changed.length === 0 && extra.length === 0 && versionOk;

if (!QUIET) {
  console.log('🔍 csb-core 快照校验（便携门禁 · 零依赖）');
  console.log(`   根目录: ${ROOT}`);
  console.log(`   清单:   ${manifest.name || '?'}@${manifest.version} · ${Object.keys(manifest.files).length} 个文件 · 生成于 ${manifest.generatedAt || '?'}`);
  console.log('────────────────────────────────────────────────────');
}
if (changed.length) {
  console.log(`❌ 内容不一致 ${changed.length} 个：`);
  for (const c of changed.slice(0, 20)) console.log(`   ${c.r}  清单=${c.want.slice(0, 8)} 实际=${c.got.slice(0, 8)}`);
  if (changed.length > 20) console.log(`   ……另 ${changed.length - 20} 个`);
}
if (missing.length) {
  console.log(`❌ 缺失 ${missing.length} 个：${missing.slice(0, 20).join(', ')}${missing.length > 20 ? ' …' : ''}`);
}
if (extra.length) {
  console.log(`❌ 多出（清单未登记）${extra.length} 个：${extra.slice(0, 20).join(', ')}${extra.length > 20 ? ' …' : ''}`);
}
if (!versionOk) console.log(`❌ 版本交叉核对失败：${versionNote}`);
if (!QUIET) {
  if (ok) console.log(`✅ ${Object.keys(manifest.files).length} 个文件逐字节一致 · 无缺失 · 无多出 · version=${manifest.version}`);
  console.log('────────────────────────────────────────────────────');
}
console.log(ok ? '✅ PASS' : '❌ FAIL');
process.exit(ok ? 0 : 1);
