#!/usr/bin/env node
'use strict';
/**
 * test/snapshot-manifest.js —— 便携快照门禁（scripts/verify-snapshot.js）的自证
 *
 * 判据自检（照本仓规矩：门禁自己也要能被证明会红）：
 *   ① 干净副本 → PASS（exit 0）
 *   ② 改一个字节 → FAIL（exit 1），且报出是哪个文件
 *   ③ 多一个未登记文件 → FAIL（exit 1）
 *   ④ 清单 version 与 package.json 不一致 → FAIL（exit 1）
 *
 * 为什么值得测：一条永不报红的门禁比没有门禁更坏 —— 它会替分叉背书。
 *
 * 用法: node test/snapshot-manifest.js
 */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const VERIFY = path.join(ROOT, 'scripts', 'verify-snapshot.js');
const SKIP = new Set(['.git', 'node_modules']);

let pass = 0, fail = 0;
function ok(name, cond, detail) {
  if (cond) { pass++; console.log(`  ✅ ${name}`); }
  else { fail++; console.log(`  ❌ ${name}${detail ? ` — ${detail}` : ''}`); }
}

function copyTree(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
    if (SKIP.has(ent.name)) continue;
    const s = path.join(src, ent.name), d = path.join(dst, ent.name);
    if (ent.isDirectory()) copyTree(s, d);
    else if (ent.isFile()) fs.copyFileSync(s, d);
  }
}

function run(dir) {
  const r = spawnSync(process.execPath, [VERIFY, '--root', dir, '--quiet'], { encoding: 'utf8' });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

function freshCopy(tag) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `csb-core-snap-${tag}-`));
  copyTree(ROOT, dir);
  // 清掉运行产物（verify 忽略它们，但副本不该带着走）
  fs.rmSync(path.join(dir, 'test', 'conformance', 'artifacts'), { recursive: true, force: true });
  return dir;
}

console.log('便携快照门禁 · 自证（verify-snapshot.js）');
ok('清单存在且 40+ 文件', fs.existsSync(path.join(ROOT, 'snapshot-manifest.json')) &&
  Object.keys(JSON.parse(fs.readFileSync(path.join(ROOT, 'snapshot-manifest.json'), 'utf8')).files).length >= 40);

// ① 干净副本
{
  const dir = freshCopy('clean');
  const r = run(dir);
  ok('① 干净副本 → PASS(0)', r.code === 0, `exit=${r.code} ${r.out.trim()}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

// ② 改一个字节
{
  const dir = freshCopy('mut');
  const target = path.join(dir, 'cst', 'index.js');
  fs.appendFileSync(target, '\n');
  const r = run(dir);
  ok('② 改一字节 → FAIL(1)', r.code === 1, `exit=${r.code}`);
  ok('② 报出被改的文件名', r.out.includes('cst/index.js'), r.out.trim().slice(0, 200));
  fs.rmSync(dir, { recursive: true, force: true });
}

// ③ 多一个未登记文件
{
  const dir = freshCopy('extra');
  fs.writeFileSync(path.join(dir, 'criteria', 'sneaky.js'), '// 私货\n');
  const r = run(dir);
  ok('③ 多出未登记文件 → FAIL(1)', r.code === 1, `exit=${r.code}`);
  ok('③ 报出多出的文件名', r.out.includes('sneaky.js'), r.out.trim().slice(0, 200));
  fs.rmSync(dir, { recursive: true, force: true });
}

// ④ 版本交叉核对（只改清单 version —— 不动文件，隔离出这一条判据）
{
  const dir = freshCopy('ver');
  const mp = path.join(dir, 'snapshot-manifest.json');
  const m = JSON.parse(fs.readFileSync(mp, 'utf8'));
  m.version = '9.9.9';
  fs.writeFileSync(mp, JSON.stringify(m, null, 2) + '\n');
  const r = run(dir);
  ok('④ 版本不一致 → FAIL(1)', r.code === 1, `exit=${r.code}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

console.log(`\n通过 ${pass} · 失败 ${fail}`);
process.exit(fail ? 1 : 0);
