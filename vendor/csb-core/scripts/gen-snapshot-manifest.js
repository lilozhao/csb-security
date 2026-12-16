#!/usr/bin/env node
'use strict';
/**
 * gen-snapshot-manifest.js —— 生成 snapshot-manifest.json（发布体哈希清单）
 *
 * 为什么需要它（2026-12-16 · 明德/墨丘 问「core-drift-gate / closure-gate 在哪」）：
 *   那两条门禁在若兰工作区里、依赖 config/core-mirror-manifest.json（17 对改造期旧镜像），
 *   别处根本没有、也搬不过去。方案丁的边界是「快照是拷贝」，所以每个仓都该能自己回答
 *   一句机械可核的话：**「我这份 vendor/csb-core 是不是官方发布体，一字未改」**。
 *   这份清单就是答案：发布体里每个文件的 md5，随包分发，零依赖。
 *
 * 用法：
 *   node scripts/gen-snapshot-manifest.js          # 按当前树重算并写回 snapshot-manifest.json
 *   node scripts/verify-snapshot.js                # 校验（见该脚本）
 *
 * 清单范围：本仓 tracked 的发布文件（排除 .git、node_modules、test/conformance/artifacts、
 * 以及清单自身）。清单本身不进清单 —— 自引用哈希无解，这是设计边界，不是遗漏。
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..');
const MANIFEST = path.join(ROOT, 'snapshot-manifest.json');
const SKIP_DIRS = new Set(['.git', 'node_modules']);
const SKIP_PATH_PREFIXES = ['test/conformance/artifacts/'];

const md5 = (f) => crypto.createHash('md5').update(fs.readFileSync(f)).digest('hex');

function walk(dir, out) {
  for (const name of fs.readdirSync(dir, { withFileTypes: true })) {
    if (name.isDirectory()) {
      if (SKIP_DIRS.has(name.name)) continue;
      walk(path.join(dir, name.name), out);
    } else if (name.isFile()) {
      out.push(path.join(dir, name.name));
    }
  }
}

function rel(p) { return path.relative(ROOT, p).split(path.sep).join('/'); }

const all = [];
walk(ROOT, all);
const files = {};
for (const f of all) {
  const r = rel(f);
  if (r === 'snapshot-manifest.json') continue;
  if (SKIP_PATH_PREFIXES.some((p) => r.startsWith(p))) continue;
  if (r.endsWith('.log') || r.endsWith('.DS_Store')) continue;
  files[r] = md5(f);
}

const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const manifest = {
  _comment: 'csb-core 发布体哈希清单 —— 零依赖，随包分发。校验：node scripts/verify-snapshot.js',
  name: pkg.name,
  version: pkg.version,
  generatedAt: new Date().toISOString(),
  fileCount: Object.keys(files).length,
  files,
};
// 固定键序：files 按路径排序，便于 diff
manifest.files = Object.fromEntries(Object.keys(files).sort().map((k) => [k, files[k]]));
fs.writeFileSync(MANIFEST, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
console.log(`✅ snapshot-manifest.json 已写入：${manifest.fileCount} 个文件 · version=${manifest.version}`);
