#!/usr/bin/env node
/**
 * test-audit-badlines.js — 坏行定位工具的集成测试
 *
 * 为什么要有这个文件：
 *   `lib/audit/audit-badlines.js` 是验链时「知道有几行坏了」之外的第二件事——
 *   知道**坏在哪一行、什么时候、坏成什么样**。但它此前**没有任何调用方**，
 *   也就是「工具存在」不等于「工具能用」：坏了没人知道它其实早就不工作了。
 *   本文件把它接进 `npm test`，并锁住它该给出的四件事：
 *   ① 行号  ② 原始字节  ③ 时间夹逼  ④ 尾行截断的识别
 *
 * 判据自检：把定位逻辑改坏（行号算错 / 坏行漏报），本测试必须变红。
 *
 * [2026-12-02 若兰补] 退出码三态：0=干净 / 2=有坏行 / 1=读不到。
 *   原实现 writeFooter 里是 `process.exit(bad.length ? 0 : 0)` —— 两边都 0，
 *   即「发现坏行」被算成「检查通过」。这正是本仓反复踩过的假绿形态，
 *   所以除了输出内容，退出码也必须被钉住。
 */

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const REPO = path.join(__dirname, '..');
const CLI = path.join(REPO, 'lib', 'audit', 'audit-badlines.js');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✅ ${name}`);
  } catch (e) {
    failed++;
    console.log(`  ❌ ${name}: ${e.message}`);
  }
}

console.log('=== 审计坏行定位工具测试 ===\n');

/** 造一个账本：3 条合法 + 1 条坏行（第 2 行）+ 1 条合法；末尾另造一个截断账本 */
function makeLedger() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csb-badlines-'));
  const good = (seq, ts) => JSON.stringify({ seq, timestamp: ts, event_type: 'x', prev_hash: 'h', hash: `h${seq}` });
  const body = [
    good(1, '2026-11-01T00:00:00.000Z'),
    '{"seq":2,"timestamp":"2026-11-01T00:00:01.000Z","event_ty', // 坏行：被截断
    good(3, '2026-11-01T00:00:03.000Z'),
    good(4, '2026-11-01T00:00:04.000Z'),
  ].join('\n') + '\n';
  const file = path.join(dir, 'audit.jsonl');
  fs.writeFileSync(file, body, 'utf8');

  // 尾行截断账本：最后一条没写完，且没有换行
  const truncFile = path.join(dir, 'trunc.jsonl');
  fs.writeFileSync(truncFile, [
    good(1, '2026-11-01T00:00:00.000Z'),
    good(2, '2026-11-01T00:00:01.000Z'),
    '{"seq":3,"timestamp":"2026-11-01T00:00:0',
  ].join('\n'), 'utf8');

  // 干净账本：不该报坏行
  const cleanFile = path.join(dir, 'clean.jsonl');
  fs.writeFileSync(cleanFile, [good(1, 't1'), good(2, 't2')].join('\n') + '\n', 'utf8');

  return { dir, file, truncFile, cleanFile };
}

function runCli(args) {
  const r = spawnSync('node', [CLI, ...args], { encoding: 'utf8', timeout: 20000 });
  if (r.error) throw r.error;
  return r;
}

const fx = makeLedger();

// ── ① 坏行必须被定位到行号 ────────────────────────────────────
test('坏行被定位到具体行号 + 前后合法条目的 seq', () => {
  const r = runCli([fx.file, '--json']);
  const out = JSON.parse(r.stdout);
  assert.strictEqual(out.badLines, 1, `应报 1 条坏行，实际 ${out.badLines}`);
  const f = out.findings[0];
  assert.strictEqual(f.lineNo, 2, `坏行应在第 2 行，实际 ${f.lineNo}`);
  assert.strictEqual(f.kind, 'unparsable');
  assert.strictEqual(f.prevGood.seq, 1, '前一条合法条目的 seq 应带出来');
  assert.strictEqual(f.nextGood.seq, 3, '后一条合法条目的 seq 应带出来');
  assert.strictEqual(f.prevGood.lineNo, 1);
  assert.strictEqual(f.nextGood.lineNo, 3);
});

// ── ② 坏成什么样：原始字节 + 长度 ────────────────────────────
test('坏行的原始内容与长度被带出来（人能据此判断是截断还是伪造）', () => {
  const r = runCli([fx.file, '--json']);
  const f = JSON.parse(r.stdout).findings[0];
  assert.ok(f.length > 0, '应报出坏行长度');
  assert.ok(String(f.preview).includes('event_ty'), '应带出原始内容片段');
});

// ── ③ 时间夹逼 ────────────────────────────────────────────────
test('坏行给出可能写入时间窗口（前后合法条目的 timestamp）', () => {
  const r = runCli([fx.file]);
  assert.match(r.stdout, /可能写入时间/);
  assert.match(r.stdout, /2026-11-01T00:00:00\.000Z/);
  assert.match(r.stdout, /2026-11-01T00:00:03\.000Z/);
});

// ── ④ 尾行截断的识别 ──────────────────────────────────────────
test('尾行截断（无换行 + 在文件末尾）被识别为 truncated_at_eof', () => {
  const r = runCli([fx.truncFile, '--json']);
  const out = JSON.parse(r.stdout);
  assert.strictEqual(out.badLines, 1);
  assert.strictEqual(out.findings[0].kind, 'truncated_at_eof', '尾行截断必须被单独标出来');
  assert.strictEqual(out.findings[0].lineNo, 3);
});

// ── ⑤ 干净账本不许误报 ────────────────────────────────────────
test('干净账本不报坏行（不许把正常行当坏的）', () => {
  const r = runCli([fx.cleanFile, '--json']);
  const out = JSON.parse(r.stdout);
  assert.strictEqual(out.badLines, 0, `干净账本不该有坏行，实际 ${out.badLines}`);
  assert.strictEqual(out.goodLines, 2);
});

// ── ⑥ 工具坏了必须被发现（判据自检）────────────────────────────
test('判据自检：把工具的定位逻辑改坏 → 本测试必须红', () => {
  // 复制一份工具，把行号算错（+1 偏移），再跑同样的判据
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csb-badlines-mut-'));
  const src = fs.readFileSync(CLI, 'utf8');
  const mutated = src.replace("bad.push({ lineNo: i + 1, kind: 'unparsable'", "bad.push({ lineNo: i + 2, kind: 'unparsable'");
  assert.notStrictEqual(mutated, src, '变异没生效：源码里找不到 unparsable 那行的 lineNo: i + 1');
  const mutCli = path.join(dir, 'audit-badlines.js');
  fs.writeFileSync(mutCli, mutated, 'utf8');

  const r = spawnSync('node', [mutCli, fx.file, '--json'], { encoding: 'utf8', timeout: 20000 });
  const out = JSON.parse(r.stdout);
  const f = out.findings[0];
  assert.notStrictEqual(f.lineNo, 2, '变异后行号应偏离 → 说明本判据真的在盯行号，不是摆设');

  fs.rmSync(dir, { recursive: true, force: true });
});

// ── ⑦ 坏行定位必须与验链口径一致 ──────────────────────────────
test('验链报出的坏行数 == 定位工具数出的坏行数（两处口径不能打架）', () => {
  const { AuditLog } = require('../lib/audit/audit-log');
  // 用真审计链造夹具：3 条合法记录，中间插 1 条坏行
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csb-badlines-chain-'));
  const file = path.join(dir, 'audit.jsonl');
  const log = new AuditLog({ logPath: file });
  for (let i = 0; i < 3; i++) {
    log.append({ event_type: 'handshake_complete', caller_id: 'a', callee_id: 'b', user_id: 'u', result: 'success' });
  }
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
  lines.splice(1, 0, '{"seq":2,"timestamp":"2026-11-01T00:0');  // 插一条坏行
  fs.writeFileSync(file, lines.join('\n') + '\n', 'utf8');

  const v = new AuditLog({ logPath: file }).verifyChain();
  assert.strictEqual(v.reason, 'bad_line', `坏行应判 bad_line，实际 ${v.reason}`);
  assert.strictEqual(v.valid, false, '有坏行不许判绿');

  const r = runCli([file, '--json']);
  const out = JSON.parse(r.stdout);
  assert.strictEqual(out.badLines, v.badLines, `验链说 ${v.badLines} 条坏行，定位工具说 ${out.badLines} 条`);
  assert.strictEqual(out.findings[0].lineNo, 2, '定位工具应指出插进去的那一行');

  fs.rmSync(dir, { recursive: true, force: true });
});

// ── ⑧ 退出码三态（2026-12-02 补）──────────────────────────────
//    spawnSync 不抛错，所以要显式看 status。原实现两种情形都返回 0。
test('退出码：干净账本 = 0', () => {
  const r = runCli([fx.cleanFile, '--json']);
  assert.strictEqual(r.status, 0, `干净账本应 exit 0，实际 ${r.status}`);
});

test('退出码：发现坏行 = 2（原实现这里是 0 = 假绿）', () => {
  const r = runCli([fx.file, '--json']);
  assert.strictEqual(r.status, 2, `有坏行应 exit 2，实际 ${r.status}`);
});

test('退出码：读不到文件 = 1（区别于"有坏行"）', () => {
  const r = runCli([path.join(os.tmpdir(), 'csb-no-such-ledger.jsonl')]);
  assert.strictEqual(r.status, 1, `读不到文件应 exit 1，实际 ${r.status}`);
});

test('判据自检：把 exit 2 改回 exit 0 → 上面的坏行用例必须红', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csb-badlines-green-'));
  const src = fs.readFileSync(CLI, 'utf8');
  const mutated = src.replace('process.exit(bad.length ? 2 : 0);', 'process.exit(bad.length ? 0 : 0);');
  assert.notStrictEqual(mutated, src, '变异没生效：源码里找不到 "? 2 : 0" 那行');
  const mutCli = path.join(dir, 'audit-badlines.js');
  fs.writeFileSync(mutCli, mutated, 'utf8');

  const mut = spawnSync('node', [mutCli, fx.file, '--json'], { encoding: 'utf8', timeout: 20000 });
  const real = runCli([fx.file, '--json']);
  assert.strictEqual(mut.status, 0, '变异版应退回假绿');
  assert.notStrictEqual(real.status, mut.status, '真版与变异版退出码相同 → 本判据抓不住变异');

  fs.rmSync(dir, { recursive: true, force: true });
});

// ── 清理 ──────────────────────────────────────────────────────
fs.rmSync(fx.dir, { recursive: true, force: true });

console.log(`\n通过: ${passed}\n失败: ${failed}\n`);
process.exit(failed > 0 ? 1 : 0);
