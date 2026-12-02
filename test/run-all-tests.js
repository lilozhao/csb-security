#!/usr/bin/env node
/**
 * run-all-tests.js — CSB-Security M1 全量测试运行器
 *
 * 运行所有单元测试
 * 用法: node run-all-tests.js
 */

const { execSync } = require('child_process');
const path = require('path');

const tests = [
  { name: 'aid.js (Layer 1 身份)', file: 'test-aid.js' },
  { name: 'aat.js (Layer 1 身份)', file: 'test-aat.js' },
  { name: 'key-rotation.js (Layer 1 密钥轮换)', file: 'test-key-rotation.js' },
  { name: 'trust-level.js (Layer 2 信任等级)', file: 'test-trust-level.js' },
  { name: 'reputation.js (Layer 2 声誉)', file: 'test-reputation.js' },
  { name: 'uac.js (Layer 2 用户授权凭证)', file: 'test-uac.js' },
  { name: 'scope-intersection.js (Layer 2 权限交集)', file: 'test-scope-intersection.js' },
  { name: 'handshake.js (五步握手)', file: 'test-handshake.js' },
  { name: 'e2e-encryption.js (Layer 3 加密)', file: 'test-e2e-encryption.js' },
  { name: 'session-keys.js (Layer 3 会话密钥)', file: 'test-session-keys.js' },
  { name: 'token-binding.js (Layer 3 Token 绑定)', file: 'test-token-binding.js' },
  { name: 'pkce.js (Layer 3 PKCE)', file: 'test-pkce.js' },
  { name: 'audit-log.js (Layer 5 哈希链审计)', file: 'test-audit-log.js' },
  // [2026-11-29 补] 坏行定位工具此前**没有任何调用方** —— 工具存在 ≠ 工具能用。
  //   现在接进主测试路径：坏行能被定位到行号+seq，且定位口径与验链口径一致。
  { name: 'audit-badlines.js (坏行定位工具接入主路径)', file: 'test-audit-badlines.js' },
  { name: 'audit-concurrency.js (哈希链并发不断链)', file: 'test-audit-concurrency.js' },
  { name: 'tamper-check.js (Layer 5 篡改校验)', file: 'test-tamper-check.js' },
  { name: 'replay-guard.js (Layer 4 重放防护)', file: 'test-replay-guard.js' },
  { name: 'rate-limiter.js (Layer 4 限流+异常检测)', file: 'test-rate-limiter.js' },
  { name: 'anomaly-detector.js (Layer 4 异常检测)', file: 'test-anomaly-detector.js' },
  { name: 'verify-signature.js (P0-3 D1 验证签名)', file: 'test-verify-signature.js' },
  { name: 'verif-log.js (P0-3 D1 上链存证)', file: 'test-verif-log.js' },
  { name: 'validator-reputation.js (P0-3 D4 信誉衰减)', file: 'test-validator-reputation.js' },
  // 信任升级 P0 骨架（2026-09-11）：输出格式为 "trust-p0: N passed, M failed"
  { name: 'trust-p0.test.js (信任升级 P0：账本/派生/采集器)', file: 'trust-p0.test.js', altFormat: true },
  // 宪章第十四条落地（2026-10-21 · Harness² 对照表 P0 #3）
  { name: 'protected-segments.js (14.1/14.2 只读区段+指纹)', file: 'test-protected-segments.js' },
  { name: 'self-mod-audit.js (14.9/14.10/14.12 自我修改审计)', file: 'test-self-mod-audit.js' },
  // 红线 2 落码（2026-10-21 · Harness² 对照表 §4 红线 2）
  { name: 'h0-fingerprint-guard.js (H0 前后 C1/C2 指纹一致否则拒启)', file: 'test-h0-fingerprint-guard.js' },
  // P0-0b（2026-11-02）：信任账本规范化盲区修复 —— v2 含嵌套字段，v1 兼容
  { name: 'ledger-canon-v2.js (P0-0b 账本规范化分版本)', file: 'test-ledger-canon-v2.js' },
  // A-11（2026-12-02）：三个「守 P0 里程碑却不在闸门里」的套件 —— 不登记就等于 CI 不覆盖
  { name: 'audit-lock-failclosed.js (锁超时 fail-closed)', file: 'test-audit-lock-failclosed.js' },
  { name: 'rotate-and-pin-conflict.js (换钥未声明必须非 0 且 pin 表不动)', file: 'test-rotate-and-pin-conflict.js', timeout: 180000 },
  // S-16 / S-17（2026-12-02）：门面与两个「零测试」文件进闸门
  { name: 'facade.js (lib/index.js 公共门面)', file: 'test-facade.js' },
  { name: 'audit-chain.js (验链能报红自测)', file: 'test-audit-chain.js' }
  // 注：test-audit-badlines.js 已由若琢在 11-29 登记（见上方条目），此处不重复登记。
];

async function runAllTests() {
  console.log('=== CSB-Security M1 全量测试 ===\n');

  let totalPassed = 0;
  let totalFailed = 0;
  let allPassed = true;
  const unaccounted = [];   // 输出解析不到用例数的文件（账对不上，必须报）

  for (const test of tests) {
    console.log(`运行测试: ${test.name}`);
    console.log('─'.repeat(50));

    try {
      const output = execSync(`node ${path.join(__dirname, test.file)}`, {
        encoding: 'utf-8',
        timeout: test.timeout || 30000
      });

      console.log(output);

      // ── 汇总解析：三种口径，按顺序取第一个能解析的 ────────────────
      //
      // 为什么写成这样（2026-12-02 第三次踩同一个坑）：
      //   原实现只认 `通过: N\n失败: M` 这一种排版（换行分隔）。
      //   新测试写成 `通过: N  失败: M`（同一行）就解析不到，
      //   于是 32 个用例被**静默计 0**，总数 408 看起来"没错"，其实少算。
      //   「绿灯没错、数字在说谎」在本仓已发生三次（11-29 / 12-02 / 今天）。
      //   现在：多认几种排版 → 再不行按 ✅/❌ 行逐条数 → 都解析不到就**判失败**，
      //   不许让「没算清」混进「全绿」。
      let gotP = null, gotF = null;

      // ① 显式汇总：允许换行或空格分隔
      let m = output.match(/通过[:：]\s*(\d+)[\s\S]{0,8}?失败[:：]\s*(\d+)/);
      if (m) { gotP = +m[1]; gotF = +m[2]; }

      // ② "xxx: N passed, M failed" / "N passed, M failed"
      if (gotP === null) {
        m = output.match(/(\d+)\s*passed[,，]?\s*(\d+)\s*failed/i);
        if (m) { gotP = +m[1]; gotF = +m[2]; }
      }

      // ②b "审计验链自测：21/21 通过" —— 分子/分母式（passed/total）
      //     漏了这一种，audit-chain.js 的 21 例就只剩兜底数到的 1 行 ✅（少算 20）
      if (gotP === null) {
        m = output.match(/(\d+)\s*\/\s*(\d+)\s*通过/);
        if (m) { gotP = +m[1]; gotF = Math.max(0, +m[2] - +m[1]); }
      }

      // ③ "结果: N 通过 · M 失败" / "ℹ pass N" / "ℹ fail M"（node:test 口径）
      if (gotP === null) {
        const p1 = output.match(/ℹ pass (\d+)/);
        const f1 = output.match(/ℹ fail (\d+)/);
        if (p1 || f1) { gotP = +(p1 ? p1[1] : 0); gotF = +(f1 ? f1[1] : 0); }
      }

      // ④ 兜底：逐条数 ✅ / ❌ 标记行（大多数套件每条用例打一行）
      if (gotP === null) {
        const okLines = (output.match(/^\s*✅/gm) || []).length;
        const badLines = (output.match(/^\s*❌/gm) || []).length;
        if (okLines + badLines > 0) { gotP = okLines; gotF = badLines; }
      }

      if (gotP === null) {
        // 解析不到 ≠ 0 个用例。这是「账没对上」，必须让汇总失败，不能静默当 0。
        console.log(`❌ 未识别测试输出格式（用例数未知，不许当 0）: ${test.file}`);
        unaccounted.push(test.file);
        allPassed = false;
        continue;
      }

      totalPassed += gotP;
      totalFailed += gotF;
      // 每个文件的用例数都露出来：数字对不上时，第一眼看得出是哪个文件少算了
      console.log(`  ↳ 计入 ${gotP} 通过 / ${gotF} 失败`);
    } catch (error) {
      console.log(`❌ 测试失败: ${error.message}`);
      allPassed = false;
      totalFailed++;
    }

    console.log('');
  }

  console.log('═'.repeat(50));
  console.log('=== 汇总结果 ===');
  console.log(`总通过: ${totalPassed}`);
  console.log(`总失败: ${totalFailed}`);
  console.log(`总计: ${totalPassed + totalFailed}`);
  console.log(`通过率: ${((totalPassed / (totalPassed + totalFailed)) * 100).toFixed(1)}%`);
  if (unaccounted.length) {
    console.log(`\n⚠️ 有 ${unaccounted.length} 个文件用例数未计入（账对不上 = 不算通过）:`);
    for (const f of unaccounted) console.log(`   · ${f}`);
  }

  if (allPassed && totalFailed === 0) {
    console.log('\n✅ 所有测试通过！');
    process.exit(0);
  } else {
    console.log('\n❌ 存在测试失败！');
    process.exit(1);
  }
}

runAllTests().catch(console.error);
