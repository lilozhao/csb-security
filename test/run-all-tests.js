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
  { name: 'ledger-canon-v2.js (P0-0b 账本规范化分版本)', file: 'test-ledger-canon-v2.js' }
];

async function runAllTests() {
  console.log('=== CSB-Security M1 全量测试 ===\n');

  let totalPassed = 0;
  let totalFailed = 0;
  let allPassed = true;

  for (const test of tests) {
    console.log(`运行测试: ${test.name}`);
    console.log('─'.repeat(50));

    try {
      const output = execSync(`node ${path.join(__dirname, test.file)}`, {
        encoding: 'utf-8',
        timeout: 30000
      });

      console.log(output);

      const match = output.match(/通过: (\d+)\n失败: (\d+)/);
      if (match) {
        totalPassed += parseInt(match[1]);
        totalFailed += parseInt(match[2]);
      } else {
        // 兼容 "xxx: N passed, M failed" 格式（新增测试模块）
        const alt = output.match(/(\d+) passed, (\d+) failed/);
        if (alt) {
          totalPassed += parseInt(alt[1]);
          totalFailed += parseInt(alt[2]);
        } else {
          console.log(`⚠️ 未识别测试输出格式: ${test.file}`);
        }
      }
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

  if (allPassed && totalFailed === 0) {
    console.log('\n✅ 所有测试通过！');
    process.exit(0);
  } else {
    console.log('\n❌ 存在测试失败！');
    process.exit(1);
  }
}

runAllTests().catch(console.error);
