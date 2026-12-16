'use strict';
/**
 * test/lib/needs-siblings.js —— 迁移期对照测试的前置守卫
 *
 * 为什么要有：Batch1/Batch2 的「行为对照」和它们的「能红自证」，本质是
 * **拿 csb-core 和原仓库各跑一遍再比**。没有原仓库，就没有可比的另一半。
 *
 * 12-08 独立 clone 实测：这 4 个测试在干净目录里全部 MODULE_NOT_FOUND
 * （它们按 `../../../<源仓>` 找旧实现）。当时 README 却写着「单独 clone 可跑」
 * —— 那是假话。修文档不如把话说清楚：**这些测试是迁移期的，不是内核的。**
 *
 * 退出码约定（重要）：
 *   0 = 通过   1 = 失败   **3 = 未运行（缺兄弟仓）**
 * 3 不是 0。跳过 ≠ 通过 —— 这是本项目反复犯过的错，别再犯一次。
 */
const fs = require('fs');
const path = require('path');

/**
 * @param {string} workspaceRoot  兄弟仓所在的上一级目录
 * @param {string[]} required     需要的兄弟仓目录名
 * @param {string} label          测试名，用于输出
 */
function guardSiblings(workspaceRoot, required, label) {
  const missing = required.filter((d) => !fs.existsSync(path.join(workspaceRoot, d)));
  if (missing.length === 0) return;
  console.log(`⏭️  ${label}：未运行（exit 3）`);
  console.log(`   缺少兄弟仓：${missing.join(' / ')}`);
  console.log('   这是迁移期对照测试，需要原实现作为比较对象。');
  console.log(`   ⚠️ exit 3 = 未运行，**不是通过**。要在完整工作区里跑：`);
  console.log(`      node <本仓>/test/...  ← 本仓需放在工作区根下`);
  process.exit(3);
}

module.exports = { guardSiblings };
