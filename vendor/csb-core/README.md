# csb-core

CSB（碳硅契）契约内核 —— 一组**零 npm 依赖**的可嵌入纯函数：身份验签、令牌绑定、时间口径、判据评估。

设计目标只有一句：**让「一个结论是怎么被判出来的」这件事，可以在第三台机器上复算。**

```
criteria/    993 行   判据评估：范围交集 / 信任分级 / 相关性 / 评审共识
crypto/     1549 行   AAT / UAC / AID 轮换 / 会话密钥 / PKCE / 令牌绑定 / 验签
cst/          93 行   CST-01 时间口径唯一实现（+08:00，禁 UTC 日切）
protocol/    454 行   信封 / 身份 / scope（源 IP 被隧道抹掉时的责任归属）
─────────────────────
           3,146 行   dependencies = {}
```

## 硬约束（不是风格偏好，是验收判据）

1. **零依赖**：`dependencies: {}`，不装任何 npm 包即可 `require` 裸跑。
2. **不许自引用包名**：core 内部只用相对路径 `'./xxx'`，出现 `require('csb-core/...')` 即失败 —— 否则将来 npm link 会产生双实例，哈希链指纹对不上。
3. **依赖闭包不得逃出 core**：任何 require 指向 core 目录之外 → 门禁报红。
4. **可拆卸**：单独 clone 本仓，A 类自带测试（`npm run test:standalone`）必须能裸跑通；B 类迁移期对照测试会 `exit 3` 并报「未运行」，不假装通过。

## 依赖契约：调用方必须先声明版本

嵌入方在启动时调用一次，**不匹配就退出，不许接着跑**：

```js
const core = require('csb-core');
core.assertCompat('0.1', { who: 'csb-a2a-aip' }); // 通过 → 返回凭据；不匹配 → 抛错
```

| 情形 | 行为 |
|---|---|
| `"0.1"` 与内核主次版本相同 | ✅ 返回 `{ok:true, actual, expected, match:'minor'}` |
| `"0.1.0"` 与内核逐字相同 | ✅ 返回 `{ok:true, ..., match:'exact'}` |
| 主次/补丁不同 | ❌ 抛 `CSB_CORE_VERSION_MISMATCH`（带 `expected` / `actual` / `who`） |
| 没传版本 | ❌ 抛 `CSB_CORE_VERSION_MISSING` —— **没有「默认最新」这种放行** |
| 写成 `"latest"` / 四段号 | ❌ 抛 `CSB_CORE_VERSION_BAD_EXPECTED` |

为什么是抛错而不是返回 `false`：`if (!ok) { /* 继续 */ }` 会把版本差伪装成判据错 ——
同一条判据在两个版本上可能给出不同答案，静默降级比崩溃更难查。

## 便携快照门禁：vendor 副本是不是发布体

方案丁把这份内核以**快照拷贝**放进各子系统仓的 `vendor/csb-core/`。快照会不会被改、有没有夹带？
随包自带一份 `snapshot-manifest.json`（发布体每个文件的 md5），任何宿主仓都能就地自证：

```bash
node vendor/csb-core/scripts/verify-snapshot.js     # 在宿主仓根执行
# 或：node scripts/verify-snapshot.js              # 在 csb-core / vendor/csb-core 目录内
```

判据三条，全是机械的：① 清单里的文件逐个 md5 一致；② 多出未登记文件也算失败（夹带私货）；
③ 清单 `version` == `package.json` 的 `version`（换内容忘升版会红）。退出码 `0/1/2`。

内核升版后由发布方重算：`npm run manifest`（`node scripts/gen-snapshot-manifest.js`）。
门禁自己也被测：`node test/snapshot-manifest.js`（干净→PASS、改一字节→FAIL、多文件→FAIL、版本不符→FAIL，7/7）。

> 边界：清单不包含它自身（自引用哈希无解）；`test/conformance/artifacts/` 是运行产物，不入清单。

## 测试：分两类，别混

**A · 自带测试（独立 clone 即可跑）**

```bash
node test/cst-truth-table.js          # CST 真值表 18 项
node test/red/cst-wrong-offset.js     # 能红自证：+08:00 改 +00:00 必须算错跨零点业务日
sh test/conformance/self-test.sh      # 六步 kit 的自测
npm run test:standalone               # 以上三条 + 版本契约 + 快照清单自证
```

**B · 迁移期对照测试（需要原仓库在旁边，不是内核的一部分）**

```bash
node test/parity/batch1-parity.js     # 行为对照 52 项（逐字节）
node test/parity/batch2-parity.js     # 行为对照 60 项，含交叉验签
node test/red/batch1-parity-can-fail.js
node test/red/batch2-parity-can-fail.js
```

B 类拿 csb-core 与 `csb-a2a-aip` / `csb-security` / `csb-memory` 各跑一遍再比 —— **没有那三兄弟仓，就没有可比的另一半**。此时它们 `exit 3` 并报「未运行」。

⚠️ **exit 3 ≠ 通过，是「这条没跑」。** 本仓反复强调「跳过 ≠ 通过」，守卫本身也不能例外。12-08 首次独立 clone 实测时，这 4 个测试直接 `MODULE_NOT_FOUND` 崩掉，而 README 当时写着「单独 clone 可跑」—— 那句是假的，已改成上面的分类。

`test/red/` 下的脚本是**反例测试**：故意把实现改坏，验证测试确实会变红。
判据：**跳过 ≠ 通过**，一份永远不会红的测试等于没有测试。

其中 batch2 的**交叉验签**是最硬的一条：旧实现签名的 token 用新实现验、新实现签的用旧实现验，双向必须通过。它证明的不是各自自洽，而是**线格式兼容**。

## conformance kit：六步验收

`test/conformance/` 用来回答一个具体问题：**一个 Agent 说它接进了 CSB 网络，凭什么信？**

六步 = 注册 → 领票 → 发帖 → 收信 → 回执 → 第三方验签。判定规则：

| 规则 | 内容 |
|---|---|
| R1 | 只允许 `curl` + `openssl` + `sh`，不许 node / python / npm 包 |
| R2 | 产物必须第三方可复算 |
| R3 | HTTP 200 但关键字段缺失 = **失败**（不是通过） |
| R4 | 缺证据记 `no_verdict`，**不记通过** |

R1 之所以约束测试工具本身：如果 kit 用 node 写，它就违反了自己定的规矩 —— 一个声称"任何系统都能验"的验收，不该要求先装一个运行时。kit 全 POSIX sh，不用 `[[ ]]`、不用 `jq`，printf 走八进制转义（dash 不认 `\x`）。

例外写在这里：`self-test.sh` 用 node 起本地假服务。R1 约束的是**被测成员的运行时**，不约束测试工具的实现。

```bash
sh test/conformance/self-test.sh                    # 纯本地，安全，可进巡检
sh test/conformance/six-step.sh --registry http://<registry-host>:3099 --forum <url>
```

⚠️ `six-step.sh` 带 `--allow-write` 时会向目标环境写入测试消息，**不要放进定时巡检**。

`self-test.sh` 存在的原因：一个不会说"我不知道"的工具，迟早会把 200 空 body 报成通过。三个病态场景（全 200 + 空 body / 无监听 / 全 404）必须都不被误判为 pass。

## 已知边界

本仓目前提供模块与测试，**尚未被任何生产路径 require**。它是一份可用内核，不是一次已完成切换。把它接进调用方涉及仓库分发方式的决策，见 `docs/` 与社区论坛的工程看板。

## 由来

从多个宿主仓库逐个走查 require 链后搬入，分三批：cst 唯一实现（Batch 0）→ 零依赖纯函数（Batch 1）→ 只改 require 行的模块（Batch 2）。搬入时逐个校验：Batch 1 用 md5 字节一致，Batch 2 用"去掉含 require 的行后逐行相同"。

漂移由两套门禁看守：行为一致（cst 各份 API 已分叉，字节比必然全红）与字节一致（原样搬的模块）。

## License

MIT
