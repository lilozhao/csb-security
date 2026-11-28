# CHANGELOG · csb-security

## v1.1.1（2026-11-28）— P0：末行截断不再静默判绿 + 追加 fsync

### 症状

`_verifyDisk()` 对 JSON 解析失败的行只 `badLines++` 然后继续，最终仍返回 `valid:true`。
账本最后一条因掉电/崩溃只写了一半时，验链会报「完整」——最后一条审计已经损坏/丢失，却没人知道。
叠加 `_appendToDisk` 裸 `appendFileSync` 没有 fsync，崩溃场景正好命中。

### 修复

- `_appendToDisk`：`openSync('a')` + `writeFileSync` + `fsyncSync`（`AUDIT_FSYNC=0` 可显式关闭）。
- `_verifyDisk`：`badLines > 0` 一律返回 `valid:false, reason:'bad_line'`，并报 `brokenAt`/`badLines`。
- 新增回归：坏行判红、末行截断判红、超容量裁剪后磁盘仍完整。
- 并发测试显式 `AUDIT_FSYNC=0`（验链完整性，不验落盘耐久性），避免 /tmp 上 fsync 把 30s 超时打爆。

### 验证

- 全量 `345/345` 通过。
- `audit-chain.test.js` 21/21（含末行截断、超容量假红回归）。

## 未发布（2026-11-28）— 审计锁超时改为拒写（fail-closed）

> 与 v1.1.1 同一批（若琢改了追加侧 fsync 与末行判红，这条改的是**锁超时后的行为**），
> 两块互补、互不重叠，同批合入。

**症状**：`_acquireLock()` 等 2000ms 拿不到锁就 `return null`，`append()` 继续**无锁直写**，
注释自认「可能出现并发分叉」。分叉的是哈希链账本：一旦分叉整条链验不过，
「不可篡改」退化成「一旦并发就作废」。而且它是**静默**的 —— 调用方无从知道这条记录
有没有串行化保证。

**修复**：
- 超时**默认抛错**（`code=AUDIT_LOCK_TIMEOUT`），让调用方知道这次没写成，而不是拿到一个
  看起来成功但没进链的记录。
- 保留逃生通道：确需「宁可写下也不报错」的场景显式设 `CSB_AUDIT_LOCK_DEGRADE=1`，
  且降级时打 `console.error` 留痕。
- 等待时长可由 `CSB_AUDIT_LOCK_TIMEOUT_MS` 调（默认 10s；原 2s 对慢盘偏短）。

**验证**：`test/test-audit-lock-failclosed.js` 4 项全通过；同一套测试打旧版实现 → T1/T4 红
（旧版「没有抛错」且「拒写却落盘 1 行」）。既有 `test-audit-concurrency.js` 8 项、
`test-audit-log.js` 13 项仍全绿，未误伤正常路径。

## v1.1.0（2026-11-03）— E2E 三态 + 验签不再默认通过（P0-4）

### 背景

本仓 `lib/transport/e2e-encryption.js` 是**权威实现**（`csb-a2a-aip/security-adapter.js` 优先加载本仓），
所以 P0-4 的三态改造必须落在这里 —— 改 a2a-aip 那份 legacy 拷贝不生效。

三处假绿（详见 `csb-a2a-aip/docs/e2e-honest-degrade-p0-4.md`）：
出站只置布尔不加密 · `/health` 按 enabled 报绿 · 无密钥时验签直接通过。

### 变更

- 新增 `getStatus()` → `{status, reason}`，三态：`enabled` / `degraded` / `disabled`
- 新增 `verifySignatureDetailed()` → `{valid, reason}`，四种 reason：`no_master_key` / `signature_missing` / `signature_length_mismatch` / `signature_mismatch`
- `verifySignature()` 改回布尔语义，**无密钥不再 return true**
- `getStats()` 增 `status` / `reason` / `outboundEncrypted`；`enabled` 保留但语义收紧为「有主密钥」
- `encrypt()` 无密钥时返回体带 `reason: 'no_master_key'`
- 构造时 `outboundEncrypted=true` 但无主密钥 → 抛错
- 导出 `E2E_STATUS` 常量

### ⚠️ 破坏性变更

`verifySignature()` 原来在**无密钥或无签名时返回 `true`**（等于签名形同虚设），现在返回 `false`。
全仓排查：无生产调用方依赖旧行为（只有本仓单测，且它测的是「有密钥 + 有签名」的正反例）。
需要区分原因的调用方改用 `verifySignatureDetailed()`。

### 判据

`npm test` → **337/337 全绿**；`test/test-e2e-encryption.js` **17/17**（新增 9 条：三态三分 · 反向自测 · 不变量 · 假绿消除 ×3 · 回归）

## v1.0.1（2026-10-24）— UAC 验签错误三分：不再把配置问题读成签名问题

### 背景
与明德重做五步握手时，`proof` 阶段对方返回 `uac_invalid: bad_public_key`。
`bad_public_key` 只在 `crypto.createPublicKey` 抛异常时出现——它表示**用户公钥本身不可用**，
却极易被读成「签名不匹配」，浪费一整轮排查（今日实际发生）。

### 修复
`lib/authz/uac.js` `verifyUAC()` 把三种情形分开：

| 情形 | 返回 | 含义 |
|---|---|---|
| `userPublicKey` 为空/undefined | `missing_user_public_key` | 没配（A2A_SECURITY_HANDSHAKE_USER_PUBKEY 缺失） |
| 解析抛异常 | `bad_public_key` + `detail`（原始错误信息） | 配了但不可用（路径错/非 JWK/类型不对） |
| 解析成功但验签失败 | `bad_signature` | 真正的签名不匹配 |

### 判据
- 新增 3 条测试：三类错误互不混同（`test/test-uac.js` 13/13）
- 全量回归 318/318

### 兼容性
只新增错误码与 `detail` 字段，成功路径不变；调用方按 `error` 分支处理的逻辑无需改动。
