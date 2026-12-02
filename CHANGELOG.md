# CHANGELOG · csb-security

## v1.2.1（2026-12-02）— CST 时区口径收口（CST-01）

一澜 2026-12-02 定：CSB 一切落盘时间与日切用 CST（UTC+8），不用 UTC。

- 新增 `lib/cst.js`（偏移写死 +08:00，`CSB_BUSINESS_TZ_OFFSET` 可覆盖；不读进程 TZ）
- 12 个文件 29 处 `new Date().toISOString()` / `toISOString().slice(0,10)` 收敛为 `cstNow()/cstIso()/businessDayOf()`
- `test/test-validator-reputation.js` 期望值改 `cstIso()`（原断言 UTC 尾缀 Z，改口径后必红）
- 闸门 `check-cst-timezone.js --root .` → 0 违规；npm test 445/445

## v1.2.0（2026-12-02）— 回应知薇 11-29 评审：17 条 findings 全修

> 评审原话：「它证明了你有一把私钥，没证明这把私钥属于谁。」
> 本版把「签的东西」和「要证明的东西」对齐：令牌绑主体、限定范围、身份有锚。

### P0
- **A-01** 握手 Level 0 不再回显请求体自带的 `directSession`（原先在 callee 比对/时间戳/nonce/AAT 校验**之前**直接返回，实测回显 `scopes_granted:["*","memory:write","delegate"]`）。
  现在：level 0 仅限同用户内部会话，会话由**被叫方**按自己策略生成，跨机一律 `level0_forbidden`；`initiate()` 拒绝发起 level 0。
- **A-02** `caller_id` 与 `AAT.iss`、`callerAID.agent_id` 三处一致硬校验，任一不符 `caller_mismatch`。
  顺序也改了：**先**比对身份再验签 —— 原先验签用的是攻击者自己提供的公钥，后面所有检查都在验攻击者自己。

### P1
- **A-03** AAT 加 `iss` 绑定（`expectedIssuer`）、TTL 上限 `MAX_TTL=3600s`、禁止 `aud='*'`（签发与校验两侧都拒，外来令牌同样拦）。
- **A-04** AID 新增 `verifyAIDWithPin()`（TOFU + 显式轮换声明），`validateAID` 校验 `expires_at` 且缺该字段即拒 —— 过期身份不再永久有效。
- **A-05** 签名分档：`signMessage(p, {signerPrivateKey})` 走 Ed25519（只凭公钥可验，不可否认），HMAC 路径显式标注 `non_repudiable:false`；PSK 派生密钥的信任域边界写进注释。
- **A-06** `bindToken` 强制 secret（无 secret 的绑定值 = 公开元组哈希，任何人可算）；`verifyBinding(a,b,secret)` 透传 secret，缺失直接 `missing_secret`。
- **A-07** 会话密钥加**身份绑定**：双方 AID 长期私钥对 transcript（双方 agent_id + 两 nonce + 两临时公钥）签名，中间人换公钥即 `identity_binding_failed`。
- **A-08** 证据账本：seq/prev_hash 以**磁盘末行**为准（不再用内存长度）、文件锁 + fsync、锁超时 fail-closed；`TrustStore.replay` 只采信**已验签**条目，拒收项留痕到 `_rejectedEntries`（不静默丢弃）。
- **A-09** 限流桶键改由**已验签身份**派生；未验签流量统一按 IP 计桶（实测：200 个伪造 agentId → 200/200 放行的路径已封）；replay 缓存加硬淘汰（不再只删过期项 → nonce 洪水 OOM）。
- **A-11** `run-all-tests.js` 补登记 3 个「守 P0 却不在闸门里」的套件；**汇总解析器**重写（见下）。

### P2
- **A-10** 审计落盘失败不再「打印一行仍返回成功」→ 默认抛 `AUDIT_DISK_WRITE_FAILED`（`CSB_AUDIT_DEGRADE=1` 才降级且留痕）；锁等待自旋改 `Atomics.wait`（不再 CPU 空转钉死事件循环）。
- **A-12** `test-handshake.js` 不再把 Level 0 直连固化为规格，改为断言「必须拒绝」，并补外部 `directSession` 复现负例。
- **A-13** 三个脚本去掉写死 `/home/node/...` 与本机拓扑：路径按 `__dirname` 解析，地址/端口走环境变量。
- **A-14** `.gitignore` 原 `data/*.bak-*` 匹配不到 `data/*.bak.2026xxxx`（点号），旧公钥备份已 `git rm --cached`；现在 `. - _` 三种分隔符全覆盖。
- **A-15** AID 签名改用**规范化序列化**（键名递归排序）；验签新口径优先、旧口径兼容并显式标注 `canonical:'legacy'`。
- **S-16** 新增 `test/test-facade.js`：67 个门面导出逐一验存在、与深引**同引用**（防两份模块实例）、经门面跑通主链路；`audit-chain.test.js` 从 `lib/audit/` 移到 `test/`。
- **S-17** `audit-badlines.js` 拆出 `analyze()` 可测函数，退出码修正为 0=干净 / 2=有坏行 / 1=读不到（原 `exit(bad.length?0:0)` 两边都 0 = 永远绿）。
  若琢 11-29 已为它写了集成测试（7 例，覆盖行号/原始字节/时间夹逼/尾行截断/口径一致），本版在其后追加 4 例退出码三态 + 一条变异自检，合并为同一文件。

### ⚠️ 测量口径修正（本版最该记住的一条）

`run-all-tests.js` 的汇总解析器只认 `通过: N\n失败: M` 一种排版。本轮新增测试写成同行两空格分隔 → **32 个用例被静默计 0**，总数 408「看起来没错」。
更早的 `audit-chain.js` 打成 `21/21 通过` → 只被兜底数到 1 行 ✅，**少算 20**。
修法：多口径解析（换行/同行、`N passed`、`N/M 通过`、`ℹ pass`）+ ✅/❌ 行兜底 + **解析不到就判失败**（不许把「没算清」混进全绿）+ 每个文件打印「计入 N 通过 / M 失败」。
修后真实 **445/445**（此前对外报的 408、440 都是少算的：408 → 补 32 例同行格式 → 440 → 补 audit-chain 的 21/21 口径 + 若琢 11-29 的 7 例 → 445）。

> 同一形态的错在 11-29、12-02 已各犯一次。这次不改「某个格式」，改的是**判据**：
> 新增任何输出格式必须同步汇总解析器；汇总器解析不到必须非零退出。

### 验证
- 全量 **445/445** 通过（31 个套件，零 skip/only）。
- 每个 finding 都有对应负例；关键几条带**变异自检**（把修复改回去，测试必须红）。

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
