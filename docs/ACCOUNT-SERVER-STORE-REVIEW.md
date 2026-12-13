# Account Pool Server Store 实机压测、全量混沌与代码逻辑审查报告

- **审查基线**：`main` `5fd975a`（v1.0.119，合并自 `feat/account-server-store`）
- **修复分支**：`review/account-vault-fixes`（独立工作树 `.worktrees/camoufox-account-vault-fixes`，未合并 `main`、未推送、未上线）
- **远端验收工作区**：`tp5:/root/build-workspaces/camoufox-profile-suite-acct-vault`（与生产 `/opt/camoufox-cloud` 及主工作树完全隔离）
- **环境约束核实**：全程未修改 `farm/state`、未触碰本机真实账号设备目录、未启动任何真实账号浏览器、未安装生产 PostgreSQL、未生成生产主密钥、未同步已安装 App、未触碰主工作树中同事未提交改动（`gemini-auth-helper.xpi`、`google-qr-sms-helper.xpi`、`23:12:10`）。

---

## 一、实机无头压测结果（`tests/fingerprint-chaos.test.mjs`）

在 `tp5` 上设置 `CAMOUFOX_CHAOS_LIVE=1 PING0_GATE=off` 实机执行（仅访问本机 `127.0.0.1` 回环测试服务器，不访问外网）：

| 套件 | 结果 | 耗时 | 实机启动浏览器实例数 | 核心验证内容 |
| :--- | :---: | ---: | ---: | :--- |
| **Chaos Suite 4**（6 机型串行 + 3 路并发） | **PASS** | ~22.6s | **9 个**（6 串行：2×Windows、2×macOS [Apple Silicon + Intel]、2×Linux；+ 3 路并发：`Win32/en-US/America/New_York` + `MacIntel/ja-JP/Asia/Tokyo` + `Linux x86_64/de-DE/Europe/Berlin`） | 跨 OS 硬件/WebGL/locale/timezone 严格隔离，0 LeakWarnings，0 一致性违规 |
| **Chaos Suite 4C**（持久目录多轮浸泡 + SIGKILL 强杀恢复） | **PASS** | ~16.5s | **6 个**（4 轮持久目录浸泡 `win→mac→linux→win-reuse` 校验 IndexedDB 持久化；1 个进程运行中被 `SIGKILL` 强杀；1 个强杀清残锁后立即健康重启） | 活 PID 持锁时 `clearStaleLease` 拒绝清理；`SIGKILL` 后句柄 10s 内收敛、残锁成功回收、持久目录重启 0 违规 |
| **整文件汇总（10 个子套件）** | **10/10 PASS** | **52s** | **共 15 个无头 Camoufox 实例** | 0 失败、0 跳过 |

### 跑完后进程与临时目录清理核查（已确认）
- **浏览器 / Xvfb 进程**：压测结束并复核 `ps -eo pid,ppid,comm,args | grep -E "camoufox|firefox|Xvfb"`，`camoufox`/`firefox` 残留进程数为 **0**；`tp5` 上仅剩 2 个宿主机长期常驻 `Xvfb` 守护进程（`:99` PID 70781、`:88` PID 3995988），与压测前一致，无测试派生残留进程。
- **临时目录**：核查 `/tmp/camoufox-chaos-*`、`/tmp/camoufox-fp-*`、`/tmp/camoufox-vault-*` 数量为 **0**，全部清理干净。

---

## 二、全部 27 套混沌测试逐项结果（修复分支最终复验）

在 `tp5` 独立工作区 `CAMOUFOX_REMOTE_DIR=/root/build-workspaces/camoufox-profile-suite-acct-vault` 下全量执行全部 27 个 `tests/*chaos*.test.mjs` 文件（统一 `PING0_GATE=off` 隔离外网）：

> **关于 `camera-chaos.test.mjs` 的 `CAMOUFOX_CHAOS_LIVE=1` 说明**：该文件里的 `CAMOUFOX_CHAOS_LIVE=1` 含义与 `fingerprint-chaos.test.mjs` 不同——它用于连向本机已运行的桌面 Studio 后端 `http://127.0.0.1:17420`（CI/远端测试环境下无常驻桌面端会报 `ECONNREFUSED`）。其余 26 个混沌文件均开启 `CAMOUFOX_CHAOS_LIVE=1` 执行，`camera-chaos.test.mjs` 按其离线混沌契约执行，全部 27 文件 0 跳过。

| # | 测试文件 | 模式 | 耗时 | 用例数 | 通过 | 失败 | 跳过 | 结论 |
| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| 1 | `tests/account-profile-fingerprint-chaos.test.mjs` | `LIVE=1` | 3s | 10 | 10 | 0 | 0 | PASS |
| 2 | `tests/camera-chaos.test.mjs` | 离线（无本地 17420） | 3s | 5 | 5 | 0 | 0 | PASS |
| 3 | `tests/camera-pack-chaos.test.mjs` | `LIVE=1` | 6s | 7 | 7 | 0 | 0 | PASS |
| 4 | `tests/canvas-randomization-chaos.test.mjs` | `LIVE=1` | 4s | 11 | 11 | 0 | 0 | PASS |
| 5 | `tests/cloud-engine-chaos.test.mjs` | `LIVE=1` | 4s | 5 | 5 | 0 | 0 | PASS |
| 6 | `tests/core-subengines-chaos.test.mjs` | `LIVE=1` | 1s | 11 | 11 | 0 | 0 | PASS |
| 7 | `tests/desktop-sync-engine-chaos.test.mjs` | `LIVE=1` | 4s | 11 | 11 | 0 | 0 | PASS |
| 8 | `tests/farm-engine-chaos.test.mjs` | `LIVE=1` | 10s | 11 | 11 | 0 | 0 | PASS |
| 9 | `tests/fingerprint-chaos.test.mjs` | `LIVE=1`（含 Suite 4/4C） | 52s | 10 | 10 | 0 | 0 | PASS |
| 10 | `tests/fingerprint-telemetry-chaos.test.mjs` | `LIVE=1` | 3s | 11 | 11 | 0 | 0 | PASS |
| 11 | `tests/historical-camera-device-chaos.test.mjs` | `LIVE=1` | 15s | 7 | 7 | 0 | 0 | PASS |
| 12 | `tests/historical-cloud-zstd-packaging-chaos.test.mjs` | `LIVE=1` | 5s | 7 | 7 | 0 | 0 | PASS |
| 13 | `tests/historical-desktop-lifecycle-chaos.test.mjs` | `LIVE=1` | 8s | 8 | 8 | 0 | 0 | PASS |
| 14 | `tests/historical-farm-flow-vision-chaos.test.mjs` | `LIVE=1` | 17s | 12 | 12 | 0 | 0 | PASS |
| 15 | `tests/historical-farm-identity-chaos.test.mjs` | `LIVE=1` | 83s | 8 | 8 | 0 | 0 | PASS |
| 16 | `tests/historical-fingerprint-core-chaos.test.mjs` | `LIVE=1` | 4s | 12 | 12 | 0 | 0 | PASS |
| 17 | `tests/historical-network-geo-firewall-chaos.test.mjs` | `LIVE=1` | 8s | 13 | 13 | 0 | 0 | PASS |
| 18 | `tests/historical-security-updater-chaos.test.mjs` | `LIVE=1` | 6s | 11 | 11 | 0 | 0 | PASS |
| 19 | `tests/historical-traffic-capture-privacy-chaos.test.mjs` | `LIVE=1` | 2s | 9 | 9 | 0 | 0 | PASS |
| 20 | `tests/historical-ziniao-sku-audit-chaos.test.mjs` | `LIVE=1` | 1s | 14 | 14 | 0 | 0 | PASS |
| 21 | `tests/ip-reputation-chaos.test.mjs` | `LIVE=1, PING0_GATE=off` | 12s | 11 | 11 | 0 | 0 | PASS |
| 22 | `tests/local-profile-chaos.test.mjs` | `LIVE=1` | 4s | 9 | 9 | 0 | 0 | PASS |
| 23 | `tests/local-profile-ui-chaos.test.mjs` | `LIVE=1` | 0s | 7 | 7 | 0 | 0 | PASS |
| 24 | `tests/network-proxy-chaos.test.mjs` | `LIVE=1` | 2s | 9 | 9 | 0 | 0 | PASS |
| 25 | `tests/ping0-gate-chaos.test.mjs` | `LIVE=1` | 9s | 8 | 8 | 0 | 0 | PASS |
| 26 | `tests/runtime-concurrency-chaos.test.mjs` | `LIVE=1` | 4s | 6 | 6 | 0 | 0 | PASS |
| 27 | `tests/telemetry-camera-gating-chaos.test.mjs` | `LIVE=1` | 1s | 6 | 6 | 0 | 0 | PASS |
| **合计** | **27 个混沌测试文件** | — | **4m32s** | **249** | **249** | **0** | **0** | **27/27 PASS** |

---

## 三、代码与业务逻辑审查发现（按严重程度排列）

审查覆盖全部 4 个子系统：服务端 Vault（`ops/cloud-server/account-vault-*`、`migrations/`、`gateway.mjs`）、桌面端与前端（`fingerprint/desktop/account-*`、`cloud-bridge.mjs`、`server.mjs`、`AccountsView.tsx`、`MaskedSecretCell.tsx`）、Farm 模块（`farm/core/account-outbox.mjs`、`account-profile.mjs`）及运维脚本（`ops/scripts/migrate-to-server.mjs`、`export-from-server.mjs`、`account-sync-reconcile.mjs`、`bootstrap-workstation.mjs`、`open-account.mjs`、`ops/scripts/vault-ops/*`）。

### 3.1 确认的 Bug（全部已修复并补齐回归测试）

#### P0（严重：安全边界、跨机双开/数据损坏、主密钥/备份事故）

| 编号 | 位置 | 触发条件与后果 | 修复方案 | 对应回归测试 |
| :--- | :--- | :--- | :--- | :--- |
| **B-01** | `fingerprint/desktop/account-session-keeper.mjs`、`account-ops-runner.mjs` | **心跳失活/租约被抢后脑裂双开**：此前心跳收到 401/409 或连续失败超过 TTL 仅写日志提示，不关闭浏览器；且 `keeper` 若 spawn 失败，远端租约与浏览器无人续期导致 180s 后被另一台机器抢走，同一 Google 账号在两台机器同时在线。 | `account-session-keeper.mjs` 启动后立即发首次心跳；遇 401/409 租约被吊销或心跳持续失败到达本地 TTL 上限时，立刻写 `hold_quit_<deviceId>` 优雅停止浏览器（超时补 SIGTERM）并**跳过关闭回传**；`account-ops-runner.mjs` 若无法拉起 keeper 立即 fail-closed 回滚（写退出文件、停浏览器、释放远端租约）。 | `Review Regression 7`、`Review Regression 8` |
| **B-02** | `ops/cloud-server/account-vault-store.mjs` | **强制释放后无租约回传绕过 fencing 护栏**：`forceReleaseLease` 递增 `fencing_token` 后，`pushDeviceBundle` 若未传 `leaseToken` 且设备当前无活租约，旧机器可能以“无租约模式”把脏快照写回服务端。 | 服务端记录租约曾被 `force_release` 且 `fencing_token` 已推进，无有效租约/旧 fencing 令牌的 `pushDeviceBundle` 统一返回 `409 vault_lease_required / vault_lease_revoked` 拒收。 | `account-vault-e2e-pg.test.mjs` Section 9b |
| **B-03** | `ops/cloud-server/account-vault-store.mjs` | **跨账号设备劫持**：`pushDeviceBundle` 仅按 `device_id` 查表未强校验所属 `account_id`，A 账号带 B 账号的 `device_id` 推送时可能覆盖或改绑他人设备。 | 绑定/更新设备前强校验 `device.account_id === targetAccount.id`，不匹配直接返回 `409` 拒绝。 | `account-vault-e2e-pg.test.mjs` Section 9a |
| **B-04** | `ops/cloud-server/account-vault-routes.mjs` | **`forceOverwrite` 与审计查询权限过宽**：任意具备 `devices:push`（如 `signup_bot`、`keepalive_worker`）均可携带 `forceOverwrite: true` 强行覆盖更优的 `good_storage_state`；`GET /api/v1/admin/vault-audit` 仅校验低权限 scope。 | `forceOverwrite: true` 仅放行具备 `leases:force_release` 或 `tokens:manage` 的调用方；`GET /api/v1/admin/vault-audit` 收紧为仅 `tokens:manage`；`GET /api/v1/admin/*` 与 5xx 响应体剥离内部细节防泄露。 | `account-vault-e2e-pg.test.mjs` Section 9c、`9h` |
| **B-05** | `fingerprint/desktop/account-vault-client.mjs`、`cloud-bridge.mjs` | **HTTPS 未配 TLS 指纹或畸形指纹时未 fail-closed**：`account-vault-client.mjs` 未对空/畸形 `tlsFingerprintSha256` 强制拦截；`saveVaultClientConfig` 允许落盘无效指纹。 | 新增 `normalizeAndValidateTlsPin`（严格 64 位十六进制 SHA-256）；`account-vault-client.mjs` 对 HTTPS 连接默认强制 `requirePin: true`（未配指纹或畸形指纹一律抛 `ERR_INVALID_TLS_FINGERPRINT` 拒绝连接，除非显式开启 `allowInsecureTls`）；`cloud-bridge.mjs` 的 `createPinnedHttpsAgent` 增加 `requirePin` 参数并校验非空指纹格式，同时兼容 `app-updater`（`6168e8e`）自定义自签名空 pin 路径。 | `Review Regression 3` + 全部 27 套混沌（含 `Chaos 3/5/7/11`） |
| **B-06** | `ops/cloud-server/account-vault-crypto.mjs` | **Zstd 解压炸弹（OOM DoS）**：`openBlobBuffer` 解压 AEAD 明文块时未限制最大输出字节数，恶意高压缩比小包可打爆网关内存。 | 为 `openBlobBuffer` 增加 `DEFAULT_MAX_BLOB_DECOMPRESS_BYTES`（32 MiB）与可配 `maxOutputLength` 硬上限。 | `Review Regression 1` |
| **B-07** | `fingerprint/desktop/account-vault-client.mjs`、`ops/scripts/export-from-server.mjs` | **设备 ID 路径穿越与本地好登录态降级覆盖**：`materializeDeviceBundle` 未对 `deviceId` 做单段白名单消毒，且拉取到的空/弱 `goodStorageState` 会直接覆盖本地已有更强（更多 Google 登录 Cookie）的 `storage-state.good.json`；下载校验也未强检 `goodSnapshotSha256` 及 64-hex 格式。 | 新增 `sanitizeDeviceIdOrThrow` 阻断 `../`、路径分隔符与非法字符；`verifyBundleIntegrityOrThrow` 强制校验 64-hex `specSha256`/`snapshotSha256`/`goodSnapshotSha256`；`materializeDeviceBundle` 默认保护更强的本地 `storage-state.good.json`（仅回退导出等显式传 `forceOverwriteLocal: true` 时覆盖）。 | `Review Regression 4`、`Review Regression 5` |
| **B-08** | `ops/scripts/vault-ops/setup-postgres-tp5.sh`、`backup-vault.sh`、`restore-vault-drill.sh` | **数据库角色/备份/演练脚本安全缺陷**：(1) 审计表 `vault.audit_logs` 未撤销应用角色 `UPDATE/DELETE/TRUNCATE`；(2) 应用角色与迁移高权角色凭据混放同一 `pg-roles.env`；(3) `backup-vault.sh` 仅用 `rsync --delete` / `rclone sync`，勒索/误删会同步抹除远端备份，且 KEK 隔离目录路径前缀碰撞检查不严；(4) `restore-vault-drill.sh` 缺少 PG 就绪超时守卫、heredoc 未加引号有命令注入风险。 | (1) 显式 `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE vault.audit_logs FROM ${PG_APP_ROLE}`；(2) 拆分为 `pg-app.env`（0440）与 `pg-migrator.env`（0400 root-only）；(3) 备份改为只增不删（去掉 `--delete`，`rclone copy`）并做路径边界重叠校验；(4) 演练脚本补 `PG_READY` 超时、单引号 heredoc `<<'EOF'`、安全拷贝及 `recovery_phone_enc` 密文验解。同步更新 `ACCOUNT-SERVER-STORE-RUNBOOK.md`。 | `Review Regression 12`（`bash -n` 与关键护栏静态校验） |

#### P1（高：并发竞态、密钥轮换一致性、迁移/导出数据保真、脱敏漏洞）

| 编号 | 位置 | 触发条件与后果 | 修复方案 | 对应回归测试 |
| :--- | :--- | :--- | :--- | :--- |
| **B-09** | `ops/cloud-server/account-vault-store.mjs` | **KEK 轮换内存态脱节与死锁风险**：`rotateKek` 提交后未更新内存中的 `kekRing.activeVersion`，后续新写仍使用旧版 KEK；多表加锁顺序不固定在并发轮换/写入时易死锁；且部分时间戳采用 Node 时钟而非 PG 事务时间 `NOW()`。 | `rotateKek` 事务提交后原子更新 `kekRing.activeVersion`；统一行锁顺序；统一使用 PG 事务 `NOW()` 消除跨机/应用时钟漂移。 | `account-vault-e2e-pg.test.mjs` Section 9g |
| **B-10** | `ops/cloud-server/account-vault-store.mjs`、`account-vault-blobs.mjs` | **事务回滚遗留孤儿 Blob 文件**：`putBlob` 先落盘后写 PG，若 PG 事务失败回滚（如并发冲突），新写入的密文 Blob 文件永远孤立在磁盘。 | `putBlob` 返回 `{ created: !existedBefore }`，PG 事务回滚时仅清理本次新建的孤儿 Blob，不影响已存在的内容寻址块。 | `account-vault-e2e-pg.test.mjs` Section 9f |
| **B-11** | `fingerprint/desktop/account-ops-runner.mjs` | **双击并发启动竞态 + 离线脏态覆盖风险**：`startOpenBrowser` 异步检查期间连续双击两次可绕过单账号互斥并发抢锁/双开；离线应急修改过登录态（`.offline-dirty.json` 或待补传队列）切回服务端模式后若直接拉取云端，会覆盖本地离线变更。 | 引入同步 `pendingEmails` 占位集合彻底堵住双击竞态；服务端拉取/抢锁**之前**先检测 `.offline-dirty.json` 及 pending upload，命中直接返回 `409 vault_offline_dirty_conflict` 提示人工解决。 | `Review Regression 7` |
| **B-12** | `ops/cloud-server/account-vault-crypto.mjs`、`fingerprint/desktop/account-ops-runner.mjs`、`farm/core/account-outbox.mjs`、`ops/cloud-server/account-vault-routes.mjs` | **脱敏破坏 JSON 或漏脱 Bearer / JWT / `cfx_m_` / `leaseToken`**：正则脱敏在 JSON 字符串里吞掉右引号；未覆盖 `cfx_m_*`、`Bearer ...`、JWT 三段式、`leaseToken`；审计日志 `target` 原样记录带 query 的 `req.url`。 | 加固三端脱敏函数保持 JSON 合法并覆盖全部令牌/凭据模式；`FORBIDDEN_EVENT_SECRET_KEYS` 增补 `leaseToken`/`lease_token`；审计 `target` 仅记录 `pathname`；关键列表/事件/审计路径坚持字段白名单输出而非仅靠事后正则。 | `Review Regression 2`、`account-vault-e2e-pg.test.mjs` |
| **B-13** | `ops/scripts/migrate-to-server.mjs`、`export-from-server.mjs`、`ops/cloud-server/account-vault-store.mjs`、`account-vault-contract.mjs` | **迁移与回退导出信息失真**：(1) 迁移历史多行事件时未标 `historicalEventOnly`，旧行可把新状态投影冲掉；(2) `countLoginCookiesFromObject` 未过滤域名/过期/重复 Cookie，导致劣质快照被误判为好态；(3) 导出回退缺失 `otpauthUri`、`access_token`、`id_token`、OAuth 元数据、`recovery_phone` 明文、`tunnelLostSince`、`phone-usage.jsonl`，与原本地三层文件不一致。 | (1) 新增 `historicalEventOnly: true` 保护投影；(2) 迁移 Cookie 计数按 `.google.com`/未过期/去重严格过滤，并补齐 `lastEvent`/`risk`/`unlinkedPhoneEventsCount` 追踪；(3) 服务端补 `id_token`/`recovery_phone` reveal 与 `GET /api/v1/phone-usage`，导出脚本全字段无损回写并修正 `materializeDeviceBundle` 参数形态。 | `Review Regression 10`、`account-vault-e2e-pg.test.mjs` Section 9d、`9e` |
| **B-14** | `ops/scripts/account-sync-reconcile.mjs`、`farm/core/account-outbox.mjs` | **对账漏检服务端漂移 & Outbox 幂等键/目录偏差**：(1) `account-sync-reconcile` 仅比较本地与服务端是否存在，未对比 `password/totp/rt` HMAC 指纹漂移，且 `--json` 模式退出码未区分冲突/待补推，临时文件后缀可预测；(2) `account-outbox` 未尊重显式 `stateDir` 参数、未对键顺序与 snake_case 别名做规范化、重复扫描已同步条目。 | (1) 对账补全 `serverPasswordFp`/`serverTotpFp`/`serverRtFp` 漂移检测与 `otpauthUri` TOTP 回退，使用加密随机临时后缀，`--json` 模式保持准确退出码（3/4）；(2) Outbox 尊重 `stateDir`、规范化幂等哈希并跳过已同步项。 | `Review Regression 9`、`Review Regression 11` |
| **B-15** | `ops/scripts/bootstrap-workstation.mjs`、`ops/scripts/vault-ops/init-master-key.mjs` | **装机脚本注入/配置写错文件 & KEK 轮换版本号缺陷**：(1) `bootstrap-workstation` 把模式写入未生效的 `ui-prefs.json` 而非 `desktop-state.json` 的 `uiPrefs.accountStoreMode`，且 SSH config 正则/launchd plist XML 未转义；(2) `init-master-key.mjs` 轮换版本号取 `activeVersion + 1` 而非 `max(keys, activeVersion) + 1`，冷备文件未记录 `scryptParams` 且未校验 `--passphrase-file` 0600 权限，Shamir 分片索引未限制 1..255。 | (1) 改为原子更新 `desktop-state.json` 并对正则与 XML 做完整转义 + 随机临时后缀；(2) 轮换取 `max + 1`，冷备持久化 `scryptParams`、强检 0600 与分片索引合法性。 | `Review Regression 12` |

#### P2（中：配置解析、UI 防护、死代码清理）

| 编号 | 位置 | 触发条件与后果 | 修复方案 | 对应回归测试 |
| :--- | :--- | :--- | :--- | :--- |
| **B-16** | `fingerprint/desktop/account-vault-client.mjs`、`ops/scripts/migrate-to-server.mjs`、`export-from-server.mjs`、`account-sync-reconcile.mjs` | **`--vault-config` 命令行参数未透传到 `loadVaultClientConfig`**，显式指定配置文件路径时仍读取默认状态目录。 | `loadVaultClientConfig` 与 `createAccountVaultClient` 新增 `configFilePath` 选项，三个运维脚本统一透传。 | `Review Regression 6` |
| **B-17** | `fingerprint/desktop/server.mjs`、`account-manager-store.mjs`、`AccountsView.tsx`、`MaskedSecretCell.tsx` | 服务端模式下部分错误文案、密文回遮计时器卸载清理及应急启动二次确认边界不够严谨。 | 补全服务端模式 RPC 校验、断网应急确认标志校验及密文组件卸载清理，前端编译通过。 | `tests/account-manager.test.mjs`、`ui:build` |
| **B-18** | `farm/core/account-profile.mjs` | **合并后死代码**：合并同事改动后，同事原来的 `hasLiveLeaseOwner` 已无任何调用方，成为死代码。 | 确认全仓无调用后移除 `hasLiveLeaseOwner`；所有租约判定统一经 `inspectProfileLease` → `recoverStaleLeaseIfDead`（活 PID 一律抛 `ERR_CAMOUFOX_PROFILE_BUSY`，未确认或死 PID 残锁自动清理并重试一次）。 | `Review Regression 12`、`tests/account-profile-lease-guard.test.mjs` |

---

### 3.2 怀疑 / 待观察但未复现项（未改代码，仅记录）

1. **网络闪断瞬间“旧浏览器优雅退出超时 + 恰好在新机抢锁边界”**：当前 `session-keeper` 会在本地计算 `leaseExpiresAtMs` 并在到期前主动触发优雅退出 + SIGTERM，已极大压缩窗口；但若宿主机进入长时间系统休眠（macOS 盖盖子挂起进程数分钟后唤醒），进程醒来瞬间距租约过期已过数分钟，在 keeper 首个 tick 杀死浏览器前的几百毫秒内浏览器可能发出极少量后台请求。属于进程挂起物理限制，需结合真实使用观察是否需要更激进的唤醒时钟跳跃检测（`Date.now() - lastTick > 30s` 立即强停）。
2. **`profile.json` 第三方插件或自定义字段中的绝对路径**：已核对 `account-vault-client.mjs` 路径改写覆盖了 `profileDir`、`storageStatePath`、`userDataDir`、`downloadsDir` 及代理凭据完整保留；若未来新增自定义扩展路径字段，需纳入 `rewriteProfilePaths` 白名单。
3. **PG 高并发多连接下 `rotateKek` 长时间持锁影响在线延迟**：当前账号规模（10~数百号）下 `rotateKek` 仅重包装 DEK（毫秒级），未复现阻塞；若未来扩至数万账号，建议改为分批按 `account_id` 顺序重包装。

### 3.3 设计取舍（不算 Bug）

1. **未认证 / 非管理员访问一律走请求头（`Authorization: Bearer cfx_m_*` 或管理员 `Cookie`），不支持 Query String 传令牌**：防止令牌进入代理日志、浏览器历史和 Referer，属刻意安全设计。
2. **机器令牌吊销后仅依赖 401/409 心跳下一次触发停止浏览器（默认 30s 周期）**：不做服务端反向推送强杀，与“服务端不主动连客户端”单向穿透架构一致。
3. **断网应急模式（`allowOfflineEmergency`）需管理员显式二次确认并写入 `.offline-dirty.json`**：切回在线模式时有意阻断自动覆盖（409），要求人工决定上传或丢弃，防止误丢离线登录态。
4. **不将真实账号设备收编进 App `desktop-state.json` 的 `profiles` 分区**：避免 App 回收站/清理功能误删账号设备，账号库与本地普通环境保持双轨隔离。
5. **`camera-chaos.test.mjs` 的 `CAMOUFOX_CHAOS_LIVE=1` 依赖桌面端 17420 监听**：属该测试既有设计，非本次代码缺陷。

---

## 四、权限矩阵核对（`/api/v1/*` × 令牌/角色）

核对来源：`ops/cloud-server/account-vault-routes.mjs`、`ops/cloud-server/account-vault-contract.mjs`、`fingerprint/desktop/server.mjs`（客户端版全部 `accounts_*` RPC 一律 403，未进 `CLIENT_EDITION` 白名单）。

| 端点 | 所需 Scope | Human Owner/Admin | Human Sub-User | `admin_workstation` | `keepalive_worker` | `signup_bot` | 未认证 / 吊销 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `GET /api/v1/auth/whoami` | 已认证 | 200 | 403 | 200 | 200 | 200 | 401 |
| `GET /api/v1/accounts` | `accounts:read` | 200 | 403 | 200 | 200 | **403** | 401 |
| `GET /api/v1/accounts/:id` | `accounts:read` | 200 | 403 | 200 | 200 | **403** | 401 |
| `GET /api/v1/accounts/reconcile-digest` | `accounts:read` | 200 | 403 | 200 | 200 | **403** | 401 |
| `GET /api/v1/phone-usage` | `accounts:read` | 200 | 403 | 200 | 200 | **403** | 401 |
| `POST /api/v1/accounts/ingest`（无凭据） | `accounts:write` | 200 | 403 | 200 | 200 | 200 | 401 |
| `POST /api/v1/accounts/ingest`（含凭据/RT） | `accounts:write` + `credentials:write` | 200 | 403 | 200 | **403** | 200 | 401 |
| `POST /api/v1/accounts/:id/reveal` | `credentials:reveal` | 200 (`no-store`) | 403 | 200 (`no-store`) | **403** | **403** | 401 |
| `POST /api/v1/leases/acquire` | `leases:acquire` | 200 | 403 | 200 | 200 | **403** | 401 |
| `POST /api/v1/leases/:id/heartbeat` | `leases:acquire` | 200 | 403 | 200 | 200 | **403** | 401 |
| `POST /api/v1/leases/:id/release` | `leases:acquire` | 200 | 403 | 200 | 200 | **403** | 401 |
| `POST /api/v1/leases/:id/force-release` | `leases:force_release` | 200 | 403 | 200 | **403** | **403** | 401 |
| `GET /api/v1/devices/:deviceId/bundle` | `devices:pull` | 200/304 | 403 | 200/304 | 200/304 | **403** | 401 |
| `POST /api/v1/devices/:deviceId/bundle`（普通） | `devices:push` | 200 | 403 | 200 | 200 | 200 | 401 |
| `POST /api/v1/devices/:deviceId/bundle`（`forceOverwrite: true`） | `devices:push` + (`leases:force_release` \| `tokens:manage`) | 200 | 403 | 200 | **403** | **403** | 401 |
| `GET/POST/DELETE /api/v1/admin/machine-tokens*` | `tokens:manage` | 200/201 | 403 | **403** | **403** | **403** | 401 |
| `GET /api/v1/admin/vault-audit` | `tokens:manage` | 200 | 403 | **403** | **403** | **403** | 401 |
| `POST /api/v1/admin/vault-rotate-kek` | `tokens:manage` | 200 | 403 | **403** | **403** | **403** | 401 |

- **传输层核对**：机器令牌仅从 `Authorization: Bearer cfx_m_*` 读取；数据库只存 SHA-256 哈希，吊销后即时 401；Vault HTTPS 客户端未配有效 64-hex TLS 证书指纹时直接 fail-closed 抛 `ERR_INVALID_TLS_FINGERPRINT`。

---

## 五、合并后 `farm/core/account-profile.mjs` 专项审查结论

1. **死代码清理**：已核查全仓，同事原版的 `hasLiveLeaseOwner` 在合并后无任何调用方，本分支已删除（见 B-18）。
2. **租约路径核实**：
   - `inspectProfileLease` 扫描候选租约目录（含 `CAMOUFOX_STORAGE_DIR` 与路径安全校验 `isSafeProfileId`/`resolveSafeChildPath`）。
   - 若标记文件含存活 PID（`process.kill(pid, 0)` 存活），`recoverStaleLeaseIfDead` **绝不**调用 `forceClearLeaseDir`，直接抛出 `ERR_CAMOUFOX_PROFILE_BUSY`。
   - 若为死 PID 残锁或无有效活 PID 的未确认残锁目录，`recoverStaleLeaseIfDead` 清理陈旧租约目录并允许单次安全重试。已由 `tests/account-profile-lease-guard.test.mjs` 2/2 验证。

---

## 六、修复分支完整验证清单（全部在 `tp5` 远端执行）

| 验证项 | 执行命令（均带 `CAMOUFOX_REMOTE_DIR=/root/build-workspaces/camoufox-profile-suite-acct-vault TMPDIR=/tmp`） | 退出码 | 结果 |
| :--- | :--- | ---: | :--- |
| **全部 27 套混沌测试**（含实机无头压测 Suite 4/4C） | 逐文件循环运行全部 `tests/*chaos*.test.mjs`（26 个 `CAMOUFOX_CHAOS_LIVE=1`，`camera-chaos` 离线模式，均 `PING0_GATE=off`） | `0` | **27/27 文件、249/249 用例 PASS**，0 fail，0 skip |
| **一次性 PostgreSQL 16 端到端 + 加密/租约/回归单测** | `node ops/scripts/vault-ops/run-e2e-pg-tp5.mjs` | `0` | **20/20 PASS**（含 12 项新增 Review Regressions + 真实 PG 16 Section 9a–9h；容器用毕自动销毁） |
| **账号管理 + 网关 + 升级 + 遥测回归单测** | `node ops/scripts/remote-ops.mjs test tests/account-manager.test.mjs tests/cloud-gateway.test.mjs tests/desktop-app-updater.test.mjs tests/telemetry-bugfixes-regression.test.mjs` | `0` | **32/32 PASS**，0 fail，0 skip |
| **分发预检与语法校验** | `npm run remote:check` | `0` | **PASS** |
| **前端 TypeScript + Vite 构建** | `npm run ui:build` | `0` | **PASS**（产物已回传 `fingerprint/desktop/dist/`） |
| **主仓版本门禁测试** | `npm run test:version-guard` | `0` | **3/3 PASS** |
| **主工作树完整性核对** | 主工作树 `git status --short` | `0` | 仅余同事原有 2 个 `.xpi` 与 `23:12:10`，零误碰 |

---

## 七、未验证项与后续决策边界

- **未验证（按本轮纪律刻意未做）**：生产环境 PostgreSQL 安装、生产主密钥生成与冷备、生产网关热发布（`/opt/camoufox-cloud`）、真实 10 个账号迁移、本机已安装 Studio App 同步、真实账号浏览器实机启动。
- **下一步**：待用户审阅本报告与 `review/account-vault-fixes` 分支改动后，决定是否合入 `main` 并回收本工作树。
