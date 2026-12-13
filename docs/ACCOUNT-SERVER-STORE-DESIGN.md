# Google 账号池服务端化架构设计方案

> **文档状态**：正式设计稿（只读分析，未改动任何代码、服务器配置或账号数据）  
> **基准版本**：仓库 `main` `23d28b1`（主仓 `v1.0.115` / App `v1.1.60`）  
> **证据标注约定**：`[已确认]` = 来自本机源码、本机目录元数据或 `tp5` 只读实测；`[推测]` = 基于代码与运行规律的工程推断；`[未验证]` = 本次无法直连或尚未实测的前提。  
> **安全声明**：本文档仅包含表结构、键名、体积、条数与协议设计，不包含任何密码、2FA 种子、OAuth 令牌、Cookie 或密钥值。

---

## 1. 目标与非目标

### 1.1 核心目标

1. **单一事实来源（Single Source of Truth）**：将 Google 账号元数据、密文凭据（密码、2FA 种子、RT）、设备指纹规格（`profile.json`）、登录态快照（`storage-state*.json`）、事件账本与租约状态统一收敛到服务端数据库与受控加密对象存储，消除「换电脑打开 App 为空、账号无法使用」的单机孤岛问题。
2. **任意授权机器即开即用**：在任何一台通过敲门认证与机器令牌授权的 Mac / Linux 机器上，打开 Camoufox Studio 管理版 App 或运行运维脚本，均可在 1 秒内看到一致的账号池，点击「启动浏览器」前自动拉取该账号专属设备与最新有效登录态，关闭时自动回传，保持指纹与登录态跨机连续。
3. **跨机强互斥防风控**：保证同一账号同一时刻最多只能在一台机器上打开浏览器，杜绝多机并发使用同一套 Cookie 或并发写坏登录态引发的 Google 风控与会话失效。
4. **建号零丢失与无人值守兼容**：保留注册脚本「先写本机保险柜、写不进不算建号」的硬闸门，异步推送至服务端并可自动重试与对账；所有定时任务与无人值守机器无需人工输入主密码即可安全工作。
5. **平滑迁移与可逆回退**：将当前已清理后的 **10 个成品号**（全齐密码/2FA/Gmail 可用，1 个含 RT，8 个含本地设备）无损迁上服务端，全过程保留本机冷备与一键回退路径。

### 1.2 明确不做什么（Non-Goals）

- **不把账号池混入现有 `desktop-state.json` / `profiles` 分区**：不破坏现有云端浏览器管理（`gateway.mjs` + `camoufox-studio-backend`）的普通多开环境模型，避免普通回收站/清理器误删成品号设备。
- **不向 Client Edition（客户端版）暴露账号池**：客户端版继续保持 403 边界，不发放凭据解密权限。
- **不以本次迁移推动 Firefox 原生持久化目录（`native/`）上线**：`docs/PERSISTENT-PROFILE-PLAN.md` 已确认持久目录模式尚未在 `fingerprint/src/camoufox/client.js` 落地；本次优先把当前快照模式做扎实，仅在数据模型上为未来 `tar.zst` 大包预留可扩展 Blob 引用接口。
- **不同步 `traffic/` 抓包日志**：实测抓包日志占设备目录 99.8% 体积（4–35 MB/号），与登录态无关，严禁同步进服务端。
- **不把数据库端口暴露到公网**：所有客户端和脚本一律经由敲门（`knockd`）+ TLS Pinning 保护的网关 HTTPS API 访问，严禁多机直连数据库端口。
- **不做多租户 SaaS 或外部公网开放注册**：仍面向团队内部受控机器与管理员。

---

## 2. 现状盘点（基于本机与 `tp5` 实测）

### 2.1 本机账号数据与读写方盘点 `[已确认]`

盘点路径：`/Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm/state/`（全部已在 `.gitignore` 中排除）。

| 文件 | 大小 / 权限 | 当前条数 | 含敏感内容 | 写入方（源码已确认） | 读取方（源码已确认） | 服务端化去向 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `accounts-2fa.jsonl` | 3.67 KB / `600` | 10 行（10 号全有密码+2FA） | **是**（`password`、`totpSecret`、`otpauthUri`） | `farm/core/credentials.mjs:116`、`farm/src/gmail/creator.js:699` | `farm/core/credentials.mjs`、`account-manager-store.mjs`、`account-profile.mjs:446` | 迁入 `account_credentials`（密文）；本机降为建号 Outbox 缓冲 |
| `accounts-qr.jsonl` | 20.5 KB / `600` | 61 行（10 号多行叠加） | **历史残留**（早期行含 `password`、`totpSecret`、`token`） | `qr-signup.mjs`、`open-account.mjs`、`relogin-account.mjs`、`recovery-phone.mjs`、`rebind-exit.mjs`、`keepalive.mjs`、`batch_sms.mjs`、`uplevel-receive2.mjs`、`antigravity-oauth.mjs` | `account-manager-store.mjs`（读时剥离明文）、`open-account.mjs`、`keepalive.mjs`、`verify-credentials.mjs`、`pick-viettel-exit.mjs` | 迁入 `accounts`（当前态）+ `account_events`（事件流），**清洗剥离历史明文** |
| `antigravity-tokens.jsonl` | 2.26 KB / `600` | 1 行（`jta158038`） | **是**（`refresh_token`、`access_token`、`id_token`） | `farm/core/antigravity-oauth.mjs`、`ops/scripts/antigravity-rt.mjs` | `account-manager-store.mjs` | 迁入 `account_oauth_tokens`（密文） |
| `phone-usage.jsonl` | 24.6 KB / `600` | 102 行 | 手机号/设备号（PII） | `farm/core/recovery-phone.mjs`、`ops/scripts/batch_sms.mjs` | `account-manager-store.mjs`、`recovery-phone.mjs`（号码去重防复用） | 迁入 `phone_usage_events`（全局去重，避免两台机分配同一张 SIM 卡） |
| `tunnel-lost.json` | 119 B / `600` | 3 条（`caq839189`、`ixu439125`、`nkm399377`） | 否 | `ops/scripts/keepalive.mjs`、`rebind-exit.mjs` | `account-manager-store.mjs`、`keepalive.mjs` | 合并进 `accounts.tunnel_lost_since` 字段 |
| `tunnels.json` | 22.4 KB / `644` | 1 个分组表 | 隧道代理账密 | `farm/bin/farm.mjs` | `account-profile.mjs:312`、`http2socks.mjs` | 短期保留由 `phone-edge` 实时拉取；不作为账号主数据 |
| `ledger.jsonl` / `handoffs.jsonl` / `identities.jsonl` | 43.8 / 19.7 / 0.57 KB | 145 / 50 / 3 行 | 弱敏感 | `runner.js`、`handoff.js`、`identity-store.mjs` | 建号流程内部 | 历史建号流水，留档即可，非成品号主表 |
| `mailbox.sqlite` / `sms-device-stats.json` / `probe-observations.json` | 57.3 / 1.3 / 0.9 KB | — | 低 | 建号/探活辅助脚本 | `mailbox-pool.mjs` 等 | 属于建号池辅助状态，Phase 3 后按需再定 |
| `accounts-confirmed.jsonl` / `accounts-pending.jsonl` | 0 B / `600` | 0 行 | — | 历史兼容文件 | `account-profile.mjs:446` | 无需迁移 |

### 2.2 本机浏览器设备目录盘点 `[已确认]`

盘点路径：`~/.local/state/gmail-account-creator/profiles/`（总计 330 个目录、840 MB，含大量历史遗留随机 `profile-*` 目录；其中 9 个 `acct-*`、319 个 `profile-*`）。

针对当前 **10 个成品号** 逐个核查结果（经 `account-manager-store.mjs` 只读实测）：

| 指标 | 实测值 | 说明 |
| :--- | :--- | :--- |
| 成品号总数 | **10** | 全部 `gmailOk=true`、全有密码、全有 2FA；1 个有 RT（`jta158038`）；2 个带风控标记；3 个标记隧道失联 |
| 已关联本机主设备 | **8 / 10** | `caq839189` 与 `nkm399377` 当前无本机设备目录（需后续首次打开或补建） |
| 含 `storage-state.good.json` | **7 / 8** | `yki539039` 仅有 `storage-state.json`（9.7 KB，13 条登录 Cookie），无 `.good.json` |
| 单设备 `profile.json` 体积 | **2.38 – 2.57 KB** | 含指纹种子 `seeds`、`hardwareProfile`、`resolvedGeolocation/Timezone/Locale`，**同时含敏感 `proxy.username/password` 及机器绝对路径 `profileDir`/`storageStatePath`** |
| 单设备 `storage-state.good.json` | **13.9 – 22.0 KB** | 37 条左右 Cookie + `origins`（13–20 条 Google 登录 Cookie） |
| 单设备 `storage-state.json` | **9.7 – 42.2 KB** | 全盘 328 个历史目录中最大仅 `1.45 MB` |
| 单设备 `traffic/` 目录 | **4.1 – 35.2 MB** | 8 个设备总计 `178.69 MB`，其中 **`178.4 MB`（99.84%）全是 `traffic/` 抓包文件** |

> **关键发现 `[已确认]`**：剔除 `traffic/` 后，这 10 个账号全部核心设备指纹与登录态合计不到 **300 KB**（Zstd 压缩后约 **60–90 KB**）。跨机拉取单个账号的有效载荷仅 ~5–15 KB，网络延迟可控制在毫秒级。

### 2.3 服务端（`tp5` 与 `vpn1`）现状盘点

- **`tp5`（`156.240.236.16:8443`）`[已确认]`**：
  - 硬件：192 核 CPU、1.0 TiB 内存（当前空闲 942 GiB）、根分区 465 GB（可用 **377 GB**）。
  - 软件：Node.js `v24.11.0`（内置 `node:sqlite` 与原生 Zstd）、`/usr/bin/zstd`；**当前未安装 PostgreSQL、SQLite CLI、MinIO、restic 或 rclone**。
  - 现有服务：
    - `camoufox-cloud-gateway.service`（运行用户 `camoufox-gw`，代码 `/opt/camoufox-cloud/cloud-server/gateway.mjs`，SQLite 库 `/opt/camoufox-cloud/cloud-server/data/cloud-gateway.sqlite` 17.5 MB + 3.7 MB WAL，权限 `600`，现有 7 张表：`users(1)`、`sessions(100)`、`project_grants(0)`、`profile_grants(0)`、`audit_logs(402)`、`telemetry_events(146)`、`telemetry_logs(121)`）。
    - `camoufox-studio-backend.service`（运行用户 `camoufox-browser`，数据目录 `/opt/camoufox-cloud/browser-home`，与网关做了 OS 用户隔离）。
    - `camoufox-knockd.service`（`root`，5 秒 Stealth UDP 敲门白名单）。
    - `phone-edge.service` + `phone-edge-auth.service`（`127.0.0.1:18081`）+ `phone-edge-reknock.timer`（每 4 分钟续敲）。
  - 现有同步与租约缺口（源码 `gateway.mjs:1001-1204, 2704-3450` `[已确认]`）：
    - `localLeases` 与 `profileSyncRevisions` 均为 **纯内存 `Map`**（TTL 5 分钟），网关重启即全部丢失；
    - `/api/sync/pull-profile` 与 `/api/sync/push-profile` 强耦合于 `camoufox-studio-backend` 的 `desktop-state.json` 环境模型，且未对落盘数据做应用层加密；
    - `auth-db.mjs` 仅有面向人类登录的 `users`/`sessions`，无「按机器签发、带最小 Scope 权限」的长期服务令牌机制。
- **`vpn1`（`156.238.245.223:9443`）`[未验证]`**：
  - 源码 `fingerprint/desktop/scripts/build-editions.mjs:52-58` 确认存在 `vpn1` 节点预设，但本机缺少 `~/.ssh/vps-three-exits.conf`，未能只读核查其 CPU/内存/磁盘/服务状态。已知 `phone-edge` 主通道部署在 `tp5`。

---

## 3. 总体架构

### 3.1 角色定位与事实来源

- **唯一权威事实来源**：服务端 **Account Vault 模块**（挂载在受 `knockd` + TLS Pinning 保护的 `camoufox-cloud-gateway` 下 `/api/v1/accounts/*`、`/api/v1/devices/*`、`/api/v1/leases/*`，底层使用独立的 **PostgreSQL 实例** 或独立的 **SQLite 保险库文件** + 独立加密 Blob 目录 `/var/lib/camoufox-account-vault/blobs/`）。
- **本机角色降级为「受控工作缓存 + 写前缓冲（Outbox）」**：
  - 本机 `~/.local/state/gmail-account-creator/profiles/<deviceId>/` 只是「当前正在运行或最近拉取的设备工作副本」；
  - 本机 `farm/state/accounts-2fa.jsonl` 仅在「注册建号瞬间」充当防丢号的本地写前保险柜（Write-Ahead Vault），写入并回读确认后立刻进 Outbox 推往服务端。

```mermaid
flowchart LR
    subgraph Clients["授权终端（Mac / Linux，多台）"]
        App["Camoufox Studio 管理版 App\n(AccountsView + account-ops-runner)"]
        Ops["运维与建号脚本\n(qr-signup / open-account / keepalive)"]
        LocalCache["本机工作区\nprofiles/ 缓存 + Outbox 队列\n+ .camoufox-leases~ 本机锁"]
        EdgeFwd["launchd / systemd\nphone-edge 转发 127.0.0.1:18083"]
    end

    subgraph TP5["服务端（推荐 tp5，受 knockd 保护）"]
        Knock["camoufox-knockd\n5s UDP 敲门放行"]
        GW["camoufox-cloud-gateway :8443\nTLS Pin + 机器令牌 RBAC + 审计"]
        VaultSvc["Account Vault 业务层\n信封加解密 + 分布式租约 + 冲突校验"]
        DB[("独立数据库\nPostgreSQL（推荐）\n或独立 account-vault.sqlite")]
        Blobs[("加密 Blob 存储\n/var/lib/camoufox-account-vault/blobs\n(tar.zst.enc / state.zst.enc)")]
        KEK["systemd 托管 KEK\n/etc/camoufox-vault/master.key\n(0400，与 DB 物理隔离)"]
        PhoneEdge["phone-edge :18081\n隧道/SIM 代理出口"]
    end

    subgraph Offsite["异地冷备（vpn1 或 S3/R2）"]
        Backup["每日加密 DB 备份 + Blob 增量\n（不含 KEK）"]
    end

    App --> LocalCache
    Ops --> LocalCache
    App -->|"1. 敲门 + HTTPS API"| Knock
    Ops -->|"1. 敲门 + HTTPS API"| Knock
    Knock --> GW
    GW --> VaultSvc
    VaultSvc --> DB
    VaultSvc --> Blobs
    VaultSvc -.->|"启动注入内存"| KEK
    EdgeFwd -->|"SSH 转发"| PhoneEdge
    DB -.->|"定时推送"| Backup
    Blobs -.->|"定时推送"| Backup
```

### 3.2 同步方向与读写边界

| 数据类型 | 写入方向 | 读取方向 | 冲突判定规则 |
| :--- | :--- | :--- | :--- |
| 账号元数据（阶段、邮箱、出口、风控、冷却） | 本机脚本/App → 服务端（事件追加 + 投影更新） | 服务端 → 任意终端 | 按事件时间与单调版本号合并；`tunnel_lost_since` / `exit_sn` 以后写事件为准 |
| 凭据（密码、2FA、RT） | 建号/OAuth 脚本先写本机保险柜 → Outbox 推服务端 | 仅按需单账号 `reveal`（不落本机磁盘缓存） | 同邮箱已有非空密码/2FA 时默认不静默覆盖，须显式 `rotate=true` 并保留旧版历史 |
| 设备指纹规格（`profile.json`） | 首次绑定或显式改绑出口时上传 | 启动浏览器前按 `sha256` 增量拉取 | 剥离本机路径后按 `device_id` + `spec_version` 乐观锁更新 |
| 登录态快照（`storage-state*.json`） | 浏览器优雅关闭 / 周期保活上传 | 启动浏览器前按 `sha256` 增量拉取 | 必须持有效 `lease_token` + `fencing_token` + `base_revision`；且 0-Cookie 态绝不覆盖 `good_snapshot_id` |
| 跨机租约 | 启动前向服务端申请、30s 心跳、关闭上传后释放 | 任意终端列表实时可见 | 数据库原子唯一锁，TTL 180s 自动失效，支持管理员强制释放 |

### 3.3 断网降级策略

1. **查看列表**：App 允许展示本机上次同步下来的**非敏感脱敏快照缓存**，顶栏强制显示橙色横幅「离线模式：数据截至 HH:MM，仅供查看，操作已锁定」。
2. **查看密文（密码/2FA/RT）**：**断网不可用**（密文绝不常驻本机明文/静态缓存，防止终端丢失泄密）。
3. **启动已有账号浏览器**：**默认 Fail-Closed（禁止启动）**。断网时无法向服务端申请分布式租约，允许打开将导致双机并发登陆同一 Google 账号引发风控与登录态互相覆盖。仅在管理员手动勾选「离线应急单机启动（已知晓冲突风险）」且本机已有该设备缓存时放行，同时把本地设备标记为 `offline_dirty=true`；恢复联网后**禁止自动覆盖服务端**，必须在 UI 弹出差异对比（本机 Cookie 数/时间 vs 服务端 Cookie 数/时间）由人工确认覆盖或放弃。
4. **注册新建账号**：**断网可继续**。注册脚本继续先写本机 `accounts-2fa.jsonl`（0600 + `assertPersisted` 回读）并写本地 Outbox；联网后由同步器自动幂等补推至服务端。

---

## 4. 数据模型与大对象存储取舍

### 4.1 核心表设计（以 PostgreSQL 16/17 语法为主；若选 SQLite 则对应 `TEXT`/`INTEGER`/`BLOB` 等价列）

统一新建独立 schema `vault`（独立库 `camoufox_vault`，UTF-8 + `C.UTF-8`，遵循 `docs/BROWSING-SETTINGS-POSTGRES.md` 的最小权限应用角色与迁移角色分离原则）。

#### 表 1：`vault.accounts`（账号主表 / 当前态投影）

| 字段 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | `UUID PRIMARY KEY` | 内部稳定主键（`acct_uuid`），避免改邮箱影响外键 |
| `email` | `CITEXT NOT NULL UNIQUE`（或 `TEXT` + `LOWER(email)` 唯一索引） | 规范化小写邮箱 |
| `acct_id` | `TEXT NOT NULL UNIQUE` | 兼容现有 `profileIdForAccount(email)` 的 `acct-<12hex>` |
| `stage` | `TEXT NOT NULL DEFAULT 'created'` | 阶段（`created` / `2fa_bound` / `final` / `done` / `retired`） |
| `gmail_ok` | `BOOLEAN NOT NULL DEFAULT FALSE` | Gmail 收件箱是否可用 |
| `primary_device_id` | `TEXT REFERENCES vault.devices(device_id)` | 当前主绑定设备（`acct-*` 或历史 `profile-*`） |
| `exit_sn` | `TEXT` | 绑定隧道 SN（`HARD_IP_GUARD` 依据） |
| `exit_ip` / `exit_org` / `exit_city` / `exit_country` / `exit_carrier` | `TEXT` | 出口网络元数据 |
| `tunnel_lost_since` | `TIMESTAMPTZ` | 替代 `tunnel-lost.json`，非空表示隧道失联起始时间 |
| `recovery_phone_enc` / `recovery_phone_mask` | `BYTEA` / `TEXT` | 恢复手机号密文 + 脱敏展示（如 `+84***1234`） |
| `recovery_email` | `TEXT` | 辅助邮箱 |
| `eligibility` / `validation_required` / `project_id` / `models_count` | `TEXT` / `BOOLEAN` / `TEXT` / `INTEGER` | Antigravity 资格与项目元数据 |
| `risk_flags` | `JSONB NOT NULL DEFAULT '[]'::jsonb` | 风控标签数组（如 `["recaptcha"]`） |
| `cooldown_until` | `TIMESTAMPTZ` | 冷却截止时间 |
| `last_checked_at` | `TIMESTAMPTZ` | 最后探活/检查时间 |
| `row_version` | `BIGINT NOT NULL DEFAULT 1` | 乐观锁版本号 |
| `created_at` / `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` | 审计时间戳 |

**索引**：`UNIQUE(lower(email))`、`UNIQUE(acct_id)`、`INDEX(stage, gmail_ok)`、`INDEX(exit_sn)`、`INDEX(cooldown_until) WHERE cooldown_until IS NOT NULL`。

#### 表 2：`vault.account_credentials`（账号密文保险柜，支持版本历史）

| 字段 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | `UUID PRIMARY KEY` | 凭据记录 ID |
| `account_id` | `UUID NOT NULL REFERENCES vault.accounts(id) ON DELETE RESTRICT` | 所属账号（禁止级联误删） |
| `cred_type` | `TEXT NOT NULL CHECK (cred_type IN ('password','totp_secret','otpauth_uri'))` | 凭据类型 |
| `version` | `INTEGER NOT NULL DEFAULT 1 CHECK (version > 0)` | 同账号同类型单调递增版本 |
| `is_current` | `BOOLEAN NOT NULL DEFAULT TRUE` | 当前生效版本；**部分唯一索引 `UNIQUE(account_id, cred_type) WHERE is_current`** |
| `ciphertext` | `BYTEA NOT NULL` | `AES-256-GCM` 密文 |
| `iv` | `BYTEA NOT NULL CHECK (octet_length(iv) = 12)` | 96-bit 随机 Nonce |
| `auth_tag` | `BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16)` | 128-bit GCM Tag |
| `wrapped_dek` | `BYTEA NOT NULL` | KEK 封装后的 256-bit DEK |
| `kek_version` | `INTEGER NOT NULL` | 对应 KEK 版本号（支撑无痛轮换） |
| `fingerprint_sha256` | `CHAR(64) NOT NULL` | `HMAC-SHA256(pepper, plaintext)` 用于幂等去重/迁移校验，**不暴露原文** |
| `source_via` | `TEXT` | 来源脚本（如 `qr-signup`、`migration-v1`） |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` | 写入时间 |

#### 表 3：`vault.account_oauth_tokens`（OAuth 长期令牌独立密文表）

| 字段 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | `UUID PRIMARY KEY` | 令牌 ID |
| `account_id` | `UUID NOT NULL REFERENCES vault.accounts(id) ON DELETE RESTRICT` | 所属账号 |
| `provider` | `TEXT NOT NULL DEFAULT 'antigravity'` | 令牌归属产品 |
| `is_current` | `BOOLEAN NOT NULL DEFAULT TRUE` | `UNIQUE(account_id, provider) WHERE is_current` |
| `payload_enc` / `iv` / `auth_tag` / `wrapped_dek` / `kek_version` | 同上 | 打包加密 `{refresh_token, access_token, id_token}` JSON |
| `scope` / `tier_id` / `project_id` / `eligibility` / `validation_required` / `models_count` | 非敏感元数据 | 供列表直接展示，无需解密 |
| `expires_at` / `updated_at` | `TIMESTAMPTZ` | 过期与刷新时间 |

#### 表 4：`vault.devices`（浏览器设备指纹表）

| 字段 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `device_id` | `TEXT PRIMARY KEY CHECK (device_id ~ '^[a-zA-Z0-9._-]{3,128}$')` | 原生设备 ID（如 `acct-a24eb3d6f3d8`、`profile-74112c71-...`） |
| `account_id` | `UUID REFERENCES vault.accounts(id) ON DELETE RESTRICT` | 归属账号 |
| `storage_mode` | `TEXT NOT NULL DEFAULT 'snapshot' CHECK (storage_mode IN ('snapshot','persistent_bundle'))` | 兼容未来持久目录模式 |
| `device_model` / `os` / `resolved_locale` / `resolved_timezone` / `exit_sn_origin` | `TEXT` | 列表展示与建号隧道反查用的非敏感字段 |
| `profile_spec_enc` / `iv` / `auth_tag` / `wrapped_dek` / `kek_version` | 密文字段 | 加密存放**已剥离本机绝对路径**（`profileDir`/`storageStatePath` 置空）的完整 `profile.json`（含 `seeds`、`hardwareProfile`、`proxy` 账密） |
| `spec_sha256` | `CHAR(64) NOT NULL` | 规范化 `profile_spec` 哈希，用于客户端 `304` 缓存命中 |
| `spec_version` | `INTEGER NOT NULL DEFAULT 1` | 指纹规格版本号 |
| `latest_snapshot_id` | `UUID` | 指向最近一次上传的 `device_snapshots.id` |
| `good_snapshot_id` | `UUID` | 指向最近一次有效登录态的 `device_snapshots.id`（**防 0-Cookie 覆盖护栏**） |
| `created_at` / `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` | 时间戳 |

#### 表 5：`vault.device_snapshots`（登录态快照 / 未来持久化包索引表）

| 字段 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | `UUID PRIMARY KEY` | 快照 ID |
| `device_id` | `TEXT NOT NULL REFERENCES vault.devices(device_id) ON DELETE RESTRICT` | 所属设备 |
| `revision` | `BIGINT NOT NULL` | 设备内单调递增版本号，`UNIQUE(device_id, revision)` |
| `snapshot_kind` | `TEXT NOT NULL CHECK (snapshot_kind IN ('storage_state','good_storage_state','native_bundle'))` | 快照类别 |
| `blob_key` | `TEXT NOT NULL` | 加密对象存储键（`blobs/<aa>/<sha256>.zst.enc`） |
| `content_sha256` | `CHAR(64) NOT NULL` | 明文规范化内容 SHA-256（去重与 `304` 校验） |
| `raw_bytes` / `cipher_bytes` | `BIGINT NOT NULL` | 原始与密文体积 |
| `wrapped_dek` / `iv` / `auth_tag` / `kek_version` | 加密元信息 | 独立 DEK 信封（大文件采用 AES-256-GCM 流式分块或整体 AEAD） |
| `total_cookie_count` / `login_cookie_count` | `INTEGER NOT NULL DEFAULT 0` | 用于服务端判定是否晋升 `good_snapshot_id` |
| `uploaded_by_machine_id` | `TEXT NOT NULL` | 来源机器标识 |
| `lease_fencing_token` | `BIGINT` | 写入时持有的栅栏令牌 |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT now()` | 上传时间 |

#### 表 6：`vault.account_events` & `vault.phone_usage_events`（事件账本与号码去重表）

- `vault.account_events`：`id (BIGSERIAL PK)`、`account_id (UUID FK)`、`client_event_id (TEXT UNIQUE)`（幂等去重键）、`event_type (TEXT)`、`stage (TEXT)`、`payload_json (JSONB)`（**写入口强过滤：拒绝任何含 `password`/`totpSecret`/`otpauthUri`/`refresh_token`/`access_token` 键的写入**）、`machine_id (TEXT)`、`occurred_at (TIMESTAMPTZ)`、`ingested_at (TIMESTAMPTZ)`。
- `vault.phone_usage_events`：`id (BIGSERIAL PK)`、`client_event_id (TEXT UNIQUE)`、`phone_e164 (TEXT NOT NULL)`、`account_id (UUID)`、`kind (TEXT)`（`signup` / `recovery-phone`）、`device_id (TEXT)`、`carrier (TEXT)`、`ok (BOOLEAN)`、`detail_json (JSONB)`、`occurred_at (TIMESTAMPTZ)`；索引 `INDEX(phone_e164, kind, ok)` 支撑多机 SIM 号码全局防重复分配。

#### 表 7：`vault.account_leases`（跨机分布式租约表）

| 字段 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `account_id` | `UUID PRIMARY KEY REFERENCES vault.accounts(id)` | 一账号一锁，数据库主键硬保证互斥 |
| `device_id` | `TEXT NOT NULL REFERENCES vault.devices(device_id)` | 当前锁定的设备 ID |
| `lease_token_hash` | `CHAR(64) NOT NULL` | `sha256(lease_token)`，库内不存明文租约令牌 |
| `fencing_token` | `BIGINT NOT NULL DEFAULT 1` | **单调递增栅栏号**：每次新抢锁或强制释放必 `+1` |
| `holder_machine_id` | `TEXT NOT NULL` | 持锁机器 ID |
| `holder_hostname` / `holder_pid` | `TEXT` / `INTEGER` | 便于 UI 展示「谁在用、哪台机、哪个 PID」 |
| `holder_actor` | `TEXT NOT NULL` | 签发给哪位用户/机器令牌 |
| `status` | `TEXT NOT NULL CHECK (status IN ('active','released','expired','force_released'))` | 租约状态 |
| `acquired_at` / `last_heartbeat_at` / `expires_at` / `released_at` | `TIMESTAMPTZ` | 生命周期时间点 |
| `unclean_exit_flag` | `BOOLEAN NOT NULL DEFAULT FALSE` | 若上次租约因超时过期而非优雅释放，置 `true` 供下次拉取提示 |

#### 表 8：`vault.machine_tokens`（按机器签发的访问令牌表）

- `id (UUID PK)`、`name (TEXT UNIQUE)`（如 `mac-rich-admin`）、`machine_id (TEXT NOT NULL)`、`token_prefix (CHAR(12))`、`token_hash (CHAR(64) UNIQUE)`、`scopes (TEXT[] NOT NULL)`、`owner_user_id (TEXT)`（关联 `gateway` 的 `users.id`）、`allowed_cidrs (TEXT[])`、`expires_at (TIMESTAMPTZ)`、`revoked_at (TIMESTAMPTZ)`、`last_used_at (TIMESTAMPTZ)`、`last_used_ip (TEXT)`、`created_at (TIMESTAMPTZ)`。

### 4.2 大对象存储取舍：进库 vs 对象存储加引用

| 维度 | 方案 1：全放数据库（`BYTEA` / `BLOB`） | 方案 2（推荐）：元数据与 `profile_spec` 进库 + 登录态快照与未来大包放内容寻址加密 Blob 存储 |
| :--- | :--- | :--- |
| 当前 10 号规模（每号 ~20 KB） | 极简单，仅 300 KB，无性能问题 | 同样轻量，且每个设备保留最近 N 个版本（默认保留 10 版 + 永久保留 `good_snapshot`）无压力 |
| 未来扩展到 500 号或启用 `native/` 持久目录（50–128 MB/号） | 数据库体积暴涨至数十 GB、WAL 写放大、VACUUM 与 `pg_dump` 变慢甚至阻塞 | 数据库常年保持 < 50 MB，历史版本按 `content_sha256` 自动去重，Blob 可直出流式下载并无缝迁至 S3/R2 |
| 备份与垃圾回收 | 单文件一致，但增量备份差 | DB 每日 `pg_dump` 毫秒级完成；Blob 内容寻址不可变（immutable），增量 `restic/rclone` 极快，过期快照按引用计数异步 GC |
| **结论** | 仅适合永远只有极小快照的场景 | **推荐方案 2**：`profile.json`（~2.5 KB）加密存 `vault.devices` 表；所有 `storage-state*.json` 及未来 `tar.zst` 统一走 `blobs/<sha256前2位>/<sha256>.zst.enc` + `vault.device_snapshots` 引用 |

---

## 5. 加密设计（满足无人值守硬条件）

### 5.1 必须加密的数据边界

1. **强加密（AES-256-GCM 信封加密 + AAD）**：
   - `vault.account_credentials`：`password`、`totp_secret`、`otpauth_uri`；
   - `vault.account_oauth_tokens`：`refresh_token`、`access_token`、`id_token`；
   - `vault.devices`：`profile_spec_enc`（内含 `proxy.username/password` 及指纹完整参数）；
   - `vault.device_snapshots`：全部 Blob 文件（内含 Google 登录 Cookie 与 `localStorage`）；
   - `vault.accounts`：`recovery_phone_enc`（防止数据库备份泄漏手机号关联）。
2. **AAD（Additional Authenticated Data）绑定**：每次加密把 `v1|<table>|<account_id_or_device_id>|<record_id>|<kek_version>` 纳入 GCM AAD，杜绝攻击者篡改数据库把 A 账号的密文挪到 B 账号名下骗取解密。

### 5.2 信封加密与密钥轮换

```text
KEK (256-bit, 带 kek_version, 仅驻留内存/受保护密钥文件，永不入库)
  └── AES-256-GCM wrap ──► wrapped_dek (每条记录/每个快照独立随机 256-bit DEK)
                             └── AES-256-GCM encrypt(+AAD) ──► ciphertext / .zst.enc Blob
```

- **在线无痛轮换 KEK**：新增 `kek_v2` 到密钥环（服务端同时加载 `kek_v1`、`kek_v2`，写操作默认用最新版）→ 跑离线/低峰任务 `rotate-kek.mjs`，仅解密每条记录的 32 字节 `wrapped_dek` 并用 `kek_v2` 重新封装写回（无需触碰磁盘上任何大 Blob）→ 全部记录的 `kek_version >= 2` 后下线 `kek_v1`。
- **备份隔离**：数据库备份与 Blob 备份 **严禁包含 KEK**；KEK 单独冷备（纸质 QR / 加密硬件盘 / 2-of-3 分片）。拿到数据库+Blob 备份但没有 KEK 等于一堆不可解密的随机字节。

### 5.3 密钥托管方案对比（结合「无人值守机器不能靠人解锁」）

| 方案 | 原理 | 无人值守兼容性 | 风险与代价 | 结论 |
| :--- | :--- | :--- | :--- | :--- |
| **方案 A：服务端托管 KEK（systemd Credential / `0400` 密钥文件）** | KEK 存于 `tp5` `/etc/camoufox-vault/master.key`（`root:root 0400` 或 `systemd-creds encrypt` 绑定主机凭证），由 systemd `LoadCredential=` 仅注入 `camoufox-vault` 进程内存；终端拿机器令牌调 API | **完全满足**。任何无人值守脚本、定时保活、新装机器开机即用 | 攻陷 `tp5` `root` 者可同时拿到 DB 与 KEK；需通过 `knockd` + 最小权限 OS 用户隔离 + SSH 仅密钥 + 审计告警控制 | **推荐（默认）** |
| **方案 B：用户持主密码（端到端零知识）** | 主密码在客户端派生 KEK，服务端只存盲密文 | **不满足硬条件**。定时保活/注册脚本无法开机自动运行；若把主密码写进每台客户端磁盘，反而变成「每台终端都有解全库的万能钥匙」，丢一台笔记本等于全库泄密且无法吊销单机 | 无法做字段级 RBAC（拿主密码的人能解所有字段），服务端无法防 0-Cookie 覆盖 | **不推荐** |
| **方案 C：外部云 KMS / HashiCorp Vault** | 服务端不落地明文 KEK，每次启动或解包 DEK 调外部 KMS `Decrypt` | **满足**，且与宿主 `root` 解耦（需独立凭据访问 KMS） | 引入公网 KMS 延迟、额外费用与外部单点故障；`tp5` 所在网络若连 KMS 抖动会影响启动 | **可选进阶**（账号资产扩大到数百号高价值资产后平滑接入，因为信封加密接口不变） |

---

## 6. 访问控制、审计与管理版/客户端版边界

### 6.1 认证链与按机器发令牌

沿用并增强现有 `camoufox-cloud-gateway` 防护链（`knockd` 5s UDP 敲门 → HTTPS + TLS SHA-256 Pinning → 双轨认证）：

1. **人类管理员（App 界面登录）**：沿用 `users` + `sessions`（`scrypt` 密码 + `cfx_cloud_token` 会话），要求角色为 `owner` 或 `admin`，且本机管理版 App 仍须先通过 `adminGateSession`。
2. **机器/脚本令牌（`Authorization: Bearer cfx_m_<prefix>_<secret>`）**：
   - **一机一令牌、按用途最小授权**：例如：
     - `mac-rich-studio`（日常管理机）：`accounts:read`, `accounts:write`, `credentials:reveal`, `devices:pull`, `devices:push`, `leases:acquire`, `leases:force_release`
     - `mac-signup-bot`（无人值守建号机）：`accounts:write`, `credentials:write`, `devices:push`（**不给 `credentials:reveal`！被攻陷也不能拖库**）
     - `tp5-keepalive-worker`（保活机）：`accounts:read`, `accounts:write`, `devices:pull`, `devices:push`, `leases:acquire`（**同样不给 `credentials:reveal`**）
   - 数据库仅存 `sha256(token)`；终端丢失或脚本停用时，管理员在网关一键吊销该 `machine_token`，立即生效（无需改动其他机器）。

### 6.2 管理版（Admin）与客户端版（Client）边界

- **本地 App RPC 边界**：延续 v1.0.115 已落地的硬隔离——`accounts_*` 全部不进 `CLIENT_EDITION` 白名单，客户端版调用直接返回 `403`。
- **云端网关 API 边界**：`/api/v1/accounts/*`、`/api/v1/devices/*`、`/api/v1/leases/*`、`/api/v1/admin/machine-tokens/*` 全部要求 `user.role IN ('owner','admin')` 或具备对应 Scope 的有效 `machine_token`；普通 `member`/`manager` 会话令牌调用一律返回 `403`。
- **响应与日志安全**：
  - `GET /api/v1/accounts` 永不返回任何密文字段，只返回布尔标记（`hasPassword`、`has2fa`、`hasRt`）与脱敏展示（如手机号后四位）；
  - `POST /api/v1/accounts/:id/reveal` 强制附加 `Cache-Control: no-store`、`Pragma: no-cache`，响应体仅返回请求的单个字段（`password` / `totp_code` / `totp_secret` / `refresh_token`），并在前端 15–20 秒自动回遮；
  - 网关异常遥测、请求日志与 `audit_logs.detail_json` 统一经脱敏中间件过滤，**零密文落盘**。

### 6.3 审计记录

复用并扩展 `audit_logs`（或在独立库设 `vault.audit_logs` 不可修改追加表），强制记录以下高危动作：
- `cred.reveal`（记录谁/哪台机器、哪个账号、查了哪种字段 `password|totp|rt`、IP、结果）；
- `cred.write` / `cred.rotate`；
- `device.pull` / `device.push`（记录 `device_id`、`revision`、`login_cookie_count`、`good_promoted`）；
- `lease.acquire` / `lease.release` / `lease.force_release`（强制释放必填 `reason`）；
- `machine_token.create` / `machine_token.revoke`。

---

## 7. 同步流程设计

### 7.1 流程 A：注册建号（先写本机 → 异步推服务端 → 重试与对账）

```mermaid
sequenceDiagram
    participant Signup as "注册脚本 (qr-signup / creator)"
    participant LocalVault as "本机保险柜 (accounts-2fa.jsonl 0600)"
    participant Outbox as "本机 Outbox 队列 (0600)"
    participant Server as "服务端 Account Vault API"

    Signup->>LocalVault: 1. persistCredentials() 追加并 chmod 600
    LocalVault-->>Signup: 2. assertPersisted() 回读校验（失败则判建号失败！）
    Signup->>Outbox: 3. 写入待推事件 (含 idempotency_key)
    Signup->>Server: 4. 立即尝试 POST /api/v1/accounts/ingest
    alt 服务端 200 OK
        Server-->>Outbox: 标记 synced_at，更新本地游标
    else 断网 / 5xx / 敲门过期
        Outbox-->>Outbox: 保留 pending，按 5s/15s/45s/120s/5m 退避重试
    end
```

- **硬铁律保留**：`farm/core/credentials.mjs` 的 `persistCredentials` + `assertPersisted` 保持为建号成功与否的**第一道不可绕过闸门**；服务端不可达绝不会导致「号已建好但密码丢失」。
- **幂等写入**：每条 Outbox 记录携带确定性 `idempotency_key`；服务端按 `(account_id, cred_type, fingerprint_sha256)` 与 `client_event_id` 幂等去重，重复推送返回 `200 idempotent_replay`。
- **凭据防覆盖规则**：沿用 `credentials.mjs:35-50` 既定原则——同账号已存在有效 `password` / `totp_secret` 时，普通 `ingest` 不会用空值或新值静默覆盖旧值；只有显式 `rotate: true`（例如改密/重绑 2FA 脚本）才推进 `version + 1` 并保留旧版在历史表中可追查。
- **定期对账（Reconcile）**：新增 `ops/scripts/account-sync-reconcile.mjs`（可挂定时任务或由 App 手动触发）：
  1. 扫描本机 Outbox 中所有 `pending` 条目并补推；
  2. 对比本机 `accounts-2fa.jsonl` 每个邮箱的 `fingerprint_sha256` 与服务端 `GET /api/v1/accounts/reconcile-digest` 返回摘要，发现「本机有、服务端无」自动生成补推任务；发现「两者指纹不同」不自动覆盖，标红交人工核对。

### 7.2 流程 B：浏览器关闭上传登录态与多版本防冲突

借鉴并复用 `fingerprint/desktop/local-cloud-sync.mjs` 的写前日志/退避队列与 `profile-sync.mjs` 的 Zstd 压缩/SHA-256 校验机制，但针对账号池做专用轻量化裁剪：

1. **打包范围（严格白名单）**：
   - 必打包：`profile.json`（剥离 `profileDir`、`storageStatePath`）、`storage-state.json`、`storage-state.good.json`（若存在）；
   - 必排除：`traffic/`、`cache2/`、`*.tmp`、`.parentlock`、`lock`、`*.bak-*`；
   - 压缩：Node 24 原生 `zlib.createZstdCompress`（单包约 5–15 KB），计算 `content_sha256` 与 `login_cookie_count`（沿用 `account-profile.mjs` 的 `countLoginCookies` 口径）。
2. **上传时机**：
   - **优雅关闭时（主路径）**：`open-account.mjs` 保存登录态并执行 `browser.stop()` → `account-ops-runner.mjs` 等待子进程退出并经 `hasFirefoxProfileLockAsync` 确认文件锁释放 → 立即上传快照 → 收到服务端 `200` 后再释放分布式租约；
   - **运行中周期检查点（可选增强）**：每 2 分钟本地 `trackGoodStorageState` 若发现 `goodCookieCount` 较上次上传有提升或变更超过 10 分钟，由 runner 异步推送一次 checkpoint（不释放租约），即使机器突然断电最多也只丢 2 分钟。
3. **四重防冲突机制**：
   - **租约校验**：`lease_token` 与 `fencing_token` 必须匹配服务端当前活跃租约，旧机器/被强制抢锁后的僵尸进程上传一律 `409 lease_revoked`；
   - **版本乐观锁**：请求头带 `base_revision`（拉取时的服务端 `revision`），若服务端已被更新则 `409 version_conflict`；
   - **好态保护（Good-State Monotonic Guard）**：若本次上传的 `login_cookie_count < 3`（例如 Google 掉线或空页关闭），而服务端 `good_snapshot` 拥有 `>= 3` 条登录 Cookie，服务端仍将此次快照落为 `latest_snapshot`（便于审计排查），但**保持 `good_snapshot_id` 指向原好态不回退**，并在响应中返回 `warning: "preserved_previous_good_snapshot"`；
   - **本地持久化重试队列**：上传遇网络故障时，把已打包的加密前临时快照与元数据写入 `~/.local/state/gmail-account-creator/account-upload-queue/`（权限 `0600`），按 5s/15s/45s/120s 自动重试；重试成功前在服务端该设备标注待同步提醒。

### 7.3 流程 C：App / 脚本点击「启动浏览器」前拉取同步

```mermaid
sequenceDiagram
    participant User as "管理员 / App"
    participant Runner as "account-ops-runner"
    participant Server as "服务端 Account Vault API"
    participant Disk as "本机 profiles/<deviceId>/"
    participant Browser as "open-account.mjs (detached)"

    User->>Runner: 点击启动 (email)
    Runner->>Runner: 1. 查本机 .camoufox-leases~ 活锁 & phone-edge 探活
    Runner->>Server: 2. POST /api/v1/leases/acquire (accountId, machineId)
    alt 已被其他机器持有
        Server-->>Runner: 409 Conflict (持锁机器/时间/操作人)
        Runner-->>User: 弹窗提示占用方（管理员可二次确认强制释放）
    else 获取成功 (lease_token, fencing_token, device_id, head_sha256)
        Runner->>Server: 3. GET /api/v1/devices/:id/bundle (If-None-Match: local_sha256)
        alt 304 Not Modified
            Server-->>Runner: 本地已是最新，跳过下载
        else 200 OK (profile_spec + good/cur storage-state)
            Server-->>Runner: 返回密文传输体 (HTTPS) + sha256 + revision
            Runner->>Disk: 4. 校验 sha256 → 重写 profileDir/storageStatePath 为本机路径 → 原子替换
        end
        Runner->>Browser: 5. 清理 /tmp/hold_quit_<deviceId> → spawn 独立进程 + 30s 租约心跳
    end
```

- **路径跨机重写铁律**：拉取 `profile.json` 落盘时，**只重写 `profileDir` 和 `storageStatePath` 为当前机器的 `~/.local/state/gmail-account-creator/profiles/<deviceId>/...`**；`seeds`、`hardwareProfile`、`preset`、`resolvedGeolocation`、`resolvedTimezoneId`、`resolvedLocale`、`securityPolicy` 与 `proxy` 保持原样，确保换机器后指纹零漂移。
- **App 退出后保活兼容**：延续 v1.0.115 复核修复的成果——浏览器进程独立于 App（`detached: true` + `0600` 日志文件），且将「30s 租约心跳 + 退出后自动上传快照 + 释放远端租约」放到一个轻量独立的 **会话伴生守护器（`account-session-keeper.mjs`）** 随 `open-account.mjs` 同生命周期运行，确保用户关掉 App 窗口后，跨机租约依然持续续租、关闭浏览器后依然自动上传登录态！

---

## 8. 跨机器分布式锁设计

### 8.1 规则总览

| 阶段 | 行为规范 | 异常与边界处理 |
| :--- | :--- | :--- |
| **获取（Acquire）** | `POST /api/v1/leases/acquire`，服务端在数据库事务内按 `account_id` 原子抢占：`status != 'active' OR expires_at <= now()` 时成功，生成随机 `lease_token`（库内仅存哈希）、`fencing_token = old + 1`、`expires_at = now() + 180s` | 若已被他机持有且未过期：返回 `409` + `{holderMachineId, holderHostname, holderActor, acquiredAt, lastHeartbeatAt, expiresAt}`；若同机同 `lease_token` 重入则幂等续租 |
| **心跳（Heartbeat）** | 由伴生守护器每 **30 秒**调用 `POST /api/v1/leases/:accountId/heartbeat`（带 `lease_token` + `fencing_token`），前提是 `isPidAlive(browserPid) === true`；服务端延长 `expires_at = now() + 180s` | 连续 3 次网络失败记录告警但不强杀浏览器（避免丢最后 2 分钟登录态）；若服务端明确返回 `409 lease_revoked`（已被管理员强制接管），立刻向 UI/日志告警并触发优雅停止（或拒绝后续自动覆盖上传） |
| **过期（Expire）** | 断电/蓝屏/进程被强杀后，180 秒无心跳即自动失效，允许其他机器重新获取 | 服务端标记 `unclean_exit_flag = true`，新机器获取租约时收到提示「上次在 `<hostname>` 异常结束，最新快照停留在 `<ts>`」 |
| **优雅释放（Release）** | 浏览器优雅退出 + 本地快照上传成功（或明确确认无变更/入重试队列）后，调 `POST /api/v1/leases/:accountId/release` | 必须匹配 `lease_token` 与 `fencing_token`；释放后置 `status='released'`、`released_at=now()` |
| **强制释放（Force Release）** | 仅 `owner/admin` 或带 `leases:force_release` Scope 可调用 `POST /api/v1/leases/:accountId/force-release`（必填 `reason`） | 服务端将 `status='force_released'`、**立即将 `fencing_token + 1`**、清空 `lease_token_hash` 并写审计日志；旧机器后续任何心跳与上传均因 `fencing_token` 过期被拒绝，彻底防止脑裂覆盖 |

### 8.2 与本机 `.camoufox-leases~` 文件锁的协同关系

两层锁各司其职、不互相替代：

1. **服务端 `vault.account_leases`（L1 跨机锁）**：决定「全网哪台机器有权打开某个账号并回写登录态」，防多机并发。
2. **本机 `.camoufox-leases~/<deviceId>`（L2 本机进程锁）**：决定「本机是否已有 Camoufox 进程正在读写这个目录」，防同机 App 与手动命令行双开。
3. **协同顺序**：
   - 启动：`查 L2 本机无活进程` → `抢 L1 远端租约` → `拉取快照落盘` → `启动浏览器占 L2`；
   - 停止：`写 /tmp/hold_quit_<deviceId>` → `等浏览器退出释放 L2` → `上传快照` → `释放 L1 远端租约`。
   - **配套待办**：同步落地 `docs/ACCOUNT-MANAGER-FEASIBILITY.md` 8.3 节已登记的 `farm/core/account-profile.mjs:723` 修复（避免活租约时误删 `.camoufox-leases~` 目录）。

---

## 9. 新电脑一键安装方案

设计一个幂等、可重复执行的引导脚本：`ops/scripts/bootstrap-workstation.mjs`（配薄壳 `bootstrap.sh` 供裸机首次执行），目标让一台全新 macOS（或 Linux 运维机）在 **5 分钟内**可用账号池：

| 步骤 | 动作 | 验收判据（脚本自动核验） |
| :--- | :--- | :--- |
| 1. 基础环境 | 检查/安装 `git`、`zstd`、Node.js `24.x`（校验 `node -v >= 24.11` 与 `zlib.createZstdCompress` 可用） | `node -v` 与 `zstd --version` 均退出 `0` |
| 2. 仓库与依赖 | `git clone` 或 `git pull` 主仓 → `npm ci` → 执行 `npm run setup:camoufox`（`ops/scripts/ensure-camoufox-baseline.js` 下载校验 Camoufox `0.5.10-beta.2` 内核） | Camoufox 可执行文件存在且版本校验通过 |
| 3. SSH 与 `phone-edge` 隧道转发 | 引导放置 SSH 私钥到 `~/.ssh/id_ed25519_tp5`（强制检查权限 `0600` 且**拒绝放在 `~/Desktop` 下**，规避 macOS TCC 坑）→ 写入 `~/.ssh/config` `tp5` 别名 → macOS 生成并加载 `~/Library/LaunchAgents/com.pojia.edge-fwd.plist`（Linux 生成 `systemd --user` 单元） | `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18083/healthz` 返回 `200` |
| 4. 服务端接入凭据注入 | 交互式或通过一次性密封导入文件写入：`serverUrl`、`knockToken`、`tlsFingerprintSha256`、`machineId`（自动生成 UUID）与该机专属 `machineToken`；macOS 优先写入系统 Keychain，回退写入 `~/.local/state/gmail-account-creator/vault-client.json`（`0600`），**绝不留明文在 shell 历史中** | 敲门 + TLS Pinning 握手 + `GET /api/v1/auth/whoami` 返回 `200` 及对应 `scopes` |
| 5. App 安装与配置 | 从服务端 `/api/releases/latest?edition=admin` 自动下载对应平台 Admin 版安装包（或本机同步），自动把 App 模式切为 `accountStoreMode: "server"` | `http://127.0.0.1:17420/api/health` 返回 `ok: true`、`edition: admin` |
| 6. 只读冒烟自检 | 调用只读 `GET /api/v1/accounts` 核对账号数量、设备数与租约状态（**不启动任何真实账号浏览器**） | 返回账号数与服务端一致，本地零错误退出 |

---

## 10. 现有 10 个账号迁移、切换顺序与回退方案

### 10.1 迁移前核查清单 `[已确认]`

当前本机实测共 10 个成品号：
- 10/10 具完整密码 + 2FA + `gmailOk=true`；
- 1/10 具 RT（`jta158038`）；
- 8/10 已关联本地设备（7 个有 `storage-state.good.json`，`yki539039` 仅有 `storage-state.json` 含 13 条登录 Cookie，迁移时需同步核实是否晋升为首个 `good_snapshot`）；
- 2/10 无本地设备（`caq839189`、`nkm399377`，同时在 `tunnel-lost.json` 中，迁移时仅入库账号/凭据/事件/失联标记，待修隧道后首次打开建设备）；
- `acak338369` 实测有 1 条 `leaseStatus: unconfirmed` 残留记录，迁移前先确认无活浏览器进程再打包，避免拷到半写状态。

### 10.2 四步迁移与切换顺序

1. **Step 0 — 离线全量冷备（不可逆前保护）**：
   - 将本机 `farm/state/` 全目录 + 上述 8 个设备的核心文件（排除 `traffic/`）打成加密归档，存放在本机安全备份目录并校验 SHA-256；**全程不修改、不删除本机源文件**。
2. **Step 1 — 干跑校验（`migrate-to-server.mjs --dry-run`）**：
   - 复用 `account-manager-store.mjs` 的合并规则（确保与现有 App 视图 100% 口径一致）；
   - 自动剥离 `accounts-qr.jsonl` 历史明文字段，剥离 `profile.json` 的本机绝对路径；
   - 输出干跑报告（仅计数值、SHA-256、设备体积、缺失项清单，零密文打印），人工核对无误（总数 10、密码 10、2FA 10、RT 1、设备 8、有效快照 8）。
3. **Step 2 — 正式导入与回读对账（`--apply` + `verify-migration.mjs`）**：
   - 事务化批量导入服务端 `vault.*` 表并上传 8 份加密快照；
   - 运行只读对账脚本：对比两端每个邮箱的凭据 `fingerprint_sha256`、`profile_spec` 规范化哈希、`login_cookie_count`、出口 SN、恢复手机号与风控冷却时间，要求 **10/10 100% 一致**。
4. **Step 3 — 双跑灰度期（3–7 天）与正式切换**：
   - **阶段 A（隔离空目录实测）**：在本机新建空白临时状态目录（或拿第二台 Mac）配置 `accountStoreMode=server`，验证列表渲染、单账号启动（挑 1 个非核心号）、自动拉取登录态直进收件箱、优雅关闭自动上传并递增 `revision`；
   - **阶段 B（全量切换）**：本机 App 与脚本切到 `accountStoreMode=server`；
   - **阶段 C（旧文件封存）**：稳定运行满 7 天且经过至少一次恢复演练后，再将旧本机 `accounts-qr.jsonl` 历史明文清理归档。

### 10.3 回退方案（目标 RTO < 2 分钟）

- **快速开关回退**：App 与脚本保留 `accountStoreMode: "local" | "server"` 切换开关；服务端若出现严重故障，切回 `local` 立即恢复 v1.0.115 本机文件模式。
- **数据反向导出回退（`export-from-server.mjs`）**：若在服务端模式下已产生新登录态或新注册账号后需要回退，运行导出工具从服务端拉回最新密文与快照，生成标准 `0600` 的 `accounts-2fa.jsonl`、`accounts-qr.jsonl`、`antigravity-tokens.jsonl` 与还原路径后的 `profiles/<deviceId>/`，零数据损失回退单机模式。

---

## 11. 备份与恢复

### 11.1 三分离备份策略

1. **数据库备份**：
   - PostgreSQL：每日定时 `pg_dump --format=custom --no-owner`（或每小时增量 WAL 归档）；若选独立 SQLite 则使用在线一致快照 `sqlite3 ... ".backup"`（严禁直接 `cp` 正在写入的 WAL 文件）；
   - 备份文件本地仅留 7 天（`0600`），同步用 `restic` 或 `rclone` 加密推往异地节点（`vpn1` 或 S3/R2），保留 **7 日 + 4 周 + 6 月**。
2. **加密 Blob 备份**：
   - 因为 `/var/lib/camoufox-account-vault/blobs/` 内部文件天生按 `sha256` 内容寻址、不可变且已用 DEK 加密，直接增量同步到异地即可（增量体积极小，每次只传新增快照）。
3. **KEK 密钥备份（物理隔离）**：
   - KEK **绝对不随 DB/Blob 一起备份到任何网盘或异地备份机**；
   - 仅在生成和每次轮换时离线备份到 2 份独立介质（如加密硬件盘 + 离线纸质备份 / 2-of-3 Shamir 分片）。

### 11.2 恢复目标与演练机制

- **恢复目标**：RPO ≤ 1 次浏览器关闭（登录态） / ≤ 15 分钟（元数据与 WAL）；RTO ≤ 15 分钟。
- **自动化恢复演练**：每季度（及首次上线前）在 `tp5` 隔离临时目录执行一次完整冷恢复演练：拉取异地 DB 备份 + Blob 备份 + 注入测试用/离线 KEK → 校验全部账号记录可解密、AAD 验证通过、Blob SHA-256 100% 校验通过、Cookie 条数一致，演练完彻底粉碎临时目录。

---

## 12. 测试计划（全部在 `tp5` 远端执行）

严格遵循 `AGENTS.md` 铁律：所有测试均经 `TMPDIR=/tmp node ops/scripts/remote-ops.mjs test <files>` 在 `tp5` 隔离工作区执行，严禁在 macOS 本机直跑。若采用 PostgreSQL，沿用 `docs/BROWSING-SETTINGS-POSTGRES.md` 的「全新一次性、仅监听私有 Unix Socket 的临时 PG 实例 + 外层事务回滚」模式，绝不接触生产实例。

| 测试套件（拟新增） | 覆盖要点 | 通过门槛 |
| :--- | :--- | :--- |
| `tests/account-vault-crypto.test.mjs` | AES-256-GCM 信封加解密、AAD 跨行篡改拦截、错误 KEK 拒绝、KEK v1→v2 在线重封装轮换（不重加密 Blob）、零明文泄露断言 | 100% 通过，任何篡改必抛错 |
| `tests/account-vault-db.test.mjs` | 建表迁移幂等/冲突检查、账号/凭据/设备/快照/事件/号码去重 CRUD、`is_current` 部分唯一约束、`account_events` 拒绝明文密匙字段写入 | 100% 通过 |
| `tests/account-vault-lease.test.mjs` | 并发双机抢锁仅 1 个成功（另 1 个 `409`）、30s 心跳续租、180s TTL 过期自动可抢占并标 `unclean_exit_flag`、管理员强制释放递增 `fencing_token` 且旧机心跳/上传全被 `409` 拦截 | 并发 20 路压测零双持锁 |
| `tests/account-vault-sync.test.mjs` | 打包自动排除 `traffic/` 与 `SYNC_EXCLUDED_PATTERNS`、跨机 `profile.json` 仅重写路径不改指纹、0-Cookie 快照不覆盖 `good_snapshot_id`、`base_revision` 冲突拦截、断网 Outbox 退避重试与对账补推 | 100% 通过 |
| `tests/account-vault-auth.test.mjs` | 机器令牌前缀+哈希校验、Scope 最小权限（建号机调 `reveal` 必须 `403`）、吊销秒级生效、Client Edition 403、Admin `reveal` 带 `Cache-Control: no-store` 且审计日志无密文 | 100% 通过 |
| `tests/account-vault-migration.test.mjs` | 基于脱敏假数据夹具跑 `migrate-to-server` 干跑/导入/对账/反向导出回退全链路，核对历史明文剥离与指纹零漂移 | 100% 通过 |
| 回归验证 | 全量已有 `tests/account-manager.test.mjs` + `npm run remote:check` + `npm run ui:build` | 全绿退出码 `0` |

---

## 13. 分阶段落地顺序与工作量估算

| 阶段 | 交付内容 | 预估工作量 | 里程碑与可验收成果 |
| :--- | :--- | :--- | :--- |
| **Phase 0：拍板与基建准备** | 确认第 14 节 5 项决策；在选定节点安装数据库（若选 PG）、准备 `/var/lib/camoufox-account-vault/` 独立目录与 systemd `LoadCredential` KEK、配置异地备份任务 | **1 人天** | 空库迁移跑通、KEK 注入验证通过、备份脚本首跑成功 |
| **Phase 1：服务端核心仓与加密鉴权 API（MVP 底座）** | 迁移 SQL + 仓储层 + 信封加解密模块 + `machine_tokens` 鉴权与审计 + 账号/凭据/事件/揭密 API + 对应 tp5 远端测试 | **3–4 人天** | 任意授权机器经敲门+令牌可读账号列表、受控揭密单字段、写入事件，审计零密文 |
| **Phase 2：跨机租约与设备/登录态双向同步（MVP 闭环）** | `account_leases` 分布式锁 API + 设备/快照加密 Blob 上传下载 API（含好态护栏与路径重写）+ `account-session-keeper` 伴生心跳/上传器 + `account-manager-store` / `account-ops-runner` 接入 `server` 模式 + 前端租约归属/强制释放/离线横幅 | **3–4 人天** | **达成核心 MVP**：两台机器打开 App 看到同一批账号，点击启动自动拉取、互斥防双开、关闭自动上传 |
| **Phase 3：建号脚本 Outbox、对账与 10 号正式迁移** | `credentials.mjs` / 建号与运维脚本接入 Outbox 异步推 + `account-sync-reconcile.mjs` + `migrate-to-server.mjs` + `export-from-server.mjs` + 完成 10 个成品号迁移与 3–7 天双跑校验 | **2–3 人天** | 10 个成品号 100% 上云对账无误，新注册号自动同步，断网零丢号 |
| **Phase 4：新电脑一键安装、监控与恢复演练** | `bootstrap-workstation.mjs` + 首次完整冷恢复演练 + 第二台全新机器端到端实测验收 + 运维 SOP 文档 | **2–3 人天** | 新电脑 5 分钟一键可用，备份恢复演练闭环 |
| **合计** | **MVP（Phase 0–2）：7–9 人天** ｜ **完整版（Phase 0–4）：11–15 人天** | **11–15 人天** | 全功能多机生产就绪 |

---

## 14. 风险清单与需用户拍板的二选一问题

### 14.1 主要风险与缓解措施

| 风险 | 影响 | 缓解措施 |
| :--- | :--- | :--- |
| **跨机打开导致指纹/路径异常** | `profile.json` 中 `profileDir`/`storageStatePath` 若保留旧 Mac 路径，在另一台电脑会导致 Camoufox 找不到目录或新建空白指纹 | 拉取落盘层强制重写这两个路径字段并做字段级白名单断言；`seeds`/`hardwareProfile` 哈希前后严格校验 |
| **OS 差异导致指纹漂移（macOS 账号在 Linux 打开）** | 当前 8 个设备里多数为 Windows 虚拟指纹（`Surface Pro 9`、`Dell XPS` 等），由 Camoufox 虚拟化；但宿主字体/渲染差异仍存在 `[推测]` | 尽量在同平台或已知一致的 Camoufox 基线版本（`0.5.10-beta.2`）下运行；服务端记录 `camoufox_version`，版本不匹配时启动前警告 |
| **App 退出后租约无人续期或登录态未上传** | 退出 App 后若心跳停止，180s 后其他机器可能抢锁双开 | 心跳与关闭上传由独立伴生进程 `account-session-keeper` 随浏览器同生命周期运行，不依赖 App 进程存活 |
| **`tp5` 单点故障或同时作为构建宿主的误操作风险** | 远端构建/清理脚本误伤账号库 | 账号库数据与 KEK 放 `/var/lib/camoufox-account-vault/` 与 `/etc/camoufox-vault/`，彻底隔离于 `/root/build-workspaces/` 与 `/opt/camoufox-cloud/`，独立 OS 权限 + 每日异地备份 |
| **同步中途上传空 Cookie 冲掉好态** | 账号掉线关闭时覆盖原本可用的登录态 | 服务端强制执行 `good_snapshot_id` 单调护栏，低 Cookie 数快照永不覆盖有效 `good_snapshot` |
| **两台机先后对同一号改出口或补 2FA** | 数据覆盖 | 凭据默认「非空不覆盖、显式 rotate 保留历史」，设备/账号更新带 `row_version` / `base_revision` 乐观锁 |

### 14.2 必须由用户拍板的二选一问题清单

在进入 Phase 0 编码实施前，请对以下 **5 项关键决策**拍板：

1. **托管服务器：放 `tp5` 还是 `vpn1`？**
   - **选项 A（推荐）：放 `tp5`（`156.240.236.16:8443`）独立隔离目录 + 异地备份到 `vpn1`/对象存储**。理由：`tp5` 已实测有 192 核 / 1 TiB 内存 / 377 GB 空余磁盘，且 `camoufox-cloud-gateway`、`knockd`、`phone-edge` 全都在 `tp5`，所有终端只需维护一条敲门和隧道链路；`vpn1` 硬件现状本次未能验证。
   - **选项 B：放 `vpn1`（`156.238.245.223:9443`）**。理由：物理上与 `tp5` 的编译测试宿主彻底分离，但需先补齐 `vpn1` SSH 配置核验资源，且终端要同时连 `vpn1`（账号库）和 `tp5`（`phone-edge`）。

2. **数据库引擎：PostgreSQL 还是独立 SQLite？**
   - **选项 A（推荐）：在选定服务器上部署独立 PostgreSQL（仅监听 `127.0.0.1`/Unix Socket）**。理由：符合仓库现有 `docs/BROWSING-SETTINGS-POSTGRES.md` 规范，原生支持最小权限角色、行级并发锁、`JSONB`、WAL 在线热备与未来多服务扩展，且 `tp5` 内存/磁盘极其充裕。
   - **选项 B：独立 SQLite 文件（`account-vault.sqlite`，WAL 模式，继续用 Node 24 内置 `node:sqlite`）**。理由：零新服务安装、零新 npm 依赖（不引入 `pg`），只要所有读写严格收敛到单进程 `gateway.mjs`，10–5000 号规模下完全胜任，但缺少行级并发与原生 WAL PITR，后续若拆多进程需再迁库。

3. **加密主密钥（KEK）保管方式：服务端托管 vs 外部 KMS？**
   - **选项 A（推荐）：服务端托管（systemd `LoadCredential` / `root 0400` 独立密钥文件 + 离线冷备）**。理由：完全满足无人值守脚本与多机开机即用，无外部公网 KMS 延迟与费用，配合 `knockd` + 最小权限隔离 + 备份与 KEK 物理分离已具备高安全基线。
   - **选项 B：引入外部云 KMS（如 AWS/GCP KMS）或独立 HashiCorp Vault**。理由：即使宿主机 `root` 失陷也无法离线导出 KEK，但引入公网依赖、额外计费与多一道运维故障点（注意：方案已采用信封加密，选 A 以后也可无缝平滑切到 B）。

4. **断网时是否允许启动已有账号的浏览器？**
   - **选项 A（推荐）：默认禁止（Fail-Closed），仅保留管理员手动二次确认的「离线应急单机启动」开关（标脏且联网后人工确认合并）**。理由：彻底杜绝断网导致的双机并发登录同一 Google 账号风控与登录态互盖。
   - **选项 B：允许断网直接用本机缓存启动，联网后自动覆盖上传**。理由：操作最省心，但极易在两台电脑交替使用时引发静默覆盖和 Google 异地并发风控。

5. **设备同步包含的范围：仅核心配置与登录态（推荐）还是整目录含 `traffic/`？**
   - **选项 A（推荐）：仅同步核心文件（`profile.json` 脱路径 + `storage-state*.json`），排除 `traffic/`**。理由：单号仅 ~15–45 KB（压缩后 ~5–15 KB），10 个号不到 100 KB，跨机启动秒级拉取且服务端磁盘零压力。
   - **选项 B：同步完整设备目录（含 `traffic/` 抓包日志）**。理由：可在异机复盘历史抓包，但单号膨胀 1000 倍至 10–35 MB，拉取与上传慢且严重浪费备份空间。

---

## 15. 实现记录（特性分支 `feat/account-server-store`）

> **工作方式**：在独立工作树 `/Users/rich/Desktop/develop/work/pg/.worktrees/camoufox-account-server-store`（分支 `feat/account-server-store`）完成全部实现；未修改主工作树、未发布到生产 `/opt/camoufox-cloud`、未触碰生产 SQLite 或现有其他业务的 Postgres 容器、未迁移真实 10 个账号、未启动任何真实账号浏览器。

### 15.1 已完成模块清单

1. **服务端 Account Vault 核心与 PostgreSQL 仓储**（`ops/cloud-server/`）：
   - `account-vault-contract.mjs`：共享契约常量、Scope 预设（`admin_workstation` / `signup_bot` / `keepalive_worker`）、错误码、禁用明文字段集与 AAD 构造器。
   - `migrations/001-account-vault.sql`：独立 `vault` schema 与 10 张核心表（`accounts`、`account_credentials`、`account_oauth_tokens`、`devices`、`device_snapshots`、`account_events`、`phone_usage_events`、`account_leases`、`machine_tokens`、`audit_logs`），无需 `CITEXT` 扩展，`REVOKE ALL FROM PUBLIC`。
   - `account-vault-crypto.mjs`：AES-256-GCM 信封加解密、跨行 AAD 绑定、`rewrapDek` 在线无痛 KEK 轮换（不重加密 Blob）、Zstd+AEAD Blob 编解码、严格 Base32 校验与 RFC 6238 TOTP 生成、`0600` 密钥环读写与日志脱敏。
   - `account-vault-blobs.mjs`：内容寻址加密 Blob 存储（`<blobDir>/<sha256[0..2]>/<sha256>.zst.enc`，`0600` 原子写入）。
   - `account-vault-pg.mjs`：`pg` 连接池生命周期与强制环回/私有 Unix Socket 校验。
   - `account-vault-store.mjs`：全套账号归并、幂等写入、单字段揭密审计、数据库级原子跨机租约（含 `fencing_token` 与超时异常退出标记）、设备与登录态同步（含 `good_snapshot_id` 单调护栏）、机器令牌哈希存储与即时吊销、对账摘要与 KEK 轮换。
2. **网关 HTTP API 与最小接线**（`ops/cloud-server/`）：
   - `account-vault-routes.mjs`：16 个 `/api/v1/*` 路由，双轨鉴权（`Bearer cfx_m_...` 机器令牌最小 Scope 校验 / 网关 `owner|admin` 会话，拒绝 `member`/`manager` 403），`reveal` 强制 `Cache-Control: no-store`、`Pragma: no-cache`，错误与日志全脱敏。
   - `gateway.mjs`：按需初始化 Account Vault（未配置环境变量时不加载/不连接 `pg`，确保零回归），停机时优雅关闭 PG 连接池。
3. **桌面 App 服务端模式、双向同步与 UI**（`fingerprint/desktop/`）：
   - `account-vault-client.mjs`：网关客户端（敲门 + TLS Pinning / 直连）、`vault-client.json` + `0600` `vault-machine-auth.json`、`profile.json` 跨机路径重写（仅改 `profileDir`/`storageStatePath`，完整保留指纹与代理）、打包严格排除 `traffic/` 与缓存目录、脱敏离线只读缓存（零密文）与持久化上传重试队列。
   - `account-session-keeper.mjs`：独立伴生守护进程（不随 App 退出中断），每 30 秒续租，收到 `409 lease_revoked` 自动触发退出，浏览器关闭待 Firefox 锁释放后自动打包上传并释放远端租约。
   - `account-manager-store.mjs` / `account-ops-runner.mjs` / `server.mjs` / `src/api.ts` / `src/components/AccountsView.tsx`：新增 `mode: 'local' | 'server'` 切换、离线横幅与断网默认 Fail-Closed（仅管理员二次确认应急启动并写 `.offline-dirty.json`）、远程租约持有人展示与强制释放弹窗、客户端版全部 `accounts_*` RPC 保持 `403`。
4. **遗留缺陷修复、Phase 3/4 工具脚本与生产运维手册**：
   - `farm/core/account-profile.mjs`：修复第 723 行双开误删活租约缺陷（新增 `inspectProfileLease` / `recoverStaleLeaseIfDead`，活 PID 抛出 `ERR_CAMOUFOX_PROFILE_BUSY` 绝不调用 `forceClearLeaseDir`，仅确认死 PID 或未确认残留才清理重试）。
   - `farm/core/account-outbox.mjs`、`ops/scripts/migrate-to-server.mjs`、`ops/scripts/export-from-server.mjs`、`ops/scripts/account-sync-reconcile.mjs`、`ops/scripts/bootstrap-workstation.mjs`。
   - 生产运维脚本（已写完、**未对生产执行**）：`ops/scripts/vault-ops/setup-postgres-tp5.sh`、`init-master-key.mjs`、`backup-vault.sh`、`restore-vault-drill.sh` 及完整运维手册 [ACCOUNT-SERVER-STORE-RUNBOOK.md](./ACCOUNT-SERVER-STORE-RUNBOOK.md)。

### 15.2 远端验证结果（`tp5` 独立工作区 `/root/build-workspaces/camoufox-profile-suite-acct-vault`）

1. **隔离一次性 PostgreSQL 16 端到端验收**（`node ops/scripts/vault-ops/run-e2e-pg-tp5.mjs`，使用独立临时容器 `f2f98726820d` 监听 `127.0.0.1:<随机端口>` + 独立测试主密钥 + 合成假数据，测试后自动清理容器）：
   - 结果：**8/8 通过，0 失败，0 跳过**（退出码 `0`）。
   - 逐项覆盖全部 9 项必验指标及扩展项：
     1. 数据库全表及磁盘 Blob 文件落盘全为密文（0 条假密文明文命中）；
     2. 网关日志与 `vault.audit_logs` 审计记录 0 条假密文命中；
     3. 第二台机器抢同一账号锁返回 `409 vault_lease_conflict` 并附持锁方信息；
     4. 心跳停止后短 TTL（2s）自动过期，第二台机器成功抢锁并标记 `previousLeaseExpiredUncleanly: true`；
     5. 15 条登录 Cookie 好态后上传 1 条/0 条退化快照，服务端保留 `good_snapshot_id`（返回告警）且拉取仍得 15 Cookie 好态；
     6. 拉取到第二台机器后 `profileDir`/`storageStatePath` 正确改写为目标机路径，指纹参数完整不变，且 `traffic/`、`cache2/` 被排除；
     7. `signup_bot` 机器令牌可入库但调 `/reveal` 返回 `403`；
     8. 网关非管理员（`member`）及客户端版 `CAMOUFOX_EDITION=client` 调用均返回 `403`；
     9. `vault.machine_tokens` 仅存 SHA-256 哈希，调用 `DELETE` 吊销后下一次请求立即 `401`；
     10. 另验证 `force-release` 递增 `fencing_token` 拦截旧机、KEK `v1 -> v2` 在线轮换不重加密 Blob、断网 `503` 拦启动与管理员二次确认 `.offline-dirty.json`、合成数据迁移干跑/导入/对账/反向导出回退闭环，以及 `account-profile.mjs:723` 活 PID 保护与死 PID 回收回归。
2. **既有套件零回归**：
   - `tests/cloud-gateway.test.mjs`、`tests/cloud-engine-chaos.test.mjs`、`tests/desktop-app-updater.test.mjs`、`tests/account-manager.test.mjs`：**32/32 通过，0 失败**（退出码 `0`）。
3. **分发预检、前端编译与密文扫描**：
   - `remote-ops.mjs check`：退出码 `0`；
   - `remote-ops.mjs build:ui --no-pull-dist`（`tsc --noEmit && vite build`）：退出码 `0`（产物含 `AccountsView-BXcLcd5o.js`）；
   - 针对本机 `farm/state` 真实密文集全量扫描特性工作树全部 32 个改动/新增文件：**0 命中**。

### 15.3 尚未执行（留待用户确认后按 Runbook 上线）

- 尚未将 `feat/account-server-store` 合并到 `main`；
- 尚未在 `tp5` 生产环境执行 `setup-postgres-tp5.sh`、`init-master-key.mjs` 及发布新版网关到 `/opt/camoufox-cloud`；
- 尚未迁移本机 10 个真实成品号，也未改动本机 `farm/state`、设备目录或启动任何真实账号浏览器。

---

## 16. 合并与复验记录

### 16.1 合并前四项生产安全复核（已全部 `已确认`）

1. **本地模式零回归（`已确认`）**：
   - 使用特性分支 `fingerprint/desktop/account-manager-store.mjs` 在无任何 Account Vault 配置（空白 `stateDir`）下，对本机真实 `farm/state` 与 `~/.local/state/gmail-account-creator/profiles` 执行只读归并，同时拦截 `globalThis.fetch` / `http.request` / `https.request`。
   - 结果：`mode="local"`、`configured=true`、`offline=false`，汇总 `total=10, withPassword=10, with2fa=10, withRt=1, readyCount=10, withDevice=8, withRisk=2, tunnelLost=3, activeLeases=0`；8 个设备目录 ID 与登录/好态 Cookie 条数与合并前一致（`jta158038` 20/20、6 号 13/13、`yki539039` 13/0、`caq839189` & `nkm399377` 无设备 0/0）；针对 33 条真实密文检索 `secretHits=0`，对外网络调用 `netCalls=0`。
2. **网关启动不依赖 `pg`（`已确认`）**：
   - 代码核实：`ops/cloud-server/gateway.mjs` 仅静态导入 `account-vault-routes.mjs`（不引 `pg`），唯一加载 `pg` 的 `account-vault-pg.mjs` 仅在 `initAccountVaultFromEnv()` 检测到 `CAMOUFOX_VAULT_PG_URL`/`CAMOUFOX_VAULT_PG_SOCKET` + `CAMOUFOX_VAULT_KEY_FILE` + `CAMOUFOX_VAULT_BLOB_DIR` 全齐时动态 `import()`。
   - `tp5` 隔离目录实启验证：在仅含 `ws`、确认 `require('pg')` 报 `MODULE_NOT_FOUND` 的临时目录 `/tmp/gw-nopg-check-*` 启动 `createCloudGateway`，实测 `GET /api/health` 返回 `200 {"ok":true,"service":"camoufox-cloud-gateway"}`，`GET /api/v1/accounts` 返回 `503 {"error":"Account Vault 未配置","code":"vault_not_configured"}`。
3. **注册与运维脚本默认行为不变（`已确认`）**：
   - `git diff --name-status main..HEAD -- farm/ ops/scripts/` 核实 `batch_sms.mjs`、`open-account.mjs`、`relogin-account.mjs`、`keepalive.mjs`、`credentials.mjs`、`qr-signup.mjs`、`creator.js` 零改动；`farm/core/account-outbox.mjs` 未配置时不动作。
4. **`ops/scripts/vault-ops/run-e2e-pg-tp5.mjs` 延迟加载 `pg` 修复（`已确认`）**：
   - 移除顶层 `import pg from 'pg'`，改为仅在 Linux/`tp5` 侧 `waitForPostgresReady()` 内动态 `await import('pg')`（已提交至 `feat/account-server-store` `3e231aa` / `v1.0.117`）。
   - macOS 本机直跑 `TMPDIR=/tmp CAMOUFOX_REMOTE_DIR=/root/build-workspaces/camoufox-profile-suite-acct-vault node ops/scripts/vault-ops/run-e2e-pg-tp5.mjs` 自动转交 `tp5` 执行，一次性容器 `camoufox-vault-e2e-12caf8e9f38b` 通过 `8/8`（0 失败，0 跳过）。

### 16.2 上一轮基线 13 项混沌测试结果（`feat/account-server-store` `3e231aa` 合并 `origin/main` 前，`tp5` / `PING0_GATE=off`）

| 测试文件 | 退出码 | 结果 | 备注 |
| :--- | :---: | :--- | :--- |
| `tests/camera-chaos.test.mjs` | 0 | 5/5 pass, 0 fail, 0 skip | — |
| `tests/camera-pack-chaos.test.mjs` | 0 | 7/7 pass, 0 fail, 0 skip | — |
| `tests/cloud-engine-chaos.test.mjs` | 0 | 5/5 pass, 0 fail, 0 skip | — |
| `tests/core-subengines-chaos.test.mjs` | 0 | 11/11 pass, 0 fail, 0 skip | — |
| `tests/desktop-sync-engine-chaos.test.mjs` | 0 | 11/11 pass, 0 fail, 0 skip | — |
| `tests/farm-engine-chaos.test.mjs` | 0 | 11/11 pass, 0 fail, 0 skip | — |
| `tests/fingerprint-chaos.test.mjs` | 0 | 8/10 pass, 0 fail, 2 skip | 2 项为 `CAMOUFOX_CHAOS_LIVE=1` 选跑无头压测 |
| `tests/ip-reputation-chaos.test.mjs` | 0 | 10/10 pass, 0 fail, 0 skip | `PING0_GATE=off` 隔离外网 |
| `tests/local-profile-chaos.test.mjs` | 0 | 9/9 pass, 0 fail, 0 skip | — |
| `tests/local-profile-ui-chaos.test.mjs` | 0 | 7/7 pass, 0 fail, 0 skip | — |
| `tests/network-proxy-chaos.test.mjs` | 0 | 9/9 pass, 0 fail, 0 skip | — |
| `tests/runtime-concurrency-chaos.test.mjs` | 0 | 6/6 pass, 0 fail, 0 skip | — |
| `tests/telemetry-camera-gating-chaos.test.mjs` | 0 | 6/6 pass, 0 fail, 0 skip | — |

### 16.3 合入 `origin/main`（`154eb74` / `v1.0.118`）冲突解决与三项核对

1. **版本/清单类 7 个文件**：`VERSION`、`biz/subrepo.json`、`farm/subrepo.json`、`fingerprint/subrepo.json`、`ops/subrepo.json`、`repo-manifest.json`、`package.json` 全部取远端更高版本 `1.0.118`（提交时由 `.githooks` 自动递增绑定主仓版本）；确认 `package.json` 第 173 行完整保留 `"pg": "^8.16.0"`。
2. **`fingerprint/desktop/server.mjs`**：自动合并成功，`node --check` 与后续全套测试无回归。
3. **`farm/core/account-profile.mjs` 三处实质冲突解决**：
   - 以 `origin/main` 同事结构为底（完整保留 `isSafeProfileId`、`resolveSafeChildPath`、含 `CAMOUFOX_STORAGE_DIR` 的 `leaseCandidateDirs`、`isPidAlive(pid, killFn)`、`forceClearLeaseDir`/`clearStaleLease` 的 `rawOpts` 与严格单目录 `profilesDir` 语义、以及 `openAccountProfile` 外层 `networkEngine.close()` 泄漏防护与所有其他修复）；
   - 在其上接入本分支活进程保护：导出 `resolveLeaseCandidateDirs` 与 `inspectProfileLease`（复用 `isSafeProfileId`、`leaseCandidateDirs`、`isPidAlive(pid, killFn)`）；导出 `recoverStaleLeaseIfDead`（检测到活 PID 绝不调用 `forceClearLeaseDir`，直接抛出 `ERR_CAMOUFOX_PROFILE_BUSY` 并附原始错误消息与 `activePid`/`activePids`/`leaseDir`/`cause`）；在 `openAccountProfile` 复用异常捕获中改由 `recoverStaleLeaseIfDead` 统一执行活进程拦截与死租约回收。
   - **三项核对（全部通过）**：
     - 冲突标记检查：`grep` 全冲突文件及 `server.mjs`，结果 `CONFLICT_MARKERS=0`，`node --check` 退出码 `0`；
     - 相对 `origin/main` 差异（`git diff origin/main -- farm/core/account-profile.mjs`）：**仅有 3 处本分支活进程保护增量**（`resolveLeaseCandidateDirs`/`inspectProfileLease`、`recoverStaleLeaseIfDead`、`openAccountProfile` 复用捕获接入）；
     - 相对本分支原 HEAD 差异（`git diff HEAD -- farm/core/account-profile.mjs`）：**仅含 `origin/main` 同事新增改动**（+875/-183 行，含路径安全、`CAMOUFOX_STORAGE_DIR`、`rawOpts`、时区/代理/netd 修复等）。

### 16.4 合并 `origin/main` 后 `tp5` 完整复验结果（`CAMOUFOX_REMOTE_DIR=/root/build-workspaces/camoufox-profile-suite-acct-vault`、`PING0_GATE=off`）

1. **账号库、网关与更新器套件（5 文件全过，0 失败，0 跳过）**：
   - `tests/account-vault-crypto.test.mjs`：5/5 pass（`rc=0`）
   - `tests/account-profile-lease-guard.test.mjs`：2/2 pass（`rc=0`）
   - `tests/account-manager.test.mjs`：7/7 pass（`rc=0`）
   - `tests/cloud-gateway.test.mjs`：7/7 pass（`rc=0`）
   - `tests/desktop-app-updater.test.mjs`：13/13 pass（`rc=0`）
2. **一次性 PostgreSQL 16 端到端验收（`node ops/scripts/vault-ops/run-e2e-pg-tp5.mjs`，macOS 直跑转交 `tp5`）**：
   - 结果：**8/8 pass, 0 fail, 0 skip**（`rc=0`，容器 `camoufox-vault-e2e-dd6c921ef0da` 测试后自动清理）。
3. **仓库全部 27 个 `*chaos*.test.mjs` 套件逐项结果（全部 `rc=0 / fail=0`）**：

| # | 测试文件 | 结果 | 备注 |
| :-: | :--- | :--- | :--- |
| 1 | `tests/account-profile-fingerprint-chaos.test.mjs` | 10/10 pass, 0 fail, 0 skip | 同事新增 |
| 2 | `tests/camera-chaos.test.mjs` | 5/5 pass, 0 fail, 0 skip | 原有 13 之一 |
| 3 | `tests/camera-pack-chaos.test.mjs` | 7/7 pass, 0 fail, 0 skip | 原有 13 之一 |
| 4 | `tests/canvas-randomization-chaos.test.mjs` | 11/11 pass, 0 fail, 0 skip | 同事新增 |
| 5 | `tests/cloud-engine-chaos.test.mjs` | 5/5 pass, 0 fail, 0 skip | 原有 13 之一 |
| 6 | `tests/core-subengines-chaos.test.mjs` | 11/11 pass, 0 fail, 0 skip | 原有 13 之一 |
| 7 | `tests/desktop-sync-engine-chaos.test.mjs` | 11/11 pass, 0 fail, 0 skip | 原有 13 之一 |
| 8 | `tests/farm-engine-chaos.test.mjs` | 11/11 pass, 0 fail, 0 skip | 原有 13 之一 |
| 9 | `tests/fingerprint-chaos.test.mjs` | 8/10 pass, 0 fail, 2 skip | 原有 13 之一；2 skip 为 `CAMOUFOX_CHAOS_LIVE=1` 门控 |
| 10 | `tests/fingerprint-telemetry-chaos.test.mjs` | 11/11 pass, 0 fail, 0 skip | 同事新增 |
| 11 | `tests/historical-camera-device-chaos.test.mjs` | 7/7 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 12 | `tests/historical-cloud-zstd-packaging-chaos.test.mjs` | 7/7 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 13 | `tests/historical-desktop-lifecycle-chaos.test.mjs` | 8/8 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 14 | `tests/historical-farm-flow-vision-chaos.test.mjs` | 12/12 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 15 | `tests/historical-farm-identity-chaos.test.mjs` | 8/8 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 16 | `tests/historical-fingerprint-core-chaos.test.mjs` | 12/12 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 17 | `tests/historical-network-geo-firewall-chaos.test.mjs` | 13/13 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 18 | `tests/historical-security-updater-chaos.test.mjs` | 11/11 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 19 | `tests/historical-traffic-capture-privacy-chaos.test.mjs` | 9/9 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 20 | `tests/historical-ziniao-sku-audit-chaos.test.mjs` | 14/14 pass, 0 fail, 0 skip | 历史 10 套之一 |
| 21 | `tests/ip-reputation-chaos.test.mjs` | 11/11 pass, 0 fail, 0 skip | 原有 13 之一；`PING0_GATE=off` 隔离外网 |
| 22 | `tests/local-profile-chaos.test.mjs` | 9/9 pass, 0 fail, 0 skip | 原有 13 之一 |
| 23 | `tests/local-profile-ui-chaos.test.mjs` | 7/7 pass, 0 fail, 0 skip | 原有 13 之一 |
| 24 | `tests/network-proxy-chaos.test.mjs` | 9/9 pass, 0 fail, 0 skip | 原有 13 之一 |
| 25 | `tests/ping0-gate-chaos.test.mjs` | 8/8 pass, 0 fail, 0 skip | 同事新增；`PING0_GATE=off` 隔离外网 |
| 26 | `tests/runtime-concurrency-chaos.test.mjs` | 6/6 pass, 0 fail, 0 skip | 原有 13 之一 |
| 27 | `tests/telemetry-camera-gating-chaos.test.mjs` | 6/6 pass, 0 fail, 0 skip | 原有 13 之一 |

4. **分发预检与前端编译**：
   - `node ops/scripts/remote-ops.mjs check`：退出码 `0`；
   - `node ops/scripts/remote-ops.mjs build:ui --no-pull-dist`：退出码 `0`（UI 缓存命中 `sha256=13e7ae8f39d3`，零错误）。
   - **未验证项**：仅 `tests/fingerprint-chaos.test.mjs` 中需显式开启 `CAMOUFOX_CHAOS_LIVE=1` 的 2 项实机无头压测未运行；其余生产上线动作（装 PostgreSQL、生成主密钥、发布网关、签发令牌、迁移真实账号、同步本机 App）按本轮约束未执行。

### 16.5 合入 `main`、远端推送回读与工作树回收

- **特性分支合并提交**：`611b10a0150394f8703ad16f3de5a837a13028a4`（`v1.0.118`，将 `origin/main` `154eb748bdb1fe4f5e537e05df163325fe00f8df` 合入 `feat/account-server-store`）。
- **主分支 `--no-ff` 合并提交**：`aac44f3f4279b6552cc8a94a2e9000492ec97340`（主仓版本 `v1.0.118`，由 `.githooks` 自动校验绑定；内容与 `feat/account-server-store` 末端 `611b10a` 逐文件一致，`git diff --stat` 为空）。
- **主工作树旧稿与同事未提交文件核对**：
  - 主工作树原未跟踪旧稿已先备份至 `/tmp/ACCOUNT-SERVER-STORE-DESIGN.old.md` 后移走；
  - 合并前后同事未提交的 3 个文件均未被触碰、SHA-256 完全一致：
    - `fingerprint/desktop/vendor/extensions/gemini-auth-helper.xpi`：`b674ae8866935acdd3436973481ed574cf4214a2c305c9cc677b8e572a69333a`
    - `fingerprint/desktop/vendor/extensions/google-qr-sms-helper.xpi`：`cd1e696e23545fc45eb26337d4084cfc7b0b7c3313e16de48058879ec0c1a6b0`
    - `23:12:10`（0 字节）：`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **远端推送回读**：`git push origin main` 成功（`154eb74..aac44f3`），`git ls-remote origin refs/heads/main` 返回 `aac44f3f4279b6552cc8a94a2e9000492ec97340`，与合并提交完全一致。
- **工作树与分支回收**：
  - `git merge-base --is-ancestor feat/account-server-store main` 确认已完全合入；
  - 已执行 `git worktree remove /Users/rich/Desktop/develop/work/pg/.worktrees/camoufox-account-server-store`、`git worktree prune`、`git branch -d feat/account-server-store`；
  - `git worktree list` 核验仅余主工作树 `/Users/rich/Desktop/develop/work/pg/camoufox-profile-suite`；
  - 远端特性分支 `origin/feat/account-server-store`（`3e231aad9f171221a8f5a3693019d91c00ff3389`）按要求保留未动。
- **上线范围说明**：本轮仅完成代码合并、测试复验、推送与工作树回收；未安装生产 PostgreSQL、未生成生产主密钥、未发布网关到 `/opt/camoufox-cloud`、未签发令牌、未迁移真实 10 个账号、未同步进本机 App、未修改 `farm/state` 或设备目录，未启动任何真实账号浏览器。
