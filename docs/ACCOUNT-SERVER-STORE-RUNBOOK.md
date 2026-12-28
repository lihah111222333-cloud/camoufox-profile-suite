# Google 账号池服务端化生产运维手册（Account Vault Runbook）

> **适用版本**：Account Vault v1（对应 `docs/ACCOUNT-SERVER-STORE-DESIGN.md`）  
> **安全铁律**：
> 1. 本文档仅包含命令模板与占位符，**严禁**写入任何真实密码、2FA 种子、RT、Cookie、KEK 或机器令牌。
> 2. 所有数据库备份、Blob 备份与 KEK 密钥严格执行**三分离**（KEK 永不进入备份盘或异地备份机）。
> 3. `tp5` 生产数据库与云网关目录 `/opt/camoufox-cloud` 严格隔离于编译工作区 `/root/build-workspaces/`，严禁手工 `rsync --delete` 覆盖生产目录。

---

## 本次中转机迁移范围

生产网关、独立更新监听和存储继续归 TP5，原端口 8443、8444 保持不变。旧机 `vpn1` 上的目录或客户端中的 9443、9444 兼容预设不能证明服务仍在运行。本次目标是独立轻量服务器 `ai100-vpn1-01`（SSH 别名 `vpn1-1`）。原管理机 `ai100-mgmt-01` 不接收这些服务。切换前先核对旧机单元、实际监听与转发、独有数据和接入方。仅对确认仍使用旧机的入口安排切换，按新端点独立核验证书和更新通路。不得复用另一主机的信任配置，也不要改动现有 TP5 客户端。旧地址仅用于历史核对与回退。异地备份见第 8.1 节。

## 目录

1. [在 `tp5` 安装独立 PostgreSQL 实例（不触碰现有容器）](#1-在-tp5-安装独立-postgresql-实例不触碰现有容器)
2. [生成与离线冷备份主密钥（KEK）](#2-生成与离线冷备份主密钥kek)
3. [配置网关环境变量并安全发布](#3-配置网关环境变量并安全发布)
4. [签发与吊销按机器最小权限令牌](#4-签发与吊销按机器最小权限令牌)
5. [迁移现有 10 个账号（冷备 → 干跑 → 导入 → 对账）](#5-迁移现有-10-个账号冷备--干跑--导入--对账)
6. [新电脑 5 分钟一键装机（macOS / Linux）](#6-新电脑-5-分钟一键装机macos--linux)
7. [紧急回退方案（RTO < 2 分钟）](#7-紧急回退方案rto--2-分钟)
8. [日常三分离备份与季度恢复演练](#8-日常三分离备份与季度恢复演练)
9. [常见故障与应急排查](#9-常见故障与应急排查)
10. [上线记录（2026-12-13）](#10-上线记录2026-12-13)

---

## 1. 在 `tp5` 安装独立 PostgreSQL 实例（不触碰现有容器）

`ops/scripts/vault-ops/setup-postgres-tp5.sh` 会在 `tp5` 上创建独立的原生 OS 集群 `camoufox-vault`：
- **端口与监听**：仅监听 `127.0.0.1:15432` 与私有 Unix Socket `/var/run/camoufox-vault-pg`（绝不使用公网监听，也**绝不触碰**任何已有 Docker Postgres 容器及默认 `5432` 端口）。
- **目录布局**：
  - 数据目录：`/var/lib/camoufox-account-vault/pgdata`（`0700`，`postgres:postgres`）
  - 加密 Blob 存储：`/var/lib/camoufox-account-vault/blobs`（`0700`，`camoufox-gw:camoufox-gw`）
  - 密钥与角色环境文件：`/etc/camoufox-vault/`（`0700`）
- **最小权限角色分离**：
  - 迁移角色 `camoufox_vault_migrator`：仅用于执行 DDL 迁移 `001-account-vault.sql`；
  - 应用角色 `camoufox_vault_app`：仅拥有 `vault` schema 下表的 `SELECT, INSERT, UPDATE, DELETE` 与序列 `USAGE, SELECT`，无 `SUPERUSER` / `CREATEDB` / 建表权限。

先发布或同步最新代码到 `/opt/camoufox-cloud`（见第 3 节）拿到 `001-account-vault.sql` 后，在 `tp5` 以 `root` 执行：

```bash
# 1. 先核查现有 Docker 容器与 15432 端口未被占用
docker ps --format 'table {{.Names}}\t{{.Ports}}'
ss -ltn | grep 15432 || echo "15432 free"

# 2. 执行独立 PG 安装与初始化（必须显式传 --confirm-tp5-prod）
sudo bash /root/build-workspaces/camoufox-profile-suite/ops/scripts/vault-ops/setup-postgres-tp5.sh \
  --confirm-tp5-prod \
  --port 15432 \
  --migration-sql /root/build-workspaces/camoufox-profile-suite/ops/cloud-server/migrations/001-account-vault.sql
```

验收检查：
```bash
# 确认新集群独立运行，且编码与中文正则校验通过
pg_lsclusters
sudo -u postgres psql -h /var/run/camoufox-vault-pg -p 15432 -d camoufox_vault \
  -c "SELECT current_setting('server_encoding'), '中文' ~ '^[[:alnum:]]+$';"
```

---

## 2. 生成与离线冷备份主密钥（KEK）

使用 `ops/scripts/vault-ops/init-master-key.mjs` 生成 `0400` 权限的 KEK 密钥环文件 `/etc/camoufox-vault/master.key`（含 `activeVersion: 1`、256-bit KEK 与独立 `pepper`）。

> **安全注意**：默认情况下该脚本**绝不**向标准输出打印任何密钥；仅支持在交互式 TTY 终端显式加 `--show-once-for-cold-backup`，或直接生成 **2-of-3 Shamir 分片** / **口令加密冷备文件**。

```bash
# 在 tp5 上生成 KEK 文件（0400 仅 root/指定服务用户可读），同时生成 2-of-3 离线分片到临时加密盘挂载点
sudo node /root/build-workspaces/camoufox-profile-suite/ops/scripts/vault-ops/init-master-key.mjs \
  --out /etc/camoufox-vault/master.key \
  --readonly \
  --split-shares-dir /mnt/offline-usb/camoufox-kek-shares

# 调整权限让网关进程用户（camoufox-gw）可读、不可改
sudo chown root:camoufox-gw /etc/camoufox-vault/master.key
sudo chmod 0440 /etc/camoufox-vault/master.key
```

可选：生成单份口令加密冷备（AES-256-GCM + scrypt）：
```bash
sudo node ops/scripts/vault-ops/init-master-key.mjs \
  --out /etc/camoufox-vault/master.key \
  --cold-backup-out /mnt/offline-usb/master-key.cold.enc.json
```

> **重要**：立即把 `/mnt/offline-usb/` 内的分片/加密冷备转移至**两份物理隔离介质**（如离线加密 U 盘 + 纸质抄录保险箱），并清理 `tp5` 上的任何临时分片副本。

### KEK 在线无痛轮换（v1 → v2）
1. 运行 `init-master-key.mjs --out /etc/camoufox-vault/master.key --rotate`（保留 `v1`，新增 `v2` 并设为 `activeVersion: 2`）；
2. 重启网关使新密钥环加载进内存；
3. 调用 `POST /api/v1/admin/vault-rotate-kek`（`tokens:manage` 权限），服务端仅重新封装数据库中的 32 字节 `wrapped_dek`，**不触碰磁盘任何大 Blob**；
4. 确认全部记录 `kek_version >= 2` 后，再归档并下线 `v1`。

---

## 3. 配置网关环境变量并安全发布

### 3.1 为 `camoufox-cloud-gateway.service` 注入独立配置

编辑 systemd drop-in（避免直接改动主 unit 文件，且不覆盖 `/opt/camoufox-cloud/cloud-server/data/`）：

```bash
sudo mkdir -p /etc/systemd/system/camoufox-cloud-gateway.service.d
sudo tee /etc/systemd/system/camoufox-cloud-gateway.service.d/account-vault.conf >/dev/null <<'EOF'
[Service]
EnvironmentFile=/etc/camoufox-vault/pg-app.env
Environment="CAMOUFOX_VAULT_KEY_FILE=/etc/camoufox-vault/master.key"
Environment="CAMOUFOX_VAULT_BLOB_DIR=/var/lib/camoufox-account-vault/blobs"
EOF
sudo chmod 0600 /etc/systemd/system/camoufox-cloud-gateway.service.d/account-vault.conf
sudo systemctl daemon-reload
```

> 也可改用 systemd `LoadCredential=vault_master_key:/etc/camoufox-vault/master.key` 注入进程内存目录。

### 3.2 安全热发布网关代码

从本地开发机执行白名单发布（经 `publish-cloud-release.mjs` 自动备份 + 语法预检 + 优雅重启，不破坏 `data/` 与 `.env`）：

```bash
npm run remote:deploy:cloud -- \
  --server https://156.240.236.16:8443 \
  --user <ADMIN_USER> \
  --pass <ADMIN_PASS> \
  --insecure
```

验证服务健康：
```bash
sudo systemctl status camoufox-cloud-gateway.service --no-pager
sudo journalctl -u camoufox-cloud-gateway.service -n 50 --no-pager
```

---

## 4. 签发与吊销按机器最小权限令牌

管理员先用网页/App 登录 `owner` 或 `admin` 会话，通过 `POST /api/v1/admin/machine-tokens` 为每台授权机器签发独立令牌（服务端数据库**仅存 `sha256(token)`**，原始令牌仅在创建响应返回一次）：

| 机器用途 | 建议名称 | 最小 Scope 集合 | 说明 |
| :--- | :--- | :--- | :--- |
| 日常管理机（Mac Studio） | `mac-rich-studio` | `accounts:read`, `accounts:write`, `credentials:write`, `credentials:reveal`, `devices:pull`, `devices:push`, `leases:acquire`, `leases:force_release` | 允许看列表、揭密、启停浏览器、强制解锁 |
| 无人值守建号机 | `mac-signup-bot` | `accounts:write`, `credentials:write`, `devices:push` | **禁止 `credentials:reveal`**，失陷也无法拖库 |
| 周期保活机 | `tp5-keepalive-worker` | `accounts:read`, `accounts:write`, `devices:pull`, `devices:push`, `leases:acquire` | **禁止 `credentials:reveal` 与 `leases:force_release`** |

**吊销失陷/停用机器令牌（秒级生效）**：
```bash
curl -k -X DELETE "https://156.240.236.16:8443/api/v1/admin/machine-tokens/<TOKEN_ID>" \
  -H "Cookie: cfx_cloud_token=<ADMIN_SESSION>"
```
吊销后该令牌下一次请求立即返回 `401`。

---

## 5. 迁移现有 10 个账号（冷备 → 干跑 → 导入 → 对账）

### Step 0：迁移前离线冷备（不可逆前保护）

在修改或切换任何配置前，先对现有本机状态目录与核心设备目录做本地只读冷备（排除 `traffic/`）：

```bash
mkdir -p ~/.local/backups/camoufox-pre-vault && chmod 700 ~/.local/backups/camoufox-pre-vault
tar --exclude='traffic' --exclude='cache2' -czf \
  ~/.local/backups/camoufox-pre-vault/pre-vault-backup-$(date +%Y%m%d-%H%M%S).tar.gz \
  -C /Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm state \
  -C ~/.local/state/gmail-account-creator profiles
chmod 600 ~/.local/backups/camoufox-pre-vault/*.tar.gz
shasum -a 256 ~/.local/backups/camoufox-pre-vault/*.tar.gz
```

> **禁止删除或修改本机源文件**。先确认所有真实账号浏览器均已优雅退出（`.camoufox-leases~` 无活 PID）。

### Step 1：干跑校验（`--dry-run`）

```bash
node ops/scripts/migrate-to-server.mjs --dry-run
```

核对输出计数（零明文输出）：
- `Accounts: 10 | Password: 10 | 2FA: 10 | RT: 1`
- `Devices: 8 | GoodSnapshots: 8`（注：`yki539039` 只有 `storage-state.json` 含 13 条登录 Cookie，导入时若满足 `>= 3` 条登录 Cookie 会被晋升或入库）
- `ActiveLeases: 0`（若有活跃租约，脚本会自动拦截导入以防拷到半写状态）
- `ExcludedTrafficBytes` 应显式剔除百 MB 级 `traffic/`，`StrippedQrSecrets` 统计剥离了 `accounts-qr.jsonl` 的历史明文字段。

### Step 2：正式导入与回读对账（`--apply --verify`）

确保本机 `~/.local/state/gmail-account-creator/vault-client.json` 已配置完毕（或经第 6 节导入），执行：

```bash
node ops/scripts/migrate-to-server.mjs --apply --verify
```

预期结果：
- `Applied: 10 accounts, 8 devices`
- `Verify: ok=true checked=10 mismatches=0`
- 重复执行 `--apply` 必须幂等（返回 `idempotentReplay: true`，不重复写凭据版本也不新增事件）。

### Step 3：灰度双跑与模式切换

1. **阶段 A（隔离目录验证）**：用临时 `CAMOUFOX_VAULT_STATE_DIR=/tmp/test-vault-smoke` 启动 Camoufox Studio 管理版验证列表渲染、租约抢占、1 个非核心号拉取打开进 Gmail 收件箱、关闭后自动上传递增 `revision`；
2. **阶段 B（全量切换）**：将本机 `desktop-state.json`（`uiPrefs.accountStoreMode`）/ `vault-client.json`（`mode`）设为 `"server"`；
3. **阶段 C（对账与补推定时任务）**：日常定时或按需执行：
   ```bash
   node ops/scripts/account-sync-reconcile.mjs
   ```
   自动刷新本地 `0600` Outbox（`farm/core/account-outbox.mjs`）并与服务端 `/api/v1/accounts/reconcile-digest` 对账；若发现本机与服务端存在指纹分歧，**不自动覆盖**，直接报错交人工核对。

---

## 6. 新电脑 5 分钟一键装机（macOS / Linux）

### 6.1 准备一次性密封凭据文件（`0600`，避免进入 Shell 历史）

在管理员电脑生成一个临时的 `0600` 引导 JSON（使用后立刻 `rm`）：

```json
{
  "serverUrl": "https://156.240.236.16:8443",
  "knockToken": "<BASE64URL_KNOCK_TOKEN>",
  "tlsFingerprintSha256": "<GATEWAY_TLS_SHA256_PIN>",
  "machineToken": "cfx_m_<PREFIX>_<SECRET>"
}
```

### 6.2 放置 SSH 密钥（避开 macOS `~/Desktop` TCC 陷阱）

- 必须放在 `~/.ssh/id_ed25519_tp5`（权限 `0600`）；
- **严禁**放在 `~/Desktop`、`~/Documents` 或 `~/Downloads`（macOS LaunchAgent 后台服务会被 TCC 权限拦死，`bootstrap-workstation.mjs` 会主动拒绝）。

### 6.3 运行一键引导脚本

```bash
chmod 600 ~/.ssh/id_ed25519_tp5 /tmp/vault-bootstrap.json
node ops/scripts/bootstrap-workstation.mjs \
  --bundle-file /tmp/vault-bootstrap.json \
  --ssh-key ~/.ssh/id_ed25519_tp5
rm -f /tmp/vault-bootstrap.json
```

脚本自动完成 6 步验收：
1. 校验 Node `>= 22`（推荐 `24.x`）+ 原生 `zlib.zstdCompressSync` + `zstd` + `git`；
2. 执行 `npm ci` 与 `npm run setup:camoufox`；
3. 校验 SSH 密钥权限并写入 `~/.ssh/config` `tp5` 别名，安装并启动 macOS `~/Library/LaunchAgents/com.pojia.edge-fwd.plist`（或 Linux `systemd --user` `pojia-edge-fwd.service`）将 `127.0.0.1:18083` 转发至 `tp5` `phone-edge :18081`；
4. 写入 `0600` `~/.local/state/gmail-account-creator/vault-client.json`（非敏感配置与 `machineId`）与 `vault-machine-auth.json`（`machineToken` / `knockToken`）；
5. 将 App `accountStoreMode` 设为 `"server"`；
6. 执行只读冒烟自检（`GET /api/v1/auth/whoami` + `GET /api/v1/accounts`，**绝不启动任何真实账号浏览器**）。

---

## 7. 紧急回退方案（RTO < 2 分钟）

若服务端出现重大故障需要立即回退至单机本地模式：

### 方案 A：无新增本地数据时秒级切回
在 App 设置中切换为「本地模式」，或将 `~/.local/state/gmail-account-creator/desktop-state.json` 的 `uiPrefs.accountStoreMode` 改回 `"local"`（同步检查 `vault-client.json` 的 `mode`），立即恢复读取本机 `farm/state/` 与 `profiles/`。

### 方案 B：服务端已产生新号或新登录态，无损导出回本地
```bash
node ops/scripts/export-from-server.mjs \
  --out-state-dir /Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm/state \
  --out-profiles-dir ~/.local/state/gmail-account-creator/profiles
```
- 自动把旧 JSONL 备份为 `.bak-<timestamp>`（`0600`）；
- 生成标准 `0600` 的 `accounts-2fa.jsonl`、`accounts-qr.jsonl`（零明文）、`antigravity-tokens.jsonl`、`tunnel-lost.json`；
- 拉取全部设备 `profile.json`（自动重写 `profileDir` 与 `storageStatePath` 为本机绝对路径）与 `storage-state*.json`；
- 随后把 `accountStoreMode` 切回 `"local"` 即可无缝继续运行。

---

## 8. 日常三分离备份与季度恢复演练

### 8.1 在 TP5 核对每日备份和可选异地副本

TP5 继续承载生产数据库、云网关和备份调度。独立轻量服务器 `ai100-vpn1-01`（SSH 别名 `vpn1-1`）是本次可选异地副本的目标，`vpn1` 标识历史目标和回退路径。第 10.7 节记录的是交接当时的情况。先核对实际调度和最近的成功回执，不能依据示例判定已启用异地备份。原先只做本地备份或使用加密对象存储的环境，保持原方案，另行确认是否启用 SSH 异地副本。

`ops/scripts/vault-ops/backup-vault.sh` 备份 PostgreSQL 自定义格式转储与不可变加密文件。主加密密钥须与两者分离，禁止进入备份目录或异地副本。仅在 TP5 的实际备份运行身份下登记目标别名，核验主机指纹和目标目录权限。以下预演只检查本地路径与分离规则，不能证明远端可写。

```bash
BACKUP_HOST=vpn1-1
BACKUP_TARGET="${BACKUP_HOST}:/var/backups/camoufox-account-vault"
sudo CAMOUFOX_VAULT_OFFSITE_RSYNC="$BACKUP_TARGET" \
  bash ops/scripts/vault-ops/backup-vault.sh --dry-run
```

仅在确认原任务需要迁移且新目标验收通过后，把上述 `CAMOUFOX_VAULT_OFFSITE_RSYNC` 值交给原有的受管任务。实际备份继续使用 `--confirm-tp5-prod`。保留旧副本，核对转储和加密文件清单并按下一节做隔离恢复演练。失败时恢复原调度目标，核实新的备份回执。不得借迁移在中转机创建第二个可写生产库。

### 8.2 季度全链路恢复演练（完全隔离，不碰生产）

`ops/scripts/vault-ops/restore-vault-drill.sh` 会：
1. 创建临时 `0700` 目录并启动一次性隔离 Docker Postgres 容器（仅绑定 `127.0.0.1:<随机空闲端口>`，`--rm`）；
2. 导入 `pg_dump` 备份 + 拷贝加密 Blobs + 注入离线 KEK；
3. 遍历解密每一条 `account_credentials`、`account_oauth_tokens`、`devices.profile_spec_enc`，并对每一条 `device_snapshots` 校验加密 Blob SHA-256 + AEAD AuthTag + Zstd 解压与 JSON 解析（**全程零明文打印**）；
4. 演练结束由 `trap` 自动销毁临时容器并粉碎临时目录。

```bash
sudo bash ops/scripts/vault-ops/restore-vault-drill.sh \
  --dump /var/backups/camoufox-account-vault/db/camoufox-vault-YYYYMMDDTHHMMSSZ.dump \
  --blobs /var/backups/camoufox-account-vault/blobs \
  --kek /mnt/offline-usb/master.key
```
预期输出：`{"status":"DRILL_PASS","accounts":...,"credentialsDecrypted":...,"snapshotsVerified":...}`。

---

## 9. 常见故障与应急排查

| 现象 | 原因 | 处理方式 |
| :--- | :--- | :--- |
| 启动浏览器返回 `409 vault_lease_conflict` | 另一台机器仍在运行该账号，或该机器异常断电尚未满 180s | 先在列表中核对持锁机器（`holderHostname`、`holderPid`、`lastHeartbeatAt`）；确认对方已下线且确需接管时，管理员在 UI 点击「强制释放」并填写原因，服务端将递增 `fencing_token` 并拦截旧机后续上传 |
| 旧机器关闭浏览器上传返回 `409 lease_revoked` | 持锁期间被管理员强制释放接管 | 属正常防脑裂护栏，防止旧登录态覆盖新机器；如有必要可人工比对后再操作 |
| 断网时点击启动报错 `vault_offline_blocked` | Fail-Closed 默认策略禁止无租约双开 | 恢复网络后再启动；仅在明确只有单机在线的紧急情况下，由管理员在弹窗二次确认「离线应急单机启动」（将写入 `.offline-dirty.json`，联网后需人工确认合并或放弃） |
| 关闭浏览器后提示 `preserved_previous_good_snapshot` | 本次关闭时登录 Cookie 少于 3 条（疑似页面掉线） | 服务端已保留历史 `good_snapshot_id`，下次在任意机器启动仍会拉取最后一份有效登录态；排查当次掉线原因即可 |
| 建号脚本运行期间服务端不可达 | 网络抖动或未及时敲门 | 凭据已优先通过 `credentials.mjs` 落盘 `0600` `accounts-2fa.jsonl` 并进入 `account-outbox` 退避队列；恢复联网后运行 `node ops/scripts/account-sync-reconcile.mjs` 自动幂等补推 |
| 本机 `launchd` 启动 `com.pojia.edge-fwd` 报错 `Operation not permitted` | SSH 私钥误放在 `~/Desktop` 触发 macOS TCC 限制 | 把私钥移至 `~/.ssh/id_ed25519_tp5` 并 `chmod 600`，重跑 `bootstrap-workstation.mjs` |

---

## 10. 上线记录（2026-12-13）

> 本节仅记录已实际观测的客观结果、版本号、发布标识、文件路径与 SHA-256 校验和，**不含任何密码、2FA 种子、RT、Cookie、KEK、分片内容或机器令牌明文**。

### 10.1 变更与版本清单

| 步骤 | 完成时间（CST / UTC） | 提交哈希 | 主仓版本 | 桌面端版本 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1. 合并修复分支 | 2026-12-13 20:20:39 +0800 | `aa1f2f34a42ef2312d1de5845e80f5b019c66ed3` | `v1.0.120` | `1.1.60` | `--no-ff` 合入 `review/account-vault-fixes`（`b3bb28d`），推送 `main`；回收 `.worktrees/camoufox-account-vault-fixes` 与本地分支，删除远端已合入的 `feat/account-server-store` |
| 2. 桌面端版本递增 | 2026-12-13 20:21:37 +0800 | `f09ec44c5e31fd5885a7e911f46a0d9e1e0608fe` | `v1.0.121` | `1.1.61` | 通过 `fingerprint/desktop/scripts/bump-version.mjs` 对齐 `package.json`、`tauri.conf.json`、`Cargo.toml` 三处为 `1.1.61` |
| 3. 生产适配修复（3 笔） | 2026-12-13 20:24:25 ~ 20:33:25 +0800 | `b608e21` / `a38baca` / `8973857` | `v1.0.122` ~ `v1.0.124` | `1.1.61` | 适配 `camoufox-gw` 最小权限启动（建表探测 + `root:camoufox-gw 0440` KEK 读取）、PG 集群名改下划线 `camoufox_vault` + `conf.d` + `tmpfiles.d`、补齐 `fingerprint/desktop/account-vault-contract.mjs` 适配 `/opt/camoufox-cloud` 扁平目录 |

主工作树中其他会话未提交的 3 个文件（`fingerprint/desktop/vendor/extensions/gemini-auth-helper.xpi`、`fingerprint/desktop/vendor/extensions/google-qr-sms-helper.xpi`、`23:12:10`）合并前后 SHA-256 校验完全一致，未被触碰；`git worktree list` 核验仅剩主工作树。

### 10.2 `tp5` 生产基础设施准备（20:25 ~ 20:29 +0800）

- **独立 PostgreSQL 16 集群**：
  - 通过官方 PGDG 源安装 `postgresql-16`（`16.16-1.pgdg22.04+1`），由 `setup-postgres-tp5.sh --confirm-tp5-prod --port 15432` 初始化独立集群 `16/camoufox_vault`（systemd 单元 `postgresql@16-camoufox_vault.service`，状态 `active`）。
  - 监听校验：仅绑定 `127.0.0.1:15432` 与私有 Unix Socket `/var/run/camoufox-vault-pg/.s.PGSQL.15432`（已配 `/etc/tmpfiles.d/camoufox-vault-pg.conf` 持久化重启目录）。
  - 既有业务隔离：原有 Docker 容器 `artex-postgres-1` 全程未触碰，保持 `Up (healthy)`。
  - 编码与最小权限验收：`server_encoding = UTF8`，`'中文' ~ '^[[:alnum:]]+$' = t`；10 张 `vault.*` 表创建完毕；`camoufox_vault_app` 与 `camoufox_vault_migrator` 均为 `rolsuper=f, rolcreatedb=f, rolcreaterole=f`；实测 `camoufox_vault_app` 执行 `CREATE TABLE` 与 `DELETE FROM vault.audit_logs` 均被拒绝。
- **主密钥（KEK）与 2-of-3 离线分片**：
  - 生产主密钥文件：`/etc/camoufox-vault/master.key`（`root:camoufox-gw`，`0440`，`activeVersion=1`，网关进程可读不可改）。
  - 数据库环境文件：`/etc/camoufox-vault/pg-app.env`（`root:camoufox-gw`，`0440`）与 `/etc/camoufox-vault/pg-migrator.env`（`root:root`，`0400`，实测 `camoufox-gw` 无读取权限）。
  - **留待用户取走的 2-of-3 Shamir 离线分片目录**：`tp5:/root/camoufox-vault-kek-shares-20261213`（`root:root`，`0700`），内含 `kek-v1-share-1-of-3.json`、`kek-v1-share-2-of-3.json`、`kek-v1-share-3-of-3.json`（均 `0600`）。请离线转移至物理隔离介质后手工安全删除 `tp5` 上的该目录。
- **systemd 独立配置片段**：
  - `/etc/systemd/system/camoufox-cloud-gateway.service.d/account-vault.conf`（`root:root`，`0600`），注入 `EnvironmentFile=/etc/camoufox-vault/pg-app.env`、`CAMOUFOX_VAULT_KEY_FILE=/etc/camoufox-vault/master.key`、`CAMOUFOX_VAULT_BLOB_DIR=/var/lib/camoufox-account-vault/blobs`，已 `daemon-reload`。

### 10.3 `tp5` 生产网关发布与 7 项回读（20:33 +0800）

- 发布前复验（均在独立工作区 `/root/build-workspaces/camoufox-profile-suite-acct-vault` 执行）：`npm run ui:build` 通过、`npm run remote:check` 通过、一次性 PG 端到端验收 `20/20` 通过、网关/更新器/账号库测试 `27/27` 与 `cloud-engine-chaos` `12/12` 全部通过。
- 发布方式：在 `tp5` 通过 `ops/scripts/publish-cloud-release.mjs` 白名单发布（管理员凭据进程内自服务器凭据文件读取，不走命令行参数与日志）；生产 `/opt/camoufox-cloud/node_modules` 增量补齐 `pg@8.23.1` 依赖闭包（`camoufox-gw:camoufox-gw`）。
- **最终生效发布标识**：`rel-20261213T123333Z-289526`（对应代码 `8973857` / 主仓 `v1.0.124` / 应用 `1.1.61`，制品 SHA-256：`a2278bb8c0c7c9280c0d75c3acf6788378ebf25cc229f082530cad7180554512`）。
- 自动生成的回滚备份：`/opt/camoufox-cloud/cloud-server/data/backups/backup-20261213T123134Z-1.1.60-77c7.tar.gz`（上线前 `1.1.60` 基线）与 `backup-20261213T123332Z-1.1.61-2ea3.tar.gz`。
- **7 项上线回读结果（全部通过）**：
  1. 服务状态：`camoufox-cloud-gateway.service` 与 `camoufox-studio-backend.service` 均为 `active`。
  2. 健康检查：`GET /api/health` 返回 `ok: true`、`version: "1.1.61"`、`backendOk: true`、`strictEgressVerified: true`。
  3. 发布记录：`/opt/camoufox-cloud/cloud-server/data/backups/` 备份与发布元数据已更新。
  4. `pg` 加载：`sudo -u camoufox-gw node` 在 `/opt/camoufox-cloud` 下成功 `import('pg')`。
  5. 鉴权边界：无令牌访问 `GET /api/v1/accounts` 返回 `HTTP 401`（`vault_unauthorized`，非 `503` 未配置）。
  6. 日志核查：journald 记录 `[Camoufox Cloud Gateway] Account Vault: enabled (PostgreSQL)`，无异常报错。
  7. 生产数据保护：`cloud-gateway.sqlite`（inode `7489144`，17,584,128 B）与 `/etc/camoufox-cloud/gateway.env`（inode `3146094`，87 B）均未被改动。

### 10.4 本机 Mac 管理机令牌签发（20:35 +0800）

- 通过管理员会话签发日常管理机令牌 `mac-rich-studio-2`（记录 ID：`9c36b1d0-449c-4966-9d59-1b2cca880d46`，`machineId: "mac-rich-studio"`，8 项 `admin_workstation` 最小权限集合）。注：此前首签测试记录 `f3b5f4bc-2e2e-42ee-9319-c66d40448501` 因本地管道语法错误输出到 stderr，已于同分钟内通过 `DELETE /api/v1/admin/machine-tokens/f3b5f4bc-2e2e-42ee-9319-c66d40448501`（`HTTP 200`）立即吊销作废。
- 拆分写入本机 `0600` 配置文件：
  - `~/.local/state/gmail-account-creator/vault-client.json`（`0600`，`mode: "local"`，仅含网关地址、证书指纹与 `machineId`，不含令牌）。
  - `~/.local/state/gmail-account-creator/vault-machine-auth.json`（`0600`，含机器令牌与敲门令牌）。
- 连通回读：从本机 Mac 通过敲门 + TLS 指纹固定调用 `GET /api/v1/auth/whoami`，返回 `ok: true`、`actor: "mac-rich-studio-2"`、`machineId: "mac-rich-studio"`。
- App 模式保持：`desktop-state.json` 与 `vault-client.json` 均保持 `local` 模式（灰度双跑起点）。

### 10.5 10 个真实账号迁移、对账与回退演练（20:36 ~ 20:42 +0800）

- **迁移前本机冷备**：
  - 路径：`/Users/rich/.local/backups/camoufox-pre-vault/pre-vault-backup-20261213-203610.tar.gz`（`0600`，3,990,518 B，已排除 `traffic/` 与 `cache2/`）。
  - SHA-256：`4b53471fe0ee7c15d930101cc0baefb17f1a5d10f3cf07784808f242f0065d71`。
  - 迁移前确认活跃账号浏览器租约为 `0`。
- **干跑计数核对**（`migrate-to-server.mjs --dry-run`）：`Accounts: 10 | Password: 10 | 2FA: 10 | RT: 1 | Devices: 8 | GoodSnapshots: 7 | ActiveLeases: 0 | CoreDeviceBytes: 222184 B | ExcludedTrafficBytes: 187086446 B | StrippedQrSecrets: 53`（其中 `yki539039` 本地仅有含 14 条登录 Cookie 的 `storage-state.json`，导入时按 `>= 3` 门槛晋升为有效快照）。
- **正式导入与幂等双跑**（`migrate-to-server.mjs --apply --verify` 连续执行 2 次）：两次均返回 `Applied: 10 accounts, 8 devices`、`Verify: ok=true checked=10 mismatches=0`。
- **本机源文件完整性校验**：迁移前后对 `farm/state`（63 个文件）与 `~/.local/state/gmail-account-creator/profiles`（2,018 个文件）逐文件计算 SHA-256 并比对，结果 `100%` 一致，零增删改。
- **服务端密文与对账核验**：
  - PG 库内审计：`accounts=10`、`account_credentials=30`（10 密码 + 10 TOTP + 10 otpauth，全部 `all_aead_ok=t`）、`account_oauth_tokens=1`（`all_aead_ok=t`）、`devices=8`（`all_aead_ok=t`）、`device_snapshots=9`（`all_aead_ok=t`）、`account_events=61`（`events_with_forbidden_keys=0`）、`phone_usage_events=19`、`account_leases=0`。
  - Blob 落盘审计（`/var/lib/camoufox-account-vault/blobs`）：共 9 个加密对象文件，全部 `0600`，明文特征扫描 `0` 命中。
  - 双端对账（`account-sync-reconcile.mjs --json`）：10/10 一致，`missingOnServer: []`、`conflicts: []`、`serverOnly: []`、`outboxFlush.totalPending: 0`。
- **回退导出抽检**（`export-from-server.mjs` 至临时目录 `/tmp/camoufox-export-drill-*` 并于比对后自动销毁）：10/10 账号凭据（`password`/`totpSecret`/`otpauthUri`）、1/1 OAuth RT 全字段、8/8 设备 `profile.json`（路径正确改写 + 其余字段 100% 一致）与 `storage-state.json`、7/7 原有 `storage-state.good.json` 逐字段完全一致（`yki539039` 额外按预期导出晋升后的 `storage-state.good.json`）；导出 `accounts-qr.jsonl` 含 `0` 条明文凭据；全部导出文件权限 `0600`；临时目录已清理干净。

### 10.6 `tp5` 每日只增不删备份任务（20:42 +0800）

- 已安装脚本：`/usr/local/sbin/camoufox-vault-backup.sh`（`root:root`，`0700`），先执行 `--dry-run` 确认 KEK 路径严格隔离。
- 已启用 systemd 定时任务：`camoufox-vault-backup.service` + `camoufox-vault-backup.timer`（状态 `active`，`OnCalendar=*-*-* 03:30:00` UTC，`RandomizedDelaySec=600`，`Persistent=true`）。
- 只增不删保障：systemd 服务注入 `CAMOUFOX_VAULT_BACKUP_RETENTION_DAYS=36500`（不清理历史数据库 dump），Blob 同步使用 `rsync -a` 无 `--delete`。
- **首份生产备份回读**（`systemctl start camoufox-vault-backup.service`，退出码 `0`）：
  - 数据库备份路径：`tp5:/var/backups/camoufox-account-vault/db/camoufox-vault-20261213T124231Z.dump`（`0600`，81,644 B）。
  - 数据库备份 SHA-256：`75f96ae8687fe73be73ada464942bf64f066d43720098c875819a81ff8fff7c5`（`pg_restore --list` 核验含全部 10 张 `vault.*` 表数据）。
  - 加密 Blob 备份路径：`tp5:/var/backups/camoufox-account-vault/blobs/`（9 个加密对象，全 `0600`）。
  - KEK 隔离核查：`find /var/backups/camoufox-account-vault -name '*key*'` 命中 `0` 个文件。

### 10.7 本次明确未做事项与后续人工步骤

1. **本机 Mac App 保持本地模式**：未切至 `server` 模式，也未向本机 `/Applications/Camoufox Studio.app` 同步或重打包 `1.1.61`（待灰度验证确认后再切换）。
2. **`vpn1` 未发布与异地备份未接通**：本次仅发布 `tp5`；`tp5` 的 `/root/.ssh/config` 尚未配置 `vpn1` 别名，因此每日备份当前落在 `tp5` 本机 `/var/backups/camoufox-account-vault`，待配置 `vpn1` SSH 凭据或 `rclone` 目标后，在 `camoufox-vault-backup.service` 追加 `CAMOUFOX_VAULT_OFFSITE_RSYNC` 即可启用异地只增不删同步。
3. **KEK 离线分片待人工取走**：`tp5:/root/camoufox-vault-kek-shares-20261213` 仍保留在 `tp5`（`0700`）待用户离线拷走并分存两处物理隔离介质，确认妥善保管后请手工删除该目录。
4. **未启动任何真实账号浏览器**：全程零真实浏览器启动、零登录态改动、零本地 `farm/state` 改动。
