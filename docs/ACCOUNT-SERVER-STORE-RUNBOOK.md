# Google 账号池服务端化生产运维手册（Account Vault Runbook）

> **适用版本**：Account Vault v1（对应 `docs/ACCOUNT-SERVER-STORE-DESIGN.md`）  
> **安全铁律**：
> 1. 本文档仅包含命令模板与占位符，**严禁**写入任何真实密码、2FA 种子、RT、Cookie、KEK 或机器令牌。
> 2. 所有数据库备份、Blob 备份与 KEK 密钥严格执行**三分离**（KEK 永不进入备份盘或异地备份机）。
> 3. `tp5` 生产数据库与云网关目录 `/opt/camoufox-cloud` 严格隔离于编译工作区 `/root/build-workspaces/`，严禁手工 `rsync --delete` 覆盖生产目录。

---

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

### 8.1 配置每日三分离备份（在 `tp5` 上运行）

`ops/scripts/vault-ops/backup-vault.sh` 严格保证：
- 仅备份 `pg_dump`（`--format=custom --no-owner`）与不可变加密 Blobs；
- **硬拦截**任何包含 `master.key` / `*.key` 的路径进入备份目录或异地推送目标；
- 本地仅保留 7 天，通过 `CAMOUFOX_VAULT_OFFSITE_RSYNC` 或 `CAMOUFOX_VAULT_OFFSITE_RCLONE` 推送至 `vpn1` 或加密对象存储。

```bash
# 先干跑确认路径隔离
sudo bash ops/scripts/vault-ops/backup-vault.sh --dry-run

# 生产执行（可写入 root cron 或 systemd timer 每日凌晨跑一次）
sudo CAMOUFOX_VAULT_OFFSITE_RSYNC="vpn1:/var/backups/camoufox-account-vault" \
  bash ops/scripts/vault-ops/backup-vault.sh --confirm-tp5-prod
```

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
