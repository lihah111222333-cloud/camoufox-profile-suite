# AGENTS.md — 远端增量编译、测试与运维总纲

## 1. 远端增量编译与测试铁律（防止本机 macOS 内存爆炸）

- **唯一远端编译与测试宿主**：`tp5`（`156.240.236.16`，192 核 / 1 TiB 内存，SSH 别名 `tp5`）。
- **远端增量工作区**：`/root/build-workspaces/camoufox-profile-suite`（可通过 `CAMOUFOX_REMOTE_DIR` 覆盖）。
  - 严禁直接 `rsync --delete` 覆盖生产目录 `/opt/camoufox-cloud` 或独立 Git 检出目录 `/root/camoufox-profile-suite`。
- **单点缓存复用铁律（禁止每次编译堆叠新缓存）**：
  - 远端所有构建与依赖缓存统一固定在 `/root/.cache/camoufox-remote-build/`（可通过 `CAMOUFOX_REMOTE_CACHE_DIR` 覆盖）：
    - `npm/`：`npm_config_cache` + `--prefer-offline` + `npm_config_logs_max=5`，依赖按 `package.json + package-lock.json` SHA-256 复用已有 `node_modules`，变更时原地增量更新（`--no-save --no-package-lock`），严禁每次清空重装或生成时间戳目录。
    - `tsc/`：`tsc --noEmit --incremental --tsBuildInfoFile` 固定单文件增量缓存。
    - `vite/`：`CAMOUFOX_VITE_CACHE_DIR` 固定单目录缓存，`vite build --emptyOutDir` 清理旧哈希 chunk，避免 `dist/assets/` 堆积。
    - `state/`：存放 lockfile 哈希与前端源码内容哈希；UI 输入未变时直接命中缓存跳过 `tsc`/`vite`，零重复编译。
    - `tmp/`：统一远端 `TMPDIR`，自动回收超 24h 的旧临时文件；必要时可运行 `npm run remote:prune`。
  - 本机仅在编译苹果 `.app`/`.dmg` 时复用单一 Cargo `target/`，且 `sign-macos-app.mjs` 自动清理 `bundle/dmg/` 下同产品旧版本 `.dmg` 避免堆积。
- **强制执行边界**：
  1. **除苹果 macOS `.app` / `.dmg` 原生壳编译、Mach-O 链接与代码签名外，所有编译、类型检查、打包、单元测试、安全测试、验证脚本、浏览器/farm 探活均强制增量推送到 `tp5` 远程执行，严禁在本机 macOS 直接运行。**
  2. 统一通过 [ops/scripts/remote-ops.mjs](ops/scripts/remote-ops.mjs)（或根 `package.json` 已接管的 `npm run ...` 脚本）执行：每次自动通过 `rsync -az --delete`（复用 SSH ControlMaster）仅增量同步变更文件，按 `package-lock.json` SHA-256 按需增量安装依赖，在 `tp5` 执行并返回结果。
  3. **前端 UI 构建（`tsc --noEmit && vite build`）**也必须在 `tp5` 远端增量编译，完成后自动增量回传 `fingerprint/desktop/dist/` 到本机；严禁在本机 macOS 启动 Vite/tsc 全量编译。
  4. **唯一允许在本机 macOS 执行的构建**：
     - `npm run desktop:build` / `npm run desktop:build:both` / `npm run desktop:build:client`（Tauri macOS 原生壳、`xfrpc-ios` macOS Mach-O 链接、Apple `codesign`、`hdiutil` 生成 `.dmg`）。
     - 上述命令已接入远端增量 UI 构建：先在 `tp5` 增量编译并回传 `fingerprint/desktop/dist/`，再以 `CAMOUFOX_SKIP_UI_BUILD=1` 仅在本机完成 macOS `.app` / `.dmg` 封装与签名。
  5. **禁止本机直跑测试与浏览器**：严禁在本机 macOS 直接执行 `node --test`、`npm --prefix desktop run build:local`、Camoufox 浏览器批量启动或压测（仅当 `tp5` 确证不可达且用户明确授权时，方可使用 `CAMOUFOX_FORCE_LOCAL=1` / `--local-ui` 应急兜底）。

## 2. 常用远端运维命令

| 场景 | 命令 | 说明 |
| :--- | :--- | :--- |
| 检查远端宿主与云服务状态 | `npm run remote:status` | 检查 `tp5` CPU/内存/磁盘、Node 版本、工作区与 systemd 云服务 |
| 增量同步源码到 `tp5` | `npm run remote:sync` | 增量 `rsync` 推送（排除 `.git`、`node_modules`、`target`、`.env`、`vendor/netd` 等） |
| 远端增量编译前端 UI | `npm run ui:build` | 在 `tp5` 跑 `tsc --noEmit && vite build` 并增量回传 `fingerprint/desktop/dist/` |
| 远端跑全量测试 | `npm test` | 增量同步后在 `tp5` 跑完整测试集 |
| 远端跑指定测试集 | `npm run test:security` / `test:cloud` / `test:farm` / `test:pool` / `test:version-guard` | 增量同步后在 `tp5` 跑对应套件 |
| 远端跑单个/多个测试文件 | `node ops/scripts/remote-ops.mjs test tests/xxx.test.mjs` | 增量同步后在 `tp5` 执行 `node --test` |
| 远端语法与分发预检 | `npm run remote:check` | 增量同步后在 `tp5` 跑 `check-distribution` 与关键入口 `node --check` |
| 清理远端临时文件/日志 | `npm run remote:prune` | 清理远端 `tmp` 与旧 npm 日志，保留可复用缓存（`-- --all` 可清 `tsc/vite` 缓存） |
| 远端执行任意命令 | `node ops/scripts/remote-ops.mjs exec -- <cmd...>` | 增量同步后在 `tp5` 隔离工作区执行任意构建/脚本/诊断命令 |
| 远端构建并热发布云端网关 | `npm run remote:deploy:cloud -- --server https://156.240.236.16:8443 --insecure ...` | 在 `tp5` 增量编译 UI + 预检并通过 `publish-cloud-release.mjs` 安全发布到 `/opt/camoufox-cloud` |
| 本机仅打苹果 DMG（双版本） | `npm run desktop:build:both` | 先远端增量编译 UI 并拉回 `dist/`，再仅本机打包并签名 macOS `.app` / `.dmg` |
| 同步热改到本机 Studio App | `node ops/scripts/sync-studio-app.mjs [--build-ui]` | 可选 `--build-ui` 先远端增量编 UI 再原子同步到本地 `.app` |

## 3. 1+3 仓内分仓、工作树回收与主仓版本治理

- 本仓遵循 [docs/WORKSPACE-SPLIT.md](docs/WORKSPACE-SPLIT.md) 的 **1 主（`ops/` + 根目录）+ 3 子（`fingerprint/`、`biz/`、`farm/`）** 结构，根目录保留零破坏兼容软链。
- 任何代码提交自动经 `.githooks/`（`ops/scripts/version-guard.mjs`）递增并绑定主仓唯一版本号 `VERSION`（`1.0.XX`），严禁在子仓内创建嵌套 `.git` 或使用 `--no-verify` 绕过门禁。
- **工作树回收铁律**：任务提交合并到主分支（`main` / `origin/main`）后，必须立即回收已合并的临时工作树与临时本地分支：核验提交已合入主分支 → `git worktree remove <path>` → `git worktree prune` → `git branch -d <branch>` 删除已合并本地分支 → `git worktree list` 核验仅留主工作树；跨会话联合发布由最后使用者回收，严禁遗留已合并工作树。
- 生产云端服务运行在 `tp5` `/opt/camoufox-cloud`（`camoufox-cloud-gateway.service`、`camoufox-studio-backend.service`、`camoufox-knockd.service`），更新一律走 `publish-cloud-release.mjs`（含白名单校验、自动备份、语法预检与优雅重启），严禁手工覆盖 `/opt/camoufox-cloud/cloud-server/data/` 或 `.env`。
