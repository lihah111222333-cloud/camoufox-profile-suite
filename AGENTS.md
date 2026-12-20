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
     - `npm run desktop:build:tp5` / `npm run desktop:build`（Tauri macOS 原生壳、`xfrpc-ios` macOS Mach-O 链接、Apple `codesign`、`hdiutil` 生成 `.dmg`）。**安装包一律只打包融合版（`Camoufox Studio`，`--edition admin`，统一登录自动按角色分流管理端与普通用户端），不再打包独立 `Camoufox Cloud` 安装包。**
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
| 本机仅打苹果融合版 DMG | `npm run desktop:build:tp5` | 先远端增量编译 UI 并拉回 `dist/`，再仅本机打包并签名 `Camoufox Studio` 融合版 `.dmg` |
| 同步热改到本机 Studio App | `node ops/scripts/sync-studio-app.mjs [--build-ui]` | 可选 `--build-ui` 先远端增量编 UI 再原子同步到本地 `.app` |

## 3. 1+3 仓内分仓、工作树回收与主仓版本治理

- 本仓遵循 [docs/WORKSPACE-SPLIT.md](docs/WORKSPACE-SPLIT.md) 的 **1 主（`ops/` + 根目录）+ 3 子（`fingerprint/`、`biz/`、`farm/`）** 结构，根目录保留零破坏兼容软链。
- 任何代码提交自动经 `.githooks/`（`ops/scripts/version-guard.mjs`）递增并绑定主仓唯一版本号 `VERSION`（`1.0.XX`），严禁在子仓内创建嵌套 `.git` 或使用 `--no-verify` 绕过门禁。
- **工作树回收铁律**：任务提交合并到主分支（`main` / `origin/main`）后，必须立即回收已合并的临时工作树与临时本地分支：核验提交已合入主分支 → `git worktree remove <path>` → `git worktree prune` → `git branch -d <branch>` 删除已合并本地分支 → `git worktree list` 核验仅留主工作树；跨会话联合发布由最后使用者回收，严禁遗留已合并工作树。
- 生产云端服务运行在 `tp5` `/opt/camoufox-cloud`（`camoufox-cloud-gateway.service`、`camoufox-studio-backend.service`、`camoufox-knockd.service`），更新一律走 `publish-cloud-release.mjs`（含白名单校验、自动备份、语法预检与优雅重启），严禁手工覆盖 `/opt/camoufox-cloud/cloud-server/data/` 或 `.env`。

## 4. 设备验证入口选择（2026-12-15 定）

- 相机扫码/URL 唤起能否进 YouTube 由「YouTube 安装包 associated-domains（`applinks:accounts.google.com`）+ `accounts.google.com/apple-app-site-association`」决定，不由 iOS 版本单独决定。
- 已核对：YouTube **21.33.6**（MinimumOSVersion 16.0）带 `applinks:accounts.google.com`；AASA 只把 `/devicephoneverification/begin` 给 YouTube appID，Gmail 不在名单且 Gmail app 无该域名。YouTube **20.21.6**（iOS 15 能装的旧版）不接管，相机扫码进 Safari。阈值暂按「iOS 16+ 且 YouTube ≥21.33.6」；更早的 21.x 是否接管未验证。
- 入口选择：满足上面阈值走 YouTube 内静默验证；其余走浏览器第二 tab 取短信目标——`farm/core/dpv-sms.mjs` 的 `captureSmsTarget`（打开一次性验证 URL → 点 Send SMS → 从 `MTflnb` 响应取 `[目标号码, 正文]`）→ phone-edge 设备池 `sendSmsViaEdge`/`waitSmsResult`。
- 第二 tab 必须与注册页同浏览器 context、同出口 IP；一次性验证 URL 不要先给相机/Safari 消耗。
- **2026-12-19 实测确认**：iOS 15.8.6 + YouTube 20.21.6（插件在线、`open` 投递成功）验证页**直接跳 Safari**（插件 `paneltiny` 返回 `no_panel_container`，无 `YTEngagementPanelContainerView`，随后 Sekiro 掉线），静默不可用；iOS 16.1 + YouTube 21.33.6 可静默（见 §13）。结论：静默扫码走 iOS 16+ 且 YouTube ≥21.33.6，iOS 15 只能走浏览器第二 tab 短信/或浏览器流程。

## 5. 浏览器会话安全（2026-12-16 定）

- **禁止在 Camoufox / 账号流程仍持有浏览器会话时直接 kill 进程（job kill、SIGKILL）来切换验证方式或中止流程。** 直接 kill 会让浏览器来不及把登录态写回 `storage-state.json`；2026-12-16 实测：`xfhq449311@gmail.com` 的 Gmail upleveling 收码分支被 kill 后，用正确的原生 profile `acct-de1425c59c0b` 重开也变成登录页（storage-state 0 cookie）。
- 需要中途切换验证方式（收码 → 扫码）时，先让当前步骤正常收尾并执行 `session.stop()` / `AP.saveLoginState`，或使用脚本自带的 HOLD / quit 文件 / gate 优雅退出；不要从外部终止持有浏览器的后台任务。
- 只有在确认没有活跃浏览器进程、且登录态已保存或可恢复时，才允许关闭或重启 profile。

## 6. reCAPTCHA 图片题的两种形态（2026-12-16 用户确认）

- **静态题**：按题干选出所有含目标物的格子，选完后直接点 Next / Verify（无匹配可点 Skip）；点击格子不会换图。
- **动态题**：点击匹配格后该格会换新图，需要继续识别并点新出现的匹配格，直到没有匹配格，再点 Next / Verify；不能按最初截图一次性点完。
- 自动解题前先判断题型：静态题不要循环点同一批格子，动态题不能只按第一张图一次点选。页面提示和图片是否刷新是判据。

## 7. 同一出口 IP 建号上限（2026-12-16 用户定）

- **同一实际出口 IP，滚动 7 天内最多成功创建 2 个 Google 账号**；第 3 个必须换出口 IP。按 `exitIp` 判断，不按隧道 SN 判断。
- 计数口径：成功进入 `final` 的账号；同一账号多行只算一次。失败、未 final 的尝试不算账号数。
- 已达到 2 个的 IP，不能用 `ALLOW_USED_EXIT=1` 或换隧道 SN 绕过；换 SN 后仍看实际出口 IP。
- 记录在 `ops/docs/ACCOUNT-IP-LOCK.md`；`batch_sms.mjs` 在选出口时执行该上限。

## 8. 同一手机设备成功验证上限（2026-12-16 实测校正）

- **同一实际手机设备，滚动 7 天内最多 2 次成功验证**；第 3 次必须换设备。计数按成功验证次数，不按不同账号数；同一账号的注册 crossflow 和 Antigravity 验证各算 1 次。
- 实测：`F2MTV20PHG03` 对 `bisn555623` 成功 2 次（注册 crossflow + Antigravity），第 3 次用于 `ixiz774116` 时 Google 报设备验证次数过多。因此按「最多 2 次成功验证」执行，不按「最多 2 个不同账号」执行。
- 验证通过必须写入 `page_advanced` 事件，带 `device_id`、`run_id`、`flow_type`、`reason=verified`、`occurred_at`；失败/配额继续写 `quota`。
- 一个 run 可能中途换过设备，设备成功数以 `page_advanced` 事件为准，不以 run 的最终状态推断。

## 9. 原出口丢失后的换绑（2026-12-16 用户定）

- 账号原隧道/IP 已经不可用时，允许换到**同国家、同城市**的活跃出口；运营商可以不同，同运营商优先。原隧道仍可用时不换。
- 候选优先从已有活跃隧道中找；没有时可以从**在线且未开隧道**的设备里找，必要时新开隧道。必须实际探测出口 ISP/城市，不以设备 SIM 运营商代替。
- 换绑只换一次；账本写 `exit-rebind`，保留旧 `prevExit/prevIp/prevOrg/prevCity`。换绑后该账号后续统一走新出口。
- 换绑的新 IP 仍要遵守「同一出口 IP 滚动 7 天最多 2 个账号」；同城不等于可以复用该 IP。
- 新出口必须在线、真实出口稳定、且未被其他账号占用；换绑后同步更新该账号的 Antigravity token 记录里的 `exit`。

## 10. 并行运行资源排他锁（2026-12-16 用户定）

- 同一主机上并行跑多个建号/验证任务时，统一使用 `farm/core/resource-lock.mjs` 的原子文件租约锁；当前主机没有 Redis 依赖，单机用文件锁即可，锁目录默认 `farm/state/locks`。
- 出口锁必须同时覆盖 `tunnel:<SN>` 和 `exit-ip:<实际 IP>`，并行任务不能共用同一隧道或同一实际出口 IP。
- SMS 设备锁使用同一命名空间 `sms-device:<device_id>`，发码和接码路径共用；同一设备不能同时被两个任务占用，也不能同时用于发码和接码。
- 锁有 TTL，持有进程异常退出后按 TTL 或本机 PID 存活检查回收；正常结束在 `finally` 释放。
- 多主机部署时保留 `acquireResource / acquireResources / releaseResources` 接口，把存储层替换为 Redis `SET NX PX` 或等价实现。

## 11. Gmail 收码号码筛选（2026-12-16 用户定）

- 号码只要求过去 48 小时内有真实来件（`RECEIVE_FRESH_H`，默认 48）。
- 不把「30 天内收过 Google 验证码」作为排除条件；Google 验证码历史只记录，不用于淘汰号码。

## 12. 跨仓库职责（2026-12-17 用户要求，勿混淆）

- 网络引擎和隧道插件在 `../xfrpc-mobile/`：手机反向隧道的 `fwd_local`、nat1 的 `netd-relay`、`phone-edge` 底层的 `tls/knock/router/fwd_local` 都来自这里。
- 管理面网关和 phone-edge deb 在 `../netd-edge/`：`phone-edge` 是 systemd 服务包，不是 CLI；TP5 的 phone-edge 是管理 API 网关，不是手机隧道中继。
- YouTube IOSGuard / App Attest / Sekiro RPC 在 `../yt-iosguard-rpc/`；不做网络隧道，也不是 phone-edge 的来源。
- 业务后端、设备控制和隧道租约在 `../phone-stack/`：`phone-api`、`server1/server2`、`admin-web`、设备侧 [locd_v55.m](../phone-stack/services/server1/web-ui/sms_module/locd_v55.m)。
- 节点职责：`TP4` 只做 `xfrpc-mobile` 的重型 C 构建/回归测试；`TP5` 跑 `phone-edge` 客户端；`central2` 跑生产 `phone-api` 和 `netd-edge` 服务端；TP4 不参与生产链路。
- `xfrpc-mobile` 的 knock in-band renewal 修复单独维护在 `fix/knock-inband-renewal` 分支；与 `origin/main` 无共同祖先，禁止强推 `origin/main`。central2 `netd-edge` 已部署该修复，备份 `/opt/netd-edge/backup-knockfix-20261217-040020`。
- `camoufox-profile-suite` 本仓库日常直接在 `main` 分支维护并跟踪 `origin/main`，不另建长期分支。

链路速记：

```text
手机反向隧道：locd_v55.m（静态编入 xfrpc-mobile fwd_local）→ nat1:11446 netd-relay → 扫描器 11001
账号/管理接口：batch_sms → 127.0.0.1:18083 phone-edge（netd-edge deb）→ admin.g484...:8443 netd-edge → nginx → phone-api（phone-stack）
```

## 13. iOS 16+ 用 YouTube 插件静默过扫码验证（2026-12-19 实测打通）

- **结论**：iOS 16.1 设备（`FFNCD0AFJC6H`，client `ios-chip-0019043434F1802E`，YouTube 21.33.6）+ `yt-iosguard` 插件，经 Sekiro 驱动 YouTube 自己弹出的 `devicephoneverification` WKWebView，可以静默通过 Antigravity 资格验证。已实测 `yneg876083` / `djht518544` / `ixu439125` / `wfyn238448` 四个号：`eligibility=ready`、`project=aicode-consumers`、`modelsCount=28`。
- **原理**：
  1. 桌面 Camoufox 打开账号的 `validationUrl` → 点 `Scan QR code` → 从页面解出二维码 URL（`accounts.google.com/devicephoneverification/begin?flow=browser&plt=...`）。
  2. Sekiro action `open` 把该 URL 投给 YouTube App，App 走自己的原生 URL 处理链弹出验证 WebView（`flow=ios`）。**必须用 App 自己创建的验证页**（自建离屏 WKWebView 的合成点击不可靠）。
  3. 页面状态机：`begin → initiate → modacintro`（"Are you trying to verify your info?"，按钮 `Yes, continue`）→ 点 Yes 后 Google 判 `success` 或 `consent`（短信分支）。
  4. 判 success 依赖 App 内设备证明链（IOSGuard / App Attest，`YTAttestationChallengeProvider`、`YTModacChallengeControllerImpl`；插件 `attest` 单独调用应返回 `ok=true`）。成功的信号：设备页 URL 含 `/devicephoneverification/success`。
  5. 桌面 A 页随后会进 `/gemini-code-assist/auth/auth_success_gemini`；再用 `AO.finalizeAccountEligibility` 复查为 `ready`，并 `pushOrEnqueueIngest` 同步 Vault。
- **静默（无感）做法**：
  - 用 `paneltiny`：把 `YTEngagementPanelContainerView` 就地设成 frame `{{0,0},{1,1}}`，页面仍在 keyWindow 内、不黑屏。`paneloff`（移到屏幕外）也可但曾出现 A 页不推进；`shrink`（缩 `YTAppViewControllerImpl` 根 VC）会整屏黑，不要用。
  - 点按钮：`jsbuttons` 读可见按钮（只读）→ 确认有 `Yes, continue` → `jsclick` 在原生验证 WebView 内 `el.click()`，**只点一次**；到 success 或 /error 都别再补点（会 /success → /error）。
- **免重启 YouTube**：
  - 成功后残留的验证面板会挡住下一个 `open`（旧 success 页不会被新二维码替换），这时才需要重启 YouTube。
  - Sekiro action `panelclose` → `YTVPanelClean()`：沿 responder 链找 `YTEngagementPanelContainerViewController`，调 `dismissActiveEngagementPanelsAnimated:NO` + `cleanUpEngagementPanel`，无动画、无感。实测成功后 `paneltiny` 返回 `no_panel_container`。
  - 实测链路：`ixu` 成功 → `panelclose` → 不重启 YouTube 直接 `open` 下一个号 `wfyn` 的新二维码 → 也成功。**只在验证通过之后调 `panelclose`**，验证进行中不要调。
- **排障要点**：
  - `jslast` 的 `at` 是「上次 JS 执行完成时间」，旧结果会残留（上一次的 success）；每次 `jsbuttons` 后必须等到 `at >= 调用时刻` 再用，否则会把上一轮的 success 当成这轮、误判后立刻关浏览器。
  - `jslast.result.text` 是上次点击元素的文本，不代表当前页面正文；看页面文案用 `jsbuttons` 的 `body`。
  - 桌面 A 页要给足 `auth_success` 等待（现用 30s）；没等到也再用 `finalizeAccountEligibility` 复查（可能已 ready）。
  - 设备需解锁、YouTube 在前台，Sekiro client 才在线（`groupList` / `clients bindings` 可看 client id ↔ SN）。
  - 验证期间不要往页面注入 JS hooks（fetch wrapper 之类），诊断时才用（`jsevalall` / `nethook` 等），否则会干扰页面状态机。
  - 走到 `consent`（"Are you trying to verify your info?" 后是 "Get a verification code" / Send）是 SMS 分支（`MypxBd → consent → yIUmVe → MTflnb → sms_required`），重试往往还是短信；换账号/设备/出口再试。
  - 反复尝试会加重 Google 风控，进入 consent/SMS 后停手冷却。同一设备 7 天 2 次成功上限在 YouTube 资格验证这里不作限制（用户 2026-12-19 明确：此场景可继续）。
- **相关代码**：
  - 插件 `../yt-iosguard-rpc/yt-iosguard-sekiro`：`src/YTVSekiro.m` 的 actions（`open`/`paneltiny`/`panelfull`/`panelclose`/`jsbuttons`/`jsclick`/`jslast`/`netobs`/`jsevalall` 等）；`src/YTVProbeUI.m` 的 `YTVPanelTiny`/`YTVPanelFull`/`YTVPanelClean`；`src/YTVAttest.m` 的 attestation 抓取。
  - 本仓 `farm/core/gmail-2fa.mjs`、`farm/core/gmail-phone-verify.mjs`：补了 `ipp/consent` 分支（点 Send → 从手机池短信读 Google 验证码 → 填码）。

