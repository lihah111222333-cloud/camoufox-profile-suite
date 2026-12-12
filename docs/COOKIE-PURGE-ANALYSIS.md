# Camoufox 159 会话 Cookie 被本地一次性清空根因分析

头号嫌疑基本锁定了：不是网络响应，也不是你的封装脚本，而是 **Camoufox 159 内置的 Firefox `PurgeTrackerService`（ETP 追踪器定期清理服务）** 与 **Playwright 临时 profile + `storageState` 恢复模式** 撞车，在 `idle-daily` 触发的那一秒把 `google.com` 及其子域的所有 cookie 一次性清空了。

下面按你的要求，把**从本机文件和二进制实测验证的结论**与**尚未实测的推测**严格分开写。

---

### 一、已验证的事实（直接读自本机代码、`omni.ja` 与 `XUL`）

1. **你的封装层没有清 cookie，且每次启动都是全新临时 profile**
   - [client.js](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/fingerprint/src/camoufox/client.js#L1651-L1712) 在 isolated 模式下调用 `launchFn(launchOpts)` 时没有传 `user_data_dir` / `persistent_context`，Playwright 会新建一个空临时 Firefox profile 目录，再用 `browser.newContext({ storageState })` 创建独立的 `userContextId` 容器。
   - [profile.js](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/fingerprint/src/camoufox/profile.js#L712-L830) 只有兼容层的 `cookies`/`setCookie`/`deleteCookie`，没有任何定时器和 `clearCookies` 调用；`launch-profile-builder.js` 与 `device-presets.js` 也没有修改 `privacy.purge_trackers.*` 或 `network.cookie.*`。
   - `storageState` 注入时，Juggler（`omni.ja` 内 `modules/juggler/TargetRegistry.js:1572-1609`）直接调 `Services.cookies.add(...)` 写入 cookie，并只恢复 `localStorage`，**不会**往新临时 profile 的 `permissions.sqlite` 写任何 `storageAccessAPI` 用户交互权限，也不会写 `idle.lastDailyNotification`。

2. **Camoufox 159 显式开启/保留了 `PurgeTrackerService` 触发所需的全部开关与本地名单**
   - [camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg#L326-L331) 刻意保留了 Firefox 默认的 `network.cookie.cookieBehavior = 5`（dFPI，定义在 `browser/omni.ja` 的 `defaults/preferences/firefox.js`）。
   - `omni.ja` 的 `greprefs.js` 默认启用了：
     - `privacy.purge_trackers.enabled = true`
     - `privacy.purge_trackers.max_purge_count = 100`
     - `privacy.purge_trackers.consider_entity_list = false`
     - `urlclassifier.trackingAnnotationTable = "moztest-track-simple,ads-track-digest256,social-track-digest256,analytics-track-digest256,content-track-digest256"`
     - `browser.safebrowsing.provider.mozilla.updateURL = "moz-sbrs:://antitracking"`
   - [camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg#L419-L425) 显式保留了 `moz-sbrs` 本地加载机制，并把 ETP 名单直接打包进了 `browser/omni.ja`。

3. **实测：`google.com/` 就在本机 Camoufox 159 打包的 `content-track-digest256` 里**
   - 直接对本机 `browser/omni.ja` 里的 `defaults/settings/main/tracking-protection-lists/content-track-digest256` 做 32 字节 SHA-256 哈希检索，**完整命中**了：
     - `google.com/`
     - `googleusercontent.com/`
     - `gstatic.com/`
   - 而 `PurgeTrackerService.sys.mjs`（`omni.ja`）的 `isTracker()` 调用 `gClassifier.asyncClassifyLocalWithFeatures(principal.URI, [tracking-annotation], blocklist)` 时会做父域后缀匹配，因此 `google.com`、`mail.google.com`、`accounts.google.com` 都会命中 `content-track-digest256`。

4. **全量扫描 `omni.ja` + `browser/omni.ja` 的结果：后台无交互自动清 cookie 的 JS 路径仅此一条**
   - 扫描全部 JS/MJS 中所有调用 `removeCookies*` / `CLEAR_COOKIES` / `deleteDataFromPrincipal` 的模块：
     - `modules/PurgeTrackerService.sys.mjs`：在 `profile-after-change` 注册监听 `idle-daily`，触发后调用 `purgeTrackingCookieJars()`。
     - `modules/juggler/TargetRegistry.js`：仅 `Browser.clearCookies` 和 `BrowserContext.destroy()`；而 `destroy()`（1427-1447 行）会同时 `page.close()` 关掉所有页面，与“页面视觉上仍是收件箱”矛盾。
     - `Sanitizer.sys.mjs` / `SiteDataManager.sys.mjs` / `Policies.sys.mjs` / `ext-browsingData.js` / DevTools：均需关机、扩展、策略或手动操作触发。
   - `PurgeTrackerService.purgeTrackingCookieJars()`（`omni.ja` 366-522 行）执行逻辑：
     - 用 `Services.perms.getAllWithTypePrefix("storageAccessAPI")` 收集有用户交互记录的 `baseDomain`（空临时 profile 里为空）。
     - 用 `Services.cookies.getCookiesSince("0")` 取前 `MAX_PURGE_COUNT = 100` 条 cookie（含所有 `userContextId`；你只有 ~38 条，**一批全涵盖**）。
     - 按 `(rawHost, originAttributes)` 构造 `http://` 和 `https://` principal，如果 `hasInteraction == false` 且 `isTracker(principal) == true`，直接调用 `Services.clearData.deleteDataFromPrincipal(principal, false, Ci.nsIClearDataService.CLEAR_STATE_FOR_TRACKER_PURGING, resolve)`。
     - `ClearDataService.sys.mjs` 的 `CookieCleaner.deleteByPrincipal` 最终执行 `Services.cookies.removeCookiesFromExactHost(aPrincipal.host, JSON.stringify(aPrincipal.originAttributes))`——**同一批循环内瞬间清空该上下文里所有 `.google.com` / `mail.google.com` / `accounts.google.com` 的持久化（含 2027 到期）和会话期 cookie**。

5. **关于 `UrlClassifierListManager` 的启动延迟与 `BounceTrackingProtection`**
   - `UrlClassifierListManager.sys.mjs:457-462` 在启动后 `3000ms + random(0..60000ms)`（3~63 秒）才会把 `moz-sbrs:://antitracking` 列表加载进分类器数据库。
   - `XUL` 编译了 `BounceTrackingProtection`（BTP），但 `StaticPrefList.yaml` 中 `privacy.bounceTrackingProtection.mode` 默认值为 `0`（关闭），`firefox.js` 和 `camoufox.cfg` 均未将其改为开启（只有 ETP `strict` 模式会在 `ContentBlockingPrefs.sys.mjs:244-246` 打开 `btp`）。

---

### 二、按可能性排序的根因假设（区分机制与推测）

#### 假设 1（可能性最高，完整闭合全部现象）：`PurgeTrackerService` 在 `idle-daily` 时清除了整个 Google 家族 cookie
- **触发链条**：
  1. 新临时 profile 没有 `idle.lastDailyNotification`，Firefox 的 `nsUserIdleServiceDaily`（`XUL` 中已见完整日志字符串 `nsUserIdleServiceDaily: Init: seconds since last daily`、`Registering Idle observer callback`、`Notifying idle-daily observers`）认为距离上次每日维护已超 24 小时，随即注册短周期 idle 监听（上游 Firefox 常量 `DAILY_SIGNIFICANT_IDLE_SERVICE_SEC` 为 **180 秒 / 3 分钟**；注：该常数未在本次直接反汇编 `XUL` 核验，属于待日志确认点）。
  2. 在 macOS 上，`nsUserIdleService` 通过 `IOHIDSystem` 的 `HIDIdleTime` 结合内部 `ResetIdleTimeOut` 判断空闲。只要你在启动后前几分钟还在操作电脑，空闲计时反复归零；**一旦首次连续空闲达到阈值**（如果你启动前手已离开键盘鼠标几秒，甚至 +170s 就能到 180s；如果中途用了电脑，就会拖到 +379s、+569s、+612s、+720s、+900s、+1080s），`idle-daily` 立刻触发。
  3. 此时 `UrlClassifierListManager` 已在启动后 3~63 秒内加载了内置 `content-track-digest256`（含 `google.com/`），而临时 profile 的 `permissions.sqlite` 中没有 `google.com` 的 `storageAccessAPI` 交互记录。
  4. `PurgeTrackerService` 在几十毫秒内把 38 条 Google cookie 全部删光，不产生任何网络 `Set-Cookie`/`Clear-Site-Data`，也不刷新页面；收件箱静静停在原处，直到 ~45 秒后 Gmail sync 轮询带上空 cookie 返回 401 才跳未登录页。

#### 假设 2（低概率，值得用同一份日志顺手排除）：`BounceTrackingProtection`（BTP）
- 虽然默认 `mode = 0`，但若实际运行时某个 pref 覆盖或配置开启了 ETP `strict`（`privacy.bounceTrackingProtection.mode = 1`），且 Gmail 的登录/跳转链（如 `accounts.google.com` → `mail.google.com`）被记为 bounce 候选、又无 `RecordUserActivationForBTP`，BTP 的 `mBounceTrackingPurgeTimer` 到点也会清空整站 cookie 和存储。

#### 假设 3（极低概率，基本可排除）
- **Cookie 数量淘汰**：`greprefs.js` 里 `network.cookie.maxNumber = 3000`、`maxPerHost = 180`，是按 LRU 逐条淘汰，不会把 38 条在同一秒全清空。
- **Juggler `BrowserContext` 销毁 / `removeOnDetach`**：`TargetRegistry.js` 里 `destroy()` 会把该 context 下所有页面都关掉，不会保留收件箱。
- **RFP（`privacy.resistFingerprinting`）**：`camoufox.cfg:305` 显式设为 `false`。
- **临时 profile 目录被外部清理**：删磁盘上的 `cookies.sqlite` 不会让 Gecko 内存里的 `CookieStorage` 当场归零（`context.cookies()` 和 `document.cookie` 读的是内存表）。
- **dFPI 分区键突变**：dFPI 分区键改变只会让第三方 iframe 读不到未分区 cookie，不会导致 `context.cookies()`（全量遍历 `Services.cookies.cookies`）返回 0。

---

### 三、为什么每 2 分钟调用 `context.storageState()` 能阻止清空？（实测代码 + 推测）

**已从 `playwright-core/lib/coreBundle.js` 与 `TargetRegistry.js` 核实的动作**：
- 当上下文记录了有 `localStorage` 的 origin（如 `https://accounts.google.com`、`https://mail.google.com`）且这些 origin 当前没有打开的页面时，每次 `context.storageState()` 都会执行：
  1. `this.newPage(progress, true /* forStorageState */)` → 在 Juggler `TargetRegistry._newPageInternal` 中调用 `Services.ww.openWindow(null, AppConstants.BROWSER_CHROME_URL, '_blank', ...)` **新建一个有头顶层浏览器窗口**并调用 `browser.focus()`；
  2. 注册请求拦截（直接 `fulfill("<html></html>")`），在临时窗口里依次 `goto` 这些 origin 并读 `localStorage`；
  3. 关闭该临时窗口。

**推测（需要用下面的 `idleService:5` 日志一锤定音）**：
1. **推测 A（最吻合 120s vs 180s 的数值关系）**：`XUL` 里的 `nsUserIdleService` 日志明确显示 `GetIdleTime` 同时维护两路时间：`Get idle time: polled %u msec`（OS `HIDIdleTime`）和 `Get idle time: time since reset %u msec`（`ResetIdleTimeOut` 重置后的时间，取较小值）。在**有头模式**下，每 **120 秒**弹出并聚焦一个新 Firefox 顶层窗口再关闭，极可能触发了 Gecko 窗口/焦点或输入路径调用 `ResetIdleTimeOut(0)`，使 Gecko 看到的 idle 时间永远卡在 0~120 秒之间、**永远达不到 180 秒的 `idle-daily` 阈值**，因此跑 76 分钟乃至 10 小时都不会触发 `PurgeTrackerService`。
2. **推测 B（需同步排查的混杂因素）**：如果日志显示 `storageState()` 并没有触发 `Reset idle timeout`，那需要核对那两轮长存活会话里是否存在过人工或脚本对 `google.com` 的真实点击/按键（一旦写入 `storageAccessAPI` 权限，该会话在 `PurgeTrackerService` 眼里就终身免疫了，哪怕之后彻底不动也不会再清）。

---

### 四、一步定位元凶的仪表方案

#### 1. 最快零改动验证（事后 10 秒出结论）
下一次 cookie 归零瞬间，不要关浏览器，直接查当前临时 profile 目录（可用 `lsof -p <Camoufox_PID> | grep cookies.sqlite` 拿路径）：
- 打开 `about:config`（或直接 `grep` 临时目录里的 `prefs.js`）查以下 5 个键：
  - `privacy.purge_trackers.last_purge`（毫秒时间戳）
  - `idle.lastDailyNotification`（秒时间戳）
  - `privacy.purge_trackers.enabled`
  - `network.cookie.cookieBehavior`
  - `privacy.bounceTrackingProtection.mode`
- **判据**：只要 `privacy.purge_trackers.last_purge` 和 `idle.lastDailyNotification` 出现且时间戳正好等于 cookie 归零的那一秒，即可 **100% 实锤 `PurgeTrackerService`**。
- 顺手查临时目录里的 `permissions.sqlite`：
  ```bash
  sqlite3 <tmp_profile>/permissions.sqlite "SELECT origin, type, permission, expireTime FROM moz_perms WHERE type LIKE 'storageAccessAPI%' OR type='cookie';"
  ```
  验证 `google.com` 是否确实没有 `storageAccessAPI` 权限。

#### 2. 一步实时抓现行（单轮复现看清完整时间线 + 验证 `storageState()` 为何有效）
启动 Camoufox 时同时注入以下 pref 和环境变量（`client.js` 支持透传 `firefox_user_prefs` 和 `env`；且 `camoufox.cfg` 已默认开启 `browser.dom.window.dump.enabled = true`）：
- `firefox_user_prefs`：
  ```js
  {
    'privacy.purge_trackers.logging.level': 'All'
  }
  ```
- 环境变量 `env`（以下模块名均已在本机 `XUL` 二进制中核对存在）：
  ```bash
  MOZ_LOG="timestamp,idleService:5,cookie:5,BounceTrackingProtection:5,UrlClassifierDbService:5"
  MOZ_LOG_FILE="/tmp/camoufox-cookie-trace.log"
  ```
- **预期日志证据**：
  - 不调 `storageState()` 静置复现：日志里会依次出现 `nsUserIdleServiceDaily: Notifying idle-daily observers` → 浏览器 stderr/stdout 打印 `*** PurgeTrackerService: Purging trackers enabled, beginning batch.` 与 `Deleting data from: https://google.com^userContextId=1` → `cookie:5` 记录批量删除。
  - 每 2 分钟调 `storageState()` 对照组：直接看 `idleService:5` 日志里每次 `storageState()` 时是否出现 `Reset idle timeout` 或 `current idle time` 归零，就能立刻证实推测 A。

#### 3. 最小 AB 止血验证
不调 `storageState()`，仅加一条 `firefox_user_prefs`:
```js
{ 'privacy.purge_trackers.enabled': false }
```
静置 20~30 分钟（确保手离开键鼠超过 3 分钟触发过 `idle-daily`），确认 cookie 不再归零。

---

### 五、是否已知问题 & 修复建议

- **关于“是否上游已知 issue”**：本轮外网搜索遇到网关 503，无法核实 Camoufox / Playwright 仓库里是否已有现成 issue 编号，不编造结论。但从本机实测可以确认：**这是 Camoufox 159 的设计组合（保留 `cookieBehavior=5` + 预打包含 `google.com/` 的 `content-track-digest256` 并通过 `moz-sbrs` 离线启用 + 保留 `privacy.purge_trackers.enabled=true`）与 Playwright 非持久化 `storageState`（空临时 profile 无 `idle.lastDailyNotification`、无 `storageAccessAPI` 权限）共同导致的必然行为**。普通 Playwright 自带 Firefox 因为没有预装离线 `moz-sbrs` 的 ETP 列表，反而不会踩到这一脚。
- **推荐修复方向**：
  1. **最直接、最低副作用（推荐优先验证）**：在 `client.js` / `launch-profile-builder.js` 默认写入 `firefox_user_prefs`：
     ```js
     'privacy.purge_trackers.enabled': false
     ```
     `PurgeTrackerService` 只是 Firefox 的后台每日清理器，关闭它**不改变** `network.cookie.cookieBehavior = 5`（dFPI 分区、`document.hasStorageAccess()` 等页面可测指纹特征保持与 stock Firefox 一致）。
  2. **治本方案（如果你坚持连 `privacy.purge_trackers.enabled` 都不改）**：把 profile 生命周期从“临时 profile + `storage-state.json` 注入”切到 **持久化 `user_data_dir`（`persistent_context`）**，让真实浏览/登录写进 `permissions.sqlite` 的 `storageAccessAPI` 交互记录和 `idle.lastDailyNotification` 跨会话持久化；或者在每次启动后对 `google.com` 做一次真实交互（点击/按键），让 Firefox 自己记下 `storageAccessAPI` 权限。

---

### 补充说明（对应现场 A/B 实测进展）

1. **现场实测已闭环**：你在临时 profile 的 `prefs.js` 中已经观测到 `idle.lastDailyNotification` 与 `privacy.purge_trackers.last_purge` 在同一秒（本地 `17:03:53`）写入，至此“假设 1（`PurgeTrackerService` + `idle-daily`）”已由运行中实例实锤。
2. **关于 A/B 中的 BTP pref 名称提醒**：经本机 Camoufox 159 `XUL` 核对，Firefox 159 中控制 Bounce Tracking Protection 的真实 pref 名称是 `privacy.bounceTrackingProtection.mode`（无符号整型，默认 `0` 即关闭），并不存在 `privacy.bounceTrackingProtection.enabled`。若要在配置或 A/B 中显式锁定 BTP 关闭，应使用：
   ```js
   'privacy.bounceTrackingProtection.mode': 0
   ```

---

### 状态汇报
1. **修改文件**：新建 [COOKIE-PURGE-ANALYSIS.md](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/docs/COOKIE-PURGE-ANALYSIS.md)（纯文档，无代码改动）。
2. **构建**：未构建（无代码改动）。
3. **独立检查**：只读核查了 `client.js`、`profile.js`、`launch-profile-builder.js`、`device-presets.js`、`node_modules/camoufox/dist/*`、`node_modules/playwright-core/lib/coreBundle.js`，以及本机 `Camoufox.app` 159.0-beta.43 的 `camoufox.cfg`、`omni.ja`、`browser/omni.ja`（含 `content-track-digest256` 哈希检索）和 `XUL` 字符串。
4. **线上/真机复现验证**：用户侧已在现场 `prefs.js` 实测确认 `idle.lastDailyNotification` 与 `privacy.purge_trackers.last_purge` 同秒（`17:03:53` 本地）；本侧未直接运行浏览器进程，等待用户侧 A/B 实测结果最终确认止血效果。
