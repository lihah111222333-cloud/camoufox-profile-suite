# Camoufox 追踪者 Cookie 每日清理（PurgeTrackerService）修复评估与产品建议

> 本文基于对本机 Camoufox `159.0-beta.43`（`omni.ja`、`browser/omni.ja`、`camoufox.cfg`、`XUL`）、`playwright-core 1.62.0`、`camoufox 0.5.10-beta.2` 与仓库内 [COOKIE-PURGE-ANALYSIS.md](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/docs/COOKIE-PURGE-ANALYSIS.md)、[account-profile.mjs](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm/core/account-profile.mjs) 的直接核查撰写。
>
> **写作原则**：全文严格区分「**已核实事实 / 代码证据**」与「**工程判断 / 推断**」；因分析期间外网检索接口返回 `503 Service Unavailable`，所有上游 GitHub Issue 现状均不做无依据臆测或编造编号。

---

## 执行摘要（TL;DR）

- **最终建议**：**应该在浏览器侧修，且推荐方案 (b)——在 Camoufox 默认配置中设置 `privacy.purge_trackers.enabled = false`（通过 `camoufox.cfg` 的 `defaultPref`），同时保持 `network.cookie.cookieBehavior = 5` 与离线 ETP 名单不动。**
- **为什么不是方案 (a) 或 (c)**：
  - 方案 (a)（交给每个调用方自行加 pref）会把一个由 **Camoufox 自身架构组合**（恢复 `cookieBehavior=5` + 离线 `moz-sbrs` 名单 + 跑在 Playwright 临时 profile + `storageState` 之上）制造出来的静默定时炸弹甩给所有下游用户。
  - 方案 (c)（改 `cookieBehavior`）**坚决不可取**：改成 `4` **根本关不掉** `PurgeTrackerService`（代码实锤 `BEHAVIOR_REJECT_TRACKER` 仍在触发条件内），还会立刻破坏跨站 iframe 的 `document.hasStorageAccess()` 与分区行为；改成 `0` 更会彻底丧失与 stock Firefox 的 dFPI 指纹一致性。
- **是否产生防追踪缺口**：**不会**。Firefox 159 的核心防追踪隔离靠的是 **dFPI（`cookieBehavior=5`，实时按顶层站点分区）**，而不是 `PurgeTrackerService`（早于 dFPI / BTP 的历史遗留每日清理任务）。
- **本仓库当下做法**：在上游 Camoufox 未合入前，保留 [account-profile.mjs](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm/core/account-profile.mjs#L51-L63) 中的 `SESSION_KEEP_PREFS`（`privacy.purge_trackers.enabled=false`、`privacy.bounceTrackingProtection.mode=0`），并建议同步下沉到 [client.js](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/fingerprint/src/camoufox/client.js) 的 isolated 启动默认 pref，避免仓库内其他绕过 `account-profile.mjs` 的调用方再次踩坑。

---

## 一、产品角度：该不该在 Camoufox 浏览器侧修？

### 已核实事实

1. **故障并不是调用方误配，而是 Camoufox 自身的两个设计叠加 Playwright 运行模型导致的必然冲突**：
   - Camoufox 在 [camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg#L326-L331) 刻意保留了 Firefox 默认的 `network.cookie.cookieBehavior = 5`（不采用 Playwright 的改动），并在 [camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg#L419-L425) 预打包了 ETP 名单（含 `content-track-digest256` 中的 `google.com/`、`gstatic.com/`、`googleusercontent.com/` 等）且保留 `moz-sbrs` 离线加载。
   - Camoufox 的标准对外用法之一就是基于 Playwright 非持久化临时 profile（isolated context）+ `storageState` 恢复会话。Playwright 的 `storageState` 只导出/注入 `cookies` 与 `origins`（`localStorage`），**不包含** `permissions.sqlite` 里的 `storageAccessAPI` 交互记录，也不保留 `idle.lastDailyNotification`。
   - `omni.ja/modules/PurgeTrackerService.sys.mjs` 在 `profile-after-change` 注册 `idle-daily`；新临时目录没有 `idle.lastDailyNotification`，因此键鼠空闲满约 180 秒即首次触发 `idle-daily`，将所有命中 `tracking-annotation` 名单且缺少 `storageAccessAPI` 权限的域名 Cookie/站点数据整批清空。
2. **Firefox 自己都把「缺少持久化交互权限却运行清理器」视为严重 Bug**：
   - 在 Camoufox 159 的 `omni.ja/modules/PurgeTrackerService.sys.mjs`（L300–332）中，Mozilla 专门写了一段 **Bug 1672394 保护逻辑**：只要 `privacy.sanitize.sanitizeOnShutdown` 为 `true` 且关闭时清理 `history` 或 `siteSettings`（会导致 `storageAccessAPI` 权限丢失），`PurgeTrackerService` 就会**主动自禁用**，防止把正常登录的站点误杀掉。
   - Playwright 临时 profile + `storageState` 恰好在**不开启 `sanitizeOnShutdown`** 的前提下，100% 复现了「Cookie 恢复了、但 `storageAccessAPI` 权限和 `idle.lastDailyNotification` 每次启动都被清空」的破坏性前提，绕过了 Mozilla 的自保护守卫。
3. **Camoufox 本身已有在 `camoufox.cfg` 关闭无页面可观测性的后台维护功能的先例**：
   - [camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg) 中已主动关闭了大量「页面无法读取、但会产生后台副作用或破坏自动化」的 Firefox 默认项（如 `browser.places.interactions.enabled=false`、`browser.formfill.enable=false`、Telemetry、Normandy、Captive Portal、Translations、Autofill 等）。

### 结论与取舍

- **结论**：**非常应该在 Camoufox 浏览器侧修，而不是甩给每个调用方。**
- **理由**：
  1. **影响面广且隐蔽**：任何用 Camoufox + isolated profile + `storageState` 登录 Google / Meta / 其他位于 Disconnect `content-track` 名单的站点，只要窗口静置 3 分钟以上就会毫无征兆地掉登录，且网络层完全看不到 `Set-Cookie` 删除指令，排障成本极高。
  2. **违背最小惊讶原则**：用户显式把 `storageState` 注入浏览器，合理预期是「只要服务端不踢、Cookie 不过期，本地浏览器不会在 3 分钟后悄悄把第一方登录态删光」。
  3. **责任归属清晰**：这个组合雷区是 Camoufox 脱离 Playwright 默认设置（恢复 `cookieBehavior=5` + 离线打包 `content-track` 名单）后引入的回归，理应由 Camoufox 自己闭环，而不是在 README 里写一条「用 Gmail 的用户请记得加某某隐藏 pref」。

---

## 二、`PurgeTrackerService` 在 Camoufox 场景里有没有价值？与 dFPI 是什么关系？

### 已核实事实

1. **两者的机制分工完全不同**：
   - **dFPI（Dynamic First-Party Isolation / Total Cookie Protection，`network.cookie.cookieBehavior = 5`）**：
     - **实时、同步**作用于每一次网络请求和脚本存储访问。
     - 将所有第三方嵌入上下文的 Cookie、localStorage、IndexedDB、Cache 等按顶层站点（`partitionKey`）隔离到独立「饼干罐」里，跨站第三方脚本无法互相读到对方的 Cookie/存储。
   - **`PurgeTrackerService`（`privacy.purge_trackers.enabled = true`，旧称 Redirect Tracking Protection）**：
     - **离线、异步**的每日维护任务（监听 `idle-daily`），早于 dFPI 和 Bounce Tracking Protection 诞生。
     - 它的设计初衷是针对「**通过顶层重定向（bounce redirect）在第一方上下文种下未分区 Cookie、但用户从未与其交互过**」的追踪域名：每天趁空闲扫描 `cookies.sqlite` 与最近 3 天活跃存储（`gStorageActivityService`），只要 `baseDomain` 命中 `tracking-annotation`（`ads/social/analytics/content-track-digest256`）且在 `permissions.sqlite` 中没有 `storageAccessAPI` 交互记录，就调用 `Services.clearData.deleteDataFromPrincipal(principal, false, Ci.nsIClearDataService.CLEAR_STATE_FOR_TRACKER_PURGING)` 整批删除。
2. **两者并无依赖关系**：
   - 关闭 `privacy.purge_trackers.enabled` **不会**影响 `network.cookie.cookieBehavior = 5` 的生效，也**不会**影响 dFPI 的第三方存储分区、Storage Access API 或 ETP 名单加载。

### 结论与取舍

- **在 Camoufox 场景里的价值**：**几乎为零，且在临时 profile + `storageState` 模式下是纯负资产。**
  - **临时 profile（isolated）场景**：浏览器关闭后整个临时目录本来就会被销毁，根本不存在跨天长期累积的未交互 bounce tracker 残留需要「每日清理」；唯一被它在 3 分钟空闲时清掉的，恰恰是用户刚注入的合法第一方登录会话（如 Google 全家桶）。
  - **持久化 profile（`user_data_dir`）场景**：指纹浏览器自动化/多账号运维场景里，用户打开的都是业务目标站点，跨站追踪防护的核心能力由实时生效的 dFPI（`cookieBehavior=5`）承担。如果某账号长期只做只读巡检或经由 cookie 同步恢复会话而未触发过 `storageAccessAPI` 交互记录，开启 `PurgeTrackerService` 同样存在误清登录态的风险。
- **关掉清理器会不会产生实质防追踪缺口？**
  - **结论：不会产生实质缺口。** 防跨站追踪的主力是 dFPI 分区（`cookieBehavior=5`），它对所有第三方 iframe/脚本实时隔离；`PurgeTrackerService` 仅针对极窄的「无交互顶层重定向第一方持久化 Cookie」残留，且 Firefox 自身已经转向更精准的 Bounce Tracking Protection（BTP）来替代这种基于静态 Disconnect 名单粗暴一刀切清理的做法。

---

## 三、要不要去掉？三套方案详细对比

| 评估维度 | (a) 保持现状（调用方自关） | (b) **推荐**：默认 `privacy.purge_trackers.enabled=false`，其余不动 | (c) 连 `network.cookie.cookieBehavior` 一起改（如改 `4` 或 `0`） |
| :--- | :--- | :--- | :--- |
| **是否解决掉登录问题** | 仅对知情且手动加 pref 的调用方有效；默认必踩坑 | **彻底解决**，所有调用方默认免疫 | 改 `4`：**无效！**（`PurgeTrackerService` 对 `cookieBehavior` 为 `1/3/4/5` 全部生效）<br>改 `0`：虽能顺带停掉清理器，但副作用灾难性 |
| **与 dFPI / 第三方分区的一致性** | 保持 stock Firefox 一致（`5`） | **100% 保持 stock Firefox 一致（`5`）** | 改 `4`：破坏第三方分区；<br>改 `0`：完全关闭 dFPI 与追踪 Cookie 拦截 |
| **页面可探测性（指纹风险）** | 无额外差异 | **无同步/API 级可探测差异**（详见下文分析） | **极易在 1ms 内被页面直接探测**（跨站 iframe `document.hasStorageAccess()` 与未分区 Cookie/localStorage 泄漏） |
| **与 stock Firefox 一致性权衡** | 表面 pref 一致，但因临时 profile 缺交互权限，实际运行时行为**严重偏离** stock Firefox（正常 Firefox 不会 3 分钟踢掉已登录 Gmail） | **实际运行时行为反而更接近 stock Firefox**（正常登录用户本就有 `storageAccessAPI` 记录，不会被清） | 同步运行时行为与 stock Firefox 显著背离，直接违背 [camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg#L326-L331) 的核心设计底线 |
| **可逆性 / 维护成本** | 维护成本转嫁给每个下游项目 | 使用 `defaultPref` 极易被需要清理器的用户覆盖为 `true`，浏览器侧仅 1 行改动 | 高风险，违背指纹浏览器定位 |

### 重点评估：页面能不能探测出 `privacy.purge_trackers.enabled` 的开关？

- **已核实事实**：
  - `PurgeTrackerService.sys.mjs` 运行在父进程（chrome/system 上下文），仅监听 `idle-daily` 后异步调用 `ClearDataService` 删库。
  - 它**不暴露任何 Web JS API**、不改写 `navigator` / `document` 属性、不修改任何 HTTP 请求头、也不改变任何同步的 Cookie 读写或第三方 iframe 分区规则。
- **工程判断（可测行为边界）**：
  - **常规指纹脚本 / 反爬挑战（毫秒~数秒级）完全无法探测**该开关是 `true` 还是 `false`。
  - 理论上唯一可能观测到差异的极端构造场景是：一个位于 Disconnect `content-track` 名单里的第三方域名，先通过无用户交互的顶层重定向给浏览器种下第一方 Cookie，再要求用户完全不碰键鼠等待 **3 分钟以上**（甚至在非全新 profile 下要等 **24 小时**触发下一次 `idle-daily`），然后再次跳转回该域名检查 Cookie 是否还在。
  - **关键点**：在真实用户的 stock Firefox 里，如果该浏览器当天已经触发过一次 `idle-daily`（正常常驻浏览器几乎总是如此），等待 3 分钟也**同样不会**清空那个 Cookie！反倒是开着 `PurgeTrackerService` 的全新临时 profile 在 3 分钟内立刻把 Google Cookie 删光，才是真正「不像正常人类 Firefox」的异常行为。
- **与改 `cookieBehavior`（方案 c）的对比**：
  - [camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg#L326-L331) 已经给出了最直接的反证：将 `cookieBehavior` 从 `5` 改为 `4`（Playwright 做法），页面只需嵌入一个跨站 iframe 调用 `document.hasStorageAccess()` 或检查第一方 Cookie/localStorage 是否穿透，就能在 **1 毫秒内**把你识别为非 stock Firefox。
  - 更致命的是，`PurgeTrackerService.sys.mjs` 代码明确写了 `cookieBehavior` 属于 `{1, 3, 4, 5}` 时均启用清理，所以把 `cookieBehavior` 改成 `4` **既破坏了指纹，又没修好 Bug**。

---

## 四、如果在浏览器侧修，改哪里最合适？上游做法是什么？

### 三个候选落点的对比

| 修改位置 | 生效机制（已核实） | 优点 | 缺点 / 风险 |
| :--- | :--- | :--- | :--- |
| **1. `camoufox.cfg` 加 `defaultPref("privacy.purge_trackers.enabled", false)`** | Firefox 启动极早期由 AutoConfig 写入默认分支（在 `profile-after-change` 之前） | - 覆盖所有启动方式（Node SDK、Python SDK、裸启二进制、Playwright 直接 launch）<br>- **绝对无启动竞态**（比 Juggler `Browser.enable` 更早）<br>- 用 `defaultPref` 而非 `lockPref`，允许有特殊需求的用户通过 `firefox_user_prefs` 覆盖回 `true`<br>- 与 `camoufox.cfg` 现有风格完全一致 | 会同时对持久化 `user_data_dir` 模式默认生效（但如第二部分所述，持久化模式下关闭此历史清理器也无实质负面影响） |
| **2. 启动器默认 `firefox_user_prefs`（`camoufox` npm/python 包的 `utils.js` / `utils.py`）** | [utils.js](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/node_modules/camoufox/dist/utils.js) 把 `firefox_user_prefs` 序列化到 `CAMOU_PREFS_1..N` 环境变量，由 [camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg#L515-L556) 在启动时写入默认分支 | - 可做到**仅在非持久化（`!persistent_context`）时默认关闭**，持久化模式保留原默认<br>- 不需要重新编译/发版 Camoufox 浏览器二进制，发一个 SDK 小版本即可生效 | - 绕过官方启动器、直接用 Playwright `launch({ executablePath })` 启动 Camoufox 二进制的用户无法受益<br>- 需要 Python / Node 两个 SDK 同步维护 |
| **3. 改 Juggler / Playwright `storageState`（注入 Cookie 时顺带写入 `storageAccessAPI` 权限）** | 在 `Browser.setCookies` 或 `addCookies` 时给每个 Cookie 域名种下 `storageAccessAPI` 权限 | 理论上保留了 `PurgeTrackerService` 开关 | **风险过高，不推荐**：会人为污染 `permissions.sqlite`，可能改变第三方上下文下的 `hasStorageAccess()` / 存储访问授权语义，反而制造真实可探测的指纹偏差，且维护 C++/Juggler patch 成本高 |

### 推荐落点

1. **对 Camoufox 上游产品**：
   - **首选**：在 **`camoufox.cfg`** 中增加：
     ```js
     // Disable daily tracker cookie purging: under Playwright isolated profiles
     // with storageState, cookies are restored without storageAccessAPI
     // interaction permissions or idle.lastDailyNotification, causing legitimate
     // first-party sessions (e.g. Google) to be wiped after ~3 minutes of idle.
     // dFPI (cookieBehavior = 5) remains fully active for cross-site isolation.
     defaultPref("privacy.purge_trackers.enabled", false);
     ```
   - **次选（若上游维护者希望仅限定非持久化模式）**：在 Camoufox SDK 启动器（Node / Python `utils`）检测到非持久化启动时，默认注入 `privacy.purge_trackers.enabled: false`（用户显式传 `true` 时不覆盖）。
2. **对本仓库（`camoufox-profile-suite`）当下**：
   - 当前已在 [account-profile.mjs](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm/core/account-profile.mjs#L51-L63) 中通过 `mergeSessionKeepPrefs` 注入 `privacy.purge_trackers.enabled = false` 与 `privacy.bounceTrackingProtection.mode = 0`。
   - **建议补充一步**：检查 [client.js](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/fingerprint/src/camoufox/client.js#L1470-L1680)（所有 profile 启动的统一底层入口），目前它本身并未默认附带这两项 pref；若仓库里有脚本直接调 `client.js` 启动 profile 而未经过 `account-profile.mjs`，仍会踩雷。建议在 `client.js` 组装 `mergedFirefoxUserPrefs` 的默认底层也合并这两项（且允许上层显式覆盖）。

### 上游做法与已知实践

- **已核实的本地代码证据**：
  1. **Firefox / Mozilla 自身先例**：`omni.ja/modules/PurgeTrackerService.sys.mjs`（L300–332）明确引用 **Bug 1672394**，在用户每次关闭清理历史或站点权限时自动停用 `PurgeTrackerService`，其背后原则与本文完全一致——**没有跨会话持久化的交互权限，就不该运行追踪者清理器**。
  2. **Playwright 上游做法**：
     - 在 [coreBundle.js](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/node_modules/playwright-core/lib/coreBundle.js#L43349)（BiDi `firefoxPrefs.ts`）中，Playwright 直接把 `browser.contentblocking.features.standard` 设为 `"-tp,tpPrivate,cookieBehavior0,-cm,-fp"`，并关闭了 SafeBrowsing / 追踪保护。
     - 在 Juggler Firefox 补丁中，[camoufox.cfg](file:///Users/rich/Library/Caches/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg#L326-L331) 注释明确记载 Playwright 改了 `cookieBehavior = 4`（且 stock Playwright 不预打包 `moz-sbrs` 离线名单），因此原生 Playwright 不会像 Camoufox 这样命中离线的 `content-track-digest256` Google 名单。
- **未核实的点（诚实声明）**：
  - 因分析期间外网搜索返回 `503 Service Unavailable`，**未能在线检索** Camoufox GitHub 仓库或 Playwright GitHub 仓库中是否已有针对 `privacy.purge_trackers.enabled` 的公开 Issue 或 PR。此处不编造任何 Issue 编号。

---

## 五、同类隐患排查：临时 profile + 注入 Cookie + 无人操作还会踩哪些坑？

我们对本机 Camoufox `159.0-beta.43` 的 `omni.ja`、`browser/omni.ja`、`camoufox.cfg` 与 `XUL` 二进制做了全量扫描，梳理出所有依赖 `idle-daily`、后台定时器或会在运行/关闭阶段动站点数据的机制如下：

### 1. 高关注项：明确会清理站点数据/Cookie 的机制

| 机制 / 模块 | 相关 Pref 与 Camoufox 159 默认状态（已核实） | 在「临时 profile + 注入 Cookie + 无人操作」下是否会踩坑？ | 是否需要一起处理？ |
| :--- | :--- | :--- | :--- |
| **PurgeTrackerService**（本文根因） | `privacy.purge_trackers.enabled` = `true`（`omni.ja/greprefs.js:350`）<br>依赖 `idle-daily`（新目录约 180 秒触发） | **已实锤踩坑**：静置 ~3 分钟即整批清空 Google 等名单域名 Cookie 与站点数据 | **必须关闭**：`privacy.purge_trackers.enabled = false` |
| **BounceTrackingProtection (BTP)**（`ClearDataService.sys.mjs` / `ContentBlockingPrefs.sys.mjs` / `XUL`） | Pref：`privacy.bounceTrackingProtection.mode`<br>定时器：`bounceTrackingPurgeTimerPeriodSec`、`bounceTrackingGracePeriodSec`、`clientBounceDetectionTimerPeriodMS`<br>已核实：`ContentBlockingPrefs.sys.mjs:244-253` 与 `firefox.js:1056` 显示仅 ETP `strict`（含 `btp`）才切为 `MODE_ENABLED`；`-btp` 对应 `MODE_ENABLED_DRY_RUN`（仅记录不删除）。注：StaticPref 编译在 `XUL` 内，Standard 模式下不执行实际清理（`MODE_DISABLED` 或 `MODE_ENABLED_DRY_RUN`） | **Standard 模式下当前不会误删；但一旦启用 ETP `strict` 或上游未来在 Standard 灰度开启 `MODE_ENABLED`，就会中招**——因为 BTP 同样依赖用户激活记录（`bounceTrackingActivationLifetimeSec`），而临时 profile 每次启动都丢失激活记录，且 BTP 使用独立定时清理器（不依赖 `idle-daily`），在带 OAuth / SSO 重定向链路（如 Google/Apple 登录跳转）的无人值守场景下有潜在误杀风险 | **建议保留显式关闭**（防御性加固，零页面可观测副作用）：`privacy.bounceTrackingProtection.mode = 0`（`account-profile.mjs` 已加，建议保留） |
| **Sanitizer / `clearOnShutdown`**（`browser/omni.ja/modules/Sanitizer.sys.mjs`） | 子项默认：`privacy.clearOnShutdown.cookies = true`、`privacy.clearOnShutdown_v2.cookiesAndStorage = true`、`history = true`（`firefox.js:404-418`）；`camoufox.cfg:302` 仅设了 `privacy.clearOnShutdown.openWindows = true`<br>总开关：`privacy.sanitize.sanitizeOnShutdown`（StaticPref，stock Firefox 默认 `false`） | **默认安全**：只要总开关 `sanitizeOnShutdown` 为 `false` 就不会运行，且临时 profile 本身退出即销毁目录。**但注意**：如果未来改成持久化 `user_data_dir`，切勿开启 `sanitizeOnShutdown=true`，否则因上述子项默认都是 `true`，关闭窗口会直接清空持久化目录里的 Cookie | **无需额外改动**（保持默认 `false`；若要防御调用方/未来变更，可仅在持久化方案设计时做断言） |

### 2. 中低关注项：仅在配额/上限压力下触发的存储淘汰机制

| 机制 / 模块 | 相关 Pref 与默认状态（已核实） | 触发条件与无人操作场景评估 | 是否需要处理？ |
| :--- | :--- | :--- | :--- |
| **Cookie 数量上限 LRU 淘汰** | `network.cookie.maxNumber = 3000`、`network.cookie.maxPerHost = 180`（`omni.ja/greprefs.js:549-550`）；`network.cookie.purgeAge`（编译于 `XUL`） | 仅在总 Cookie 数超过 3000 或单 Host 超过 180 时按 LRU 淘汰最旧项；**不会**因无人操作静置而清空正常会话 | **不需要改动**（保持与 stock Firefox 一致） |
| **QuotaManager 临时存储清理 / 存储分区清理** | `dom.quotaManager.unaccessedForLongTimeThresholdSec`（`XUL`）；`camoufox.cfg:508-511` 刻意不写死 quota 以维持 `navigator.storage.estimate()` 真实性 | 仅清理 IndexedDB / Cache API / OPFS 等 Quota 管理的临时存储，**不碰 `cookies.sqlite` 里的 HTTP Cookie**；且仅在磁盘剩余空间紧张、总配额超限或长期未访问（远超单次会话时长）时触发，不会在开机 3 分钟静置后触发 | **不需要改动**（强改配额反而可能影响 `navigator.storage.estimate()` 指纹） |

### 3. 已全量盘点的其余 16 个 `idle-daily` 监听者（`omni.ja` + `browser/omni.ja`）

经解压 Camoufox 159 的全部 `omni.ja` 与 `browser/omni.ja` 检索，除 `PurgeTrackerService.sys.mjs` 外，其余所有注册了 `idle-daily` 的 JS 模块及其行为如下：

1. **历史 / 书签 / 表单维护（不碰 Cookie / localStorage）**：
   - `PlacesExpiration.sys.mjs`、`PlacesDBUtils.sys.mjs`、`PlacesFrecencyRecalculator.sys.mjs`：仅维护 `places.sqlite`（历史过期、frecency 重算、DB 维护），不涉及 Cookie 与 Web Storage。
   - `FormHistoryStartup.sys.mjs`：清理过期表单历史（且 `camoufox.cfg` 已关闭 `browser.formfill.enable`）。
   - `SessionStore.sys.mjs`：会话恢复状态维护，不删 Cookie。
2. **推送 / 异常名单 / DoH（不碰 Cookie / localStorage）**：
   - `PushService.sys.mjs`：仅执行 `_dropExpiredRegistrations()` 清理过期的 Web Push 注册，不碰站点 Cookie/Storage。
   - `UrlClassifierExceptionListService.sys.mjs`：仅在 `idle-daily` 上报 Glean 指标（Telemetry 在 `camoufox.cfg` 已禁用）。
   - `DoHConfig.sys.mjs`：在 `idle-daily` 监听区域/配置更新（不删站点数据；注：在代理隧道场景下，`camoufox.cfg` 已管理 DoH 相关网络配置，不属于站点数据清理风险）。
3. **Telemetry / FxA / UI / AI 窗口（不碰 Cookie / localStorage，且多数已在 `camoufox.cfg` 关闭）**：
   - `TelemetrySession.sys.mjs`、`TelemetrySend.sys.mjs`、`TelemetryScheduler.sys.mjs`、`BrowserUsageTelemetry.sys.mjs`
   - `AccountsGlue.sys.mjs`、`NewTabUtils.sys.mjs`、`ChatStore.sys.mjs`、`PageExtractorEvents.sys.mjs`

**盘点结论**：在当前 Camoufox 159 的全部 `idle-daily` 监听者与后台清理机制中，**会在「临时 profile + 注入 Cookie + 无人操作」下实际误删登录态的罪魁祸首只有 `PurgeTrackerService`**；唯一值得顺手做预防性锁死的是 **`BounceTrackingProtection`（`mode = 0`）**，以防未来切换到 ETP `strict` 或上游 Firefox 在 Standard 模式下将 BTP 从 dry-run 推进到强制清理。

---

## 六、总结与落地清单

1. **浏览器产品侧（Camoufox 上游）**：建议采用 **方案 (b)**——在 `camoufox.cfg` 中添加 `defaultPref("privacy.purge_trackers.enabled", false);`（并可同步考虑 `defaultPref("privacy.bounceTrackingProtection.mode", 0);` 作为防御项），同时**严格保留** `network.cookie.cookieBehavior = 5` 与离线 ETP 名单，确保零指纹倒退。
2. **业务工程侧（本仓库 `camoufox-profile-suite`）**：
   - 保留 [account-profile.mjs](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm/core/account-profile.mjs#L51-L63) 现有的 `SESSION_KEEP_PREFS`；
   - 建议将同一组默认 pref 下沉一份到 [client.js](file:///Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/fingerprint/src/camoufox/client.js) 的 isolated 启动默认配置（允许调用方显式覆写），确保整个套件下所有非持久化会话都不会再撞上 3 分钟定时清 Cookie 陷阱；
   - 如果未来将核心账号迁移为真正跨重启复用的持久化 `user_data_dir`（完整保留 `permissions.sqlite` 与 `prefs.js`），可从根本上消除「丢失交互权限」这一整类结构性偏差，但仍建议保持 `privacy.purge_trackers.enabled = false` 以避免长期只读会话被静态名单误伤。
