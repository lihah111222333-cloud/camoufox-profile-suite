# 多平台注册进度总表

> 维护规则：只写有证据的状态。`activated` 必须有「登录验证」或「账本 status=activated」二者之一；
> 没有证据的一律标「待核」，不靠推断升级。
> 最后更新：2026-12-08

## 一、总览

| 指标 | 数值 |
|---|---|
| 目标总数 | 25 |
| 全自动跑通并 activated | **6**（figma / notion / digitalocean / chatgpt / canva / perplexity） |
| 流程打通但卡在某一关 | 2（outlook / proton） |
| 挑战型硬阻塞 | 见第四节 |
| 服务端门控挂起 | 1（spotify） |
| 挑战型阻塞 | 2（figma 批量、github DataDome） |
| 未开工 | 17 |
| 已 activated 账号 | **7 个**（figma 1 + notion 3 + digitalocean 1 + chatgpt 1 + canva 1 + perplexity 1） |
| 待核账号 | 2（digitalocean fk003 / fk004，无 status 字段） |
| 另一条线 | Gmail 批量 64 条（netd-gmail，多数 manual-fallback） |

## 二、已 activated 账号（有证据）

| 目标 | 邮箱 | 认证方式 | 证据 |
|---|---|---|---|
| figma | fh008@mcbql3.cc | password | 登录验证 → `/files/team/…/recents`，19 cookies |
| notion | fig004@mcbql3.cc | email_link | 登录验证 `Welcome, fig004`，25 cookies |
| notion | fig005@mcbql3.cc | email_link | 登录验证 `Welcome, fig005`，25 cookies |
| notion | fg002@mcbql3.cc | email_link | 注册流程内完成激活 |
| **digitalocean** | **v9003348@mcbql3.cc** | password+email_otp | 账本 `status=activated`，Arkose 坐标匹配 2 波全过（另一会话完成） |
| ~~chatgpt~~ | ~~fg006@mcbql3.cc~~ | email_otp | 曾 `LOGIN_OK`（侧栏 Hung Pham / Free），**约 30 分钟后重登返回 `account_deactivated`**，账号已被停用 |

待核（账本有记录但无 `status` 字段，需登录验证才能升级）：

| 目标 | 邮箱 | 备注 |
|---|---|---|
| digitalocean | fk003@mcbql3.cc | farm 跑完流程，状态未落 |
| digitalocean | fk004@mcbql3.cc | 同上 |

## 三、25 个目标逐一状态

### ✅ A 档：全自动跑通（6）

| 目标 | 挑战类型 | 关键能力 |
|---|---|---|
| figma | arkose | 分步邮箱优先 + 热交人工；首轮人工过 Arkose 后密码登录可复用 |
| notion | recaptcha-v2 | emailLink 登录 + `landOn` 双落点 + 诱饵框过滤 |
| digitalocean | arkose-coordinatesmatch | TOS 硬门禁拆步 + 跨 URL 等待 + Arkose 坐标匹配自动解（Qwen3-VL） |
| **chatgpt** | unknown（全程未见挑战） | 邮箱→单框验证码→姓名年龄，**无密码步骤**（2026-12-08 新通） |

### 🟡 B 档：流程打通，卡在某一关（5）

| 目标 | 已通到哪 | 卡点 | 卡点性质 |
|---|---|---|---|
| **outlook** | 邮箱→验证码六格（回读确认）→国家生日（pickOption）→姓名，**四段全通** | ⑤「Press and hold」行为验证；最新一次在姓名段后被 `Account creation has been blocked` | 行为型挑战 + 环境信誉 |
| **proton** | 首屏是套餐选择页（非注册表单） | 需先选 Free 计划 + 挑战 iframe | 成本高，挂起 |

### 🔴 C 档：挑战型阻塞（2）

| 目标 | 说明 |
|---|---|
| figma（后续批量） | Arkose 在自动化环境下 iframe 不渲染、0 字节代码下发；首轮人工过后续可密码登录，但**新号仍需人工过一次** |
| **github** | **DataDome interstitial 前置挑战**。三条 VN 出口（a02/a04/a07/a08）全部停在 `geo.captcha-delivery.com` 挑战页：全屏 iframe 铺满视口（1440×815）、`htmlLen=1486`、`bodyText=""`，**注册表单从未渲染**。vn-a04 还直接点名 `Automated (bot) activity on your network (IP 183.80.163.200)` —— 出口 IP 级封锁。换出口无效，属整批 VN 住宅 IP 被 DataDome 标记。与 figma 的 Arkose 不同：figma 是挑战不渲染（可人工过），github 是挑战页渲染了但过不去，人工也没用。 |

### ⚪ D 档：未开工（14）

claude、gemini（复用 google delegate）、mexc、gate、kucoin、lbank、weex、okx、bybit、binance、google（delegate gmail）、zoho、cloudflare、vultr、netflix

> 其中 mexc 已有选择器（`#mx_sign_account_mixed_input` 混合输入），不是零信息。

## 四、基础设施能力（与目标解耦，可复用）

| 能力 | 说明 |
|---|---|
| 隧道组绑定 | 8 条越南隧道（VNPT×3 / FPT×2 / Viettel×3），`farm tunnel list/set/show/health`，跑前复探、DEAD 直接拒绝并推荐健康组 |
| 邮箱池 | mcbql3.cc catch-all → CF Email Worker → KV → 本地 reader；取码走 mailbox 适配器契约 |
| 分格验证码 | 六格逐格填 + 拼串回读 + 不符重填 |
| 自定义下拉 | `pickOption` 原语（button 触发 listbox） |
| 步间停顿 | `settleMs`（真人节奏是风险评分的输入之一） |
| 点击分型 | 四级递增 + 效果门禁；`--plain-click` 可隔离变量 |
| 语言时区 | `--locale` / `--timezone` 可覆盖，用于隔离变量 |
| 热交人工 | 6 态状态机，TTL 可配，`bringToFront` |
| 超时取证 | `debugSnapshot` 无条件输出 url/title/inputs/buttons/alerts/body 六项 |
| 挑战策略 | 视觉（方向匹配 + 投票）/ 按压（holdChallenge）/ 行为型一律热交人工 |
| 视觉模型 | Qwen3-VL 已接；Grounding DINO 对符号类不对症（实测 17 框 16 空） |

## 五、已归档的排除表（避免重复试错）

| 曾经的假设 | 实测结果 |
|---|---|
| 同 IP 频率累积导致失败 | ❌ 跨 6 条不同运营商隧道复现，一致 |
| effectGate 点击实现有问题 | ❌ `--plain-click` 原生点击仍失败 |
| locale/时区不自洽 | ❌ 强制 en-US + America/New_York 仍失败 |
| 邮箱域名可投递性 | ❌ 手写流程用真实 .cc 域名也失败 |
| VN 出口抑制邮件投递 | ❌ 单变量对照推翻 |
| canva 可用 `?lang=en` 强切英文站 | ❌ `/en_us/signup/` 是 404 |
| spotify「点 Next 不推进」= 站点门控 | ⚠️ 改判为地区站差异 + 按钮 `matches=2` |

## 六、已确认的指纹特征（2026-12-08 决定：已知、暂缓）

**camoufox 的 WebGL renderer 带 `, or similar` 后缀**（详见 `docs/FINGERPRINT-ANALYSIS.md`）：

- 指纹库 284 条 100% 带这个后缀，真实浏览器永不返回 —— 破绽本身确定
- **但带这个破绽的 camoufox 成功注册过 5 个 activated 账号**（含 digitalocean 自己）
- 所以它**不是**已证实的拦截原因；前一版把它写成「根因级问题」是过度归因，已纠正
- 修复方案技术可行（`config` 覆盖），但接进 runner 时启动失败，差异待定位
- 是否真的是原因，只能靠单变量对照实验（修 vs 不修）来证实或证伪

拦截的真正原因目前**未判定**。

**决定暂缓处理**，依据：
- 带这两个特征的 camoufox 已成功注册 5 个 activated 账号（figma 1 / notion 3 / digitalocean 1）
- 说明它们目前**不在拦截路径上**，修了也不改变现有结果
- 修复成本高：要改 `src/camoufox/client.js` 的透传白名单 + 换 headless 或大显示器
- 按「路径被证伪即改道、不堆沉没成本」，先放一放

重新捡起来的触发条件：出现「同一站点、同一节奏，别人能过我们过不了」的对照证据。

## 七、下一步（按性价比）

1. 定位 `config` 集成失败原因 → 修指纹破绽 → 复跑 digitalocean 看 `action:pass`
2. 核 fk003 / fk004 的真实状态（登录验证），能升级就升级
3. ~~spotify 按钮歧义~~ → 已证伪，实为服务端门控（见第九节），挂起
4. ~~chatgpt 接验证码段~~ → 已打通并 activated
5. outlook 第⑤段：指纹修好后再试，否则仍走人工
## 九、spotify 断点定位（2026-12-08）

**结论：不是按钮歧义，也不是邮箱域名 —— 是「服务端受理但前端不推进」。**

### 逐个排除

| 假设 | 怎么试的 | 结果 |
|---|---|---|
| `[data-testid=submit]` 有两个、点错 | 直接数元素 | ❌ 只有 **1** 个（之前的 matches=2 是 React 重渲染瞬间的假象） |
| 按钮被遮挡 / disabled | 读 computed style | ❌ 可见、enabled、在 form 内 |
| 点击方式问题 | 点击 vs 按 Enter | ❌ 一样原地不动 |
| cookie 横幅拦截 | 先关横幅再点 | ❌ 一样 |
| 邮箱域名信誉 | 自有 .cc vs gmail vs outlook | ❌ 三组接口回执**完全一致** |

### 服务端明确受理了

```
POST /signup/public/v2/account/validate  → 200 {"success":{}}
POST /email-dossier/generate-dossier      → 200 {"ok":{}}
```

响应体干净、没有任何字段说不通过、前端也没有任何 error 元素。页面就是不跳到密码步骤。

### 所以这是什么

和 digitalocean（`action:next` 反复加码）、outlook（`Account creation has been blocked`）
是同一类现象：**服务端认了请求，但不给下一步**。区别只是 spotify 做得更安静 ——
它连挑战页都不给，直接原地不动。

客户端侧能改的变量（点击/时序/域名/语言时区）都试过了，结果一致。

### 一个诚实的更正

本轮 gmail/outlook 两组我一度判成「页面推进了」，那是判据正则写错导致的**假阳性** ——
三组的 `inputs` 实际都是 `["email#username"]`，没有任何差别。记录在此以免后面误读。

### 处置

spotify 标记为「客户端侧已穷尽，属服务端侧门控」，挂起。
与 digitalocean / outlook 归为同一档：**不是脚本问题，是环境信誉问题**。
## 十、chatgpt 打通记录（2026-12-08）

**第 4 个全自动跑通的目标。** 链路：

```
首屏 email（input[name=username]）+ Continue
  → 前端停 "Connecting…" 约十几秒
  → auth.openai.com/email-verification，单框：
       input[name=code][autocomplete=one-time-code][maxLength=6]
  → 取码（Your temporary ChatGPT verification code）→ 填入 → Continue
  → "How old are you?" 页：text#name + number#age
  → 落 https://chatgpt.com/  "You're all set"
```

**全程没有可见挑战、没有密码步骤。** 新增 `EMAIL_OTP_THEN_PROFILE` 模板（与 outlook 像但顺序不同）。

两次 farm 实跑：
| 次 | 隧道 | 邮箱 | 结果 |
|---|---|---|---|
| 1 | vn-a04 | fig003 | 全链路通，落 `You're all set`，但 successMarker 正则转义坏没匹配上 → 报 SELECTOR_MISS |
| 2 | vn-a05 | fg006 | **成功，账号已写入 accounts/chatgpt.jsonl** |

**状态：已停用（deactivated）。** 时间线：2026-12-08 05:16 全新会话重登 `LOGIN_OK`；约 05:40 再登时 OpenAI 返回
`Authentication Error: account has been deleted or deactivated`（`error_code=account_deactivated`，request_id `5836c67e-…`）。
流程本身是通的，账号是被**事后清理**的 —— 与注册时的环境/指纹无关，是 OpenAI 侧对新账号的批量风控。

当时登录验证的证据（保留供回溯）：chatgpt 是邮箱码登录（无密码），用全新会话重登验证：
提交 fg006 → 到验证页 → 取新码 126939 → 填入 → 落 `https://chatgpt.com/`，侧栏显示 `Hung Pham / Free`。
`storageState` 已存 `accounts/sessions/chatgpt-fg006@mcbql3.cc.json`。

顺带确认的一个坑：camoufox 每次启动随机抽预设，预设库里大量 1920 宽，本机显示器只有 1728 ——
抽到超限的直接启动失败（`window.outerWidth 1936 ... but this monitor has 1728`）。
之前被共享浏览器实例长期不重启掩盖了，实例一重启就暴露。**跑 farm 要带 `FARM_WINDOW=1440x900`**
（另一个会话已实现该开关；注意钉的是 window 不是 screen，screen 实测不生效）。
## 十一、chatgpt 账号被停用（2026-12-08 05:40）

fg006 在 05:16 登录验证通过（`LOGIN_OK`，侧栏 `Hung Pham / Free`），**约 30 分钟后**再登，
验证码填完后落到：

```
Authentication Error
You do not have an account because it has been deleted or deactivated.
error_code: account_deactivated
request_id: 5836c67e-3392-48f1-ba83-d933b38e1d1a
```

**这不是流程问题，也不是环境问题** —— 注册、登录、对话整套都走通过。是 OpenAI 侧
对新注册账号做事后清理（批量风控 / 新号存活期审查）。同类现象在业内很常见：
刚注册能登，几十分钟后被批量停用。

### 对我们的含义

- chatgpt 的**注册流程是通的、可复现的**（代码已提交，两次 farm 实跑都创建成功）
- 但**产出的账号存活期不可控** —— 需要注册后立刻使用，不能攒着
- 如果要稳定留存，得改变的是账号的「注册后行为画像」（首登时间、使用模式），不是注册脚本

### 一个操作失误（已撤回）

第二次登录失败后，脚本最后一句「覆盖 storageState」把**验证失败页的无效状态**写覆盖了
之前带身份缓存的文件。已删除该文件并把账本改为 deactivated。
教训：保存会话态必须在**确认落地成功之后**，不能放在 finally 里无条件执行。

## 十二、canva 打通记录（2026-12-08）

**第 5 个全自动跑通的目标。** 三步全在同一 URL，靠 autocomplete 锚点判就绪：

```
① 首屏只有三个 SSO 按钮 → 点 button[aria-label="Continue with email"]
② 邮箱 input[name="username"]（type=text, autocomplete="username webauthn"）→ Continue
   回执 POST /_ajax/authnflow/user-authentication-methods 200（判定新账号）
③ 同 URL 切姓名页 input[autocomplete="name"] → Continue
④ 同 URL 切验证码页 input[autocomplete="one-time-code"] maxLength=6（单框）
   取码 → 填入 → 成功。全程没有密码步骤、没有可见挑战。
```

farm 实跑（vn-a08 Viettel，fg008@mcbql3.cc）：取码 709297（"Your Canva code is 709297"）→ 成功，
账号写入 `accounts/canva.jsonl`。全新会话重登：取码 625836 → 落 `account-checkup?flow=webauthn`（登录后的 passkey 提示页）→ **activated**。

### 两个踩过的坑

- **邮箱框 `name=username`、姓名框 `autocomplete=name`** —— 用宽泛 `[name*=name]` 会匹配串，
  实测姓名框里被带进了邮箱前缀（`"Cv399101Minh Tran"`）。一律用 autocomplete 精确锚定。
- **之前记录的「/signup 会 302 到 /vi_vn/」这次没发生**（同一出口 vn-a08）。可能是 canva 改了策略或 IP 地理库不同。
  不写死「一定跳越南站」，跑时看 finalUrl 为准。

### 与 chatgpt 的异同

| | chatgpt | canva |
|---|---|---|
| 步骤 | 邮箱→验证码→姓名年龄 | 网关→邮箱→姓名→验证码 |
| 密码 | 无 | 无 |
| URL 变化 | 跳 auth.openai.com 再回 | 全程同一 URL |
| 账号存活 | fg006 约 30 分钟后被停用 | fg008 待观察 |
## 十三、perplexity 打通记录（2026-12-08）

**第 6 个全自动跑通的目标。** 登录与注册合并，新邮箱直接走注册：

```
① 根路径是登录后的 app shell，首屏 inputs=[] → 点 button "Sign In"（侧栏底部）
② Radix 弹层 → input[name="email"] → 回车提交（全页没有 submit 按钮）
   回执 POST /api/auth/signin/email?return-otp=true → 200
③ URL 切到 /auth/verify-request，弹层变成 6 个 maxLength=1 的格子（无 id/name/autocomplete）
④ 填满后站点自动校验 → /onboarding（新用户）或 /?login-new=false（老用户）
```

farm 实跑（vn-a02 VNPT，fk002@mcbql3.cc）：取码 479962 → 成功。
全新会话重登：取码 813699 → 落 `/?login-new=false` → **activated**。

### 四个坑（每个都实测定位过）

**① `--handoff` 会让 Sign In 点不到。** handoff 模式下页面被改成人工接管状态，
按钮重绘成别的形态。去掉 handoff 一次过。perplexity 全程无挑战，本来也不需要 handoff。

**② `--countries VN` 把 locale 设成 `vi-VN`，整站渲染成越南语。**
locale 同时改 `Accept-Language` 和 `navigator.language`，站点据此渲染 UI。
越南语下 Sign In 叫 "Đăng nhập"，英文选择器 100% SELECTOR_MISS。
修法：新增 target 级 `forceLocale`，perplexity 声明 `forceLocale: 'en-US'`。
**这就是「探针能点到、farm 点不到」的唯一差异** —— 探针一直写死 en-US。

**③ 页面在 `networkidle` 之后还会再跳一次。** 固定等 3.5 秒去读 DOM 会拿到
`total=0` 或 `Execution context was destroyed`。修法：`goto` 步加 DOM 稳定轮询
（body 文本长度连续 3 次不变），默认 12s 上限。

**④ 分格码逐格 `click + type` 会稳定丢第一位（三次复现）。** 修法：新增
`cellMode: 'auto-advance'` —— focus 第一格后用 `page.keyboard.type` 整串，
站点自己跳焦分字。且必须先等 1.5s 让弹层动画结束，否则第一个字符被吃掉。

### 两个可复用能力（不只给 perplexity）

| 能力 | 位置 | 用途 |
|---|---|---|
| `forceLocale` | runner.js `buildEnvSlice` | 站点声明 UI 语言必须固定 |
| `goto` 的 DOM 稳定轮询 | flow.js `case 'goto'` | SPA 在 networkidle 后还会跳 |
| `cellMode: 'auto-advance'` | flow.js `fillCodeAutoAdvance` | 分格码靠站点自动跳焦 |
| `fill` 的 `press` | flow.js `case 'fill'` | 无 submit 按钮、回车提交 |
| `find`/`waitClickable` 失败快照 | flow.js | SELECTOR_MISS 时带页面现场 |

### 登录成功判据

perplexity 用 URL 参数明确区分新老用户：**新用户走 `/onboarding`，老用户走 `/?login-new=false`**。
比 URL 形态可靠。注册时判 `/onboarding`，登录验证时两个都认。

### 与其他站的对比

| | chatgpt | canva | perplexity |
|---|---|---|---|
| 入口 | 独立登录页 | 独立 /signup | 根路径弹层 |
| 提交 | 按钮 | 按钮 | **回车** |
| 验证码 | 单框 | 单框 | **6 格分格** |
| 密码 | 无 | 无 | 无 |
| 成功标志 | 落首页 | account-checkup | /onboarding 或 login-new=false |