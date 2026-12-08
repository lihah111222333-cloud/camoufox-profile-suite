# Google 账号注册 + 2FA 自动化选择器/步骤调研报告

> 调研时间：2026-12-05（依据 2024–2026 公开资料，未做任何真实注册/登录操作）
> 目标：替换 `scripts/netd-batch-gmail.mjs` 中「尽力而为」的选择器，给出可直接落地的 Playwright 选择器 + 等待条件。

---

## 0. 结论速览（TL;DR）

1. **入口 URL**：`accounts.google.com/signup` 会 302/JS 跳到 `accounts.google.com/signup/v2/webcreateaccount?flowName=GlifWebSignIn&flowEntry=SignUp`（SPA，单页多步）。脚本现有的 gotoSignup 无需改，但等待条件应按「步骤可见元素」而不是 `waitForTimeout` 固定值。
2. **核心字段选择器基本未变**（`firstName` / `lastName` / `Username` / `Passwd` / `PasswdAgain` / `#month` / `#day` / `#year` / `#gender` / `#phoneNumberId` / `name="code"`），仍是 2024–2025 自动化社区反复验证过的高置信选择器。Google 常改的是「按钮文案、步骤顺序、是否出现某一步」，不是这些 name/id。
3. **手机号不是恒定强制**：它是「风控驱动的可选/强制」步骤。低风险环境（干净住宅/蜂窝 IP、干净浏览器、无自动化指纹）可能完全不出现手机号步骤，或出现带 **Skip** 的可选步骤；高风险环境会强制「Verify it's you」短信验证码。
4. **重大风险（2025 中后期）**：Google 正在把「接收短信验证码」改成「由手机**发出**短信 / 扫二维码回传」的验证方式，这会**击穿**脚本当前「等 netd-edge 收码」的模式（见 §3、§5）。
5. **2FA 默认推 passkey/Google Prompt**，Authenticator app 藏在「Show more options」里；secret 是点「Can't scan it?」后展开的 base32 文本，格式为 **4 位一组、空格分隔、32（或 26/16）个字符**。脚本现有正则 `([A-Z2-7]{4}(?:\s?[A-Z2-7]{4}){7})` 只匹配 8 组共 32 位，**会漏掉 26/16 位的 secret**（见 §4）。

---

## 1. 注册页各步骤真实/稳定选择器清单

优先级：`getByRole / getByLabel`（可访问性）→ `name / id` → 结构选择器。每字段给多备选。

### 1.1 姓名（Step: Enter your name）

| 优先级 | 选择器（CSS） | Playwright 写法 | 置信度 |
|---|---|---|---|
| 1 | `input[name="firstName"]` | `page.locator('input[name="firstName"]')` | 高 |
| 2 | `input[name="lastName"]`（可空） | `page.locator('input[name="lastName"]')` | 高 |
| 3 | `input#firstName` / `input#lastName` | 同 | 中 |
| 4 | `input[autocomplete="given-name"]` / `input[autocomplete="family-name"]` | 同 | 中（部分版本） |

- 注意：`lastName` 在部分语言/地区标记为可选（"Last name (optional)"），但字段仍渲染。
- 「Next」按钮：`getByRole('button', { name: /Next|下一步/ })` 优先；兜底 `//button[.//span[contains(text(),'Next') or contains(text(),'下一步')]]`。

### 1.2 生日/性别（Step: Basic info）

| 字段 | 选择器（CSS） | 置信度 | 说明 |
|---|---|---|---|
| 月 | `#month` 或 `select[aria-label="Month"]` | 高 | `<select>`，用 `selectOption({ value })` 或 `selectOption({ label })` |
| 日 | `#day` 或 `input[name="day"]` | 高 | 文本输入 |
| 年 | `#year` 或 `input[name="year"]` | 高 | 文本输入 |
| 性别 | `#gender` 或 `select[aria-label="Gender"]` | 高 | `<select>`；**值随语言/地区变化，勿硬编码 value** |

- 性别注意：脚本里 `gender: '1'/'2'`（1=女 2=男）不可靠。建议 `selectOption({ label: /Female|Male|Rather not say|女|男|不愿透露/ })`，或直接 `selectOption({ index })` 兜底（脚本已做 index 兜底，方向正确）。

### 1.3 用户名（Step: How you'll sign in）

| 优先级 | 选择器 | 置信度 |
|---|---|---|
| 1 | `input[name="Username"]` | 高 |
| 2 | `input[name="username"]` | 中（小写变体） |

- 若出现「Create your own Gmail address / 创建自己的 Gmail 地址」单选项：`page.getByText(/Create your own Gmail address|创建自己的 Gmail 地址/)` 先点，再填 `input[name="Username"]`。
- 用户名被占用会原地报错，需轮询错误提示并换名重试。

### 1.4 密码（Step: Create a strong password）

| 字段 | 选择器 | 置信度 |
|---|---|---|
| 密码 | `input[name="Passwd"]` | 高 |
| 确认 | `input[name="PasswdAgain"]` | 高 |
| 兜底 | `input[name="ConfirmPasswd"]` / `input[name="confirmPassword"]` / `input[type="password"]` | 中 |

### 1.5 手机号（Step: Verify it's you / Add a phone number）—— 详见 §2

| 字段 | 选择器 | 置信度 |
|---|---|---|
| 手机号输入 | `#phoneNumberId` | 高（社区长期使用） |
| 手机号输入 | `input[type="tel"]` | 高（最稳） |
| 手机号输入 | `input[name="phoneNumber"]` | 中 |
| 验证码输入 | `input[name="code"]` | 高 |
| 验证码输入 | `#code` / `input[type="tel"]` / `input[autocomplete="one-time-code"]` | 中–高 |
| 发送按钮 | `getByRole('button', { name: /Send|发送|Next|下一步/ })` | 高 |

### 1.6 后续可跳过步骤

- 恢复邮箱（Recovery email）：`getByRole('button', { name: /Skip|Not now|跳过|稍后/ })`。
- 「Add your phone number」（再次问是否绑定手机）：`Yes, I'm in` / `Skip`。
- 同意条款：`getByRole('button', { name: /I agree|Agree|同意|Create account|创建账号/ })`（**可能需要先滚动到底部**才可点）。
- 完成判定：URL 命中 `myaccount.google.com` 或 `/signup/v2/success`。

---

## 2. 手机号验证：是否强制 + 地区差异 + 输入框定位

### 2.1 是否强制

**不是恒定强制，是风险驱动的动态决定**（来源：Google 官方帮助「sometimes phone verification is required」+ 多篇实践帖）：

- **最理想**：低风险环境，整个注册流程**不出现**手机号步骤（直接到恢复邮箱/条款）。
- **常见**：出现「Add your phone number」步骤，但**带 Skip / 跳过**，可不填（脚本当前 `fillPhone` 在 `waitForAny` 12s 内没等到手机号输入框就直接返回 `false`，思路正确；但它不主动找 Skip，建议补上）。
- **强制**：出现「Verify it's you / 验证您的身份」且**无 Skip**，此时必须填号收码，否则注册失败。

判断点：同一页面上是否存在 `getByRole('button', { name: /Skip|跳过/ })`；存在则点 Skip 跳过，不存在才走填号→Send→收码→Verify。

### 2.2 地区差异（VN / ID / PH 等东南亚）

- 公开资料（virtphone 指南，2026-07 更新）明确：**越南、印尼**在虚拟号目录里「覆盖最广」（最多运营商可选），但**覆盖广 ≠ 必然跳过**；Google「有时根本不问手机号」。
- 东南亚真实 SIM（脚本用的 netd-edge 蜂窝出口 + 真实 SIM）是**最能压风控**的组合：蜂窝住宅 IP + 真实可收短信 SIM，比数据中心 IP + 虚拟号更接近真人。这一点对跳过手机号步骤有利，但**不保证**。
- 关键变量是**风控判定**，不是国家白名单。同一国家下：新设备 + 干净指纹 + 蜂窝 IP 更容易跳过；被标记的设备/号段/IP 会被强制，甚至报「该号码无法用于验证 / 验证次数过多」。

### 2.3 短信验证码输入框确切定位

```
page.locator('input[name="code"]').first()          // 高置信，Google 长期用 name="code"
page.locator('#code').first()                         // 中
page.locator('input[autocomplete="one-time-code"]').first()  // 中–高（新版）
page.locator('input[type="tel"]').first()             // 兜底
```

### 2.4 ⚠️ 破坏性变化（务必写进风险结论）

2025 年中起，Google 对部分注册/登录的短信验证从「**接收**验证码」改为「**由手机发出**短信」或「**扫二维码**由运营商代发」来验证设备（来源：Privacy Guides 讨论帖、大佬说《Gmail 验证方式已更新》）。

对脚本影响：`waitForCode()` 假设「Google 发验证码 → netd-edge 轮询收码」，若撞上「需要 SIM 主动发短信 / 扫码」的变体，则**收不到码**，会卡在 `sms-code-timeout`。建议：检测到「发短信/扫码」页面文案时直接判为 `manual-fallback`，不要空等 150s。

---

## 3. 两步验证（2FA）开启：passkey 优先 → Authenticator app → TOTP secret

### 3.1 现状：默认推 passkey / Google Prompt

- 2024-05 起 Google 允许「先加第二重验证方式（Authenticator / 安全密钥）再开 2SV」，并逐步把 **passkey 设为默认登录方式**；官方多次建议弃用短信改用 Authenticator（来源：Android Authority 2024-05、Google Workspace Updates 2024-05、shiftdelete 2025）。
- 因此在开启 2SV 的第一步，页面默认呈现的是 **Google Prompt（此设备）/ passkey / 手机号**，**Authenticator app 藏在「Show more options / 更多选项」里**。

### 3.2 走到 TOTP secret 的完整路径（文字定位）

```
1. goto https://myaccount.google.com/signinoptions/two-step-verification
2. 若要求重输密码：input[type="password"] → 填 → Next
3. getByRole('button', { name: /Get started|开始使用|开启/ })      // 开启 2SV 入口
4. getByText(/Show more options|更多选项|选择其他方式/)            // 展开
5. getByText(/Authenticator app|身份验证器/)                       // 选方式
6. getByRole('button', { name: /Set up authenticator|设置验证器|Next|下一步/ })
7. 出现二维码 + 下方 getByText(/Can't scan it?|Can't scan the QR code|无法扫描|显示密钥|Use a secret key/)
8. 点击第 7 步 → 展开明文 secret
```

### 3.3 secret 展示形态（关键，脚本这里有个 bug）

- 点「Can't scan it?」后，页面上会出现一段 **base32 密钥文本**，常见形态：
  - **4 位一组、空格分隔**，例如 Gallaudet 官方文档截图示例：`cswz ts3t qaac r5h2 5ybp wvjh zo2v`（**28 位 = 7 组**）。
  - 也常见 **32 位 = 8 组**，或较老的 **16/26 位**。
  - Google 的 secret **长度不是固定 32**（16/26/32 都可能），组内 4 位、组间空格。
- 脚本 `readTotpSecretFromPage` 的正则：
  - `([A-Z2-7]{4}(?:\s?[A-Z2-7]{4}){7})` → 只匹配 **恰好 8 组共 32 位**；
  - `([A-Z2-7]{32})` → 只匹配**无空格连续 32 位**。
  - **两者都会漏掉 28 位（如上述示例）和 26/16 位**。建议改为更宽的正则（见 §6 清单），或直接抓「secret 所在容器的文本」再 `replace(/\s/g,'')` 后校验 base32 长度 ∈ {16,26,32}。

### 3.4 确认验证码输入框定位

- 回填 6 位 TOTP 的输入框（设置 Authenticator 的最后一步）：
  - `input[autocomplete="one-time-code"]`（**最稳，新版标准**）
  - `input[type="tel"]`（Google 常用）
  - `#totpPin` / `input[name="totp"]`（旧版 / 登录态 TOTP 流程，中置信）
- 按钮：`getByRole('button', { name: /Verify|Next|验证|下一步/ })`。
- 成功判定：URL 仍含 `two-step-verification` 且页面出现 `2-Step Verification is on / 两步验证已开启` 文本（脚本现有判定方向正确）。

---

## 4. 反自动化 / 风控（调研结论，写进报告即可）

### 4.1 常见拦截形态

1. **CAPTCHA / reCAPTCHA v2/v3**：高风控时在填表或点 Next 时弹出人机验证。
2. **「This device can't be verified / 这台设备无法验证」**：设备/浏览器指纹被判为异常。
3. **「Sorry, we could not create your Google Account」→ `/signup/error/1`**：注册最后一步被账号风控拦截（GitHub t3code issue #20867 实测：同 IP、Playwright 驱动，创建必失败）。
4. **「该电话号码无法用于验证 / 验证次数过多」**：号码/号段被标记。
5. **验证码方式切换**：被要求「发短信/扫码」而非「收短信」。

### 4.2 降低风控（脚本已部分做到，建议补齐）

| 已做到 | 建议补齐 |
|---|---|
| `--disable-blink-features=AutomationControlled` | 关闭/伪造 `navigator.webdriver`（已 addInitScript，OK） |
| 真实蜂窝出口 IP（netd-edge） | 加 `headless: 'new'`（新版 headless 更接近真浏览器）或优先 `--headful` |
| locale/timezone 与国家一致 | UA 版本与真实 Chrome 对齐（脚本写死 Chrome/131，注意随真实 Chrome 更新） |
| 每账号独立出口 IP | **降低并发**（注册 ≤1–2 并发，脚本已默认 1，正确） |
| 真实 SIM 收码 | 首次进入后**加点随机人工延迟**（当前 `waitForTimeout` 固定 1500–2500ms，可加 200–800ms 抖动） |
| — | **复用同一 profile 前先清理 storage state**（避免同浏览器残留多账号痕迹） |
| — | 出现 CAPTCHA/错误页时**立即判 manual-fallback**，不要重试点击（多点一次 Next 会累积风控） |

> 核心结论：风控的第一变量是 **IP 质量 + 浏览器指纹 + 行为节奏**。脚本的「蜂窝住宅 IP + 真实 SIM」是正确方向；反自动化代码（webdriver 遮蔽、disable AutomationControlled、locale/timezone 对齐）能降低指纹暴露，但**无法对抗 IP/设备已被标记的情况**。

---

## 5. 推荐最终清单（步骤 → Playwright 选择器 → 等待条件）

> 可直接替换脚本里 `fillName` / `fillBirthdayGender` / `fillUsername` / `fillPassword` / `fillPhone` / `fillCode` / `finishSignup` / `bindTwoFactor` 的对应选择器。

### 5.1 注册流程

| # | 步骤 | 首选选择器（Playwright） | 备选 | 等待条件 |
|---|---|---|---|---|
| 1 | 打开注册 | `page.goto('https://accounts.google.com/signup')` | — | `waitForURL(/webcreateaccount/)` 或 `input[name="firstName"]` 可见 |
| 2 | 名/姓 | `page.locator('input[name="firstName"]')` | `#firstName`、`[autocomplete="given-name"]` | `waitFor({state:'visible'})` |
| 3 | 姓（可空） | `page.locator('input[name="lastName"]')` | `#lastName` | 同上 |
| 4 | Next | `getByRole('button',{name:/Next|下一步/})` | `//button[.//span[contains(.,'Next')]]` | click 后等待下一字段出现 |
| 5 | 月 | `#month` 或 `select[aria-label="Month"]` | `page.locator('#month')` | 可见 → `selectOption({label})` |
| 6 | 日/年 | `#day`、`#year` | `input[name="day"]`、`input[name="year"]` | 可见 → fill |
| 7 | 性别 | `#gender` 或 `select[aria-label="Gender"]` | `page.locator('#gender')` | `selectOption({label:/Female|Male|Rather not say/})`，失败退 `selectOption({index})` |
| 8 | Next | 同 #4 | — | — |
| 9 | 用户名 | `input[name="Username"]` | `input[name="username"]` | 可见 → fill；若报占用换名重试 |
| 10 | Next | 同 #4 | — | — |
| 11 | 密码/确认 | `input[name="Passwd"]` + `input[name="PasswdAgain"]` | `input[name="ConfirmPasswd"]`、`input[type="password"]` | 可见 → fill |
| 12 | Next | 同 #4 | — | — |
| 13 | 手机号 | 见下方「手机号分支」 | — | — |
| 14 | 恢复邮箱/再次加号/条款 | `getByRole('button',{name:/Skip|Not now|跳过|稍后/})` | `Yes, I'm in`、`I agree|Agree|同意|Create account` | 每步循环点 Skip，直到 URL 命中 `/signup/v2/success` 或 `myaccount.google.com` |

**手机号分支（关键逻辑）：**

```
// 1) 优先尝试 Skip（可选步骤）
const skip = page.getByRole('button', { name: /Skip|跳过/ });
if (await skip.count()) { await skip.first().click(); return /* 无码 */ }

// 2) 无 Skip → 必填手机号
await page.locator('#phoneNumberId, input[type="tel"]').first().fill(phone);
await page.getByRole('button', { name: /Send|发送|Next|下一步/ }).first().click();

// 3) 等验证码输入框（不再用固定 waitForTimeout）
await page.locator('input[name="code"], #code, input[autocomplete="one-time-code"]').first()
  .waitFor({ state: 'visible', timeout: 15000 });

// 4) 回填 + 验证
await page.locator('input[name="code"], #code, input[autocomplete="one-time-code"]').first().fill(code);
await page.getByRole('button', { name: /Verify|验证|Next|下一步/ }).first().click();
```

> 建议：`waitForAny` 由轮询改为 Playwright 原生 `locator.waitFor()` / `Promise.race`，避免 500ms 轮询 + 固定 sleep 的时序脆弱性。

### 5.2 2FA 绑定流程

```
await page.goto('https://myaccount.google.com/signinoptions/two-step-verification');

// 重输密码（若出现）
const pwd = page.locator('input[type="password"], input[name="Passwd"], input[name="password"]');
if (await pwd.count()) { await pwd.first().fill(password); await page.getByRole('button',{name:/Next|下一步/}).click(); }

await page.getByRole('button', { name: /Get started|开始使用|开启/ }).first().click();
await page.getByText(/Show more options|更多选项|选择其他方式/).first().click();
await page.getByText(/Authenticator app|身份验证器/).first().click();
await page.getByRole('button', { name: /Set up authenticator|设置验证器|Next|下一步/ }).first().click();

// 展开明文 secret
await page.getByText(/Can't scan it\?|Can't scan the QR code|无法扫描|显示密钥|Use a secret key/).first().click();

// 读 secret：整页文本提取（宽松正则，兼容 16/26/32 位、空格分组）
const body = await page.evaluate(() => document.body.innerText);
const m = body.match(/\b([A-Za-z2-7]{4}(?:\s*[A-Za-z2-7]{4}){3,7})\b/);   // 4–8 组 × 4 位
const secret = m ? m[1].replace(/\s+/g,'').toUpperCase() : null;
// 校验长度 ∈ {16,26,32}，否则判 manual-fallback

// 回填 TOTP
const codeInput = page.locator('input[autocomplete="one-time-code"], input[type="tel"], #totpPin, input[name="totp"]').first();
await codeInput.waitFor({ state: 'visible', timeout: 15000 });
await codeInput.fill(totp);
await page.getByRole('button', { name: /Verify|验证|Next|下一步/ }).first().click();

// 成功判定
const on = await page.getByText(/2-Step Verification is on|两步验证已开启/).count();
```

---

## 6. 引用来源

- Google 官方帮助《Create a Google Account》：https://support.google.com/accounts/answer/27441
- Google 官方帮助《Turn on 2-Step Verification》：https://support.google.com/accounts/answer/185839
- Google Workspace Updates（2024-05-06，先加第二验证方式再开 2SV）：https://workspaceupdates.googleblog.com/2024/05/a-simplified-experience-for-workspace-users-to-add-2-step-verification-methods.html
- Android Authority《Google gives you more control with updated 2FA setup process》（2024-05-06）：https://www.androidauthority.com/google-2fa-update-3440298/
- 技术栈《自动化实现 web 端 Google SignUp——selenium》（2025-05，含 name/id 选择器与手机号/code 定位）：https://jishuzhan.net/article/1919261059907702786
- 腾讯云开发者社区《2024年7月最新界面：电脑注册Google账号》（2024-07）：https://cloud.tencent.com.cn/developer/article/2434960
- virtphone《How to create a Google account on a virtual number》（2026-07，VN/ID 覆盖最广、Google 有时不问手机号）：http://virtphone.net/en/guides/google/
- Privacy Guides 论坛《Google account registration now requires sending an SMS…》（2025 收→发短信变化）：https://discuss.privacyguides.net/t/google-account-registration-now-requires-sending-an-sms-via-phone-instead-of-receiving-an-sms/36082
- 大佬说《Gmail 注册——现在有效的方法全面分析》（2025 中后期二维码/短信验证方式更新）：https://www.locdd.com/t/topic/9119
- Gallaudet 官方文档《Google Authenticator Requirements》（secret 形态示例 `cswz ts3t …`）：https://gallaudet.edu/wp-content/uploads/gcloud/gal-media/Documents/Gallaudet-Technology-Services/cybersecurity/google/google-2-step_verification_authenticator_setup_logo.pdf
- ScreenCloud 帮助《How to obtain your secret key credentials from Google》（Can't scan the QR code → 复制 key → Verify）：https://help.screencloud.com/en/articles/10124048
- pingdotgg/t3code issue #20867（Playwright 驱动注册必报「could not create your Google Account」）：https://github.com/pingdotgg/t3code/issues/20867
