# farm/ —— 批量注册脚本工作区

只收**能用网页完成注册**的目标。需要手机客户端才能注册的平台（WhatsApp / Telegram / Line / 银行 / 出行 / 游戏客户端）不在本目录范围内。

## 目录结构

```
farm/
├── bin/
│   ├── farm.mjs            CLI 入口（list / plan / validate / check-proxies / pool-status / pool-import / pool-seed / run）
│   └── probe.mjs           逐站探测注册页真实 URL、DOM 表单控件与 CF 挑战
├── core/
│   ├── registry.js         目标注册表（25 个目标，实测选择器 + emailOtp/sms flow）
│   ├── flow.js             声明式流程执行器 + 失败分类
│   ├── runner.js           队列 / 并发 / 节流 / 代理故障切换 / 两阶段邮箱池编排 / 落库
│   ├── email-pool.js       Stage 1 邮箱池落盘与 Stage 2 借号去重分配器
│   ├── proxy-pool.js       出口代理健康探活、轮换与掉线冷却摘除
│   ├── mailbox.js          收码适配器（账号 IMAP / 同浏览器 Webmail / HTTP / 本地目录）
│   ├── sms.js              SMS 验证码适配器（netd-edge / sms-verification）
│   ├── captcha.js          验证码适配器（OMO Captcha / 自定义求解回调）
│   ├── identity.js         身份物料（姓名/生日/密码/邮箱 localpart）
│   ├── env-matrix.js       国家 → 时区/语言/OS/区号 自洽矩阵
│   └── ledger.js           追加式 JSONL 账本 + resume
├── state/                  运行产物（ledger.jsonl，已 gitignore）
└── docs/                   运营手册（待补）
```

## 设计约定

1. **数据与流程分离**：`registry.js` 只有事实（入口、验证码类型、手机介入点、节流预算、选择器、flow 步骤），执行逻辑全在 `flow.js`。
2. **flow 是声明式步骤数组**，不写死代码。加一个新平台 = 在 registry 加一段数据，不改执行器。
3. **手机介入点分级**（`phoneStage`）：
   - `none` 全程不需要手机
   - `withdrawal` 只有出金才要
   - `kyc` 提额/KYC 才要
   - `signup` 注册入口就强制手机 → **本目录不收**
4. **节流是硬预算**：`limits.minIntervalMs / perEnvPerDay / perIpPerDay` 由 runner 强制执行，不在适配器里绕过。
5. **一单一个环境**：每单生成独立 profileId，环境（国家/时区/语言/OS）与身份由同一 profileId 确定性派生，保证可复现。

## 用法

```bash
# 列出全部目标
node farm/bin/farm.mjs list
node farm/bin/farm.mjs list --sku exchange

# 只看计划，不启动浏览器
node farm/bin/farm.mjs plan --targets mexc,chatgpt --count 2 --countries US,GB

# 校验目标定义（选择器键是否都定义了）
node farm/bin/farm.mjs validate --targets mexc,gate,chatgpt

# 查看 / 导入 / 预热邮箱池（Stage 1）
node farm/bin/farm.mjs pool-status
node farm/bin/farm.mjs pool-import --file accounts/netd-gmail.jsonl
node farm/bin/farm.mjs pool-seed --count 2 --countries US,GB

# 干跑：打印排单与节流，不碰网络
node farm/bin/farm.mjs run --targets mexc --count 2 --dry-run

# 真跑（默认优先从邮箱池借号并用同浏览器 Webmail 收码；若走自有 catch-all 域名可加 --no-email-pool）
FARM_EMAIL_DOMAIN=your-catchall.example \
node farm/bin/farm.mjs run \
  --targets mexc --count 3 --countries US,GB --concurrency 2 \
  --email-domain your-catchall.example
```

## 步骤类型（flow.js 解释执行）

| kind | 参数 | 说明 |
|---|---|---|
| `goto` | `url` | 打开注册页，支持 `$signupUrl` |
| `fill` | `to`, `value` | 填输入框，value 支持 `$email/$password/$phone/$code` |
| `check` | `to`, `optional` | 勾选条款 |
| `click` | `to`, `optional` | 点按钮 |
| `captcha` | `optional`, `timeout` | 按 `captchaPolicy` 处理（`inject`/`wait`/`skip`） |
| `waitAny` | `to:[key]`, `timeout` | 等任一标记出现 |
| `sms` | `to`, `codeTo` | 取号 → 填号 → 等码 → 填码 |
| `emailOtp` | `codeTo` | 从邮箱读码 → 填码 |
| `delegate` | `handler` | 交给专用实现（如 `gmail` 复用 `src/gmail/creator.js`） |

## 依赖注入（runner 的 options）

| 键 | 形态 | 缺失时 |
|---|---|---|
| `sms` | `{ acquire({target,country}), waitCode({lease,timeoutMs}), release(lease) }` | `sms` 步骤抛 `SMS_UNAVAILABLE` |
| `mailbox` | `{ readCode({address,timeoutMs}) }` | `emailOtp` 步骤抛 `EMAIL_CODE_REQUIRED` |
| `captcha` | `{ solve({page,kind}) }` | 降级为 `wait` 轮询 |
| `proxyPool` | `string[]` | 直连 |

接 `netd-edge` 号码池时，只要把 `sms` 换成它的适配器，其他不动。

## 失败分类（写进账本，用于调参而不是盲重试）

```
SELECTOR_MISS          选择器没命中（平台改版）
NAV_FAILED             导航失败（代理/IP 问题）
CAPTCHA_BLOCKED        验证码未解
EMAIL_CODE_REQUIRED    缺邮箱收码适配器
SMS_UNAVAILABLE        号码池没号
SMS_TIMEOUT            收码超时
RATE_LIMITED           被限速
DEVICE_TRUST           设备/环境不可信
MANUAL_REVIEW          进人工
ASSERT_FAILED          断言失败（如"邮箱已注册"）
```

## 当前目标清单

| SKU | 目标 | 手机介入 |
|---|---|---|
| ai | chatgpt, claude, gemini, perplexity | none |
| exchange | mexc, gate, kucoin, lbank, weex（tier2）；okx, bybit, binance（tier1） | withdrawal / kyc |
| google | google | none（但常触发手机验证） |
| webmail | outlook, proton, zoho | none |
| cloud | cloudflare, digitalocean, vultr | none |
| saas | notion, figma, canva, github | none |
| media | netflix, spotify | none |

## 下一步

- [ ] `sms` 适配器接 netd-edge（`/sms/pool/allocate` + `/sms/tasks/pending` 短轮询）
- [ ] `mailbox` 适配器：自有域名 catch-all + IMAP 收码
- [ ] `farm/docs/PLAYBOOK.md`：排单顺序、节流表、验收口径
- [ ] 抓取各目标真实的 `data-testid`，把 registry 里的通用选择器换成实测选择器
