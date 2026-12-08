# 注册脚本（farm）位置与分仓说明

> 用途：给分仓/打包做输入。截至 2026-12-08，基线 commit `1f80239`（main 与 origin 一致）。

## 1. 一句话

注册脚本不是一个独立包，而是主仓 `camoufox-profile-suite` 下的 **`farm/` 子目录**。

```
仓库根：/Users/rich/Desktop/develop/work/camoufox-profile-suite
注册脚本：farm/
```

## 2. 目录结构（34 个文件 / 8984 行 JS+Python）

```
farm/
├── bin/
│   ├── farm.mjs                  CLI 入口：list / plan / validate / run / tunnel / mailbox / login / pool-*
│   └── probe.mjs                 只读探活
├── core/
│   ├── registry.js               ★ 声明式目标表：25 个站点的注册流程/选择器/captcha 类型/限额
│   ├── flow.js                   ★ 解释器：把 registry 的 step 序列跑成动作（含 Arkose 图比对求解）
│   ├── runner.js                 ★ 队列与单 job 执行：起浏览器、注入依赖、落账本
│   ├── tunnels.js                隧道组注册表（组 ↔ 出口 ↔ 国别 ↔ 冷却）
│   ├── proxy-pool.js             代理池健康检查与摘除
│   ├── mailbox.js  email-pool.js 邮箱池（本地/HTTP/IMAP 三种适配）
│   ├── sms.js                    短信 provider 抽象
│   ├── identity.js  ledger.js    身份生成 / 账本落盘
│   ├── handoff.js  session.mjs   热接管 / 会话持久化
│   ├── schedule.js  probe.js  trace.js  contract.js  env-matrix.js  webgl-fp.js  grid.js  captcha.js
│   └── adapters/                 6 个外部适配器
│       ├── arkose-coords.mjs         Arkose「coordinatesmatch」图比对求解
│       ├── deepseek-vision.mjs       DeepSeek 视觉通道（身份读图，主用）
│       ├── vision-captcha.mjs        自部署 Qwen3-VL 视觉通道（备用）
│       ├── mailbox-pool.mjs / mailbox-reader.mjs   Cloudflare Worker + KV 收信
│       └── netd-sms.mjs              手机短信（未接入任何目标）
├── tools/
│   └── arkose_coords.py          Arkose 几何求解（numpy + Pillow）
└── test/                         5 个测试文件
```

## 3. 能力现状

25 个目标，按 SKU 分档：

| SKU | 数量 | 目标 |
|---|---|---|
| ai | 4 | chatgpt, claude, gemini, perplexity |
| exchange | 8 | mexc, gate, kucoin, lbank, weex, okx, bybit, binance |
| google | 1 | google |
| webmail | 3 | outlook, proton, zoho |
| cloud | 3 | cloudflare, digitalocean, vultr |
| saas | 4 | notion, figma, canva, github |
| media | 2 | netflix, spotify |

注：`gemini` 是谷歌的 Gemini（走 google 的 delegate gmail 流程）；加密交易所 Gemini 的条目
（`gemini_ex`）已从 registry 移除 —— 它是 tier1 + 需要 KYC，当前链路（邮箱注册、无手机、无 KYC）跑不了。

## 4. 对主仓的依赖只有 6 处

| 依赖 | 用途 | 是否必需 |
|---|---|---|
| `src/camoufox/profile.js` | `createAndStartProfile` —— 起浏览器 | ★ 必需 |
| `src/utils/human-behavior.js` | warmup 的滚动/阅读模拟 | 可选（target.warmup>0 才用） |
| `src/utils/proxy-protocol.js` | 代理 URL 解析（静态 import） | ★ 必需 |
| `src/providers/sms-provider.js` | 短信 provider 抽象 | 仅短信目标 |
| `src/gmail/creator.js` | Gmail 造号 | 仅 google 目标 |
| `src/captcha/omo-handler.js` | 旧 captcha 扩展路径 | 可不带 |

npm 依赖只有两个：`camoufox@0.5.10-beta.2`、`playwright-core@1.62.0`，其余全是 Node 内置模块。

**引擎要求：Node ≥ 22**（用了 `node:sqlite`）。根 `package.json` 里写的 `engines: ">=18"` 是过时的，
新仓必须写准，否则打出来的包跑不起来。

## 5. 分仓方案

### 方案 A（推荐）：farm 独立成包，浏览器层当外部依赖

新仓只放 `farm/**` + `docs/arkose-coordinatesmatch.md` + 自己的 `package.json`：

```json
{
  "name": "@code-root/farm",
  "type": "module",
  "engines": { "node": ">=22" },
  "dependencies": {
    "camoufox": "0.5.10-beta.2",
    "playwright-core": "1.62.0"
  }
}
```

6 处 `../../src/*` 收敛成**一个注入点**。现在 `runner.js` 里是写死的：

```js
const { createAndStartProfile } = await import('../../src/camoufox/profile.js');
```

改成从配置/工厂取 `createBrowser`，主仓那边包一层传进来即可。

**好处**：主仓继续改指纹不会牵连 farm；farm 也能单独 `npm i` 起跑。

### 方案 B（不建议）：连 `src/camoufox` 一起抽

会跟主仓变成两份指纹代码，必然漂移；而且那块正在被频繁改动（client.js / device-presets.js / webgl-fp），
已经出现过一次「两边同时改、互相覆盖」。

## 6. 打包自检清单（必须全绿）

1. `grep -rl 'scanner+' .` → 必须为空（明文代理口令；根目录曾有一批 `_*.mjs` 探针里带这个，现已删除并加入 `.gitignore`）
2. `grep -rl 'sk-\|tp4q_\|tp4v_' .` → 必须为空（API key）
3. 确认没有 `farm/state/`、`accounts/`、`.env`
4. `node --check` 跑过核心文件，并真的执行一次 `node bin/farm.mjs run --targets X --dry-run` 读回结果
5. `node --test --test-name-pattern 'registry' test/farm.test.mjs` 为 2 pass / 0 fail

## 7. 需要拍板的三件事

1. **抽取边界**：按方案 A（farm 独立 + 浏览器层外部依赖），还是 B（含 src/camoufox）？
2. **Python 依赖怎么带**：`farm/tools/arkose_coords.py` 需要 `python3 + numpy + Pillow`。
   选项：新仓加 `requirements.txt` 并在 README 写明；或让打包脚本把 Python 环境一起打进去。
3. **浏览器层接口形态**：farm 通过 `createAndStartProfile(profileId, proxy, options)` 一个函数调主仓。
   是保持「主仓装进依赖」还是「主仓发成内部 npm 包」，取决于打包目标机能不能拿到主仓。
