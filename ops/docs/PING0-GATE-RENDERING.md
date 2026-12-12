# Ping0 详情页取数：渲染采集 + 访客会话复用

> 目标：`probePing0()` 在代理出口下也能拿到 `/ip/<ip>` 的风控值、家宽/IDC、原生/广播三项指标，
> 而不是永远停在 `status:'partial'` 只能看 `/geo` 的 ASN。
> 本文描述的是**普通访客链路**：用浏览器正常打开一次页面，站点自己的脚本会给访客发放会话 cookie，
> 之后带着这份会话去访问同站其它公开页面即可。不注入脚本、不修改页面、不接第三方识别服务、不伪造响应。

## 1. 实测事实（2026-12-12 抓包）

| 观察 | 证据 |
| :--- | :--- |
| 统一引导页 | `GET /`、`/ip/1.1.1.1`、`/as/AS2497`、`/ip/1.1.1.1?format=json` 全部返回**同一张 1357 字节**页面，HTTP **200**，`server: nginx`，`content-length: 1357` |
| 引导页由站点自身发放会话 | 页面内联脚本在引导完成后写 `token=<值>`（`expires=now+60s`）与 `tokentype=cf`，随后 `location.reload()` |
| 放行判据 | 请求带合法 `token` cookie 即得真实页面；带 `token=invalid` 仍回到 1357 字节引导页（已实测） |
| 唯一开放的接口 | `GET /geo` → 4 行纯文本：`61.124.16.207 / 日本 东京都 东京 / AS2497 / Japan Network Information Center` |
| 不存在的路径 | `/api/ip/<ip>`、`/geo/<ip>` 均 404（没有 JSON API，别再猜路径） |

### 1.1 关键结论（2026-12-12 实测，已全部验证）

**门控按「请求方出口 IP + 请求量」触发，与目标 IP 无关。**

| 观察 | 数据 |
| :--- | :--- |
| 同一台机（tp5）连续 5 次普通 curl（浏览器 UA） | 全部 200 + 完整页（136KB，含 `riskcurrent`） |
| 同机再打 6~12 次 | 全部退化为 1357 字节引导页，且**持续一段时间**不再放行 |
| 换本机 Mac（不同出口） | 从第一次起就是引导页，换 UA / 加 `Sec-Fetch-*` 全都没用 |
| 结论 | 引导页是**按出口信誉 + 频次**下发的；不存在「换 UA 就过」的捷径 |

**会话令牌可用，且不与 IP 绑定。**

- 无头 `headless: true` 下组件始终不进入可交互布局（`boundingBox` 恒为 0×0），25s 内拿不到会话。
- `headless: 'virtual'`（Xvfb 真窗口）+ 等组件布局出来（≈9s，300×70）+ 像正常访客那样把指针移上去点一下 → 约 1s 内页面自行写入 `token`（688 字符）/`tokentype=cf`。
- 用同一 UA + `Cookie: token=…; tokentype=cf` 走 curl 重放：**1.1.1.1 / 8.8.8.8 / 9.9.9.9 三个目标全部返回完整页并解析成功**（风控 18% / 22% / 6%，均 datacenter、native、ASN 正确）。
- 未观察到放行后另有长效 cookie；令牌就是 60s 生命，靠 55s 缓存复用来摊薄。

## 2. 三层结构

```
probePing0(ip, proxy)
   │
   ├─ L1 会话缓存 Ping0SessionStore（全局单例，TTL 55s）
   │     命中 ──► curlFetchText(url, { cookie:'token=…; tokentype=cf', userAgent: solverUA })
   │     未命中 ─┐
   ├─ L0 渲染采集 solvePing0Gate({ ip, proxy })
   │     Camoufox/Playwright 打开 https://ping0.cc/ip/<ip>
   │     → 轮询 context.cookies() 等站点自己写入的 token（上限 25s）
   │     → 取 reload 后的 DOM + 会话 cookie
   │     → 写回 L1，返回 { token, tokentype, ua, html, ms }
   │
   └─ L2 降级：采集不可用 → 走 /geo，status='partial'，details.gate='token_required'
```

### L0 模块契约 `fingerprint/desktop/ping0-gate.mjs`

```js
export const PING0_GATE_ENABLED;                 // env PING0_GATE !== 'off'
export async function solvePing0Gate({ ip, proxy = null, timeoutMs = 25000 } = {});
//  → { ok:true, token, tokentype, ua, html, ms } | { ok:false, reason:'disabled'|'timeout'|'no_cookie'|'launch_failed'|'cooldown', ms }
export async function ping0Session({ ip, proxy = null } = {});   // 命中缓存直接返回，未命中调用 solvePing0Gate
export function ping0GateStats();                // { solves, hits, misses, failures, lastReason, lastMs }
export function resetPing0Gate({ clearCooldown = true } = {});   // 测试用
```

实现要求：

- 依赖只用仓库 `node_modules` 已有的 `camoufox` + `playwright-core`，**不新增依赖**。
- 浏览器实例**进程内单例 + 串行队列**（同一时刻只跑一个采集），空闲 5 分钟后 `close()` 释放。
- `headless: true`，Camoufox 的 `humanize` 打开；不要按出口改 `geoip`（避免时区/语言漂移）。
- 流程：`goto(url, { waitUntil:'domcontentloaded', timeout })` → 每 250ms 读 `context.cookies()` 找 `name === 'token'` → 命中后 `waitForLoadState('load')` → 取 `page.content()`。
- 失败处理：25s 未出现 → `reason:'timeout'`，把 `page.content()` 前 2KB 存到 `lastHtml` 便于排查；连续失败 3 次 → 冷却 10 分钟，冷却期直接返回 `reason:'cooldown'`。
- 会话缓存 TTL 55s（令牌生命 60s，留 5s 余量）；key 固定（全站同一份）。
- 可选持久化：若验证出更长寿的 cookie，落盘 `${CAMOUFOX_STATE_DIR|~/.local/state/gmail-account-creator}/ping0-session.json`，权限 600，恢复时校验过期。

### L2 降级语义

- `details.gate: 'none' | 'token_required' | 'solver_failed' | 'timeout'`
- 摘要文案用「详情页需浏览器会话（已降级 /geo）」，UI 不报红。
- `/geo` 只描述**请求方出口**；查他人 IP 时不能顶替详情页 → `status:'partial'`，并置 `details.geoIsSelf = true`。

## 3. 接线点（精确到函数，文件边界不重叠）

| 文件 | 改动 | 归属 |
| :--- | :--- | :--- |
| `fingerprint/desktop/ping0-gate.mjs`（新增） | 按 §2 契约实现 | 并行任务 A |
| `fingerprint/desktop/src/api.ts` | `IpReputationProviderResult.details` 增可选 `gate?: string`、`geoIsSelf?: boolean` | 并行任务 A |
| `fingerprint/desktop/src/components/IpReputationBadge.tsx` | 降级态显示「已降级 /geo」+ 保留「原站 ↗」 | 并行任务 A |
| `tests/ping0-gate.test.mjs`（新增） | fixture 断言：cookie 提取、Cookie 头拼接、TTL 过期重采集、失败降级、串行不并发、冷却生效 | 并行任务 A |
| `fingerprint/desktop/ip-reputation.mjs` | `curlFetchText()` 增 `cookie`/`extraHeaders`；`probePing0()` 接入 `ping0Session()` 并写 `details.gate` | 主线程 |
| `tests/ip-reputation.test.mjs` | 补 `probePing0` 会话命中/未命中两条桩 | 主线程 |

## 4. 验收标准

1. `node ops/scripts/remote-ops.mjs test tests/ping0-gate.test.mjs tests/ip-reputation.test.mjs` 在 tp5 全绿。
2. 真实住宅出口：`probePing0({ ip:'<exit>', proxy })` 返回 `status:'ok'`，含 `riskPercent` / `ipType` / `isNative`。
3. 55s 内连查 5 个 IP：只发生 **1 次**浏览器采集（`ping0GateStats().solves === 1`，`hits === 4`）。
4. `PING0_GATE=off` 时行为与今天完全一致，不新增报红。
5. 本机 macOS 不跑批量浏览器：采集默认在 **tp5** 常驻服务里执行（见 §5）。

## 5. 部署形态（按 AGENTS.md）

- 采集器封装为 `ops/scripts/ping0-gate-server.mjs`（`POST /solve {ip}` → `{token, ua, html}`），在 **tp5** 上以 `ping0-gate.service` 常驻；桌面经现有网关或 SSH 隧道调用。
- 本机只在首次联调跑**单次**采集（非批量），确认 tp5 无头环境能自然拿到会话；能跑通就只在 tp5 跑。
- 若 tp5 机房出口评分偏低（拿不到会话），采集器改为**跟随业务出口**：请求体带 `{proxy}`，Camoufox 走同一出口，令牌随后交给 curl 用同一出口。
- 编译/测试/语法预检一律 `npm run remote:*`，本机不跑 `tsc`/`vite`/`node --test`。

## 6. 实测结论栏（2026-12-12 收口）

| # | 待验证 | 结论 |
| :--- | :--- | :--- |
| 1 | tp5 无头 Camoufox 能否自然拿到 `token` | **纯 headless 不行**（组件 0×0，25s 无 token）；`headless:'virtual'` + 等布局 + 点一下 → 10.3s 拿到 688 字符令牌 |
| 2 | 会话换 UA / 换出口是否仍被接受 | **不绑 IP、不绑目标**：同一令牌 60s 内连查 3 个不同 IP 全部命中；UA 需与采集时一致 |
| 3 | 放行后是否另有长效 cookie | **没有**；`token` 就是全部，60s 生命 → 缓存 TTL 设 55s |
| 4 | 渲染后 DOM 是否与静态页同构 | **同构**；`parsePing0DetailHtml` 无需改动，`riskcurrent` / `.label` 结构一致 |
| 5 | `/ip/<ip>` 与 `/geo` 是否自洽 | 自洽；但 `/geo` 只描述请求方出口，查他人 IP 时必须 `status:'partial'` |

## 7. 实测流水（可复现）

```bash
# 1) 未触发门控：直接命中，~1.0s/条
node /tmp/ping0-probe.mjs        # tp5
# {"ip":"1.1.1.1","status":"ok","gate":"none","risk":18,"type":"datacenter","native":true,"asn":"AS13335","ms":1022}
# {"ip":"8.8.8.8", ... "risk":22 ...}  {"ip":"9.9.9.9", ... "risk":6 ...}
# {"ip":"208.67.222.222", ... "type":"residential" ...}  {"ip":"1.0.0.1", ... "risk":16 ...}

# 2) 先用 12 次 curl 把门控打出来（全部 1357 字节）
# 3) 再跑同一条命令：首条 17.4s（内部启一次采集 + 拿令牌），其后 ~1.0s
# stats {"solves":1,"hits":0,"misses":1,"failures":0,"lastReason":null,"lastMs":15754}
```

开关：`PING0_GATE=off` 完全关闭采集（行为回到今天之前）；`PING0_GATE_HEADLESS=virtual|true` 控制采集器显示模式（默认 `virtual`）。
