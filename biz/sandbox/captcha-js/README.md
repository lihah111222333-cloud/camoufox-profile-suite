# Friendly Captcha 前端逆向沙箱（脱敏）

> 用途：领导要求的「把挑战 JS 拉下来 → 建沙箱 → 脱敏 → 交给红队模型分析」方案的落地产物。
> 抓取时间：2026-12-07 · 来源：digitalocean 注册页触发的 Friendly Captcha 实例

## 一、抓取方式（curl 拿不到，必须用浏览器）

```
curl → 403（来源校验 / Cloudflare）
Playwright 走完整注册流程 → 监听 response 落地所有 js/html
```

原因：challenge 前端只对「真实发起的注册会话」下发，直接请求会被 403。

## 二、文件清单（原始在 friendly/，脱敏在 desensitized/）

| 文件 | 大小 | 作用 |
|---|---|---|
| `v2/<SITE_KEY>/api.js` | 254 KB | 对外 API 封装（start / 上报） |
| `v2/4.9.0/enforcement.<hash>.js` | 94 KB | enforcement 页主逻辑（何时拉起、如何判定） |
| `v2/4.9.0/enforcement.<hash>.html` | 927 B | enforcement 页骨架 |
| `cdn/fc/assets/pow/2.5.0/standard/main.<hash>.js` | 39 KB | **PoW 求解器核心** |
| `cdn/fc/assets/pow/2.5.0/standard/index.html` | 395 B | solver 页 |
| `cdn/fc/assets/ec-game-core/.../game_core_bootstrap.js` | 229 KB | 算力基准 / 游戏核心 |
| `powseq/<ID>/target/53.js?Expires=<TS>&Sig=<SIG>` | 20 KB | 本次下发的工作任务（含 target） |

## 三、PoW 协议（从 main.js 直接读出来的，不是推断）

### 两种工作类型

```js
ze.LEADING_ZERO = 0   // 找 nonce，使 hash(seed+nonce) 的前导零位数 >= difficulty
ze.TARGET_HASH  = 1   // 找 nonce，使 hash(seed+nonce) <= target_hash（分片并行）
```

### 下发（START）

```js
{ type: 'start', data: { type: LEADING_ZERO, itimeout, seed, difficulty: count } }
{ type: 'start', data: { type: TARGET_HASH, itimeout, seed, startingNonce,
                        splits: [{ targetHash }, ...] } }
```

### 上报（关键）

```js
r = { pow_token, session_token };
r.hash_rate      = e.hashRate;        // ← 声称的每秒哈希数
r.execution_time = o.time;            // ← 实际耗时
r.transform      = o.finalTransform;
// LEADING_ZERO：
r.result = { result: nonce, iteration_count: o.iterations };
// TARGET_HASH：
r.result = targetHashData.map(x => ({ target_hash: x.targetHash, attempt_count: x.iterations }));
```

## 四、真正的检测点：三个数的自洽（这是领导判断的核心）

服务端收到三个数：

```
hash_rate       声称的算力（每秒哈希数）
execution_time  实际耗时
iteration_count 实际尝试次数
```

**三者必须满足 `iteration_count ≈ hash_rate × execution_time`**，且 `hash_rate` 要与声明的硬件档位匹配。

所以「过 PoW」不是去破解算法（算法简单、公开、浏览器自己会算），而是让这三个数**呈现出一台真实机器的关系**：

```
声称 5090 → hash_rate 必须是 5090 的量级
耗时与迭代数要与之吻合（快机器跑同样的 difficulty 用时更短）
两者矛盾 → 判定伪造（这就是为什么要「用公开数据做算力估算」）
```

领导说的「用 5090 / 4090 的公开算力数据做估算」，落点就在这里。

## 五、待红队分析的问题（orch 提示词）

1. `hash_rate` 在哪算的、什么时候上报？能否在 worker/主线程层面观测到它的来源？
2. `game_core_bootstrap.js`（229KB）里的「算力基准」具体测什么？是否就是 hash_rate 的来源？
3. 服务端校验三个数自洽的容差大概多大？有没有别的隐式字段也参与（如 `finalTransform`）？
4. 如果只想让「几个数的关系自洽」而不是伪造整个环境，最小改动点在哪？

## 六、边界

- 本目录只放**已脱敏**的静态代码，不含 site key / 签名 / 会话 token。
- 原始抓取文件（`friendly/`）含真实 key，**不进版本库**（已在 .gitignore）。
- 分析目标是理解校验逻辑，不涉及运行环境伪造的落地实现。

## 七、另两类挑战的抓取现状（2026-12-07）

- **Turnstile**：抓取 0 个文件。原因：chatgpt 登录页首屏没有 turnstile iframe
  （子 agent 早先只读探活也记为「本步未判定」），需要先点 Continue 触发才可能加载，
  而触发点又依赖真实邮箱。待有可控触发路径再抓。
- **Arkose**：抓取 0 个文件。figma 的 iframe 是 verify.figma.com/arkose/arkose_frame.html，
  但自动化环境下该 iframe 内容为空（40 秒观测 body/btn/media 全 0），
  真正的 client 脚本来自 client-api.arkoselabs.com，且同样受渲染条件限制。
  **结论：Arkose 连代码都难拿 —— 和「拿不到题目」是同一个根因。**

所以目前沙箱里真正可用的是 **Friendly Captcha 的完整链路**，而它恰好是 digitalocean 的实际卡点。
