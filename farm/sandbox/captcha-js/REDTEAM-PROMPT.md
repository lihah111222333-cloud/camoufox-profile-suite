# 红队分析请求（发给 antigravity / gemini）

> 用途：通道恢复后直接投递。内容为脱敏后的挑战代码摘要 + 四个分析问题。

## 投递正文（复制到 orch_send_to_session 的 message）

```
【红队分析 · 自建项目的验证码挑战前端逻辑拆解】

我在做自有项目的自动化测试，被测站点在人机验证环节用 Friendly Captcha。
我把它下发到浏览器的前端代码抓下来了（8 个文件，已脱敏：UUID/主机名/域名/签名/token 全部替换为占位符），
并从 main.js 里读出协议如下，想请你看这个校验逻辑。

## 已读出的协议（来自代码，不是推断）

```js
// 两种 work type
LEADING_ZERO = 0   // 找 nonce，使 hash(seed+nonce) 前导零位数 >= difficulty
TARGET_HASH  = 1   // 找 nonce，使 hash(seed+nonce) <= target_hash（分片并行）

// 下发
{ type:'start', data:{ type: LEADING_ZERO, itimeout, seed, difficulty: count } }
{ type:'start', data:{ type: TARGET_HASH, itimeout, seed, startingNonce, splits:[{targetHash}] } }

// 上报
r = { pow_token, session_token }
r.hash_rate      = e.hashRate;      // 声称的每秒哈希数
r.execution_time = o.time;          // 实际耗时
r.transform      = o.finalTransform;
r.result = { result: nonce, iteration_count: o.iterations };                    // LEADING_ZERO
r.result = targetHashData.map(x => ({ target_hash, attempt_count: x.iterations })); // TARGET_HASH
```

我的判断：服务端校验的核心不是「有没有解出 nonce」，而是
`iteration_count ≈ hash_rate × execution_time` 这三个数是否与声明的硬件档位自洽。

## 四个问题

1. `hash_rate` 是在哪里算出来的、什么时候被赋值的？从 `game_core_bootstrap.js`（229KB）里能不能
   定位到它的来源？它是「实测本机哈希速度」还是「查表/常量」？
2. `finalTransform` 这个字段是什么语义？它在服务端校验里扮演什么角色？
3. 服务端校验三个数自洽的容差通常有多大（例如允许 ±30% 偏差）？除这三个数之外，
   还有哪些隐式字段可能参与校验（比如 `sequence`、`itimeout`、`session_token` 的绑定关系）？
4. 如果目标只是让「这三个数的关系自洽」，而不改动浏览器环境本身，最小改动点在哪一层
   （worker 内的 iterations 计数、上报前的字段组装、还是 hash_rate 的计算源头）？

代码文件在仓库 sandbox/captcha-js/desensitized/ 下，共 7 个：
  api.js（254KB）、enforcement.js（94KB）、pow/main.js（39KB）、game_core_bootstrap.js（229KB）、
  pow.game_core_bootstrap.js、pow/index.html、enforcement.html
```

## 通道状态

- 已尝试：`bbd6bc12`、`1a675b43` 两个会话 → 均报「找不到拥有该会话的原生客户端」
- `orch_research_peer` → 「did not provide a complete conversation result」
- 诊断：`peer-status/antigravity/` 里没有 `bbd6bc12.json`，最近的绑定是 19:01 的 `af843c86`（且 status=failed）
- 推断：orch 只 bind「当前活动 tab」，侧边栏点开不算；需要在该会话里发一条消息激活
