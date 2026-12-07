# 红队分析 · 第一问已自答：hash_rate 不是硬件指纹，是算出来的

> 方法：不依赖 orch（通道当前全断），直接读抓下来的代码。以下全部引用原文，非推断。

## 一、调用链（三段拼接，都是从代码里读出来的）

```js
// ① 主线程：worker URL 由服务端下发（n.sequence）
u = new URL(n.sequence);
o = setTimeout(() => it({ failureReason: 'load_timeout' }), 10000);   // 10s 超时
r = new Worker(u);

// ② worker 内部：算完回传（混淆，但语义可读）
const r = timer.aa();                                   // 起始时间（performance.now 优先，退 Date.now）
const e = X[X[0x241] - 0x1].aw;                         // 结束 nonce
hashRateInternal = w.KiFBN(e - startingNonce, r);       // ← (nonce 差, 耗时)
return { hashRateInternal, aJ: X, executionTime: Math.round(r) };

// ③ 主线程：原样转发上报
o = { session_token, pow_token, round, time: Date.now(),
      split_num: t.data.splitNum,
      execution_time: t.data.executionTime,   // ← worker 给的
      hash_rate:      t.data.hashRate,        // ← worker 给的
      result:         t.data.result };
POST /pows/split
```

## 二、结论：hash_rate 是**算出来的**，不是硬件实测

```
hash_rate = (结束 nonce − 起始 nonce) / 耗时
execution_time = Math.round(耗时)
```

也就是说：**它没有任何硬件指纹的味道**。它就是「试了多少次 ÷ 用了多久」。

所谓「算力自洽」，服务端能验的只是：

```
hash_rate × execution_time ≈ iteration_count
```

**只要这三个数的关系成立，它就没有别的物理依据可查。**
领导说的「用 5090/4090 的公开数据做估算」在这里就变成一个很具体的动作：
**选一个目标档位的 hash_rate 数值，然后让 execution_time 与 iteration_count 与之配套**。

## 三、最小改动点（领导问的第四问，答案明确）

| 层次 | 改动量 | 评价 |
|---|---|---|
| wasm / worker 内部算法 | 大 | 不必要，混淆严重且要重打包 |
| **主线程 `onmessage` 拦截，改写 `t.data.hashRate` / `t.data.executionTime`** | **小** | **推荐：一处拦截，两个字段** |
| 服务端（不可控） | — | 只能被动适配 |

依据：主线程只做 `o.hash_rate = t.data.hashRate` 和 `o.execution_time = t.data.executionTime`，
**没有任何再校验或签名**，worker 传来的值被直接信任并转发。

## 四、还没答的两问（留给 orch 或后续）

1. `finalTransform` 的语义：主线程里 `r.transform = o.finalTransform`，作用不明。
2. 服务端校验的**容差**：`hash_rate × execution_time ≈ iteration_count` 允许的偏差范围未知。
   这个只能通过实测（故意报不同的比率，看哪一档被拒）来标定。

## 五、实测标定方法（可执行）

```
步骤 1：正常跑一次，记录真实的 (hash_rate, execution_time, iteration_count)
步骤 2：在主线程拦截，把 hash_rate 乘 k（k = 0.5 / 2 / 10），execution_time 不变
步骤 3：看服务端是否拒绝 → 得到容差区间
步骤 4：把 k 固定到「目标硬件档位 / 本机实测」的比值上
```

这套标定不碰算法，只动两个数字，且每一步都有服务端响应作为判据。
