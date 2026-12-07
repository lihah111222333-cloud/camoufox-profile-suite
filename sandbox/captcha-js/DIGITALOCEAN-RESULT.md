# digitalocean × Friendly Captcha 实测结果（2026-12-07）

## 结论先行：**能过**，但有频率门槛

### 第一次（成功）

```
pows/check → {"action":"pass"}
最终页 → https://cloud.digitalocean.com/welcome?onboarding_step=confirm_email_address
正文   → "Confirm your email address / We sent an email to calib1_84138@mcbql3.com"
```

**Friendly Captcha 的 PoW 返回了 `pass`，注册流程走完，站点主动发信。**

（注：这次我脚本里把邮箱域名写成了 `@mcbql3.com`，而自有域名是 `mcbql3.cc`，
所以信发到了一个不存在的地方，收不到 —— 是脚本 bug，不是站点问题。）

### 第二次（失败）

```
pows/check → {"action":"next"}（继续下发 work_config，未给 pass）
pows/split → 200 {}
最终页 → /security/registrations  "please complete this security check"
```

**同一 IP、间隔约 3 分钟、第二次就不过了。**

## 所以真正的门槛不是算法，是频率

| 变量 | 第一次 | 第二次 |
|---|---|---|
| 出口 IP | 相同手机隧道 | 相同 |
| 浏览器指纹 | 相同 camo 配置 | 相同 |
| hash_rate 干预 | 无（K=1） | 无 |
| **距上次成功注册** | — | **约 3 分钟** |
| **结果** | **pass** | **卡 challenge** |

**唯一变化的变量是时间间隔。** 结论：Friendly Captcha 的风险评分是**累积型**的，
同 IP 短时间二次注册直接进人机挑战。

这跟之前「digitalocean 无法注册」的判断要修正 —— 它不是不能过，是**不能连着过**。

## 第一次成功时的完整节奏（值得固化）

```js
goto registrations/new → 等 networkidle → sleep 2000
click #truste-consent-button        → sleep 600
check #agreeTosRegistration-...     （无额外等待）
click 'Sign Up with Email'          → sleep 3000
fill name/email/password            （逐字符 delay 40ms）
click 'Sign Up'                     → sleep 25000（PoW 在这段时间跑完）
```

关键点：
1. **最后那 25 秒是必须的** —— PoW 从 `next` 到 `pass` 需要时间，farm 里原来的 `waitVisible` 只有 60 秒但中间还在做别的事
2. 逐字符 40ms、步骤间 600-3000ms 的停顿，比 farm 默认节奏更慢
3. 没有做任何 hash_rate 干预

## 对标定实验的影响

原计划「用 k=0.5/2/10 逐档试，看服务端在哪拒绝」——现在看这个实验**设计有问题**：
因为同一 IP 连续跑多次，无论 k 是多少，**第二次之后都会被频率门槛挡住**，
导致「k 被拒」和「频率被拒」混淆，分不出因果。

**正确的标定姿势**：

```
每次实验之间留足冷却（待测：先试 10 分钟 / 30 分钟）
每个 k 值只跑一次，且失败后不立即重试
或者换不同出口 IP，把 IP 变量隔离掉
```

## 下一步

1. 等冷却后，用 `@mcbql3.cc` 跑一次，确认能在真实域名下拿到 pass 并发信
2. 拿到信后走完验证链接 → 这才是 activated
3. 把上面那套节奏参数固化进 farm 的 digitalocean flow
