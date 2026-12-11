# 养号（keepalive）—— 保住 Google 登录态

## 一、登录态到底能活多久（实测这个号的 cookie）

| 类别 | cookie | 剩余 |
| :--- | :--- | :--- |
| **核心登录态** | SID / HSID / SSID / APISID / SAPISID / LSID / __Secure-1PSID / __Secure-3PSID | **400 天** |
| 会话加固 | __Secure-1PSIDTS / __Secure-3PSIDTS / SIDCC / *PSIDCC | 365 天 |
| 账号选择 | ACCOUNT_CHOOSER / __Host-GAPS / OSID | 400 天 |
| 短期 | OTZ | 30 天 |
| 短期 | COMPASS | 10 天 |
| 会过期 | CONSISTENCY / __Secure-STRP | 数小时（不影响登录） |

**结论：决定"能不能直接进"的 SID 家族是 400 天。**

## 二、但真正让它提前失效的是这三件事（与 400 天无关）

1. **出口 IP 漂移** —— 同一账号换隧道 = 异地登录，SID 立即作废（今晚 mre892198 就是这样废掉的）
2. **长期不登录** —— 服务端清会话，cookie 还在本地但打开就跳登录页
3. **短时间反复重登** —— 触发风控（reCAPTCHA / 要求手机验证），即使 cookie 有效也要过验证

## 三、养号节奏

```
保守（推荐新号）：每 3~7 天打开一次，停留 1~2 分钟
正常          ：每 2 周打开一次即可（400 天有效期足够宽）
不要做        ：一天内多次重登 / 换 IP 打开 / 换指纹打开同一个号
```

## 四、脚本

```bash
# 单个号
V_EMAIL=<账号> EXIT_SN=<建号隧道> EXIT_IP=<建号IP> node ops/scripts/keepalive.mjs

# 批量（读账本里 gmailOk=true 的号）
node ops/scripts/keepalive.mjs --all

# 先看会做什么，不真开浏览器
node ops/scripts/keepalive.mjs --all --dry-run
```

每个号的行为：

```
① 解析建号隧道 → 探活确认出口 IP 与建号一致；不一致就 SKIP 并告警（绝不换 IP 打开）
② 打开该账号 profile（不新建、不换名）→ 注入已存 cookie
③ 访问 mail.google.com → 停留 60~120 秒
④ 判定：/mail/u/ = OK；signin/accountchooser = RELOGIN（不在养号里做）；recaptcha = RISK（立即停止并冷却）
⑤ 存回 cookie（双份）→ 写结果日志 → 优雅关闭
```

硬约束：一账号一隧道一 profile；串行执行，号与号之间留 15 秒；绝不强杀浏览器。

## 五、实测 dry-run（2026-12-11）

```
=== 养号开始，共 5 个，DRY=true ===
zwh238729@gmail.com | SKIP | 建号隧道不可用（vn-a06）     ← 老号用的是组名，不是 SN，需要补录
nkm399377@gmail.com | SKIP | 建号隧道不可用（vn-a06）
caq839189@gmail.com | SKIP | 建号隧道不可用（vn-a06）
jta158038@gmail.com | 出口 F4GV3K76HG6Y → 42.118.23.143（与建号一致）
ixu439125@gmail.com | 出口 F2LVF9E5JCM4 → 1.54.205.83（与建号一致）
=== 养号结束：{"ok":0,"relogin":0,"risk":0,"skip":3,"error":0,"dry":2} ===
```

## 六、定时

```bash
# launchd（macOS）每天错峰跑一次，示例 plist 关键字段
ProgramArguments: /usr/local/bin/node ops/scripts/keepalive.mjs --all
StartCalendarInterval: Hour 3, Minute 17
EnvironmentVariables: PHONE_EDGE_BASE=http://127.0.0.1:18083
```

