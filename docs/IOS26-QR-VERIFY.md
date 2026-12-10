# iOS 26 扫码免短信验证 —— 机制、实测与边界

> 2026-12-09 实测总结。适用版本：iOS 26.x + YouTube for iOS。

## 1. 机制（有证据链）

### 1.1 不是域名归属

二维码内容整条跳转链：

```
g.co/verify/XXXX
  → 302 → accounts.google.com/shorturl?ns=1&sc=XXXX
  →      accounts.link.google/signin/devicephoneverification/begin
  → 301 → accounts.google.com/devicephoneverification/begin
  → 302 → accounts.google.com/devicephoneverification/initiate
```

**全程没有 youtube.com。** 所以不是「域名归 YouTube 管」。

### 1.2 相机把链接交给 YouTube 的行为差异

| 设备 | 相机药丸显示 | 结果 |
|---|---|---|
| 旧版 iOS | google.com | 开 Safari |
| **iOS 26** | **YouTube** | 开 YouTube，验证通过 |

iOS 26 的相机会沿跳转链做 App 关联解析；旧版只看第一跳域名。

### 1.3 真正起作用的是设备认证

成功那次扫码期间，代理日志记录到 YouTube 的请求：

```
i.ytimg.com                       正常资源
youtubei.googleapis.com           YouTube API
redirector.googlevideo.com        视频 CDN
accounts.google.com               ★ 验证 URL 本体
iosantiabuse-pa.googleapis.com    ★★ 关键：iOS 反滥用/设备认证服务
```

`iosantiabuse-pa` 是 Google 的 iOS 端 attestation 通道（App Attest / DeviceCheck，由 Secure Enclave 签名）。流程推断：

```
① iOS 26 相机判定链接归 Google App
② 交给 YouTube 打开
③ YouTube 在自身 webview 请求 accounts.google.com/devicephoneverification/...
④ 同时调 iosantiabuse-pa 提交硬件级设备证明
⑤ Google：真机 + 官方 App + 硬件签名 → 跳过短信
⑥ 桌面端 2~3 分钟内自动推进
```

**短信是「拿不到 attestation 时的退路」。**

## 2. 实测结论（每项都有对照）

### 2.1 必需条件

| 条件 | 证据 |
|---|---|
| iOS 26 设备 + 装 YouTube | 旧版 iOS 只给 Safari；Android 域名精确匹配，YouTube 丢弃 URL |
| 设备出口 IP = 桌面浏览器出口 IP | 成功 3 次两端均为 171.224.206.82 |
| **IP 必须稳定** | 15 分钟内换 3 个 IP 后，所有尝试全部失败 |
| token 一次性 | 同一 URL 被打开两次，第二次必报 couldn't verify |

### 2.2 不可行的路径（已排除）

| 尝试 | 结果 | 原因 |
|---|---|---|
| 纯 HTTP 重放（带 YouTube UA） | 302 但不推进 | 没有 attestation |
| Safari 打开 | We couldn't verify your info | Safari 无 Google App 的 attestation 通道 |
| iOS 快捷指令「打开 URL」 | 能直接拉起 YouTube，但要求发短信 | 拿到的是「非扫描」语义 |
| Android 强塞 URL 给 YouTube | YouTube 打开首页，URL 被丢弃 | Android App 关联按域名精确匹配 |
| Android 云手机 / 虚拟机 | 不可能 | 无 Secure Enclave；Play Integrity 不通过 |
| vphone（iOS 虚拟机） | 即使跑起来也不行 | VM 无 Secure Enclave，attestation 失败 |

### 2.3 IP 选择

```
Viettel (AS7552)  171.224.206.82   相机 → 3/3 通过
FPT               183.80.163.200   相机 → 要求短信
Viettel (AS7552)  171.252.152.215  相机 → couldn't verify（当时已连续换过 2 个 IP）
```

倾向：优先 Viettel 住宅出口；更重要的是**长期固定一个 IP，不要中途换**。

### 2.4 桌面端后续

```
注册通过 → /lifecycle/steps/signup/addrecoveryemail
  → recovery email: Skip
  → confirmation: Next
  → termsofservice: I agree（服务端约 90s 才跳，判定窗口要给 150s）
  → /verification/selfie/precollection（新出现的建议页，不阻断建号）
  → 账号落地
```

`upleveling`（首次访问 Gmail 时触发）用的是同一套 devicephoneverification 机制，**相机扫码同样能过**（实测 2/2）。

## 3. 工程约束（踩过的坑）

1. **不能在页面推进后重启浏览器** —— 会话重启会让 Google 要求重新证明身份，撞 reCAPTCHA。
2. **密码必须在二维码出现之前落盘并回读校验** —— 否则中途失败就永久丢失。
3. **拿到 TOTP secret 立刻落盘** —— 不要等最后统一保存。
4. **扫码判据用 URL 变化，不要用固定等待**。
5. **kill 浏览器前先确认没人在用** —— 曾在用户正在扫码时杀掉进程两次。

## 4. 相关模块

| 文件 | 作用 |
|---|---|
| `farm/core/qr-verify.mjs` | 二维码解析 + 等扫码（通用） |
| `farm/src/gmail/qr-signup.mjs` | 注册表单 + 凭据落盘硬闸 |
| `ops/scripts/qr-dispatch.mjs` | URL 分发服务（一次性发放，防止 token 复用） |
| `ops/scripts/http2socks.mjs` | iPhone 用的 HTTP→SOCKS5 代理（含局域网直连旁路） |

## 5. 账本

`farm/state/accounts-qr.jsonl`（600 权限，gitignore）

字段：ts / email / password / exit / stage / totpSecret / otpauthUri / gmailOk

stage 取值：form-done → signup-done → 2fa-done → final

## 6. 未解决

- 全自动入口：快捷指令能拉起 YouTube 但会退回短信；相机是唯一被验证有效的入口。
  全自动需物理方案（固定支架 + 自动点按器）或破解 iOS 的 App Link 派发语义。
- 单 IP 连续开号的上限未知（已连续 3 单成功，未测到边界）。