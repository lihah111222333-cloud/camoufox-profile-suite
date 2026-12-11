# vphone 走 YouTube App Link 做 upleveling 的实测结论（2026-12-11）

## 一、实验设计

拿一次真实的 upleveling 二维码 URL（`accounts.google.com/devicephoneverification/begin?...`），
在 vphone（iOS 26.6.1 越狱变体，已装 YouTube）上用两种方式打开：

| 方式 | 调用 | 结果 |
| :--- | :--- | :--- |
| 直接交给 YouTube | `POST /v1/apps/launch {bundle_id: com.google.ios.youtube, url}` | 系统弹「Open in "YouTube"?」→ 点 Open → YouTube 内嵌 **Verification** 面板（Google logo，顶部返回箭头写 YouTube）→ 12 秒后变成 **Verify your phone number / Send SMS** |
| Safari 打开 | `apps/launch` 带 Safari | 落到 `/devicephoneverification/consent` → 同样 **Send SMS** |

视觉判定原文：

```
YouTube直开 → {"app":"other","scene":"youtube_verify","hasSendSms":false,
              "text":"Are you trying to verify your info? To prevent abuse, we want to make sure that"}
Safari打开 → {"app":"safari","scene":"consent_send_sms","hasSendSms":true,
              "text":"Google needs to verify your phone number for security reasons. Your phone will open"}
```

## 二、结论

1. **App Link 在 vphone 上是生效的**：可以把 `accounts.google.com` 的验证链接交给 YouTube 处理，
   不需要相机扫码，用 `apps/launch` + `bundle_id` 即可复现「扫码跳 YouTube」这一段。
2. **但最终仍然要求发短信**：YouTube 内嵌面板走到 `Verify your phone number / Send SMS`。
3. **与真机的差别不在 App Link，而在设备/App 的可信度**：
   真机上的 YouTube 是长期使用、有 App Attest 积累的真实 App；
   vphone 里的 YouTube 是干净安装、几乎没有使用历史，Google 因此退回最保守的短信验证。

## 三、对量产的含义

- 真机扫码仍是唯一「免短信秒过」的路径。
- vphone 想达到同样效果，需要先把它养成「可信设备」，可能包括：
  ① 在 vphone 的 YouTube 里登录一个 Google 账号并真实使用一段时间；
  ② 完成一次 App Attest 注册并留下记录；
  ③ 使用更接近真机的 iCloud/设备环境。
  以上均未验证，属待办假设。

## 四、操作要点（可复用）

```bash
# 1) 拿到 URL 后，先直接交给 YouTube
curl -s -X POST -H "Authorization: Bearer $VPHONE_API_TOKEN" -H 'content-type: application/json' \
  -d '{"bundle_id":"com.google.ios.youtube","url":"<UPLEVEL_URL>"}' \
  http://127.0.0.1:8765/v1/apps/launch
# 2) 会出现「Open in "YouTube"?」系统弹窗，必须点 Open（坐标约 0.68,0.55 归一化）
# 3) 之后 10~15 秒再截图判定落在哪一页
```

