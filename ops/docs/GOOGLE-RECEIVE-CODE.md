# Google 验证「收码」路线（B 方案）—— 2026-12-11 首次跑通

## 一、结论

用 `pool/allocate` 独占一个越南号，让 **Google 把 6 位验证码下发到我们的号**，再从 `/api/v1/sms/messages` 读回来填入 —— 这条路**跑通了**。

| 项 | 值 |
| :--- | :--- |
| 账号 | `ixu439125@gmail.com` |
| 独占号 | `+84364395593`（device_id 908980403983880192） |
| Google 下发 | `G-360043`，消息时间 `2026-12-11T15:31:43Z`，入库 `15:31:47` |
| 落地 | `mail.google.com/mail/u/0/#inbox` ✅ |
| 出口 | `F2LVF9E5JCM4` / `1.54.205.83`（全程未变） |

## 二、四个必须照做的细节（都是踩出来的）

1. **号码输入必须「点进去 + 逐字敲」**
   Google 的自定义输入框不认 `fill()`，只认真实键盘事件：
   ```js
   await el.click(); await page.keyboard.type(value, { delay: 70 });
   ```
2. **国家不用手动切**
   直接敲国际格式 `+84364395593`，Google 自动把国家识别成越南（+84）。
   手动去点国家下拉反而容易点空。
3. **收码判据要卡时间与发件人**
   只认「近 10 分钟 + 发件人/正文含 google」的 6 位码。
   历史短信（银行账单、公安通知）里也有 6 位数字，不卡就会误判。
4. **出码/取号失败要允许重试**，一次失败别判死。

## 三、完整流程

```
① pool/allocate(COUNTRY, ttl=900)          → 拿到 phone / device_id / lease_id
② 打开账号 profile（锁建号隧道）→ mail.google.com
③ 必要时登录：点账号 → 密码 → TOTP（accountchooser 就地续跑）
④ 点「Verify your phone number」
⑤ 在号码框里敲 +84… → 点 Next
⑥ 轮询 messages?device_id=<phone>&message_type=received
   只取近 10 分钟、含 google 的 6 位码
⑦ 把码敲进「Enter code」→ Next
⑧ 轮询路径直到离开 uplevelingstep/challenge → 再进 Gmail 确认 /mail/u/0/
⑨ pool/release（reason=completed → 该号进 5 分钟冷却）
⑩ 账本写 final / gmailOk=true
```

## 四、接口要点（对照上游《短信收发查询说明》）

```bash
# 取号
curl -s -X POST http://127.0.0.1:18081/api/v1/sms/pool/allocate \
  -H 'Content-Type: application/json' -d '{"country":"VN","ttl_seconds":900}'
# 收件（device_id 可填 号码 / 序列号 / 雪花ID）
curl -s 'http://127.0.0.1:18081/api/v1/sms/messages?device_id=<phone>&message_type=received&limit=10'
# 释放
curl -s -X POST http://127.0.0.1:18081/api/v1/sms/pool/release \
  -H 'Content-Type: application/json' -d '{"lease_id":"...","device_id":"...","phone":"...","country":"VN","reason":"completed"}'
```

注意：路径是 `/api/v1/sms/*`（没有 `frontend`），任务列表字段是 `tasks`、消息列表字段是 `messages`。

## 五、为什么这条路比「发短信」稳

```
发短信（DPV）：我们要把短信发到 Google 给的号码，受「卡池送达速度/跨国投递」影响，
              token 只活 1~2 分钟，送达经常赶不上。
收码（本方案）：Google 主动发给我们，只要这个号能收（pool 里的号本来就是接码用的），
              1~2 分钟内必到，我们只管读回来。
```

## 六、脚本

```bash
V_EMAIL=<账号> V_PASS=<密码> V_SECRET=<TOTP密钥> EXIT_SN=<建号隧道> \
  node ops/scripts/uplevel-receive2.mjs
```
单浏览器跑完全程；成功自动落账 `final/gmailOk=true`，失败也会释放号码。

