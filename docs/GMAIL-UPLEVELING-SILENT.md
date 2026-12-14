# Gmail upleveling 静默验证

## 用途

账号注册、2FA 完成后，Gmail 可能停在 Google upleveling 验证页。此流程自动处理：

1. 打开账号专属 profile 的 Gmail。
2. 如已在收件箱，直接成功。
3. 如到 upleveling selection，点手机验证入口。
4. 在 QR 页截图并用 jsQR 解出真正的
   `accounts.google.com/devicephoneverification/begin?...` 链接。
5. 调用本机 YTVerify 的 `/sv2`（隐藏 WKWebView）。
6. 轮询 `/sv2/state`；如果进入 `sms_required`，通过 phone-edge 设备池下发短信并继续等。
7. 等 Gmail 自动进入 `/mail/u/`，写入 `gmailOk:true`。

## 直接运行

```bash
cd camoufox-profile-suite
V_EMAIL='账号@gmail.com' \
PHONE_EDGE_BASE='http://127.0.0.1:18082' \
YTV_CTRL='http://127.0.0.1:19081' \
FARM_HEADLESS=0 \
npm run gmail:upleveling
```

本地可见窗口默认打开；无人值守可设 `FARM_HEADLESS=1`。

## 自动串入注册流程

`ops/scripts/qr-only.mjs` 现在会自动完成两段扫码：

1. 出码后直接调用 `verifyQrWithPlugin`，把注册二维码喂给 `/sv2`；
2. `finishSignup`、2FA 绑定后调用 `verifyGmailUpleveling`，再处理 Gmail upleveling。

因此本地具备插件控制面时，整条流程不再需要在两个二维码页之间人工切脚本；插件不可用时仍保留手动扫码窗口。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `V_EMAIL` | 必填 | 账号邮箱 |
| `PHONE_EDGE_BASE` | `http://127.0.0.1:18082` | 短信设备池 / 隧道 API |
| `YTV_CTRL` | `http://127.0.0.1:19081` | 手机插件控制面 |
| `V_SN` / `EXIT_SN` | 账本 exit | 强制指定出口隧道 |
| `EXIT_ENTRY` | 自动解析 | 直接给 socks 入口，绕过隧道 API |
| `FARM_HEADLESS` | `0` | 设为 1 可无头 |
| `GMAIL_QR_TIMEOUT_MS` | 900000 | 等待 /sv2 的总时长 |

## 失败判定

- `plugin_unavailable`：手机插件未启动或 YouTube 未加载。
- `qr-decode-failed`：QR 截图未解出，重跑即可。
- `sv2-timeout` / `sv2-error`：看 `/sv2/state.log`，不要猜。
- `sms-send-failed`：phone-edge 502 或设备池无可用设备；重试。
- `inbox-not-reached`：sv2 已 done 但 Gmail 未推进；先刷新 Gmail 页面再排查。

## 运行要求

- 手机与浏览器使用同一出口（同一建号隧道）。
- 插件需 v51 或以上，控制面开启。
- 浏览器 profile 必须在正常关闭时保存登录态；脚本退出统一走
  `saveLoginState + session.stop()`。
- 同一台用于扫码的 iPhone 有 Google 验证次数上限。达到后浏览器会显示
  `Try using another device to verify`，脚本以 `device-quota` 退出；需要换设备或等冷却。
  这不是二维码/插件链路错误。
