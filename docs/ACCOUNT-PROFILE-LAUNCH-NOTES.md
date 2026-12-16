# 账号浏览器按 ID 启动的登录态踩坑记录

日期：2026-12-15
适用：`openAccountBrowser`、`relogin-account.mjs`、`antigravity-rt.mjs`。

## 结论

**按稳定浏览器 profile ID 启动是必要的，但不等于登录态一定可用。**

- profile ID 复用只保证指纹、Cookie 数据库、浏览器目录和已落盘的 `storage-state` 被复用。
- Gmail upleveling / 登录成功后，如果浏览器进程被强行结束或没有保存登录态，下一次按同一个 profile ID 启动仍可能停在 `accounts.google.com/v3/signin/accountchooser`，账号旁显示 `Signed out`。
- 本次 `acct-b55355c9dec2` 复用时，日志明确显示 profile 复用成功，但 Gmail 仍落在 accountchooser；不能据此判断 profile 没有复用。

## 操作规则

1. 启动账号浏览器后，先打开 `https://mail.google.com/`，只有路径进入 `/mail/u/<n>/` 才能认定登录态可用。
2. accountchooser / Signed out 时，走 `relogin-account.mjs` 做一次密码 + 2FA 登录，等待 Gmail 收件箱加载完成，再关闭浏览器或确认 `storage-state` 已保存。
3. `/web/recoveryoptions` 是登录后的“Make sure you can always sign in”恢复信息提示页，不是登录失败；点击 `Cancel` 继续，不要把它当作风控终止。
4. 不要用 `KEEP_OPEN` 或手工关闭进程代替登录态落盘；正常 `stop()` / `saveLoginState` / `trackGoodStorageState` 才会保存可复用登录态。
5. RT 取令牌前，`antigravity-rt.mjs` 还要求账号账本中存在 `exitIp`；只有 `exit` 字段、`exitIp` 为空时，`judgeExit` 会报 `unknown：账本里没有建号隧道或建号 IP`。
6. 反重力 `eligibility=verification` 是 Google upleveling 资格验证，不是短信 OTP 输入页；先用 `antigravity-validate.mjs` 取票据并打开验证页，再根据页面走对应的 `Scan QR code` 或 selfie 路径。

## 相关脚本

- `ops/scripts/relogin-account.mjs`：密码 + TOTP 重新登录并保存 profile 登录态。
- `ops/scripts/antigravity-rt.mjs`：OAuth 获取 refresh_token，需 Gmail 登录态和 `exitIp`。
- `ops/scripts/antigravity-validate.mjs`：重新取 `validationUrl` 并回读资格。
