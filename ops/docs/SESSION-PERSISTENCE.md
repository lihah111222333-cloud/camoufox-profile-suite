# 登录态持久化铁律（2026-12-11 用户明确要求）

## 一、为什么会有这条规则

camoufox 跑在 Playwright 的**临时 profile 目录**里：

```
/var/folders/.../T/playwright_firefoxdev_profile-XXXX
```

cookie 只存在这个临时目录中。只有**我们的代码优雅退出**（调用 `browser.stop()`，
内部执行 `saveStorageState()`）时，才会写回到：

```
~/.local/state/gmail-account-creator/profiles/<profileId>/storage-state.json
```

**强杀进程（kill -9 / 直接关窗口 / pkill）→ 临时目录被清理 → 登录态彻底丢失，
下次打开就是"未登录"，还得重新过密码 + TOTP + reCAPTCHA。**

## 二、规则（写死在所有脚本里）

1. **结束一律优雅退出**：`await b.stop()`，放在 `finally` 里，任何异常都要走到
2. **禁止强杀**：不用 `kill -9`、不 `pkill -f camoufox`、不直接点窗口红叉
3. **信号处理**：进程收到 SIGINT / SIGTERM / SIGHUP 时，先 `stop()` 再退出
4. **周期落盘**：常驻脚本每 2 分钟主动 `saveStorageState()` 一次，
   意外中断最多丢最后 2 分钟
5. **双份备份**：落盘后同步一份到 `~/pojia-backups/sessions/<profileId>.json`（600 权限）

## 三、已验证的实现

| 文件 | 状态 |
| :--- | :--- |
| `ops/scripts/open-account.mjs` | 已实现：信号处理 + 2 分钟周期落盘 + 注入已存 cookie |
| `/tmp/batch_sms.mjs`（批量 runner） | `finally { A.stop(); B.stop(); }` 已有 |

## 四、实测数据（2026-12-11 17:30）

从运行中的临时 profile 导出 cookie：

```
cookie 总数 36 | google 域名 36 | 含 SID 是
→ ~/.local/state/gmail-account-creator/profiles/acct-0cb4e460c0c3/storage-state.json
→ ~/pojia-backups/sessions/acct-0cb4e460c0c3.json
```

## 五、下次打开账号的正确姿势

```bash
V_EMAIL=jta158038@gmail.com V_SN=F4GV3K76HG6Y node ops/scripts/open-account.mjs
```

预期：注入 36 条 cookie → `mail.google.com` 直接进收件箱（`/mail/u/0/`），
不需要重新输密码，也不会触发 reCAPTCHA（前提是 IP 没变太多）。

