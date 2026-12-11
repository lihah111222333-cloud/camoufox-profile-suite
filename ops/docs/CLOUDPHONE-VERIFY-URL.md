# 云手机打开 Google 验证 URL 读号码 —— 已走到哪、卡在哪

> 2026-12-11 夜间实测记录。目标：用云手机（Android 15 / redfinger）打开 `accounts.google.com/devicephoneverification/…`
> 把「目标号码 + 短信正文」读出来，替代真机扫码与桌面浏览器读码。

## 一、已打通的部分（都有实测证据）

| 环节 | 状态 | 证据 |
| :--- | :--- | :--- |
| 云手机经自建隧道出网 | ✅ | netd 出口 == Mac 侧出口（多次一致，如 183.80.97.149 / 14.167.160.240） |
| 云手机打开验证 URL | ✅ | `Intent { act=VIEW dat=https://accounts.google.com/... pkg=com.android.chrome }` 成功，页面落到 `/devicephoneverification/consent` |
| 读屏拿到页面正文 | ✅ | dump 出 `Verify your phone number` / `Send SMS` / `Google needs to verify your phone number…` |
| 屏幕尺寸换算 | ✅ | `wm size` = 720x1280（早期用 540/1500 的滑动坐标全部落在屏幕外） |

## 二、卡点：按钮在无障碍树里，但 bounds 恒为 [0,0][0,0]

```
grep -o '<node[^>]*>' /sdcard/g1.xml | grep -F 'Send SMS'
→ <node index="0" text="Send SMS" class="android.widget.Button" package="com.android.chrome"
        clickable="true" enabled="true" bounds="[0,0][0,0]" />
```

**元素存在、clickable=true、enabled=true，但布局框是 0 —— Chrome WebView 常见现象。
坐标点击（`input tap`）对 0 bounds 无效；按屏幕真实分辨率滚动（`input swipe 360 960 360 320 400`）后重 dump 仍为 0。**

## 三、已排除的错误假设（都实测证伪）

| 假设 | 实测结论 |
| :--- | :--- |
| dump 为空是页面没渲染 | ❌ 错。是 `cat` 整份 XML 回传被 taskResult 截断；设备侧 grep 后正常 |
| dump 为空是 Chrome 首启弹窗挡住 | ⚠ 部分对。`Enhanced ad privacy` 弹窗确实会挡，但点掉后仍会遇到 bounds=0 |
| 按钮出现晚，多 dump 几次就有 | ⚠ 部分对。正文 10~20 秒后才出；但按钮出现后仍是 0 bounds |
| 取坐标时重新 dump 导致按钮消失 | ⚠ 部分对。改为复用「发现按钮那份 XML」后，节点能取到，但 bounds 仍是 0 |
| 滑动坐标没问题 | ❌ 错。早期用 540/1500，超出 720x1280 屏，等于没滚 |

## 四、还剩的候选手段（未验证）

1. **键盘导航**：`input keyevent 111(ESC)` 让焦点离开地址栏 → `KEYCODE_TAB × N` 逐个聚焦 → `KEYCODE_ENTER`。
   代码已写入 `cloudphone-gate.mjs` 的 bounds=0 分支，但因为节点取值偶发失败，尚未真正跑到底。
2. **换 Chrome 版本 / 用 WebView 壳**：老版本 Chrome 对 WebView 无障碍布局更完整。
3. **让 URL 以 universal link 打开 YouTube 原生页**：走原生按钮而非 WebView，但 Android 侧受 Play Integrity 限制（历史实测走不通）。

## 五、结论与建议

- **云手机「打开 URL + 读正文」已成立**，只差「点一下 Send SMS」这一步的点击手段。
- 该步骤属于 Android WebView 无障碍布局问题，不是脚本逻辑错误。
- 稳妥做法：**主路径仍用真机扫码（账本 3/3 成功）；云手机点击作为并行优化项，不阻塞出号。**

## 六、代码位置

- `ops/scripts/cloudphone-gate.mjs`：`openAndReadTarget(url)` —— 打开 URL、轮询 dump、点按钮、读 Messaging、解析号码与正文。
- `ops/scripts/cloudphone-proxy.mjs`：给云手机配同出口代理（选隧道→验出口→下发 netd→设系统代理）。
- `ops/docs/CLOUDPHONE-NETD-PROXY.md`：代理那五个坑。

## 十一、关键发现：送达延迟 vs token 寿命（2026-12-11 06:49）

**现象**：任务表里明明有 `delivered`，但桌面页面始终没推进，最终判失败。

**归因**：
- Google 的验证 token 实际安全窗口只有 1~2 分钟；
- phone-edge 的 `delivered` 常常在 180~300 秒后才回执；
- 也就是说 **短信到达时 Google 那侧的会话已经失效**，页面自然不推进。

**结论**：这条链路真正的要求不是「送达」，而是「**2 分钟内送达**」。
现有卡池里大部分设备满足不了，所以表现为「delivered 但页面不动」。

**下一步该做的**：
1. 记录每台卡的「建单 → delivered」耗时分布，筛出 <90 秒的快卡；
2. 只用快卡，不做全池轮转；
3. 判定仍以「页面推进」为唯一成功信号；
4. 若某时段没有任何快卡，换时段重跑，而不是继续烧单。

