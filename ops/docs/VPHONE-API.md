# vphone 虚拟机 API（实测可用）

> 2026-12-11 打通。用于把 vphone（iOS 26.6.1 / jb 变体）当可编程真机使用：
> 开 URL、读屏、装 bootstrap、端口转发。

## 一、Token 在哪

```
ps eww -p <vphone-cli 或 vphone-vm 的 pid> | tr ' ' '\n' | grep -i token
→ VPHONE_API_TOKEN=pojia-qlab-2026-1209-token
```

**注意：不在任何配置文件里（`~/.vphone/**`、launchpad 的 UserDefaults 都没有）。
只存在于进程环境变量中，所以配置文件翻遍也找不到。**

API 监听：`127.0.0.1:8765`（由 `vphone-cli vm launch <name> --api-listen` 指定）。

## 二、鉴权

```bash
T='pojia-qlab-2026-1209-token'
curl -H "Authorization: Bearer $T" http://127.0.0.1:8765/v1/health
```

- `Authorization: Bearer <token>` ✅ 生效
- `X-Api-Token` ❌ 401
- 裸 token 当 Authorization ❌ 401

## 三、已验证的端点

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| GET | `/v1/health` | api_version + capabilities 清单 |
| GET | `/v1/device` | 设备信息（battery / boot_session_uuid…） |
| GET | `/v1/device/screen` | 屏幕元信息：`{width:393,height:852,scale:3,locked:false,orientation:0}` |
| GET | `/v1/apps` | 已安装应用列表（含 bundle_id / bundle_path） |
| POST | `/v1/apps/launch` | 启动应用：`{"bundle_id":"com.apple.mobilesafari"}` → `{frontmost_verified:true,pid:...}` |
| GET | `/v1/files?path=<abs>` | 读宿主文件；`/v1/files/content?path=...` 同义 |
| GET | `/v1/clipboard` | 剪贴板状态（has_text / has_image / items） |
| GET | `/v1/keychain` | keychain 条目计数与诊断 |
| GET | `/v1/location` | 定位状态（未开启时报 `location_services_off`） |
| POST | `/v1/bootstrap/install` | 装越狱引导，需 `layout` 参数 |
| WS | `/v1/host/screen` | 屏幕流（HTTP GET 会返回 `upgrade_required`） |

## 四、能力清单（来自 /v1/health）

```
touch, touch2, touch_edge, hid, apps, ota_system_apps, url, files, clipboard,
location, keychain, keychain_edit, ipa_install, bootstrap_install,
bootstrap_packages, bootstrap_uninstall, port_forward, camera, screenshot,
device_info, display, display_layout, display_capture_active,
display_orientation, display_auto_lock, device_pose, screen_unlock, audio,
input_gestures, ui_inspection, processes, services, service_profile,
service_kickstart, logs, network_capture
```

**含义：触控（touch/hid）、开 URL（url）、截图（screenshot）、UI 检查（ui_inspection）、
装 bootstrap、端口转发 —— 全都支持。剩下的工作是把路由名找出来。**

## 五、待补齐的路由

已知存在但还没试出确切路径：`touch` / `screenshot` / `url` / `ui_inspection` / `processes`。

已知命名规律：`/v1/<能力组>` + `/v1/<组>/<动作>`，例如 `/v1/apps` + `/v1/apps/launch`。
建议按这个规律继续试：`/v1/device/screenshot`、`/v1/touch/tap`、`/v1/url/open`、
`/v1/ui/tree`、`/v1/processes/list` 等。

## 六、网络与出口

- 客机 NAT：`192.168.64.2`，网关 `192.168.64.1`（= Mac 宿主机 bridge100）
- 客机代理已配置为 `192.168.64.1:8888`（Mac 上的 http2socks）
- **实测**：客机 Safari 打开 ipinfo.io/ip 显示 `14.191.101.173`，与 Mac 侧经 8888 的出口一致
- 因此「vphone 与指纹浏览器同出口 IP」成立；打不开页面时先查宿主 8888 的上游隧道是否活着，
  不要去重做客机代理配置

## 七、UI 操控的已知限制

- **窗口截屏可用**：`screencapture -R<窗口区域>`（窗口位置由 System Events 取，如 `1201,49,399,917`）
- **真实鼠标点击可用**：Quartz `CGEventCreateMouseEvent` + `CGEventPost`（System Events 的 click at 对 Metal 渲染表面无效）
- **键盘输入不可用**：AppleScript `keystroke` 与 CGEvent Unicode 输入打进客机都会变成 `aaaa…`
  → 需要走 API 的 `url` 能力或剪贴板路径

## 八、实测新增：两个关键端点（2026-12-11 最后一轮）

### 1. 用 Safari 打开任意 URL（不需要键盘输入）

```bash
curl -X POST -H "Authorization: Bearer $T" -H 'content-type: application/json' \
  -d '{"bundle_id":"com.apple.mobilesafari","url":"https://example.com"}' \
  http://127.0.0.1:8765/v1/apps/launch
# -> {"result":{"frontmost_verified":false,"pid":1134}}
```

**实测截图确认：Safari 真的打开了 example.com。**
（`frontmost_verified:false` 不代表失败，只表示当前已在前台无需再置前。）

**这条解决了「键盘打不进客机」的问题 —— 验证链接可以直接推给客机。**

### 2. 真实触控

```bash
curl -X POST -H "Authorization: Bearer $T" -H 'content-type: application/json' \
  -d '{"phase":"down","x":196,"y":700}' http://127.0.0.1:8765/v1/input/touch
curl -X POST -H "Authorization: Bearer $T" -H 'content-type: application/json' \
  -d '{"phase":"up","x":196,"y":700}'   http://127.0.0.1:8765/v1/input/touch
```

坐标是设备坐标系（`GET /v1/device/screen` 给的 393x852），不是窗口坐标。

## 九、已封装的脚本

`ops/scripts/vphone-gate.mjs`：

```js
import { token, health, screenInfo, openUrl, capture, tapDevice, toWindowPoint } from './vphone-gate.mjs';
await openUrl('https://…');        // Safari 打开链接
capture('/tmp/vphone.png');        // 截 vphone 窗口
await tapDevice(196, 700);         // 设备坐标真实点击
```

- `token()` 自动从 vphone 进程环境变量里取，不需要手工传
- `windowGeometry()` / `toWindowPoint()` 处理窗口位置与标题栏偏移

## 十、下一步（vphone 出码闸）

1. 桌面注册拿到 crossflow URL
2. `openUrl(url)` 推到客机 Safari
3. `capture()` + OCR 找到 "Send SMS" 按钮的设备坐标
4. `tapDevice(x, y)` 点击
5. 再次 `capture()` + OCR 读 `+<号码>` 与 `Send this message without editing. (xxxx)`
6. 卡池发短信 → 桌面页面推进

