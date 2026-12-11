# 直接把伪摄像头注入指纹浏览器（不用 OBS）

## 为什么不用 OBS

macOS 的虚拟摄像头要靠 CoreMediaIO DAL 插件（OBS 那套），得装 App、点权限、还要开着采集窗口。
而 AdsPower 用的是 Chromium 内核（SunBrowser），Chromium 自带采集设备替换开关：

| 开关 | 作用 |
|---|---|
| `--use-fake-device-for-media-stream` | 启用替代采集设备 |
| `--use-file-for-fake-video-capture=FILE` | 用文件当摄像头，只认 `.y4m` / `.mjpeg` |
| `--use-fake-ui-for-media-stream` | 自动授权，不弹权限框 |

只要把这三个参数塞进浏览器的启动命令行，`getUserMedia` 拿到的就是我们的画面，
站点侧与真实摄像头无差别（deviceId/label 是 `fake_device_0`）。

AdsPower 提供了入口：本地 API `/api/v1/browser/start` 的 `launch_args` 参数，
app.asar 里确认会走 `mergeBrowserArgs(args, launchArgs)` 合并进 Chromium 命令行。

## 现成素材

| 文件 | 规格 | 用途 |
|---|---|---|
| `../assets/fake_cam.mjpeg` | 640×480 / 30fps / 20s / 5.4 MB | 首选，体积小 |
| `../assets/fake_cam.y4m` | 640×480 / 30fps / 20s / 264 MB | 备选，未压缩，色度更干净 |

两个都来自 `loop.mp4`（无缝接环，接缝跳变 3.11 ≈ 内部帧差 3.13）。

## 用法

```bash
# 1. 启动注入（api-key 在 AdsPower 客户端 → 设置/API 面板）
export ADS_KEY='你的_api_key'
export ADS_USER='环境 user_id'
bash inject.sh

# 2. 验证：浏览器打开下面这个地址，页面会自动抓一帧回传并和参考帧比对
python3 probe.py --port 18080
#   浏览器访问 http://127.0.0.1:18080/
#   终端会打印 与参考帧平均差（<12 即注入生效）✅

# 3. 关闭环境
ADS_STOP=1 bash inject.sh
```

## 兜底：不经 AdsPower，直接起内核

没有 api-key 时，可以用 AdsPower 自带的 SunBrowser 直接带参数启动（会跳过该环境的指纹注入）：

```bash
APP=/Volumes/hello/PrivacyData/adspower_global/cwd_global/chrome_151/SunBrowser.app
open -na "$APP" --args \
  --user-data-dir="$HOME/fcprof" \
  --use-fake-device-for-media-stream \
  --use-fake-ui-for-media-stream \
  --use-file-for-fake-video-capture=/Volumes/hello/wj/gmail-account-creator/facecam/fake_cam.mjpeg
```

## 换成动态源

伪摄像头文件是静态的。要让它跟着远端推理变化，两条路：

1. **定时换文件**：远端生成新片段 → `rsync` 覆盖 `fake_cam.mjpeg` → 重开环境（Chromium 只在启动时读文件）。
2. **CDP 实时注入**：用 `Page.addScriptToEvaluateOnNewDocument` 覆盖 `getUserMedia`，
   返回 `canvas.captureStream()` 喂远端来的帧，可做到 30fps 实时、不重启浏览器。
   这条路要拿到环境的 `ws` 调试地址（`inject.sh` 会打印）。
