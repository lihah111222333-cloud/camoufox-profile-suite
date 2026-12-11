# camera/live — 本机 Apple Silicon 实时换脸管线（主力路线）

## 架构概览

```
CamCapture.app（Swift 独立签名 App，固定 Bundle ID = com.camoufoxstudio.capture）
  │  AVFoundation 1280×720@30fps → GPU/ImageIO JPEG q85
  ▼  TCP 127.0.0.1:18766（[4 字节大端长度][JPEG]，只推最新帧、慢读丢旧帧）
daemon.py（Python 3.12 venv，不直接打开摄像头）
  │  AsyncFaceTracker (det_10g CPU) + INSwapper (CoreML GPU) + 原帧高频残差回贴 (hf=0.60) + libjpeg-turbo q85
  ▼  HTTP 127.0.0.1:18765/stream.bin（[4B seq_le][4B len_le][JPEG]）
Camoufox 内核（bootstrap.sys.mjs → JSWindowActor → child.sys.mjs → canvas.captureStream(30)）
  └─ 3 秒收不到新帧或服务不可达 → 自动优雅回退 pack（预生成帧，不黑屏/不绿屏）
```

## 固定身份与 TCC 权限稳定性规则（必读）

macOS 摄像头 TCC 授权同时绑定 **Bundle ID + 代码签名（CDHash）+ 固定安装路径**：

- **Bundle ID**：`com.camoufoxstudio.capture`（固定，严禁修改）
- **固定安装路径**：`~/Library/Application Support/Camoufox/capture/CamCapture.app`
  （位于 `Camoufox Studio.app` 外部，避免 Studio 升级替换 bundle 导致 TCC 重置）
- **首次运行**：执行 `start_live.sh` 或 `open -a` 后系统会弹出 **「“CamCapture”想访问相机」**，必须手动点击 **「允许」**；授权后再次启动不再弹窗。
- **不要破坏授权**：
  - 不要移动 `CamCapture.app` 到其他目录；
  - 不要修改 `Info.plist` 中的 `CFBundleIdentifier`；
  - 不要手动随意重新 `codesign`——`bridge/build.sh` 已实现 **sha256 幂等校验**，二进制与 plist 未变时自动 `skip resign`，保护已有 TCC 授权不被重置。

## 构建与日常启停

```bash
# 1. 构建并安装到固定路径（重复运行若 sha256 未变会自动 skip resign）
bash camera/live/bridge/build.sh

# 2. 一键启动（启动 CamCapture.app → 等 READY → 启动换脸 daemon → 打印 FPS）
bash camera/live/start_live.sh

# 3. 停止全部服务（释放摄像头指示灯）
bash camera/live/stop_live.sh
```

### 常用探测与回退命令

```bash
# 检查 CamCapture 自身 TCC 授权状态（退出码 0=已授权，3=未授权/被拒）
open -W -a "$HOME/Library/Application Support/Camoufox/capture/CamCapture.app" \
  --args --check --check-out /tmp/facecam/camcapture-check.json && cat /tmp/facecam/camcapture-check.json

# 检查 CamCapture TCP 18766 是否正常吐帧（服务端切 live 前自动调用）
~/faceswap/venv/bin/python camera/live/daemon.py --probe-permission

# 验证 TCP 18766 帧协议（前 4 字节大端长度 + 第 5-6 字节 JPEG 头 ffd8）
nc 127.0.0.1 18766 | head -c 64 | xxd

# 在已获摄像头权限的宿主机环境中直接采集（回退方案）
~/faceswap/venv/bin/python camera/live/daemon.py --device 0 --source-face /Users/mima0000/Downloads/face.jpg
```

## 权限误拒恢复与常见故障

1. **误点「不允许」或权限异常**：
   - 打开 **系统设置 → 隐私与安全性 → 摄像头**，勾选 **CamCapture**；
   - 若列表中未出现或状态异常，执行重置后重新启动：
     ```bash
     tccutil reset Camera com.camoufoxstudio.capture
     bash camera/live/start_live.sh
     ```
2. **CamCapture 未运行 / 被杀掉**：
   - 内核在 `live` 模式下若 3 秒内未收到新帧（或 `127.0.0.1:18765` 不可达），会自动切换到 **`mode: "live-fallback"`** 并无缝播放现有 `pack` 预生成帧（不出现黑屏/绿屏），并在 Studio 面板展示实际生效模式与 `liveFallbackReason`。
   - 若需长期切回预生成帧路线，直接在 Studio 摄像头面板点击 **「预生成帧 (pack)」** 并重启对应环境即可。
