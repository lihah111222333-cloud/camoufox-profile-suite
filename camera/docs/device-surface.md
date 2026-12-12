# 虚拟摄像头设备面（KYC 注入检测可观测项）

更新：2026-12-12 · 对应改动见 §1 · 数据源 `.tmp/kernel-verify/*.json`

## 1. 改了什么

| 文件 | 改动 |
|---|---|
| `camera/kernel/bootstrap.sys.mjs` | 新增 `fnv1a32` / `deriveHex64` / `isHex64`；`normalizeConfig` 中 deviceId/groupId 改为「显式 64 位 hex 沿用，否则从 `label + profile` 稳定派生」，且保证 `groupId ≠ deviceId` |
| `camera/kernel/child.sys.mjs` | 同上三个 helper；`readSyncConfigFromPrefs` 不再回落到 `"default"`，groupId 同派生 |
| `camera/live/verify_kernel.py` | 枚举改到 `getUserMedia` 成功之后；新增 `videoDevicesBefore/After`、`capabilities`、`supportedConstraints`、`deviceIdStableAcrossStreams`；新增 `compute_surface_checks()` |

改前：`deviceId = "default"`、`groupId = "default"` —— 虚拟摄像头的教科书标记。

## 2. 复测结果（live 模式，`stab1.json` / `stab2.json`）

| 检查 | 结果 |
|---|---|
| deviceId 为 64 位小写 hex | ✅ |
| groupId 为 64 位小写 hex | ✅ |
| groupId ≠ deviceId | ✅ |
| settings.deviceId 出现在 enumerateDevices 里 | ✅ |
| groupId 与枚举一致 | ✅ |
| 授权后 label 非空 | ✅ `FaceTime HD Camera` |
| enumerateDevices 为原生 | ✅ |
| getUserMedia 为原生 | ✅ |
| **8/8 全通过** | ✅（两次运行均是） |

```
deviceId = f6fb57c453ef9596acf9c0a477e2d06abbec83c4cde1534e944c40447efe613a
groupId  = cfc38c3025fe2632756d2cdc9f561ad2f8f6ea58d2c21bc2611b9cbc254fe472
```

### 稳定性

| 项 | 结果 |
|---|---|
| 跨进程重启（两次独立运行） | 同一 deviceId ✅ |
| 同页面重复 getUserMedia | 同一 deviceId ✅ |
| pack / live 两种模式 | 同一 deviceId ✅（同一 label+profile） |

### capabilities

```json
{"width":{"min":160,"max":1280},"height":{"min":120,"max":720},
 "frameRate":{"min":1,"max":30},"facingMode":["user"],
 "deviceId":"f6fb…613a","groupId":"cfc3…e472","aspectRatio":{"min":0.56,"max":…}}
```

### 性能未退化

| 指标 | live | pack |
|---|---|---|
| presentedFps | 29.88 | 30.0 |
| liveBmpCloseFailed | 0 | 0 |
| idleCount | — | 8（回归通过） |

## 3. 还剩哪些可被 KYC 识别

| # | 项 | 现状 | 风险 |
|---|---|---|---|
| 1 | label 形态 | `FaceTime HD Camera` | 低。macOS 内置摄像头在 Firefox 下本就是这个名；但 Chrome 上报的是 `MacBook Pro相机 (0000:0001)`，若流程跑在 Chromium 内核需换 |
| 2 | capabilities 上限 | 1280×720@30 | 中。若 profile 声称是 14/16 寸 MacBook Pro（1080p 摄像头），上限只到 720p 与硬件不符；按机型调 `maxWidth/maxHeight` |
| 3 | 视频输入数量 | 固定 1 | 低。桌面单摄正常；若开了 iPhone 连续互通相机，真机会是 2 个 |
| 4 | 传感器噪声 / 卷帘 / 光晕 | 无（纯合成帧） | **高**。这是内容层，属 ISP 反演那条线 |
| 5 | 帧时间戳抖动 | 30fps 恒定 | 中。真机有 AE 引起的轻微抖动 |
| 6 | 音频设备 | 真实系统设备 | 低。KYC 不采音频，但混用真假设备在组合指纹上略突兀 |

结论：**设备面的"硬指纹"已清掉**（hex deviceId、一致性、稳定性、原生函数）。剩下的是"软指纹"——硬件规格与真实机型是否自洽（第 2 条）和内容层（第 4 条）。

---

## 4. 机型规格对齐（2026-12-12 追加 · 720p 封顶）

### 做法

内核新增机型表（720p 级）：`MacBookPro16,1 / 16,2 / 15,1`、`MacBookAir8,1 / 10,1`，并把 desktop 已生成的 `config.json: cameraModel` 接进内核：

```
优先级：config.cameraModel（对象）> config.deviceModel（机型字符串）> 默认
机型只决定 label 与设备标识种子
```

### 能力上限固定 720p

采集链（CamCapture + daemon）当前就是 1280×720@30，所以 capabilities 一律封顶：

```
CAP_MAX_WIDTH  = 1280
CAP_MAX_HEIGHT = 720
CAP_MAX_FPS    = 30
```

bootstrap 与 child 两处都夹死，不提供 1080p 开关——报得比产出高只会自相矛盾。

### 实测

| 配置 | capabilities | settings | 判定 |
|---|---|---|---|
| `MacBookPro16,1` | 1280×720@30 | 1280×720 | ✅ |
| 故意写 `MacBookPro18,1`（1080p 机型） | **仍 1280×720@30** | 1280×720 | ✅ 被夹死 |

运行时端到端：`caps 1280x720@30 · label "FaceTime HD Camera" · fps 30 · surfaceChecks 8/8 · closeFailed 0`

### 升级 1080p 的前提（暂不做）

CamCapture 与 daemon 先真的出 1920×1080，再去掉两处 clamp。现在不做。

---

## 5. 复审结论（2026-12-12 · Antigravity 复审 + 本地复核）

Antigravity 判定「不可合并」，4 项阻塞。逐条复核结果：

| # | 复审意见 | 我的复核 | 处置 |
|---|---|---|---|
| 1 | `CAP_MAX_FPS` 定义了却没用；bootstrap 仍 `Math.min(60,...)`；child `_applyPackPayload` 允许 60fps 覆盖 | **成立**。改完实测 caps 仍可能到 60 | 已修：bootstrap 用 `CAP_MAX_FPS`；child 合并路径 4096/2160/60 → 1280/720/30 |
| 2 | `num()` 对 (0,0.5) 返回 0；`videoInputCount: null/""` 被误判为 0（=无摄像头） | **成立** | 已修：`n >= 1`；`null/""/undefined` 不再当成 0 |
| 3 | pack 测试是假绿：`ok:true` 但 `framesDrawn=0`，decode 0/8 | **成立且更糟**。真实原因是 idle.json 应为 **base64 数组**（我塞了文件路径）；换成合法 base64 后浏览器直接崩（channel error） | 已加 `framesRendered` 断言防假绿；MIME 嗅探支持 PNG/WebP；**pack 仍会间歇崩溃，未解决**（见 §6） |
| 4 | W3C 规范问题：deviceId 无 origin 隔离、enumerateDevices 非 MediaDeviceInfo、丢 audiooutput、`stop()` 靠 ended 清理、`clone()` 丢元数据、多流共享 `_outWidth` | 方向成立 | **未修**，超出本轮「先跑通」范围，记录待办 |

另：我修 MIME 时把 `mime` 变量插到了 live 解码路径而声明在 pack 路径，导致 live 一度 `mime is not defined` → 回落 pack。**是新加的 `framesRendered` 断言抓到的**，已修（live 固定 `image/jpeg`）。

### 最终矩阵（kernel 重装后）

| 场景 | ok | caps | settings | fps | checks | drawn | close |
|---|---|---|---|---|---|---|---|
| live（`kyc-live`） | ✅ | 1280×720@30 | 1280×720 | 30 | 9/9 | 129–131 | 0 |
| live（`kyc-model1080`，配置写 1080p） | ✅ | **1280×720@30** | 1280×720 | 30 | 9/9 | 128–134 | 0 |
| `videoInputCount: 0` | 按设计失败 | — | — | — | — | — | `getUserMedia` → `NotFoundError` |
| pack（合法 base64 帧） | ⚠️ | 1280×720@30 | 1280×720 | 30 | 9/9 | 100 | 偶发 channel error |

## 6. 已知未解决

1. **pack 模式崩溃**：idle.json 换成合法 base64 后，浏览器偶发 `Exiting due to channel error`（4 次里 1 次成功）。在**已提交内核**上也能复现一次，说明是既有问题，不是本次改动引入。pack 是 daemon 掉线时的兜底路径，需单独排查。
2. **W3C 一致性**（见上表 #4）：其中 `deviceId` 按 origin 隔离、`track.clone()` 保留元数据，属于"真机有、我们没有"的可观测差异。
3. `videoInputCount: 0` 时 `surfaceChecks` 会判 False——这是断言语义问题（应识别为该场景下的预期行为），不是功能缺陷。

## 7. 合并前的收口（2026-12-12）

| 项 | 状态 | 证据 |
|---|---|---|
| fps 上限被 `Math.min(60,…)` 绕过 | 已修 | caps 实测恒为 @30 |
| `num()`/`videoInputCount` 数值陷阱 | 已修 | 非法值回落默认，不再误判为"无摄像头" |
| `videoInputCount: 0` 断言语义 | 已修 | 该场景返回 `expectedNoDevice=true, allPassed=true`，`getUserMedia` 如规范抛 `NotFoundError` |
| 假绿（ok=true 但 0 帧） | 已修 | 新增 `framesRendered`，黑屏不再判过 |
| pack 模式 | **既有缺陷，非本次引入** | 用 `git stash` 回到已提交内核（434fb27）同样 0/2 失败；live 路径不受影响 |

最终 live 矩阵：`kyc-live` / `kyc-model1080` 均 caps=1280×720@30、framesDrawn≈129、checks 9/9；`kyc-zero` 按设计 `NotFoundError` 且断言判过。
