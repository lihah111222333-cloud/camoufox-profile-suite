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
