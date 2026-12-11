# camera —— 摄像头 / 换脸 / 虚拟摄像头子模块

一张源脸图 → 生成会动的画面流 → 直接注入指纹浏览器（AdsPower / SunBrowser）的摄像头。
可跑在本机，也可跑在 GB10（DGX Spark）集群上，按带宽/延迟自动选路。

```
源图 ──▶ 帧库生成 ──▶ H.264 推流 ──▶ 本机解码 ──▶ 指纹浏览器的摄像头
                    └─ 或 diffusion 录播素材包（camera/live/diffusion_swap.py，真实动作+重绘身份）
```

## 目录

| 路径 | 内容 |
|---|---|
| `scripts/` | 全部可执行脚本（服务端、边缘端、帧库生成、部署） |
| `configs/` | 线上 systemd / netd / nftables 配置留档，见 [configs/README.md](configs/README.md) |
| `browser_camera/` | 浏览器摄像头注入 + 自检，见 [browser_camera/README.md](browser_camera/README.md) |
| `assets/` | 大素材（帧库、成片、伪摄像头文件），不入版本库 |
| [RUNBOOK.md](RUNBOOK.md) | 拓扑、端点、启停、踩坑记录 |

## 脚本

| 脚本 | 作用 |
|---|---|
| `scripts/serve.py` | 帧流服务：`/health` `/stream.mjpg` `/stream.h264` `/frame.jpg` `/swap` |
| `scripts/edge_client.py` | 本机边缘端：采集→裁脸→上行→收块→羽化贴回→虚拟摄像头 |
| `scripts/make_loop.py` | 成片 → 无缝循环帧库（首尾交叉淡化 + 逐帧噪声/抖动） |
| `scripts/one_image_motion.py` | 单图 → 呼吸/微晃/曝气的 2D 微动帧库（档位 1） |
| `live/diffusion_swap.py` | 录制真实动作 + diffusion 重绘身份 → 272 帧 pack（含 `pack_ops` 校验/manifest/原子切换） |
| `scripts/feed_vcam.py` | 本机把帧库推进虚拟摄像头（含反重复周期） |
| `scripts/pull_vcam.py` | 从远端拉 MJPEG 推进本机虚拟摄像头 |
| `scripts/deploy_node.sh` | 任意 GB10 节点幂等部署（含 cuDNN shim） |
| `scripts/run.sh` | 服务守护循环（已被 systemd 单元取代，保留作应急） |
| `browser_camera/inject.sh` | 通过 AdsPower `launch_args` 注入伪摄像头 |
| `browser_camera/probe.py` | 自检页：抓一帧回传，与参考帧比对确认注入生效 |

## 关键实测数字

| 指标 | 值 |
|---|---|
| 720p30 MJPEG | 12–24 fps / 10–20 Mbps |
| **720p30 H.264** | **26.1 fps / 1.84 Mbps**（11 倍节省，157 AU 全解码通过） |
| 64 KB 微字典（JPEG 小块） | 再省 9.5% |
| 64 KB 微字典（raw 小块） | 再省 2.0% |
| 再压一层 H.264 | 4.4%（不值得） |
| 帧库无缝接环 | 接缝跳变 3.11 ≈ 内部帧差 3.13 |

## 快速开始

```bash
# 1. 生成帧库（单图 20 秒，720p）
python3 scripts/one_image_motion.py --img SOURCE_FACE.jpg --out assets/still.npy --sec 20

# 2. 起服务（本机或 GB10）
python3 scripts/serve.py --npy assets/still.npy --port 8089 --bind 0.0.0.0

# 3. 注入浏览器摄像头
cd browser_camera
ADS_KEY=xxx ADS_USER=yyy bash inject.sh
```

节点部署与运维见 [RUNBOOK.md](RUNBOOK.md)。

## 接入本仓库的指纹浏览器（Camoufox）

不要用 OBS，也不需要系统虚拟摄像头。仓库里的"虚拟摄像头"是**设备枚举层的原生伪造**
（`camoufox/dist/fingerprints.js` 的 `mediaDevices:webcams / webcamLabels / webcamGroups`），
它决定站点看到几个摄像头、叫什么名字；像素由我们注入。

关键约束：`fingerprint/src/camoufox/coherence-auditor.js:1609` 会校验
`MediaDevices.prototype.enumerateDevices` 是原生函数 —— 所以：

- `enumerateDevices` **一律不碰**，继续由 Camoufox 原生伪造 → 审计通过；
- 只覆盖 `navigator.mediaDevices.getUserMedia`，返回 `canvas.captureStream()`。

### 三种来源

| 模式 | 用途 | 说明 |
|---|---|---|
| `image` | 上传一张图 | 内联成 data URL，叠加呼吸缩放、两轴慢漂、曝光呼吸、逐帧噪声，避免"死图" |
| `frames` | 远端帧源 | 指向 `serve.py` 的 `/frame.jpg`，可随推理实时变化 |
| `off` | 默认 | 完全惰性，行为与改动前一致 |

### 环境级配置

```bash
# 上传图片（会内联进 sources.json）
node camera/inject/set-source.mjs --profile acc001 --image face.jpg --fps 30 --size 1280x720

# 指向远端帧源
node camera/inject/set-source.mjs --profile acc001 --url http://192.168.3.11:8089/frame.jpg

# 关闭 / 查看
node camera/inject/set-source.mjs --profile acc001 --off
node camera/inject/set-source.mjs --list
```

环境下次启动时由 `fingerprint/src/camoufox/profile.js` 的 `bindContext` 钩子自动注入，
按 `profileName / name / id` 匹配，无需重启服务。

### 打包与部署布局（唯一口径）

源码只写在仓库的 `camera/inject/`，但**所有产出物里模块一律叫 `shared/camera-inject/*.mjs`**：

| 产出物 | 脚本 | 落地路径 |
|---|---|---|
| 客户端热更新补丁 | `ops/scripts/publish-app-release.mjs --pack-patch` | tarball 内 `shared/camera-inject/` → 安装到 `<app>/Contents/Resources/resources/suite/shared/camera-inject/` |
| 云端热更 tarball | `ops/scripts/publish-cloud-release.mjs` | `/opt/camoufox-cloud/shared/camera-inject/` |
| macOS App 包 | `fingerprint/desktop/scripts/stage-resources.mjs` | `Resources/resources/suite/shared/camera-inject/` |

- `sources.json` 是运行态用户数据（真实人像），**永不进任何发布物**，也永远不会被补丁覆盖。
- 安装时 `app-updater.mjs` 负责布局归一：canonical 只留一份真实副本，
  `<suite>/camera/inject` 与 `Resources/resources/camera/inject` 建成指向它的软链别名（软链不可用时退化为复制），
  于是 `server.mjs` / `profile.js` 的新老候选路径都解析到同一份模块、同一份 `sources.json`。
- 运行时候选顺序固定为 canonical 优先（`../shared/camera-inject` / `../../shared/camera-inject`），
  旧 `camera/inject` 只是兜底，不要在新的打包脚本里再写回该前缀。


### Studio UI 的接口（已挂载）

`desktop/server.mjs` 新增 `GET/POST /api/camera/source`（仅 loopback）：

```bash
# 查
curl -s http://127.0.0.1:<port>/api/camera/source

# 给某环境上传图片
curl -s -X POST http://127.0.0.1:<port>/api/camera/source \
  -H 'content-type: application/json' \
  -d '{"profile":"acc001","source":{"mode":"image","image":"data:image/jpeg;base64,...","fps":30}}'

# 设为所有环境默认 / 关闭某环境
curl -s -X POST ... -d '{"scope":"default","source":{"mode":"frames","url":"http://192.168.3.11:8089/frame.jpg"}}'
curl -s -X POST ... -d '{"profile":"acc001","off":true}'
```

UI 侧只需在环境详情里加一块"摄像头"：上传图片 / 填帧源 URL / 关闭，调上面这个接口即可。
