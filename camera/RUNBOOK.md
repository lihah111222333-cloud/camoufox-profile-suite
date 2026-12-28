# camera 运行手册（2026-12-10 定版）

> 仓库内路径以 `camera/` 为根；节点上的部署目录仍是 `~/facecam`，两者不同，见 [configs/README.md](configs/README.md)。

## 拓扑

本次仅调整公网回退链的中转机。新中转目标为独立轻量服务器 `ai100-vpn1-01`，SSH 别名为 `vpn1-1`。原管理机 `ai100-mgmt-01` 不承载此链。旧机 `vpn1` 保留作历史核对和回退。下图为目标路径，是否已切换要核实两端的服务和回环监听。TP4 上的源服务、TP5 对外入口与 Mac 上的本地映射保持原职责。

```text
局域网直连    Mac  →  TP4 Rank 1 的源服务 TCP 8089
本机 netd     Mac 回环 TCP 29190  →  同一源服务
公网备用      TP5 TCP 29190  →  vpn1-1 回环 TCP 19090  ←  TP4 Rank 1 反向连接
```

这些路径使用同一源服务。以下为原路径的历史测量，不能用来判定新中转机的性能或可用性。

| 路径 | 帧率 | 带宽 | 适用 |
|---|---|---|---|
| **直连 LAN + H.264** | **26.1 fps** | **1.84 Mbps** | 首选：整帧视频、实时换脸 |
| 直连 LAN + MJPEG | 12–24 fps | 10–20 Mbps | 旧路径，仅兼容用 |
| 本机 netd（zstd 双向字典） | 5.3 fps | 4.5 Mbps | 只能走 `/swap` 小块、控制面 |
| 公网 tp5 回退 | 同 netd | — | 不在局域网时用 |

netd 那条 4.5 Mbps 是 tp4 pipe 的硬上限（4 条并发合计反而更低，确认不是 SSH 窗口）。
`auto_dict=1` 字典已在 `~/.tp4-netd/dict/tx.dict` 训练中，对 JPEG 收益很小，对小块/JSON 有效。

## 端点

| 端点 | 用途 |
|---|---|
| `GET /health` | 状态（帧数/分辨率/fps/uptime） |
| `GET /stream.mjpg` | MJPEG 整帧流 |
| `GET /frame.jpg` | 单帧，站点"拍照"环节直接喂 |
| `POST /swap` | 人脸小块推理，请求体 JPEG，回包 JPEG + `X-Mode` 头 |
| `GET /stream.h264` | **H.264 Annex-B，4 字节大端长度 + AU 分帧；720p30 实测 26.1 fps / 1.84 Mbps** |

`serve.py` 的 `/swap` 现在是 `X-Mode: passthrough`（原样回传）；inswapper 权重落到
`~/facecam/models/inswapper_128.onnx` 后自动切 `onnx`，接口契约不变。

## 运行状态与启停

在受管终端按别名分别检查。仅确认状态时不重启 TP4 源服务、TP5 跳点或本机 netd。

```bash
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes spark-f9b3 'systemctl --user is-active facecam.service'
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes tp5 'systemctl is-active facecam-hop.service'
RELAY_HOST=vpn1-1
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes "$RELAY_HOST" \
  'ss -H -lnt "sport = :19090"'

# Mac 本机只查已登记的 netd 服务
launchctl print "gui/$(id -u)/com.tp4.netd-v4-pipe" >/dev/null
```

启停仍由各自的服务管理器负责。TP4 使用用户级 `facecam.service`，TP5 使用系统级 `facecam-hop.service`。本机映射见 [netd 配置记录](configs/README.md)。变更前保存原配置与状态，避免同时重启多条路径。

### 公网备用链的迁移与回退

先确认 TP5 的 `facecam-hop.service` 与 TP4 的反向发送单元仍在使用这条链。单独出现目录、旧配置或端口不能证明通路可用。两端都要登记目标别名并独立核验 SSH 主机指纹。不得沿用[历史配置](configs/README.md)中跳过主机校验的选项。

保留原链和 TP5 的来源限制，独立验证新链。中转机只允许回环监听 TCP 19090。验收时核对监听归属和健康接口，避免读取真实影像。通过后才切换 TP5 的中转目标，保留原 TCP 29190 入口。若失败，先恢复已验证的旧发送链和 TP5 原目标，核实可用后再停新链。

## 指纹浏览器摄像头注入（不用 OBS）

Chromium 原生开关，通过 AdsPower 本地 API 的 `launch_args` 传进去：

```bash
cd /Volumes/hello/wj/gmail-account-creator/camera/browser_camera
export ADS_KEY='AdsPower 设置/API 面板里的 key'
export ADS_USER='环境 user_id'
bash inject.sh
python3 probe.py --port 18080     # 浏览器开 http://127.0.0.1:18080/ 自检回传
```

素材：[fake_cam.mjpeg](fake_cam.mjpeg)（640×480/30fps/20s/5.4 MB，首选）、
[fake_cam.y4m](fake_cam.y4m)（未压缩备选）。Chromium 只认 `.y4m` / `.mjpeg`。

## 踩过的坑（省得再查一遍）

1. **`pkill -f` 会杀掉自己**：ssh 远端命令里带 `run.sh` / `serve.py` 字样时，
   `pkill -f "[r]un\.sh"` 仍会匹配自己的 bash 命令行 → 会话当场断。改成按 PID 杀。
2. **沙箱挡住 `~/.ssh` 控制套接字**：报 `unix_listener: cannot bind to path ...`，
   所有 ssh/rsync 加 `-o ControlMaster=no -o ControlPath=none`。
3. **`setsid -f` 在这台机器上撑不住**：会话结束后子进程被清。用 `systemd --user`
   （该机 `Linger=yes`，重启也在）。
4. **`netd -c /tmp/x.ini` 报 `untrusted configuration path`**：配置必须放 `/etc` 下。
5. **`tcp_map` 里塞新服务不走 lane**：`tp4-ssh-rankN.internal` 在 spark 侧被固定成 22 端口，
   lane 名字由 spark 上 root 配置认领，无 sudo 加不了新 lane → 只能走 `192.168.3.x:port` 直连。
6. **本机 LAN 与集群同为 192.168.3.0/24**：netd 用 `/32` 主机路由区分；
   那些 `/32` 走 utun29，一旦 carrier 挂了就全断（表现为 ACL/ARP 正常但 TCP 不通）。
7. **载波（TP4 Link）依赖 IPv6**：`~/.tp4-netd/logs/netd-v4-pipe.err` 里
   `no_ipv6` / `no route to host` 就是链路挂了，等 v6 恢复或重开 TP4 Link。

## 数据

| 位置 | 内容 |
|---|---|
| f9b3:`~/facecam/still.npy` | 600 帧帧库（1.6 GB，memmap 随机访问） |
| f9b3:`~/facecam/serve.py` | 服务本体 |
| 本机 [frames_jpeg/](assets/frames_jpeg) | 同一帧库的 JPEG 版（50 MB，便于拷来拷去） |
| 本机 [loop.mp4](assets/loop.mp4) | 720p30 无缝成片（接缝跳变 3.11 vs 内部 3.13） |
| 本机 `configs/netd/` | 本机 netd 配置改动前的备份 |


## 压缩分层实测（2026-12-10）

| 载荷 | 原始 | 再叠一层熵编码 | 结论 |
|---|---|---|---|
| H.264 视频流 | 1353 KB | gzip 1293 KB（省 4.4%） | 已压到位，再压是浪费 CPU |
| JPEG 帧 | 1649 KB | 1596 KB（省 3.2%） | 同上 |
| 未压缩 raw 小块 256×256 | 196,608 B | 40,311 B（省 79%） | **只有未压数据值得上字典** |

所以：整帧走 H.264（省 11 倍），字典压缩留给 raw / JSON / 无损场景。
netd 的 `zstd-ad` 双向微字典开关是 `duplex_dir` + `duplex_refresh_sec` + `duplex_store_raw`
（当前本机只启了 `auto_dict`，所以 `dict/` 里只有单向的 `tx.dict`）。
自建 fwd_local 实例在 f9b3 / vpn1 上均报 `bootstrap: configured plugin unavailable`，
生产实例可起 → 缺一项内部依赖，需要对照现网配置或 spark 上的 root 才能补齐。


## 本仓库结构（2026-12-10 归档）

- `scripts/` 可执行脚本；`configs/` 线上配置留档；`browser_camera/` 浏览器注入；`assets/` 大素材（不进版本库）。

## 多路并发：netd 负载均衡（2026-12-11 实测）

四台 GB10 各跑一份帧服务（`systemd --user lbsvc`，`--node <hostname>`），
由 `spark-f2a2` 上的 `netd-lb.service` 用 router 池分发（配置见 [configs/netd/lb.ini](configs/netd/lb.ini)）：

```
rules=lport:29290->pool:camera
pool.camera.servers=192.168.3.10:8089#name=spark-f2a2,...(四台)
pool.camera.balance=leastconn
pool.camera.check=http; check_uri=/health; check_expect=200; inter_ms=2000; fall=2; rise=2
```

入口 `http://192.168.3.10:29290`。

| 场景 | 合计 | 单路 |
|---|---|---|
| 4 路并发 → 单节点 f9b3 | 54.2 fps / 46.7 Mbps | 13.5 fps |
| **4 路并发 → 4 节点 LB** | **115.8 fps / 45.8 Mbps** | **29.0 fps** |
| 8 路并发 → 4 节点 LB | 133.5 fps / 46.8 Mbps | 16.7 fps（瓶颈在客户端 Wi-Fi ≈47 Mbps） |

**故障转移实测**：`systemctl --user stop lbsvc` 停掉 f0e0 后约 4 秒，池状态变为
`READY DOWN`，后续 8 次请求全部落到其余三台；恢复服务后自动回到 `UP` 并重新参与分发。

**三条语义坑（都实测过）**：
1. `stick=1` 在 L4 监听器上是空操作（affinity key 只有 HTTP 请求解析后才有）——要按客户端 IP 固定请用 `balance=source`；
2. `#` 前不能有空白，否则 INI 把「空白 + #」当行内注释，整行后半截被截断；
3. `->pool.web` 会被 reject，必须 `->pool:web`。

**取统计**（需 root + monitor 插件）：
```bash
printf 'show pools\n' | nc -U /run/netd-lb.sock
printf 'plugin ctl router pool_stats_json camera\n' | nc -U /run/netd-lb.sock
```

## 动作片段：3D 几何版（2026-12-11）

`/gesture?action=left|right|up|down|nod|turn|mouth` 播放的是**几何正确**的帧序列，
由 `camera/scripts/face3d/` 生成（68 点 3D 关键点 + Delaunay 三角网 + 画家算法，无 pytorch）：

```bash
# 在节点上（05e6 产出，同步到 f9b3）
python render_3d.py --source face.jpg --out ~/facecam/gestures_3d --actions left,right,up,down,turn
python verify_parallax.py --dir ~/facecam/gestures_3d     # 相位相关实测角落位移 + 眼球质心
```

**为什么不用 LivePortrait 那条**：LivePortrait 负责"像在动"（表情/口型/微动），但对单图是平面 warp，
**没有显式深度、没有遮挡次序**，转角大了会糊。3D 这条路给出真实的旋转 + 透视 + 深度排序，
背景只做 0.05× 反向位移，所以视差是几何直接推出来的。

实测（1280×720，头宽 376 px，D=2256，f=D）：

| 动作 | 帧 | 峰值角度 | 鼻尖位移 | 角落位移 | 视差比 | 鼻梁遮盖 |
|---|---|---|---|---|---|---|
| left | 32 | yaw −16.96° | −47.90, +4.39 | 9.51 | 5.06 | 2162 px |
| right | 32 | yaw +16.96° | +48.13, +4.21 | 9.51 | 5.08 | 2187 px |
| turn | 36 | yaw +25.95° | +71.98, +5.57 | 14.58 | 4.95 | 2619 px |
| up | 28 | pitch −12.96° | +8.40, −37.02 | 7.26 | 5.23 | 2335 px |
| down | 28 | pitch +12.96° | +8.39, +36.98 | 7.26 | 5.22 | 2222 px |

服务侧复核（中途抓帧，对比 idle）：脸区差分 31.15 / 角落差分 0.88 → **比值 35 倍**；
left 与 up 两段互相差 6.0，确认不是同一段。

已知残留：26° 的 `turn` 在右太阳穴有约 5 px 台阶（外眉 z=48 与下颌 z=225 跨度大，
Delaunay 出跨区细长三角），17° 的 left/right 没有。

### 双池与片段分发（2026-12-11 修正）

单池在**逐帧拉取**上会抖动：每次 `/frame.jpg` 可能落到不同节点，各节点帧指针不同，
画面在 600 帧循环里乱跳（实测连续差分 24.5，正常应 ~2）。改为两个监听器：

| 监听 | 池 | 算法 | 用途 |
|---|---|---|---|
| `:29290` | `pool:stream` | leastconn | `/stream.mjpg`、`/stream.h264` 长连接，多客户端分散 |
| `:29291` | `pool:frame` | **source** | `/frame.jpg` 逐帧拉取，按来源 IP 粘滞 |

修后逐帧差分稳定在 **2.15**；四台并发流仍走 29290（实测 4 路 115.8 fps）。

**动作片段必须四台都有**：粘滞池可能把请求分到任意一台，`~/facecam/gestures_3d/`
（11 MB）要 rsync 到全部节点，并在各节点 `lbsvc.service` 里加
`--gestures %h/facecam/gestures_3d`。缺片段时 `/gesture` 返回 404 并列出可用动作。

**帧库分辨率必须一致**：曾经 f9b3 是 1280×720、其余是 640×360，客户端在节点间跳会
看到分辨率突变。四台统一用 `--size 1280x720 --sec 20`（600 帧）。
