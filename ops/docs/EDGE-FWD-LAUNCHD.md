# Mac 到 TP5 的 phone-edge 转发常驻（launchd）

## 为什么

phone-edge 本体跑在 TP5 的 127.0.0.1:18081，Mac 侧通过 SSH 本地转发访问。
此前转发是「临时工」：手敲 `ssh -N -L 18083:...`，shell 一结束、网络一抖、sshd 主动断开就死。
转发一死，所有 phone-edge 请求变成 502 / 000，正在跑的注册轮次整轮报废。

2026-12-10 夜间为此白跑过至少 4 轮（含 9 台设备连续 502）。

## 做法

`~/Library/LaunchAgents/com.pojia.edge-fwd.plist`，要点：

| 键 | 值 | 作用 |
| :--- | :--- | :--- |
| Label | com.pojia.edge-fwd | 服务标识 |
| RunAtLoad | true | 登录即起 |
| KeepAlive.SuccessfulExit | false | 非正常退出时自动拉起（配合 ThrottleInterval 避免风暴） |
| ThrottleInterval | 8 | 最短重试间隔（秒），防止高频重连触发 sshd 限流 |
| ServerAliveInterval / CountMax | 15 / 3 | 45 秒内死链自动断开重连 |
| StandardErrorPath | /tmp/edge_fwd.err | 排障日志 |

## 一个必须注意的坑

**别把私钥放在 ~/Desktop 下面。** launchd 启动的进程没有 TCC 桌面访问权限，
会得到 `Load key "...": Operation not permitted` → `Permission denied (publickey)`，
而手动在终端跑同样的命令是成功的，很容易误判成服务器侧问题。

正确做法：私钥复制到 `~/.ssh/id_ed25519_tp5`（600），plist 指向该路径。

## 加载与验证

```bash
plutil -lint ~/Library/LaunchAgents/com.pojia.edge-fwd.plist
launchctl bootout gui/$(id -u)/com.pojia.edge-fwd 2>/dev/null
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.pojia.edge-fwd.plist
launchctl print gui/$(id -u)/com.pojia.edge-fwd | grep -E 'state|pid'
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18083/healthz
```

自愈验证（实测通过）：强杀监听进程后 3 秒内新 pid 接管，healthz 恢复 200。

```bash
PID=$(lsof -nP -iTCP:18083 -sTCP:LISTEN -t | head -1); kill -9 $PID
sleep 3; lsof -nP -iTCP:18083 -sTCP:LISTEN -t      # 应出现新 pid
```

## 排障顺序（沿用既有分层判读）

1. TP5 本机 `curl 127.0.0.1:18080/healthz` 与 `127.0.0.1:18081/api/v1/frontend/auth/me`
   —— 两个都 200 说明服务端健康，问题在转发。
2. Mac 侧看 `/tmp/edge_fwd.err` 与 `launchctl print`。
3. 仍失败再检查 18083 是否被别的进程占用（`lsof -nP -iTCP:18083`），端口被占就换端口并同步下游脚本。

## 十二、phone-edge 反复 502 的根因：knock 白名单只有 600 秒租约

**现象**：TP5 本机 `curl 127.0.0.1:18081/api/v1/frontend/auth/me` 返回 502，
但 `systemctl is-active phone-edge` 是 active；本地转发重建也没用；
只有 `systemctl restart phone-edge` 才恢复 200 —— 今晚出现 3 次。

**根因（/etc/phone-edge/phone-edge.ini 第 15 行）**：

```
plugin = knock|...;ttl_sec=600;step_gap_ms=10
```

knock 客户端把「自己 IP 加入边缘白名单」的租约设成 600 秒。
服务启动时登记一次，10 分钟后租约到期，边缘就不再放行 → 所有请求 502。
而 systemd 看到的只是「进程还在」，所以不会自动重启。

**修法（已落地）**：加一个 4 分钟跑一次的续租定时器，早于 600 秒到期前重敲。

```ini
# /etc/systemd/system/phone-edge-reknock.service   (Type=oneshot, ExecStart=/opt/phone-edge/register-ip.sh)
# /etc/systemd/system/phone-edge-reknock.timer     (OnBootSec=60s, OnUnitActiveSec=240s)
```

```bash
systemctl enable --now phone-edge-reknock.timer
systemctl list-timers phone-edge-reknock.timer
```

**判据**：装好后再等 10 分钟以上，18081 仍应返回 200（而不是 502）。

