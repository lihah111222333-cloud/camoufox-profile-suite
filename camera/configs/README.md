# configs —— 线上配置留档

这些文件记录采集时的配置和试验结果，不能证明当前在役。公网回退的中转目标为独立轻量服务器 `ai100-vpn1-01`（SSH 别名 `vpn1-1`）。原管理机 `ai100-mgmt-01` 保持独立，旧别名 `vpn1` 用于历史核对和回退。当前状态以两端受管清单和[切换验收](../RUNBOOK.md#公网备用链的迁移与回退)为准。

| 文件 | 对应位置 | 主机 | 归档时状态 |
|---|---|---|---|
| `systemd/facecam.service` | `~/.config/systemd/user/facecam.service` | f9b3 (GB10) | 生效，systemd --user，`Restart=always`，工作目录 `~/facecam` |
| `systemd/facecam-hop.service` | `/etc/systemd/system/facecam-hop.service` | tp5 | 公网回退的旧配置，记录 TP5 TCP 29190 经 `vpn1` 回环 TCP 19090 中转，不能直接用于新机 |
| `netd/netd-lan.ini` | `~/facecam/netd-lan.ini` | f9b3 | **未生效**（`fwd_local` bootstrap 失败），保留作双向字典通道的草稿 |
| `netd/netd-mac.ini.reference` | `~/.tp4-netd/etc/netd-mac.ini` | 本机 Mac | 生效副本；相对原版只多了 `tcp_map` 里的 `127.0.0.1:29190->192.168.3.11:8089` |
| `netd/vpn1-vcam.inactive.ini` | `/etc/vcam-netd/vpn1.ini` | vpn1 | **未启用**，自建 lane 试验留档 |
| `nft/29190.nft` | `/etc/nftables.conf` 的 `table inet tp5_guard` | tp5 | 生效，只放行指定来源 IP |

## 复用前核对

- `facecam.service` 与 `netd-lan.ini` 里的 `%h/facecam`、`/home/spark-f9b3/facecam` 是**节点上的部署目录**，
  与本仓库目录名 `camera/` 不同（仓库只是代码与配置留档）。
- `facecam-hop.service` 留档含旧地址和关闭 SSH 主机校验的选项。目标端点由 TP5 上该服务的运行身份从已登记的 `vpn1-1` 别名读取，先核验主机指纹，再验证回环监听。TP4 的反向发送端也须独立核验。
- `29190.nft` 仅记录采集时的来源限制。按 TP5 的批准来源清单核对，不因中转迁移放宽访问范围。
