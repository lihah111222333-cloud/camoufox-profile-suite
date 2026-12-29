# configs —— 线上配置留档

这些文件记录采集时的配置和试验结果，不能证明当前在役。公网回退的中转目标为独立轻量服务器 `ai100-vpn1-01`（SSH 别名 `vpn1-1`）。原管理机 `ai100-mgmt-01` 保持独立。当前状态以两端受管清单和[切换验收](../RUNBOOK.md#公网备用链的迁移与回退)为准。

| 文件 | 对应位置 | 主机 | 归档时状态 |
|---|---|---|---|
| `systemd/facecam.service` | `~/.config/systemd/user/facecam.service` | f9b3 (GB10) | 生效，systemd --user，`Restart=always`，工作目录 `~/facecam` |
| `netd/netd-lan.ini` | `~/facecam/netd-lan.ini` | f9b3 | **未生效**（`fwd_local` bootstrap 失败），保留作双向字典通道的草稿 |
| `nft/29190.nft` | `/etc/nftables.conf` 的 `table inet tp5_guard` | tp5 | 生效，只放行指定来源 IP |

## 复用前核对

- `facecam.service` 与 `netd-lan.ini` 里的 `%h/facecam`、`/home/spark-f9b3/facecam` 是**节点上的部署目录**，
  与本仓库目录名 `camera/` 不同（仓库只是代码与配置留档）。
- 目标端点由 TP5 上 `facecam-hop.service` 的运行身份从已登记的 `vpn1-1` 别名读取，先核验主机指纹，再验证回环监听。TP4 的反向发送端也须独立核验。
- `29190.nft` 仅记录采集时的来源限制。按 TP5 的批准来源清单核对，不因中转迁移放宽访问范围。
