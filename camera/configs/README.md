# configs —— 线上配置留档

每份都是**现网实际生效的副本**，改这里不会影响线上；要改线上请直接改对应主机，
再把新内容同步回来，避免两边漂移。

| 文件 | 线上位置 | 主机 | 状态 |
|---|---|---|---|
| `systemd/facecam.service` | `~/.config/systemd/user/facecam.service` | f9b3 (GB10) | 生效，systemd --user，`Restart=always`，工作目录 `~/facecam` |
| `systemd/facecam-hop.service` | `/etc/systemd/system/facecam-hop.service` | tp5 | 生效，`0.0.0.0:29190 → vpn1:19090`，公网回退 |
| `netd/netd-lan.ini` | `~/facecam/netd-lan.ini` | f9b3 | **未生效**（`fwd_local` bootstrap 失败），保留作双向字典通道的草稿 |
| `netd/netd-mac.ini.reference` | `~/.tp4-netd/etc/netd-mac.ini` | 本机 Mac | 生效副本；相对原版只多了 `tcp_map` 里的 `127.0.0.1:29190->192.168.3.11:8089` |
| `netd/vpn1-vcam.inactive.ini` | `/etc/vcam-netd/vpn1.ini` | vpn1 | **未启用**，自建 lane 试验留档 |
| `nft/29190.nft` | `/etc/nftables.conf` 的 `table inet tp5_guard` | tp5 | 生效，只放行指定来源 IP |

## 生效配置里需要注意的硬编码

- `facecam.service` 与 `netd-lan.ini` 里的 `%h/facecam`、`/home/spark-f9b3/facecam` 是**节点上的部署目录**，
  与本仓库目录名 `camera/` 不同（仓库只是代码与配置留档）。
- `facecam-hop.service` 用 `root@156.238.245.223 -p 81` 加 `id_ed25519_vcamv1` 私钥，跳 vpn1。
- `29190.nft` 里的 `133.169.5.56` 是本机出口 IP，换网络后必须同步。
