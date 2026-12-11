# 云手机（Android 15 / redfinger）接自建隧道代理 —— 踩坑与标准做法

> 2026-12-11 实测跑通：Mac 侧出口 `183.80.97.149` == 云手机 Chrome 读到 `183.80.97.149`
> 一键脚本：`ops/scripts/cloudphone-proxy.mjs`

## 目标

让云手机和指纹浏览器**走同一条隧道、同一个出口 IP**，这样风控里「设备与出口不一致」这个变量被排除。
云手机承担「打开一次性验证 URL、读屏、必要时发短信」的角色，替代真机扫码。

## 五个坑（按踩到顺序）

### 1. 隧道必须 device_online === true

接口/面板里 `status=running` 与 `relay_ok=true` 只是心跳。
实测：1148 条隧道里 751 条**设备离线但状态仍 running**，用它们建代理会得到

```
Can't complete SOCKS5 connection to ... (1)     ← reply=1 general failure
```

极易误判成「中继挂了」。按 `device_online===true` 过滤后 403 条，抽样 8 条有 7 条实测出网。

**当晚结论纠正**：不是中继故障，是挑到了设备离线的空转隧道。

### 2. 隧道条目 TTL 600 秒，必须现抓现用

抓完条目离开几分钟再用，就会出现「云手机连不上中继」。
正确做法：**探活与执行在同一次运行内**——抓条目 → Mac 侧 curl 验出口 IP → 立刻下发到手机。

### 3. netd 的 upstream 必须写中继 IP，不能写域名

```
[netd:fwd_local][WRN] sk5_upstream_fail stage=sk5_dns reason=dns_resolve_failed
```

netd 用自己的解析器，解析不了 `relay.cnetios.cc`。
写 `54.251.38.194:11001` 即可（电话号码段固定，域名只是别名）。

### 4. fwd_local 必须 require_auth=0

Android 的 `settings put global http_proxy` **不支持带账号密码**。
开了认证，系统代理这一层就没有任何凭据可传，表现为全断。
只监听 `127.0.0.1:18888`，安全边界靠 loopback 即可。

### 5. 云手机可能残留旧的系统代理

```
$ settings get global http_proxy
127.0.0.1:1080        ← 早就没了的本地代理
```

此时 Chrome 连 `accounts.google.com` 都打不开，报 "This site can't be reached"，
和网络故障、DNS 故障极像。**排查出网问题第一步就查这个**，清掉即恢复（实测 google 回 302）。

## 两个执行细节

- **netd 必须 setsid 分离启动**：`( setsid ./netd -c netd.ini > netd.log 2>&1 & )`
  普通 `nohup … &` 会在 execute-script 任务结束时被回收，`pgrep` 查不到进程。
- **配置必须放 600 私有目录**：`/data/local/netd`（目录 700）。
  放 `/data/local/tmp` 会报 `[netd] untrusted configuration path`。

## 标准做法（脚本做的事）

```bash
# 一条命令完成：选隧道 → 验出口 → 下发 netd → 起进程 → 设系统代理 → Chrome 画面复核
node ops/scripts/cloudphone-proxy.mjs

# 指定某条隧道
node ops/scripts/cloudphone-proxy.mjs --sn F4JV1MXLHG6W

# 收尾：清系统代理并停 netd
node ops/scripts/cloudphone-proxy.mjs --restore
```

脚本内部的 netd 配置等价于：

```ini
[common]
server_addr = none

[plugins]
async_load = false
plugin = fwd_local|/data/local/netd/plugins/libnetd_fwd_local.so||require_auth=0;listen=127.0.0.1:18888
plugin = router|/data/local/netd/plugins/libnetd_router.so||default=proxy;upstream=socks5://scanner+<SN>:<密码>@54.251.38.194:11001
```

## 验收标准（不接受 curl 单证）

```
curl 不走 Android 系统代理，只能证明 netd 本身通；
系统代理是否生效必须用 Chrome 打开 https://ipinfo.io/ip，读屏幕文本。
```

脚本同时比对三者：Mac 侧出口 IP、经 netd 的出口 IP、Chrome 画面读到的 IP。三者一致才算达成。

## 云手机基础能力（实测）

| 项 | 值 |
| :--- | :--- |
| 系统 | Android 15，arm64-v8a，root |
| 自带工具 | curl 7.84.0、wget、toybox、nc |
| 可写目录 | /data/local/tmp、/data/local/netd |
| 到 TP5 | 仅 ICMP 可达，TCP 端口全部不通 |
| 到中继 | 11001 端口可达，可正常出网 |
| 公网出网 | 直连出口 148.153.210.4（机房 IP） |

## 文件投递（云手机装包用）

云手机访问不到 TP5 的 TCP 端口，公有图床多不可用（0x0 关闭、catbox/litterbox/file.io/transfer.sh 失败、
tmpfiles 返回 HTML）。可用通道：

```
把 tar.gz 提交到一个公开可读仓库分支，手机侧 curl raw.githubusercontent.com 下载。
注意分支名不要带 "/"，否则 raw 路径解析会 404。
```
