# phone-edge（deb）使用说明 —— 以及它到底是不是 VPN

> 结论先说：**它不是 VPN 客户端**。它把你服务器本机变成「能调我们后台接口」的入口；
> 真正的 socks5 出口（你要的那个『隧道 VPN』）是接口返回的一串 `scanner_entry`，复制即用。

## 一、这个包到底做什么

```
你的脚本/浏览器  ──►  127.0.0.1:18081（零鉴权口，1.2 起自带）
                         │  自动登录 + 补 Bearer + 401 重登
                         ▼
                  127.0.0.1:18080（本机 netd）
                         │  敲门(HMAC) + 客户端证书 + mTLS 隧道
                         ▼
                  边缘 :8443 ──► 后台 API
```

- 它**不给你上网代理**。装完不会让浏览器变成越南 IP。
- 它给你的是「跟管理后台网页同一套 API」，用来：建隧道、发短信、管账号、看设备。
- 你真正要的代理，是建完隧道后返回的 `scanner_entry`：
  `socks5h://scanner+<SN>:<口令>@relay.cnetios.cc:11001` —— 填进浏览器即可。

## 二、前提：**Linux amd64**（Ubuntu 22.04 / 24.04），依赖 libc6、libssl3

Windows / macOS **装不了这个 deb**（它不是跨平台包）。Mac 上怎么办见第六节。

## 三、安装与验证（三条命令）

```bash
sudo dpkg -i phone-edge_1.3_amd64.deb
systemctl status phone-edge          # active (running) 即正常（启动时会自动登记本机 IP，无需人工加白）
curl http://127.0.0.1:18080/healthz  # 返回 ok 即整条链路通
```

看日志：`journalctl -u phone-edge -f`
改配置后：`systemctl restart phone-edge`

## 四、怎么拿到隧道代理（4 步，不用管 token）

用 **18081 零鉴权口**，什么都不用带：

```bash
# 1) 先确认接口通
curl http://127.0.0.1:18081/api/v1/frontend/auth/me

# 2) 挑一台能建隧道的在线设备
curl -s 'http://127.0.0.1:18081/api/v1/frontend/tunnels/device-candidates?limit=5&online=1&exclude_has_tunnel=1'

# 3) 建隧道（sns 换成上一步的 SN；中继/端口/TTL 全部走服务端默认，不要自己填）
curl -s -X POST http://127.0.0.1:18081/api/v1/frontend/tunnels/batch \
  -H 'Content-Type: application/json' -d '{"sns":["<SN>"]}'

# 4) 查这条隧道，直到 status=running 且 relay_ok=true，把 scanner_entry 复制出来
curl -s http://127.0.0.1:18081/api/v1/frontend/tunnels/<SN>
```

拿到的就是：

```
socks5h://scanner+<SN>:<口令>@relay.cnetios.cc:11001
```

### 怎么用这条代理

```bash
# 命令行验证出口 IP / 国家
curl -s -x 'socks5h://scanner+<SN>:<口令>@relay.cnetios.cc:11001' https://ipinfo.io/json
```

- 浏览器 / 指纹浏览器：代理类型选 **SOCKS5**，主机 `relay.cnetios.cc`，端口 `11001`，
  用户名 `scanner+<SN>`，密码 `<口令>`，**勾选「代理时远程解析 DNS」**（等价于 socks5h）。
- 这一步很关键：不勾远程 DNS，域名会在本机解析，可能被本地代理/公司网络接管，表现为连不上或用错出口。

### 字段别搞混

| 字段 | 含义 |
|---|---|
| `scanner_entry` | **给客户端用的完整代理串**，复制即用，别自己拼 |
| `entry_host` / `entry_port` | 入口：`relay.cnetios.cc:11001` |
| `host` / `port` | **手机侧**去拨的中继地址与反向口（11446），不是给你用的 |
| `remote_port` | 手机侧 socks5 监听口（18888），也不是给你用的 |
| `status` | 只有 `running` **且** `relay_ok=true` 才算可用 |
| `last_running` | 只代表手机上的引擎活着，**不作数** |

## 五、常见报错对照

| 现象 | 原因 | 处理 |
|---|---|---|
| 刚装完 502 `login: http=403` | 本机自动登记还在重试（约 10 秒一轮） | 按返回的 `retry_after_sec` 等一会重试 |
| 503 | 敲门未通过/冷却中（换出口 IP 有 10 秒窗口） | 等 10 秒；常犯就把你的固定出口 IP 报给我们加豁免 |
| 502 | 本机 netd 没起，或边缘到后台断了 | `systemctl status phone-edge`、看 `journalctl` |
| 504 | 单请求超 60 秒 | 换轻量查询 |
| 413 | 请求体超 1MB | 分批 |
| 429 | 被限流 | 降频 |
| `device_offline` 409（发短信） | 设备 10 分钟无上报 | 确认要发加 `"force": true` |
| 登录 403 | 连续失败会按账号锁 15 分钟 | 别用错密码循环重试 |

token 说明：原始口 18080 的 token **固定 24 小时、不自动续期**；18081 口会自动处理（过期前 2 分钟换、401 重登）。

## 六、如果你用的不是 Linux（Mac / Windows）

deb 装不上，但**接口完全一样**，两条替代路径：

**A. SSH 本地转发（推荐，零安装）** —— 前提是能 SSH 到跑 phone-api 的那台机器：

```bash
ssh -N -L 18390:127.0.0.1:18090 ubuntu@<phone-api 主机>
# 另开一个窗口：
curl http://127.0.0.1:18390/healthz
curl http://127.0.0.1:18390/api/v1/frontend/tunnels   # 需要自己带 Bearer token
```

**B. 直接在服务器上跑**（已经跑通的方式）：SSH 进去执行上面的第 1–4 步，把 `scanner_entry` 拷出来，
在你本机用（这条 socks5 是公网可达的，`relay.cnetios.cc:11001`）。

## 七、安全

- 包内含**客户端证书 / 私钥 / 账号口令**，只装在你自己控制的机器上，别转发。
- 本机 18080 / 18081 **只监听回环**，不对外；要远程用请走 SSH 转发，别改成 0.0.0.0。
- 要停用：我们这边吊销证书即可，不需要你改机器。
