# 手机走 Mac 代理（8890）流程

手机（iPhone / iOS 18 等）的 Wi-Fi 代理填 Mac 的局域网 IP + 8890。8890 是把流量转发给 Mac 上 Shadowrocket 的本机混合代理。

## 组成

- Mac 局域网 IP：`ipconfig getifaddr en0`（当前实测 192.168.124.8）
- Shadowrocket（Mac）本机混合代理：`127.0.0.1:1082`；**手机出口 IP 就是 Shadowrocket 当前选中的节点**（实测出口 185.220.238.36）
- 8889 常驻转发：`~/.local/share/shadowrocket-relay/relay.py`，监听 `0.0.0.0:8889` → `127.0.0.1:1082`
- 8890 转发：同一脚本改端口（`~/.local/share/shadowrocket-relay/relay-8890.py`），默认不起，需要时手动启动

## 启动 8890

```bash
# 1) 复制 relay 并改监听端口（只需做一次）
sed 's/^LISTEN_PORT = 8889/LISTEN_PORT = 8890/' \
  ~/.local/share/shadowrocket-relay/relay.py \
  > ~/.local/share/shadowrocket-relay/relay-8890.py

# 2) 后台启动
nohup python3 ~/.local/share/shadowrocket-relay/relay-8890.py \
  > /tmp/shadowrocket-relay-8890.log 2>&1 < /dev/null &

# 3) 验证监听 + 实际出口
lsof -nP -iTCP:8890 -sTCP:LISTEN
IP=$(ipconfig getifaddr en0)
curl -s -m 10 -x http://$IP:8890 https://api.ipify.org -w '\nhttp=%{http_code}\n'
```

手机端：Wi-Fi → 配置代理 → 手动 → 服务器 `192.168.124.8`，端口 `8890`（或仍可用的 8889）。

## 注意

- relay 是纯 TCP 转发，不解密 TLS，不需要装证书；旧的 mitmproxy（mitm_full.py，8890）已不存在。
- 8890 没有进程监听时，手机表现为「没有网络」。
- 要换手机出口 IP：切 Shadowrocket 的节点即可（relay 不用重启）。
- 手机代理和账号浏览器的出口是两套：账号浏览器走账号绑定的隧道 socks 出口（`scanner+<SN>@relay.cnetios.cc:11001`），手机扫码只走 Mac 上这个代理。
- 手机扫码过验证（iOS 16+ 且 YouTube ≥21.33.6）的二维码页面，由
  `ANTIGRAVITY_VALIDATE_MODE=manual V_EMAIL=... HOLD=1 node ops/scripts/antigravity-validate.mjs`
  打开；人工扫码成功后脚本回读资格并写 Vault ready + 指纹 profile storage-state。
