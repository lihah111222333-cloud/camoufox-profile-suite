# TP5 云端 Camoufox 环境：搭建与指纹自洽

> 2026-12-09 实测。记录把 Camoufox Studio 环境跑在 TP5 云端并调成指纹自洽的完整过程，含四个会反复踩的坑。

## 一、接入链路

```
本机 App（Camoufox Studio.app，Tauri 2 + Node）
   ↓ 敲门 Token（粘贴到左侧「云端控制台 · 敲门」）
云端控制台 https://156.240.236.16:8443   ← gateway.mjs，node 进程，systemd: camoufox-cloud-gateway
   ↓ 反代
backend http://127.0.0.1:5274/api/v1/     ← server.mjs，systemd: camoufox-studio-backend
   ↓ launch
camoufox C++ v159.0-beta.43（Xvfb :88 上有头运行）
   ↓ node-relay（本地 socks5 中继端口）
代理 relay.cnetios.cc:11001 → 越南出口
```

## 二、敲门 Token 的来源与生成

**不是从页面复制的，是服务器上现算的。**

| 项 | 位置 |
|---|---|
| 配置 | `/etc/camoufox-cloud/knock-config.json`（含 3 个 UDP 端口 + secret，root only） |
| 生成函数 | `encodeKnockToken({host, ports, secret, url})`（`cloud-server/knockd.mjs`） |
| 格式 | `base64url(JSON)` → `{host, ports[3], secret, url}` |
| 包格式 | `v1:<step>:<ts>:<nonce>:<hmac>`，HMAC-SHA256(secret, `v1:step:port:ts:nonce`) |
| 协议 | **UDP**，3 个端口必须按顺序敲，windowMs=5000 内完成 |
| 放行 | allowTtlSec=3600，敲门后 IP 进 nftables `knock_allow4/6`，1 小时有效 |

生成命令（在服务器上）：

```bash
cat > /tmp/gen-knock-token.mjs <<'EOF'
import { encodeKnockToken } from '/opt/camoufox-cloud/cloud-server/knockd.mjs';
import fs from 'fs';
const c = JSON.parse(fs.readFileSync('/etc/camoufox-cloud/knock-config.json', 'utf8'));
console.log(encodeKnockToken({ host: '156.240.236.16', ports: c.ports, secret: c.secret, url: 'https://156.240.236.16:8443' }));
EOF
/opt/node22/bin/node /tmp/gen-knock-token.mjs
```

**token 里含 secret 明文（base64 解开即可见），按敏感凭据管理。**

## 三、backend API：双层鉴权 + 正确前缀

**前缀是 `/api/v1/`，不是 `/v1/`。** 打错会返回 SPA 的 index.html（200 但一看是 HTML 就知道错了）。

**两层 header 都要带**：

```bash
IT=$(grep -oP 'STUDIO_INTERNAL_TOKEN=\K.*' /etc/camoufox-cloud/backend.env | tr -d '\n')   # 64 字符
K=$(node -e "const s=require('$STATE/desktop-state.json');process.stdout.write(String(s.apiKey||''))")  # 49 字符

curl -H "x-camoufox-internal-token: $IT" -H "X-API-Key: $K" http://127.0.0.1:5274/api/v1/health
```

- 只带 internal token → `Invalid or missing API key`
- 只带 API key → `Invalid or missing internal studio token`
- header 名容易猜错：内层是 `x-camoufox-internal-token`（**不是** X-Studio-Token），外层是 `X-API-Key`

**写操作走 RPC**：`POST /api/v1/rpc`，body `{"method":"...","params":{...}}`。
可用的写方法：`save_proxy`、`save_profile`、`create_profiles`、`clone_profile`、`delete_profile`、`open_url`、`preview`、`projects` 系列。
代理**没有** POST 端点，只能 `save_proxy`。环境列表只能 GET。

## 四、四个会反复踩的坑

### 坑 1：backend 没有 DISPLAY

```
launched a headed browser without having a XServer running
```

systemd 服务不带 DISPLAY。补 drop-in：

```bash
mkdir -p /etc/systemd/system/camoufox-studio-backend.service.d
cat > /etc/systemd/system/camoufox-studio-backend.service.d/display.conf <<'EOF'
[Service]
Environment=DISPLAY=:88
EOF
systemctl daemon-reload && systemctl restart camoufox-studio-backend
```

**注意**：别人的 Xvfb `-auth /tmp/xvfb-run.xxx/Xauthority` 会给你的会话 MIT-MAGIC-COOKIE 错误，
所以自己起一个不带 `-auth` 的：

```bash
setsid Xvfb :88 -screen 0 2880x1800x24 -dpi 256 -nolisten tcp </dev/null >/tmp/xvfb88.log 2>&1 &
```

### 坑 2：分辨率与 DPI 必须跟着 persona

```
window.outerWidth 1400 at display scale 2 needs 2800 pixels, but this monitor has 1920
```

persona `mac-mba13-m1-8c-16g` 是 1440×900 @2x，物理宽 286mm。两件事要同时满足：

- 分辨率 ≥ 2880×1800
- DPI 按物理尺寸反算：`2880 ÷ 286 × 25.4 ≈ 256` → `-dpi 256`

DPI 不对会让自检的 mm 项 fail（屏幕物理尺寸与声明机型不符）。

### 坑 3：时区字段名是 `timezone`，不是 `timezoneId`

`server.mjs` 的 `resolveProfileGeoAndLocale()`：

```js
const timezone = profile?.timezone          // ← 真正生效的字段
    || proxy?.last_timezone                  // GeoIP 判出来的，常是错的
    || countryGeo?.timeZone
    || 'America/New_York';                   // 兜底
```

语言同理，`profile.languages` 数组优先于 `locale`：

```js
const rawPrimary = profile?.languages?.[0] || overrides.ui_locale || countryGeo?.primaryLang || 'en-US';
```

**改 `timezoneId` / `locale` 是白改**，会被忽略。

### 坑 4：改 `profile.json` 没用，要改 `desktop-state.json`

运行时读的是 state 里的 `profiles` 数组，`profiles/<id>/profile.json` 只是启动时落盘的副本。

```bash
# 正确：改 state
node -e "
const fs=require('fs'); const f=process.argv[1];
const s=JSON.parse(fs.readFileSync(f,'utf8'));
const p=s.profiles.find(x=>x.id==='<PROFILE_ID>');
p.timezone='Asia/Ho_Chi_Minh'; p.country='VN';
p.languages=['vi-VN','vi','en-US','en'];
fs.writeFileSync(f, JSON.stringify(s,null,2));
" "$STATE/desktop-state.json"
chown camoufox-browser:camoufox-browser "$STATE/desktop-state.json"; chmod 600 "$STATE/desktop-state.json"
systemctl restart camoufox-studio-backend   # 清 state 缓存
```

### 额外坑：`preview` RPC 返回的是硬编码默认值

```js
case 'preview': return buildPreview(params.spec || {});
```

它要的是 `spec` 对象，传 `{id}` 会被忽略，`buildPreview({})` 返回默认的
MacBook Air + `America/New_York` + `en-US`。**据此判断"配置没生效"会误判多轮。**

**真实指纹只能从画面看**（截图 `DISPLAY=:88 import -window root`）：

```bash
apt-get install -y imagemagick x11-apps
DISPLAY=:88 import -window root /tmp/env-check.png
```

自检页 `start.html` 会显示：`IP · 时区 · 语言列表` + `实机自检 N/16 PASS`。

### 额外坑：`save_profile` 是替换语义

只传几个字段会**清空**没传的（`proxy`、`proxy_id` 被清 → 启动报 `err.noProxy`）。
要么传完整对象，要么直接改 state 文件。

## 五、自洽清单（改完要逐项核）

| 项 | 目标 | 怎么核 |
|---|---|---|
| 出口 IP | 与目标国一致 | `GET /api/v1/proxies` 看 `last_ip`/`last_country` |
| 时区 | 与出口国一致 | 截图看自检页封面行 |
| 语言 | 与出口国习惯一致 | 同上（`vi-VN, vi, en-US, en`） |
| UA / platform | 与 persona 一致 | `platform: MacIntel` ↔ `os: macos` |
| 屏幕 | 分辨率+DPI 同时匹配机型 | 自检页 mm 项 |
| WebGL | 无法修 | camoufox 固定输出 `Apple M1, or similar` |

**WebGL 的 `or similar` 是 camoufox 内核固有行为**，不改二进制修不掉。
实测不影响 figma / notion / digitalocean / chatgpt / canva / perplexity（7 个号带着它注册成功）。

## 六、目前唯一可行的出口

TP5（156.240.236.16，香港）**直连 relay 曾被判白名单拒绝，实际是凭据对应的隧道挂了**。
用 `farm tunnel health` 确认真实存活，再用活的那条：

```bash
node farm/bin/farm.mjs tunnel health     # ALIVE / DEAD / PROBE_ERROR
# PROBE_ERROR ≠ 被封，只是探活失败
```

2026-12-09 实测 4/11 存活：vn-a03(VNPT) / vn-a04(FPT) / vn-a06(Viettel) / vn-a07(Viettel)。
TP5 与本地用同一凭据拿到**同一个出口 IP**（14.191.149.2），两边一致。

**GeoIP 偏差**：MaxMind 把 `14.191.149.2` 归到 `Asia/Bangkok`。都是 UTC+7、offset 相同，
但字符串不同 —— 所以要显式写 `profile.timezone` 覆盖它。
