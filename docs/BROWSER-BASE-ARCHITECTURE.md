# Camoufox 浏览器公共工程基座架构设计规格书（V2 · 定稿）

> **状态**：需求与架构方向已确认（2026-12-26），供下游工程团队（6.3）按 Phase 0 → Phase 3 直接落地执行。
> - **开发组织**：唯一 `main` 主干改架构（公共基座 + 业务扩展插件 + 产品配置清单 + 编译/打包 Tag），**不拉长期项目分支**。
> - **核心业务接入形态**：**号池台子平台、地推扩展走纯云端，不需要装 App，不需要敲门**；内部管理运维/需要本地零延迟运行的场景保留独立桌面端产物；号池自动化上号采用无头 SDK/Worker。
> - **审计基线**：主仓 `VERSION = 1.0.192`（commit `26c46b5`），桌面版 `1.1.94`（工作区 `1.1.95`）；对照团队现役多版本标杆 `super-ai-tools`。

---

## 一、核心架构定调：单 `main` 基座 + 免 App 免敲门云端服务化

### 1.1 为什么采用「单 `main` 改架构 + 编译 Tag」而非「按项目建长期分支」

1. **避免合并地狱**：主仓 `.githooks`（[ops/scripts/version-guard.mjs](../ops/scripts/version-guard.mjs)）每次提交自动递增并改写 `VERSION`、`repo-manifest.json`、`package.json` 及 4 个 `*/subrepo.json`，加之 [fingerprint/desktop/server.mjs](../fingerprint/desktop/server.mjs)（29.7k 行）、[ops/cloud-server/gateway.mjs](../ops/cloud-server/gateway.mjs)（10k 行）、[ops/cloud-server/public/index.html](../ops/cloud-server/public/index.html)（7.6k 行）是巨型单体，长期项目分支会导致每次合并全量冲突并迅速演变为多套不兼容代码。
2. **公共能力一次优化、全业务受益**：反检测、指纹引擎、会话保活、代理传输、云端推流内核全部沉淀在 `main` 基座层；各项目专属逻辑装进 `extensions/<biz>/`，通过自动化依赖门禁禁止业务倒灌公共层。
3. **分开打包 + 编译期物理裁剪**：用 `products/<id>/product.manifest.json` 驱动 4 层编译 Tag（Cargo features / Tauri overlay / Vite 静态裁剪 / Node & Cloud 白名单），A 项目产物中 **0 字节**包含 B 项目代码，发版在 `main` 上打独立 Tag（`core-v1.0.XX` + `<product>-vX.Y.Z`）。
4. **分支的唯一用途**：短命开发分支（合完即删）与线上旧版本应急热修分支（从发版 Tag 切出 `release/<product>-vX.Y`，修完同步合回 `main`）。

### 1.2 「台子 / 地推走云端、不装 App、不敲门」的双平面物理隔离架构

现役主云端（`https://156.240.236.16:8443`）是按「裸 IP + 自签证书 + 桌面端内置 TCP/UDP 敲门 + TLS Pinning」设计的；要让**号池台子平台、地推系统等业务方免 App、免敲门直接走云端**，必须将云端入口拆分为**物理隔离的双平面**（严禁直接关闭现役 `8443` 的敲门将管理员后台暴露公网）：

```mermaid
flowchart LR
    subgraph External["外部/业务方（免 App · 免敲门 · 标准浏览器直连）"]
        Taizi["号池台子平台 (Web + 后端)"]
        Promo["地推系统 (纯 Web / 嵌入页)"]
        Future["未来业务平台 (S2S + Web)"]
    end

    subgraph Edge["公网 HTTPS 接入层 (Nginx / Caddy / CF)"]
        TLS["正规 CA 域名 HTTPS + WAF/限流 + WSS 反代"]
    end

    subgraph PublicCloud["L1 公网云端基座实例 (CLOUD_MODE=public_baas · 无敲门)"]
        direction TB
        BaaS["Cloud BaaS Gateway (独立进程/端口, CLOUD_TRUST_PROXY=1)"]
        S2S["S2S API (/api/cloud/v1/sessions + 租户签名鉴权)"]
        Ticket["一次性 Scoped Ticket -> 单会话内存 Token"]
        Viewer["Embeddable Web Viewer (viewer.html + 动态 frame-ancestors + 水印)"]
        Policy["强制 execution_policy=cloud_only (物理不挂载 /admin /local /sync /reveal)"]
    end

    subgraph Internal["内部运维/重工具平面（保留现役敲门安全链）"]
        Knock["camoufox-knockd (TCP/UDP 3步敲门 -> nftables)"]
        StudioGW["Studio 内部网关 (:8443 自签Pinning, Admin/Vault/同步)"]
        StudioApp["Camoufox Studio 桌面端 (管理员) / Operator 桌面端 (按需本地跑)"]
    end

    subgraph Workers["执行面与后台引擎 (L0 + L1 Runtime)"]
        Runtime["Unified CloudBrowserRuntime (Xvnc + openbox + L0 SessionEngine)"]
        Pool["号池无头 Worker (pool-worker SDK/CLI -> 仅调 L0/Vault)"]
        Vault[("PostgreSQL Vault + 加密 Blob 存储")]
    end

    Taizi -->|"S2S 创建会话 / 换一次性 Viewer URL"| TLS
    Promo -->|"浏览器打开 / iframe 嵌入"| TLS
    Future --> TLS
    TLS --> BaaS
    BaaS --> S2S
    BaaS --> Ticket
    Ticket --> Viewer
    BaaS --> Policy
    BaaS --> Runtime

    StudioApp --> Knock --> StudioGW --> Runtime
    StudioGW --> Vault
    BaaS --> Vault
    Pool --> Vault
```

---

## 二、现状实证审计（`v1.0.192` 十大耦合热点与阻塞点）

| 级别 | 耦合 / 阻塞点 | `v1.0.192` 精确代码位置 | 为什么必须解决 |
| :-: | :--- | :--- | :--- |
| **P0** | **云端推流器反向硬依赖 `farm/` 业务仓** | [ops/cloud-server/vault-stream-runner.mjs](../ops/cloud-server/vault-stream-runner.mjs#L40-L42)、[L438-L439](../ops/cloud-server/vault-stream-runner.mjs#L438-L439)、[L595-L606](../ops/cloud-server/vault-stream-runner.mjs#L595-L606) 动态加载 `farm/core/profile-spec-v2.mjs` 与 `account-profile.mjs` | 公网云端基座打包不能包含 `farm/`，当前缺 `farm/` 会直接报错崩溃。 |
| **P0** | **Antigravity 业务倒灌进 `shared/` 且网关顶层强依赖** | [fingerprint/shared/antigravity-eligibility.mjs](../fingerprint/shared/antigravity-eligibility.mjs)（883L）；[ops/cloud-server/gateway.mjs](../ops/cloud-server/gateway.mjs#L89-L107) 启动缺失直接 `throw Error` | 地推/其他业务云端网关无法裁剪掉 Antigravity 代码。 |
| **P0** | **安全漏洞：`/local/pull` 不检 `execution_mode`，且默认全开明文凭据** | [ops/cloud-server/migrations/003-account-grants-and-cloud-sessions.sql](../ops/cloud-server/migrations/003-account-grants-and-cloud-sessions.sql#L10) 虽声明 `execution_mode='cloud_stream'`，但 [gateway.mjs](../ops/cloud-server/gateway.mjs#L5508-L5510) `/local/pull` 只检 `launch_cloud`；[004-grant-proxy-overrides.sql](../ops/cloud-server/migrations/004-grant-proxy-overrides.sql#L4-L10) 默认给全员加 `reveal_credentials` | 免敲门云端场景下若不封堵，外部用户可把 Cookie/环境快照拉到本地并导出明文凭据。 |
| **P0** | **云端 Viewer 写死禁止外部平台嵌入 + 强依赖 `SameSite=Strict` Cookie** | [gateway.mjs](../ops/cloud-server/gateway.mjs#L138-L139)（`VIEWER_HTML_CSP` 写死 `frame-ancestors 'self'`）、[L845,L881](../ops/cloud-server/gateway.mjs#L845-L886)（硬编码 `X-Frame-Options: SAMEORIGIN`）、[L4081](../ops/cloud-server/gateway.mjs#L4081)（`SameSite=Strict`）、[L9584-L9599](../ops/cloud-server/gateway.mjs#L9584-L9599)（WS 只认登录会话 Cookie） | 台子平台和地推系统无法以 SSO 一次性票据无缝打开或 `iframe` 嵌入云端浏览器画面。 |
| **P0** | **`server.mjs`（29.7kL）超级单体 + 跨仓硬编码路径** | [fingerprint/desktop/server.mjs](../fingerprint/desktop/server.mjs#L17632-L17701)（`CLIENT_EDITION` 白名单仍放行 `profile.verifyAccount`）、[L23016-L23026](../fingerprint/desktop/server.mjs#L23016-L23026)（硬编码 `cockpit-tools` CLI 与 `/Volumes/hello/wj/...`） | 181 个 RPC 共享闭包变量，无法按产品裁剪运行时能力。 |
| **P0** | **`farm/` 与 `desktop/` 互相反向依赖 + 契约双份拷贝** | `farm/core/*` 导入 `fingerprint/desktop/{netd-bridge,edge-client,account-vault-client}.mjs`；`desktop/account-ops-runner.mjs` 反向 spawn `ops/scripts/open-account.mjs`；[fingerprint/desktop/account-vault-contract.mjs](../fingerprint/desktop/account-vault-contract.mjs) 与 [ops/cloud-server/account-vault-contract.mjs](../ops/cloud-server/account-vault-contract.mjs) 逐字节重复 | 号池无法脱离桌面代码单独打包成无头 SDK；协议修改容易漏同步。 |
| **P1** | **双轨推流与双份前端割裂** | Line A（`desktop-state.json` + SQLite + `stream-manager.mjs`）与 Line B（PG `vault.*` + `vault-stream-runner.mjs`）并行；桌面 User 模式用 `iframe /cloud-proxy/` 加载 7,585 行原生 JS [ops/cloud-server/public/index.html](../ops/cloud-server/public/index.html) | 维护两套推流与两套 UI；旧版 `cloud-client-server.mjs` 被前端报错提示为过时内核。 |
| **P1** | **HUD 公共能力与 Google 业务动作混写** | [fingerprint/desktop/browser-hud.py](../fingerprint/desktop/browser-hud.py#L44-L50)（1,112L）混杂通用功能（TOTP/粘贴/一键翻译还原）与 Google `转短信` | 非 Google 业务无法复用 HUD，受限端存在越权动作风险。 |
| **P1** | **硬编码 `tp5` IP / TLS Pin / 遗留命名 & Vault Schema 写死 Google** | `156.240.236.16` 散落 8+ 文件；[fingerprint/desktop/src-tauri/src/main.rs](../fingerprint/desktop/src-tauri/src/main.rs#L426) 留 `gmail-account-creator`；[001-account-vault.sql](../ops/cloud-server/migrations/001-account-vault.sql) 写死 `gmail_ok`/`eligibility`/`antigravity` | 新项目接入必须硬改源码与表结构，缺 `tenant_id / product_id` 隔离。 |
| **P1** | **0 编译期裁剪 + 构建缓存与打包缺陷** | [Cargo.toml](../fingerprint/desktop/src-tauri/Cargo.toml) 无 features；[vite.config.ts](../fingerprint/desktop/vite.config.ts) 无隔离裁剪；[remote-ops.mjs](../ops/scripts/remote-ops.mjs#L307-L326) 单一 UI 缓存；[sign-macos-app.mjs](../fingerprint/desktop/scripts/sign-macos-app.mjs#L329) 误删跨 target DMG；[publish-cloud-release.mjs](../ops/scripts/publish-cloud-release.mjs#L118-L155) 解引用整个 `src/` 软链 | 多产品交替构建会缓存串脏、误删安装包，且云端包可能夹带 `farm/`/`biz/`。 |

---

## 三、免 App · 免敲门云端浏览器服务（Cloud BaaS）专项设计

### 3.1 业务平台免登录无缝接入时序（S2S + 一次性 Scoped Ticket）

```mermaid
sequenceDiagram
    participant U as 业务用户浏览器 (台子/地推)
    participant Biz as 业务方后端 (号池台子 / 地推系统)
    participant GW as 公网 Cloud BaaS 网关 (域名 HTTPS · 免敲门)
    participant RT as CloudBrowserRuntime (Xvnc + L0 Camoufox)

    U->>Biz: 点击「打开浏览器」(已登录业务方系统)
    Biz->>GW: POST /api/cloud/v1/sessions (Bearer 租户 S2S Token)<br/>{ tenantId, subjectId, operatorId, policy:"cloud_only", proxyOverride, watermark, ttlSec }
    GW->>RT: 校验租户归属 & 租约互斥 -> 启动隔离 Camoufox + Xvnc
    RT-->>GW: { sessionId, displayNum, specHash }
    GW-->>Biz: { sessionId, launchTicket (一次性, 60s), viewerUrl }
    Biz-->>U: 返回 viewerUrl (新开标签页 或 iframe 嵌入)
    U->>GW: GET /viewer.html?ticket=...&embed=1
    GW-->>U: 下发 viewer.html (动态 CSP frame-ancestors 白名单, 无 X-Frame-Options 冲突)
    U->>GW: POST /api/cloud/v1/sessions/redeem { ticket } (消费后立即作废)
    GW-->>U: 返回单会话内存 Token (scopedToken, 仅限此 sessionId 的 WS/状态/关闭)
    U->>GW: WSS /ws/cloud-vnc/:sessionId (Sec-WebSocket-Protocol 携带 scopedToken)
    GW->>RT: 桥接 RFB 像素流 + 实时心跳 + 权限/过期/强踢监听
    U->>GW: 点击关闭 或 超时 / 业务方调 DELETE /api/cloud/v1/sessions/:id
    GW->>RT: L0 gracefulStop() 写回 storage-state.json -> 提交 Vault 快照 -> 释放租约
    GW-->>Biz: Webhook 回调 session.stopped (含新 revision & 状态)
```

### 3.2 关键安全与跨域嵌入规则

1. **一次性 Ticket → 单会话内存 `scopedToken`（绕开跨站 Cookie 限制，最小化爆炸半径）**：
   - `viewer.html` 加载后在 JS 内存中用一次性 `ticket` 调 `/api/cloud/v1/sessions/redeem` 换取 `scopedToken`（**仅存 JS 内存变量，不写 `localStorage` / Cookie**），通过 WebSocket 子协议（`Sec-WebSocket-Protocol: cfx-vnc-v1, bearer.<scopedToken>`）鉴权，100% 穿透跨域 `iframe` 与 Safari ITP，同时也完全支持新开标签页直连。
   - `scopedToken` 严格绑定单一 `sessionId` + 来源 IP/UA 摘要，仅允许连接该条 WS 画面、查状态与关闭该会话；调用任何其他账号或管理/本地接口均直接返回 `403`/`404`。
2. **动态 `CSP frame-ancestors`**：
   - `viewer.html` 按 `manifest.cloud.allowedFrameAncestors`（或租户配置白名单）动态输出 `Content-Security-Policy: ...; frame-ancestors 'self' https://taizi.example.com`，**不发送冲突的 `X-Frame-Options: SAMEORIGIN`**；非嵌入页继续保持 `frame-ancestors 'none'`。
3. **无敲门场景的 6 道安全防线**：
   - **网络层**：正规 CA 域名 HTTPS（Nginx/Caddy/CF），网关仅监听 `127.0.0.1` + `CLOUD_TRUST_PROXY=1` + 限流 + 黑名单。
   - **编译裁剪层**：公网云端包（`cloud-baas`、`promo-cloud`）物理不打包、不挂载 `/api/admin/*`、`/local/*`、`/api/sync/pull-profile`、明文凭据接口、`desktop/*.mjs` 与 `farm/`。
   - **策略强制层**：服务端中间件强制 `execution_policy = 'cloud_only'`，默认 `rawSecretReveal = false`。
   - **会话保护层**：最大会话时长、空闲自动回收、后台强踢（WS close `4003`）、防截图透明水印（操作人/时间/租户）、可配置剪贴板模式（`both | to_remote_only | disabled`）。
   - **出站代理层**：维持 `CAMOUFOX_DISABLE_DIRECT_EGRESS=1`，云端浏览器强制走代理/隧道。
   - **优雅关闭保活层**：所有关闭/超时/强踢统一走 L0 `gracefulStop()`，严禁 `SIGKILL`（遵守 `AGENTS.md §5`）。
4. **控制面与执行面解耦（支持多机扩容）**：
   - 抽象 `StreamNodeAdapter`：初期默认 `LocalStreamNodeAdapter`（同机 Unix Socket 零开销）；并发超过单机 `DISPLAY :40..:199` 上限时平滑扩展 `RemoteStreamNodeAdapter` 挂接多台浏览器宿主机，业务方与前端无感知。

### 3.3 Cloud Browser Session API 契约清单

| 接口 | 鉴权方式 | 职责与核心字段 |
| :--- | :--- | :--- |
| `POST /api/cloud/v1/sessions` | 租户 S2S Token (`Authorization: Bearer cfx_s2s_...`) | 启动或复用云端隔离浏览器。入参：`tenantId`, `subjectId`, `operatorId`, `executionPolicy: "cloud_only"`, `proxyOverride?`, `maxDurationSec?`, `embed?`, `clipboardMode?`, `watermarkText?`, `webhookUrl?`。返回：`sessionId`, `launchTicket`, `viewerUrl`, `expiresAt`。 |
| `POST /api/cloud/v1/sessions/:id/ticket` | 租户 S2S Token | 为运行中会话重新签发一次性 `launchTicket`（旧 ticket 立即作废）。 |
| `GET /api/cloud/v1/sessions/:id` | S2S Token 或单会话 `scopedToken` | 查询状态（`starting \| running \| stopping \| stopped`、在线数、剩余秒数、脱敏出口摘要）。 |
| `DELETE /api/cloud/v1/sessions/:id` | S2S Token 或单会话 `scopedToken` | 优雅关闭云端浏览器并回写快照、释放租约。 |
| `POST /api/cloud/v1/sessions/redeem` | 一次性 `ticket` | 消费 `ticket` 换取内存 `scopedToken` 与视图配置（水印、剪贴板策略、`embed` 标记）。 |
| `WSS /ws/cloud-vnc/:sessionId` | WS 子协议 `bearer.<scopedToken>` | 桥接 RFB 像素流；`embed=1` 时向 `window.parent` 广播 `cfx:ready / cfx:connected / cfx:disconnected / cfx:stopped / cfx:expired`。 |

---

## 四、四层基座目录蓝图与核心解耦契约

### 4.1 零破坏仓库目录蓝图（延续现有 `1+3` 分仓与根软链）

```text
camoufox-profile-suite/
├── VERSION                                  # 基座唯一提交版本真源 (1.0.192 -> 1.0.193...)
├── repo-manifest.json                       # 扩展登记 products/ 与 extensions/ scope
├── products/                                # [新增] 产品装配清单与编译期 Overlay 单一真源
│   ├── registry.json                        # 注册表 + 历史别名 (admin -> platform-studio)
│   ├── cloud-baas/                          # 通用公网云端浏览器基座（台子平台直连 · 免App免敲门）
│   │   └── product.manifest.json
│   ├── promo-cloud/                         # 地推纯云端产品包（免App免敲门 · 带地推渠道扩展）
│   │   └── product.manifest.json
│   ├── pool-worker/                         # 号池自动化上号无头 SDK / CLI（0 UI / 0 Tauri / 0 CloudServer）
│   │   └── product.manifest.json
│   ├── operator-client/                     # 小哥受限桌面端（仅需本地跑/HUD 时打包；0 Admin 代码）
│   │   ├── product.manifest.json
│   │   ├── tauri.overlay.json
│   │   └── tauri.windows.overlay.json
│   └── platform-studio/                     # 内部管理员全功能桌面端（保留敲门 + 本地调试 + SuiteLab）
│       ├── product.manifest.json
│       ├── tauri.overlay.json
│       └── tauri.windows.overlay.json
├── extensions/                              # [新增] 业务扩展层（门禁：严禁被 L0/L1/L2 反向 import）
│   ├── google-antigravity/                  # 迁出 antigravity-eligibility / QR→SMS / cockpit-tools / HUD 按钮
│   ├── account-vault/                       # 号池账本与 Vault 专用管理视图/路由
│   ├── promo-channel/                       # 地推渠道隔离 / 水印策略 / 会话时限 / 业务钩子
│   └── phone-edge-transport/                # 手机反向隧道 + phone-edge 短信池 ProxyTransport 插件
├── fingerprint/                             # [子仓 1 · 收敛为 L0 + L2 纯基座]
│   ├── src/camoufox/                        # L0 浏览器内核 + 下沉的 session-engine & profile-spec-v2
│   ├── src/transport/                       # L0 代理与传输层（抽离自 desktop/{netd-bridge,proxy-relay,ip-reputation,ping0-gate,edge-client}）
│   ├── shared/                              # L0 纯共享（zstd / proxy-qr / contracts 单源，清退业务代码）
│   └── desktop/                             # L2 桌面壳 + 插件化桥 + React Shell + dist-profiles/<product>/
├── ops/                                     # [主仓 · 运维与 L1 云端基座]
│   ├── cloud-server/                        # L1 可插拔云端内核（core/ + stream-runtime/ + routes/ + embed-viewer/）
│   └── scripts/                             # product-build / remote-ops / pack-sdk / product-security-gate / dep-boundary-guard
├── biz/                                     # [子仓 2 · 第三方浏览器/接码适配器，解耦对 farm/ 依赖]
└── farm/                                    # [子仓 3 · 注册/号池流水线，仅正向消费 L0/L1 契约]
```

### 4.2 核心解耦接口定义（TypeScript 契约参考）

```ts
// ── L0 浏览器会话引擎（下沉自 farm/core/account-profile.mjs + profile-spec-v2.mjs）──
export interface BrowserSessionEngine {
  launch(spec: ProfileLaunchSpec, options: {
    store: ProfileStore;
    transport: ProxyTransport;
    displayMode: "headed" | "xvfb" | "headless";
    browserExtensions?: string[];          // 按业务白名单加载 .xpi（默认空）
    hudActions?: HudActionDescriptor[];    // 桌面 HUD 声明式动作槽
  }): Promise<ManagedBrowserSession>;
}

export interface ManagedBrowserSession {
  readonly sessionId: string;
  readonly profileId: string;
  readonly specHash: string;               // ProfileSpecV2 不可变指纹哈希
  getPlaywrightContext(): unknown;
  gracefulStop(reason: string): Promise<{ stateSaved: boolean; revision?: number }>;
}

// ── L0 存储与网络抽象 ──
export interface ProfileStore {
  readonly kind: "local-fs" | "pg-vault" | "cloud-ephemeral";
  acquireLease(profileId: string, holder: LeaseHolder): Promise<LeaseHandle>;
  materializeToDir(profileId: string, targetDir: string, lease: LeaseHandle): Promise<ProfileSpecV2>;
  commitFromDir(profileId: string, sourceDir: string, lease: LeaseHandle): Promise<{ revision: number }>;
  releaseLease(lease: LeaseHandle): Promise<void>;
}

export interface ProxyTransport {
  readonly kind: "direct-proxy" | "netd-tunnel" | "phone-edge";
  prepareEndpoint(req: TransportRequest): Promise<ResolvedProxyEndpoint>;
  probePurity(endpoint: ResolvedProxyEndpoint): Promise<IpPurityReport>;
  teardown(endpointId: string): Promise<void>;
}

// ── L1 云端执行面节点抽象 ──
export interface StreamNodeAdapter {
  readonly nodeId: string;
  startSession(req: CloudSessionStartSpec): Promise<ActiveCloudStream>;
  stopSession(sessionId: string, reason: string): Promise<{ revision?: number }>;
  attachRfbStream(sessionId: string, ws: WebSocket, meta: WsClientMeta): Promise<boolean>;
  getHealth(): Promise<{ activeSessions: number; maxSessions: number; loadAvg: number }>;
}

// ── L1/L2 插件化扩展契约 ──
export interface CloudRoutePlugin {
  id: string;
  mountPrefix: string;                     // e.g. "/api/ext/promo" | "/api/ext/antigravity"
  allowedModes: Array<"public_baas" | "internal_knock">;
  register(ctx: CloudRuntimeContext, router: CloudRouter): void;
}

export interface BridgeRpcPlugin {
  id: string;
  requiredFeatures?: string[];
  register(ctx: BridgeRuntimeContext, registry: RpcRegistry): void;
}
```

### 4.3 `ProductManifest` 样板配置（`promo-cloud` 与 `pool-worker` 参考）

```json
// products/promo-cloud/product.manifest.json（地推纯云端：免App、免敲门、0桌面）
{
  "schema": 1,
  "id": "promo-cloud",
  "displayName": "Camoufox Promo Cloud",
  "version": "1.0.0",
  "minCoreVersion": "1.0.192",
  "targets": ["cloud-bundle"],
  "executionPolicy": "cloud_only",
  "networkAccess": "public_domain_https",
  "extensions": ["promo-channel"],
  "features": {
    "cloudStreamViewer": true,
    "s2sEmbedApi": true,
    "localProfiles": false,
    "cloudSyncProfiles": false,
    "adminConsole": false,
    "accountVaultAdmin": false,
    "farmAutomation": false,
    "rawSecretReveal": false,
    "localCamoufoxEngine": false,
    "netdSidecar": false
  },
  "cloud": {
    "productEnvId": "promo-cloud",
    "enableS2sEmbedApi": true,
    "allowKnockFreePublicAccess": true,
    "allowedFrameAncestors": [],
    "defaultClipboardMode": "to_remote_only",
    "forceWatermark": true,
    "mountAdminRoutes": false,
    "mountLocalSyncRoutes": false,
    "allowRawSecretReveal": false
  },
  "desktop": null,
  "frontend": {
    "mode": "web-only",
    "entry": "src/entries/promo-cloud.tsx",
    "outDir": "dist-profiles/promo-cloud",
    "tauriAliasShim": "src/platform/web-shim.ts",
    "i18nPacks": ["core", "promo"],
    "forbiddenImportPatterns": [
      "@tauri-apps/",
      "/src/components/AdminGateLogin",
      "/src/components/Users",
      "/src/components/LocalBrowsing",
      "/src/components/donut/SuiteLabView",
      "/src/components/donut/ApiCliView"
    ]
  },
  "packaging": {
    "cloudEntry": "ops/cloud-server/promo-gateway.mjs",
    "include": [
      "ops/cloud-server/core/**",
      "ops/cloud-server/promo-gateway.mjs",
      "ops/cloud-server/public/viewer.html",
      "ops/cloud-server/public/novnc/**",
      "extensions/promo-channel/**",
      "fingerprint/src/camoufox/**",
      "fingerprint/src/transport/**",
      "fingerprint/src/utils/**",
      "fingerprint/shared/**",
      "fingerprint/desktop/dist-profiles/promo-cloud/**"
    ],
    "exclude": [
      "fingerprint/desktop/*.mjs",
      "fingerprint/desktop/src-tauri/**",
      "ops/cloud-server/data/**",
      "farm/**",
      "biz/**"
    ]
  },
  "securityGate": {
    "forbiddenFrontendMarkers": [
      "__TAURI__",
      "@tauri-apps",
      "127.0.0.1:17420",
      "Camoufox.app",
      "AdminGateLogin",
      "/api/admin/users",
      "/api/admin/update/upload",
      "farm/core"
    ],
    "forbiddenArchiveGlobs": [
      "fingerprint/desktop/*.mjs",
      "**/src-tauri/**",
      "**/farm/**",
      "**/biz/**",
      "**/.env",
      "**/sources.json"
    ],
    "disabledRouteProbes": [
      "/api/admin/users",
      "/api/admin/update/upload",
      "/api/sync/pull-profile",
      "/api/workspaces/accounts/probe/local/pull",
      "/api/v1/accounts/probe/reveal"
    ]
  }
}
```

```json
// products/pool-worker/product.manifest.json（号池自动化无头 SDK/CLI）
{
  "schema": 1,
  "id": "pool-worker",
  "displayName": "Camoufox Pool Worker SDK",
  "version": "1.0.0",
  "minCoreVersion": "1.0.192",
  "targets": ["npm-sdk"],
  "executionPolicy": "headless_worker",
  "networkAccess": "internal_sdk",
  "extensions": ["google-antigravity", "phone-edge-transport"],
  "features": {
    "localCamoufoxEngine": true,
    "netdSidecar": true,
    "adminConsole": false,
    "cloudStreamViewer": false
  },
  "cloud": null,
  "desktop": null,
  "frontend": null,
  "packaging": {
    "runtimeEntry": "fingerprint/src/camoufox/index.mjs",
    "include": [
      "fingerprint/src/camoufox/**",
      "fingerprint/src/transport/**",
      "fingerprint/src/utils/**",
      "fingerprint/shared/**",
      "extensions/google-antigravity/**",
      "extensions/phone-edge-transport/**"
    ],
    "exclude": [
      "fingerprint/desktop/**",
      "ops/cloud-server/**",
      "biz/**"
    ]
  },
  "securityGate": {
    "forbiddenFrontendMarkers": [],
    "forbiddenArchiveGlobs": [
      "**/src-tauri/**",
      "**/desktop/src/**",
      "**/cloud-server/**",
      "**/.env",
      "**/sources.json"
    ]
  }
}
```

---

## 五、五大业务画像与交付形态全景矩阵

| 业务方 / 产品 ID | 接入方式 | 需装 App？ | 需敲门？ | 执行策略 | 独立产物形态 | 构建位置（`AGENTS.md §1`） | 安全与裁剪红线 |
| :--- | :--- | :-: | :-: | :--- | :--- | :--- | :--- |
| **1. 号池台子平台**<br>`cloud-baas` | 台子后端调 S2S API，前端新开页或 `iframe` 嵌入云端画面 | **否** | **否** | `cloud_only` | `cloud-baas-release-<ver>.tar.gz` | **100% `tp5`** | 物理不打包 Admin/Local/Farm；仅认租户 S2S Token 与一次性单会话 Ticket；禁快照下载与明文密码接口。 |
| **2. 地推扩展**<br>`promo-cloud` | 浏览器直连独立域名 HTTPS 或嵌入地推后台 | **否** | **否** | `cloud_only` | `promo-cloud-release-<ver>.tar.gz`（独立 systemd `camoufox-promo-gateway`） | **100% `tp5`** | 强制水印 + 会话时限 + 禁导出 Cookie/拉快照 + 禁明文凭据；0 `@tauri-apps` / 0 桌面桥 / 0 管理路由。 |
| **3. 号池上号引擎**<br>`pool-worker` | 服务器后台脚本 / 集群直接 `import` 或 CLI 调用 | **否** | **否** | `headless_worker` | `@camoufox-suite/pool-worker-<ver>.tgz` | **100% `tp5`** | 0 React / 0 Vite / 0 Tauri / 0 CloudServer；仅含 L0 `browser-core` + `net-transport` + 必要扩展。 |
| **4. 小哥手动操作**<br>`operator-client` | 纯云端直接走 `cloud-baas` 免装；需本地零延迟/HUD 时装受限桌面包 | 按需 | 纯云否；桌面按需 | 纯云 `cloud_only` / 桌面 `local_sync` | 受限桌面 `.dmg` / `.exe` + OTA Patch（按需） | UI/Win 在 `tp5`；macOS 签名在本机 | 桌面包编译期物理裁剪 0 字节 Admin/Vault管理/Farm代码；HUD 仅挂载授权动作。 |
| **5. 内部管理总控台**<br>`platform-studio` | 内部管理员/研发桌面端（保留现有全功能 + 敲门运维） | **是** | **是**（保留 `8443`） | `hybrid` | 现役融合版 `.dmg` / `.exe` + 内部云网关包 | UI/Win/Cloud 在 `tp5`；macOS 签名在本机 | 保留现有 `knockd` + TLS Pin + `admin_gate`，旧命令 100% 兼容。 |
| **6. 未来新项目**<br>`<new-id>` | 按需选「免 App 纯云 / 无头 SDK / 受限桌面」 | 按需 | 按需 | 按 manifest | 4 步零改基座接入：`extensions/<id>` + `products/<id>` + `registry.json` + 构建 | 同上铁律 | 自动继承全部 L0 优化与 L4 安全门禁。 |

---

## 六、编译 Tag、版本/Tag、`tp5` 单点缓存与安全门禁

### 6.1 四层编译 Tag 贯通（借鉴 `super-ai-tools` 成熟范式）

1. **Layer 1 · Rust / Cargo `--features` + `build_policy.rs`**（桌面产品）：
   - `Cargo.toml` 定义互斥产品 Feature（`product-platform-studio`、`product-operator-client`）与能力 Feature（`sidecar-camoufox`、`sidecar-netd`、`firefox-menu`、`updater-ota`）。
   - `build_policy.rs` + `build_frontend.rs` 编译期强验互斥 Feature 恰好 1 个、校验合并后 `tauri.conf.json` 与 `manifest` 的 `identifier`/`productName`/`frontendDist`/`CSP != null`/capabilities 一致；生成 `$OUT_DIR/product_policy.rs` 替代 `main.rs` 的运行期猜测；仅启用 `sidecar-netd` 时执行 `link_xfrpc_ios_if_present`。
2. **Layer 2 · Tauri Config Overlay（RFC 7396 Merge Patch）**：
   - 基座 `tauri.conf.json` 置空 `bundle.resources: []` 与 `beforeBuildCommand: null`，由 `products/<id>/tauri.overlay.json` 注入独立 `productName`、`identifier`、`frontendDist: "../dist-profiles/<id>"`、`resources/suites/<id>/**/*`、独立 `Info.<id>.plist` 与非空 `csp`。
3. **Layer 3 · Vite / TS 静态裁剪 + Web Shim**：
   - `vite.config.ts` 读取 `CAMOUFOX_PRODUCT`，将 `features` 展平为顶层布尔常量 `__FEAT_<NAME>__` 确保 100% 死代码消除；`camoufoxProductIsolationPlugin` 在 `load(id)` 阶段对 `forbiddenImportPatterns` 抛错阻断；`mode === "web-only"` 用 `resolve.alias` 将 `@tauri-apps/*` 替为 `web-shim.ts`；`i18n` 按 `core / admin / operator / promo` 分包。
4. **Layer 4 · Node / Cloud / SDK 白名单分发**：
   - `publish-cloud-release.mjs --product <id>` 严格按 `packaging.include / exclude` 打包，**禁止解引用整个根 `src/` 目录**，写入 `.release-meta.json`，云端热更强验 `X-Release-Product === CLOUD_PRODUCT_ID`。
   - `stage-resources.mjs --product <id>` 输出隔离至 `src-tauri/resources/suites/<id>/`。
   - `ops/scripts/pack-sdk.mjs --product pool-worker` 生成纯净最小依赖 `.tgz`。

### 6.2 双层版本、Git Tag 与 `tp5` 单点缓存治理

- **双层版本**：根 `VERSION` 保持 `.githooks` 自动递增，[version-guard.mjs](../ops/scripts/version-guard.mjs) 增补 `product:<id>` 与 `ext:<id>`；各产品独立 SemVer 以 `products/<id>/product.manifest.json` 为真源，[bump-version.mjs](../fingerprint/desktop/scripts/bump-version.mjs) 支持 `--product <id>` 原子同步对应 Overlay 文件。
- **Git Tag 规范**（升级 [check-distribution.mjs](../ops/scripts/check-distribution.mjs)）：基座里程碑 `core-v<MAJOR.MINOR.PP>`；产品发版 `<product>-v<X.Y.Z>`（如 `cloud-baas-v1.0.0`、`promo-cloud-v1.0.0`、`pool-worker-v1.0.0`、`operator-client-v1.0.0`、`platform-studio-v1.1.96`）。
- **`tp5` 单点缓存隔离**（维持 `/root/.cache/camoufox-remote-build/` 唯一根）：
  - **共享**：`npm/`、`cargo-registry/`、`xwin/`、`win-assets/`、`cargo-target-win/`、`tmp/`（>24h 清理）；
  - **按 `(ws_key, product)` 隔离**：`tsc/<ws_key>/<product>.tsbuildinfo`、`vite/<ws_key>/<product>/`、`state/ui-hash-<ws_key>-<product>`（哈希纳入 manifest+VERSION+src+extensions）、`artifacts/<product>/`（仅留最新 2 份）；回传 `dist-profiles/<product>/` 时按 SHA-256 保活 mtime；修复 [sign-macos-app.mjs](../fingerprint/desktop/scripts/sign-macos-app.mjs#L329) 按 `${productName}${tagSuffix}_` 清理旧 DMG。

### 6.3 自动化依赖门禁 + 四层产物防泄漏门禁

1. **`ops/scripts/dep-boundary-guard.mjs`**（接入 `npm run remote:check`）：
   - 强制断言 `fingerprint/src/**`、`fingerprint/shared/**`、`ops/cloud-server/core/**` **0 引用** `extensions/**`、`farm/**`、`biz/**`、`products/**`；`extensions/<A>/**` **0 引用** `extensions/<B>/**`。
2. **`ops/scripts/product-security-gate.mjs`**（接入 `artifact-quality-gate.mjs` L4 + `npm run gate:self-test` 4 项负向变异自测）：
   - **G1 编译期互锁**：Vite `load()` 越权拦截 + Cargo `build_policy.rs` 配置一致校验。
   - **G2 前端字节扫描**：0 软链 / 0 `.map` / 0 dev 入口；扫描 `forbiddenFrontendMarkers`。
   - **G3 归档与二进制审计**：100% 命中白名单且 0 命中禁路径；`tar` 0 软链；桌面二进制 `strings` 无他产品 `identifier`。
   - **G4 隔离冷启动探活（在 `tp5` 执行）**：验证 `/api/health` 返回预期 `product` & `version`，且禁用路由探测（`/api/admin/*`、`/local/*`、`/api/sync/pull-profile`、`/reveal`）全部返回 `403`/`404`。

---

## 七、分阶段零破坏落地路线图（6.3 执行清单）

> **执行铁律**：
> 1. 全部编译、UI 构建、测试、门禁探活严格经 [ops/scripts/remote-ops.mjs](../ops/scripts/remote-ops.mjs) 在 `tp5` 执行，严禁本机 macOS 直跑全量测试或 Vite/tsc（见 [AGENTS.md](../AGENTS.md) §1）。
> 2. 每个 Phase 合并回 `main` 后，现役 `Camoufox Studio`（`npm run desktop:build:tp5`）与 `tp5` `8443` 生产云网关必须 100% 零回归。
> 3. **切勿直接修改现役 `8443` 的敲门逻辑或覆盖 `/opt/camoufox-cloud/cloud-server/data/`**。

### Phase 0：安全止血、契约统一与清单/缓存底座
- [ ] **P0.1 封堵服务端 `cloud_only` 与明文凭据漏洞**：新增 PG 迁移 `005-execution-policy-and-tenants.sql`（增加 `tenant_id`、`product_id`、`execution_policy ('cloud_only' | 'local_sync' | 'hybrid')`，取消新建授权默认 `reveal_credentials`）；在 [gateway.mjs](../ops/cloud-server/gateway.mjs#L5508) `/local/*` 与 `/api/sync/pull-profile` 强拦 `execution_policy === 'cloud_only'` 返回 `403`。
- [ ] **P0.2 消除双份重复契约**：将 `account-vault-contract.mjs` 收归 `fingerprint/shared/contracts/account-vault-contract.mjs`，原两处保留薄重导出垫片。
- [ ] **P0.3 建立产品清单与依赖门禁骨架**：创建 `products/registry.json` 与 5 份 `product.manifest.json`；落地 `ops/scripts/dep-boundary-guard.mjs`（记录存量 baseline，零容忍新增倒灌）。
- [ ] **P0.4 升级构建与缓存基建**：升级 `remote-ops.mjs` 支持 `--product` 隔离 `tsc/vite/ui-hash` 与 SHA-256 保活回传；修复 `sign-macos-app.mjs` L329 DMG 清理前缀；扩展 `version-guard.mjs`、`bump-version.mjs`、`check-distribution.mjs`。
- **P0 验收**：`npm test` 在 `tp5` 全绿；新增单测覆盖 `cloud_only` 调 `/local/pull` 返回 `403`；现役 `desktop:build:tp5` 与 `remote:deploy:cloud` 零回归。

### Phase 1：斩断架构倒置 + L0/L1 核心下沉
- [ ] **P1.1 下沉 L0 会话内核**：将 `profile-spec-v2.mjs` 与纯浏览器持久化会话/优雅关闭锁从 `farm/core/` 下沉至 `fingerprint/src/camoufox/`；`farm/core/` 改为转发调用；改造 [vault-stream-runner.mjs](../ops/cloud-server/vault-stream-runner.mjs) **彻底消除对 `farm/` 的所有依赖**。
- [ ] **P1.2 抽离 L0 网络与代理传输层**：将 `netd-bridge` / `proxy-relay` / `ip-reputation` / `ping0-gate` / `edge-client` 抽至 `fingerprint/src/transport/`，原 `desktop/` 保留垫片；斩断 `farm/` 对 `fingerprint/desktop/` 的反向依赖。
- [ ] **P1.3 清退 `shared/` 业务倒灌**：将 [antigravity-eligibility.mjs](../fingerprint/shared/antigravity-eligibility.mjs) 迁入 `extensions/google-antigravity/`，`gateway.mjs` 改为按产品可选挂载 `CloudRoutePlugin`。
- [ ] **P1.4 统一云端推流内核 + 控制/执行面解耦**：合并 `stream-manager.mjs` 与 `vault-stream-runner.mjs` 公共 Xvnc/openbox 管理层为 `ops/cloud-server/core/cloud-browser-runtime.mjs`，抽象 `StreamNodeAdapter`（默认 `LocalStreamNodeAdapter`）。
- [ ] **P1.5 拆解 `server.mjs` 与 `browser-hud.py` 插件起点**：为 `server.mjs` 抽出 `BridgeRuntimeContext` + `RpcRegistry`，剥离 `cockpit-tools` 硬编码、`profile.verifyAccount` 与 Account Manager RPC 至 `extensions/`；为 `browser-hud.py` 抽象声明式 `actions` payload 槽位。
- **P1 验收**：`dep-boundary-guard.mjs` 静态审计归零（公共层对 `farm/`/`biz/`/`extensions/` 引用数 `= 0`）；隔离移除 `farm/` 后云端推流正常冷启动；全套回归/混沌测试在 `tp5` 全绿。

### Phase 2：免 App 免敲门 Cloud BaaS + 地推纯云端首发 + 门禁上线
- [ ] **P2.1 落地 Cloud BaaS 协议与可嵌入 Viewer**：在 `ops/cloud-server/core/` 实现 `/api/cloud/v1/sessions`、`/ticket`、`/redeem`、`DELETE` 及 `WSS /ws/cloud-vnc/:sessionId`；改造 [viewer.html](../ops/cloud-server/public/viewer.html) 支持 `?ticket=...&embed=1`（内存 `scopedToken` 鉴权、动态 `CSP frame-ancestors`、水印、剪贴板策略、`postMessage` 生命周期事件）。
- [ ] **P2.2 落地纯云端产品打包与双平面隔离**：改造 `publish-cloud-release.mjs` 与 `updater.mjs` 支持 `--product` 白名单与 `CLOUD_PRODUCT_ID` 强校验；输出 **`cloud-baas`** 与 **`promo-cloud`** 独立云端包及 Nginx 域名 HTTPS 反代模板配置（待上线前填入实际域名）。
- [ ] **P2.3 落地 Vite Web-Only 裁剪与 L4 防泄漏门禁**：升级 `vite.config.ts`（扁平 `define`、`camoufoxProductIsolationPlugin`、`web-shim.ts`、分包 `i18n`、`dist-profiles/<id>`）；上线 `product-security-gate.mjs`（G1–G4 + 4 项负向变异自测）。
- **P2 验收**：在 `tp5` 独立端口起 `cloud-baas` 与 `promo-cloud` 实例，普通浏览器（**0 App、0 敲门**）验证新开页与跨域 `iframe` 嵌入打开云端 Camoufox、优雅关闭回写登录态；G4 探活验证 `/api/admin/*`、`/local/*`、`/reveal` 100% 返回 `404`/`403`；`npm run gate:self-test` 全绿。

### Phase 3：号池无头 SDK + 桌面端编译 Tag 裁剪 + 前端融合
- [ ] **P3.1 交付 `pool-worker` 无头 SDK**：落地 `ops/scripts/pack-sdk.mjs`，在 `tp5` 产出 `@camoufox-suite/pool-worker-<ver>.tgz`，隔离无 UI 环境验证 `import` 与运行。
- [ ] **P3.2 落地桌面端 Cargo/Tauri 编译期互锁**：改造 `Cargo.toml` features、`build_policy.rs`、`build_frontend.rs`、`tauri.overlay.json`、`stage-resources.mjs --product`、`product-build.mjs`，按需交付受限桌面端 `operator-client`（0 Admin 符号）。
- [ ] **P3.3 渐进收敛双份 UI 与多租户 Vault Schema**：按模块将 `ops/cloud-server/public/index.html`（7.6kL）迁入统一 React Shell；为 PG `vault` 补齐泛型 `platform_type` + `payload_jsonb` 以低成本接入未来非 Google 业务。
- **P3 验收**：`pool-worker.tgz` 纯净安装验证通过；`operator-client` 安装包过 G1–G4 全部门禁；按 4 步模板新建空业务模块可一次构建通过。
