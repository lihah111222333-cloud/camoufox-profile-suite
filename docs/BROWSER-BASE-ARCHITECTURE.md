# Camoufox 浏览器公共工程基座架构设计规格书（V3 · 定稿）

> **状态**：V3 定稿（2026-12-27），Phase 0–2 已在 `main` 落地并通过 TP5 远端全套验收（`v1.0.194` → `v1.0.196`），Phase 3 按本规格同步收口交付。
> - **开发组织**：唯一 `main` 主干改架构（公共基座 + 业务扩展插件 + 产品配置清单 + 编译/打包 Tag），**不拉长期项目分支**。
> - **核心业务接入形态（V3 修正定调）**：
>   - **号池台子平台、地推扩展均走纯云端可视浏览器，不需要装 App，不需要敲门**；
>   - 号池台子执行「上号 / OAuth」时，**不采用无头 Worker**（已移除原误建的 `pool-worker`），而是通过云端 BaaS 真实唤起**可视无痕 Camoufox 浏览器**（`sessionMode: "ephemeral"` + `startUrl` 直达 OAuth 页），人工在可视画面完成授权后自动捕获 OAuth 回调（`captureCallback`）回传业务方并优雅焚毁无痕环境；
>   - **项目专属轻 SDK 差异化维护**：每个接入项目拥有各自独立的轻 SDK 产品包（基于 0 依赖纯 ESM 公共底座 `fingerprint/shared/sdk-core/`，项目专属逻辑独立维护在 `extensions/<biz>/sdk/`，通过 `products/sdk-<biz>/product.manifest.json` 打包为独立 `.tgz`，A 项目 SDK 中 0 字节包含 B 项目代码）；
>   - 内部管理运维（`platform-studio`）与按需本地零延迟操作场景（`operator-client`）保留独立桌面端产物。
> - **里程碑基线**：Phase 0 (`478de26`, `v1.0.194`) → Phase 1 (`v1.0.195`) → Phase 2 (`4c69aeb`, `v1.0.196`) → Phase 3（当前收口）。

---

## 一、核心架构定调：单 `main` 基座 + 免 App 免敲门云端可视浏览器 + 项目专属轻 SDK

### 1.1 为什么采用「单 `main` 改架构 + 编译 Tag」而非「按项目建长期分支」

1. **避免合并地狱**：主仓 `.githooks`（[ops/scripts/version-guard.mjs](../ops/scripts/version-guard.mjs)）每次提交自动递增并改写 `VERSION`、`repo-manifest.json`、`package.json` 及 4 个 `*/subrepo.json`，单 `main` 主干确保公共反检测、指纹引擎、会话保活与推流内核一次优化、全业务受益。
2. **严格分层与零倒灌门禁**：公共核心与云端层沉淀在 `fingerprint/src/`、`fingerprint/shared/`、`ops/cloud-server/core/`；各项目专属扩展与专属轻 SDK 装进 `extensions/<biz>/`；[ops/scripts/dep-boundary-guard.mjs](../ops/scripts/dep-boundary-guard.mjs) `--strict` 强制 0 违规（公共层 0 引用 `farm/`/`biz/`/`extensions/`/`products/`，兄弟扩展 0 互相引用）。
3. **分开打包 + 四层编译期物理裁剪**：用 `products/<id>/product.manifest.json` 驱动 Cargo features / Tauri overlay / Vite 静态裁剪 / Node & Cloud & SDK 白名单，A 项目产物中 **0 字节**包含 B 项目代码，发版在 `main` 上打独立 Tag（`core-v1.0.XX` + `<product>-vX.Y.Z`）。
4. **分支的唯一用途**：短命开发分支（合完即删）与线上旧版本应急热修分支（从发版 Tag 切出 `release/<product>-vX.Y`，修完同步合回 `main`）。

### 1.2 「台子 / 地推走云端可视浏览器、不装 App、不敲门」的双平面物理隔离架构

现役主云端（`https://156.240.236.16:8443`）保留「裸 IP + 自签证书 + 敲门 + TLS Pinning」给内部运维；对外业务平台（号池台子、地推系统、未来业务方）统一通过独立公网域名 HTTPS 接入 **L1 公网云端基座平面（`CLOUD_MODE=public_baas` · 无敲门）**，并引入各自项目专属轻 SDK（`@camoufox-suite/sdk-pool-platform`、`@camoufox-suite/sdk-promo` 等）：

```mermaid
flowchart LR
    subgraph External["外部/业务方（免 App · 免敲门 · 引入各自项目专属轻 SDK）"]
        Taizi["号池台子平台\n@camoufox-suite/sdk-pool-platform"]
        Promo["地推系统\n@camoufox-suite/sdk-promo"]
        Future["未来业务平台\n@camoufox-suite/sdk-<project>"]
    end

    subgraph Edge["公网 HTTPS 接入层 (Nginx / Caddy / CF)"]
        TLS["正规 CA 域名 HTTPS + WAF/限流 + WSS 反代"]
    end

    subgraph PublicCloud["L1 公网云端基座实例 (CLOUD_MODE=public_baas · 无敲门)"]
        direction TB
        BaaS["Cloud BaaS Gateway (cloud-baas-gateway / promo-gateway)"]
        S2S["S2S API (/api/cloud/v1/sessions · ephemeral/persistent + startUrl + captureCallback)"]
        Ticket["一次性 Scoped Ticket -> 单会话内存 Token"]
        Viewer["Embeddable Web Viewer (viewer.html · 动态 frame-ancestors · 无痕徽章 · OAuth回调通知)"]
        Policy["强制 execution_policy=cloud_only (物理不挂载 /admin /local /sync /reveal)"]
    end

    subgraph Internal["内部运维/桌面平面（保留现役敲门安全链）"]
        Knock["camoufox-knockd (TCP/UDP 3步敲门 -> nftables)"]
        StudioGW["Studio 内部网关 (:8443 自签Pinning, Admin/Vault/同步)"]
        StudioApp["Camoufox Studio (管理员) / Camoufox Operator (受限小哥端)"]
    end

    subgraph Workers["执行面与存储层 (L0 + L1 Runtime)"]
        Runtime["Unified CloudBrowserRuntime (Xvnc + openbox + L0 BrowserSessionEngine)"]
        Ephemeral["无痕临时环境 (0o700 tmpdir · 关闭优雅停机即焚 · OAuth回调捕获)"]
        Vault[("PostgreSQL Vault (含多租户 platform_type + payload_jsonb)")]
    end

    Taizi -->|"openOAuthOnboarding (无痕) / openPoolAccount (持久化)"| TLS
    Promo -->|"openPromoBrowser (纯云端可视浏览器)"| TLS
    Future --> TLS
    TLS --> BaaS
    BaaS --> S2S
    BaaS --> Ticket
    Ticket --> Viewer
    BaaS --> Policy
    BaaS --> Runtime
    Runtime --> Ephemeral
    Runtime --> Vault

    StudioApp --> Knock --> StudioGW --> Runtime
    StudioGW --> Vault
```

---

## 二、十大耦合热点治理状态（V3 实证台账）

| 级别 | 历史耦合 / 阻塞点 | 当前状态（Phase 0–3） | 落地位置 |
| :-: | :--- | :---: | :--- |
| **P0** | 云端推流器反向硬依赖 `farm/` | **已清零（P1.1/P1.4）** | [fingerprint/src/camoufox/profile-spec-v2.mjs](../fingerprint/src/camoufox/profile-spec-v2.mjs)、[browser-session-engine.mjs](../fingerprint/src/camoufox/browser-session-engine.mjs)、[ops/cloud-server/vault-stream-runner.mjs](../ops/cloud-server/vault-stream-runner.mjs) |
| **P0** | Antigravity 业务倒灌进 `shared/` 且网关启动强依赖 | **已清零（P1.3）** | 迁出至 [extensions/google-antigravity/](../extensions/google-antigravity/)，网关改为可选插件加载 |
| **P0** | `/local/pull` 不检 `execution_policy` 且默认明文凭据 | **已封堵（P0.1）** | [ops/cloud-server/migrations/005-execution-policy-and-tenants.sql](../ops/cloud-server/migrations/005-execution-policy-and-tenants.sql)、[gateway.mjs](../ops/cloud-server/gateway.mjs) |
| **P0** | Viewer 写死禁止外部嵌入 + `SameSite=Strict` Cookie | **已改造（P2.1）** | [ops/cloud-server/core/cloud-baas-sessions.mjs](../ops/cloud-server/core/cloud-baas-sessions.mjs)、[viewer.html](../ops/cloud-server/public/viewer.html) |
| **P0** | `server.mjs` 单体 + 硬编码开发机路径 | **已插件化（P1.5）** | [fingerprint/desktop/core/rpc-registry.mjs](../fingerprint/desktop/core/rpc-registry.mjs)、`extensions/{google-antigravity,account-vault}/bridge-plugin.mjs` |
| **P0** | `farm/` 与 `desktop/` 反向依赖 + 契约双份拷贝 | **已清零（P0.2/P1.2）** | [fingerprint/shared/contracts/account-vault-contract.mjs](../fingerprint/shared/contracts/account-vault-contract.mjs)、[fingerprint/src/transport/](../fingerprint/src/transport/) |
| **P1** | 双轨推流与公共 Xvnc 原语重复 | **已统一（P1.4）** | [ops/cloud-server/core/cloud-browser-runtime.mjs](../ops/cloud-server/core/cloud-browser-runtime.mjs) (`StreamNodeAdapter` + `LocalStreamNodeAdapter`) |
| **P1** | HUD 公共能力与 Google 动作混写 | **已槽位化（P1.5）** | [fingerprint/desktop/browser-hud.py](../fingerprint/desktop/browser-hud.py) 声明式 `actions` 槽位 |
| **P1** | Vault Schema 写死 Google 字段 | **P3.1 落地** | `ops/cloud-server/migrations/006-generic-tenant-payload.sql` (`platform_type` + `payload_jsonb`) |
| **P1** | 0 编译期裁剪 + 构建缓存串脏 + 缺产物门禁 | **已落地（P0.4/P2.2/P2.3/P3.3/P3.4）** | `remote-ops.mjs` 产品隔离缓存、`vite.config.ts` 裁剪、`product-security-gate.mjs` G1–G4、`Cargo.toml` + `build_policy.rs`、`pack-sdk.mjs`、`product-build.mjs` |

---

## 三、免 App · 免敲门云端可视浏览器服务（Cloud BaaS + 无痕 OAuth 唤起）

### 3.1 无痕 OAuth 唤起 + 回调自动捕获回传时序（V3 核心场景）

```mermaid
sequenceDiagram
    participant U as 业务运营浏览器 (号池台子 Web)
    participant Biz as 号池台子后端 (引入 @camoufox-suite/sdk-pool-platform)
    participant GW as 公网 Cloud BaaS 网关 (域名 HTTPS · 免敲门)
    participant RT as CloudBrowserRuntime (Xvnc + L0 Ephemeral Camoufox)

    U->>Biz: 点击「上号 / OAuth 授权」
    Biz->>GW: POST /api/cloud/v1/sessions (Bearer cfx_s2s_...)<br/>{ sessionMode:"ephemeral", executionPolicy:"cloud_only", startUrl:oauthUrl, proxy, fingerprintPreset, captureCallback:{ urlPattern, loopbackPorts, autoCloseOnCallback:true }, webhookUrl }
    GW->>RT: 创建 0o700 无痕临时目录 -> 启动真实可视 Camoufox 直达 oauthUrl
    GW-->>Biz: { sessionId, sessionMode:"ephemeral", launchTicket (60s一次性), viewerUrl }
    Biz-->>U: mountOAuthOnboardingModal(viewerUrl) 或新开标签页
    U->>GW: GET /viewer.html?ticket=...&embed=1 (顶栏展示「无痕模式 · 关闭即焚」)
    U->>GW: POST /api/cloud/v1/sessions/redeem { ticket } -> 单会话内存 scopedToken
    U->>GW: WSS /ws/cloud-vnc/:sessionId (Sec-WebSocket-Protocol: cfx-vnc-v1, bearer.<scopedToken>)
    U->>RT: 在云端真实浏览器画面内完成登录与 OAuth 同意
    RT-->>GW: 捕获 OAuth 回调 URL (含 code/state/params)
    GW-->>Biz: HMAC-SHA256 签名 Webhook: event="callback.captured" (完整 code/state 给业务后端)
    GW-->>U: viewer.html postMessage { type:"cfx:oauth-callback", callback:{ captured:true, state, pathname, autoClosing } } (敏感 code 不落地前端)
    GW->>RT: autoCloseOnCallback -> L0 gracefulStop() -> 彻底销毁无痕 tmpdir
    GW-->>Biz: HMAC-SHA256 签名 Webhook: event="session.stopped"
```

### 3.2 Cloud Browser Session API 契约清单（V3）

| 接口 | 鉴权方式 | 职责与核心字段 |
| :--- | :--- | :--- |
| `POST /api/cloud/v1/sessions` | 租户 S2S Token (`Bearer cfx_s2s_...`) | 创建/复用云端可视浏览器。支持 `sessionMode: "ephemeral" \| "persistent"`（未传 `subjectId` 默认 `ephemeral`）、`startUrl`（仅允许 `http:`/`https:`）、`proxy`（响应与日志永不回显密码）、`fingerprintPreset`、`captureCallback`（`{ urlPattern?, redirectHosts?, loopbackPorts?, autoCloseOnCallback? }`）、`promoteOnClose`、`executionPolicy: "cloud_only"`、`maxDurationSec`、`embed`、`webhookUrl`。 |
| `POST /api/cloud/v1/sessions/:id/ticket` | 租户 S2S Token | 为运行中会话重新签发一次性 `launchTicket`（旧 ticket 立即作废）。 |
| `GET /api/cloud/v1/sessions/:id` | S2S Token 或单会话 `scopedToken` | 查询状态、`sessionMode`、脱敏 `startUrl`、`callbackCaptured`、`callbackEvent`（S2S 获取完整 `code/params`，前端 `scopedToken` 仅获安全事件摘要）。 |
| `DELETE /api/cloud/v1/sessions/:id` | S2S Token 或单会话 `scopedToken` | 优雅关闭云端浏览器（`ephemeral` 销毁无痕 tmpdir，`persistent` 回写快照），释放租约并触发 `session.stopped` Webhook。 |
| `POST /api/cloud/v1/sessions/redeem` | 一次性 `ticket` | 消费 `ticket` 换取内存 `scopedToken` 与视图配置（`sessionMode`、`callbackCaptureEnabled`、`embed`）。 |
| `WSS /ws/cloud-vnc/:sessionId` | WS 子协议 `cfx-vnc-v1, bearer.<scopedToken>` | 桥接 RFB 像素流；`embed=1` 时向宿主广播 `cfx:ready / cfx:connected / cfx:disconnected / cfx:stopped / cfx:expired / cfx:oauth-callback`。 |

---

## 四、四层基座目录蓝图与项目专属轻 SDK 体系

### 4.1 仓库目录蓝图（1+3 分仓 + `products/` + `extensions/` + `sdk-core/`）

```text
camoufox-profile-suite/
├── VERSION                                  # 基座唯一提交版本真源
├── repo-manifest.json                       # 1+3 拓扑与版本治理
├── products/                                # 产品装配清单与编译期 Overlay 单一真源（6 个规范产品）
│   ├── registry.json                        # 注册表 + 历史别名 (admin -> platform-studio, client -> operator-client)
│   ├── cloud-baas/product.manifest.json     # 通用公网云端浏览器基座（免App免敲门）
│   ├── promo-cloud/product.manifest.json    # 地推纯云端产品包（免App免敲门 · 带地推渠道扩展）
│   ├── sdk-pool-platform/product.manifest.json # 号池台子项目专属轻 SDK (@camoufox-suite/sdk-pool-platform)
│   ├── sdk-promo/product.manifest.json      # 地推项目专属轻 SDK (@camoufox-suite/sdk-promo)
│   ├── operator-client/                     # 小哥受限桌面端（0 Admin 代码；Cargo/Tauri 4层编译互锁）
│   │   ├── product.manifest.json
│   │   └── tauri.overlay.json
│   └── platform-studio/                     # 内部管理员全功能桌面端 + 内部敲门云网关
│       ├── product.manifest.json
│       └── tauri.overlay.json
├── extensions/                              # 业务扩展与项目专属轻 SDK 层（门禁：严禁被核心层反向 import；兄弟扩展 0 交叉引用）
│   ├── pool-platform/sdk/index.mjs          # 号池台子专属 SDK（openOAuthOnboarding / openPoolAccount / Modal / Tab）
│   ├── promo-channel/                       # 地推空白扩展骨架（待后续按实际业务需求填充）
│   │   ├── cloud-plugin.mjs                 # 极简插件骨架（仅挂 GET /api/ext/promo/health，不附加额外限制）
│   │   └── sdk/index.mjs                    # 极简透传 SDK 骨架（openPromoBrowser / mountPromoBrowserModal）
│   ├── google-antigravity/                  # Antigravity 资格核验 / 云端插件 / 桌面桥插件
│   ├── account-vault/                       # Account Manager 桌面桥插件
│   └── phone-edge-transport/                # 手机反向隧道与 phone-edge 传输适配器
├── fingerprint/                             # [子仓 1 · 纯 L0 + L2 基座]
│   ├── src/camoufox/                        # L0 浏览器内核 + profile-spec-v2.mjs + browser-session-engine.mjs
│   ├── src/transport/                       # L0 网络传输层（netd-bridge / proxy-relay / ip-reputation / ping0-gate / edge-client）
│   ├── shared/
│   │   ├── contracts/account-vault-contract.mjs # 契约单源真源
│   │   └── sdk-core/                        # 公共轻 SDK 纯 ESM 底座（0 第三方依赖、0 业务代码，兼容 Node 20+ 与浏览器）
│   │       ├── client.mjs                   # createCloudBrowserClient / verifyWebhookSignature / buildViewerUrl
│   │       ├── embed.mjs                    # openCloudBrowserTab / mountCloudBrowserIframe / openCloudBrowserModal / subscribeCloudBrowserEvents
│   │       └── index.mjs
│   └── desktop/                             # L2 桌面壳 + Cargo features/build_policy.rs + RpcRegistry + Vite 裁剪
├── ops/                                     # [主仓 · 运维与 L1 云端基座]
│   ├── cloud-server/                        # L1 云端内核（core/cloud-browser-runtime + cloud-baas-sessions + promo/baas gateways）
│   └── scripts/                             # product-build / pack-sdk / product-manifest / product-security-gate / dep-boundary-guard / remote-ops
├── biz/                                     # [子仓 2 · 第三方适配器]
└── farm/                                    # [子仓 3 · 注册/号池业务流水线，仅正向消费 L0 契约]
```

### 4.2 公共轻 SDK 底座（`sdk-core`）与项目专属 SDK 分层原则

- **`fingerprint/shared/sdk-core/`（公共纯 ESM 底座）**：
  - 0 第三方 npm 依赖、0 `node:*` 硬依赖（内置纯 JS 常量时间 HMAC-SHA256），同时原生运行于 Node 20+ 后端与现代浏览器前端；
  - 仅封装通用协议能力：S2S 会话 CRUD（`createSession` / `openEphemeral` / `openPersistent` / `refreshTicket` / `getSession` / `stopSession`）、Webhook HMAC-SHA256 验签（`verifyWebhookSignature`）、Viewer URL 拼装（`buildViewerUrl`）、前端嵌页/弹窗/新标签页与严格 `event.origin` 校验的 `postMessage` 事件总线（`subscribeCloudBrowserEvents`）。
- **`extensions/<project>/sdk/`（项目专属轻 SDK）**：
  - 各项目独立维护自己的业务 API 与前端交互封装（如号池台子的 `openOAuthOnboarding` + `mountOAuthOnboardingModal`；地推 `extensions/promo-channel` 当前保持极简空白骨架 `openPromoBrowser` + `mountPromoBrowserModal`，待后续按实际业务需求填充）；
  - 通过 `node ops/scripts/pack-sdk.mjs --product sdk-<project>` 独立打包为 0 外部重依赖的 `.tgz`，并由 `product-security-gate.mjs` G1/G3/G4（解压至空目录 0 `node_modules` 隔离 `import()` + 跨项目禁词字节扫描）强制验收。

---

## 五、六大产品交付形态全景矩阵（V3）

| 产品 ID | 业务归属与接入方式 | 需装 App？ | 需敲门？ | 执行策略 | 独立产物形态 | 构建位置（`AGENTS.md §1`） | 安全与裁剪红线 |
| :--- | :--- | :-: | :-: | :--- | :--- | :--- | :--- |
| **1. `cloud-baas`** | 通用公网云端浏览器网关（号池台子等业务方后端直连） | **否** | **否** | `cloud_only` | `cloud-baas-release-<ver>.tar.gz` | **100% `tp5`** | 物理不打包 Admin/Local/Farm/Extensions；仅认 S2S Token 与一次性 Ticket；禁本地同步与明文凭据。 |
| **2. `promo-cloud`** | 地推纯云端网关（独立域名 HTTPS + `promo-channel` 空白扩展骨架，待后续按实际业务需求填充） | **否** | **否** | `cloud_only` | `promo-cloud-release-<ver>.tar.gz` | **100% `tp5`** | 仅保留纯云端基座安全红线：0 `@tauri-apps` / 0 桌面桥 / 0 管理路由 / 0 本地同步 / 0 明文凭据。 |
| **3. `sdk-pool-platform`** | 号池台子项目专属轻 SDK（可视无痕 OAuth 上号 + 持久化账号查看） | **否** | **否** | `cloud_only` | `@camoufox-suite/sdk-pool-platform-<ver>.tgz` | **100% `tp5`** | 0 外部重依赖 / 0 UI 框架 / 0 地推符号（禁 `promo-channel`/`createPromoBrowserSdk`）/ G4 隔离 `import()` 探活。 |
| **4. `sdk-promo`** | 地推项目专属轻 SDK 骨架（极简透传 `openPromoBrowser` + 嵌页封装，待按需扩展） | **否** | **否** | `cloud_only` | `@camoufox-suite/sdk-promo-<ver>.tgz` | **100% `tp5`** | 0 外部重依赖 / 0 号池符号（禁 `pool-platform`/`openOAuthOnboarding`/`account-vault`）/ G4 隔离 `import()` 探活。 |
| **5. `operator-client`** | 小哥受限桌面端（按需本地零延迟/HUD 时安装） | 按需 | 按需 | `local_sync` | 受限桌面 `.dmg` / `.exe` | UI/Win 在 `tp5`；macOS 签名在本机 | Cargo `product-operator-client` 互斥编译互锁 + Vite 静态裁剪 0 字节 Admin/Vault管理/Farm代码。 |
| **6. `platform-studio`** | 内部管理员全功能总控台（保留敲门 + 本地调试 + 内部网关） | **是** | **是**（`:8443`） | `hybrid` | 融合版 `.dmg` / `.exe` + 内部云网关包 | UI/Win/Cloud 在 `tp5`；macOS 签名在本机 | 保留现有 `knockd` + TLS Pin + `admin_gate`，旧命令 100% 兼容。 |
| **7. `<new-project>`** | 未来新业务项目（参见 [NEW-PROJECT-ONBOARDING.md](./NEW-PROJECT-ONBOARDING.md)） | 按需 | 按需 | 按 manifest | 4 步零改基座接入：`extensions/<biz>` + `products/<id>` + `registry.json` + `product:build` | 同上铁律 | 自动继承 L0 优化、严格依赖门禁与 L4 防泄漏门禁。 |

---

## 六、四层编译 Tag、`tp5` 单点缓存与 L4 安全门禁

1. **Layer 1 · Rust / Cargo `[features]` + `build_policy.rs` + `build_frontend.rs`**：互斥产品 Feature（`product-platform-studio` vs `product-operator-client`）编译期强验恰好 1 个；校验 `tauri.overlay.json` 与 `product.manifest.json` 一致；生成 `$OUT_DIR/product_policy.rs`。
2. **Layer 2 · Tauri Overlay（`products/<id>/tauri.overlay.json`）**：独立 `productName`、`identifier`、`frontendDist: "../dist-profiles/<id>"`、`resources/suites/<id>/**/*`、非空 `csp` 与受限能力清单。
3. **Layer 3 · Vite 静态裁剪 + Web Shim**：`CAMOUFOX_PRODUCT` 驱动扁平 `__FEAT_*__` 死代码消除、`camoufoxProductIsolationPlugin` 越权阻断、`web-only` `@tauri-apps/*` 替换 `web-shim.ts`、分包 `i18n`。
4. **Layer 4 · Node / Cloud / SDK 白名单与 L4 安全门禁**：
   - 统一入口：`node ops/scripts/product-build.mjs --product <id>`（自动推导云端包 / SDK `.tgz` / 桌面端链路，拦截非法 `(product, platform)` 组合）；
   - SDK 打包：`node ops/scripts/pack-sdk.mjs --product <sdk-id>`（纯 ESM 0 依赖 `.tgz` + 自动执行 G1/G3/G4 探活）；
   - 依赖门禁：`node ops/scripts/dep-boundary-guard.mjs --strict`（全仓 0 违规）；
   - 产物防泄漏门禁：`node ops/scripts/product-security-gate.mjs`（G1 配置互锁 + G2 前端字节扫描 + G3 归档与跨项目禁词审计 + G4 隔离冷启动 / 隔离 `import()` 探活 + `--self-test` 负向变异自测）。

---

## 七、分阶段落地状态总览（Phase 0 → Phase 3）

- [x] **Phase 0（`478de26`, `v1.0.194`）**：`005` `execution_policy` 安全止血、`account-vault-contract.mjs` 单源化、产品注册表与清单校验器、`dep-boundary-guard`、`remote-ops` 产品缓存隔离与 SSH 回退、`sign-macos-app` DMG 清理修复、`version-guard`/`bump-version`/`check-distribution` 升级。
- [x] **Phase 1（`v1.0.195`）**：L0 `profile-spec-v2.mjs` + `browser-session-engine.mjs` 下沉、`fingerprint/src/transport/` 抽离与 `farm/` 零 `desktop/` 耦合、`antigravity-eligibility` 迁出至 `extensions/google-antigravity/`、`CloudBrowserRuntime` + `LocalStreamNodeAdapter` 统一、桌面 `RpcRegistry` 与 `browser-hud.py` 声明式槽位、`dep-boundary-guard --strict` 归零（0 违规）。
- [x] **Phase 2（`4c69aeb`, `v1.0.196`）**：免 App 免敲门 Cloud BaaS 协议与可嵌入 `viewer.html`、`cloud-baas-gateway.mjs` / `promo-gateway.mjs` + `extensions/promo-channel/cloud-plugin.mjs`、Nginx 域名 HTTPS 反代模板、Vite Web-Only 裁剪与分包 `i18n`、`product-security-gate.mjs` G1–G4 与负向变异自测。
- [ ] **Phase 3（当前收口验收）**：
  - **P3.1**：云端真实可视无痕浏览器（`ephemeral`/`persistent` + `startUrl` 直达 + `captureCallback` OAuth 回调捕获回传与关闭即焚）+ 多租户 `006-generic-tenant-payload.sql`；
  - **P3.2**：公共纯 ESM 轻 SDK 底座 `fingerprint/shared/sdk-core/` + 独立项目专属轻 SDK（`sdk-pool-platform` / `sdk-promo`，移除无头 `pool-worker`）+ V3 架构文档与新项目 4 步接入指南；
  - **P3.3**：差异化项目轻 SDK 打包器 `pack-sdk.mjs` + 统一构建编排 `product-build.mjs` + `product-security-gate.mjs` SDK G1/G3/G4 隔离 `import()` 探活；
  - **P3.4**：桌面端 Cargo `[features]` + `build_policy.rs` + `build_frontend.rs` + `tauri.overlay.json` 四层编译期互锁 + `operator-client` 受限桌面入口与 `stage-resources --product` 隔离。
