# 新项目 4 步零改基座接入指南（Camoufox 浏览器公共基座）

> 本指南面向需要在 Camoufox 浏览器基座上接入新业务（例如新平台号池、渠道地推、外包审核、第三方 SaaS 嵌页等）的工程团队。遵循以下 4 步即可**零修改核心基座代码**，自动继承全部 L0 反检测/会话保活优化、依赖边界门禁与 L4 产物防泄漏门禁。

---

## 接入前先选定交付形态

| 业务诉求 | 推荐交付组合 | 需装 App？ | 需敲门？ |
| :--- | :--- | :-: | :-: |
| 业务后台调 API 拉起云端可视无痕/持久化浏览器（新开页或 `iframe` 嵌入） | 复用公网 `cloud-baas`（或独立 `<biz>-cloud` 网关） + 新增专属轻 SDK `sdk-<biz>` | **否** | **否** |
| 业务需要独立云端扩展路由（如专属 `/api/ext/<biz>/*` 端点或独立业务钩子） | 新增 `extensions/<biz>/cloud-plugin.mjs` + `products/<biz>-cloud` + `products/sdk-<biz>`（`extensions/promo-channel` 即为空白参考骨架） | **否** | **否** |
| 业务需要操作员在本地零延迟运行浏览器或自定义桌面 HUD | 新增 `products/<biz>-client`（含 `tauri.overlay.json` 与独立 Cargo feature） | **是** | 按需 |

---

## 第 1 步：创建业务隔离扩展目录 `extensions/<project>/`

所有新项目专属代码必须放在 `extensions/<project>/` 下（`<project>` 为 kebab-case，例如 `acme-ops`）：

```text
extensions/acme-ops/
├── cloud-plugin.mjs   # [可选] L1 云端路由与会话策略插件（符合 CloudRoutePlugin 契约）
├── bridge-plugin.mjs  # [可选] L2 桌面桥 RPC 与 HUD 声明式动作插件（符合 BridgeRpcPlugin 契约）
└── sdk/
    └── index.mjs      # [推荐] 该项目专属轻 SDK（仅导入公共底座 ../../../fingerprint/shared/sdk-core/index.mjs）
```

### 架构边界铁律（由 `dep-boundary-guard.mjs --strict` 强制检查）
1. **允许向下依赖公共层**：`extensions/<project>/**` 可以引用 `fingerprint/shared/**`、`fingerprint/src/**`、`ops/cloud-server/core/**`。
2. **严禁横向引用兄弟扩展**：`extensions/<project>/**` 绝不能引用 `extensions/<other>/**`（例如绝不能从 `extensions/acme-ops/` 导入 `extensions/promo-channel/` 或 `extensions/pool-platform/`）。
3. **严禁业务倒灌公共层**：严禁往 `fingerprint/shared/**` 或 `fingerprint/src/**` 添加含业务专属逻辑的文件或引用。
4. **轻 SDK 保持 0 外部重依赖**：`extensions/<project>/sdk/index.mjs` 统一通过 `../../../fingerprint/shared/sdk-core/index.mjs` 引入底座（`pack-sdk.mjs` 打包时会自动重写为包内相对路径 `../sdk-core/index.mjs`），严禁引入 `node:*` 私有路径、React/Vite/Tauri 或其他项目的标识符。

---

## 第 2 步：新增产品配置清单 `products/<product-id>/product.manifest.json`

以新增项目专属轻 SDK（`products/sdk-acme-ops/product.manifest.json`）为例：

```json
{
  "schema": 1,
  "id": "sdk-acme-ops",
  "displayName": "Camoufox Acme Ops Browser SDK",
  "description": "Project-dedicated lightweight ESM SDK for Acme Ops cloud browser workflows.",
  "npmPackageName": "@camoufox-suite/sdk-acme-ops",
  "version": "1.0.0",
  "minCoreVersion": "1.0.192",
  "targets": ["npm-sdk"],
  "executionPolicy": "cloud_only",
  "networkAccess": "public_domain_https",
  "extensions": ["acme-ops"],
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
  "cloud": null,
  "desktop": null,
  "frontend": null,
  "packaging": {
    "sdkEntry": "extensions/acme-ops/sdk/index.mjs",
    "include": [
      "fingerprint/shared/sdk-core/**",
      "extensions/acme-ops/sdk/**"
    ],
    "exclude": [
      "fingerprint/desktop/**",
      "ops/cloud-server/**",
      "extensions/pool-platform/**",
      "extensions/promo-channel/**",
      "farm/**",
      "biz/**"
    ]
  },
  "securityGate": {
    "forbiddenFrontendMarkers": ["__TAURI__", "@tauri-apps", "AdminGateLogin", "/api/admin/users", "farm/core"],
    "forbiddenSdkMarkers": ["pool-platform", "promo-channel", "openOAuthOnboarding", "createPromoBrowserSdk", "AdminGateLogin", "farm/core", "@tauri-apps", "__TAURI__"],
    "forbiddenArchiveGlobs": ["**/src-tauri/**", "**/desktop/**", "**/cloud-server/**", "**/farm/**", "**/biz/**", "**/.env", "**/sources.json"],
    "expectedExports": ["SDK_PRODUCT_ID", "createAcmeOpsBrowserSdk"],
    "disabledRouteProbes": []
  }
}
```

如果同时需要独立云端网关包（如 `products/acme-cloud/product.manifest.json`），可复制 `products/promo-cloud/product.manifest.json` 并修改 `id`、`extensions`、`cloud`、`frontend.outDir`、`packaging` 与 `securityGate`。

---

## 第 3 步：在 `products/registry.json` 登记新产品

在 `products/registry.json` 的 `"products"` 映射下追加条目（保持 `targets`、`executionPolicy`、`networkAccess`、`displayName` 与对应 `product.manifest.json` 一致）：

```json
"sdk-acme-ops": {
  "id": "sdk-acme-ops",
  "displayName": "Camoufox Acme Ops Browser SDK",
  "manifest": "products/sdk-acme-ops/product.manifest.json",
  "targets": ["npm-sdk"],
  "executionPolicy": "cloud_only",
  "networkAccess": "public_domain_https"
}
```

---

## 第 4 步：在 `tp5` 远端执行校验、打包与 L4 门禁探活

> 遵循仓库根 `AGENTS.md §1` 铁律：**严禁在本机 macOS 直接运行全量测试、Vite 构建或 SDK/云端打包**，所有命令统一经 `ops/scripts/remote-ops.mjs` 在 `tp5` 执行。

```bash
# 1. 校验全部产品清单与 Schema
node ops/scripts/remote-ops.mjs exec -- node ops/scripts/product-manifest.mjs

# 2. 校验源码依赖方向严格归零（0 违规）
node ops/scripts/remote-ops.mjs exec -- node ops/scripts/dep-boundary-guard.mjs --strict

# 3. 预览统一构建编排计划（--dry-run）
node ops/scripts/remote-ops.mjs exec -- node ops/scripts/product-build.mjs --product sdk-acme-ops --dry-run

# 4. 在 tp5 真实打包项目专属轻 SDK（自动执行 G1/G3/G4 0-node_modules 隔离 import() 与跨项目零泄漏审计）
node ops/scripts/remote-ops.mjs exec -- node ops/scripts/pack-sdk.mjs --product sdk-acme-ops --out /tmp/acme-sdk-out

# 5. 发版时递增产品独立版本并校验 Git Tag
node fingerprint/desktop/scripts/bump-version.mjs patch --product sdk-acme-ops
node ops/scripts/remote-ops.mjs exec -- node ops/scripts/check-distribution.mjs tag sdk-acme-ops-v1.0.1
```

完成以上 4 步后，提交代码由 `.githooks` 自动追加 `Sub-Scopes: ext:acme-ops,product:sdk-acme-ops`，并将产出的 `@camoufox-suite/sdk-acme-ops-<ver>.tgz` 交付给对应业务方直接 `npm install` 使用。

---

## 附录：云端环境双模式留存、临时转正（`promote`）与台账统计用法

公共轻 SDK 底座（`fingerprint/shared/sdk-core/client.mjs`）及所有项目专属轻 SDK 均内置云端环境持久化与台账统计能力：

1. **模式选择（不再一刀切用完即焚）**：
   - **`persistent`（直接保留云端环境）**：已知业务实体 ID（`subjectId` / 号池 SDK 的 `accountId`）时调用 `openPersistent` 或 `openOAuthOnboarding({ accountId, oauthUrl, ... })`，浏览器环境直接保存在租户隔离持久化目录中，关窗优雅写回 `storage-state.json`，下次打开即时复用。
   - **`ephemeral`（临时会话 + 按需转正）**：未预先指定 `subjectId` 时先在 `0o700` 临时目录启动；若关窗前无需留存则自动清理临时目录；若建号/授权成功需要留存，可在创建时传 `promoteOnClose: { targetSubjectId, onlyOnCallback: true }`、运行中调用 `sdk.promoteSession(sessionId, { subjectId, subjectLabel, metadata, onlyOnCallback })`，或在 `sdk.stopSession(sessionId, { reason, promoteOnClose })` 时动态指定转正目标，关窗时原子转存至租户持久化目录。
2. **台账、环境与统计查询（均严格租户隔离、零宿主机路径泄露、SQLite 绝不落盘原始 OAuth `code`/token）**：
   - `sdk.listSessions({ subjectId?, operatorId?, status?, sessionMode?, callbackCaptured?, promoted?, from?, to?, limit?, offset? })` → `GET /api/cloud/v1/sessions`
   - `sdk.listEnvironments({ subjectId?, search?, includeDeleted?, limit?, offset? })` → `GET /api/cloud/v1/environments`
   - `sdk.getEnvironment(subjectId)` → `GET /api/cloud/v1/environments/:subjectId`（返回实时运行状态与目录大小 `storage.sizeBytes`）
   - `sdk.deleteEnvironment(subjectId)` → `DELETE /api/cloud/v1/environments/:subjectId`（运行中环境返回 `409 environment_in_use`，停机后安全清理）
   - `sdk.getStats({ operatorId?, from?, to? })` → `GET /api/cloud/v1/stats`（返回会话数、转正数、平均/总时长、活跃环境数及 `byOperator` / `byDay` 汇总）
   - 号池场景示例：`openPoolAccount({ accountId, startUrl, captureCallback, webhookUrl, metadata })` 可在已有持久化云端环境内直达目标页或二次 OAuth 授权页。

---

## 附录二：独立纯云端工作台 + 受控回流 Studio Account Vault（以 `promo-cloud` 为范例）

若业务项目不需要开发自己的前端系统，可直接采用 **`promo-cloud` 方式 2（独立纯云端网页版）+ 方案 A（受控单向回流 Studio Account Vault）** 模式：

1. **独立操作员门户（`/api/ext/promo/*` + `promo-portal-store.mjs`）**：
   - 地推员通过独立域名网页登录（`scryptSync` 口令哈希 + 60s 滑动窗口 429 防爆破 + `cfx_pm_*` 会话令牌），在工作台一键启动/重开**持久化云端浏览器**（严格按操作员隔离，跨操作员访问返回 `403 operator_environment_forbidden`）；
   - 管理员通过 S2S Token 调 `/api/ext/promo/s2s/operators` 与 `/api/ext/promo/s2s/submissions` 管理操作员与查看提交台账；`promo-portal.sqlite` **绝不落盘明文密码、`totpSecret` 或 `recoveryPhone`**。
2. **受控单向只写回流 Studio Account Vault（方案 A）**：
   - 地推网关仅配置单向只写 Machine Token（`CAMOUFOX_PROMO_VAULT_URL` + `CAMOUFOX_PROMO_VAULT_TOKEN`，可选 `CAMOUFOX_PROMO_VAULT_TLS_SHA256`），无读取/揭示 Studio 存量账号权限；
   - 提交账号（`POST /api/ext/promo/accounts/submit`）前先**优雅停止运行中浏览器**确保 `storage-state.json` 刷盘，再回流至 `POST /api/v1/accounts/ingest`（写入 `productId: 'promo-cloud'`、`tenantId`、`platformType` 与 `payload: { operatorId, environmentSubjectId, note, ... }`）并经 `cloud-baas-store.readEnvironmentProfileBundle` 最佳努力推入设备快照（`POST /api/v1/devices/:acctId/bundle`）；Vault 暂不可达时降级标记 `failed` 并支持 `POST /api/ext/promo/submissions/:id/retry` 补推；
   - Studio 管理端（`AccountsView`）自动按 `product_id` / `tenant_id` / `sourceOperator` 展示「内部 / 地推 / 号池/云端」来源徽章并支持「来源项目」筛选与按地推员姓名秒搜。

