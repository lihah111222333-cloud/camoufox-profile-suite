# Camoufox Studio 管理版「账号管理」视图可行性分析

> **文档性质**：只读可行性分析与架构方案评估。未修改任何业务代码、未改动任何状态文件与账号数据、未启动浏览器、未提交或推送。  
> **核验基线**：仓库 `/Users/rich/Desktop/develop/work/pg/camoufox-profile-suite`（共享工作树当前状态，含同仓其他会话未提交改动，基线 `main`）、本机已安装 `/Applications/Camoufox Studio.app`（v1.1.60，运行中后端 PID 47233）、本机状态目录 `~/.local/state/gmail-account-creator/` 与 `farm/state/`（仅读取结构、键名与计数，**零明文凭据读取与输出**）。  
> **口径标注**：全文严格区分 **[已确认]**（源码或只读盘点实测）、**[推测]**（基于证据的工程推断）、**[未验证]**（尚未在运行期实测验证）。

---

## 1. 可行性结论

**结论：有条件能做（推荐以「独立只读聚合适配层 + 独立前端视图 + 委托既有 ops 链路执行动作」落地，严禁将账号与设备收编进 App 现有 `profiles`/`credentials` 模型）。**

### 核心依据

| 维度 | 状态 | 依据 |
|---|---|---|
| 数据归并完整性 | **[已确认]** | `farm/state/` 五类文件与 `~/.local/state/gmail-account-creator/profiles/` 可通过归一化 `email`（小写去空白）及确定性 ID `acct-${sha1(email).slice(0,12)}` 完整关联。当前总并集为 **118 个邮箱**（`accounts-2fa.jsonl` 118、`accounts-qr.jsonl` 105 且为前者的严格子集、`antigravity-tokens.jsonl` 1、`tunnel-lost.json` 3、`phone-usage.jsonl` 9 个 `account`），其中 **36 个邮箱**已匹配到本地设备目录。 |
| 前后端扩展性 | **[已确认]** | 后端 `fingerprint/desktop/server.mjs` 已具备统一 `/rpc` 调度、`IS_CLIENT_EDITION` 白名单门控（`CLIENT_EDITION_ALLOWED_RPC_METHODS`）、管理员解锁门禁（`isAdminGateEnabled()`）和 `X-API-Key` / 内部令牌校验；前端 `App.tsx` + `Sidebar.tsx` 的 `View` 路由可直接挂载新视图 `"accounts"`。 |
| 关键前置条件 1：安装包路径边界 | **[已确认]** | 已安装的 `/Applications/Camoufox Studio.app/Contents/Resources/resources/suite/` 仅包含 `desktop/`、`shared/`、`src/`、`scripts/`、`config/`，`ops/scripts/sync-studio-app.mjs` 也仅同步上述目录，**不包含仓库里的 `farm/` 与 `ops/scripts/`**。后端要读取 `farm/state/` 或调用 `ops/scripts/`，必须显式引入可配置路径（如 `CAMOUFOX_FARM_ROOT` / `CAMOUFOX_FARM_STATE_DIR` 或管理端本地路径设置），而不能假设与 `server.mjs` 同根。 |
| 关键前置条件 2：禁止走 App 原生 `launch` | **[已确认]** | App `launchLocalBrowserWindowImpl` 与账号脚本 `openAccountBrowser` 在租约互斥、登录态存储、cookie 清理 pref、出口护栏与 `profile.json` 覆写行为上存在 5 处硬冲突（详见第 4 节）。 |
| 关键前置条件 3：脚本与遥测安全加固 | **[已确认]** | (a) `server.mjs:22173-22195` 在 RPC 异常时默认将 `rpcParams` 上报 `getAdminTelemetry()`，新增账号相关 RPC 必须加入脱敏名单；(b) `ops/scripts/relogin-account.mjs`、`recovery-phone.mjs`、`antigravity-rt.mjs` 当前仍从 `accounts-qr.jsonl` 读密码/TOTP 而非 `farm/core/credentials.mjs`，上线行内自动化动作前需先统一切回 `credentials.mjs`。 |

---

## 2. 根因确认与现有能力复用评估

### 2.1 为什么 App「环境」页显示 0 个环境、0 个项目

**[已确认]：原因正是两套数据模型完全隔离、互不感知。**

1. **App 侧**：唯一数据源是 `~/.local/state/gmail-account-creator/desktop-state.json`。只读核验其当前分区：`projects: []`、`profiles: []`、`trash: []`、`proxies: []`、`credentials: {}`、`cookies: {}`、`bookmarks: []`、`audit: []` 全部为空（仅 `cloudConfig`、`adminGateSession`、`networkDefaults`、`uiPrefs` 有值）。`server.mjs:16563-16568` 的 `case 'profiles'` 只读取 `state.profiles`，**不会扫描 `~/.local/state/gmail-account-creator/profiles/` 目录，也不会读取 `farm/state/*.jsonl`**。
2. **Ops / Farm 侧**：注册与运维脚本直接操作 `farm/state/*.jsonl` 与 `~/.local/state/gmail-account-creator/profiles/` 下的 `acct-*` / `profile-*` 目录（含 `profile.json`、`storage-state.json`、`storage-state.good.json`），从未向 `desktop-state.json` 写入任何登记记录。

### 2.2 磁盘实际资产盘点（只读实测）

| 数据源 | 位置 | 实测规模与关键事实 **[已确认]** |
|---|---|---|
| 凭据保险柜 | `farm/state/accounts-2fa.jsonl`（600） | 118 行 / 118 唯一邮箱；118 行有 `password`，25 行有 `totpSecret` 与 `otpauthUri`；字段含 `email/password/totpSecret/otpauthUri/exit/profileId/at/createdAt/via`。 |
| 事件型账本 | `farm/state/accounts-qr.jsonl`（600） | 191 行 / 105 唯一邮箱（全部在 `accounts-2fa.jsonl` 中，另有 13 个邮箱仅在 `accounts-2fa.jsonl`）；按 `email` 多行叠加；**早期行仍残留明文**（156 行含 `password`、29 行含 `totpSecret`、2 行含 `otpauthUri`、1 行含 `token`）。 |
| 长期令牌 | `farm/state/antigravity-tokens.jsonl`（600） | 1 行 / 1 邮箱；含 `refresh_token/access_token/id_token/expires_at/eligibility/project_id/validation_required/models_count/native_profile/exit`。 |
| 手机号使用记录 | `farm/state/phone-usage.jsonl`（600） | 102 行，关联字段名为 `account`（而非 `email`），涉及 9 个账号。 |
| 失联隧道标记 | `farm/state/tunnel-lost.json`（600） | 对象键为 3 个邮箱（`nkm399377@gmail.com`、`caq839189@gmail.com`、`ixu439125@gmail.com`）。 |
| 其他历史文件 | `accounts-confirmed.jsonl` (2)、`accounts-pending.jsonl` (12)、`identities.jsonl` (5) | 早期兼容数据源，归并时可按需只读参考 `exit` / `identityId`，但不应替代 `accounts-2fa.jsonl` 权威源。 |
| 设备目录 | `~/.local/state/gmail-account-creator/profiles/` | 共 382 项（扣除 `.camoufox-leases~` 后 381 项）：**16 个 `acct-*`**、**364 个 `profile-*`**、1 个 `test-wire`；372 个有 `profile.json`，379 个有 `storage-state.json`，10 个有 `storage-state.good.json`；租约目录 `.camoufox-leases~` 内有 212 条目录记录。**重要发现**：16 个 `acct-*` 中仅 7 个含 `profile.json`，其余 9 个仅有 `storage-state.json` 或为空目录；另有 **58 个 `profile-*` 目录的 `profile.json.title` 指向 `acct-*`**（老脚本遗留，由 `openAccountBrowser` 自动认领）。 |

### 2.3 `import_accounts_batch` 与 `state.credentials` 能否承接这 118 个账号？

**[已确认]：不能直接承接，仅适合从零新建环境。** 源码依据如下：

1. **强制新建空白环境，无法认领既有设备与登录态**：`import_accounts_batch`（`server.mjs:17781-17901`）循环调用 `save_profile`（`server.mjs:16582-16702`），每次生成新 ID `camoufox-${crypto.randomUUID().slice(0, 12)}`、从 `getStudioRandomPresetPool` 随机挑新指纹 `persona_id` 并调用 `createCamoufoxProfile` 创建全新目录。导入 118 条只会凭空造出 118 个无登录态、换指纹的新环境，与已有 16 个 `acct-*` 及 58 个被认领的 `profile-*` 完全脱节。
2. **代理与地理策略冲突**：`import_accounts_batch` 默认 `autoGeo: true`，会将静态代理写入 `state.proxies` 并随代理实时出口自动改时区/语言；而账号体系使用动态边缘隧道 SN（`PHONE_EDGE_BASE` `/api/v1/frontend/tunnels` + `tunnels.json`）加 `judgeExit` 强护栏（同隧道且同运营商/同城市才放行）。
3. **凭据明文双写并全量下发前端，破坏三层分存**：`save_profile`（`server.mjs:16623-16625, 16683-16699`）同时把 `account_password` / `account_totp` 明文写入 `desktop-state.json` 的 `state.profiles[]` 和 `state.credentials[profileId]`；更严重的是 `serializeProfile`（`server.mjs:12737-12739`）在每次 `profiles` RPC 返回列表时直接把明文密码和 TOTP 种子发给前端（`ProfileTable.tsx` 在渲染进程直接拿明文种子跑 `computeLiveTotp`）。
4. **模型缺字段**：`state.credentials` 以 `profileId` 为键，仅支持站点凭据（`site/username/password/totp/notes`），无法表达事件账本的 `stage`、`gmailOk`、`eligibility`、`projectId`、`modelsCount`、`recoveryPhone`、`exitSn/exitIp/exitOrg/exitCity`、`risk`、`cooldownUntil`、`tunnelLost` 与 RT 状态。

---

## 3. 最小改动方案（模块划分与接口草图）

### 3.1 总体架构原则

- **数据层**：只读聚合适配，不把 118 个账号或设备写进 `desktop-state.json`。所有状态以磁盘原有权威文件为单一事实源（SSOT）。
- **执行层**：行内动作不走 App `launch` RPC，而是通过后端新增的受控任务执行器（白名单子进程 / 模块调用）复用 `ops/scripts/` 与 `farm/core/` 的既有护栏、优雅退出与账本追加逻辑。
- **展示层**：前端在左侧栏新增独立管理视图 `accounts`（「账号管理」），不改造 `ProfileTable.tsx` 的核心模型，避免与共享工作树中其他会话正在进行的本地环境管理改动产生合并冲突。

### 3.2 复用 vs 新增清单

| 层级 | 直接复用 | 需新增 | 明确不复用 |
|---|---|---|---|
| 后端核心 | `server.mjs` 的 `/rpc` 路由、`X-API-Key` / `STUDIO_INTERNAL_TOKEN`、`isAdminGateEnabled()`、`IS_CLIENT_EDITION` 门控、`generateTotp`；`farm/core/credentials.mjs` 的合并规则；`farm/core/account-profile.mjs` 的 `profileIdForAccount`/`listNativeProfiles`/`countLoginCookies`/`judgeExit` | ① `fingerprint/desktop/account-manager-store.mjs`（只读归并 + 脱敏 + 短 TTL 缓存 + 租约态检查）<br>② `fingerprint/desktop/account-ops-runner.mjs`（受控动作执行器、单账号互斥、优雅停机、日志脱敏）<br>③ `server.mjs` 注册 5 个 `accounts_*` RPC（不入 `CLIENT_EDITION_ALLOWED_RPC_METHODS`）并接入异常遥测脱敏 | `case 'launch'` / `launchLocalBrowserWindowImpl`、`import_accounts_batch`、`save_profile`、`state.profiles`、`state.credentials` |
| 运维脚本 | `ops/scripts/open-account.mjs`、`relogin-account.mjs`、`recovery-phone.mjs`、`antigravity-rt.mjs`、`antigravity-validate.mjs` | 前置小修（Phase 3）：让 `relogin-account.mjs`、`recovery-phone.mjs`、`antigravity-rt.mjs` 统一通过 `farm/core/credentials.mjs` 读取密码/2FA，不再依赖 `accounts-qr.jsonl` 历史明文 | 强杀（`SIGKILL`）浏览器的任何关闭方式 |
| 前端 UI | `App.tsx` 视图分发、`Sidebar.tsx` 导航框架、`api.ts` RPC 客户端、`SortTh.tsx` 排序表头、`when.ts` 时间格式化、现有表格/徽章/抽屉样式 | ① `fingerprint/desktop/src/components/AccountsView.tsx`（账号列表、筛选搜索、统计顶栏、行内动作、详情抽屉）<br>② `fingerprint/desktop/src/components/MaskedSecretCell.tsx`（默认遮罩 + 点击按需揭示 + 倒计时自动回遮 + 一键复制）<br>③ `api.ts` 新增类型与 5 个 RPC 方法 | `ProfileTable.tsx`（强耦合本地环境模型与明文 TOTP）、`AccountImportModal.tsx`（新建空白环境）、`PasswordPair.tsx`（用于生成团队主密码而非密文展示） |

### 3.3 数据归并规则（`account-manager-store.mjs`）

1. **路径定位（解决 `.app` 不含 `farm/` 的前置条件）**：
   - `farmStateDir` 按优先级解析：`process.env.CAMOUFOX_FARM_STATE_DIR` → `path.join(process.env.CAMOUFOX_FARM_ROOT, 'state')` → `desktop-state.json` 中仅存的**非敏感路径配置项** `uiPrefs.farmRootPath` → 开发态回退 `path.resolve(SUITE_ROOT, '../farm/state')`。
   - 若目录不存在，接口返回 `{ configured: false, reason: 'FARM_STATE_DIR_NOT_FOUND', accounts: [] }`，前端展示路径配置引导，不报错崩溃。
   - `profilesDir` 继续沿用 `getRawDefaultProfilesDirectory()`（即 `~/.local/state/gmail-account-creator/profiles`）。
2. **按 `email`（小写归一化）合并五类状态**：
   - **凭据层（`accounts-2fa.jsonl`）**：严守 `credentials.mjs` 规则——遍历该 `email` 全部行按字段合并（先出现非空优先），列表态只输出 `hasPassword`、`has2fa`、`hasOtpauth`、`credRows`、`createdAt`，**绝不把密文装入列表对象**。
   - **账本层（`accounts-qr.jsonl`）**：按时间顺序叠加状态字段，**读取阶段强制 `delete` 早期行残留的 `password`/`totpSecret`/`otpauthUri`/`token`**；提炼 `stage`、`lastEvent`、`gmailOk`、`exit`、`exitIp`、`exitOrg`、`exitCity`、`exitCountry`、`eligibility`、`projectId`、`modelsCount`、`recoveryPhone`、`recoveryEmail`、`risk`、`cooldownUntil`、`nativeProfile`、`lastCheckedAt`。
   - **令牌层（`antigravity-tokens.jsonl`）**：按 `email` 取最新行，输出 `hasRt`（`Boolean(refresh_token)`）、`rtExpiresAt`、`rtEligibility`、`rtProjectId`、`validationRequired`、`rtModelsCount`、`rtNativeProfile`、`rtExit`、`rtUpdatedAt`；同样**不把任何 token 字符串装入列表对象**。
   - **手机与失联层**：匹配 `phone-usage.jsonl`（按 `r.account`）补充最近绑号状态/号码；匹配 `tunnel-lost.json` 标记 `tunnelLost: true` 与详情。
   - **设备与租约层（`profiles/`）**：按 `acctId = acct-${sha1(email).slice(0,12)}` 扫描一次全目录构建索引（缓存 5s，支持手动刷新）：
     - 收集命中项：① 目录名 `=== acctId`；② `profile.json.title === acctId` 或 `name === acct_<sanitized>`；③ 账本 `nativeProfile` / 令牌 `native_profile` 指向的目录。
     - 按 `openAccountBrowser` 相同优先级计算默认主设备 `primaryNativeProfileId`（账本显式记录 / 最早带 `storage-state.json` 且 `size > 100` 的目录 / `acctId`），附带 `hasProfileJson`、`hasStorageState`、`hasGoodState`、`loginCookieCount`（复用 `countLoginCookies`）、`goodCookieCount`、`leaseActive`（检查 `.camoufox-leases~/<id>` 内 PID 存活态及 `~native-exit-unconfirmed` 残留标记）。

### 3.4 后端 RPC 接口草图（均走 `POST /rpc`，仅限管理版）

```ts
// 1) 账号总览列表（零密文；支持搜索、阶段/2FA/RT/风控筛选）
rpc('accounts_list', {
  query?: string,
  filter?: {
    has2fa?: boolean,
    hasRt?: boolean,
    gmailOk?: boolean,
    hasRisk?: boolean,
    tunnelLost?: boolean,
    hasDevice?: boolean,
  },
  forceRefresh?: boolean
}) => {
  configured: boolean,
  farmStateDir: string | null,
  profilesDir: string,
  generatedAt: string,
  summary: {
    total: number,
    withPassword: number,
    with2fa: number,
    withRt: number,
    readyCount: number,
    withDevice: number,
    withRisk: number,
    tunnelLost: number,
    activeLeases: number
  },
  items: Array<{
    email: string,
    acctId: string,                 // acct-<sha1前12位>
    stage: string | null,
    lastEvent: string | null,
    gmailOk: boolean | null,
    hasPassword: boolean,
    has2fa: boolean,
    hasRt: boolean,
    eligibility: string | null,     // ready / verification / ...
    validationRequired: boolean,
    projectId: string | null,
    modelsCount: number | null,
    recoveryPhone: string | null,
    recoveryEmail: string | null,
    device: {
      primaryNativeProfileId: string | null,
      matchedCount: number,
      hasProfileJson: boolean,
      hasStorageState: boolean,
      hasGoodState: boolean,
      loginCookieCount: number,
      leaseStatus: 'idle' | 'active' | 'stale' | 'unconfirmed',
      activeJobId: string | null
    },
    exit: {
      sn: string | null,
      ip: string | null,
      org: string | null,
      city: string | null,
      country: string | null,
      tunnelLost: boolean
    },
    risk: string | null,
    cooldownUntil: string | null,
    lastCheckedAt: string | null
  }>
}

// 2) 刷新缓存并重新扫描磁盘状态与租约
rpc('accounts_refresh', { email?: string }) => { ok: true, refreshedAt: string }

// 3) 按需揭示单条敏感字段（默认只生成 TOTP 动态码，不直接给原始种子；Cache-Control: no-store）
rpc('accounts_secret_reveal', {
  email: string,
  field: 'password' | 'totp_code' | 'totp_secret' | 'refresh_token',
  confirm: true
}) => {
  email: string,
  field: string,
  value: string,                    // totp_code 时为 6 位动态码
  secondsRemaining?: number,        // 仅 totp_code
  expiresInMs: 20000                // 建议前端自动重新遮罩时长
}

// 4) 行内受控动作（单账号互斥；白名单委托 ops/scripts 或 farm/core）
rpc('accounts_action_run', {
  email: string,
  action: 'open_browser' | 'relogin_check' | 'bind_recovery_phone' | 'fetch_rt' | 'validate_eligibility',
  nativeProfileId?: string,
  options?: { hold?: boolean }      // 默认不开放 allowIpChange，防止误触换出口
}) => {
  jobId: string,
  email: string,
  action: string,
  status: 'running',
  startedAt: string
}

// 5) 查询任务状态/脱敏日志，或优雅停止已打开的账号浏览器
rpc('accounts_action_status', { jobId?: string, email?: string }) => {
  jobs: Array<{
    jobId: string,
    email: string,
    action: string,
    status: 'running' | 'succeeded' | 'failed' | 'stopped',
    exitCode: number | null,
    startedAt: string,
    finishedAt: string | null,
    logTail: string[]               // 经脱敏过滤的尾部日志（最多 80 行）
  }>
}

rpc('accounts_action_stop', { jobId: string }) => {
  ok: true,
  method: 'hold_quit_file' | 'sigterm' // 绝不使用 SIGKILL，确保先 saveLoginState + trackGoodStorageState 再 stop
}
```

---

## 4. 要不要把 16 个 `acct-*` 设备「收编」进 App？

**明确结论：坚决不要收编（不登记进 `desktop-state.json` 的 `profiles` / `projects`）。**

不仅 16 个 `acct-*` 不应收编，目录中另外 **58 个 `profile.json.title` 指向 `acct-*` 的历史 `profile-*` 目录**同样不应收编。原因基于四项已确认的代码与现场证据：

### 4.1 风险一：回收站/清理功能与 12 月 9 日 485 目录清理复盘

1. **12 月 9 日事件核查**：
   - **[已确认]** `~/.local/state/gmail-account-creator/profile-cleanup-2026-12-09T08-55-15-738Z.json` 记录清理了 485 个 `profile-*` 目录，主体是临时测试/农场目录（`farm-*` 118、`probe-*` 39、`mx-*` 28、`trace-*` 26、`dump-*` 25、`ppx-*` 15、`fp-*` 14 等），但其中确实有 **2 个**标题为 `acct1796787393742` 与 `acct1796785645877` 的目录被一起清除。
   - **[推测]** 在 `fingerprint/desktop/server.mjs` 全文检索不到 `profile-cleanup-`，该清理记录极可能是当时外部运维/手工脚本执行产生的，而非 App 内置自动清理。
2. **App 当前删除/回收站行为**：
   - **[已确认]** `server.mjs` 目前**不存在**后台自动扫描并删除未登记目录的 GC 任务。
   - **[已确认]** 但只要将 `acct-*` 登记进 `state.profiles`，它们就会进入「环境列表 → 删除 → 回收站 → 永久删除」链路：`purge_profile`（`server.mjs:16808`）调用 `deleteCamoufoxProfile`，`purge_local_profile`（`server.mjs:16063-16096`）会通过 staging 递归删除整个 `profiles/<id>/`（连带销毁 `profile.json`、`storage-state.json`、`storage-state.good.json`）以及清理缓存目录。尽管受管本地环境要求逐个手打完整 ID 二次确认，收编仍把不可逆的核心账号资产暴露在常规环境清理与批处理误操作面上。

### 4.2 风险二：App `launch` 与脚本独占租约**不互斥**（高危源码缺陷）

- **[已确认]** 账号脚本经 `openAccountBrowser` → `CamoufoxProfile.start()` → `fingerprint/src/camoufox/client.js:1289` 调用 `acquireProfileLease(location)`，在 `profiles/.camoufox-leases~/<id>` 下建立进程级独占锁。
- **[已确认]** 反观 `fingerprint/desktop/server.mjs`，全文件仅在两处调用了 `acquireProfileLease`：流量归档轮转（`server.mjs:7308`）和本地环境编辑/删除（`server.mjs:16032`）。**`launchLocalBrowserWindowImpl`（`server.mjs:8860-10040`）启动浏览器时根本没有调用 `acquireProfileLease`！** 它只依赖进程内内存表 `activeLocalProcesses` / `inFlightLaunches` 判重。
- **后果**：若收编进 App，当运维脚本（如 `open-account.mjs` / `keepalive.mjs`）正在持有某账号租约运行时，操作员在 App 里点击「启动」不会被拦下，会并发拉起第二个同账号实例，直接触发同账号双端冲突或元数据踩踏。

### 4.3 风险三：启动参数与存储机制 5 项硬冲突（直接诱发掉登录态与换指纹/换出口风控）

| 对比项 | 账号脚本（`openAccountBrowser` + `open-account.mjs`） **[已确认]** | App 直接 `launch`（`launchLocalBrowserWindowImpl`） **[已确认]** | 收编后直接点启动的后果 |
|---|---|---|---|
| **登录态存储后端** | Playwright 非持久上下文 + 加载/回写 `profiles/<id>/storage-state.json` 与 `storage-state.good.json`（`client.js:1353-1354`, `account-profile.mjs:801,904-962`） | `firefox.launchPersistentContext(browserDataDir)`（macOS 位于 `~/Library/Caches/CamoufoxStudio/profiles/<id>/browser-data`，见 `browser-branding.mjs:40-52`、`server.mjs:9923`），**不读也不写 `storage-state.json`** | 打开后是全新未登录空窗口，看不到原有登录态；操作员误以为掉线去重登，额外制造可疑登录事件。 |
| **每日追踪者 Cookie 清理** | `SESSION_KEEP_PREFS`（`account-profile.mjs:222-225`）显式设置 `privacy.purge_trackers.enabled = false` 且 `privacy.bounceTrackingProtection.mode = 0` | `server.mjs:6297` 显式设置 `privacy.bounceTrackingProtection.mode = 1`，且**未设置** `privacy.purge_trackers.enabled = false` | 触发 2026-12-12 复盘的 `PurgeTrackerService`（空闲约 3 分钟 `idle-daily`），直接把 Google 登录 cookie 整批归零。 |
| **元数据覆写** | `syncReusedProfileGeoMetadata`（`account-profile.mjs:355-439`）仅在国家真变化时才按语义更新，尽量不改原 `profile.json` | `server.mjs:8902` 每次启动无条件调用 `syncDiskProfileMetadata`（`6974-7006`），用 App 侧 `preset`/`geoLocale`/`proxy` 直接覆写 `profile.json`（含 `os/presetId/locale/acceptLanguage/timezoneId/proxy`） | 极易改写原 `presetId`、`acceptLanguage`（类似 2026-12-12 `yki539039` 15–18 分钟被登出事故）或抹掉真实上游代理。 |
| **出口护栏** | `open-account.mjs:102-138` 强制 `HARD_IP_GUARD` + `judgeExit`：隧道 SN 必须一致，IP 漂移时运营商与城市必须一致，否则拒绝打开 | `server.mjs:16926-16928` 仅验代理连通性并调 `ensureProxyExitGeoBeforeLaunch` 动态刷新出口地理，不校验建号隧道/运营商/城市一致性 | 出口漂移或换隧道时静默放行并改时区/语言，直接撞 Google 跨 ASN/跨城市风控升级。 |
| **Canvas 与硬件参数** | 使用创建时固化在 `profile.json` 的硬件配置 + `open-account.mjs` 固定窗口 `[1360, 900]`、`os: 'windows'`、`geoip: false` | 通过 `buildCamoufoxLaunchBundle` + `resolveStudioCanvasNoise`（`server.mjs:6031-6065`）按 `desktop-state.json` 的 `fp_seed`、`overrides.canvas` 与 `preset` 重新装配 `user.js` | 指纹参数、窗口尺寸与 Canvas 噪声策略可能与原建号会话不一致。 |

### 4.4 风险四：现有 16 个 `acct-*` 目录本身并非同构

**[已确认]** 实测 16 个 `acct-*` 目录中，仅 7 个包含 `profile.json`（且带 `_storageGeneration`），其余 9 个里 1 个是空目录（`acct-096057a3620e`）、8 个只有 `storage-state.json` 没有 `profile.json`。若强行写入 `state.profiles`，既无法通过 `manageLocalProfile` 的 `inspectProfileForDeletion` 校验（`server.mjs:16038-16042`），也会与 58 个带 `acct-*` 标题的 `profile-*` 目录割裂。

**结论重申**：保持 `acct-*` 与关联 `profile-*` 目录留在 App `desktop-state.json` 之外，仅由新「账号管理」视图以只读索引方式展示，并以受控方式调用 `openAccountBrowser` / `ops/scripts/` 链路操作。

---

## 5. 安全设计（严守三层分存与最小暴露）

### 5.1 三层分存边界不变

| 层级 | 文件（权限） | 职责与访问约束 |
|---|---|---|
| 第一层：凭据保险柜 | `farm/state/accounts-2fa.jsonl`（`0600`） | `password` / `totpSecret` / `otpauthUri` 的唯一权威读取源；只通过 `credentials.mjs` 遍历合并读取，App 只读不写。 |
| 第二层：长期令牌库 | `farm/state/antigravity-tokens.jsonl`（`0600`） | `refresh_token` / `access_token` / `id_token` 的唯一读取源；App 列表只读元数据，不写回。 |
| 第三层：事件型账本 | `farm/state/accounts-qr.jsonl`（`0600`） | 仅作事件与状态视图；**适配层读入时必须硬剥离早期行残留的 `password`/`totpSecret`/`otpauthUri`/`token` 字段**，不以账本作为凭据回退来源。 |

### 5.2 App 侧安全控制清单

1. **列表零密文 + 点击按需揭示**：
   - `accounts_list` 响应中严禁包含 `password`、`totpSecret`、`otpauthUri`、`refresh_token`、`access_token`、`id_token`。
   - 仅当用户点击行内「查看密码 / 生成 2FA 码 / 查看 2FA 种子 / 复制 RT」时触发 `accounts_secret_reveal`，每次仅返回单账号单字段。
   - **TOTP 默认降级暴露**：常规登录复制只需 6 位动态码，后端直接复用 `server.mjs` 内置 `generateTotp` 计算 `{ value: "123456", secondsRemaining }` 返回，前端默认无需拿到 `totpSecret`；仅当用户明确点击「查看原始密钥」时才请求 `field: 'totp_secret'`。
   - **前端瞬态内存 + 自动回遮**：揭示结果仅存于局部组件 `useState`，15–20 秒后自动清空回遮，切换视图或失焦时立即清零；严禁写入 `localStorage`、`sessionStorage` 或全局缓存。
2. **零写回 App 状态**：
   - 禁止向 `desktop-state.json`（`profiles` / `credentials` / `cookies` / `audit`）写入任何账号密文、恢复手机号或令牌；若需保存 `farmRootPath`，仅存路径字符串本身。
3. **零日志与零遥测泄漏（必须补齐现有缺口）**：
   - **[已确认缺口]** `server.mjs:22173-22195` 在捕获 `/rpc` 异常时，仅对 `cloud_sync_login`、`admin_gate_login`、`import_profile_sync_bundle` 做了 `telemetryParams` 脱敏，其余 RPC 的 `rpcParams` 原样进 `getAdminTelemetry().capture()`。新增所有 `accounts_*` RPC 必须纳入脱敏规则（仅保留 `method`、`action`、`field`、`emailHash`）。
   - `accounts_secret_reveal` 响应头强制 `Cache-Control: no-store`，且后端不打印请求体/响应体。
   - 子进程调用 `ops/scripts/*.mjs` 时，绝不把密码/TOTP/RT 放进命令行参数（防 `ps` 进程表泄漏），只传 `V_EMAIL` 与 `NATIVE_PROFILE_ID`，由脚本内部从 `0600` 权威源读取；子进程 stdout/stderr 经密文正则（如 `1//...` RT 格式、`otpauth://`）过滤后再缓存至任务 `logTail`。
4. **权限与入口隔离**：
   - 全部 `accounts_*` RPC 不加入 `CLIENT_EDITION_ALLOWED_RPC_METHODS`（`server.mjs:15536`），天然禁止客户端版调用。
   - 继续受本地 `X-API-Key` / `STUDIO_INTERNAL_TOKEN` 与 `isAdminGateEnabled()` 保护；建议 `accounts_secret_reveal` 与 `accounts_action_run` 额外校验 `desktopPage === true`（参考 `manageLocalProfile` 在 `server.mjs:15968` 的本机桌面页限制，或显式仅允许持有内部令牌的本机请求）。
   - `farm/state/` 维持不入 Git、不随 `remote-ops.mjs` 同步到 `tp5`、不随 `sync-studio-app.mjs` 打包进 `.app`。

---

## 6. 工作量拆分、验证方式、风险与落地顺序

### 6.1 分阶段落地顺序（MVP → 完整版）

| 阶段 | 范围与交付物 | 预计工作量 | 价值与退出标准 |
|---|---|---|---|
| **Phase 1（MVP）** | **只读总览 + 掩码揭示**：`account-manager-store.mjs`、`accounts_list`/`accounts_refresh`/`accounts_secret_reveal`、遥测脱敏加固、前端 `AccountsView.tsx` + `MaskedSecretCell.tsx` + `Sidebar` 入口 + `farmRootPath` 配置引导 | 后端 1.5 人天<br>前端 1.5 人天<br>测试 0.5 人天 | 管理版内立即可见全部 118 个账号及关联设备、出口、2FA/RT/资格/手机号/风控状态；列表零密文、按需揭示有效。 |
| **Phase 2（浏览器直连）** | **安全开/关账号浏览器**：`account-ops-runner.mjs`、`accounts_action_run(open_browser)` + `accounts_action_status` + `accounts_action_stop`（优雅退出写 `hold_quit` / `SIGTERM`）；行内展示活租约状态与日志抽屉 | 后端 1.0 人天<br>前端 0.5 人天<br>测试 0.5 人天 | 行内一键按 `nativeProfileId` 打开账号浏览器，全程走 `open-account.mjs` 出口护栏与 `SESSION_KEEP_PREFS`，与 CLI 租约完全一致。 |
| **Phase 3（运维闭环）** | **全量行内动作**：前置改造 `relogin-account.mjs` / `recovery-phone.mjs` / `antigravity-rt.mjs` 统一从 `credentials.mjs` 读密；接入 `relogin_check`、`bind_recovery_phone`、`fetch_rt`、`validate_eligibility` 与任务结束后自动刷新账本 | 脚本改造 0.5 人天<br>后端 1.0 人天<br>前端 0.5 人天<br>测试 0.5 人天 | 覆盖题述全部行内动作，且不再依赖账本历史明文。 |
| **Phase 4（收敛治理）** | 历史 `accounts-qr.jsonl` 明文剥离脚本（备份后清洗 156 行 password / 29 行 totpSecret）、补齐 App 内 `launchLocalBrowserWindowImpl` 接入 `.camoufox-leases~` 锁的底层缺陷（独立需求） | 0.5–1.0 人天 | 彻底消除账本历史明文残留与底层租约盲区。 |

### 6.2 验证方式（遵循 `AGENTS.md` 远端铁律）

1. **隔离单元测试（全部在 `tp5` 远端执行：`node ops/scripts/remote-ops.mjs test ...`）**：
   - 使用构造的临时脱敏夹具（假邮箱、假凭据、假多行覆盖账本、假 `profile.json`/`storage-state.json`/死活租约），验证：
     - 多行合并符合 `credentials.mjs` 铁律（后行无密码不盖掉前行密码）；
     - 账本历史明文字段被硬剥离；
     - `accounts_list` JSON 序列化结果中零密文泄漏；
     - `accounts_secret_reveal` 返回 `Cache-Control: no-store` 且异常遥测不带密文；
     - `CLIENT_EDITION` 调用 `accounts_*` 被 403 拦截；
     - 16 个 `acct-*` 与 `profile-*` 标题匹配优先级与 `openAccountBrowser` 完全一致。
2. **前端编译与分发预检（全部在 `tp5` 远端执行）**：
   - `npm run ui:build`（`tp5` 增量 `tsc --noEmit && vite build` 并回传 `fingerprint/desktop/dist/`）。
   - `npm run remote:check`（分发预检与入口语法检查）。
3. **本机只读联调与界面验真（不碰真实账号登录动作）**：
   - `node ops/scripts/sync-studio-app.mjs` 原子热同步到本机 `/Applications/Camoufox Studio.app`（先确认共享工作树无冲突）。
   - 打开「账号管理」页核对：总数 = 118、有密码 = 118、有 2FA = 25、有 RT = 1、失联隧道 = 3、已关联设备 = 36，与 `verify-credentials.mjs` 统计吻合；通过 DevTools Network 确认 `accounts_list` 响应无任何密文字段，`desktop-state.json` 文件 mtime 与内容零变化。
   - Phase 2/3 的浏览器动作先用独立非生产测试夹具验证优雅关闭与租约释放，再对单个低风险样本人工目视确认 **[未验证]**。

### 6.3 风险与回滚方案

| 风险 | 概率 / 影响 | 缓解措施 |
|---|---|---|
| `.app` 安装包内无 `farm/` 与 `ops/scripts/` 导致功能不可用 | 高 / 中 | 显式支持 `CAMOUFOX_FARM_ROOT` / `uiPrefs.farmRootPath` 配置与清晰状态提示；必要时把纯只读归并逻辑放在 `fingerprint/desktop/` 内，不硬依赖 `import('../../farm/...')`。 |
| 与同工作树其他会话改动冲突（`server.mjs`/`App.tsx`/`api.ts` 当前均有未提交修改） | 高 / 中 | 核心代码抽入独立新文件（`account-manager-store.mjs`、`account-ops-runner.mjs`、`AccountsView.tsx`、`MaskedSecretCell.tsx`），在 `server.mjs`/`App.tsx`/`Sidebar.tsx`/`api.ts` 仅保留极少量接线调用，待其他会话合入主分支后再合入。 |
| 381 个设备目录频繁扫盘造成 UI 卡顿 | 中 / 低 | 5 秒内存缓存 + 仅在 `accounts_refresh` 或任务完成时失效；只读取 `profile.json` 和 `stat`/`storage-state.json`（可选惰性计算 cookie 数）。 |
| 用户误关 App 导致正在运行的 `open-account.mjs` 被强杀丢 cookie | 中 / 高 | App 退出钩子（`bridgeShutdown`）向所有受管 `open-account` 子进程写 `/tmp/hold_quit_<profileId>` 或发 `SIGTERM` 并等待其优雅退出，不直接 `SIGKILL`。 |
| 历史账本清洗前，老脚本与新视图凭据口径不一致 | 中 / 中 | Phase 1 视图就已强制只从 `accounts-2fa.jsonl` 判凭据；Phase 3 启动自动化前先修 3 个 `ops/scripts/` 改用 `credentials.mjs`。 |

**回滚方案**：本方案对 `desktop-state.json`、`farm/state/*` 和 `~/.local/state/gmail-account-creator/profiles/*` **零 schema 变更、零数据迁移**。若上线后出现异常，直接回退新增文件与路由接线并重跑 `node ops/scripts/sync-studio-app.mjs` 即可完整恢复原状，不影响任何已有账号、令牌或设备目录。

---

## 7. Phase 2「App 一键启动账号浏览器」端到端只读推演

> **推演链路**：App 行内点击「启动」 → `accounts_action_run(open_browser)` → `ops/scripts/open-account.mjs` → `farm/core/account-profile.mjs`（`openAccountBrowser` / `openAccountProfile`）→ `fingerprint/src/camoufox/client.js`（`startProfile` / `CamoufoxProfile`）。  
> **核验方式**：纯静态代码追踪 + 本机状态文件/目录/租约/`launchd` 只读盘点；**未启动任何浏览器，未修改任何文件或状态，未读取或输出任何密码/2FA/令牌明文**。

### 7.1 核心直答：加进去之后，是不是点启动就能打开隔离浏览器且登录态都在？

**简短结论**：**对“登录态完好 + 绑定隧道在线 + 未在冷却/风控阻塞”的那一小批账号，是的（[已确认] 代码链路成立，实际弹窗与收件箱落点 [未验证]）；但对 118 个账号里的绝大多数（当前约 109–111 个），点启动并不会直接进收件箱**——它们会分别停在出口护栏拒绝、活租约冲突、冷却/风控拦截或未登录页。

---

### 7.2 逐步代码推演与行号依据

#### 第 1 步：会选中哪台设备（优先级与 CLI 一致性）

1. **现行 CLI 路径（`ops/scripts/open-account.mjs`）的精确优先级 [已确认]**：
   - `ops/scripts/open-account.mjs:148` 调用：
     `AP.openAccountBrowser({ email: EMAIL, proxy: ..., options: P, log, nativeProfileId: process.env.NATIVE_PROFILE_ID || null })`。
   - **关键细节**：`open-account.mjs` 本身**并没有**读取 `accounts-qr.jsonl` 的 `nativeProfile` 或 `antigravity-tokens.jsonl` 的 `native_profile`（对比：`antigravity-rt.mjs:57` 读取了 `acct.nativeProfile`，`antigravity-validate.mjs:69` 读取了 `rec.native_profile`）。
   - 进入 `farm/core/account-profile.mjs:788-803`（`openAccountBrowser`）后，设备选择严格按以下顺序：
     1. **显式传入的 `nativeProfileId`**（即环境变量 `NATIVE_PROFILE_ID`，非空直接采用，`792`）；
     2. 否则计算稳定账号 ID `acctId = 'acct-' + sha1(email).slice(0, 12)`（`493-496, 790`），调用 `listNativeProfiles(acctId)`（`757-779`）扫描 `~/.local/state/gmail-account-creator/profiles/`：
        - **硬过滤条件（`765-769`）**：目录内**必须存在 `profile.json`**，且满足 `目录名 === acctId` 或 `profile.json.title === acctId`；按 `profile.json.createdAt` 升序排列（`778`）。
        - **隐含效应 [已确认]**：当前 16 个 `acct-*` 目录里有 **9 个不含 `profile.json`**（其中 8 个仅含 `storage-state.json`，1 个空目录），它们会被第 766 行跳过——这正是 `jta158038`、`yki539039`、`vua709300`、`wbsj263989`、`ixu439125`、`cgb712373` 能正确认领早期 `profile-*` 真实指纹目录的原因。
     3. 在 `listNativeProfiles` 命中项中，优先取**最早一个 `storage-state.json` 大小 `> 100` 字节**的目录（`794-795`）；
     4. 若都不满足 `> 100` 字节，取 `existing[0]`（最早带 `profile.json` 的目录，`795`）；
     5. 若 `existing` 为空，回退为 `acctId`（走新建目录流程，`795`）。
2. **与 CLI 一致性实测核验 [已确认]**：
   - 对全量 118 个账号离线按上述算法模拟并与 `accounts-qr.jsonl` 的 `nativeProfile` 比对，当前**差异数为 0**（所有已记录 `nativeProfile` 的账号，如 `jta158038`、`zwh238729`、`acak338369`、`vua709300`、`cgb712373`、`wbsj263989`、`kzw373718`，`openAccountBrowser` 自动选中的目录与账本/令牌记录完全一致）。
   - **App 接线建议**：`accounts_action_run(open_browser)` 默认按 `token.native_profile > ledger.nativeProfile > listNativeProfiles` 计算展示给用户的 `primaryNativeProfileId`，仅当目标目录实际存在 `profile.json` 且用户确认/固定该设备时透传 `NATIVE_PROFILE_ID`；不传则 100% 等同于现行命令行 `V_EMAIL=xxx node ops/scripts/open-account.mjs`。

#### 第 2 步：登录态从哪里恢复与退回未登录条件

1. **恢复机制与 SID 门槛 [已确认]**：
   - `account-profile.mjs:801` 在拉起浏览器前调用 `restoreGoodStorageState(pick, { log })`（`914-925`），核心门槛 `minSid = 6`（`countLoginCookies` 在 `883-891` 统计 `cookies` 中名称以 `SID`/`HSID`/`SSID`/`APISID`/`SAPISID`/`__Secure-1PSID`/`__Secure-3PSID`/`__Secure-1PSIDTS`/`LSID` 任一前缀开头的条数）：
     - 无 `storage-state.good.json` → 不恢复；
     - 当前 `storage-state.json` 已有 `curSid >= 6` → 不覆盖，直接用当前 `storage-state.json`；
     - 当前 `curSid < 6` 且 `.good.json` 有 `goodSid >= 6` → 将 `storage-state.good.json` 覆盖写回 `storage-state.json`（权限 `0600`）。
   - 随后 `openAccountProfile` → `CamoufoxProfile.start()` → `fingerprint/src/camoufox/client.js:1353-1354` 读取 `storage-state.json`，并在 `1728-1731` 通过 `browser.newContext({ ..., storageState })` 注入到本次隔离浏览器上下文中。
   - 浏览器就绪后，`open-account.mjs:153-163` 自动打开 `https://mail.google.com/`，循环等待 `location.pathname` 连续两次稳定且非 `/`（最多 30 次 × 3 秒 = 90 秒），若路径包含 `/mail/u/` 则判定 `已登录 ✅`。
2. **哪些情况仍会退回未登录（即使本地有文件）**：
   - **情况 1：Google 服务端已作废会话或升级风控挑战 [已确认]**——本地 cookie 文件条数高并不代表服务端仍认！**现成实证：`kzw373718`** 的 `profile-dbf9bc27-...` 上 `storage-state.json` 与 `.good.json` 均有 **20 条 SID cookie**，但服务端已作废并要求向 `••99` 收短信验证，打开仍被拦在登录/验证页。
   - **情况 2：注册/2FA 阶段残留的未验收 cookie [已确认/推测]**——如 `mre892198`（`curSid=13, goodSid=0`）与 `ipj271431`（`curSid=13, goodSid=0`），账本 `gmailOk: false` 且没有 `.good.json`，未验证其 cookie 能否进收件箱 **[推测大概率已过期或退回验证页]**。
   - **情况 3：无设备目录或 `curSid < 6` 且无 `.good.json` [已确认]**——如 `nkm399377`、`caq839189`、`hjn561622`、`ija974120`、`gih478882`、`rmu224616` 及全部 93 个仅密码号（`curSid = 0`），注入空 `storageState`，必然落在 Google 登录页。
   - **情况 4：上一次会话异常强杀丢失轮转后的新 cookie [已确认机制]**——`open-account.mjs:166` 每 120 秒保存一次，若被 `SIGKILL` 强杀则丢失最后窗口内轮转的 `__Secure-1PSIDTS` 等令牌。

#### 第 3 步：启动参数与现行命令行逐项一致性检查

因为 Phase 2 直接以子进程委托 `ops/scripts/open-account.mjs`（而非走 App 的 `launchLocalBrowserWindowImpl`），只要 runner 不污染环境变量，**逐项参数与命令行完全一致 [已确认]**：

| 参数/策略项 | 代码位置与实际生效值 **[已确认]** | App 委托调用时的额外注意点 |
|---|---|---|
| `SESSION_KEEP_PREFS`（防每日清理 cookie） | `account-profile.mjs:222-234, 570`：`privacy.purge_trackers.enabled = false`、`privacy.bounceTrackingProtection.mode = 0` | 自动合并，与命令行完全一致 |
| `PROXY_HARDENING_PREFS` | `account-profile.mjs:21-25, 237-245, 570`：`network.proxy.socks_remote_dns = true`、`network.proxy.failover_direct = false`、`network.trr.mode = 5` | 自动合并，与命令行完全一致 |
| `os` / `geoip` / `locale` / `timezoneId` / `humanize` / 窗口 | `open-account.mjs:145`：`os: 'windows'`、`geoip: false`、`locale: 'en-US'`、`timezoneId: 'Asia/Ho_Chi_Minh'`、`humanize: false`、`window: [1360, 900]` | runner 必须确保不透传 `FARM_OS` 覆盖 `os`；复用时 `syncReusedProfileGeoMetadata`（`355-439`）按语义比对不破坏 `acceptLanguage` |
| `headless`（有头窗口） | `account-profile.mjs:559` → `env-matrix.js:89-105`：macOS 默认 `false`（有头） | runner 必须显式清掉或置 `FARM_HEADLESS=0` / `CAMOUFOX_HEADLESS=0`，防止受服务端环境变量污染 |
| 画布策略（`canvas_noise`） | `client.js:1544-1603, 1695-1700`：Windows-on-macOS 跨 OS 自动 `canvas_noise = true`，并走 `applyDeterministicCanvasNoisePrefs` | runner 不覆写 `CAMOUFOX_CANVAS_NOISE`，与命令行完全一致 |
| 出口代理与 `netd` 加密 DNS | `open-account.mjs:115-148` 取 `EDGE` 隧道 `scanner_entry` 并转 `socks5://`；`account-profile.mjs:153-195, 688-706` 按需起 `netd` 本地加密 DNS 引擎 | `.app` 通过 macOS LaunchServices 启动时 `PATH` 精简，runner 需显式用 `process.execPath`（内置 Node）并补 `/usr/bin:/bin` 供内部 `curl` 调用 |
| `judgeExit` 出口护栏 | `open-account.mjs:102-138` + `account-profile.mjs:862-881`：硬锁隧道 SN；同 IP 判 `same`，漂移时查 `ipinfo`/`ip-api` 核对同运营商+同城市+同国判 `drift` 并记账；其余判 `dead`/`foreign`/`unknown` 直接退出码 3 拒绝 | runner **禁止默认注入 `V_ALLOW_IP_CHANGE=1`**，保持 fail-closed |
| 周期保存与优雅退出 | `open-account.mjs:29-45, 166-170`：每 120s 调 `saveLoginState`（不开闪屏标签页）+ `trackGoodStorageState`；退出走 `graceful()` 存盘后再 `b.stop()` | 见 7.4 节退出文件与 App 关机处理 |

---

### 7.3 六类账号点「启动」的实况推演

> 说明：以下本地目录、`curSid`/`goodSid`、租约、冷却与风控字段均为当前本机只读实测 **[已确认]**；隧道在线状态按题述今日 14:10 快照作条件推演，实际执行时以实时 `EDGE` 探活为准 **[未验证]**。

#### a 类：有好的登录态、隧道在跑（6 个示例号）

| 账号 | 命中设备目录（`curSid` / `goodSid`） **[已确认]** | 绑定隧道与当前特例 **[已确认]** | 点「启动」推演结果与用户提示 |
|---|---|---|---|
| `vua709300` | `profile-74f0b845-...`（13 / 13） | `FCCWR37MHFYC`（AS7552 / Hanoi），无风险无冷却，租约 idle | 若隧道在线且 `judgeExit` 为 `same`/`drift`：复用原设备，直进 Gmail 收件箱；提示「已启动 · 复用设备 · 已登录」。 |
| `wbsj263989` | `profile-919f65fe-...`（13 / 13） | `F2MSLFU0HFY7`（AS45899 / Hanoi），无风险无冷却，租约 idle | 同上，复用原设备直进收件箱。 |
| `yki539039` | `profile-86797840-...`（13 / **0**，无 `.good.json`） | 已换绑 `F2LV29U7HFXY`（AS45899 / HCM），无风险无冷却，租约 idle | `curSid=13 >= 6` 直接加载 `storage-state.json`，若隧道通过则直进收件箱，并在首次 2 分钟保存/优雅退出时补齐 `.good.json`。 |
| `ixu439125` | `profile-d7b9699b-...`（13 / 13） | `F2LVF9E5JCM4`（AS18403 / HCM），**在 `tunnel-lost.json` 中有旧失联时间戳**，租约 idle | `open-account.mjs` 不读 `tunnel-lost.json`；只要 14:10 快照下该隧道确已在线且运营商/城市未变，就能正常打开进收件箱；UI 徽章提示「曾有失联记录，将按实时探活放行」。 |
| `jta158038` | `profile-74112c71-...`（20 / 20，有 RT） | `F4GV3K76HG6Y`（AS18403），**此刻活租约（PID 17022 正跑着 `open-account.mjs`）**，且 `cooldownUntil` 至今日 21:49 CST | **此刻点启动会直接撞 e 类活租约**（App 应拦下提示「已在运行中，PID 17022」）；待关闭当前窗口后重开可直进收件箱，但 UI 应提示敏感操作冷却至 21:49。 |
| `acak338369` | `acct-a24eb3d6f3d8`（13 / 13） | `DX3YM5B2JCM1`（AS45899 / Trà Ôn），**当前租约状态 `unconfirmed`**，且 `cooldownUntil` 至今日 18:32 CST + 敏感页 reCAPTCHA 风控记录 | 先触发 App 冷却/风控二次确认（见 f 类）；放行后 `openAccountProfile` 自动清掉死进程 `unconfirmed` 租约并重试启动，进 Gmail 收件箱大概率正常，但严禁 18:32 前打开账号设置/手机页。 |

#### b 类：有历史登录/可用记录但隧道断或查不到（4 个示例号）

| 账号 | 命中设备（`curSid` / `goodSid`） **[已确认]** | 隧道状态 | 点「启动」推演结果与用户提示 |
|---|---|---|---|
| `zwh238729` | `acct-370f7fdaece8`（13 / 13） | `F2MT8UP9HX9G` 断/停 | `open-account.mjs:128-135` 探测 `curIp=''` → `judgeExit` 判 `dead` → **退出码 3 拒绝启动**（绝不自动切隧道）。UI 提示：「建号隧道 F2MT8UP9HX9G 此刻不通，已拒绝启动以防换 IP 风控」。隧道恢复后可直接进收件箱。 |
| `cgb712373` | `profile-febad30b-...`（13 / 13） | `FRHV60X8HFM4` 列表查不到 | `entry=''` → `curIp=''` → `judgeExit` 判 `dead` → **退出码 3 拒绝启动**。本地登录态完好，仅等隧道恢复或人工审批同城同运营商换绑。 |
| `nkm399377` / `caq839189` | **无任何匹配本地目录**（`listNativeCount=0`, `0 / 0`） **[已确认]** | 均绑 `F2LSJ12XHFYM` 且在 `tunnel-lost.json` | 首先会被 `judgeExit` 判 `dead`（退出码 3）拒绝；**但即使未来隧道恢复，点启动也只是按 `acct-*` 新建空设备并停在未登录页**（本地并无可用登录态文件，需重登重建登录态）。 |

#### c 类：有密码和 2FA、没有可用登录态（实测全量 25 个 2FA 号中除上述可用/断隧道外约 14–15 个）

- **`rmu224616`**（及 `rdh489805`）：账本无 `exit`/`exitIp`、无本地目录 → 在 `open-account.mjs:107-110` 被 `HARD_IP_GUARD` 拦截，**退出码 2**，UI 提示「缺少建号隧道记录，已拒绝打开」。
- **6 个老分组号**（`vzf524371`、`sax659005`、`wcy122611`、`minh.bui4057`、`ntx979488`、`ntv815345`）：出口为旧分组名 `vn-a0x` 且无 `exitIp` → 在 `open-account.mjs:131-135` 由 `judgeExit` 判 `unknown` 拦截，**退出码 3**（注：`wcy122611` 虽有 `acct-557ff950f2ec` 与 `curSid=13`，仍因无 `exitIp` 被拦）。
- **`hjn561622`、`ija974120`、`gih478882`、`xng892523`**：有 `exit` 与 `exitIp`，但**无本地设备目录**且 `exitOrg`/`exitCity` 为空。若隧道在线且 IP 未变（或在线查到同城同运营商），`openAccountBrowser` 会**新建 `acct-*` 空目录**并打开 Gmail 登录页（未登录，需走「登录态检查/重登」）；若隧道断或漂移则退出码 3 拒绝。
- **`mre892198`**（19 个历史目录，`profile-c0e1490a-...` `curSid=13/goodSid=0`，租约 `unconfirmed`）与 **`ipj271431`**（2 个历史目录，`profile-074a3bd6-...` `curSid=13/goodSid=0`）：虽命中了历史目录的 13 条 cookie，但账本 `gmailOk=false`、无 `.good.json` 且缺 `exitOrg`/`exitCity`；若隧道通则会复用该目录打开，是否仍能免密进收件箱 **[未验证，推测大概率退回登录/验证页]**。
- **`kzw373718`**：见 f 类。

#### d 类：只有密码、没 2FA 的账号（实测共 93 个；其中 `accounts-qr.jsonl` 中 71 个 `form-done` + 11 个 `error` = 82 个未走完建号，另有 9 个未入账本、2 个 `exit-bound`）

- **[已确认]** 全量 93 个账号的 **`curSid = 0`、`goodSid = 0`**（72 个无设备目录，21 个仅有空白/无登录 cookie 目录），且 **88 个缺少 `exit` 或 `exitIp`**。
- 点「启动」结果：88 个立即被 `HARD_IP_GUARD`（退出码 2）或 `judgeExit=unknown`（退出码 3）拒绝；其余 5 个有 `exitIp` 的即便隧道在线，打开的也是空白未登录页（且 `form-done`/`error` 账号多数根本未在 Google 侧完成注册 **[推测]**）。
- **UI 处理建议**：对 `stage` 为 `form-done`/`error` 或无设备且无 2FA 的行，默认灰置「启动浏览器」并悬浮提示「未完成建号/无登录态设备」。

#### e 类：活租约（浏览器已开着）与死进程租约

1. **活租约场景——发现高危源码缺陷 [已确认]**：
   - 当浏览器正在运行（例如此刻 PID 17022 持有 `jta158038` 的租约 `profile-74112c71-...`），再次启动会进入 `farm/core/account-profile.mjs:708-736`：
     - `mgr.start()` 抛出 `ERR_CAMOUFOX_PROFILE_BUSY`（`Camoufox profile is in use by an active owner`）；
     - 第 716 行把 `/in use by an active owner/i` 误判为 `recoverable = true`；
     - 第 723 行执行 `if (!clearStaleLease(profileId, log) && !forceClearLeaseDir(profileId, log))`；
     - `clearStaleLease`（`478-483`）检测到活 PID 正确返回 `false`（「租约仍被活进程持有，不清理」），**但 `&&` 右侧的 `!forceClearLeaseDir(profileId, log)` 随之被求值，直接 `fs.rmSync` 强删了活进程的租约目录**，随后第 727-729 行强行拉起第二个并发浏览器！
   - **必须前置修复**：① Phase 2 的 `account-ops-runner.mjs` 在 `spawn` 前必须先查 `activeJobs` 并扫描 `.camoufox-leases~/<nativeProfileId>` 内标记文件的 PID 存活态，活租约一律返回 `409 ACCOUNT_BROWSER_ALREADY_RUNNING`（提示「该账号浏览器已在运行，PID xxx」，禁止双开）；② 同步修复 `account-profile.mjs:723`，当 `clearStaleLease` 检测到活进程持锁时直接 `throw startErr`，绝不回退调用 `forceClearLeaseDir`。
2. **死进程残留租约场景 [已确认]**：
   - 普通死 PID（无 `~native-exit-unconfirmed`）：`fingerprint/src/camoufox/profile-storage.js:210-212` 自动忽略死进程并直接接管启动。
   - 带 `~native-exit-unconfirmed` 残留（当前全盘实测 **208 个**目录，含 `acak338369`、`mre892198`）：`profile-storage.js:211` 先抛 `ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED`，`account-profile.mjs:717-726` 随后调用 `clearStaleLease` 确认无活 PID 后自动清理并重试启动成功（UI 可显示「已自动清理上次异常退出的残留租约」）。

#### f 类：冷却期内或带风控标记的账号

- **[已确认]** `ops/scripts/open-account.mjs` **完全没有检查 `cooldownUntil` 和 `risk` 字段**。若 App 不加拦截，点启动会直接拉起浏览器：
  - **`acak338369`**（`cooldownUntil: 2026-12-13T10:32:18Z` = 今日 18:32 CST；风险仅发生于 `myaccount.google.com/phone` 敏感页，`gmailOk: true`）：点启动仍可打开收件箱，但 18:32 前严禁点击账号设置/绑手机。
  - **`kzw373718`**（`cooldownUntil: 2026-12-13T04:53:00Z` = 今日 12:53 CST，时间已过但 `gmailOk: false`、`risk: recaptcha` 且账号需 `••99` 设备入站短信验证）：虽本地有 20 条 SID cookie，盲目点启动会直接再撞验证页。
  - **`jta158038`**（`cooldownUntil: 2026-12-13T13:49:34Z` = 今晚 21:49 CST）：虽已人工恢复收件箱，冷却内不建议再跑敏感操作或 OAuth 重试。
- **App 软闸门设计**：列表对 `now < cooldownUntil` 或 `risk` 非空的账号展示醒目徽章与 `note` 摘要；点击「启动」必须弹窗二次确认（显示剩余冷却倒计时与风控详情），并默认禁用「自动重登/绑手机/取 RT」按钮。

---

### 7.4「启动」按钮正常工作的 5 项前置条件

1. **`farm` 仓库路径与运行时环境 [已确认]**：
   - 如第 1 节所述，`/Applications/Camoufox Studio.app` 内部不含 `farm/` 与 `ops/scripts/`，需通过 `CAMOUFOX_FARM_ROOT` 或 `uiPrefs.farmRootPath` 指定仓库根路径（启动前校验 `ops/scripts/open-account.mjs`、`farm/core/account-profile.mjs` 与 `farm/state/` 存在）。
   - 子进程必须使用 `process.execPath`（App 内置 Node）而非裸命令 `node`，并补齐 `PATH`（含 `/usr/bin:/bin`）以确保脚本内 `spawn('curl', ...)` 正常找到系统 `curl`，同时清除 `CAMOUFOX_HEADLESS` / `FARM_HEADLESS`。
2. **`phone-edge` 本地转发链路（`127.0.0.1:18083` & `com.pojia.edge-fwd`）[已确认]**：
   - 实测 `/Users/rich/Library/LaunchAgents/com.pojia.edge-fwd.plist` 通过 `/usr/bin/ssh -N -L 18083:127.0.0.1:18081 root@156.240.236.16` 转发边缘接口（配 `ExitOnForwardFailure=yes`、`ServerAliveInterval=15`、`KeepAlive` 8 秒重启），当前 `launchctl list` 显示 PID `26726` 在跑但历史退出码曾为 `255`。
   - 若 `127.0.0.1:18083` 不可达，`open-account.mjs:115-120` 会重试 5 次（每次 `curl --max-time 25` + 3s 退避，最坏卡住 ~140 秒）最终报错退出。App 顶栏需提供 `phone-edge` 只读探活状态灯，异常时在点启动前直接报错提示重启/检查 `com.pojia.edge-fwd`。
3. **`/tmp/hold_quit_<profileId>` 退出文件与“一秒秒关”坑 [已确认]**：
   - 实测当前 `/tmp` 内正残留 **7 个退出文件**（如 `/tmp/hold_quit_acct-370f7fdaece8`、`/tmp/hold_quit_profile-74f0b845-...` 等），因为 `open-account.mjs:29-42` 的 `graceful()` 退出时**从未删除该退出文件**。
   - 存在三处陷阱：① `ops/scripts/antigravity-validate.mjs:136-140` **漏写了进入轮询前的 `fs.rmSync(quitFile)`**，残留文件会导致 `HOLD=1` 新窗口立刻退出；② `open-account.mjs:169` 虽写了 `try { fs.rmSync(QUIT, { force: true }); } catch {}`，但 `/tmp` 启用 sticky bit，一旦权限/属主异常导致 `rmSync` 失败被吞掉，第 170 行的 1 秒轮询就会在 1 秒内把新窗口关掉；③ 若用户在启动尚未走到第 169 行时就点击「停止」提前写入 `QUIT`，第 169 行会误删该停止指令。
   - **工程硬规矩**：`account-ops-runner.mjs` 在 `spawn` 前必须同步清理 `/tmp/hold_quit_<nativeProfileId>`（删除失败直接拒绝启动并报错），并在子进程退出后顺手清理；停止时先写 `QUIT`，若 10 秒内未退出再发 `SIGTERM`（走同一条 `graceful()`），**严禁 `SIGKILL`**。
4. **修复 `account-profile.mjs:723` 活租约误删缺陷 [已确认]**：见 7.3 e 类，未修复前禁止在 App 开放并发启动入口。
5. **App 退出时对已打开账号浏览器的处理 [已确认]**：
   - `server.mjs:22344-22434`（`closeAllBridgeResources`）当前只遍历 `activeLocalProcesses`，且给子进程退出仅留 `1500ms`（`22367`）就 `process.exit(0)`——这对需要完成 `saveLoginState` + `trackGoodStorageState` + `session.stop()`（通常需 3–8 秒）的 `open-account.mjs` 远远不够，强杀即丢 cookie。
   - **推荐方案**：runner 以 `detached: true` 启动 `open-account.mjs`（独立进程组），不随 App 崩溃或重启被连坐杀掉；用户主动退出 App 且存在运行中账号浏览器时，提供明确选项：**默认「保持账号浏览器继续运行」**（下次开 App 自动通过 `.camoufox-leases~` 识别运行态），或「逐个写 `hold_quit` 优雅存盘关闭（等待上限 ≥ 15 秒，超时仅提示不 `SIGKILL`）」。

---

### 7.5 全量 118 个账号就绪度总结与补齐路线（自动化 vs 人工）

| 分层 | 当前数量 **[已确认]** | 代表账号 | 点「启动」能否直进收件箱 | 补齐到「一键直进收件箱」缺什么 | 自动化可行性 |
|---|---|---|---|---|---|
| **第一梯队：登录态完好 + 隧道正常** | **6 个**（含此刻已开着的 `jta158038`、敏感页冷却至 18:32 的 `acak338369`） | `jta158038`、`acak338369`、`yki539039`、`vua709300`、`wbsj263989`、`ixu439125` | **能**（需隧道在线、避开活租约冲突；运行期 [未验证]） | 日常保活、过冷却后按需补绑恢复手机号与取 RT | 保活与 `antigravity-rt.mjs` **可半自动**；遇风控/reCAPTCHA **必须人工** |
| **第二梯队：登录态完好，仅隧道断/失踪** | **2 个**（另 `wcy122611` 有 13 SID 但缺 `exitIp`） | `zwh238729`、`cgb712373`（+`wcy122611`） | 暂不能（被 `judgeExit=dead/unknown` 拒绝） | 恢复原隧道在线，或按同运营商+同城市策略换绑新隧道 | 探活与候选隧道筛选（`rebind-exit.mjs`）**可自动**；边缘手机重启/换卡/确认换 IP 风险 **必须人工** |
| **第三梯队：有密码+2FA，缺登录态或受风控/无设备** | **16 个** | `nkm399377`、`caq839189`、`kzw373718`、`mre892198`、`ipj271431`、`hjn561622`、`ija974120`、`gih478882`、`xng892523`、`rmu224616` 及旧 `vn-a0x` 组 | **不能**（被出口护栏拒绝，或打开落未登录/验证页） | ① 先修 `relogin-account.mjs` 改读 `credentials.mjs`；② 补齐可用出口并执行一次登录养出 `storage-state.good.json`；③ 处理 `kzw373718` 短信核验设备 | 无风控号走 `relogin-account.mjs` **可半自动**；遇 reCAPTCHA / `Verify it is you` 短信挑战（如 `kzw373718`）与无隧道历史号分配出口 **必须人工** |
| **第四梯队：仅密码、无 2FA、无登录态** | **93 个**（其中 71 `form-done` + 11 `error` = 82 未完结，9 未入账本，2 `exit-bound`；全为 `curSid=0`） | 82 个 `form-done`/`error` 等 | **不能**（88 个无出口被拒，全部无登录态） | 先离线排查哪些未在 Google 侧完成注册 **[推测绝大多数未建完]**；未建完的须重走建号并补绑 2FA、养出登录态与绑定稳定隧道 | 批量状态筛选 **可自动**；重新建号涉及 QR/手机短信核验、人机挑战与号池运维，**必须人工介入/硬件手机池配合** |

> **收口结论**：Phase 2 上线后，**App 可以立刻接管目前 6 个就绪号（及隧道恢复后的 2 个号）的日常一键启动与优雅关闭**，并在同一界面清晰呈现其余约 110 个号各自卡在哪一步（缺隧道 / 缺登录态 / 在冷却 / 缺 2FA / 未建完），但**“App 加按钮”本身不会让无登录态或断隧道的号自动变可用**——真正把可用规模从 6–8 个推向更多账号，仍依赖隧道恢复、低频重登养态、补 2FA 以及对风控与未建完账号的人工分流处置。


---

## 8. 实现记录（Phase 1 + Phase 2）

### 8.1 已完成文件清单

| 类型 | 文件路径 | 职责摘要 |
|---|---|---|
| 新增后端 | `fingerprint/desktop/account-manager-store.mjs` | 只读归并 `farm/state`（凭据严格经 `farm/core/credentials.mjs` 读入、`accounts-qr.jsonl` 读入即剥离历史明文、令牌库仅读元数据、`phone-usage.jsonl`、`tunnel-lost.json`）与本地 `profiles/`（单次扫描 + `openAccountBrowser` 同序设备匹配 + `.camoufox-leases~` 活/死/未确认租约识别）；短缓存（5s）；`farm` 路径四级解析（`CAMOUFOX_FARM_STATE_DIR` → `CAMOUFOX_FARM_ROOT/state` → `uiPrefs.farmRootPath` → 开发态回退），未配置时返回 `configured: false` 及配置引导；按需单字段揭示（密码 / 6 位 TOTP 动态码 / 2FA 种子 / RT）。 |
| 新增后端 | `fingerprint/desktop/account-ops-runner.mjs` | Phase 2 受控动作执行器（仅开放 `open_browser` 启动、状态、停止）：单账号互斥；`spawn` 前校验 `.camoufox-leases~/<deviceId>` 活 PID 租约（活跃即返回 409，替 Phase 2 兜底 `account-profile.mjs:723`）；`spawn` 前同步清理 `/tmp/hold_quit_<deviceId>`（删不掉直接拒绝启动）；`detached: true` 独立进程组防 App 退出连坐；`process.execPath` + 补全 `/usr/bin:/bin`；清空 headless 环境变量且永不注入 `V_ALLOW_IP_CHANGE` 或任何密文；优雅停止顺序固定为「写退出文件 → 等待至少 15 秒 → `SIGTERM`，绝不 `SIGKILL`」；日志脱敏后保留最近 80 行。 |
| 最小接线 | `fingerprint/desktop/server.mjs` | 仅追加式接入 `accounts_list` / `accounts_refresh` / `accounts_secret_reveal` / `accounts_action_run` / `accounts_action_status` / `accounts_action_stop`（全部不进 `CLIENT_EDITION_ALLOWED_RPC_METHODS` 与 `ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS`）；允许管理端通过 `uiPrefs.farmRootPath` 保存本地路径；`accounts_secret_reveal` 响应强制 `Cache-Control: no-store` 与 `Pragma: no-cache`；`/rpc` 异常遥测对 `accounts_*` 全量脱敏（仅记 `action`/`field`/`emailHash` 且不记录原始参数、`error` 对象与 `body`）。 |
| 新增前端 | `fingerprint/desktop/src/components/MaskedSecretCell.tsx` | 默认遮罩，点击按需请求 `accounts_secret_reveal`，仅存组件瞬态 `useState`，18 秒（15–20 秒区间）自动回遮，页面隐藏或卸载立即清零，不写 `localStorage`/`sessionStorage`。 |
| 新增前端 | `fingerprint/desktop/src/components/AccountsView.tsx` | 中文「账号管理」视图：KPI 总览、搜索与多维筛选、未配置 `farmRootPath` 配置引导、全字段列表（邮箱/阶段/Gmail/密码与 2FA 遮罩/RT 与资格/恢复手机/设备与 SID 条数/出口隧道 SN·IP·运营商·城市·失联/风控与冷却/租约与检查时间）、行内启动/停止/刷新/脱敏日志抽屉；冷却期或带风控标记账号启动前弹出二次确认（展示剩余冷却时间与风控原因）；无本地设备且无 2FA 的账号启动按钮灰置并说明原因。 |
| 最小接线 | `fingerprint/desktop/src/api.ts`、`src/components/Sidebar.tsx`、`src/App.tsx` | 仅追加类型与 6 个 RPC 客户端方法、侧边栏「账号管理」导航项、懒加载路由与页头标题。 |
| 新增测试 | `tests/account-manager.test.mjs` | 纯合成脱敏夹具（运行于 `os.tmpdir()`），覆盖多行凭据合并、账本历史明文剥离、`accounts_list` 零密文、路径四级优先级、设备选中顺序与 `openAccountBrowser` 一致性、runner 活租约 409 / 退出文件清理与拒绝 / 停止顺序（退出文件 → 等待 → `SIGTERM` 且零 `SIGKILL`）/ 环境清理与日志脱敏、HTTP `reveal` `Cache-Control: no-store`、遥测脱敏及客户端版 403 拦截。 |

### 8.2 验证结果（均基于实际命令与退出码）

1. **tp5 远端单元测试**：
   - 命令：`TMPDIR=/tmp node ops/scripts/remote-ops.mjs test tests/account-manager.test.mjs`（注：macOS 默认 `TMPDIR` 路径过长触发 SSH `ControlPath` Unix socket 长度限制，通过 `TMPDIR=/tmp` 解决）
   - 结果：退出码 `0`，**5/5 通过，0 失败**。
2. **tp5 远端语法与分发预检**：
   - 命令：`TMPDIR=/tmp npm run remote:check`
   - 结果：退出码 `0`。
3. **tp5 远端前端编译**：
   - 命令：`TMPDIR=/tmp npm run ui:build`
   - 结果：退出码 `0`（`tsc --noEmit && vite build` 通过，产物 `fingerprint/desktop/dist/assets/AccountsView-DNcpqNRX.js` 等已回传本机）。
4. **本机只读真实数据核对（未启动任何浏览器，零写入）**：
   - 调用 `createAccountManagerStore().listAccounts({ forceRefresh: true })` 直接读取本机 `farm/state` 与 `~/.local/state/gmail-account-creator/profiles`：
     - `configured = true`
     - 总数 `118`、有密码 `118`、有 2FA `25`、有 RT `1`、就绪/Gmail 可用 `10`、已关联设备 `36`、风控/冷却 `3`、失联隧道 `3`、活跃租约 `1`
     - 对 `accounts-2fa.jsonl` + `antigravity-tokens.jsonl` 共 `171` 条真实密文及 `accounts-qr.jsonl` 共 `127` 条历史字符串密文（另 1 条为布尔 `token: true`）做内存零打印检索：**`0` 命中（零泄漏）**
     - `~/.local/state/gmail-account-creator/desktop-state.json` 修改时间（`mtimeMs`）与 SHA-256 哈希前后完全一致。

### 8.3 未验证项与遗留待办

- **[未验证]** 同步进本机 `/Applications/Camoufox Studio.app`（`sync-studio-app.mjs`）、重启 App 后的 Tauri 实机页面渲染、以及对真实账号点击「启动浏览器」并验证优雅停止后的登录态保存（按要求留待人工复核后执行）。
- **[待办 — 高优先级]** 修复 `farm/core/account-profile.mjs:723`：`if (!clearStaleLease(profileId, log) && !forceClearLeaseDir(profileId, log))` 在活租约存在时 `clearStaleLease` 返回 `false` 后会错误调用 `forceClearLeaseDir` 强删活租约目录。本次未触碰该文件（避免与并行会话未提交改动冲突），已先由 `account-ops-runner.mjs` 在 `spawn` 前拦截活租约；合入前需在独立提交中把第 723 行改为「仅确认无活 PID 时才清理」。
- **[待办 — Phase 3]** 改造 `relogin-account.mjs`、`recovery-phone.mjs`、`antigravity-rt.mjs`、`antigravity-validate.mjs`、`batch_sms.mjs` 统一经 `farm/core/credentials.mjs` 读取凭据，再接入 `relogin_check` / `bind_recovery_phone` / `fetch_rt` / `validate_eligibility` 行内动作。
- **[待办 — Phase 4]** 备份后清洗 `farm/state/accounts-qr.jsonl` 中早期行残留的明文字段；另可单独修复 `server.mjs` 原生 `launchLocalBrowserWindowImpl` 接入 `.camoufox-leases~` 租约与 `remote-ops.mjs` macOS 长 `TMPDIR` 的 SSH ControlPath 兜底。

### 8.4 复核问题修复记录（防 EPIPE、App 重启恢复、环境变量白名单）

1. **修复问题 1（父进程退出导致子进程写 stdout 报 EPIPE 崩溃）**：
   - `fingerprint/desktop/account-ops-runner.mjs` 彻底移除 `pipe` 管道，改为在 App 状态目录下创建 `account-jobs/<deviceId>.log`（追加模式、`0600` 权限，不落 `/tmp`），将 `stdio` 直接设为 `['ignore', fd, fd]` 并在 `spawn` 后立即关闭父进程 fd；子进程独立持有文件描述符，父进程退出后持续写日志零 `EPIPE`。
   - 新增日志轮转与清理上限：每个设备最多保留最近 3 个文件（`.log` / `.1.log` / `.2.log`），自动清理超过 7 天的旧日志；`getStatus` 查询时实时从磁盘读取最后 64 KiB 的尾部 80 行并做脱敏。
2. **修复问题 2（App 重启后无法停止与查看先前已启动的账号浏览器）**：
   - `account-ops-runner.mjs` 的 `stopAction` 在内存无任务时，按邮箱/主设备检查 `.camoufox-leases~` 活租约，命中后直接写 `/tmp/hold_quit_<deviceId>` → 等待 ≥ 15 秒 → `SIGTERM`（绝不 `SIGKILL`）。
   - `getStatus` 对无内存任务但主设备持活租约的账号合成运行中记录，状态标签为「运行中（本次 App 启动前打开）」，日志直接从 `account-jobs/<deviceId>.log` 尾部脱敏读取；`AccountsView.tsx` 同步放开行内「停止」与「日志」按钮；`server.mjs` 仅在自身新增的 `getAccountOpsRunner()` 与 `accounts_action_*` 接线处注入 `stateDir` / 租约查询回调。
3. **修复问题 3（子进程继承后端全部环境变量）**：
   - `buildAccountBrowserEnv` 改为纯白名单构造：仅保留 `HOME`、`TMPDIR`、`USER`、`LOGNAME`、`LANG`、`SHELL`、`no_proxy`、`NO_PROXY`，`PATH` 按「`dirname(process.execPath)` + 原 `PATH` + `/usr/bin:/bin`」去重拼接，再显式设置 `V_EMAIL`、`NATIVE_PROFILE_ID`、`CAMOUFOX_PROFILES_DIR`；`CAMOUFOX_EDITION`、`CAMOUFOX_UI_*`、`CAMOUFOX_SUPERVISED_RESTART`、`DSH_*`、`MISE_*`、headless 与 `V_ALLOW_IP_CHANGE` 全部不传。
4. **回归验证（tp5 远端，退出码均为 0）**：
   - `TMPDIR=/tmp node ops/scripts/remote-ops.mjs test tests/account-manager.test.mjs`：**7/7 通过，0 失败**（新增：真实父进程退出后子进程存活并持续写 0600 日志文件、全新重启 runner 按邮箱查日志与优雅停止、真实子进程环境变量严格白名单、日志 3 文件/7 天轮转清理）。
   - `TMPDIR=/tmp npm run remote:check`：退出码 `0`。
   - `TMPDIR=/tmp npm run ui:build`：退出码 `0`（产物 `dist/assets/AccountsView-BWokhDn2.js` 已回传）。
   - 共享工作树核验：其他会话 12 个未提交文件改动量完全未受影响，未碰 `farm/core/account-profile.mjs` 与 `ops/scripts/`。

### 8.5 上线记录

1. **状态备份（本机，0600 权限）**：
   - 将 `~/.local/state/gmail-account-creator/desktop-state.json` 备份为 `~/.local/state/gmail-account-creator/desktop-state.json.bak-2026-12-13T08-46-59-754Z`（`1610` 字节，权限 `600`）。
2. **同步进已安装 App 与后端热重载**：
   - 执行 `TMPDIR=/tmp node ops/scripts/sync-studio-app.mjs --build-ui`，退出码 `0`（UI 缓存命中 `sha256=fb78ff4f8016`，同步 6/65 个后端文件与 38 个前端/产物文件，`sources.json` 保留原样）。
   - 已确认 `/Applications/Camoufox Studio.app/Contents/Resources/resources/suite/desktop/` 已写入 `account-manager-store.mjs`（`39737 B`）、`account-ops-runner.mjs`（`33423 B`）、`dist/assets/AccountsView-BWokhDn2.js`（`23443 B`），且 `server.mjs` 包含 `case 'accounts_list'`。
   - 后端自动重启接管 `http://127.0.0.1:17420`（PID `47233 -> 30783`）。回读 `/api/health` 返回 `ok: true`、`service: "camoufox-studio-ui"`、`edition: "admin"`、`version: "1.1.60"`、`pid: 30783`。
   - 窗口核验：当前终端无 macOS 辅助功能权限（`osascript` 调 System Events 返回 `-25211`），改用只读 `lsappinfo` 与 `Quartz.CGWindowListCopyWindowInfo` 确认 `Camoufox Studio`（PID `47143`）存在在屏主窗口（`1280x820`），且独立外部浏览器 `Camoufox`（PID `17317`）全程未受干扰。
3. **配置 `uiPrefs.farmRootPath` 与只读回读**：
   - 通过本机 App `/rpc`（进程内读取 `desktop-state.json` 的 `X-API-Key`，零打印、不落命令行参数/日志）确认初始 `accounts_list` 返回 `configured: false`（`FARM_STATE_DIR_NOT_FOUND`）；随后调用 `set_ui_prefs` 写入 `farmRootPath = "/Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm"` 返回 `ok: true`。
   - 再次只读回读 `accounts_list`：`configured: true`、`farmStateDir: "/Users/rich/Desktop/develop/work/pg/camoufox-profile-suite/farm/state"`，计数 `total=118`、`withPassword=118`、`with2fa=25`、`withRt=1`、`readyCount=10`、`withDevice=36`、`withRisk=3`、`tunnelLost=3`、`activeLeases=1`；`jta158038@gmail.com` 主设备 `profile-74112c71-b732-4567-a109-086087fe432f` 状态 `leaseStatus: "active"`（`leasePid: 17022`、`hasGoodState: true`、`loginCookieCount: 20`）。
   - 只读回读 `accounts_action_status`：`jobsCount=1`，识别为 `adoptedExternal: true`、状态标签「运行中（本次 App 启动前打开）」；全程未调用 `accounts_secret_reveal` 与 `accounts_action_run`。
4. **提交前全量校验（tp5 远端，退出码均为 0）**：
   - `node --check` 覆盖全部 11 个新增/改动 `.mjs` 文件：退出码 `0`。
   - `TMPDIR=/tmp node ops/scripts/remote-ops.mjs test tests/account-manager.test.mjs tests/local-profile-restart.test.mjs tests/local-profile-sustained.test.mjs tests/local-profile-ui-chaos.test.mjs tests/netd-encrypted-dns-cache.test.mjs`：**41/41 通过，0 失败**。
   - `TMPDIR=/tmp npm run remote:check` 与 `TMPDIR=/tmp npm run ui:build`：退出码均为 `0`。
   - 密钥扫描：待提交 20 个文件针对真实 `farm/state` 密文集零命中（仅 `tests/account-manager.test.mjs` 含合成夹具字符串）；排除根目录 0 字节文件 `23:12:10` 及 `sync-studio-app.mjs` 重打包导致的 2 个无源码变动的 `.xpi` 文件（`gemini-auth-helper.xpi`、`google-qr-sms-helper.xpi`）。
