# 仓内分仓与主仓版本治理规范（1 + 3 架构）

本仓库采用 **单 Git 仓内分仓（1 主 + 3 子）** 模式：

```text
/ (主仓根目录 · 运维主控，天然拥有全仓权限)
├── VERSION                    # 主仓统一版本号唯一真源（起始 1.0.01，每次提交自动递增）
├── repo-manifest.json         # 1+3 仓拓扑清单与绑定配置
├── .githooks/                 # 强制版本绑定钩子（pre-commit + commit-msg）
├── ops/                       # [主仓 · 运维] 云端网关、热更新、敲门、打包同步、版本门禁
│   ├── subrepo.json
│   ├── cloud-server/
│   ├── cloudflare/
│   └── scripts/
├── fingerprint/               # [子仓 1 · 指纹] Camoufox Studio 桌面端、指纹核心、网络隔离
│   ├── subrepo.json
│   ├── desktop/
│   ├── src/camoufox/
│   ├── src/utils/
│   ├── shared/
│   └── scripts/
├── biz/                       # [子仓 2 · 通用脚本] 接码/第三方控制器、页面工具、辅助脚本
│   ├── subrepo.json
│   ├── scripts/
│   ├── src/                   # providers / dolphin / gologin / gpmlogin
│   └── config/
└── farm/                      # [子仓 3 · 注册业务] 独立注册引擎、Gmail 批量注册、验证码与研究样本
    ├── subrepo.json
    ├── bin/
    ├── core/
    ├── src/                   # gmail / captcha / index.js / config.js
    ├── scripts/               # netd-batch-gmail.mjs / omocaptcha-extension.js
    ├── sandbox/               # captcha-js 样本
    ├── docs/                  # 注册流程与验证码文档
    ├── tools/
    └── test/
```

## Agent 权限与内容隔离用法

- **修指纹（`fingerprint/`）**：将 Agent 工作目录限定到 `fingerprint/`，完全不接触注册/验证码脚本与运维配置。
- **写通用业务脚本（`biz/`）**：将 Agent 工作目录限定到 `biz/`，不含批量注册引擎与验证码样本，防止误触发拒绝。
- **改注册业务（`farm/`）**：将 Agent 工作目录限定到 `farm/`，独立承载多平台注册流、Gmail 批量建号、验证码与相关文档。
- **运维 / 集成发布（根目录 `/`）**：在主仓根目录执行，拥有 `ops/`、`fingerprint/`、`biz/`、`farm/` 全部权限并统一版本发布。

## 根路径零破坏兼容

根目录保留了指向各子仓的相对软链（`desktop`、`cloud-server`、`cloudflare`、`sandbox`、`shared`、`bin`、`config` 以及 `src/*`、`scripts/*`、`docs/*`），同时保留根 `package.json` 兼容脚本，历史命令与导入路径均可无缝继续运行。

## 主仓版本绑定规则（自 `1.0.01` 起）

1. **任何代码改动提交都必须绑定主仓版本号**，起始版本为 `1.0.01`。
2. 已启用 `git config core.hooksPath .githooks`（新克隆环境可运行 `npm run hooks:install`）：
   - `pre-commit`：禁止在 `ops/`、`fingerprint/`、`biz/`、`farm/` 内出现嵌套 `.git`；自动检测 `VERSION` 相对 `HEAD:VERSION` 是否已递增，未手动递增则自动推进一位（`1.0.01 → 1.0.02 → ...`），并同步写入 `VERSION`、`repo-manifest.json`、`package.json` 与 4 个 `*/subrepo.json` 后自动 `git add`。
   - `commit-msg`：自动将提交标题绑定为 `[v1.0.XX] <message>`，并在提交末尾附加 `Main-Repo`、`Main-Version`、`Sub-Scopes`（区分 `ops` / `fingerprint` / `biz` / `farm` / `main`）。
3. 常用命令：
   - `npm run version:current`：查看当前主仓版本
   - `npm run version:bump`：手动递增主仓版本
   - `npm run hooks:install`：安装/恢复 `.githooks`
