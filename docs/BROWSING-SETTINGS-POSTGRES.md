# 可选 PostgreSQL 浏览标签清单

标签是供人阅读的备注，不是浏览器配置。新建、改名、删除标签均不触碰浏览器数据。`private` / `persistent` 只是显示分类，不改变浏览器行为。不要把个人资料、账号、凭据、网址或会话内容填入标签；字段过滤无法判断普通文字是否属于秘密。

## 手动接入（默认关闭）

1. 为单用户服务准备独立、空白、UTF-8 的 PostgreSQL 数据库。选择支持 Unicode 字母数字分类的区域设置（例如 Linux 上的 `C.UTF-8`，纯 `C` 会拒绝中文标签）。在该空库中先运行 `SELECT current_setting('server_encoding'), '中文' ~ '^[[:alnum:]]+$';`，要求返回 `UTF8` 和 `true`，否则不要继续。使用专门迁移角色审阅后一次性执行 [迁移](../fingerprint/desktop/migrations/001-browsing-settings.sql)。已有同名 schema 将报错，勿自动重试或覆盖。应用不运行 DDL，也不读取旧数据做导入。
2. 另设非表所有者、非管理员的应用角色，仅授予数据库连接、`browsing` 的 `USAGE` 和 `browsing.labels` 的 `SELECT, INSERT, UPDATE, DELETE`。不要让其他应用共享此角色。所有权隔离由仓储查询实现，不是数据库行级安全；不要向不可信客户端发放连接，也不要将同一服务实例提供给多个用户。
3. 未配置时不连接数据库。服务端运行环境需可解析可选驱动 `pg@8`。可在独立部署副本的服务端包目录执行 `npm install --save-exact pg@8`，保留该部署副本的锁文件，以后通过 `npm ci` 复现；不要修改本仓依赖或直接在生产目录安装。打包版本须在打包阶段包含驱动，不能假定系统全局安装可用。通过受保护的服务配置提供 `CAMOUFOX_BROWSING_SETTINGS_PG_URL`（仅独立库，远程连接须验证 TLS 证书）和 `CAMOUFOX_BROWSING_SETTINGS_OWNER`（每个用户独立的随机不透明标识，1–128 位 ASCII 字母、数字、`_` 或 `-`）。不得使用账号、邮箱或访问令牌作为标识，不得从请求体读取所有者。连接字符串不要写进仓库、前端或日志。
4. 停用时移除这两项配置并重启服务；已有标签不会被自动删除。更换所有者标识后旧标签不再可见，不代表已删除。

## 仓储契约

[仓储模块](../fingerprint/desktop/browsing-settings-store.mjs) 的 `createBrowsingSettingsStore(db)` 接受支持 `query(sql, params)` 的服务端客户端，连接池生命周期由宿主管理。`list(ownerId)` 返回数组，`create(ownerId, settings)`、`update(ownerId, id, version, settings)`、`remove(ownerId, id, version)` 返回 `{id, version, settings}`，删除返回删除前的记录。设置是完整替换，不做字段合并。

- 仅接受 `name`、`mode`、可选 `group`；名称与分组各 1–48 字符，仅字母、数字、空格、下划线、短横线和中英文圆括号。非法输入返回 `statusCode: 400`。
- UUID 由服务端生成，版本从 1 开始。修改和删除在同一 SQL 语句中匹配所有者、UUID 和版本；过期、无权访问和不存在统一返回 `statusCode: 409`。请刷新列表再让用户确认，不要自动覆盖。
- [专用单元测试](../tests/browsing-settings-store.test.mjs) 使用模拟查询客户端，不连接真实数据库。通过 `node ops/scripts/remote-ops.mjs test tests/browsing-settings-store.test.mjs` 在 tp5 执行。测试不覆盖真实 PostgreSQL 语法、权限、区域设置和并发事务；部署前应在空白隔离库单独验收。

## 可选集成测试

[PostgreSQL 集成测试](../tests/browsing-settings-postgres.test.mjs) 默认跳过。不读取业务连接配置，不接受连接串。仅可在 tp5 隔离工作区、使用无业务配置的测试进程，且确认已具备 **全新一次性、仅监听私有 Unix socket 的 PostgreSQL 实例** 与可解析的 `pg@8` 时启用。切勿使用现有实例或现有库，缺少前提时保留跳过。

由测试实例提供者生成 16 位小写十六进制随机后缀（以下以 `R` 表示），准备权限 `0700` 的绝对规范路径 `…/browsing-pg-R`、端口 `5432`、测试角色 `browsing_test`、同后缀空库 `browsing_test_R`，测试角色应可在空库创建 schema。仅在该次远端执行中将 `BROWSING_TEST_PG_SOCKET` 设为此目录，使用 `node ops/scripts/remote-ops.mjs exec -- env BROWSING_TEST_PG_SOCKET=<远端私有目录> node --test tests/browsing-settings-postgres.test.mjs`（替换占位符）。测试核对空库后在外层事务内执行迁移主体，验证中文标签、所有者隔离、过期版本、数据库字段约束，最后回滚。由实例提供者销毁一次性实例；测试不会自行创建或删除数据库。
