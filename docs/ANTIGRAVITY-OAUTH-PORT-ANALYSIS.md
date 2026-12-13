# Antigravity OAuth 移植评审：上线阻断与替代方案

**结论：不应按原方案上线。** 这不是 Node ESM 的兼容性问题。现有材料没有证明新应用获准使用原客户端身份、调用内部服务并向另一个网关转交长期授权。另一个独立阻断是把密码、TOTP 种子和长期令牌放在同一份可导出账本里。即使文件权限为 `0600`，同一用户下的进程或一份泄露的备份仍可能同时暴露三者。

本文是静态安全评审，不提供批量截取授权码、归集长期凭据、复刻内部客户端请求或规避资格检查的操作规格。只抽查了所列源码中的安全相关分支，未读取账号账本、发起授权、验证代理行为或修改上游工程。

## 源码可确认的事实

- [oauth.rs](file:///Users/rich/Desktop/develop/work/cockpit-tools/cockpit-tools/src-tauri/src/modules/oauth.rs#L146-L295) 将授权、换码、刷新和用户信息查询分开。客户端密钥位置见 oauth.rs 第 4 行。能读到配置不等于获准代表该客户端运行。该文件第 399–401 行还测试了错误信息长度和敏感值泄露。
- [oauth_server.rs](file:///Users/rich/Desktop/develop/work/cockpit-tools/cockpit-tools/src-tauri/src/modules/oauth_server.rs#L82-L107) 拒绝关键参数重复、缺失或空白的 `state` 以及与预期不符的 `state`；先检查会话，再处理授权错误或授权码。会话匹配并不能证明用户选对了 Google 账号。
- [提供方校验逻辑](file:///Users/rich/Desktop/develop/work/cockpit-tools/cockpit-tools/src-tauri/src/modules/unified_account_antigravity_provider.rs#L720-L753) 要求非空刷新令牌、非空访问令牌及有效期限。取得用户信息后，在项目开通前调用身份校验，预期身份参数为可选项。项目就绪后还有模型目录查询与解析；待验证分支可以带着空项目和空目录返回。因此，**函数返回成功、拿到令牌、具备服务资格是三个不同的判定**。
- [资格测试用例](file:///Users/rich/Desktop/develop/work/cockpit-tools/cockpit-tools/src-tauri/src/modules/unified_account_antigravity_provider.rs#L1136-L1158) 覆盖 `VALIDATION_REQUIRED` 和已有当前层级、其他层级不符合资格的组合。不能见到 `ineligibleTiers` 就判定整个账号不可用，也不能把验证链接当作已通过验证。
- Go 侧 [授权模块](file:///Users/rich/Desktop/develop/work/cockpit-tools/cockpit-tools/sidecars/super-ai-tools-gateway/third_party/CLIProxyAPI/internal/auth/antigravity/) 与 [版本管理](file:///Users/rich/Desktop/develop/work/cockpit-tools/cockpit-tools/sidecars/super-ai-tools-gateway/third_party/CLIProxyAPI/internal/misc/antigravity_version.go#L207-L299) 分离。版本解析及客户端标识生成属于实现细节，不能当作公开接口契约或网关授权依据。

## 未证实的假设

1. 不能从客户端分支推断新号被拒是因为账号年龄、出口、设备或注册方式。缺少服务端明确说明时，记录为原因未知，不对账号做推测性处置。
2. 没有实测特定浏览器和 SOCKS 配置，不能保证回环地址默认直连，也不能断言浏览器拦截更稳定。浏览器和监听器若不在同一网络环境，回环地址可能指向不同主机。
3. 没有证据表明自建 Google OAuth 客户端能获得同样的 Antigravity 权限。若产品方不提供相应的受支持接入方式，应停止该部分开发。凭据文件能解析并不证明令牌能跨客户端刷新。

## 可接受的替代设计：自有客户端、用户主动授权

| 评审项 | 处理要求 |
|---|---|
| 账号选择与同意 | `login_hint` 只能提示账号，不是身份证明。`prompt=consent` 是请求重新显示同意页，不是每次登录的通用要求，也不能保证返回长期令牌。用户自行选账号并确认授权，绑定前核对可信身份；不匹配时不得覆盖原记录。 |
| 回调 | 采用提供方支持的系统浏览器与应用回调，不采集浏览器网络流量。每次授权使用独立、不可预测、短期、一次性的 `state`，绑定发起会话；使用 PKCE。超时、取消、重复回调均不可复用。 |
| 错误处理 | 分开记录授权、换码、刷新、身份核对和服务资格阶段。换码时的 `invalid_grant` 不证明既有刷新令牌已失效；刷新时出现该错误应暂停使用该授权并请用户重新授权。网络超时不能直接判为撤销。只记阶段、状态码及允许记录的错误类别。 |
| 资格与验证 | 待验证、拒绝、未知和就绪分开存储。出现二次验证或安全挑战时停止自动流程，由本人在官方界面处理。不要记录完整验证链接、回调 URL、令牌或原始响应。 |
| 存储与网关 | 业务账本只保存不透明授权引用、状态和时间。长期令牌由独立密钥服务保管；密码与 TOTP 种子不进入授权模块。由网关通过正式支持的授权入口取得自己的授权，禁止复制整套登录材料。断开连接时撤销授权并删除引用。 |
| Node 边界 | 将会话、身份核对、资格状态、密钥服务适配和脱敏审计分开。内置 `fetch`、`http`、`crypto` 可以承担通信和随机数生成，不能单独提供与业务进程隔离的密钥保管。不得用同目录密钥加密账本来替代隔离。 |

## 解除阻断的验收条件

- 取得提供方支持的接入文档与授权范围，明确网关是否获准消费该授权；若不支持，保留官方客户端独立登录。
- 用合成数据证明：错选账号、会话重放、授权取消均不写入；待验证不进入可用池；刷新失败不触发循环授权；日志和备份不包含完整凭据。
- 验证即使账本被完整读取，也不能据此登录、生成第二因素或刷新访问权限。

参考：[Google 原生应用 OAuth 指南](https://developers.google.com/identity/protocols/oauth2/native-app)、[Google OAuth 安全实践](https://developers.google.com/identity/protocols/oauth2/resources/best-practices)、[RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)。这些是通用规范，不证明特定内部服务对第三方开放。
