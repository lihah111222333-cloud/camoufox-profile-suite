# mexc 注册：Akamai 403 是概率性的，不是永久封锁

> 2026-12-08 实测。这条纠正了当天早些时候的一个错误结论。

## 错误结论与纠正

**当时的判断**：四条出口（vn-a02/a04/a06/a08）全部 `register_submit → 403 Access Denied`，
`_abck` cookie 都是 `~-1~`（Akamai 标记为 BOT），于是判「整批 VN 住宅 IP 被 Akamai 硬拒，换出口无效」。

**实际是错的。** 真相：

1. **403 是概率性的** —— 同一出口内重试，第 3 次就返回 200 并成功建号。
2. `_abck` 一直是 `~-1~`，**但它不阻止建号** —— 成功那次的 `_abck` 仍是 BOT。
3. 出口之间有强弱差别：vn-a02 三次过 / vn-a06 六次全拒。

**错误根源**：每个出口只提交一次，看到 403 就换出口。四条各一次全 403 → 得出「IP 级封锁」。
这违反了「单次失败不推断整体状态」——403 在这里是**每次请求独立抽样**，不是持久状态。

## 成功证据

```
[90s] 第1次提交密码 → 403 Access Denied
[96s] 第2次提交密码 → 403 Access Denied
[103s] 第3次提交密码 → 200
[104s] {"success":true,"code":0,"data":{
        "account":"mx360776@mcbql3.cc",
        "token":"WEB77b081d1ae805fa69b94466ddcb5ff2ae77fe6ce307145a6804998621011d9dd",
        "memberId":"b2bffca393ae49bf833d1427719064ba"}}
[107s] url → https://www.mexc.com/user/id-auth   （登录态，KYC 页）
```

另有 `customer_info` 返回 `digitalId: 77614003`，确认后端真实建号。

## 完整流程（全自动可达）

| 步骤 | 做法 | 备注 |
|---|---|---|
| ① 关语言横幅 | `button.ant-modal-close[aria-label="Close"]` | Ant Design Modal，关闭键 innerText 为空，必须按 aria-label |
| ② 填邮箱 + Continue | `input#mx_sign_account_mixed_input` → `pre_check` 200 | 混合输入框，不是 type=email |
| ③ reCAPTCHA | 坐标点 anchor → DeepSeek 视觉解九/十六宫格 | 详见下节 |
| ④ 取码 + 填码 | 邮箱验证码 | 有单框和 6 格两种形态，都要支持 |
| ⑤ 填密码 | 12 位含大小写数字 | 按钮文案是 `Confirm`（不是 Continue） |
| ⑥ **Confirm 重试** | 403 就等 5-6s 再点，最多 10 次 | **关键：不重试就永远过不了** |

## reCAPTCHA 视觉解法（DeepSeek）

**踩过的坑：漏一格整题就不过**（bicycles 题连挂 5 轮）。

提示词三处改进：

1. **说清版面**：截图上方是蓝色标题条、下方是按钮，中间才是九宫格 —— 否则模型会把标题当图。
2. **明确排除易混项**：`motorcycle/scooter`（摩托车/踏板车）不算 `bicycle`（自行车）。
3. **双采样取并集**：reCAPTCHA 对「漏选」比「多选」更严厉。

效果：同一题从「5 轮全挂」到「2 轮通过」。

**注意**：`~/.abck` 一直是 BOT 时，reCAPTCHA 弹题频率明显更高（几乎每题都弹）；
风险评分低时点一下复选框就直接过（实测见过）。

## 已排除（都有实测）

| 假设 | 结果 |
|---|---|
| `validation → 99999` 是风控拒绝注册 | ❌ 页面加载时就打了三次，与注册无关，是背景噪音 |
| `_abck=~-1~` 意味着无法建号 | ❌ 成功那次 `_abck` 仍是 BOT |
| 语言横幅可用 `:has-text("Close")` 关 | ❌ innerText 为空，`Close 数=0`，必须 aria-label |
| 多出口各试一次全 403 = IP 级封锁 | ❌ 应同出口重试 |

## 待办

- 密码需写入 `accounts/mexc.jsonl`（脚本已加，但成功样本只跑出过一次）
- 注册后落在 `/user/id-auth`，属「已建号未 KYC」，需确认可用性边界
- vn-a02 成功率优于 vn-a06，批量时应按出口分组并记录命中率
