# Outlook / Microsoft：三层风控与出口信誉分流

> 实测 2026-12-11 · 单变量对照 · 证据均来自 raw 日志

## 一句话结论

Microsoft 的注册拦截是**三层叠加**，且第一层按 IP 信誉分流：**低信誉直接封号，高信誉才给挑战机会**。
这决定了「改脚本」和「换出口」哪个才是有效动作 —— 大多数时候是后者。

## 三层结构（实测）

| 层 | 组件 | 表现 | 可脚本化 |
|---|---|---|---|
| 1 信誉分流 | 边缘策略 | 同 flow 下，有的出口直接 blocked，有的给挑战 | 只能换出口 |
| 2 设备指纹 | fpt.live.com | 静默采集（iframe 1x1） | 靠 camoufox 指纹自洽 |
| 3 行为识别 | iframe.hsprotect.net（Human Security，前身 PerimeterX） | Press and hold 按钮 或 无 UI 静默评分 | 交互型可试，纯评分不可 |

## 出口对照（其他条件全同）

同脚本、同邮箱域名 mcbql3.cc、同一个 18 步 flow，只换出口：

| 出口 | IP | ASN | 结果 |
|---|---|---|---|
| vn-x01 | 116.99.254.57 | Viettel | blocked |
| vn-x02 | 14.224.160.63 | Viettel | blocked |
| vn-x16 | 14.167.160.240 | Viettel | 走到验证码页（进程超时，未出结论） |
| **vn-x12 第 1 次** | **14.172.219.49** | Viettel | **Press and hold** |
| vn-x12 第 2 次 | 14.172.219.49 | Viettel | **blocked** |
| sy001 | 14.182.92.34 | Viettel | Press and hold |

## 关键现象：同一 IP 会退化

    vn-x12 / 14.172.219.49   10:52  ->  Press and hold
    vn-x12 / 14.172.219.49   11:00  ->  Account creation has been blocked

间隔 8 分钟，同一 IP 从「给挑战」退化成「直接封」。**评分是累积的，不是每次重新抽签。**

推论：

- pressHold 的验证必须用**新鲜 IP**，每条只给一次机会
- 失败后重试只会加剧，不会「再抽一次」
- 批量跑 outlook 时，IP 消耗量 = 尝试次数，不能靠单 IP 重试提高成功率

## 完整流程（18 步，已能自动走到最后）

    signup.live.com/signup
      -> 填 email -> Next
      -> 验证码 6 格（#codeEntry-0..5，整串塞第一格会被截成一位，须 focus 首格后 keyboard.type）
      -> [可能] pressHold
      -> Add some details：国家(按 IP 自动) + 月/日下拉 + 年输入
      -> Add your name：First/Last
      -> [可能] pressHold   <-- 实测最高发点
      -> 密码
      -> 提交

关键选择器：

    emailInput      input#floatingLabelInput4[name="email"]    （页面只有一个 input）
    continueButton  button:has-text("Next")                     （文案是 Next）
    codeCell        input#codeEntry-0 .. input#codeEntry-5

陷阱：旧配置的 input#mx_sign_account_mixed_input 是从 mexc 复制来的，微软页面上不存在。

## Press and hold 处置（farm/core/flow.js: handlePressHold）

不是题目：只有一句 Press and hold the button.，平台采**按压期间**的 HID 采样序列判真人。

    1) 轮询 body 含 press and hold，没出现静默跳过
    2) 定位目标：优先文案命中，否则页面最大可点块
    3) mouse.move -> mouse.down()
    4) 按住 4~5.5s，每 100~170ms ±1.2px 随机抖动
    5) mouse.up() -> 以「文案是否还在」判过闸

为什么必须抖动：完全静止的按住是明显机器特征。

## 挑战四分法（项目通用）

| 类型 | 判定特征 | 代表 | 应对 |
|---|---|---|---|
| 有题视觉 | 有图/格/方向 | reCAPTCHA、Arkose | 视觉模型（已通） |
| 交互 | 有物理动作指令 | **Press and hold** | 真实输入事件 + 微轨迹 |
| 行为 | 无题无 UI 静默评分 | Human Security 静默档 | 只能换环境信誉 |
| PoW | 算力证明 | turnstile 静默 | 不处理 |

## 与其他站点对比

| 站点 | 挑战 | 状态 |
|---|---|---|
| canva / perplexity / notion | reCAPTCHA v2 九宫格 | 全自动 |
| figma | Arkose 方向匹配（随机触发） | 不弹时全自动 |
| **outlook** | **IP 信誉分流 + Human Security** | **流程通，卡信誉** |
| github | DataDome | C 档 |

## 未验 / 边界

- pressHold 触发时的通过率**未验证**：唯一有效触发样本（vn-x12 第一次）未被拦住细调。
- 按压元素的 DOM 结构**未确认**：该页 buttons 仅 Back / Help and feedback，按压目标不是 button，可能是 canvas 或 div。
- 分流粒度（/24 段还是单 IP）**未确定**，需更多样本。
- 中继隧道共享且会漂移（同组名 IP 会变），做 IP 敏感对照须固定同一 fresh 条目。
