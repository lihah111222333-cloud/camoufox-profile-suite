# outlook 完整注册流（2026-12-07 逐步 dump 出来）

## 五段全貌

| 阶段 | 页面 title | 关键元素 | 状态 |
|---|---|---|---|
| ① 邮箱 | Create your Microsoft account | `input[type=email]` + `button[type=submit]`(Next) | ✅ 通 |
| ② 邮箱验证码 | Verify your email | `#codeEntry-0` … `#codeEntry-5`（六格） | ✅ 通（回读确认 6 位） |
| ③ 国家+生日 | Add some details | `#BirthMonthDropdown` / `#BirthDayDropdown`（button 触发 listbox）+ `input[type=number]`(Year) | ✅ 通（pickOption） |
| ④ 姓名 | Add your name | `#firstNameInput` / `#lastNameInput` / `#marketingOptIn` | ✅ 通 |
| ⑤ 人机验证 | **Let's prove you're human** | 页面文案 "Press and hold the button."，`inputs=[]` | ❌ 卡住 |

## 第 ⑤ 段：按住按钮

```json
{
  "title": "Let's prove you're human",
  "inputs": [],
  "buttons": ["Back", "Help and feedback"],
  "body": "Press and hold the button."
}
```

注意 `inputs: []` 且按钮列表里**没有那个 hold 按钮** —— 说明它是 canvas 或 div 伪装的，
常规选择器抓不到。

**性质**：这是**行为型**挑战（检测按压时长、力度曲线、释放时机）。
按分工它不属于视觉型（没有图可识别），也不属于 PoW（不消耗算力），
而是看"你按得像不像人"。

## 因此 outlook 的边界很清楚

前四段全是确定性表单，farm 已全部走通。
最后一段是行为型人机验证 —— 这一关只能：
- 热交人工（`CAPTCHA_BLOCKED` + handoff，机制已就位）
- 或者做按压轨迹模拟（属于环境自洽范畴，不是本轮范围）

## 复跑命令

```bash
farm tunnel health                                  # 先确认隧道活着
farm run --targets outlook --count 1 --countries VN \
  --email-domain mcbql3.cc --tunnel-group vn-a02 \
  --plain-click --handoff --handoff-ttl 180
```

## 这轮靠什么把流程一段段挖出来的

关键是把「超时现场」直接塞进错误信息（`debugSnapshot` 扩展成输出
url/title/inputs/buttons/alerts/body 六个字段）。以前每次超时都要另写诊断脚本，
而诊断脚本又常被隧道抖动打断 —— 改成"一次失败就带回够用的证据"之后，
两轮就推进了 ③④ 两段。
