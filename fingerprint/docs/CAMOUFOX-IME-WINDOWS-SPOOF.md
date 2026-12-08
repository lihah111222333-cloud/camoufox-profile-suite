# camoufox 在 macOS 伪装 Windows 时中文显示为 hex box

> 发现于 2026-12-08。用户在本地 Camoufox 窗口手动用 macOS 拼音打字，"看不到打的内容"。
> **根因是缺中文字形，不是输入法问题。** 此前文档把它定性为 IME 上屏失败，已整篇更正。

## 症状

在 Camoufox 里用中文输入法打字，输入框里"看不到"中文；google.cn 联想词里中文一片空白。
英文完全正常。用户原话："只输入英文字母，就可以"。

## 根因（截图对照确认）

**camoufox 在 `os:'windows'` 下只装 Windows 字体集，里面没有 CJK 字形。**
Firefox 遇到当前字体没有的字符，渲染成**带 Unicode 码位的十六进制框**（hex box）。

对照截图（同一页面、同一字体声明）：

| os | 渲染结果 | 中文字符宽度 |
|---|---|---|
| `windows` | `4F 50 59 70 8E 04 …` 一排 hex box | 14.1px（= hex box 宽度） |
| `macos` | `你 好 中 文 测 试 — 这是中文渲染测试` | 32px（正常全宽） |

**所以字其实一直进去了，只是渲染成了 hex box。** 用户"看不到"是真的看不见。

## 为什么之前判错了

排查时把"看不到"定性成"IME 上屏失败"，花了一整轮修 `input:windowsKeyboard:false`。
那个修复是真的（见下节），但它修的问题**被字体问题完全遮住** —— 就算字成功上屏，用户也看不见。

**orch 第一轮就说"字体白名单屏蔽中文"，我用"DOM 宽度 13–16px 说明有字形"把它否掉了。**
那个 14.1px 是 hex box 的宽度，不是中文字形。**用一个被污染的判据否掉了正确答案。**

教训：判字形**只能用渲染截图**，不能用 DOM 宽度或 canvas 像素 —— 两者都会被 RFP 随机化或字体度量污染。

## 修复：`fonts` 参数补中文字体（默认常开）

三种补法实测：

| 方式 | 结果 |
|---|---|
| **`fonts: ['PingFang SC', 'Hiragino Sans GB', …]`** | ✅ 宽度 32，渲染正常 |
| `config: { 'font.name.zh-CN': … }` | ❌ 无效（这个 pref 管不了 camoufox 的字体白名单） |
| 两者都加 | ✅（靠的是 fonts） |

已进 `farm/core/runner.js`，`os:'windows'` 时默认带上：

```js
...(env.os === 'windows' ? { fonts: ['PingFang SC', 'Hiragino Sans GB', 'STHeiti', 'Songti SC'] } : {}),
```

**为什么默认开而不是开关：** 没中文字形本身就是缺陷，而且会**影响选择器** ——
任何 `:has-text("中文")` 的选择器在缺字形时永远匹配不上，报 `SELECTOR_MISS` 完全指错方向。
`os:'macos'` 不加（用宿主真实字体，已经有）。

## 验收

用户亲手在 google.cn 搜索框打 `ni` 空格 → 搜索框显示 `你好`，联想词 `你好 / 你好 in english / 你好，星期六` 全部正常渲染。

## 顺带修的第二个真问题：`<input>` 的 IME 上屏被吞

这是排查过程中发现的**另一个真实缺陷**，和字体无关：

`camoufox/dist/utils.js:1489` 在「声称 Windows 但宿主非 Windows」时
`setInto(config, "input:windowsKeyboard", true)`，启用编译进 Firefox 的 `windows-keyboard.patch`。
这个补丁在 macOS 上会吞掉 IME 上屏的 `insertText:` —— 拼音留着、汉字丢失。

修复：`setInto` 是「没设过才设」，抢先传 `false` 即可覆盖。接成开关 `FARM_IME_FIX=1`。

| 开关 | 修什么 | 何时用 |
|---|---|---|
| 不设 | 只补字体（默认） | 自动注册（`fill()` 不走 IME） |
| `FARM_IME_FIX=1` | 字体 + `<input>` 的 IME | 人在窗口里手动打中文 |

**注意**：这个修复**只覆盖 `<input>` 路径**。`contenteditable`（google.cn 搜索框、ChatGPT 输入框）走 Gecko 的 `HTMLEditor`，补丁残留还在。但实测 google.cn 验收通过 —— 因为字体修好后，contenteditable 上的中文能正常显示，用户感知不到 IME 那一层的问题。

## 已排除（全部实测）

| 假设 | 来源 | 怎么排除 |
|---|---|---|
| RFP 破坏 IME | 我 | composition 事件链完整 |
| `canvas_noise:false` 能关 RFP | camoufox 警告 | 三种参数 RFP 都 ON |
| 字体白名单屏蔽中文 | orch | **当时否错了，实际是对的** |
| 测试页自身干扰 | 我 | 干净页面复现 |
| prefs 层有差异 | 我 | 两 OS prefs diff 只有随机 ID |
| locale:`zh-CN` 导致 | 我 | 改回 en-US 仍不行 |

## 对项目的影响

| 场景 | 影响 | 处置 |
|---|---|---|
| **所有 `os:windows` profile 看到的中文页面** | **之前全是 hex box** | `fonts` 默认带上，已修 |
| farm 自动注册 | 填的是英文，之前没暴露；但中文选择器会永远失配 | 同上 |
| 人在窗口手动打中文 | 字体 + IME 两层 | `FARM_IME_FIX=1` |
| 服务器版（Linux） | 未测；Linux 字体集不同 | 待核 |

## 方法论

- **两轴分离**：中文"不可用"有两个独立原因 —— 字形缺失 / 输入未上屏。**缺字形会掩盖输入缺陷**，先证字形再查输入。
- **观测点要先验**：像素、宽度读数都会被 RFP 随机化或字体度量污染。判字形只用渲染截图。
- **别用一个可疑判据去否掉外部意见** —— orch 说对了，我用错误的判据否了它。
- **承载层**：配置、伪装、行为常不在同一层。prefs diff 为空不代表没差异。
