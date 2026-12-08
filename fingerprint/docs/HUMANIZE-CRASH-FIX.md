# camoufox humanize 崩溃修复（macOS / camoufox 0.5.10-beta.2）

> 2026-12-08。症状：`humanize: true` 时任何 `locator.click()` / `locator.fill()` 必崩。

## 症状与堆栈

```
TypeError: (intermediate value) is not iterable
    at Actions.here        (node_modules/@jwriter20/myuri/dist/actions.js:192:37)
    at Actions.measure     (actions.js:265:22)
    at Actions.defaultIntoView (actions.js:380:26)
    at Actions.click       (actions.js:291:17)
    at reach               (camoufox/dist/_humanize_playwright.js:158:9)
```

历史影响：figma 注册的 `continueButton` 恒 disabled（`humanType` 内部的 click 被吞，
异常降级成直接写值，React 受控组件收不到 onChange）。此前一直靠 `humanize: false` 绕开。

## 根因

`myuri/dist/actions.js:192`：

```js
async here() {
    if (!this.cursor) {
        const [width, height] = await this.host.viewport();   // ← 解构
        ...
    }
}
```

`host.viewport` 来自 `camoufox/dist/_humanize_playwright.js:88`：

```js
viewport: () => page.evaluate(pageFunction(VIEWPORT)),
```

而 `pageFunction`（`driver_defaults.js:32`）是：

```js
export function pageFunction(source) {
    return Object.assign(() => undefined, { toString: () => source });
}
```

**这是给 Playwright 原生用的 hack** —— 它靠 `toString()` 序列化，把源码串发到页面执行。
但 **camoufox 自己的 `evaluate` 不用 toString 序列化**，它检查函数并**直接调用**：

```
⑤ evaluate(字符串): "Camoufox evaluation requires a serializable standalone function or arrow function"
```

于是那个 `() => undefined` 外壳被执行 → 返回 `undefined` → 解构失败 → `not iterable`。

实测对照：

| 调用 | 返回 |
|---|---|
| `page.evaluate(() => [innerWidth, innerHeight])` | `[1440, 815]` ✅ |
| `page.evaluate(pageFunction(VIEWPORT))` | `undefined` ❌ |
| `page.viewportSize()` | `null`（camoufox 用 `window` 参数，不走 viewport） |

## 修法

三处 `pageFunction` 包装全部换成真箭头函数：

| 位置 | 原 | 改 |
|---|---|---|
| `_humanize_playwright.js:88` viewport | `page.evaluate(pageFunction(VIEWPORT))` | `page.evaluate(() => [innerWidth, innerHeight])` |
| `_humanize_playwright.js:82` offset | `target.evaluate(pageFunction(FRAME_ORIGIN), ...)` | 内联真箭头函数（`e` 由 locator.evaluate 注入） |
| `_humanize_playwright.js:202` clickToFocus | `locator.evaluate(pageFunction(FILL_NEEDS_CLICK), ...)` | 内联真箭头函数 |

**补丁脚本：`farm/scripts/fix-humanize.mjs`**（幂等，已打则跳过；自动备份 `.orig`）。

```bash
node farm/scripts/fix-humanize.mjs
```

**注意：这是 node_modules 内的补丁，`npm install` 后需要重跑。**

## 验收

最小复现（`humanize: true`）：

```
① 浏览器已起 → 页面已加载
② click OK      ← 修前必崩
③ fill OK       ← 修前必崩
④ mouse OK
```

端到端：mexc 全流程在 `humanize: true` 下完整跑通
（reCAPTCHA 自动解 → 取码 → 单框填码 → 密码步），全程无异常。

## 仍然存在的问题（与本次修复无关）

`humanize: true` **不解决** Akamai Bot Manager 的 `_abck=~-1~` 判定：

```
_abck = 1BA25DE6...~-1~YAAQFDPqfaM9...   ← 仍被判 BOT
register_submit → 403 Access Denied
Reference #18.a5b671cb.1796731344.84aabdd4 (errors.edgesuite.net)
```

四条出口（a02/a04/a06/a08）复现同一 403。Akamai 的 sensor 脚本
（`www.mexc.com/akam/13/54070808`）有加载，但**没有观察到 sensor_data 上报**，
`_abck` 始终停在 `~-1~`。

另注：humanize 只包装 `locator` 操作，`page.mouse.*` 是未人类化的合成事件。
本次 reCAPTCHA 的坐标点击仍用 `mouse.*`（humanize 下 `locator.click` 在 reCAPTCHA
iframe 内会失败或点空）。
