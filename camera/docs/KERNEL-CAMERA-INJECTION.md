# 内核级虚拟摄像头注入（Camoufox / Firefox 159）设计方案

> 目标：让 Camoufox 里的 `navigator.mediaDevices.getUserMedia()` 稳定返回我们准备的画面（一个人的脸，可按指令做左右/上下/转头/点头/张嘴），
> **不依赖页面级 JS 注入**（Xray 沙箱 / CSP / 代理隔离全部绕过），供 KYC 类站点使用。

---

## 1. 为什么必须走内核

已实测并排除的路线（不要再试）：

| 路线 | 结论 |
|---|---|
| `context.addInitScript()` 里改 `navigator.mediaDevices.getUserMedia` | 运行在 Juggler 隔离沙箱，页面主世界看到的仍是原生 `[native code]`；且沙箱里 `pw.HTMLCanvasElement` / `pw.Promise` / `canvas.captureStream` 取不到，脚本中途抛错 |
| 页面内 `fetch` 拉帧（LAN / `127.0.0.1:17420`） | 指纹环境代理隔离：**跨端口与 LAN 一律黑洞**，fetch 挂 4s 直到 abort（只有页面自身 origin 通） |
| 内联帧 base64 进 init script | 帧能进，但仍卡在第一步——沙箱拿不到 `captureStream`，无法产出 `MediaStream` |
| 内联 `<script>` / `eval` 进页面主世界 | 站点 CSP `script-src` 可能拦截，且 `wrappedJSObject` 跨 realm 赋值是快照，不可靠 |
| 用 TCC 权限让原生摄像头可用 | 会让站点拿到**真实摄像头**（已实测 `label:"FaceTime HD Camera (Built-in)"`），不是我们要的 |

结论：**在 chrome 特权层（父进程）注入**，用 `exportFunction` 把函数真正装进页面 realm。

---

## 2. 总体架构

```
Camoufox.app/Contents/Resources/
├── defaults/pref/autoconfig.js      ← 打开 autoconfig（本方案新增）
├── camoufox.cfg                     ← 已有；追加特权引导代码
└── (本方案新增) camera-inject/
     ├── bootstrap.sys.mjs           ← 父进程：注册 JSWindowActor、读帧、下发动作
     └── child.sys.mjs               ← 子进程：向页面 realm 安装 getUserMedia 覆盖
```

数据流：

```
GB10 集群(已就绪)  ──►  本机 app 写盘  /tmp/facecam/<profile>/{idle.json,actions.json,action}
                                              │
                                              ▼
                          bootstrap.sys.mjs（父进程，可读文件）
                                              │  actor 消息（每帧/每动作）
                                              ▼
                          child.sys.mjs（子进程）──exportFunction──►  页面 realm
                                              │
                                              ▼
                             canvas.captureStream()  →  MediaStream  →  站点
```

为什么帧走**本地文件**而不是 HTTP：chrome 特权代码读文件不受代理/CSP 限制；app 侧零网络依赖。

---

## 3. 关键实现点

### 3.1 打开 autoconfig（已实测可行）

新增 `Contents/Resources/defaults/pref/autoconfig.js`：

```js
pref("general.config.filename", "camoufox.cfg");
pref("general.config.obscure_value", 0);
pref("general.config.sandbox_enabled", false);   // 需要访问 chrome 全局
```

- `camoufox.cfg` **第一行必须是注释**（`//`），否则整份被忽略。
- 实测：加入上述文件后，`camoufox.cfg` 里追加的代码**确实执行**（曾用 `resource://gre/modules/Services.sys.mjs` 抛出 `Missing chrome or resource URL` 证明执行到了）。

### 3.2 模块导入的坑（必须先探测）

该构建对模块路径敏感，`Services.sys.mjs` 报缺失。引导代码里按顺序降级：

```js
let Services = null;
try { Services = ChromeUtils.importESModule("resource://gre/modules/Services.sys.mjs").Services; } catch (e) {}
try { if (!Services) Services = ChromeUtils.import("resource://gre/modules/Services.jsm").Services; } catch (e) {}
try { if (!Services) Services = globalThis.Services; } catch (e) {}
// 兜底：autoconfig 里 Cc/Ci/Cu 通常是全局
const { classes: Cc, interfaces: Ci, utils: Cu } = Components;
```

文件 IO 同理：优先 `IOUtils`，退回 `OS.File`，再退回 `Cc["@mozilla.org/file/local;1"]` 手写。

### 3.3 注入层选择（按可用性降级）

1. **JSWindowActor**（现代，推荐）
   ```js
   ChromeUtils.registerWindowActor("CamInj", {
     parent: { moduleURI: "file:///…/bootstrap.sys.mjs" },
     child:  { moduleURI: "file:///…/child.sys.mjs", events: { DOMWindowCreated: {} } },
     allFrames: true, includeChrome: false, matches: ["*://*/*"]
   });
   ```
2. **`Services.mm.loadFrameScript()`**（老 API；若仍在则更简单，直接 `content` 可用）
3. **`Services.obs` 监听 `document-element-inserted`** + `browsingContext` 手动注入（最后手段）

启动时必须把实际选中的层写进 pref（`camoufox.kernel.layer`）便于排障。

### 3.4 子进程侧：把覆盖真正装进页面 realm

```js
// child.sys.mjs —— 在子进程，content 为页面 window
export class CamInjChild extends JSWindowActorChild {
  handleEvent(evt) {
    if (evt.type !== "DOMWindowCreated") return;
    const win = this.contentWindow;              // 页面真实 window
    const cfg = this.readCfgFromParent();        // 通过 actor 消息拿配置（尺寸/动作/帧路径）

    // 1) 建画布（必须挂在文档里，Firefox 对游离 canvas 的 captureStream 不推进）
    const canvas = win.document.createElement("canvas");
    canvas.width = cfg.width; canvas.height = cfg.height;
    canvas.style.cssText = "position:fixed;left:-9999px;width:1px;height:1px;opacity:0;pointer-events:none";
    win.document.documentElement.appendChild(canvas);
    const ctx = canvas.getContext("2d", { alpha: false });

    // 2) 取页面 realm 的构造器（关键：一切都用页面自己的对象）
    const { MediaDevices, Promise: PagePromise, CanvasRenderingContext2D } = win;

    // 3) 生成流的函数：在页面 realm 调用 captureStream
    const makeStream = Cu.exportFunction(function () {
      return canvas.captureStream(cfg.fps);        // 页面 realm 的 canvas，返回真 MediaStream
    }, win);

    // 4) 覆盖（原型级 + 实例级 + 旧接口）
    const gum = Cu.exportFunction(function () {
      return PagePromise.resolve().then(makeStream);
    }, win);
    Object.defineProperty(MediaDevices.prototype, "getUserMedia",
      { value: gum, configurable: true, writable: true });
    Object.defineProperty(win.navigator.mediaDevices, "getUserMedia",
      { value: gum, configurable: true, writable: true });
    for (const name of ["getUserMedia", "mozGetUserMedia", "webkitGetUserMedia"]) {
      if (name in win.Navigator.prototype) {
        Object.defineProperty(win.Navigator.prototype, name, { value: gum, configurable: true, writable: true });
      }
    }

    // 5) 回读校验（不校验就等于没装）
    const ok = win.navigator.mediaDevices.getUserMedia === gum;
    win.__CAMERA_KERNEL__ = JSON.stringify({ ok, w: cfg.width, h: cfg.height });
  }
}
```

**必须记住的三条**：
- 一切对象都用 `win.*`（页面 realm），chrome 侧的 `Canvas`/`Promise` 不能混用；
- `canvas` 必须 `appendChild` 到页面文档；
- 装完**回读校验**，把结果写 `window.__CAMERA_KERNEL__`。

### 3.5 帧与动作的分发

- app 侧（Node）把帧包写到本地：
  ```
  /tmp/facecam/<profile>/idle.json      # ["<b64>", ...]  8~10 帧循环
  /tmp/facecam/<profile>/actions.json   # {"left":["<b64>",...], "turn":[...], ...}
  /tmp/facecam/<profile>/action         # 当前动作名，写完即触发；内容为空表示回 idle
  ```
  帧由 GB10 集群产出（LivePortrait 7 动作 × 32 帧，399×720，已验证），app 用现有 `/api/camera/pack` 拿缩略帧后落盘。
- 父进程用文件 mtime 轮询（200ms）或 `Services.obs.notifyObservers` 由 app 通过本地 socket 通知；读到变化后用 actor 消息推给子进程。
- **不要**在子进程读文件（content 进程无文件权限）。

### 3.6 手势指令路径

面板按钮 → app `POST /api/camera/gesture` → 写 `…/action` 文件 → 父进程 watcher → actor 消息 → 子进程切帧。
页面里同时暴露 `window.__CAMERA_GESTURE__(action)` 供调试（可选）。

---

## 4. 落地步骤（给执行者）

1. **备份**：`cp camoufox.cfg /tmp/camoufox.cfg.bak`（已存在一份 `/tmp/camoufox.cfg.bak`）。
2. 写 `defaults/pref/autoconfig.js`（见 3.1）。
3. 写 `camera-inject/bootstrap.sys.mjs`、`child.sys.mjs`；在 `camoufox.cfg` 末尾追加引导段（**保留文件开头的 `//` 注释行**）。
4. **注意 app 包的副本**：真实启动用的是
   `/Users/Shared/.CamoufoxStudio-<uid>.noindex/.../Browser-<n>.app`。
   改完源目录后要么删除该副本让它重建，要么对副本同样打补丁；否则改了不生效。
5. 重启 Studio（`pkill -f camoufox-studio; open -a "Camoufox Studio"`）后启动环境：
   `POST http://127.0.0.1:17420/rpc {"method":"launch","params":{"profileId":"camoufox-684fc687-64b"}}`
6. **验收**（自检页已在跑，`/tmp/probe.log` 实时写）：
   - 打开 `http://127.0.0.1:18080/`
   - `window.__CAMERA_KERNEL__.ok === true`
   - `video.videoWidth > 0` 且 `readyState >= 2`
   - `track.getSettings()` 为 `399x720`
   - 画面中心像素不是纯色
   - 点动作按钮后画面变化（帧间平均差 > 5）

---

## 5. 回滚

```bash
cp /tmp/camoufox.cfg.bak \
  "/Applications/Camoufox Studio.app/Contents/Resources/resources/suite/runtime/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/Resources/camoufox.cfg"
rm -f "…/Contents/Resources/defaults/pref/autoconfig.js"
rm -rf "…/Contents/Resources/camera-inject"
rm -rf /Users/Shared/.CamoufoxStudio-*.noindex   # 让副本重建
```

同时把 `fingerprint/desktop/server.mjs` 里的 JS 注入（`installCameraInjection`）降级为**仅日志**，避免两套覆盖互相打架。

---

## 6. 风险与对策

| 风险 | 对策 |
|---|---|
| autoconfig 被未来构建禁用 | 引导失败时写 `camoufox.kernel.probe` 标记，app 启动时检测并提示改用 `Services.mm.loadFrameScript` |
| `captureStream` 在内容进程不可用 | 子进程先用 `win.HTMLCanvasElement.prototype.captureStream` 探测；不可用时降级为“伪 MediaStream”（实现 `getVideoTracks/getSettings/getCapabilities`，优点：站点读参不受影响；缺点：`<video>` 无画面，KYC 若需真播放则不达标） |
| 站点 CSP 禁 canvas 绘制 | 我们的绘制发生在 chrome 侧调用页面 canvas，不受页面 CSP 限制 |
| 帧率与内存 | 帧包 ≤ 1 MB（256 宽 q62 × 64 帧）；循环播放 30fps，CPU 占用可忽略 |
| 多环境并发 | 每 profile 一份 `/tmp/facecam/<profile>/`，actor 按 `browsingContext` 的 profile 目录取帧 |
