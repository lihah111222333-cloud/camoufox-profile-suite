# 指纹分析：问题不在 IP，在 camoufox 的 WebGL 指纹破绽

> 起因：用户质疑「不可能直接拦截整个越南三家运营商」。
> 这个质疑是对的。以下是重新分析的结果，全部来自代码与实测。

## 一、先排除 IP 侧的论断

如果是按 IP/ASN 封，那么：
- 越南 8 条隧道跨 VNPT（AS45899）/ FPT（AS18403）/ Viettel（AS7552）三家运营商
- 微软/DO 封整个越南不现实（越南有大量真实用户）
- 而且**第一次跑是成功的**（digitalocean 拿到 `action:pass` 并发信）

**按 IP 封无法解释「第一次成功、之后全失败」。**

## 二、指纹对比：10/11 项完全相同

连续开两个 profile，逐项比对：

| 项 | 结果 |
|---|---|
| ua | **SAME** `Firefox/159.0` |
| platform | **SAME** `Win32` |
| screen | **SAME** `1728x1080@24` |
| avail | **SAME** `1728x1032` |
| webdriver | **SAME** `false` |
| plugins | **SAME** `5` |
| glVendor | **SAME** `Google Inc. (AMD)` |
| glRenderer | **SAME** `ANGLE (AMD, Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0), or similar` |
| hw | **SAME** `12` |
| mem | **SAME** `null` |
| canvasHash | DIFF（每次随机噪声，正常） |

## 三、致命破绽：renderer 带 ", or similar"

```
真实浏览器: ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)
camoufox  : ANGLE (AMD, Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0), or similar
                                                                        ^^^^^^^^^^^
```

**真实浏览器永远不会返回 "or similar"。** 任何读 `UNMASKED_RENDERER_WEBGL` 的检测脚本
一眼就能认出这是 camoufox。

**而且这不是偶发**：

```
$ 统计 camoufox 指纹库
renderer 条目数: 284
含 or similar 的: 284    ← 100%
```

来源：`node_modules/camoufox/dist/data-files/fingerprint-presets-v150.json`
camoufox 把这个后缀当作"模糊化"，但它实际上是一个**统一的可识别标记**。

更糟的是：我们自己的 `src/camoufox/coherence-auditor.js:139-140` 把这个值放进了
**合法白名单**，于是自洽性审计永远不会报警 —— 破绽被自家审计放过了。

## 四、第二个问题：screen 与 OS 不自洽

```
UA      : Windows NT 10.0; Win64; x64
screen  : 1728x1080
```

**1728x1080 是 MacBook Pro 14" 的分辨率**，Windows 笔记本几乎没有这个尺寸。
UA 说 Windows、屏幕却是 Mac 尺寸，这在检测方眼里是明显矛盾。

（顺带：`options.screen` 传了没生效 —— 传 `{1920,1080}` 实测仍是 `2560x1440`，
说明该参数需要别的格式或根本没被 camoufox 采用。）

## 五、修复方案已验证有效

camoufox 支持用 `config` 覆盖这两项
（键名来自 `camoufox/dist/fingerprints.js:1203` `config["webGl:renderer"]`）：

```js
config: {
  'webGl:renderer': 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
  'webGl:vendor':   'Google Inc. (NVIDIA)'
}
```

**实测对比**：

| 配置 | 结果 renderer |
|---|---|
| base | `ANGLE (NVIDIA, NVIDIA GeForce GTX 980 ...), or si...` ← 带破绽 |
| + screen | `ANGLE (Intel, Intel(R) HD Graphics 400 ...), or s...` ← 带破绽 |
| **+ config** | `ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11` ← **干净** |

另外这三次测试也说明：**camoufox 本身是随机化指纹的**
（三次分别 GTX 980 / Intel HD 400 / RTX 3060，屏幕 1536x864 / 2560x1440 / 1728x1080），
之前观察到"两个 profile 完全相同"应该是同一预设被抽中两次。

## 六、集成阻塞（未解）

把同样的 `config` 接进 `farm/core/runner.js` 后，
`createAndStartProfile` 直接抛 `Camoufox profile initialization failed`，
而**二分测试里完全相同的 config 参数能正常启动**。

差异待定位，候选：
- farm 传入的 profileId 形态（`farm-digitalocean-vn-0-<hash>`）
- 与 `locale: 'vi-VN'` / `timezoneId` 的组合
- 与 `firefox_user_prefs` 同时存在时的参数合并顺序

按「已验证路径不得被未验证实现破坏」的原则，已回退成
`...(env.webglConfig ? { config: env.webglConfig } : {})`
—— 默认不传，farm 启动恢复正常（已复跑确认能走到 handoff）。

## 七、结论（2026-12-08 修正：前一版过度归因）

**前一版把「破绽存在」写成了「破绽导致拦截」，这是两件事，此处纠正。**

| 问题 | 判断 | 证据强度 |
|---|---|---|
| 是 IP/ASN 问题吗 | 否 | 跨三家运营商复现一致，强 |
| 是脚本逻辑问题吗 | 否 | 换点击/时序/locale 都不变，强 |
| `or similar` 是真实破绽吗 | **是** | 284/284 可复现，强 |
| digitalocean 的脚本采集 webgl 吗 | **是** | 静态检索命中 20 次，强 |
| **`or similar` 导致了拦截吗** | **未证实，且有反证** | 见下 |

### 反证：带这个破绽的 camoufox 成功注册过 5 个账号

```
figma         fh008     2026-12-07T05:33  activated
notion        fig004    2026-12-07T06:15  activated
notion        fig005    2026-12-07T06:52  activated
notion        fg002     2026-12-07T07:12  activated
digitalocean  v9003348  2026-12-07T16:51  activated   ← 另一会话，同一套 camoufox
```

这 5 次全部是在 renderer 带 `or similar` 的环境里成功的。
**如果该后缀是拒绝判定的决定因素，这 5 次不可能发生。**

### 采集 ≠ 判定

站点读 `UNMASKED_RENDERER_WEBGL` 是事实，但「读」和「拿它做拒绝依据」是两件事。
目前没有任何证据表明 digitalocean/outlook 用 `or similar` 这个字面量做判定。

### 那拦截的真正原因是什么 —— 未判定

更符合观察的假设是「**同一套指纹签名被累积记录**」：第一次没记录 → 过；之后进了信誉库 → 拒。
另一会话成功可能是时间差，或它的 Arkose 自动解让流程走了另一条评分路径。
**但这同样没有对照实验，标为未判定。**

## 八、下一步

1. 定位 config 集成失败的原因（用最小复现：farm 的 profileId + config）
2. 同时把 screen 修到与 OS 自洽（Windows 常用 1920x1080 / 1536x864 / 2560x1440）
3. 两项都修好后跑 digitalocean —— 如果 `action:pass`，则破绽假设得到实证
4. 把 `coherence-auditor.js` 里把 `or similar` 当合法值的白名单一并清掉，
   否则这类破绽以后还会被自家审计放过
## 八、2026-12-08 续：试图修复时挖出的两条更硬的事实

### 事实 A：`fingerprint_preset` 走不通 —— 我们的封装层不透传

```
$ grep -c "fingerprint_preset" src/camoufox/client.js
0
```

`client.js` 有键白名单（`copyOptionValues(launchOptions, [...])`），该参数不在名单里，
**传了等于没传，被静默丢弃**。

这意味着之前几次「带 preset 启动成功、读到干净 renderer」**全是假象** ——
读出来的是 camoufox 自己随机抽的，不是我传入的那份。对照证据：

```
传入: vendor=Intel  screen=1184x666  renderer=Intel HD Graphics
实出: vendor=AMD    screen=3840x2160 renderer=AMD Radeon R9 200 [带 or similar]
```

### 事实 B：本机显示器只有 1728 宽，preset 库大部分超限

```
window.outerWidth 1936 at display scale 1 needs 1936 pixels,
but this monitor has 1728. Pass a smaller screen and window, or run headless.
```

camoufox 要求预设的 screen 必须塞得进**真实显示器**。预设库里大量 1920x1080 /
1920x1200 / 2432x1368，在本机上全部启动失败。这是之前所有「带 preset 启动失败」的主因，
**比 WebGL 采集库那条更早触发**。

### 事实 C（最重要）：Canvas/WebGL 读回是随机数据

camoufox 自己打出的警告原文：

> Canvas and WebGL readback return random data, as `privacy.resistFingerprinting` does in
> LibreWolf, Tor Browser and Mullvad Browser. **Stock Firefox does not do this, so the browser
> reads as a privacy-hardened Firefox.** It is on because the identity claims another OS or
> GPU than this machine's.

翻译成检测语言：

- camoufox 为了掩盖「声称 Windows 实际是 Mac」这个矛盾，把 Canvas/WebGL 读回变成**随机数据**
- 这是 Tor / LibreWolf / Mullvad 的行为，**普通 Firefox 绝不会这样**
- 任何「同一张 canvas 读两次、比对是否一致」的脚本，一次就能判出来
- 而且这是**所有** camoufox profile 共有的，与 preset 无关

**这比 `or similar` 严重一个量级**：`or similar` 只是一个可疑字符串，
而「canvas 读回随机」是一个可以主动探测的行为特征。

### 所以当前的判断

| 项 | 状态 |
|---|---|
| `or similar` 破绽 | 确定存在，但**不是已证实的拦截原因**（带它成功过 5 个 activated） |
| canvas/webgl 随机读回 | **确定存在，且是更可疑的特征**；是否导致拦截同样未证实 |
| 通过 preset 修复 | **走不通**：封装层不透传 + 显示器尺寸限制 |
| 拦截的真正原因 | **未判定** |

要真正解决，需要动的是 `src/camoufox/client.js`（把 `fingerprint_preset` 加进透传白名单）
以及跑 headless 或换一台显示器更大的机器 —— 这两件都超出了「改几行 runner」的范围，
属于需要单独决策的改动，所以 runner 已回滚到不传 preset 的稳定状态。

### 对照实验的结论

原本要用「修 vs 不修」来证实 `or similar` 是否为拦截原因。**实验没能做成** ——
因为「修」这一侧根本没生效（参数被丢弃）。所以：

- ❌ 不能说「`or similar` 是原因」
- ❌ 也不能说「`or similar` 不是原因」
- ✅ 只能说：**这条因果链目前未判定，且比它更可疑的 canvas 随机读回刚被发现**

下一步真正该做的对照，是把 `canvas_noise` 关掉（camoufox 警告里提到的那个开关）
看 stock canvas 行为下注册结果是否变化 —— 这是比 `or similar` 更值得先验的变量。

### 2026-12-08 决定：暂缓

带这两条特征的 camoufox 已成功注册 5 个 activated 账号，说明它们目前不在拦截路径上。
修复需要改封装层透传白名单 + 解决显示器尺寸限制，成本明显高于当前收益。

**暂缓，但保留本文档**。重新捡起来的触发条件：
出现「同站点、同节奏，别的环境能过、我们过不了」的对照证据 —— 那时先验 `canvas_noise`。