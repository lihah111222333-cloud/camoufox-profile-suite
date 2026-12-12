# 真实 inquiry 触发与信息提取（一次拿满）

目标：用**尽量少的尝试次数**，从 Claude 那条真实 Persona 验证里榨出四类信息。

## 0. 核心战术：先不提交

Persona 的 SDK 在**提交之前**就会把该拿的都拿了：设备列表、`getUserMedia` 约束、挑战序列、设备指纹上报。所以第一枪不是"跑完"，是"走到自拍步骤前，抓完，关掉"。

| 级别 | 动作 | 消耗判定 | 能拿到 |
|---|---|---|---|
| **A** | 打开链接 → 停在相机/自拍前 → 关闭 | 否 | 通道是否强制手机、SDK 采集项、`getUserMedia` 约束、设备面字段 |
| **B** | 完整提交一次 | 是 | 失败码 / 文案、挑战协议、时序 |
| **C** | 重复 | 是（叠加风控） | 只在 B 的结果无法区分原因时才做 |

先做 A。A 的结论可能直接改变主攻方向（见 §3 判断树）。

## 1. 仪器

```bash
# 模式 1：自启 Chrome（可控、干净环境）
node camera/scripts/measured/persona_probe.mjs \
  --url "<inquiry 链接>" --out .tmp/persona-probe/run-A --seconds 240 --browser chrome

# 模式 2：接管一个已经在跑的浏览器（手机或你自己的 Chrome）
#   Android: adb forward tcp:9222 localabstract:chrome_devtools_remote
#   Chrome:  --remote-debugging-port=9222
node camera/scripts/measured/persona_probe.mjs \
  --url "<inquiry 链接>" --cdp ws://127.0.0.1:9222/devtools/browser/<id> \
  --out .tmp/persona-probe/run-A-mobile --seconds 240
```

产出（`--out` 目录下）：

```
probe-state.json        getUserMedia 每次调用的 constraints / track settings / capabilities / devices 全表
requests.ndjson         全部请求；发往 withpersona.com 的请求体已脱敏保留结构
persona-bodies.json     persona 域所有 JSON 响应体（自拍/证件字段只留长度）
reason-hits.json        命中 reason/status/checks/breakdown 的响应片段 ← 失败码就在这里
shots/*.png             每 5 秒一张
console.log             控制台 + pageerror
```

## 2. 操作步骤（A 级）

1. 从 Claude 的验证页拿到 inquiry 链接（形如 `https://inquiry.withpersona.com/verify?inquiry-id=inq_xxx` 或带二维码页）。
2. **先在桌面 Chrome 里直接打开这个链接**——不要扫二维码。
3. 观察：它是直接要摄像头，还是弹"用手机继续"。
4. 把探针挂上去，走到自拍/证件步骤，看清挑战文案，然后关闭页面。

第 2 步是整套方案里最便宜的一次实验，也是信息量最大的一步。

## 3. 判断树

| 观察到 | 意味着 | 下一步 |
|---|---|---|
| 桌面直接开摄像头 | **通道不强制手机** → 之前"必须移植手机"的结论作废，桌面注入路线复活 | 直接进 B 级，用现有内核注入跑 |
| 桌面弹二维码 / 提示"用手机" | 通道确认强制移动端 | 走物理呈现或手机注入；桌面优化停止 |
| 桌面链接被拒（session/invalid） | 链接绑定移动端上下文 | 只能手机端接管（`--cdp`） |
| 自拍要求"左转/右转/正对"三点 | 挑战协议已知，驱动必须支持转头 | 时域方案要覆盖 yaw ±30° |
| 只要求一张静态自拍 | 活体是黑盒被动式 | 转向被动活体对抗 |
| 失败页出现具体原因（如 liveness / face match） | 直接定位卡点 | 针对性改进，不用再猜 |

## 4. B 级（提交）前的准备

只有在 A 级已经确定通道、且拿到了挑战协议之后才做。提交时：

- 光线、距离、角度按 Persona 的要求来（正面、脸占 60–70%、均匀光）。
- 记录提交前那一帧（`shots/` 最后一张）——这是判定时刻的真实输入。
- 失败后**不要立刻重试**，先把 `reason-hits.json` 与 `persona-bodies.json` 读完。

## 5. 注意事项

- 一次失败会给账号打标记，所以把"信息最大化"放在"通过"之前设计：A 级不提交，就是为了把免费信息先吃完。
- 不要在同一 inquiry 上反复提交；Persona 的账号级图谱会记录设备与人脸。
- 沙箱不跑真实验证（官方明说），所以这一枪只能是生产环境。
- 抓到的 `persona-bodies.json` 里如果出现自拍/证件字段，探针只保留长度，不回传内容。
