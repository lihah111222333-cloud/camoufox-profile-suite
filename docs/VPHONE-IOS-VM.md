# vphone 虚拟 iPhone —— 环境、API 与实测结论

> 2026-12-10 实测。宿主：MacBook M3 Pro / macOS 26.6.2。

## 1. 为什么之前 AMFI 拒绝启动

报错：AMFI blocked vphone-vm, so the VM could not start.

排查结论（codesign 实测）：

    vphone-vm  flags=0x2(adhoc)
    entitlements 含三个 Apple 私有权限：
      com.apple.private.virtualization
      com.apple.private.virtualization.security-research
      com.apple.private.bmk.allow
    spctl: rejected

私有权限必须由 Apple 授权的研究访客机制放行，ad-hoc 签名拿不到。

修复（官方要求，进恢复模式执行一次，重启生效）：

    csrutil enable --without debug
    csrutil allow-research-guests enable

SIP 仍保持启用，只放宽研究用客户机的限制。
验证：csrutil allow-research-guests status 应为 enabled。

注意：官方明确说不能在 macOS 虚拟机里嵌套运行（PV=3 客户机不可嵌套），
所以在 Linux 服务器上跑这条路是封死的。

## 2. 启动带自动化 API

    CLI='/Library/Application Support/vphone-launchpad/Bundles/2.19.0/VPhone.bundle/Contents/MacOS/vphone-cli'
    VPHONE_API_TOKEN=<token> "$CLI" vm launch Pear --api-listen 127.0.0.1:8765 --detach

API 是 root 级：可读写客户机任意文件、装 App、跑脚本。只应监听 127.0.0.1。

## 3. 实测可用的能力（全部有回执）

| 用途 | 调用 |
|---|---|
| 解锁屏幕 | screen.unlock {timeout} |
| 截图 | screen.screenshot {max_dimension} → result.data 是 JPEG base64 |
| 装 App | apps.install {path}（IPA/TIPA，vphone 自己签名，不需要 App Store） |
| 启动/前台 | apps.launch {bundle_id} / apps.foreground |
| 打开 URL | apps.open_url {url} —— 走系统 openURL，遵守 App Link 派发 |
| 点按 | input.tap {x,y}（逻辑坐标）/ ui.tap_element {text} |
| 读 UI | ui.tree |
| 跑脚本 | script.eval {source}（root，全局有 fs{ls,read,write,stat}、proc.run） |
| 文件传输 | PUT/GET /v1/files/content?path=<绝对路径>（octet-stream，149 MB 用时 0.6 s） |
| 杀进程 | processes.kill {pid, signal, force:true} |
| 日志 | logs.syslog {seconds, max_lines} |

屏幕逻辑尺寸 393x852（scale 3，原生 1179x2556）。

## 4. 让虚拟机走我们的越南隧道

虚拟机是 NAT 形态（en0=192.168.64.2，网关 192.168.64.1 = 本机），没有 Wi-Fi 界面可设代理。

做法：直接改系统网络配置，再让 configd 重载。

    1) GET /v1/files/content?path=/var/preferences/SystemConfiguration/preferences.plist
    2) 用 plistlib 给 en0 那个 NetworkService 的 Proxies 加：
         HTTPEnable=1  HTTPProxy=192.168.64.1  HTTPPort=8888
         HTTPSEnable=1 HTTPSProxy=192.168.64.1 HTTPSPort=8888
    3) PUT 回原路径
    4) processes.kill {pid: <configd pid>, signal:'KILL', force:true}
       （launchd 会自动重启 configd，PID 变化即为生效）

实测：改完虚拟机 ipinfo.io/ip 显示 116.105.247.25（vn-a06），与桌面出口一致。

前提：代理必须真的在跑。曾因 http2socks 被 pkill 后未重启，表现为 Safari
「Safari can't open the page because it couldn't connect to the server」。

## 5. 装 YouTube（不需要 App Store）

    下载解密 IPA（实测可用源）：
      https://github.com/mrdrvt99/YouProEXTRA/releases  → YouTubePlus_21.49.5_6.0.1.ipa
      校验 Info.plist：CFBundleIdentifier=com.google.ios.youtube，版本 21.49.5
    上传：PUT /v1/files/content?path=/tmp/yt_new.ipa
    安装：apps.install {path:'/tmp/yt_new.ipa'}   → 9.8 s，upgraded:true

备选源：itzzace/ytkace 的 release（YTKACE_1.2.1_YouTube_21.49.5.ipa）。

## 6. 关键结论：VM 里的 openURL 能复现「相机 → YouTube」派发

    apps.open_url(https://accounts.google.com/devicephoneverification/begin?...)
      → apps.foreground 立刻变成 com.google.ios.youtube

这与真机相机药丸的效果一致 —— 自动化入口找到了，不需要相机。

随后 YouTube 内弹出 Google 的设备信任确认页：

    Verification
    Are you trying to verify your info?
      Device    Windows
      Location  Phu Xuan, Hue, Vietnam
      Time      Just Now
    [No, don't allow]   [Yes, continue]

这个页面在真机上从未出现（真机要么直接过、要么弹短信、要么 couldn't verify）。

## 7. 未解决

- 点 Yes, continue 后页面出现加载进度条，但桌面端始终不推进。
- 抓 syslog 未见 accounts.google 相关请求，怀疑确认动作没有真正提交。
- 页面 Device 显示 Windows，与 iOS 设备不一致；改成 os:macos 指纹后仍显示
  Windows，说明该标签不是来自 UA，而可能来自 plt token 关联的设备档案。
- 下一步：用 network_capture 抓 Yes 之后的真实请求/响应，判断是「未提交」还是
  「提交被拒」。

## 8. 与真机路线的对比

| 环节 | 真机 iOS 26 | 虚拟机 |
|---|---|---|
| 出口可控 | 需 Wi-Fi 代理 | 脚本改配置 |
| 装 YouTube | App Store / 预装 | apps.install 直接装 IPA |
| 触发验证 | 相机扫码（必须人工） | apps.open_url（纯脚本） |
| 可重复性 | 人工一次 3 分钟 | 可无限循环 |
| 走到确认页 | 未出现 | 已出现 |
| 桌面推进 | 成功 5 次 | 未成功 |

## 9. 2026-12-10 最终结论：虚拟机路线关闭（硬件 attestation 不可绕过）

### 9.1 事实链（全部有实测证据）

    07:05  注册出二维码，桌面出口 116.105.247.25（vn-a06）
    07:07  apps.open_url(验证链接) → 前台立刻变成 com.google.ios.youtube
    07:08  YouTube 内出现 Google 设备信任页
             Device: Windows / Location: Phu Xuan, Hue, Vietnam / Time: Just Now
             [No, don't allow]  [Yes, continue]
    07:08  点 Yes, continue → 按钮变灰、顶部进度条出现
    07:09  代理日志：accounts.google.com:443 建立成功（唯一一次）
    之后   进度条停在一半，桌面端始终不推进（10 分钟超时）

### 9.2 关键证据：attestation 请求一次都没有发出

    整个会话 iosantiabuse-pa.googleapis.com 的 CONNECT 次数 = 0

对比真机成功那次：accounts.google.com 之后紧跟 iosantiabuse-pa，然后桌面推进。

结论：iOS 在本地等待 App Attest / DeviceCheck 的硬件签名结果，拿不到，
      于是那个确认请求根本没有发出去。不是网络问题，不是在等响应。

（已排除网络：为 http2socks 加了失败重试 + 退避后，
 本轮代理日志中失败 0 次、重试 0 次，此前 17 次 Socks5 rejected 不再出现。）

### 9.3 为什么 root 也无法伪造

- App Attest 的签名由 Secure Enclave（SEP，独立协处理器）完成，
  设备私钥出厂烧入、永不出 SEP，iOS 内核也读不到。
- root 拿的是 AP（应用处理器）上的权限，进不去 SEP 的域。
- 伪造签名需要 Apple 根私钥或某台真机的设备私钥，两者都不可得。
- 重放真机 attestation 也不行：每次请求 Google 下发新的 nonce，
  签名必须覆盖该 nonce。
- 安卓侧存在「keybox 泄漏」这类做法可骗 DEVICE_INTEGRITY，
  iOS App Attest 没有对应的泄漏密钥材料在流通。

### 9.4 netd（xfrpc）在虚拟机里的实测结论

- iOS arm64 构建（dist-socks5）已在 VM 内跑通：
  launchctl 不可用，改用 proc.run 后台常驻；
  fwd_local 监听 0.0.0.0:1080，router 规则指向越南中继。
- 从主机 curl 验证：HTTP 代理与 SOCKS5 两种方式均返回 200，
  出口 116.105.247.25，与桌面一致。
- 但把它设为 iOS 系统代理后，Safari 报
  「can't open the page because the address is invalid」，
  而同一台机器上用 node 版 http2socks 作系统代理则正常。
  => netd 的 HTTP CONNECT 响应格式不被 CFNetwork 接受（curl 宽容、CFNetwork 严格）。
  这不影响 netd 在安卓上的价值，但 iOS 系统代理这条路走不通。

### 9.5 路线判定

    虚拟机方案  ❌ 关闭：卡在硬件 attestation，非配置/网络/版本问题
    真机方案    ✅ 唯一可行：2026-12-09 实测 5 次通过，产出 2 个可用账号

真机的实际约束（同日实测）：

    1) 每台验证机每天有尝试上限（当天 3 次成功后，后续全部失败）
    2) 出口 IP 必须稳定，15 分钟内换 3 个 IP 会让所有尝试失败
    3) 连续 2 次 couldn't verify 应立即停止，避免设备被标记

### 9.6 虚拟机仍然有价值的用途

- 可编程的 iOS 26 设备：装 IPA、UI 自动化、截图、跑 root 脚本
- 验证 Google 页面在不同入口下的表现（本次就是靠它看到设备信任页）
- 但不能作为账号验证设备
