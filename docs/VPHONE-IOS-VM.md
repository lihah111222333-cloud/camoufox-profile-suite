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
