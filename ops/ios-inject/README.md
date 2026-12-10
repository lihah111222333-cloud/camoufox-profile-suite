# iOS 注入探针（ytprobe）

在 YouTube 进程内确认「设备证明链路是否可用」，并把 C2PA 的 EnrollIos / GetIosChallenge
入口枚举出来。**只读探测，不改业务行为。**

## 产物

    ytprobe.m      源码
    build.sh       编译脚本（xcrun --sdk iphoneos, arm64, min iOS 14.0）
    ytprobe.dylib  已编译产物（arm64，68 KB，Mach-O dynamically linked shared library）

## 它打印什么

    · bundle id / CFBundleShortVersionString / MinimumOSVersion / 系统版本
    · DCAppAttestService.isSupported          ← 决定这台机能不能走完整链路
    · C2PARA* / YTAttestationChallengeProvider / SSOIOSGuardManagerImpl /
      IGDIntegrityTokenManager / IGDNoAppAttestIntegrityTokenManager 类是否存在
    · C2PARARegistrationAuthorityRPCService 与 Interceptor 的全部实例方法名

日志同时写 NSLog 与 /var/mobile/ytprobe.log。

## 前置：必须已越狱

判定方法（重要，别被 nc 骗）：

    pymobiledevice3 usbmux forward 2222 22 --udid <UDID>
    ssh -p 2222 root@127.0.0.1

    能进        → 已越狱（设备上有 sshd）
    Connection closed 且读不到 banner → 设备上没有 sshd，未越狱
    nc -z 通过  → 只说明本机转发器在监听，不能证明设备有 sshd

## 两条注入路线与关键取舍

    A 路线：不改主二进制签名（TrollFools / ElleKit 挂 dylib）
            → Team ID 不变 → App Attest 仍有效 → 可以验证免短信

    B 路线：insert_dylib + ldid 重签
            → Team ID 变了 → App Attest 必失败 → 只能验证 dylib 逻辑

    结论：要验证免短信，只能走 A 路线。

## 看结果

    tail -f /var/mobile/ytprobe.log
    pymobiledevice3 syslog live --udid <UDID> | grep ytprobe

判读：

    isSupported = 1  → 具备完整链路，可以继续做免短信验证
    isSupported = 0  → 只会走 IGDNoAppAttestIntegrityTokenManager 降级分支，必然要 SMS

## 当前设备实测现状

    iPhone10,3 = iPhone X（A11 / t8015）/ iOS 16.7.2 / YouTube 21.33.6
    YouTube MinimumOSVersion = 16.0（版本维度合格）
    无 Cydia / Sileo / Zebra / TrollStore，SSH 无 banner → **未越狱，当前无法注入**
