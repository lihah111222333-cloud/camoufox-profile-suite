# YouTube iOS 的设备完整性链路（IOSGuard + App Attest）静态还原

> 2026-12-10。对象：解密后 YouTube 21.49.5 二进制（/tmp/yt_new.ipa，主二进制 231 MB）。
> 方法：strings + ObjC 元数据枚举。静态分析，未做动态抓包。

## 1. 结论先说

这段逻辑不在 JS 里，是原生 ObjC + Apple App Attest（Secure Enclave 签名）。

    YouTube 取 challenge → 在 SEP 里用设备私钥签名 → 打包成 protobuf（含 iosguardData）→ 挂在 InnerTube 请求上发给 Google

所以抓 JS 看算法抓不到东西。但在 YouTube 进程内调用是可行方向——
App Attest 的 rpIdHash 取的是「发起进程的 App 身份」，在 YouTube 进程里调，身份天然就是 Google 的 App ID。

## 2. 端点（唯一相关域名 iosantiabuse-pa.googleapis.com）

    /v0alpha/enrollIos          首次登记：上传 App Attest attestation
    /v0alpha/getIOSChallenge    取 challenge（新鲜随机数，一次性）
    /v0alpha/getTimestamp       取服务器时间（防重放/时钟校验）

## 3. 调用链（按执行顺序）

### 3.1 取 challenge 与执行

    -[SSOIOSGuardManagerImpl generateChallengeRequestWithCompletion:]        构造 getIOSChallenge 请求
    -[YTAttestationChallengeProvider fetchAttestationChallenge]             拉取挑战
    -[YTAttestationChallengeProvider executeChallengeForEngagementType:extraContentBindings:enforceValidChallenge:withCompletion:onQueue:]  外层入口
    -[YTAttestationChallengeProvider executeChallenge:withEngagementType:extraContentBindings:withIosguardData:withAccountID:withCompletion:onQueue:]   ★主执行体
    -[YTAttestationChallengeProvider refreshAttestationWithFailedAttempts:refreshCompletion:]   失败重试（有 attempts 计数，说明服务端会拒）
    -[YTAttestationChallengeProvider invalidateAndRestartRefreshWithCompletion:]                作废重来

### 3.2 快照（iosguardData 的产出）

    -[SSOIOSGuardManagerImpl runAndSnapshotWithChallenge:setup:completion:]     ★运行快照
    -[ASMIOSGuardBridgeImpl handleGetSingleSnapshotForKeyWithMessageBody:]       JS 侧按 key 取单条快照
    -[YTIOSGuardSnapshotControllerImpl handleAttestationChallengeResponse:error:videoID:identityID:completionHandler:]  ★处理挑战响应
    -[YTIOSGuardSnapshotControllerImpl reuseStoredIOSGuardChallengeForVideoID:completionHandler:]  复用已存 challenge

### 3.3 挂到业务请求

    -[YTBrowseServiceImpl internalMakeInnerTubeRequestWithAttestation:refresh:retryEnabled:timeoutInterval:innerTubeResponseBlock:errorBlock:attestationResponseData:]
    -[YTUploadCreateVideoService internalMakeCreateVideoRequest:attestationResponseData:clientScreenNonce:callbackQueue:completion:]
    -[YTGenericAttestationControllerImpl executeChallenge:withIosguardData:clickTrackingParams:entityTrackingInfo:]
    -[YTGenericAttestationControllerImpl executeModacAttestationWithChallenge:clickTrackingParams:entityTrackingInfo:]   MODAC 另一套完整性 token
    -[YTGenericAttestationControllerImpl logUnexecutedChallenge:clickTrackingParams:entityTrackingInfo:]   未执行也要上报（服务端核对该做没做）

## 4. iosguardData 采了什么（IGD 类族）

### 4.1 App Attest 层

    IGDAppAttest / IGDAppAttestChallenge
    IGDIntegrityTokenManager / Factory / Protocol
    IGDNoAppAttestIntegrityTokenManager   ← App Attest 不可用时的降级实现

降级类的存在说明 Google 自己就有「拿不到 App Attest」的分支，
这也解释了 vphone 里 DCDevice.isSupported()=false 时流程仍能往下走，但结果必然要补 SMS。

### 4.2 GPU 渲染指纹（最不可伪造的部分）

    IGDRenderer / IGDScene / IGDJavaScriptEnv / IGDNativeEnvProtocol
    IGDBlending3DCubeScene / IGDBlendingTrianglesScene / IGDColorBlendingScene / IGDVariableTrianglesScene

    场景参数/着色器变体：
    IGDIRC IGDITAC IGDITAL IGDITTL IGDRIC IGDKRC IGDKWC IGDML IGDMRC
    IGDSL IGDSMI IGDVMI IGDVMIL IGDVMILC IGDVMILMI IGDGCRC IGDGCRL

含义：IOSGuard 用 Metal 真渲染几组混合场景，把像素输出当 GPU 指纹。这是硬件差异，不是软件字段。

### 4.3 其它 token

    IGDPOTokenMinter（POToken）/ IGDComplianceDataProvider / IGDContainer / IGDWrappedClass / IGDUtils / IGDStreamzLogger

## 5. 报文类型

    YTIAttestationChallengeResponse / YTIAttestationResponseData
    YTIInnerTubeContext / YTIInnerTubeTokenJar / YTInnerTubeRequest
    可见字段：Attestation / AttestationResponseData / Challenge / IosguardData / assertion / attestation

## 6. 在 YouTube 进程内调用：可行性与前置

### 6.1 为什么可行

- rpIdHash = SHA256("<TeamID>.<BundleID>")，由发起进程的 App 身份决定；在 YouTube 进程里调用，校验天然对得上。
- 越狱设备用动态注入（DYLD_INSERT_LIBRARIES）加载 dylib，不改变主二进制代码签名，
  App Store 原版 YouTube 的 Team ID 与 appattest-environment entitlement 保持原样 → Apple 仍会签。

### 6.2 必须满足的前置

    ① App Store 原版（或保留 Google 签名的）YouTube；自己重签的包 Team ID 变了，App Attest 第一步就失败
    ② 设备要有可用 SEP（真机可以；vphone 的 DCDevice.isSupported()=false，不行）
    ③ 服务端一次性新鲜 challenge，不能重放
    ④ iosguardData 那批 GPU 场景必须本机真实渲染产出，自己编数值会有细微不符

### 6.3 建议的注入顺序

    1. 只读拦截：hook executeChallenge:... 打出入参（challenge / iosguardData / accountID），确认报文结构
    2. hook fetchAttestationChallenge，观察 challenge 来源与重取时机
    3. 主动触发：
         [SSOIOSGuardManagerImpl generateChallengeRequestWithCompletion:] → challenge
         [SSOIOSGuardManagerImpl runAndSnapshotWithChallenge:setup:completion:] → iosguardData
         [YTAttestationChallengeProvider executeChallenge:withEngagementType:extraContentBindings:withIosguardData:withAccountID:withCompletion:onQueue:] → attestation
    4. 最后再考虑把结果接进注册流程

## 7. 仍不确定

- /v0alpha/enrollIos 与 getIOSChallenge 的报文 schema（需动态抓包或 protobuf 反解）
- 服务端在「attestation 有效」之外还看什么——实测显示成功轮与失败轮都调用了 iosantiabuse，必要非充分
- GPU 场景输出是否逐次含随机化（若含，跨设备复用不可能）

## 8. 与实测对齐

    10:27 免短信  iosantiabuse 有调用
    10:38 免短信  同上
    11:17 要短信  同上（真 App，attestation 有发出）

    => attestation 不是唯一变量，配额/风控在它之后还要判一次
