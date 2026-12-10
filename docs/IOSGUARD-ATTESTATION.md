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
## 9. protobuf / 报文层还原（第二轮静态分析）

### 9.1 enrollIos 用的是 C2PARA 这套 RPC

    C2PARARegistrationAuthorityRPCService(+Impl/Dependencies/Interceptor)
    C2PARAEnrollIosRequest / C2PARAEnrollIosResponse
    C2PARAGetIosChallengeRequest / C2PARAGetChallengeResponse
    C2PARAGetIosFleetKeyRequest / C2PARAGetIosFleetKeyResponse
    C2PARAChallengeInfo
    C2PARACertificateGroup / C2PARACertificateProfile(+_Subject)

名字含义：这是 Registration Authority（RA）—— 证书签发/登记服务。
因此 enrollIos 不是「上报一个 token」，而是「登记设备公钥，换取设备证书/密钥」。

### 9.2 iosguard 是 C++ 实现，内部结构如下（符号原文）

    iosguard::ChallengeEnv               challenge 环境
    iosguard::JavaScriptExecutor         执行 JS
    iosguard::JSFunctionProxy            JS 与原生互调
    iosguard::KeychainBroker             Keychain 访问抽象
    iosguard::DefaultKeychainBroker      默认实现
    iosguard::KeychainAccessPrimitives   底层 Keychain 原语
    iosguard::AppAttestStorage           存 App Attest keyId
    iosguard::LocalIvGenerator           本地生成 IV（说明载荷加密）
    iosguard::SignatureVerifier          验签
    iosguard::MintingState               PoToken 铸造状态机
    iosguard::PoTokenEncoderWrapper      PoToken 编码
    iosguard::PendingAsyncCallbacksHandler / ErrorLogger / MemoryUsage

    po_token::ios::PoTokenEncoder / PlainPoTokenEncoder / RegularPoTokenEncoder

要点：LocalIvGenerator + KeychainAccessPrimitives 说明 iosguardData 是
用 Keychain 里的密钥加密、带本地 IV 的密文；SignatureVerifier 说明另有签名校验。
这解释了为什么必须先 enroll：服务端要先拿到能验这些载荷的公钥/证书。

### 9.3 可见字段名（从字段表里捞到的）

    iosguard_challenge
    device_challenge / device_challenge_setup / device_challenge_request
    atr_challenge
    app_attest_challenge_enabled      服务端开关：是否要求 App Attest 挑战
    key_id / nonce / public_key / signature / signature_algorithms / device_id

### 9.4 修正后的完整链路

    ① enrollIos (C2PARAEnrollIosRequest)
       登记 App Attest 公钥 + 设备信息 → 换回证书/密钥 (C2PARACertificateProfile)

    ② getIOSChallenge (C2PARAGetIosChallengeRequest → C2PARAChallengeInfo)
       取一次性 challenge

    ③ runAndSnapshotWithChallenge:setup:completion:
       跑 GPU 混合场景采集 + 设备信号
       → LocalIvGenerator 生成 IV → Keychain 密钥加密 → 签名 → 产出 iosguardData

    ④ 把 challenge + iosguardData + attestation 挂到 InnerTube 请求

    ⑤ 服务端用①登记的公钥验签 → 解出快照 → 结合风控评分决定要不要 SMS

### 9.5 对「在 YouTube 进程内自己调」的结论

    可行，且必须按 ①→②→③→④ 顺序，不能跳：
    · 没有 ① enroll，就拿不到能验签的公钥，③ 的载荷服务端解不开
    · 没有 ② challenge，③ 产出的快照没有新鲜度，会被拒
    · ③ 的加密密钥在 Keychain，由 iosguard::KeychainAccessPrimitives 管理
      在 YouTube 进程内调用天然具备访问权限
    · GPU 场景由本机 Metal 真实渲染，无法伪造

    所以只要在 YouTube 进程里按这套顺序触发，产出的就是
    「和真机完全一致」的完整性证明，不需要伪造任何字段。

### 9.6 服务端仍有最后一层

    app_attest_challenge_enabled 是服务端下发的开关，
    说明挑战是否要求、要求到哪一档由 Google 按账号/设备状态决定。
    这印证了实测：attestation 齐备时仍可能被要求补 SMS（配额/风控后置判定）。
## 10. 第三轮：gRPC 方法与运行时取字段号的办法

### 10.1 RA 服务是标准 gRPC，方法路径已确认

    google.internal.c2pa.registration.v0alpha.RegistrationAuthorityService.EnrollIos
    google.internal.c2pa.registration.v0alpha.RegistrationAuthorityService.GetIosChallenge

    请求消息：google.internal.c2pa.registration.v0alpha.EnrollIosRequest
    客户端桩：C2PARARegistrationAuthorityRPCService（Swift 实现，方法名 enrollIosRPC / getIosChallengeRPC）
    代理/拦截器：C2PARARegistrationAuthorityRPCServiceInterceptor

    另有 core.timestamping.v0alpha.TimestampingService（对应 /v0alpha/getTimestamp）。

### 10.2 字段号静态拿不到，运行时一条命令就能拿

    字段号不是明文字符串，而是编进 GPB descriptor 的变长整数，
    strings 抓不出来。但 YouTube 用的是 ObjC GPB，descriptor 可反射——
    在 YouTube 进程里执行下面这段，就能把字段名+字段号+类型全部打出来：

    ```objc
    static void DumpGPB(NSString *name) {
        Class cls = NSClassFromString(name);
        if (!cls) { NSLog(@"[dump] no class %@", name); return; }
        GPBDescriptor *d = [cls descriptor];
        NSLog(@"[dump] %@ fields=%lu", name, (unsigned long)d.fields.count);
        for (GPBFieldDescriptor *f in d.fields) {
            NSLog(@"[dump]   #%d %-28s type=%d optional=%d oneof=%@",
                  f.fieldNumber, f.name.UTF8String, (int)f.dataType,
                  (int)f.optional, f.containingOneof.name);
        }
    }

    // 注册/验证链路上要看的消息
    DumpGPB(@"C2PARAEnrollIosRequest");
    DumpGPB(@"C2PARAEnrollIosResponse");
    DumpGPB(@"C2PARAGetIosChallengeRequest");
    DumpGPB(@"C2PARAChallengeInfo");
    DumpGPB(@"C2PARACertificateProfile");
    DumpGPB(@"YTIAttestationChallengeRequest");
    DumpGPB(@"YTIAttestationChallengeResponse");
    DumpGPB(@"YTIAttestationResponseData");
    DumpGPB(@"YTIIosguardData");
    DumpGPB(@"YTIIosguardChallengeRequestData");
    ```

    这一步比继续静态挖更快也更准，而且顺带验证了这些类在当前版本里是否存在。

### 10.3 静态扫描到的候选字段名（binary 里确实存在，但归属需用 10.2 确认）

    os_version / system_version / device_model / bundle_id / public_key
    signature / signature_algorithms / attestation / challenge / snapshot
    payload / nonce(6 处) / key_id / cert / certificate_chain / device_id
    iosguard_challenge / device_challenge / device_challenge_setup
    device_challenge_request / atr_challenge / app_attest_challenge_enabled

### 10.4 建议的下一步（按可执行性排序）

    1. 先跑 10.2 的 dump —— 拿到字段号，且能立刻暴露版本差异
    2. hook C2PARARegistrationAuthorityRPCServiceInterceptor
       它拦的就是 EnrollIos / GetIosChallenge 两条 RPC，
       在这里打出请求体 hex 与响应 hex，比 MITM 更稳（不受 pinning 影响）
    3. 有了请求/响应样本，再回头核对字段号，就能自己拼报文

### 10.5 一个仍然存在的现实约束

    EnrollIos 期望的是「首次登记」，同一设备重复登记的行为未验证；
    若要反复用于注册流程，需要先确认服务端对重复 enroll 的响应（覆盖还是报错）。
    这个只能靠实跑得出，静态看不出来。
## 11. 第四轮：IOSGuard 场景是否逐次随机（决定能否复用）

### 11.1 场景是由「描述符」驱动的，不是写死的

    -[<IGDManager> getSceneClassFromSceneDescriptor:]
    -[<IGDManager> processSceneDescriptor:]
    iosguard.device.IOSGuassoSceneDescriptor          固定场景描述符
    iosguard.device.IOSGuassoVariableSceneDescriptor  可变场景描述符  ← ★ 关键

    场景类：IGDBlending3DCubeScene / IGDBlendingTrianglesScene /
            IGDColorBlendingScene / IGDFragmentShaderScene(Hard) /
            IGDVariableTrianglesScene

### 11.2 描述符里的字段（实锤从 strings 捞到）

    sceneName / setup / params / shaders / shader
    vertexCount / iterationCount / frameCount / sampleCount
    blendMode / pixelFormat / renderTarget

    也就是说：**用哪些着色器、画多少顶点、叠多少帧、多少个采样点、
    混合模式与像素格式，全部由描述符给**，不是客户端写死的常量。

### 11.3 有没有随机种子？—— 没有找到

    二进制里 seed 只出现 3 次，上下文全与 IOSGuard 无关：
      517141 附近：seeAiActivity / seeAll / seedExternalVideoId / seedRectNormalized（信息流）
      724567 附近：TextToImageParams / TextToSoundtrackParams（生成式）
      1058133 附近：_tempsByHct / _inputRelativeTemperature（主题配色）

    IOSGuard 路径上没有 seed/salt 这类每次变化的输入。

### 11.4 所以结论是：**确定性 + 服务端指定场景**

    ① 同一台设备 + 同一份描述符 → 渲染输出稳定（像素级可复现，只有
       热漂移/浮点误差级别的抖动）。GPU 指纹本质是「这台机器的签名」。

    ② 但 IOSGuasso**Variable**SceneDescriptor 的存在说明场景参数由
       服务端随 challenge 下发 —— 这正是防重放的设计：
       · 服务端说「这次用 3 号着色器画 5000 个三角形叠 8 帧」
       · 设备照做并回传像素/摘要
       · 服务端拿「该 GPU 机型应有的输出」比对
       → 预先录一份快照重放没用，因为描述符每次可能不同

    ③ 跨设备复用更不可能：不同 GPU 的混合结果不一致。

### 11.5 对方案的实际影响

    · 想「录一次快照反复用」：不可行（描述符由服务端给）
    · 想「把快照搬到另一台设备」：不可行（GPU 输出不同）
    · 想「在 YouTube 进程内真实触发」：可行，而且这是唯一可行解 ——
      因为所有输入（描述符、challenge）与执行环境（Metal、SEP、Keychain）
      都在那个进程里齐备

### 11.6 顺带确认的一处细节

    JS 桥有白/黑名单：webviewIosGuardJSBridgeAllowlistedURLPatterns /
    DenylistedURLPatterns —— 说明 IOSGuard 的 JS 只在受限 URL 上运行，
    注入时要注意别打断这套白名单机制，否则场景跑不完就是 null 快照。
