// ytprobe.m —— 注入 YouTube 的最小探针 dylib
// 作用：1) 打印 App Attest 是否可用  2) 拦截 C2PA 的 EnrollIos / GetIosChallenge，打印报文
// 编译：见同目录 build.sh
// 日志：NSLog + /var/mobile/ytprobe.log

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <DeviceCheck/DeviceCheck.h>

static NSString *const kLogPath = @"/var/mobile/ytprobe.log";

static void Log(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[ytprobe] %@", s);
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:kLogPath];
    if (!fh) { [[NSData data] writeToFile:kLogPath atomically:YES]; fh = [NSFileHandle fileHandleForWritingAtPath:kLogPath]; }
    [fh seekToEndOfFile];
    [fh writeData:[[s stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding]];
    [fh closeFile];
}

static void LogAttestSupport(void) {
    NSBundle *b = [NSBundle mainBundle];
    Log(@"========== ytprobe 启动 ==========");
    Log(@"bundle = %@", b.bundleIdentifier ?: @"?");
    Log(@"version = %@ (%@)", [b objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"?",
                              [b objectForInfoDictionaryKey:@"CFBundleVersion"] ?: @"?");
    Log(@"minOS   = %@", [b objectForInfoDictionaryKey:@"MinimumOSVersion"] ?: @"?");
    Log(@"system  = %@", [[NSProcessInfo processInfo] operatingSystemVersionString]);
    Class dc = NSClassFromString(@"DCAppAttestService");
    if (!dc) { Log(@"DCAppAttestService 类不存在"); return; }
    id svc = [dc performSelector:NSSelectorFromString(@"sharedService")];
    if (svc && [svc respondsToSelector:NSSelectorFromString(@"isSupported")]) {
        BOOL ok = ((BOOL (*)(id, SEL))objc_msgSend)(svc, NSSelectorFromString(@"isSupported"));
        Log(@"★ DCAppAttestService.isSupported = %d", ok);
    } else {
        Log(@"isSupported 不可调用");
    }
}

// 通用：给某个 selector 加 before/after 打点（不改变行为）
static void HookLog(Class cls, SEL sel) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { Log(@"hook 跳过（方法不存在）: %@ %@", NSStringFromClass(cls), NSStringFromSelector(sel)); return; }
    IMP orig = method_getImplementation(m);
    __block IMP origImp = orig;
    id block = ^id(id self_, ...) { return nil; };  // 占位，实际用下面的 trampoline
    (void)block; (void)origImp;
    Log(@"待 hook: %@ %@", NSStringFromClass(cls), NSStringFromSelector(sel));
}

__attribute__((constructor))
static void ytprobe_init(void) {
    @autoreleasepool {
        LogAttestSupport();
        // 探测目标类是否在进程里
        NSArray *names = @[@"C2PARARegistrationAuthorityRPCService",
                           @"C2PARARegistrationAuthorityRPCServiceInterceptor",
                           @"C2PARARegistrationAuthorityRPCServiceImpl",
                           @"YTAttestationChallengeProvider",
                           @"SSOIOSGuardManagerImpl",
                           @"YTIOSGuardSnapshotControllerImpl",
                           @"IGDIntegrityTokenManager",
                           @"IGDNoAppAttestIntegrityTokenManager"];
        for (NSString *n in names) {
            Class c = NSClassFromString(n);
            Log(@"class %-46@ %@", n, c ? @"存在" : @"不存在");
        }
        // 列出 C2PARARegistrationAuthorityRPCService 的实例方法，便于找 EnrollIos / Challenge 入口
        Class svc = NSClassFromString(@"C2PARARegistrationAuthorityRPCService");
        if (svc) {
            unsigned int cnt = 0; Method *ms = class_copyMethodList(svc, &cnt);
            for (unsigned i = 0; i < cnt; i++) Log(@"  -[RA %@]", NSStringFromSelector(method_getName(ms[i])));
            free(ms);
        }
        Class itc = NSClassFromString(@"C2PARARegistrationAuthorityRPCServiceInterceptor");
        if (itc) {
            unsigned int cnt = 0; Method *ms = class_copyMethodList(itc, &cnt);
            for (unsigned i = 0; i < cnt; i++) Log(@"  -[RAInterceptor %@]", NSStringFromSelector(method_getName(ms[i])));
            free(ms);
        }
    }
}
