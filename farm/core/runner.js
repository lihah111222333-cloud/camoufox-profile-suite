/**
 * farm/core/runner.js
 * 批量注册编排：队列 + 并发 + 节流 + 环境绑定 + 落库 + resume
 *
 * 依赖注入点（全部可选，缺省时降级）：
 *   sms     { acquire({target,country}), waitCode({lease,timeoutMs}), release(lease) }
 *   mailbox { readCode({address,timeoutMs}) }
 *   captcha { solve({page,kind}) }
 */

import path from 'node:path';
import { appendFileSync, mkdirSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { Ledger } from './ledger.js';
import { openAccountProfile } from './account-profile.mjs';
import { FlowRunner, FarmError, FAILURE, classifyError } from './flow.js';
import { resolveTarget, listTargets, SELECTORS } from './registry.js';
import { buildEnvSlice, parseCountryList } from './env-matrix.js';
import { generateIdentity } from './identity.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** 规划阶段：只算不跑，用于 dry-run 与容量评估 */
export function buildPlan({ targets, count = 1, countries = ['US'] }) {
    const codes = parseCountryList(countries);
    const plan = [];
    let seq = 0;
    for (const id of targets) {
        const target = resolveTarget(id);
        for (let i = 0; i < count; i += 1) {
            const country = codes[seq % codes.length];
            plan.push({
                seq: seq++,
                targetId: target.id,
                sku: target.sku,
                tier: target.tier,
                country,
                phoneStage: target.phoneStage,
                captcha: target.captcha,
                signupUrl: target.signupUrl,
                steps: target.flow.length
            });
        }
    }
    return plan;
}

/** 校验 flow 里的选择器键是否都有定义 */
export function validateTargets(targetIds) {
    const problems = [];
    for (const id of targetIds) {
        const t = resolveTarget(id);
        for (const [i, step] of t.flow.entries()) {
            const keys = [];
            if (step.to) keys.push(...(Array.isArray(step.to) ? step.to : [step.to]));
            if (step.codeTo) keys.push(step.codeTo);
            for (const k of keys) {
                const custom = (t.selectors || {})[k];
                if (!custom && !SELECTORS[k]) problems.push(`${t.id} step#${i} 未定义选择器键: ${k}`);
            }
        }
    }
    return problems;
}

function pickProxy(proxyPool, index) {
    if (!Array.isArray(proxyPool) || proxyPool.length === 0) return null;
    return proxyPool[index % proxyPool.length];
}

/**
 * 执行一个 job
 */
async function runJob({ job, options, ledger, log }) {
    const target = resolveTarget(job.targetId);
    // profileId 有两个语义，2026-12-09 拆开：
    //  - runLabel：本次运行的日志/账本标签，一次一随机，永远不重复；
    //  - profileId：浏览器指纹目录。默认 = runLabel（一次一指纹）；
    //    当目标声明 identityBound（目前只有 google）时改由「身份根」推导，
    //    这样一个身份树下的所有账号共用同一台设备，且后续复用能带上登录态。
    const runLabel = `farm-${target.id}-${job.country.toLowerCase()}-${job.seq}-${randomUUID().slice(0, 8)}`;
    const identityBound = Boolean(target.identityBound);
    // profileId 保持"本次运行的逻辑标签"语义（日志前缀、账本、handoff 定位都用它），
    // 浏览器指纹目录另用 browserProfileId：identityBound 时由身份根推导，否则与 profileId 相同。
    const profileId = runLabel;
    let browserProfileId = runLabel;
    let boundIdentityId = job.identityId || options.identityId || null;
    const env = buildEnvSlice({
        country: job.country,
        profileId,
        index: job.seq,
        // 优先级：命令行 --locale > target.forceLocale > 国家矩阵默认。
        // forceLocale 用于「UI 语言必须固定」的站：locale 会同时改 Accept-Language 和 navigator.language，
        // 站点据此渲染不同语言的界面，而选择器是按某一种语言写的。
        // perplexity 实测：--countries VN 给 locale=vi-VN，整站渲染成越南语（Sign In → "Đăng nhập"），
        // 英文选择器 100% SELECTOR_MISS，而它其实有英文版。
        locale: options.locale || target.forceLocale || null,
        timezone: options.timezone || null
    });
    const identity = generateIdentity({ country: job.country, seed: runLabel });
    // 目标自带邮箱域时优先（google → gmail.com）；否则用全局 --email-domain。
    identity.email = `${identity.localpart}@${target.emailDomain || options.emailDomain}`;

    // 邮箱池优先：有池就租一个真 catch-all 地址，池空/未注入则退回随机地址（不阻断本单）。
    // 例外：emailMode === 'self' 的目标（google/outlook 等）账号本身就是邮箱，
    // 从池里租地址会把账本记成 fn008@mcbql3.cc，而真实账号是 fn008@gmail.com，必须跳过。
    let mailboxLease = null;
    if (target.emailMode !== 'self' && options.mailbox?.acquire) {
        try {
            mailboxLease = options.mailbox.acquire({ target: target.id });
            identity.email = mailboxLease.address;
            identity.localpart = mailboxLease.address.split('@')[0];
            log?.(`[${profileId}] 邮箱池租借 ${mailboxLease.address}`);
        } catch (e) {
            log?.(`[${profileId}] 邮箱池无可用地址（${e?.code || e?.message}），退回随机地址 ${identity.email}`);
        }
    }

    // runner 要在 catch 里用（记录失败落点），所以声明必须在 try 之外
    let runner = null;
    const record = {
        profileId, targetId: target.id, sku: target.sku, country: job.country,
        email: identity.email, status: 'pending', failureCode: null, step: null, ms: 0
    };
    const started = Date.now();
    let manager = null;

    try {
        const { createAndStartProfile } = await import('../../fingerprint/src/camoufox/profile.js');
        log?.(`[${profileId}] 启动 Camoufox 环境 (${job.country})`);
        // Firefox 不认 socks5h：远端 DNS 要靠 prefs 打开，否则 figma.com 在本地解析失败，
        // 表现是 goto 60s 超时（不是站点拒绝、也不是隧道不可用）。
        const rawProxy = pickProxy(options.proxyPool, job.seq);
        const proxy = rawProxy ? String(rawProxy).replace(/^socks5h:\/\//i, 'socks5://') : null;
        if (proxy) log?.(`[${profileId}] 出口: ${String(proxy).replace(/:[^:@/]+@/, ':***@')}`);

        // WebGL/Canvas 指纹：当前不改，原因见 docs/FINGERPRINT-ANALYSIS.md 第八节。
        //
        // 两条实测结论（2026-12-08）：
        //  ① fingerprint_preset 走不通：src/camoufox/client.js 里这个键出现 0 次，
        //     它有键白名单（copyOptionValues），该参数被静默丢弃 —— 传了等于没传。
        //  ② 本机显示器只有 1728 宽，camoufox 要求预设 screen 必须塞得进真实显示器，
        //     预设库里大量 1920x1080/1920x1200/2432x1368 全部超限，启动直接失败。
        // 之前几次「带 preset 启动成功」的读数，实际是 camoufox 自己随机抽的，不是传入值。
        //
        // 所以这里保持原样启动，不传 preset，避免把 farm 整体启动打挂。
        // 显示器宽度约束（2026-12-08 实测）：camoufox 要求预设 screen 必须塞得进真实显示器，
        // 本机内置屏逻辑宽度只有 1728，而预设库大量是 1920x1080 —— 抽中就启动失败：
        //   "window.outerWidth 1920 at display scale 1 needs 1920 pixels, but this monitor has 1728"
        // 它是**随机抽**的，所以表现为时好时坏（do11/12/13 成功、do14 失败），不是代码回归。
        // FARM_SCREEN=宽x高 显式钉住一个放得下的 screen，把这条随机性去掉。
        // 注意：真正能压住这条检查的是 window，不是 screen。
        // camoufox 的 launchOptions 拿 config["window.outerWidth"]*scale 跟真实显示器比，
        // 而 screen 参数实测**不生效**（传 1600x1000，实测 screen.width 仍是随机 2560/1504/1440，
        // 因为预设的 screen 会写进 prefs 覆盖它）。window 则能把它钉死。
        const windowOpt = (() => {
            const m = /^(\d{3,4})\s*[x×*]\s*(\d{3,4})$/i.exec(String(process.env.FARM_WINDOW || '').trim());
            return m ? [Number(m[1]), Number(m[2])] : null;
        })();
        // FARM_IME_FIX=1：关掉 camoufox 的 windows-keyboard.patch。
        //
        // 根因（2026-12-08 单变量对照确认）：camoufox 在「声称 Windows 但宿主是 Mac」时，
        // 会启用编译进 Firefox 的 windows-keyboard.patch（utils.js:1489
        // setInto(config, "input:windowsKeyboard", true)），把键盘/文本绑定换成 Windows 的。
        // 这个替换在 macOS 上会吞掉 IME 上屏的 insertText: —— 表现为中文打不进去、英文正常。
        // setInto 是「没设过才设」，所以抢先传 false 即可覆盖，不用改 camoufox、UA 仍是 Windows。
        //
        // 默认不开：自动注册走 Playwright fill() 不经 IME，不受影响；
        // 而关掉 patch 会让 AltGr keyCode / 快捷键表变回 Mac 的，对指纹自洽有轻微影响。
        // 只有「人在窗口里手动打中文」的场景才需要（如 farm run --handoff 后人工接管）。
        const imeFixRaw = String(process.env.FARM_IME_FIX || '').trim();
        const imeFix = /^(1|true|yes)$/i.test(imeFixRaw);

        // identityBound 的目标（目前只有 google）走身份根：指纹目录由 identityId 推导，
        // 并在启动前做出口探活；其他目标保持「一次一指纹」的旧行为。
        let startProfile = null;
        if (identityBound) {
            const store = await import('./identity-store.mjs');
            if (!boundIdentityId) {
                // 没指定就用已有的：同 target+email 有历史 → 复用；否则新建一个身份根
                const existing = store.findIdentityByAccount(target.id, identity.email);
                boundIdentityId = existing ? existing.identityId : store.createIdentity({
                    exit: process.env.FARM_EXIT_GROUP || null,
                    note: `${target.id} 自动建号 ${identity.email}`,
                    log: (m) => log?.('[' + profileId + '] ' + m),
                }).identityId;
            }
            const opened = await openAccountProfile({
                identityId: boundIdentityId,
                proxy,
                log: (m) => log?.('[' + profileId + '] ' + m),
                options: {
                    os: env.os, geoip: false, locale: env.locale, timezoneId: env.timezone,
                    humanize: false, firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
                    fonts: ['PingFang SC', 'Noto Sans CJK SC'],
                    // 必须把 window 一起传下去：不传时 camoufox 会随机抽 1920 预设，
                    // 而本机逻辑宽度只有 1728，抽中就报
                    // "window.outerWidth 1936 ... but this monitor has 1728" 直接起不来。
                    ...(windowOpt ? { window: windowOpt } : {}),
                },
            });
            manager = opened.session;
            browserProfileId = opened.profileId;
            startProfile = opened;
        } else {
        manager = await createAndStartProfile(profileId, proxy, {
            os: env.os,
            geoip: false,
            locale: env.locale,
            timezoneId: env.timezone,
            humanize: false,
            firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
            ...(windowOpt ? { window: windowOpt } : {}),
            // 中文字体 —— 默认常开，不是开关。
            //
            // 根因（2026-12-08 截图对照确认）：camoufox 在 os:'windows' 下只装 Windows 字体集，
            // 里面没有 CJK 字形。中文字符会被渲染成 hex box（4F 50 / 59 70 这种码位框），
            // 在 google.cn 联想词里就是一片空白。这不是「打不进去」，是「进去了但看不见」。
            // 实测 os:windows 下中文字符宽度 14.1px（= hex box 宽度），os:macos 下 32px（正常）。
            //
            // 三种补法实测只有 fonts 参数有效：
            //   fonts: ['PingFang SC', ...]              → 宽度 32，渲染正常
            //   config: { 'font.name.zh-CN': ... }       → 无效
            //   两者都加                                 → 靠 fonts 生效
            //
            // 为什么默认开而不是开关：没中文字形本身就是缺陷，而且会影响选择器 ——
            // 任何 :has-text("中文") 的选择器在缺字形时永远匹配不上，报 SELECTOR_MISS 完全指错方向。
            // 只在 os:windows 时加（os:macos 用宿主真实字体，已经有）。
            ...(env.os === 'windows' ? { fonts: ['PingFang SC', 'Hiragino Sans GB', 'STHeiti', 'Songti SC'] } : {}),
            ...(imeFix ? { config: { 'input:windowsKeyboard': false } } : {}),
        });
        }
        {
            // 只做验收读数，让每次跑都能看到真实暴露的指纹（便于日后对照）
            const { readWebgl, OR_SIMILAR_SUFFIX } = await import('./webgl-fp.js');
            const fp = await readWebgl(await manager.getPage()).catch(() => ({}));
            const broken = String(fp.renderer || '').includes(OR_SIMILAR_SUFFIX);
            log?.('[' + profileId + '] 指纹读数: vendor=' + fp.vendor + ' screen=' + fp.screen + ' ua=' + String(fp.ua || '').slice(-22) + ' renderer=' + String(fp.renderer || '').slice(0, 52) + (broken ? ' [带 or similar]' : ' [干净]'));

            // 几何自洽断言：窗口不能比屏幕还大（真机上不可能出现的外观）。
            // camoufox 每次启动随机抽预设，预设的 screen 与 window 各自独立决定，
            // 实测出现过 outerWidth=1936 > screen.width=1440 这种组合；
            // 这类破绽不会报错、也不会挂，只会静默地跟着账号走 —— 所以必须读回来看。
            const geo = await manager.getPage().then((p) => p.evaluate(() => ({
                ow: outerWidth, oh: outerHeight, sw: screen.width, sh: screen.height, dpr: devicePixelRatio,
            }))).catch(() => null);
            if (geo) {
                const incoherent = geo.ow > geo.sw || geo.oh > geo.sh;
                log?.('[' + profileId + '] 几何读数: outer=' + geo.ow + 'x' + geo.oh +
                    ' screen=' + geo.sw + 'x' + geo.sh + ' dpr=' + geo.dpr +
                    (incoherent ? ' [不自洽:窗口大于屏幕]' : ' [自洽]'));
            }
        }

        const page = await manager.getPage();
        // 站点按 Accept-Language 本地化时，英文选择器会在越南/日本出口下全部失配。
        // locale 只影响 navigator.language，请求头必须单独钉。
        try { await page.context().setExtraHTTPHeaders({ 'Accept-Language': 'en-US,en;q=0.9' }); } catch { /* 忽略 */ }

        // warmup：先访问无关页面，产生正常轨迹
        if (target.warmup?.pages > 0) {
            const { humanScroll, simulateReading } = await import('../../fingerprint/src/utils/human-behavior.js');
            try {
                await page.goto('https://example.com', { waitUntil: 'domcontentloaded', timeout: 30000 });
                for (let i = 0; i < target.warmup.pages; i += 1) {
                    await humanScroll(page, {}).catch(() => {});
                    await simulateReading(page, {}).catch(() => {});
                    await sleep(target.warmup.dwellMs[0] + Math.random() * (target.warmup.dwellMs[1] - target.warmup.dwellMs[0]));
                }
            } catch { /* warmup 失败不阻断 */ }
        }

        const human = await import('../../fingerprint/src/utils/human-behavior.js').catch(() => null);

        // 专用 handler：Google 复用仓库已有的分步流程，不在 farm 里重写
        const handlers = {
            gmail: async ({ page: p2, identity: id }) => {
                // 走真实路径：gmail 已随重组落到 farm/src/，不再依赖仓库根的兼容软链
                const { createGmailAccount } = await import('../../farm/src/gmail/creator.js');
                const created = await createGmailAccount(p2, {
                    firstName: id.firstName,
                    lastName: id.lastName,
                    username: id.localpart,
                    password: id.password,
                    email: id.email,
                    // 生日段要用：Google 的 birthdaygender 页必填 Day/Year + Month/Gender 两个自定义下拉。
                    // 性别由 dob 稳定派生（同一身份每次跑都一致），避免同一账号生日/性别飘。
                    dob: id.dob,
                    gender: id.dob && (id.dob.month % 2 === 0) ? 'Female' : 'Male'
                }, { profile: manager });

                // ★ 建号+2FA 完成后，在**同一个页面**里立刻过 upleveling。
                // 不能重启浏览器：重启会丢 cookie，Google 会当成新设备，直接弹 reCAPTCHA
                // 或「确认手机号」（2026-12-09 sax659005 就是这么废掉的）。
                if (created && created.ok && !/^(1|true|yes)$/i.test(String(process.env.FARM_SKIP_UPLEVELING || ''))) {
                    try {
                        await p2.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 60000 });
                        await p2.waitForTimeout(12000);
                        const cur = String(await p2.evaluate(() => location.pathname).catch(() => ''));
                        log?.('[' + profileId + '] Gmail 落地: ' + cur);
                        if (/uplevelingstep/.test(cur)) {
                            const { passUplevelingGate } = await import('./gmail-phone-verify.mjs');
                            const uv = await passUplevelingGate(p2, { log: (m) => log?.('[' + profileId + '] ' + m) });
                            log?.('[' + profileId + '] upleveling: ' + JSON.stringify(uv));
                            created.gmailReady = Boolean(uv.ok);
                        } else {
                            created.gmailReady = /mail\/u\//.test(cur);
                        }
                    } catch (e) {
                        log?.('[' + profileId + '] upleveling 失败（不影响建号）: ' + String(e?.message || e).slice(0, 120));
                    }
                }
                // 传给外层：runner.vars 是 handler 与成功收尾之间唯一的共享点
                if (runner) runner.vars.delegateResult = created;
                return created;
            }
        };
        // 这行原本是 try 内的 const，catch 引用它会抛 ReferenceError，
        // 把真实失败原因盖成「调度异常: runner is not defined」（2026-12-07 实测踩到，
        // 一单被误报成 UNKNOWN）。现由外层 let 承载，catch 里仍能读 currentStep。
        runner = new FlowRunner({
            page, target, env, identity,
            deps: {
                sms: options.sms,
                mailbox: options.mailbox,
                handoff: options.handoff,
                // 视觉模型：只用于「看得见的那一类」挑战；PoW/行为型由 flow 内部短路转人工
                vision: options.vision,
                // 备份视觉通道：主模型没给出结论时串行重试一次（不是并行互校）
                visionFallback: options.visionFallback,
                // 单变量对照开关：true 时强制原生点击，绕过 effectGate
                plainClick: options.plainClick,
                // 远端带来的另一套邮箱池（IMAP/HTTP 通道），与本地的 adapters/mailbox-pool 并存：
                // 本地那套走 Cloudflare Worker+KV，这套走 IMAP/HTTP 自助邮箱，按需注入
                emailPool: options.emailPool,
                captcha: options.captcha,
                captchaPolicy: options.captchaPolicy,
                human,
                handlers,
                log
            }
        });

        // 接管需要这些上下文：profileId 用于人工定位窗口，exitProxy 用于确认出口没被换掉
        runner.vars.jobId = profileId;
        runner.vars.profileId = profileId;
        runner.vars.exitProxy = proxy ? String(proxy).replace(/:[^:@/]+@/, ':***@') : '(直连)';

        await runner.run();
        record.status = 'success';
        log?.(`[${profileId}] 成功`);

        // identityBound 目标：把这次产出的账号挂到身份树上（含 2FA secret）。
        // handler 的返回值挂在 runner.vars 里（gmail delegate 会带 twoFactor / gmailReady）。
        if (identityBound && boundIdentityId) {
            try {
                const store = await import('./identity-store.mjs');
                const delegate = runner.vars.delegateResult || {};
                store.attachAccount(boundIdentityId, {
                    target: target.id,
                    email: identity.email,
                    password: identity.password,
                    totpSecret: delegate?.twoFactor?.totpSecret || null,
                    authMethod: delegate?.twoFactor ? 'password+totp' : (target.loginMode === 'emailLink' ? 'email_link' : 'password'),
                    emailSource: mailboxLease ? 'pool' : 'self',
                }, { log: (m) => log?.('[' + profileId + '] ' + m) });
                record.identityId = boundIdentityId;
                record.gmailReady = Boolean(delegate?.gmailReady);
                record.totpBound = Boolean(delegate?.twoFactor?.totpSecret);
                log?.(`[${profileId}] 身份 ${boundIdentityId} | Gmail可用=${record.gmailReady} | 2FA=${record.totpBound}`);
            } catch (e) {
                log?.(`[${profileId}] 写身份树失败（不影响本单）: ${e?.message || e}`);
            }
        }

        // 注册成功后立刻把浏览器会话落盘：此时 page 处于登录态，是唯一能拿到
        // 注册态 cookie 的时刻（关闭后 profile 目录虽在，但没有一份独立快照可比对）。
        // 同时记下 profile 的实际目录 uuid —— 账本里的 profileId 是 farm 的逻辑名
        // （= profile.json 的 title），实际目录是 profile-<uuid>，不记就只能全目录 grep。
        let sessionPath = null;
        let profileDir = null;
        let profileUuid = null;
        try {
            const page = await manager.getPage();
            profileDir = typeof manager.getProfileDir === 'function' ? manager.getProfileDir() : (manager.profileDir || null);
            if (!profileDir) {
                const cand = path.join(process.env.HOME || '', '.local', 'state', 'gmail-account-creator', 'profiles');
                const { readdirSync, existsSync, readFileSync } = await import('node:fs');
                if (existsSync(cand)) {
                    for (const d of readdirSync(cand)) {
                        try {
                            const pj = JSON.parse(readFileSync(path.join(cand, d, 'profile.json'), 'utf8'));
                            if (pj.title === profileId) { profileDir = path.join(cand, d); profileUuid = d; break; }
                        } catch { /* 跳过坏文件 */ }
                    }
                }
            } else {
                profileUuid = path.basename(profileDir);
            }
            const sdir = path.join(process.cwd(), 'accounts', 'sessions');
            mkdirSync(sdir, { recursive: true });
            const safe = String(identity.email).replace(/[^a-zA-Z0-9._@-]/g, '_');
            sessionPath = path.join(sdir, `${target.id}-${safe}.json`);
            await page.context().storageState({ path: sessionPath });
            const st = JSON.parse(await (await import('node:fs/promises')).readFile(sessionPath, 'utf8'));
            log?.(`[${profileId}] 会话已保存 cookies=${(st.cookies || []).length} → ${path.relative(process.cwd(), sessionPath)}`);
            if (profileUuid) log?.(`[${profileId}] profile 目录 ${profileUuid}`);
        } catch (e) {
            log?.(`[${profileId}] 会话保存失败: ${e?.message || e}`);
        }

        // 账号必须落盘：密码是 generateIdentity 按 profileId 派生出来的，
        // 只留在账本里等于"能复现但没人记得"，规则一改账号就废。
        try {
            const dir = path.join(process.cwd(), 'accounts');
            mkdirSync(dir, { recursive: true });
            const account = {
                ts: new Date().toISOString(),
                target: target.id,
                email: identity.email,
                password: identity.password,
                fullName: identity.fullName,
                country: job.country,
                profileId,
                // 登录方式必须显式标注：notion 走邮件链接/验证码登录，注册时设的密码对它无效；
                // 不标清楚，后续登录器会拿着无用密码反复失败。
                authMethod: target.loginMode === 'emailLink' ? 'email_link' : (target.loginMode === 'emailOtp' ? 'email_otp' : 'password'),
                twoFactor: null,          // farm 目前没有 2FA 步骤，字段留位便于后续对齐"
                exitProxy: proxy ? String(proxy).replace(/:[^:@/]+@/, ':***@') : '(直连)',
                // 会话与环境的索引：没有这两项，账本记的 profileId 无法直接定位到
                // 磁盘上的 profile-<uuid> 目录（今天已堆了 47 个，全靠 grep 反查）
                sessionPath: sessionPath ? path.relative(process.cwd(), sessionPath) : null,
                // profileDir 记**相对** profiles 根的路径：绝对路径跨机器必失效
                // （Mac 是 /Users/<u>/.local/...，TP5 是 /root/.local/...，账本一拷就断）。
                // 解析方式：$HOME/.local/state/gmail-account-creator/<profileDir>
                profileDir: profileUuid ? `profiles/${profileUuid}` : null,
                profileUuid: profileUuid || null,
                // 登录验证状态：注册成功 ≠ 能登录，这个字段由 farm login / farm verify 回写
                loginVerified: false,
            };
            appendFileSync(path.join(dir, `${target.id}.jsonl`), JSON.stringify(account) + '\n');
            log?.(`[${profileId}] 账号已写入 accounts/${target.id}.jsonl`);
        } catch (e) {
            log?.(`[${profileId}] 账号落盘失败: ${e?.message || e}`);
        }
        if (mailboxLease) options.mailbox.commit?.({ leaseId: mailboxLease.leaseId, target: target.id, status: 'bound' });
    } catch (err) {
        record.status = 'failed';
        record.failureCode = classifyError(err);
        record.error = String(err?.message || err).slice(0, 300);
        // 落点是排查第一要素：只记 failureCode 不记「挂在哪一步」，事后只能靠时间猜。
        // 2026-12-07 外部复核指出账本 step 字段一直是 null。
        record.step = err?.step || runner?.currentStep || null;
        log?.(`[${profileId}] 失败 ${record.failureCode}: ${record.error}`);
        // 失败一律先释放租约（地址可复用），死亡判定交给 noteFailure 的门禁：
        // 单次收不到码只记账；只有「读信通道正常 + 原始来信 0 + 跨≥2 目标连续≥3 次」才判死。
        if (mailboxLease) {
            if (record.failureCode === 'EMAIL_CODE_REQUIRED' && options.mailbox?.noteFailure) {
                const verdict = options.mailbox.noteFailure({
                    address: identity.email, target: target.id, evidence: err?.evidence || null,
                });
                log?.(`[${profileId}] 邮箱健康评估: ${verdict.reason} streak=${verdict.streak ?? '-'} targets=${(verdict.targets || []).length}${verdict.dead ? ' → dead' : ' → 保留'}`);
            }
            options.mailbox.commit?.({ leaseId: mailboxLease.leaseId, target: target.id, status: 'released' });
        }
    } finally {
        record.ms = Date.now() - started;
        record.profileId = profileId;
        ledger.append(record);
        if (manager?.stop) {
            try { await manager.stop(); } catch { /* 关闭失败不影响结论 */ }
        }
    }
    return record;
}

/**
 * @param {object} options
 * @param {string[]} options.targets      目标 id 列表
 * @param {number}  [options.count=1]     每个目标跑几单
 * @param {number}  [options.concurrency=1]
 * @param {string[]} [options.countries=['US']]
 * @param {string}  [options.emailDomain] catch-all 域名
 * @param {string[]} [options.proxyPool]
 * @param {boolean} [options.dryRun=false]
 * @param {boolean} [options.resume=false] 跳过账本里已成功的 (target,country)
 * @param {string}  [options.ledgerPath]
 * @param {AbortSignal} [options.signal]
 */
export async function runFarm(options = {}) {
    const {
        targets = ['mexc'],
        count = 1,
        concurrency = 1,
        countries = ['US'],
        requireProxy = process.env.FARM_REQUIRE_PROXY === '1',
        emailDomain = process.env.FARM_EMAIL_DOMAIN || 'example.com',
        proxyPool = null,
        emailPool = null,
        emailPoolPath = process.env.FARM_EMAIL_POOL_PATH || null,
        dryRun = false,
        resume = false,
        // 指定身份根：把本次产出挂到既有身份树上（一个设备多个账号）。
        // 不指定时，identityBound 目标会按 target+email 找历史身份，找不到再新建。
        identityId = process.env.FARM_IDENTITY || null,
        signal
    } = options;

    const ledgerPath = options.ledgerPath
        || path.join(process.cwd(), 'farm', 'state', 'ledger.jsonl');
    const ledger = new Ledger(ledgerPath);
    const log = options.log || ((msg) => console.log(msg));

    for (const id of targets) resolveTarget(id);       // 提前校验目标存在

    // 出口纪律：注册类任务必须经手机隧道。没给代理就直连，等于用本机出口去撞站点风控，
    // 既污染结论（地域/风控现象会被误记成站点行为），也不符合「自有蜂窝出口」的设计前提。
    const noProxy = !Array.isArray(proxyPool) || proxyPool.length === 0;
    if (requireProxy && noProxy) {
        const err = new Error('已要求走代理（--require-proxy / FARM_REQUIRE_PROXY=1），但未提供 --proxy，拒绝直连运行');
        err.code = 'PROXY_REQUIRED';
        throw err;
    }
    if (noProxy && !dryRun) {
        log?.('⚠️ 未提供 --proxy：本次走本机出口（只适合链路验证；生产注册必须走隧道）');
    }

    let plan = buildPlan({ targets, count, countries });
    if (resume) {
        const done = ledger.succeededKeys();
        plan = plan.filter((j) => !done.has(`${j.targetId}:${j.country}`));
    }

    if (dryRun) {
        return { dryRun: true, plan, ledgerPath, counters: ledger.counters() };
    }

    const queue = [...plan];
    const results = [];

    const worker = async () => {
        while (queue.length > 0) {
            if (signal?.aborted) return;
            const job = queue.shift();
            if (!job) return;
            try {
                const target = resolveTarget(job.targetId);
                const res = await runJob({ job, options: { ...options, emailDomain, proxyPool }, ledger, log });
                results.push(res);
                // 节流：按 target 的最小间隔
                const gap = target.limits.minIntervalMs;
                if (gap > 0 && queue.length > 0) {
                    log?.(`  节流 ${Math.round(gap / 1000)}s（${target.id}）`);
                    await sleep(gap);
                }
            } catch (err) {
                // 只打 message 会把「runner is not defined」这类 ReferenceError 的
                // 出错位置完全藏掉（2026-12-07 实测踩到，查了半天找不到源头）。
                log?.(`  调度异常: ${err?.message || err}`);
                if (process.env.FARM_DEBUG_JOBS) log?.(String(err?.stack || '').split('\n').slice(0, 6).join('\n'));
            }
        }
    };

    const lanes = Math.max(1, Math.min(concurrency, plan.length || 1));
    await Promise.all(Array.from({ length: lanes }, worker));

    return {
        dryRun: false,
        planned: plan.length,
        executed: results.length,
        counters: ledger.counters(),
        results,
        ledgerPath
    };
}

export { listTargets, resolveTarget, FAILURE, FarmError };
export default { runFarm, buildPlan, validateTargets };
