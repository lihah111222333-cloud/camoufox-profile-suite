// antigravity-rt.mjs —— 给一个已建成的 Google 账号拿反重力（Antigravity）的 refresh_token（rt）
//
// 用法：V_EMAIL=xxx@gmail.com [HOLD=1] [NO_EXIT_PROXY=1] [GATEWAY_DIR=/某个目录] node ops/scripts/antigravity-rt.mjs
//   HOLD=1          做完不关浏览器（退出：写 /tmp/hold_quit_<原生 profile id>）
//   NO_EXIT_PROXY=1 API 调用不走账号出口（默认走，和浏览器同一个出口 IP）
//   GATEWAY_DIR=…  另存一份 CLIProxyAPI 网关凭据文件（antigravity-<邮箱>.json）到这个目录
//
// 流程：出口判定 → 按 id 打开账号浏览器 → 本机起回调监听 → 在账号浏览器里打开授权链接 →
//       过账号选择 / 密码 / 2FA / 同意页 → 收授权码 → 换令牌 → userinfo 核对身份 → 反重力后端开通项目 →
//       令牌写 farm/state/antigravity-tokens.jsonl（600，不含密码和 2FA）→ 账本记事件
// 规矩：风控页即停；身份核对不上不落库；令牌不进日志。
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = String(process.env.V_EMAIL || '').trim();
if (!EMAIL) { console.error('用法: V_EMAIL=xxx@gmail.com [HOLD=1] node ops/scripts/antigravity-rt.mjs'); process.exit(2); }
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const AO = await import(ROOT + '/farm/core/antigravity-oauth.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');
const { resolveFarmStateFile, resolveAccountProfilesDir } = await import(ROOT + '/farm/core/state-dir.mjs');
const { withVaultAccountSession, isVaultServerMode } = await import(ROOT + '/farm/core/vault-session.mjs');
const { pushOrEnqueueIngest } = await import(ROOT + '/farm/core/vault-outbox.mjs');

const LEDGER = resolveFarmStateFile('accounts-qr.jsonl');
const ACCT_PROFILE_ID = AP.profileIdForAccount(EMAIL);

function readLocalAcct(email) {
    const row = {};
    try {
        for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
            if (!line.trim()) continue;
            try { const r = JSON.parse(line); if (r.email === email) Object.assign(row, r); } catch { /* 坏行跳过 */ }
        }
    } catch { /* 本地账本可能不存在 */ }
    return row;
}

function mergeVaultExitIntoAcct(baseAcct, vaultAccount) {
    const out = { ...(baseAcct || {}) };
    if (!vaultAccount || typeof vaultAccount !== 'object') return out;
    const pick = (...vals) => {
        for (const v of vals) {
            if (v !== undefined && v !== null && String(v).trim()) return String(v).trim();
        }
        return '';
    };
    const exitSn = pick(vaultAccount.exit_sn, vaultAccount.exitSn, vaultAccount.exit?.sn);
    const exitIp = pick(vaultAccount.exit_ip, vaultAccount.exitIp, vaultAccount.exit?.ip);
    const exitOrg = pick(vaultAccount.exit_org, vaultAccount.exitOrg, vaultAccount.exit?.org);
    const exitCity = pick(vaultAccount.exit_city, vaultAccount.exitCity, vaultAccount.exit?.city);
    const exitRegion = pick(vaultAccount.exit_region, vaultAccount.exitRegion, vaultAccount.exit?.region);
    const exitCountry = pick(vaultAccount.exit_country, vaultAccount.exitCountry, vaultAccount.exit?.country);
    const nativeProfile = pick(vaultAccount.primary_device_id, vaultAccount.primaryDeviceId, vaultAccount.device?.primaryNativeProfileId);
    if (exitSn) out.exit = exitSn;
    if (exitIp) out.exitIp = exitIp;
    if (exitOrg) out.exitOrg = exitOrg;
    if (exitCity) out.exitCity = exitCity;
    if (exitRegion) out.exitRegion = exitRegion;
    if (exitCountry) out.exitCountry = exitCountry;
    if (nativeProfile) out.nativeProfile = nativeProfile;
    return out;
}

try { AO.clientSecret(); } catch (e) { log(String(e.message)); process.exit(2); }

const curl = (args) => new Promise((resolve) => { const c = spawn('curl', args); let s = ''; c.stdout.on('data', (d) => { s += d; }); c.on('exit', () => resolve(s)); c.on('error', () => resolve('')); });

let leaseRevoked = false;
try {
    await withVaultAccountSession(
        {
            email: EMAIL,
            actor: 'antigravity-rt',
            deviceId: process.env.NATIVE_PROFILE_ID || null,
            log,
            onLeaseRevoked: () => {
                leaseRevoked = true;
                log('⚠ Vault 租约被吊销，准备优雅收尾');
            },
        },
        async (ctx) => {
            const acct = mergeVaultExitIntoAcct(readLocalAcct(EMAIL), ctx?.account);
            if (!acct.exit) { log('账本与 Vault 中均没有这个账号的出口'); process.exitCode = 2; return; }

            let items = [];
            for (let i = 0; i < 10 && !items.length; i += 1) {
                try { items = JSON.parse(await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400'])).items || []; } catch { /* 入口 502 窗口，稍后重试 */ }
                if (!items.length) await sleep(8000);
            }
            const t = items.find((x) => x.sn === acct.exit);
            if (!t || !t.scanner_entry) { log('隧道 ' + acct.exit + ' 不在列表里'); process.exitCode = 3; return; }
            const ip = (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://api.ipify.org'])).trim();
            const v = await AP.judgeExit(acct, { sn: acct.exit, ip }, (m) => log(m));
            if (!(v.verdict === 'same' || v.verdict === 'drift')) { log('出口判定未通过: ' + v.verdict + ' ' + String(v.reason || '')); process.exitCode = 3; return; }

            // API 出站强制走账号绑定出口（断流/失败直接中止，绝不回退物理出口）
            const allowDirect = process.env.NO_EXIT_PROXY === '1'
                && process.env.CAMOUFOX_ALLOW_DIRECT_EGRESS === '1'
                && process.env.CAMOUFOX_DISABLE_DIRECT_EGRESS !== '1';
            if (process.env.NO_EXIT_PROXY === '1' && !allowDirect) {
                log('禁止直连物理出口：NO_EXIT_PROXY=1 需要显式 CAMOUFOX_ALLOW_DIRECT_EGRESS=1（且未禁用直连）');
                process.exitCode = 5;
                return;
            }
            let proxy = allowDirect ? '' : AO.normalizeCurlProxy(t.scanner_entry, { requireProxy: true, targetUrl: 'https://oauth2.googleapis.com/token' });
            let local = null;
            if (!allowDirect) {
                try {
                    local = await AO.startLocalProxy(t.scanner_entry, { log });
                    proxy = local.url;
                } catch (e) {
                    log(String(e.message) + '；改走远程 SOCKS5h 隧道代理核验连通性（严禁直连物理出口）');
                    const probe = await AO.curlRequest({ url: 'https://api.ipify.org', proxy, requireProxy: true, timeoutMs: 12 });
                    if (!probe.ok || !probe.body.trim()) {
                        log('账号绑定代理隧道不可用，已触发断流保护停止执行（阻断物理出口）');
                        process.exitCode = 5;
                        return;
                    }
                }
            }
            const requireProxy = !allowDirect;
            const version = await AO.fetchHubVersion({ proxy, requireProxy, log });
            log('反重力客户端版本号 ' + version + ' | UA: ' + AO.antigravityUserAgent(version));

            // 本机回调监听先起（随机端口），并把该端口放进浏览器的本地端口白名单（allowedLocalPorts）。
            // 端口扫描守卫默认把网页对 localhost 的请求当探测拦掉，回调页会显示 Unable to connect（2026-12-13 实测）；
            // 放行后回调页正常落到「授权成功」。授权码另有请求层截获兜底，两条通道谁先到算谁。
            // managed-proxy 模式（托管出口）禁止本地端口例外：那种环境不带白名单，维持请求层截获。
            const state = AO.newState();
            const cb = await AO.startCallbackServer({ state });
            const portScanMode = String(process.env.CAMOUFOX_PORT_SCAN_MODE || '').trim().toLowerCase();
            const managedEgress = Boolean(String(process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN || '').trim()) || (portScanMode !== '' && portScanMode !== 'url-only');
            if (managedEgress) log('托管出口模式：不放开本地回调端口，回调页仍会被守卫拦，授权码走请求层截获');
            else log('回调监听 127.0.0.1:' + cb.port + ' 已起，该端口已加入浏览器本地端口白名单');

            const profilesDir = ctx?.profileDir ? path.dirname(ctx.profileDir) : resolveAccountProfilesDir();
            const targetNativeId = process.env.NATIVE_PROFILE_ID || acct.nativeProfile || ctx?.deviceId || null;
            const existingProfiles = AP.listNativeProfiles(ACCT_PROFILE_ID, { profilesDir });
            const hasExistingProfile = Boolean(
                (targetNativeId && fs.existsSync(path.join(profilesDir, targetNativeId, 'profile.json')))
                || existingProfiles.length > 0
            );
            const expectedIdentitySha256 = ctx?.expectedIdentitySha256 || ctx?.bundle?.identitySha256 || null;
            // 复用已有 profile 时绝不传硬编码 locale/timezoneId/os/window 覆盖冻结指纹
            const P = hasExistingProfile
                ? {
                    firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
                    ...(managedEgress ? {} : { allowedLocalPorts: [cb.port] }),
                    ...(expectedIdentitySha256 ? { expectedIdentitySha256 } : {}),
                }
                : {
                    os: 'windows',
                    geoip: false,
                    humanize: false,
                    window: [1360, 900],
                    ...(acct?.exitCountry ? { country: String(acct.exitCountry).trim().toUpperCase() } : {}),
                    firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
                    ...(managedEgress ? {} : { allowedLocalPorts: [cb.port] }),
                    ...(expectedIdentitySha256 ? { expectedIdentitySha256 } : {}),
                };

            let session = null;
            let nativeId = targetNativeId || ACCT_PROFILE_ID;
            let page = null;
            const out = { ok: false, stage: '', token: false, identity: false, eligibility: '', projectId: '', reasons: [], validationRequired: false, modelsCount: 0 };
            let vaultOAuthPayload = null;
            try {
                const r = await AP.openAccountBrowser({
                    email: EMAIL,
                    proxy: t.scanner_entry.replace('socks5h://', 'socks5://'),
                    options: P,
                    log,
                    nativeProfileId: targetNativeId,
                    profilesDir,
                });
                session = r.session;
                nativeId = r.nativeProfileId;

                const bodyText = (pg) => pg.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 600)).catch(() => '');
                const pathOf = (pg) => pg.evaluate(() => String(location.pathname)).catch(() => '');
                async function typeInto(pg, sel, value) {
                    const el = pg.locator(sel).first();
                    if (!(await el.count().catch(() => 0))) return false;
                    await el.click().catch(() => {});
                    await pg.waitForTimeout(400);
                    await el.fill('').catch(() => {});
                    await pg.keyboard.type(String(value), { delay: 70 }).catch(() => {});
                    await pg.waitForTimeout(1200);
                    return true;
                }
                async function clickButton(pg, name, wait = 9000) {
                    const el = pg.getByRole('button', { name: new RegExp(name, 'i') }).first();
                    if (!(await el.count().catch(() => 0))) return false;
                    await el.click().catch(() => {});
                    await pg.waitForTimeout(wait);
                    return true;
                }

                // 若本地账本不含密码/2FA，遇到 challenge 时按需从 Vault 安全取密（不入日志）
                async function getSecretField(field) {
                    if (field === 'password' && acct.password) return acct.password;
                    if (field === 'totp_secret' && acct.totpSecret) return acct.totpSecret;
                    if (ctx?.vaultClient && typeof ctx.vaultClient.revealSecret === 'function') {
                        try {
                            const sec = await ctx.vaultClient.revealSecret(EMAIL, field);
                            const val = String(sec?.value || sec?.secret || '').trim();
                            if (val) return val;
                        } catch { /* ignore */ }
                    }
                    return '';
                }

                page = await session.getPage();
                await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
                await sleep(12000);
                const where = String(page.url());
                let wherePath = ''; try { wherePath = new URL(where).pathname; } catch { /* ignore */ }
                // 只看路径：confirmidentifier 这类登录页的 continue 参数里就带着 /mail/u/0/，在整条 URL 里找会误判成已登录（2026-12-12 实测）
                const loggedIn = /^\/mail\/u\/\d+\//.test(wherePath);
                log('Gmail 打开后: ' + where.slice(0, 110) + (loggedIn ? '  → 已登录' : '  → 未登录（' + wherePath + '），停'));
                if (!loggedIn) {
                    out.stage = 'not-logged-in'; out.wherePath = wherePath; process.exitCode = 4;
                    if (/confirmidentifier|challenge|recaptcha/i.test(wherePath)) { out.risk = '登录态已失效，Google 要求重新验证'; process.exitCode = 7; }
                }
                else {
                    let fromBrowser = null;
                    let serverRes = null;
                    cb.waitForCode().then((x) => { serverRes = x; });   // 本机监听先收到时，页面循环要立刻停
                    session.context.on('request', (req) => {
                        try {
                            const u = String(req.url());
                            if (u.startsWith(cb.redirectUri)) { const j = cb.acceptFromBrowser(u); if (j.ok) fromBrowser = j; }
                        } catch { /* ignore */ }
                    });
                    const authUrl = AO.buildAuthUrl({ redirectUri: cb.redirectUri, state, loginHint: EMAIL });
                    log('打开反重力授权页（回调 ' + cb.redirectUri + '）');
                    await page.goto(authUrl, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
                    const did = { choose: false, consent: false, pwd: false, totp: false, identifier: false, nativeNotice: false };
                    const t0 = Date.now();
                    let lastTag = '';
                    let lastUnknownAt = 0;
                    while (Date.now() - t0 < 180000 && !leaseRevoked) {
                        const p = await pathOf(page);
                        const b = await bodyText(page);
                        let tag = p;
                        if (/challenge\/recaptcha/i.test(p) || /unusual traffic|not a robot|couldn.t verify/i.test(b)) { out.stage = 'risk-page'; out.risk = 'reCAPTCHA @ ' + p; log('遇到风控页，停: ' + out.risk); break; }
                        if (process.env.STOP_ON_VERIFY === '1') {
                            const verifyPathRe = /\/challenge\/(pwd|totp|iap|dp|ipp|sdk|bsq|ood)|signin\/identifier|ServiceLogin/i;
                            const verifyTextRe = /verify it['’]s you|verify your identity|2-step verification|two-step verification|verification code|enter (your |the )?code|enter your password|security check|confirm your identity|authentication code|not a robot|unusual traffic|captcha|get a verification code/i;
                            if (verifyPathRe.test(p) || verifyTextRe.test(b)) {
                                out.stage = 'verify-hold'; out.risk = '需要人工验证 @ ' + p;
                                log('⏸ 遇到需要人工处理的验证页，停止自动操作，浏览器保持打开: ' + p + ' | ' + b.slice(0, 180));
                                break;
                            }
                        }
                        if (/downloaded this app from Google/i.test(b) || /\/signin\/oauth\/[^/]+\/(nativeapp|firstparty)/i.test(p)) {
                            // Google 给第一方原生应用加的防钓鱼提示页（2026-12-12 实测）：卡片标题 Make sure that you downloaded this app from
                            // Google，下面 Cancel / Sign in 两个按钮，要点 Sign in 才进授权同意页
                            if (!did.nativeNotice) { did.nativeNotice = true; const okBtn = await clickButton(page, '^Sign in$', 12000); log('防钓鱼提示页：点了 Sign in=' + okBtn); }
                            tag = 'native-notice';
                        } else if (/challenge\/totp/i.test(p)) {
                            if (!did.totp) {
                                const totpSecret = await getSecretField('totp_secret');
                                if (totpSecret) { did.totp = true; await typeInto(page, 'input#totpPin', F.generateTotp(totpSecret)); await clickButton(page, '^Next$', 12000); log('补了一次 2FA 动态码'); }
                            }
                            tag = 'totp';
                        } else if (/challenge\/pwd/i.test(p)) {
                            if (!did.pwd) {
                                const passVal = await getSecretField('password');
                                if (passVal) { did.pwd = true; await typeInto(page, 'input[type="password"]', passVal); await clickButton(page, '^Next$', 12000); log('补了一次密码'); }
                            }
                            tag = 'pwd';
                        } else if (/signin\/challenge\//.test(p) || /challenge\/(iap|dp|ipp|sdk|bsq|ood)/i.test(p)) {
                            out.stage = 'risk-page'; out.risk = '身份挑战 ' + p; log('遇到处理不了的身份挑战，停: ' + p + ' | ' + b.slice(0, 120)); break;
                        } else if (/accountchooser/i.test(p) || /Choose an account/i.test(b)) {
                            if (!did.choose) {
                                did.choose = true;
                                const row = page.getByText(EMAIL, { exact: false }).first();
                                if (await row.count().catch(() => 0)) { await row.click().catch(() => {}); log('账号选择页：点了本账号'); }
                                else { await clickButton(page, '^(Use another account|使用其他账号)$', 6000); }
                            }
                            tag = 'chooser';
                        } else if (/Antigravity/i.test(b) && /wants access|access to your Google Account|wants to|选择|Select/i.test(b)) {
                            if (!did.consent) { did.consent = true; const okBtn = await clickButton(page, '^(Allow|Continue|Allow all|允许|继续)$', 12000); log('同意页：点了同意=' + okBtn); }
                            tag = 'consent';
                        } else if (/signin\/identifier|ServiceLogin/i.test(p) && (await page.locator('input[type="email"]').count().catch(() => 0)) > 0) {
                            if (!did.identifier) { did.identifier = true; await typeInto(page, 'input[type="email"]', EMAIL); await clickButton(page, '^Next$', 9000); log('登录页：填了邮箱'); }
                            tag = 'identifier';
                        }
                        // 没认出来的页面：把正文前 160 个字打出来一次，方便对照改选择器（不含令牌）
                        const unknown = tag === p;
                        if (tag !== lastTag || (unknown && Date.now() - lastUnknownAt > 15000)) {
                            log('页面 ' + p + ' → ' + tag + (unknown ? ' | 正文: ' + b.slice(0, 160) : ''));
                            lastTag = tag;
                            if (unknown) lastUnknownAt = Date.now();
                        }
                        if (fromBrowser || serverRes) break;
                        await sleep(2500);
                    }
                    // 收授权码：本机监听或浏览器截获，谁先到算谁
                    const codeRes = fromBrowser || serverRes || await Promise.race([cb.waitForCode(), sleep(20000).then(() => ({ ok: false, error: '回调没来' }))]);
                    if (!codeRes.ok) { if (out.stage !== 'verify-hold') out.stage = 'no-code'; out.error = codeRes.error; log('没拿到授权码: ' + codeRes.error); }
                    else {
                        out.stage = 'code';
                        log('拿到授权码，换令牌');
                        const tokens = await AO.exchangeCode({ code: codeRes.code, redirectUri: cb.redirectUri, proxy });
                        out.token = Boolean(tokens.refresh_token);
                        out.scopeHasAicode = !AO.scopeLacksAicode(tokens.scope);
                        log('令牌已换到 | 有 refresh_token=' + out.token + ' | 权限含 aicode=' + out.scopeHasAicode + ' | 有效期 ' + tokens.expires_in + ' 秒');
                        if (!out.token) { out.stage = 'no-refresh-token'; }
                        else {
                            const user = await AO.getUserInfo({ accessToken: tokens.access_token, proxy });
                            out.identity = user.email.toLowerCase() === EMAIL.toLowerCase();
                            log('userinfo: ' + user.email + (out.identity ? '  → 与目标账号一致' : '  → 不是目标账号，不落库'));
                            if (!out.identity) { out.stage = 'identity-mismatch'; }
                            else {
                                const pr = await AO.ensureProject({ accessToken: tokens.access_token, version, proxy, log: (m) => log(m) });
                                out.eligibility = pr.eligibility; out.projectId = pr.projectId || ''; out.reasons = pr.reasons || [];
                                out.validationRequired = Boolean(pr.validationUrl); out.tierId = pr.tierId || ''; out.isGcpTos = Boolean(pr.isGcpTos);
                                log('反重力资格: ' + pr.eligibility + (pr.projectId ? ' | 项目 ' + pr.projectId : '') + (pr.validationUrl ? ' | 需要人工验证' : '') + (pr.reasons && pr.reasons.length ? ' | 原因 ' + pr.reasons.join(',') : ''));
                                if (pr.eligibility === 'ready') {
                                    try { const cat = await AO.fetchAvailableModels({ accessToken: tokens.access_token, version, projectId: pr.projectId, proxy }); out.modelsCount = cat.models.length; out.webSearchModelIds = cat.webSearchModelIds; log('可用模型 ' + cat.models.length + ' 个'); } catch (e) { out.modelsError = String(e.message || e).slice(0, 120); }
                                }
                                const now = Math.floor(Date.now() / 1000);
                                const expiresAt = now + tokens.expires_in;
                                AO.saveTokens({ email: EMAIL, refresh_token: tokens.refresh_token, access_token: tokens.access_token, id_token: tokens.id_token, token_type: tokens.token_type, scope: tokens.scope, expires_at: expiresAt,
                                    eligibility: pr.eligibility, project_id: pr.projectId || '', is_gcp_tos: out.isGcpTos, tier_id: out.tierId, validation_required: out.validationRequired, reasons: out.reasons,
                                    models_count: out.modelsCount, hub_version: version, exit: acct.exit, native_profile: nativeId, via: 'antigravity-oauth' });
                                vaultOAuthPayload = {
                                    provider: 'antigravity',
                                    refresh_token: tokens.refresh_token,
                                    access_token: tokens.access_token,
                                    id_token: tokens.id_token || '',
                                    scope: tokens.scope || '',
                                    tier_id: out.tierId || null,
                                    project_id: pr.projectId || null,
                                    eligibility: pr.eligibility || null,
                                    validation_required: out.validationRequired,
                                    models_count: out.modelsCount,
                                    expires_at: expiresAt,
                                };
                                if (process.env.GATEWAY_DIR) {
                                    const file = AO.writeGatewayAuthFile({ dir: process.env.GATEWAY_DIR, email: EMAIL, auth: AO.gatewayAuthJson({ email: EMAIL, tokens, expiresAt, projectId: pr.projectId }) });
                                    log('网关凭据已写 ' + file);
                                }
                                out.ok = pr.eligibility === 'ready';
                                out.stage = 'done';
                                const autoFlow = String(process.env.AUTO_FLOW || '').trim().toLowerCase();
                                const shouldValidate = autoFlow ? autoFlow === 'full' : process.env.AUTO_VALIDATE_AFTER_RT !== '0';
                                if (!out.ok && shouldValidate && pr.validationUrl && process.env.STOP_ON_VERIFY !== '1') {
                                    try {
                                        const AF = await import(ROOT + '/farm/core/antigravity-followup.mjs');
                                        log('OAuth 完成，浏览器不关，直接同会话做 Antigravity 资格验证');
                                        const vRounds = Math.max(1, Number(process.env.VALIDATE_ROUNDS || 3) || 3);
                                        let v = null;
                                        for (let vRound = 1; vRound <= vRounds; vRound += 1) {
                                        v = await AF.runValidationInPage({
                                            page, email: EMAIL, exitSn: acct.exit,
                                            proxy: t.scanner_entry.replace('socks5h://', 'socks5://'),
                                            token: { email: EMAIL, refresh_token: tokens.refresh_token, access_token: tokens.access_token, id_token: tokens.id_token || '', scope: tokens.scope || '', expires_at: expiresAt },
                                            validationUrl: pr.validationUrl, version, log: (m) => log('  ' + m),
                                        });
                                        if (v && v.ok) break;
                                        if (v && /sessionexpired/i.test(String(v.error || v.reason || ''))) { log('验证会话已过期（sessionexpired），停止换码重试'); break; }
                                        if (vRound < vRounds) log('资格验证未过，换新二维码重试 ' + vRound + '/' + (vRounds - 1));
                                        }
                                        if (v.ok) {
                                            out.ok = true; out.eligibility = 'ready'; out.projectId = v.projectId || out.projectId; out.modelsCount = v.modelsCount || out.modelsCount; out.validationRequired = false;
                                            if (vaultOAuthPayload) { vaultOAuthPayload.eligibility = 'ready'; vaultOAuthPayload.validation_required = false; vaultOAuthPayload.models_count = out.modelsCount; }
                                            log('同会话资格验证通过，已回写 ready');
                                        }
                                    } catch (e) {
                                        log('同会话资格验证失败: ' + String((e && e.message) || e).slice(0, 160));
                                    }
                                }
                            }
                        }
                    }
                }
                const eventTs = new Date().toISOString();
                const ledgerEvt = { email: EMAIL, ok: out.ok, stage: out.stage, token: out.token, identity: out.identity, eligibility: out.eligibility, projectId: out.projectId, tierId: out.tierId || '', validationRequired: out.validationRequired, reasons: out.reasons, modelsCount: out.modelsCount, risk: out.risk || '', error: out.error || '', exit: acct.exit, nativeProfile: nativeId };
                AO.recordLedgerEvent(ledgerEvt);
                if (ctx?.vaultClient || isVaultServerMode()) {
                    await pushOrEnqueueIngest({
                        email: EMAIL,
                        acctId: ACCT_PROFILE_ID,
                        rotate: Boolean(vaultOAuthPayload),
                        accountPatch: {
                            lastEvent: 'antigravity-oauth',
                            primaryDeviceId: nativeId,
                            exitSn: acct.exit,
                            exitIp: ip || acct.exitIp || undefined,
                            exitOrg: v.org || acct.exitOrg || undefined,
                            exitCity: v.city || acct.exitCity || undefined,
                            exitCountry: v.country || acct.exitCountry || undefined,
                            ...(out.eligibility ? { eligibility: out.eligibility } : {}),
                            validationRequired: Boolean(out.validationRequired),
                            ...(out.projectId ? { projectId: out.projectId } : {}),
                            ...(typeof out.modelsCount === 'number' && out.eligibility === 'ready' ? { modelsCount: out.modelsCount } : {}),
                            ...(out.risk ? { risk: out.risk } : {}),
                            lastCheckedAt: eventTs,
                        },
                        ...(vaultOAuthPayload ? { oauthToken: vaultOAuthPayload } : {}),
                        events: [{
                            eventType: 'antigravity-oauth',
                            occurredAt: eventTs,
                            payload: {
                                ok: out.ok,
                                stage: out.stage,
                                hasToken: out.token,
                                identity: out.identity,
                                eligibility: out.eligibility,
                                projectId: out.projectId,
                                tierId: out.tierId || '',
                                validationRequired: out.validationRequired,
                                reasons: out.reasons,
                                modelsCount: out.modelsCount,
                                risk: out.risk || '',
                                error: out.error || '',
                                exit: acct.exit,
                                nativeProfile: nativeId,
                            },
                        }],
                    }, { vaultClient: ctx?.vaultClient || null, log }).catch((e) => {
                        log('Vault 同步 antigravity-oauth 失败（已入队/忽略）: ' + String(e?.message || e).slice(0, 120));
                    });
                }

                log('=== ' + EMAIL + ' 反重力授权 ' + (out.ok ? '成功 ✅ 资格 ready' : '未完成: ' + out.stage + (out.eligibility ? '（资格 ' + out.eligibility + '）' : '')) + ' ===');
                if (!out.ok) process.exitCode = 5;
                if (process.env.HOLD === '1' && !leaseRevoked) {
                    const QUIT = '/tmp/hold_quit_' + nativeId;
                    try { fs.rmSync(QUIT, { force: true }); } catch { /* ignore */ }
                    log('浏览器保持打开；退出：touch ' + QUIT);
                    let ticks = 0;
                    while (!fs.existsSync(QUIT) && !leaseRevoked) {
                        await sleep(15000);
                        ticks += 1;
                        if (ticks % 8 === 0) {
                            try {
                                const pg = await session.getPage();
                                await AP.saveLoginState(session, { page: pg, profilesDir });
                                AP.trackGoodStorageState(nativeId, { profilesDir });
                            } catch { /* ignore */ }
                        }
                    }
                    log('收到退出指令，优雅收尾');
                }
            } catch (e) {
                out.stage = out.stage || 'error';
                out.error = String((e && e.message) || e).slice(0, 200);
                log('失败（' + ((e && e.stage) || 'error') + '）: ' + out.error);
                process.exitCode = 6;
                const errTs = new Date().toISOString();
                try { AO.recordLedgerEvent({ email: EMAIL, ok: false, stage: out.stage, token: out.token, identity: out.identity, error: out.error, exit: acct.exit, nativeProfile: nativeId }); } catch { /* ignore */ }
                if (ctx?.vaultClient || isVaultServerMode()) {
                    await pushOrEnqueueIngest({
                        email: EMAIL,
                        acctId: ACCT_PROFILE_ID,
                        accountPatch: { lastEvent: 'antigravity-oauth', lastCheckedAt: errTs },
                        events: [{
                            eventType: 'antigravity-oauth',
                            occurredAt: errTs,
                            payload: { ok: false, stage: out.stage, hasToken: out.token, identity: out.identity, error: out.error, exit: acct.exit, nativeProfile: nativeId },
                        }],
                    }, { vaultClient: ctx?.vaultClient || null, log }).catch(() => {});
                }
            } finally {
                if (cb) { try { cb.close(); } catch { /* ignore */ } }
                if (session) {
                    try { await AP.saveLoginState(session, { page, profilesDir }).catch(() => null); } catch { /* ignore */ }
                    AP.trackGoodStorageState(nativeId, { profilesDir });
                    await session.stop().catch(() => null);
                }
                if (local) { try { local.stop(); } catch { /* ignore */ } }
                log('登录态已保存，浏览器已关');
            }
        }
    );
} catch (err) {
    log('Vault 会话失败: ' + String(err?.message || err).slice(0, 200));
    process.exitCode = err?.status === 409 ? 4 : 6;
}
process.exit(process.exitCode || 0);
