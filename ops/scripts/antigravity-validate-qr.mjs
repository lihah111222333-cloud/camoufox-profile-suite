// antigravity-validate-qr.mjs —— 已完成 Antigravity OAuth 后，用二维码 + 浏览器 B + 新 SIM 过人工验证。
//
// 用法：V_EMAIL=xxx@gmail.com [HOLD=1] [SIGNUP_TRACKING=1] node ops/scripts/antigravity-validate-qr.mjs
// 前置：antigravity-rt.mjs 已给该账号拿到 refresh_token；账号 profile 与出口在账本里。
//
// 流程：读最新 token → ensureProject 取 validationUrl → 打开账号浏览器 → 点 Scan QR code
//       → 解二维码 → 浏览器 B 打开二维码 URL、点 Send SMS、抓目标号码/正文
//       → 读取 phone-api 设备验证用量，排除限额/高频设备 → 用新 SIM 发信
//       → 等页面推进 → finalizeAccountEligibility 回写 ready/项目/模型数 → 结束。
//
// 追踪（SIGNUP_TRACKING=1）：以 flow_type=antigravity_validation 建 run，上传发送与限额事件。
// 本脚本不依赖手机真机扫码；浏览器 B 使用独立新 profile，与账号 A 共用出口 IP。
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = String(process.env.V_EMAIL || '').trim();
if (!EMAIL) { console.error('用法: V_EMAIL=xxx@gmail.com [HOLD=1] [SIGNUP_TRACKING=1] node ops/scripts/antigravity-validate-qr.mjs'); process.exit(2); }

const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const curl = (args) => new Promise((resolve) => {
    const c = spawn('curl', args);
    let s = '';
    c.stdout.on('data', (d) => { s += d; });
    c.on('exit', () => resolve(s));
    c.on('error', () => resolve(''));
});
const jsonFetch = async (url) => { try { return JSON.parse(await curl(['-s', '--max-time', '25', url])); } catch { return null; } };

const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const AO = await import(ROOT + '/farm/core/antigravity-oauth.mjs');
const QR = await import(ROOT + '/farm/core/qr-verify.mjs');
const D = await import(ROOT + '/farm/core/dpv-sms.mjs');
const ST = await import(ROOT + '/farm/core/signup-tracker.mjs');
const L = await import(ROOT + '/farm/core/resource-lock.mjs');
const { resolveFarmStateFile, resolveAccountProfilesDir } = await import(ROOT + '/farm/core/state-dir.mjs');
const { withVaultAccountSession, isVaultServerMode } = await import(ROOT + '/farm/core/vault-session.mjs');
const { pushOrEnqueueIngest } = await import(ROOT + '/farm/core/vault-outbox.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');
const { resolveDefaultHeadless } = await import(ROOT + '/farm/core/env-matrix.js');
const PD = await import(ROOT + '/farm/core/phone-dedupe.mjs');

const PHONE_USAGE_FILE = String(process.env.PHONE_USAGE_FILE || '').trim()
    ? path.resolve(String(process.env.PHONE_USAGE_FILE).trim())
    : resolveFarmStateFile('phone-usage.jsonl');
const VERIFY_EVENTS_FILE = String(process.env.SIGNUP_EVENT_SPOOL || '').trim()
    ? path.resolve(String(process.env.SIGNUP_EVENT_SPOOL).trim())
    : resolveFarmStateFile('verification-events.jsonl');
const TOKEN_FILE = resolveFarmStateFile('antigravity-tokens.jsonl');
const ACCT_PROFILE_ID = AP.profileIdForAccount(EMAIL);

function appendLocalVerificationEvent(spoolFile, body) {
    try {
        const occurredAt = body?.occurred_at || new Date().toISOString();
        fs.mkdirSync(path.dirname(spoolFile), { recursive: true, mode: 0o700 });
        fs.appendFileSync(spoolFile, JSON.stringify({ ts: occurredAt, kind: 'event', run_id: '', ...body, occurred_at: occurredAt }) + '\n', { mode: 0o600 });
    } catch { /* 本地审计写失败不改变主流程 */ }
}

function selectAntigravitySmsDevices({
    devs = [],
    duItems = [],
    recentItems = [],
    env = process.env,
    phoneUsageFile = String(env?.PHONE_USAGE_FILE || '').trim()
        ? path.resolve(String(env.PHONE_USAGE_FILE).trim())
        : resolveFarmStateFile('phone-usage.jsonl', env),
    verifyEventsFile = String(env?.SIGNUP_EVENT_SPOOL || '').trim()
        ? path.resolve(String(env.SIGNUP_EVENT_SPOOL).trim())
        : resolveFarmStateFile('verification-events.jsonl', env),
    nowMs = Date.now(),
} = {}) {
    const devWindowHours = Math.max(1, Math.min(24 * 365, Number(env.SMS_DEVICE_WINDOW_HOURS || env.SIGNUP_USAGE_HOURS || 168) || 168));
    const devVerifyLimit = Math.max(1, Number(env.SMS_DEVICE_VERIFY_LIMIT || 2) || 2);
    const devCutoff = nowMs - devWindowHours * 3600 * 1000;

    const serverUsage = new Map();
    if (Array.isArray(duItems)) {
        const add = (key, rec) => {
            if (key !== undefined && key !== null && String(key).trim()) {
                serverUsage.set(String(key).trim(), rec);
            }
        };
        for (const item of duItems) {
            if (!item || typeof item !== 'object') continue;
            const byFlow = Array.isArray(item.by_flow) ? item.by_flow : [];
            const flowVerified = byFlow.reduce((sum, z) => sum + Number(z?.verified ?? z?.page_advanced ?? z?.verified_count ?? 0), 0);
            const flowQuota = byFlow.reduce((sum, z) => sum + Number(z?.quota || 0), 0);
            const topVerified = Number(item.verified ?? item.page_advanced ?? item.verified_count ?? 0);
            const rec = {
                sent: Number(item.sent || 0),
                received: Number(item.received || 0),
                quota: Math.max(Number(item.quota || 0), flowQuota),
                verified: Math.max(topVerified, flowVerified),
                by_flow: byFlow,
                lastQuotaAt: Date.parse(String(item.last_quota_at || '')) || 0,
            };
            add(item.device_number, rec);
            add(item.sys_device_uid, rec);
            add(item.device_id, rec);
            add(item.sn, rec);
        }
    }

    const sendUseCount = new Map();
    try {
        for (const r of (Array.isArray(PD.readPhoneUsage()) ? PD.readPhoneUsage() : [])) {
            if (String(r.kind || '') !== 'send') continue;
            for (const k of [r.device, r.device_id, r.deviceId, r.sys_device_uid]) if (k) sendUseCount.set(String(k), (sendUseCount.get(String(k)) || 0) + 1);
        }
    } catch { /* ignore */ }
    const localUsage = new Map();
    const badDevs = new Set();
    const sentDevs = new Set();
    for (const x of (Array.isArray(recentItems) ? recentItems : [])) {
        if (!x || typeof x !== 'object') continue;
        const key = String(x.device_number || x.sys_device_uid || '');
        if (!key) continue;
        localUsage.set(key, (localUsage.get(key) || 0) + 1);
        // 有 phone-edge 发送任务记录就算有发送记录；delivered 只是任务终态之一。
        sentDevs.add(key);
        if (/smc_unreachable|not_transmitted|device_no_sim|bridge_timeout/i.test(String(x.result_message || ''))) badDevs.add(key);
    }
    try {
        const cdH = Number(env?.SMS_SMC_COOLDOWN_H || 72) || 72;
        for (const line of fs.readFileSync(phoneUsageFile, 'utf8').split('\n')) {
            if (!line.trim()) continue;
            try {
                const j = JSON.parse(line);
                if (!/smc_unreachable|not_transmitted|device_no_sim/i.test(String(j.result || ''))) continue;
                const ts = Date.parse(j.ts || '');
                if (Number.isFinite(ts) && nowMs - ts > cdH * 3600 * 1000) continue;
                for (const k of [j.device, j.device_id, j.deviceId, j.sim]) if (k) badDevs.add(String(k));
            } catch { /* ignore */ }
        }
    } catch { /* ignore */ }

    const quotaCooldownH = Math.max(1, Number(env.SMS_QUOTA_COOLDOWN_H || 72) || 72);
    const quotaCooldownMs = quotaCooldownH * 3600 * 1000;
    const quota7d = new Set();
    const spoolEventsByKey = new Map();
    const usageEventsByKey = new Map();
    const seenEventIds = new Set();

    try {
        for (const line of fs.readFileSync(verifyEventsFile, 'utf8').split('\n')) {
            if (!line.trim()) continue;
            try {
                const j = JSON.parse(line);
                if (!j || typeof j !== 'object' || Array.isArray(j)) continue;
                const evId = String(j.event_id || j.eventId || '').trim();
                if (evId) {
                    if (seenEventIds.has(evId)) continue;
                    seenEventIds.add(evId);
                }
                const ts = Date.parse(String(j.occurred_at || j.occurredAt || j.ts || ''));
                if (!Number.isFinite(ts) || ts < devCutoff || ts > nowMs + 60_000) continue;
                const keys = [...new Set(
                    [j.device_id, j.deviceId, j.sender_device_id, j.senderDeviceId, j.scan_device_sn, j.scanDeviceSn, j.device]
                        .map((v) => String(v || '').trim())
                        .filter(Boolean)
                )];
                if (!keys.length) continue;
                const evType = String(j.event_type || j.eventType || '').trim();
                const reason = String(j.reason || '').trim();
                if (evType === 'quota' || evType === 'device_attempt') {
                    const isQuotaEv = evType === 'quota' || /quota/i.test(reason);
                    if (isQuotaEv && Number.isFinite(ts) && ts < nowMs - quotaCooldownMs) { /* 超 24h quota 放行 */ } else { for (const k of keys) quota7d.add(k); }
                } else if (evType === 'page_advanced' && reason === 'verified') {
                    const evObj = {
                        tsMs: ts,
                        taskId: String(j.sms_task_id || j.taskId || '').trim(),
                        target: String(j.target_number || j.targetNumber || '').trim(),
                    };
                    for (const k of keys) {
                        if (!spoolEventsByKey.has(k)) spoolEventsByKey.set(k, []);
                        spoolEventsByKey.get(k).push(evObj);
                    }
                }
            } catch { /* ignore */ }
        }
    } catch { /* ignore */ }

    try {
        for (const line of fs.readFileSync(phoneUsageFile, 'utf8').split('\n')) {
            if (!line.trim()) continue;
            try {
                const j = JSON.parse(line);
                if (!j || typeof j !== 'object' || Array.isArray(j)) continue;
                if (j.kind === 'send' && j.device) {
                    localUsage.set(String(j.device), (localUsage.get(String(j.device)) || 0) + 1);
                    sentDevs.add(String(j.device));
                }
                const keys = [...new Set(
                    [j.device_id, j.deviceId, j.device]
                        .map((v) => String(v || '').trim())
                        .filter(Boolean)
                )];
                if (!keys.length) continue;
                const ts = Date.parse(String(j.occurred_at || j.occurredAt || j.ts || ''));
                if (Number.isFinite(ts) && (ts < devCutoff || ts > nowMs + 60_000)) continue;
                const kind = String(j.kind || '').trim();
                const resStr = String(j.result || '').trim();
                if (kind === 'quota' || kind === 'device_attempt' || resStr === 'device-quota' || resStr === 'delivered-not-advanced') {
                    const isQuotaEv2 = kind === 'quota' || /quota/i.test(resStr);
                    const tsEv2 = Number.isFinite(ts) ? ts : 0;
                    if (isQuotaEv2 && tsEv2 && (nowMs - tsEv2) >= quotaCooldownMs) { /* 超 24h quota 放行 */ } else { for (const k of keys) quota7d.add(k); }
                } else if (
                    (kind === 'page_advanced' && (!j.reason || String(j.reason) === 'verified'))
                    || resStr === 'page-advanced'
                ) {
                    const taskId = String(j.task_id || j.taskId || '').trim();
                    const target = String(j.target || j.phone || j.phoneE164 || '').trim();
                    const isDup = keys.some((k) => (spoolEventsByKey.get(k) || []).some((sp) => {
                        if (taskId && sp.taskId && taskId === sp.taskId) return true;
                        if (Number.isFinite(ts) && Math.abs(ts - sp.tsMs) <= 5000) {
                            if (!target || !sp.target || target === sp.target) return true;
                        }
                        return false;
                    }));
                    if (!isDup) {
                        const evObj = { tsMs: ts, taskId, target };
                        for (const k of keys) {
                            if (!usageEventsByKey.has(k)) usageEventsByKey.set(k, []);
                            usageEventsByKey.get(k).push(evObj);
                        }
                    }
                }
            } catch { /* ignore */ }
        }
    } catch { /* ignore */ }

    const keyOf = (x) => String(x.device_number || x.sys_device_uid || x.sn || x.device_id || '');
    const devKeysOf = (x) => [...new Set([x.device_id, x.device_number, x.sys_device_uid, x.sn].map((v) => String(v || '').trim()).filter(Boolean))];
    const verifiedCountOf = (x) => {
        const distinctLocal = new Set();
        let maxSrv = 0;
        const cut = nowMs - Math.max(1, Number(env.SMS_QUOTA_COOLDOWN_H || 72) || 72) * 3600 * 1000;
        for (const k of devKeysOf(x)) {
            for (const ev of (spoolEventsByKey.get(k) || [])) { if (!(Number.isFinite(ev.tsMs) && ev.tsMs < cut)) distinctLocal.add(ev); }
            for (const ev of (usageEventsByKey.get(k) || [])) { if (!(Number.isFinite(ev.tsMs) && ev.tsMs < cut)) distinctLocal.add(ev); }
            const s = serverUsage.get(k);
            if (s && Number(s.verified || 0) > maxSrv) maxSrv = Number(s.verified || 0);
        }
        return Math.max(distinctLocal.size, maxSrv);
    };

    const preferred = String(env.AG_PREFERRED_SIM || '').split(',').map((x) => x.trim()).filter(Boolean);
    const excluded = new Set(String(env.AG_EXCLUDE_SIM || '').split(',').map((x) => x.trim()).filter(Boolean));
    const countryList = String(env.AG_SIM_COUNTRY || 'VN').toUpperCase().split(',').map((x) => x.trim()).filter(Boolean);
    const allowAnyCountry = !countryList.length || countryList.includes('ANY') || countryList.includes('ALL');
    const country = countryList[0] || 'VN';
    const maxUses = Number(env.SMS_MAX_USES || 5);
    // Google 可能按 SIM 手机号累计验证历史；号码历史有 skipped-blocked/rejected/used-too-many 时，整台设备排除。
    const phoneRecords = PD.readPhoneUsage();
    const blockedPhones = new Set();
    for (const x of (Array.isArray(devs) ? devs : [])) {
        const p = String(x && x.sim_phone_number || '').trim();
        if (p && PD.isPhoneBlocked(p, { records: phoneRecords })) blockedPhones.add(p);
    }

    const usable = (Array.isArray(devs) ? devs : []).filter((x) => {
        if (!x || typeof x !== 'object') return false;
        const k = keyOf(x);
        const keys = devKeysOf(x);
        if (!k || keys.some((dk) => excluded.has(dk)) || x.online === false || x.frozen === true) return false;
        if (!String(x.sim_phone_number || '').trim()) return false;
        if (blockedPhones.has(String(x.sim_phone_number || '').trim())) return false;
        if (!allowAnyCountry && !countryList.includes(String(x.country_code || '').toUpperCase())) return false;
        if (keys.some((dk) => badDevs.has(dk) || quota7d.has(dk))) return false;
        if (keys.some((dk) => { const u = serverUsage.get(dk); if (!u || Number(u.quota || 0) <= 0) return false; const tq = Number(u.lastQuotaAt || 0); return !tq || (nowMs - tq < quotaCooldownMs); })) return false;
        if (verifiedCountOf(x) >= devVerifyLimit) return false;
        const localCnt = Math.max(0, ...keys.map((dk) => localUsage.get(dk) || 0));
        if (localCnt >= maxUses) return false;
        const allUseCnt = Math.max(0, ...keys.map((dk) => sendUseCount.get(dk) || 0));
        if (allUseCnt >= maxUses) return false;
        return true;
    });

    // 过滤后随机打散，能发的设备里随机挑。
    usable.sort(() => Math.random() - 0.5);
    const pref = preferred.map((sn) => usable.find((x) => devKeysOf(x).includes(sn))).filter(Boolean);
    const ordered = [
        ...pref,
        ...usable.filter((x) => !pref.includes(x)),
    ];
    return { ordered, serverUsage, verifiedCountOf, keyOf, country, preferred, devWindowHours, devVerifyLimit };
}

function readLatestTokenFromStateDir(email) {
    let out = null;
    try {
        for (const line of fs.readFileSync(TOKEN_FILE, 'utf8').split('\n')) {
            if (!line.trim()) continue;
            try {
                const j = JSON.parse(line);
                if (String(j.email || '').toLowerCase() === String(email || '').toLowerCase()) out = { ...(out || {}), ...j };
            } catch { /* 坏行跳过 */ }
        }
    } catch { /* 文件不存在 */ }
    return out || AO.latestTokens(email);
}

function buildOAuthTokenPayload(tokRow, fin = null) {
    if (!tokRow || (!tokRow.refresh_token && !tokRow.access_token)) return null;
    return {
        provider: 'antigravity',
        refresh_token: tokRow.refresh_token || '',
        access_token: tokRow.access_token || '',
        id_token: tokRow.id_token || '',
        scope: tokRow.scope || '',
        tier_id: tokRow.tier_id || null,
        project_id: (fin && fin.projectId) || tokRow.project_id || null,
        eligibility: (fin && fin.eligibility) || tokRow.eligibility || null,
        validation_required: fin ? Boolean(fin.validationRequired) : Boolean(tokRow.validation_required),
        models_count: typeof (fin?.modelsCount) === 'number'
            ? fin.modelsCount
            : (typeof tokRow.models_count === 'number' ? tokRow.models_count : null),
        expires_at: tokRow.expires_at || null,
    };
}

let leaseRevoked = false;
try {
    await withVaultAccountSession(
        {
            email: EMAIL,
            actor: 'antigravity-validate-qr',
            deviceId: process.env.NATIVE_PROFILE_ID || null,
            log,
            onLeaseRevoked: () => {
                leaseRevoked = true;
                log('⚠ Vault 租约被吊销，准备优雅收尾');
            },
        },
        async (ctx) => {
            let tok = readLatestTokenFromStateDir(EMAIL);
            if ((!tok || !tok.access_token) && ctx?.vaultClient && typeof ctx.vaultClient.revealSecret === 'function') {
                try {
                    const sec = await ctx.vaultClient.revealSecret(EMAIL, 'oauth_rt');
                    const rt = String(sec?.value || sec?.secret || sec?.refresh_token || '').trim();
                    if (rt) {
                        const vaultExitSn = String(ctx?.account?.exit_sn || ctx?.account?.exitSn || ctx?.account?.exit?.sn || '').trim();
                        const vaultNative = String(ctx?.account?.primary_device_id || ctx?.account?.primaryDeviceId || ctx?.account?.device?.primaryNativeProfileId || ctx?.deviceId || '').trim();
                        tok = {
                            ...(tok || {}),
                            email: EMAIL,
                            refresh_token: rt,
                            exit: (tok && tok.exit) || vaultExitSn,
                            native_profile: (tok && tok.native_profile) || vaultNative,
                        };
                    }
                } catch { /* ignore */ }
            }
            if (!tok || (!tok.access_token && !tok.refresh_token)) {
                console.error('没有该账号的 Antigravity token，先跑 antigravity-rt.mjs');
                process.exitCode = 2;
                return;
            }

            const vaultExitSn = String(ctx?.account?.exit_sn || ctx?.account?.exitSn || ctx?.account?.exit?.sn || '').trim();
            const exitSn = vaultExitSn || tok.exit || '';
            let tunnels = [];
            for (let i = 0; i < 6 && !tunnels.length; i += 1) {
                tunnels = (await jsonFetch(EDGE + '/api/v1/frontend/tunnels?limit=1000'))?.items || [];
                if (!tunnels.length) await sleep(3000);
            }
            let t = tunnels.find((x) => x.sn === exitSn);
            if (!t || !t.scanner_entry) {
                const one = await jsonFetch(EDGE + '/api/v1/frontend/tunnels/' + encodeURIComponent(exitSn));
                if (one && one.scanner_entry) t = one;
            }
            if (!t || !t.scanner_entry) { console.error('账号出口不可用: ' + (exitSn || '(空)')); process.exitCode = 3; return; }
            const proxy = t.scanner_entry.replace('socks5h://', 'socks5://');
            const exitIp = (await curl(['-s', '--max-time', '10', '-x', t.scanner_entry, 'https://api.ipify.org'])).trim();

            const profilesDir = ctx?.profileDir ? path.dirname(ctx.profileDir) : resolveAccountProfilesDir();
            const vaultPrimaryDev = String(ctx?.account?.primary_device_id || ctx?.account?.primaryDeviceId || ctx?.account?.device?.primaryNativeProfileId || '').trim();
            const targetNativeId = process.env.NATIVE_PROFILE_ID || vaultPrimaryDev || tok.native_profile || ctx?.deviceId || null;
            const existingProfiles = AP.listNativeProfiles(ACCT_PROFILE_ID, { profilesDir });
            const hasExistingProfile = Boolean(
                (targetNativeId && fs.existsSync(path.join(profilesDir, targetNativeId, 'profile.json')))
                || existingProfiles.length > 0
            );
            const expectedIdentitySha256 = ctx?.expectedIdentitySha256 || ctx?.bundle?.identitySha256 || null;
            const acctCountryHint = String(ctx?.account?.exit_country || ctx?.account?.exitCountry || tok?.exit_country || '').trim().toUpperCase();
            // 账号 A 复用已有 profile 时绝不传硬编码 locale/timezoneId/os/window 覆盖冻结指纹
            const P_A = hasExistingProfile
                ? {
                    firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
                    ...(expectedIdentitySha256 ? { expectedIdentitySha256 } : {}),
                }
                : {
                    os: 'windows',
                    geoip: false,
                    humanize: false,
                    window: [1360, 900],
                    ...(/^[A-Z]{2}$/.test(acctCountryHint) ? { country: acctCountryHint } : {}),
                    firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
                    ...(expectedIdentitySha256 ? { expectedIdentitySha256 } : {}),
                };
            // 浏览器 B 是一次性独立读码器，使用默认配置
            const P_B = { os: 'windows', geoip: false, humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };

            let tracker = null;
            try {
                if (process.env.SIGNUP_TRACKING === '1') {
                    tracker = ST.createSignupTracker({ edgeBase: EDGE, log, flowType: 'antigravity_validation' });
                    if (tracker && tracker.enabled) {
                        tracker.start({ flowType: 'antigravity_validation', email: EMAIL, profileId: targetNativeId || '', exitSn: t.sn, exitIp, scanSn: process.env.AG_SCAN_DEVICE_SN || '', scanClientId: 'browser-b' });
                    }
                }
            } catch (e) { log('追踪初始化失败（继续）: ' + String((e && e.message) || e).slice(0, 120)); tracker = null; }

            let local = null;
            const fallbackRemoteProxy = AO.normalizeCurlProxy(t.scanner_entry, { requireProxy: true, targetUrl: 'https://oauth2.googleapis.com/token' });
            try {
                local = await AO.startLocalProxy(t.scanner_entry, { log });
            } catch (e) {
                log('本地代理桥接未就绪，改走远程 SOCKS5h 隧道代理（严禁直连物理出口）: ' + String((e && e.message) || e).slice(0, 120));
                const probe = await AO.curlRequest({ url: 'https://api.ipify.org', proxy: fallbackRemoteProxy, requireProxy: true, timeoutMs: 12 });
                if (!probe.ok || !probe.body.trim()) {
                    log('账号绑定代理隧道已断流或不可达，触发断流保护中止（阻断物理出口）');
                    process.exitCode = 5;
                    return;
                }
            }
            const apiProxy = local ? local.url : fallbackRemoteProxy;
            let session = null;
            let pa = null;
            let nativeId = targetNativeId || ACCT_PROFILE_ID;
            let sendLock = null;
            try {
                const nowSec = Math.floor(Date.now() / 1000);
                if (tok.refresh_token && (!tok.access_token || (Number(tok.expires_at || 0) > 0 && Number(tok.expires_at) <= nowSec + 60))) {
                    const refreshed = await AO.refreshAccessToken({ refreshToken: tok.refresh_token, proxy: apiProxy, requireProxy: true });
                    tok = {
                        ...tok,
                        access_token: refreshed.access_token,
                        refresh_token: refreshed.refresh_token || tok.refresh_token,
                        id_token: refreshed.id_token || tok.id_token || '',
                        scope: refreshed.scope || tok.scope || '',
                        expires_at: Math.floor(Date.now() / 1000) + Number(refreshed.expires_in || 3600),
                    };
                }
                let pr = null;
                try {
                    pr = await AO.ensureProject({ accessToken: tok.access_token, version: tok.hub_version || '1.5.31', proxy: apiProxy, requireProxy: true, log: (m) => log(m) });
                } catch (e) {
                    log('ensureProject 失败: ' + String((e && e.message) || e).slice(0, 160));
                    process.exitCode = 4;
                    return;
                }
                if (pr.eligibility === 'ready') {
                    const fin = await AO.finalizeAccountEligibility({ email: EMAIL, version: tok.hub_version || '1.5.31', proxy: apiProxy, requireProxy: true, log: (m) => log(m), tokenRecord: tok }).catch((e) => ({ ok: false, error: String(e.message || e).slice(0, 120) }));
                    log('已经是 ready，已回写 token 状态: ' + JSON.stringify(fin));
                    const updatedTok = readLatestTokenFromStateDir(EMAIL) || tok;
                    const nowIso = new Date().toISOString();
                    if (ctx?.vaultClient || isVaultServerMode()) {
                        await pushOrEnqueueIngest({
                            email: EMAIL,
                            acctId: ACCT_PROFILE_ID,
                            rotate: true,
                            accountPatch: {
                                lastEvent: 'antigravity-validation-ready',
                                eligibility: 'ready',
                                validationRequired: false,
                                projectId: fin?.projectId || pr.projectId || undefined,
                                modelsCount: typeof fin?.modelsCount === 'number' ? fin.modelsCount : undefined,
                                lastCheckedAt: nowIso,
                            },
                            oauthToken: buildOAuthTokenPayload(updatedTok, fin) || undefined,
                            events: [{
                                eventType: 'antigravity-validation',
                                occurredAt: nowIso,
                                payload: { status: 'already_ready', eligibility: 'ready', projectId: fin?.projectId || pr.projectId || '', modelsCount: fin?.modelsCount ?? null, exitSn: t.sn, exitIp },
                            }],
                        }, { vaultClient: ctx?.vaultClient || null, log }).catch(() => {});
                    }
                    if (tracker && tracker.enabled) { tracker.finish('succeeded'); await tracker.flush(1500); }
                    return;
                }
                if (!pr.validationUrl) { log('后端没有返回 validationUrl | eligibility=' + pr.eligibility); process.exitCode = 5; return; }

                const r = await AP.openAccountBrowser({
                    email: EMAIL,
                    proxy,
                    options: P_A,
                    log,
                    nativeProfileId: targetNativeId,
                    profilesDir,
                });
                session = r.session;
                nativeId = r.nativeProfileId;
                pa = await session.getPage();
                await pa.goto(pr.validationUrl, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
                await pa.waitForTimeout(10000);
                const readPage = async () => ({
                    path: await pa.evaluate(() => location.pathname).catch(() => ''),
                    text: await pa.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ')).catch(() => ''),
                });
                let info = await readPage();
                log('验证页: ' + info.path + ' | ' + info.text.slice(0, 220));
                if (/used too many times|Try using another device/i.test(info.text)) {
                    // 配额页的返回入口在当前 URL 历史里，先点 Go back 再观察是否回到选择/二维码页。
                    const gb = pa.getByText('Go back', { exact: true }).last();
                    if (await gb.count().catch(() => 0)) { await gb.click().catch(() => {}); log('点了 Go back'); await pa.waitForTimeout(8000); info = await readPage(); }
                }
                if (!/uplevelingstep|challenge\/iap|devicephoneverification/i.test(info.path)) throw new Error('不是预期的验证选择页: ' + info.path);
                const scan = pa.getByText('Scan QR code', { exact: false }).first();
                const atQr = /challenge\/iap\/qrcode/i.test(info.path);
                if (await scan.count().catch(() => 0)) {
                    await scan.click().catch(() => {});
                    log('已点 Scan QR code');
                    await pa.waitForTimeout(7000);
                } else if (atQr) {
                    log('已在二维码页，直接提取二维码');
                } else {
                    throw new Error('找不到 Scan QR code');
                }
                const qrUrl = await QR.waitForQr(pa, { log });
                if (!qrUrl) throw new Error('没有解出验证二维码');
                log('二维码已解出，准备用浏览器 B 打开');
                let B = null;
                let target = null;
                for (let attempt = 1; attempt <= 2 && !target; attempt += 1) {
                    B = await createAndStartProfile('agvcB' + Date.now() + '-' + process.pid + '-' + attempt, proxy, { ...P_B, headless: resolveDefaultHeadless() });
                    try {
                        const pb = await B.getPage();
                        target = await D.captureSmsTarget(pb, qrUrl, { log: (m) => log('[B] ' + m) });
                        if (!target) {
                            const bt = await pb.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => '');
                            log('[B] 未抓到目标；页面: ' + bt);
                        }
                    } catch (e) { log('[B] 异常: ' + String((e && e.message) || e).slice(0, 120)); }
                    if (!target) { try { if (B) await B.stop(); } catch {} B = null; }
                }
                if (!target) throw new Error('浏览器 B 没有抓到目标号码/正文');
                log('抓到目标号码 ' + target.number + ' | 正文长度 ' + target.body.length);
                // 全局窗口：从抓到二维码目标号起计时，超窗不再换设备（二维码/会话会过期）
                if (tracker && tracker.enabled) tracker.stage('qr_target_captured');

                // 读取服务端设备验证用量（默认 168h = 7 天）与本地 page_advanced(reason=verified)：quota 及 7d >= 2 次成功验证设备排除。
                const hours = Math.max(1, Math.min(2160, Number(process.env.SIGNUP_USAGE_HOURS || 24) || 24));
                const du = await jsonFetch(EDGE + '/api/v1/frontend/device-usage?hours=' + hours + '&limit=1000');
                const recent = (await jsonFetch(EDGE + '/api/v1/sms/tasks?limit=300')) || {};
                // SMS 设备国家默认跟随账号出口国家；可用 AG_SIM_COUNTRY 显式覆盖。
                let smsCountry = String(process.env.AG_SIM_COUNTRY || '').trim().toUpperCase();
                if (!smsCountry) {
                    smsCountry = String(ctx?.account?.exit?.country || ctx?.account?.exitCountry || '').trim().toUpperCase();
                    if (!smsCountry) {
                        const meta = await AP.exitMeta(exitIp);
                        smsCountry = String(meta?.country || 'VN').trim().toUpperCase();
                    }
                }
                if (!/^[A-Z]{2}$/.test(smsCountry)) smsCountry = 'VN';
                const smsEnv = { ...process.env, AG_SIM_COUNTRY: smsCountry };
                let devs = [];
                for (let attempt = 1; attempt <= 6; attempt += 1) {
                    const sj = await jsonFetch(EDGE + '/api/v1/sms/sendable-devices?channel=sms&limit=2000');
                    devs = (sj && sj.devices) || [];
                    if (devs.length) break;
                    log('设备列表为空（edge 502/抖动），5 秒后重试 ' + attempt + '/6');
                    await sleep(5000);
                }
                const { ordered, serverUsage, keyOf, country, preferred, devVerifyLimit } = selectAntigravitySmsDevices({
                    devs,
                    duItems: du && Array.isArray(du.items) ? du.items : [],
                    recentItems: recent.items || recent.tasks || [],
                    env: smsEnv,
                });
                if (serverUsage.size) log('服务端设备验证用量 ' + serverUsage.size + ' 个键（窗口 ' + hours + 'h，7d 成功验证上限 ' + devVerifyLimit + ' 次）');
                log('可用设备 ' + ordered.length + ' 台（国家 ' + country + '，配额与 7d>=' + devVerifyLimit + ' 验证设备已排除，优先 ' + preferred.join(',') + '）');
                if (!ordered.length) throw new Error('没有可用发送设备');
                let sent = null;
                let landed = '';
                let stopReason = '';
                let tid = '';
                let taskStatus = '';
                const vaultEvents = [];
                const vaultPhoneUsage = [];
                const attemptRecorded = new Set();
                const recordDeviceAttempt = ({ dev, sn, tid: atid, taskStatus: ats, reason, text = '' }) => {
                    if (!atid || attemptRecorded.has(String(atid))) return;
                    attemptRecorded.add(String(atid));
                    const at = new Date().toISOString();
                    const attemptDevId = dev.device_id || sn;
                    appendLocalVerificationEvent(VERIFY_EVENTS_FILE, {
                        event_type: 'device_attempt', flow_type: 'antigravity_validation',
                        device_id: attemptDevId || undefined, sender_device_id: attemptDevId || undefined,
                        sms_task_id: String(atid), target_number: target.number, task_status: ats || undefined,
                        scope: 'unknown', reason, exit_ip: exitIp, evidence_excerpt: text.slice(0, 500), occurred_at: at,
                    });
                    if (tracker && tracker.enabled) {
                        tracker.event({ eventType: 'device_attempt', deviceId: attemptDevId || undefined, senderDeviceId: attemptDevId || undefined, targetNumber: target.number, scope: 'unknown', reason, flowType: 'antigravity_validation', exitIp, taskId: String(atid), evidenceExcerpt: text.slice(0, 500), occurredAt: at });
                    }
                    vaultEvents.push({ eventType: 'device_attempt', occurredAt: at, payload: { device_id: attemptDevId, sender_device_id: attemptDevId, target_number: target.number, reason, flow_type: 'antigravity_validation', exit_ip: exitIp, task_id: String(atid), task_status: ats || '', evidence_excerpt: text.slice(0, 500) } });
                    vaultPhoneUsage.push({ phoneE164: target.number, kind: 'device_attempt', deviceId: String(attemptDevId || ''), ok: false, detail: { result: 'device-attempt', device: sn, flow_type: 'antigravity_validation', exit_ip: exitIp, task_status: ats }, occurredAt: at });
                    log('设备 ' + sn + ' 记为失败尝试: ' + reason + ' (' + (ats || 'unknown') + ')');
                };
                const maxVerifyDevices = Math.max(1, Number(process.env.SMS_MAX_DEVICES || 2) || 2);
                const perDeviceMs = Math.max(10000, Number(process.env.SEND_CONFIRM_MS || 90000) || 90000);
                const deliveredWaitMs = Math.max(1000, Number(process.env.DELIVERED_CONFIRM_MS || 120000) || 120000);
                let quotaRetryUsed = false;
                for (let devIdx = 0; devIdx < ordered.length && devIdx < maxVerifyDevices + (quotaRetryUsed ? 1 : 0); devIdx += 1) {
                    const dev = ordered[devIdx];
                    const sn = keyOf(dev);
                    const lk = await L.acquireResource(L.lockKeys.smsDevice(dev.device_id || sn), { ttlMs: 10 * 60 * 1000, meta: { role: 'send', flow: 'antigravity_validation', account: EMAIL, device: sn } });
                    if (!lk) { log('设备 ' + sn + ' 正被其他并发任务占用，跳过'); continue; }
                    const rr = await D.sendSmsViaEdge(EDGE, { sn, number: target.number, body: target.body });
                    log('发信 ' + sn + ' → http=' + rr.status);
                    if (!rr.ok) { await lk.release(); continue; }
                    sent = { dev, sn, rr };
                    sendLock = lk;
                    tid = String(rr.data && (rr.data.task_id || rr.data.id) || '');
                    taskStatus = '';
                    if (tracker && tracker.enabled && tid) {
                        tracker.sms({ direction: 'sent', deviceId: dev.device_id || undefined, taskId: tid, phoneNumber: target.number, taskStatus: 'pending', matchMethod: 'task_id' });
                    }
                    log('短信任务已建 ' + tid + '，等待页面推进（同一浏览器，不重开）');
                    let deadline = Date.now() + perDeviceMs;
                    let deliveredExtended = false;
                    for (let i = 1; Date.now() < deadline && !leaseRevoked; i += 1) {
                        await pa.waitForTimeout(4000);
                        info = await readPage();
                        if (/used too many times for verification|Try using another device to verify/i.test(info.text)) { stopReason = 'device-quota'; break; }
                        if (/Take a selfie with your phone/i.test(info.text) && /Verify your info/i.test(info.text)) { stopReason = 'selfie-required'; break; }
                        if (/couldn['’]t verify|Something went wrong/i.test(info.text)) { stopReason = 'verify-failed'; break; }
                        if (!/uplevelingstep|challenge\/iap|devicephoneverification/i.test(info.path)) { landed = info.path; break; }
                        if (tid) {
                            const ts = await D.waitSmsResult(EDGE, tid, { timeoutMs: 2000, stepMs: 1000 }).catch(() => null);
                            if (ts && ts.status) taskStatus = String(ts.status);
                            if (taskStatus === 'delivered' && !deliveredExtended) {
                                deliveredExtended = true;
                                const extended = Date.now() + deliveredWaitMs;
                                if (extended > deadline) {
                                    deadline = extended;
                                    log('短信 delivered → 截止延长到 ' + new Date(deadline).toISOString().slice(11, 19) + '（delivered 后再等 ' + Math.round(deliveredWaitMs / 1000) + ' 秒）');
                                }
                            }
                            if (taskStatus === 'failed') break;
                        }
                        if (i % 5 === 0) log('等待页面推进... ' + info.path);
                    }
                    if (landed) break;
                    if (stopReason === 'device-quota') {
                        recordDeviceAttempt({ dev, sn, tid, taskStatus, reason: 'device-quota', text: info.text });
                        try { await lk.release(); } catch { /* ignore */ }
                        if (sendLock === lk) sendLock = null;
                        log('设备 ' + sn + ' 报 device-quota，结束本轮换新二维码');
                        break;
                    }
                    if (stopReason) break;
                    const reason = taskStatus === 'failed' ? 'sms-failed' : (taskStatus === 'delivered' ? 'delivered-not-advanced' : 'not-verified');
                    recordDeviceAttempt({ dev, sn, tid, taskStatus, reason, text: info.text });
                    try { await lk.release(); } catch { /* ignore */ }
                    if (sendLock === lk) sendLock = null;
                    log('设备 ' + sn + ' 未成功，继续换下一台发送');
                }
                if (!sent) throw new Error('发送设备都未能建单');
                if (!landed && stopReason && stopReason !== 'device-quota' && sent) {
                    recordDeviceAttempt({ dev: sent.dev, sn: sent.sn, tid, taskStatus, reason: stopReason, text: info.text });
                }
                const occurredAt = new Date().toISOString();
                if (stopReason === 'device-quota') {
                    const quotaDevId = sent.dev.device_id || sent.sn;
                    if (tracker && tracker.enabled) {
                        tracker.quota({ deviceId: quotaDevId || undefined, senderDeviceId: quotaDevId || undefined, targetNumber: target.number, scope: 'unknown', reason: 'device_quota', flowType: 'antigravity_validation', exitIp, taskId: tid ? String(tid) : undefined, evidenceExcerpt: info.text.slice(0, 500), occurredAt });
                    } else {
                        appendLocalVerificationEvent(VERIFY_EVENTS_FILE, {
                            event_type: 'quota',
                            flow_type: 'antigravity_validation',
                            device_id: quotaDevId || undefined,
                            sender_device_id: quotaDevId || undefined,
                            sms_task_id: tid ? String(tid) : undefined,
                            target_number: target.number,
                            scope: 'unknown',
                            reason: 'device_quota',
                            exit_ip: exitIp,
                            evidence_excerpt: info.text.slice(0, 500),
                            occurred_at: occurredAt,
                        });
                    }
                    vaultEvents.push({
                        eventType: 'quota',
                        occurredAt,
                        payload: {
                            device_id: sent.dev.device_id || sent.sn,
                            sender_device_id: sent.dev.device_id || sent.sn,
                            target_number: target.number,
                            reason: 'device_quota',
                            flow_type: 'antigravity_validation',
                            exit_ip: exitIp,
                            task_id: tid ? String(tid) : null,
                            evidence_excerpt: info.text.slice(0, 500),
                        },
                    });
                    vaultPhoneUsage.push({
                        phoneE164: target.number,
                        kind: 'quota',
                        deviceId: String(sent.dev.device_id || sent.sn || ''),
                        ok: false,
                        detail: { result: 'device-quota', device: sent.sn, flow_type: 'antigravity_validation', exit_ip: exitIp },
                        occurredAt,
                    });
                    log('验证页报告设备配额');
                } else if (stopReason) {
                    log('验证停止: ' + stopReason + ' | ' + info.path);
                } else if (landed) {
                    log('页面已推进: ' + landed);
                } else {
                    log('页面等待超时: ' + info.path);
                }

                let fin = null;
                if (landed) {
                    try { fin = await AO.finalizeAccountEligibility({ email: EMAIL, version: tok.hub_version || '1.5.31', proxy: apiProxy, requireProxy: true, log: (m) => log('复核: ' + m), tokenRecord: tok }); } catch (e) { fin = { ok: false, error: String(e.message || e).slice(0, 140) }; }
                    log('复核并回写资格: ' + JSON.stringify(fin));
                }
                if (landed && fin && fin.eligibility === 'ready') {
                    const verifiedAt = new Date().toISOString();
                    const verifiedDevId = sent.dev.device_id || sent.sn;
                    if (tracker && tracker.enabled) {
                        tracker.event({ eventType: 'page_advanced', deviceId: verifiedDevId || undefined, senderDeviceId: verifiedDevId || undefined, targetNumber: target.number, scope: 'target', reason: 'verified', flowType: 'antigravity_validation', exitIp, taskId: tid ? String(tid) : undefined, evidenceExcerpt: ('landed: ' + landed).slice(0, 500), occurredAt: verifiedAt });
                    } else {
                        appendLocalVerificationEvent(VERIFY_EVENTS_FILE, {
                            event_type: 'page_advanced',
                            flow_type: 'antigravity_validation',
                            device_id: verifiedDevId || undefined,
                            sender_device_id: verifiedDevId || undefined,
                            sms_task_id: tid ? String(tid) : undefined,
                            target_number: target.number,
                            scope: 'target',
                            reason: 'verified',
                            exit_ip: exitIp,
                            evidence_excerpt: ('landed: ' + landed).slice(0, 500),
                            occurred_at: verifiedAt,
                        });
                    }
                    vaultEvents.push({
                        eventType: 'page_advanced',
                        occurredAt: verifiedAt,
                        payload: {
                            device_id: sent.dev.device_id || sent.sn,
                            sender_device_id: sent.dev.device_id || sent.sn,
                            target_number: target.number,
                            scope: 'target',
                            reason: 'verified',
                            flow_type: 'antigravity_validation',
                            exit_ip: exitIp,
                            task_id: tid ? String(tid) : null,
                            evidence_excerpt: ('landed: ' + landed).slice(0, 500),
                        },
                    });
                    vaultPhoneUsage.push({
                        phoneE164: target.number,
                        kind: 'page_advanced',
                        deviceId: String(sent.dev.device_id || sent.sn || ''),
                        ok: true,
                        detail: { result: 'page-advanced', device: sent.sn, flow_type: 'antigravity_validation', exit_ip: exitIp, landed },
                        occurredAt: verifiedAt,
                    });
                }

                const outcomeAt = new Date().toISOString();
                vaultEvents.push({
                    eventType: 'antigravity-validation',
                    occurredAt: outcomeAt,
                    payload: {
                        ok: Boolean(landed && fin && fin.eligibility === 'ready'),
                        landed: landed || '',
                        stopReason: stopReason || '',
                        eligibility: (fin && fin.eligibility) || pr.eligibility || '',
                        projectId: (fin && fin.projectId) || '',
                        modelsCount: typeof (fin && fin.modelsCount) === 'number' ? fin.modelsCount : null,
                        device: sent.sn,
                        deviceId: sent.dev.device_id || sent.sn,
                        exitSn: t.sn,
                        exitIp,
                        nativeProfile: nativeId,
                    },
                });
                const latestTokAfter = readLatestTokenFromStateDir(EMAIL) || tok;
                const isReady = Boolean(landed && fin && fin.eligibility === 'ready');
                if (ctx?.vaultClient || isVaultServerMode()) {
                    await pushOrEnqueueIngest({
                        email: EMAIL,
                        acctId: ACCT_PROFILE_ID,
                        rotate: isReady,
                        accountPatch: {
                            lastEvent: isReady ? 'page_advanced' : (stopReason || 'antigravity-validation'),
                            primaryDeviceId: nativeId,
                            exitSn: t.sn,
                            exitIp: exitIp || undefined,
                            ...(isReady ? {
                                eligibility: 'ready',
                                validationRequired: false,
                                projectId: fin.projectId || undefined,
                                modelsCount: typeof fin.modelsCount === 'number' ? fin.modelsCount : undefined,
                            } : {}),
                            lastCheckedAt: outcomeAt,
                        },
                        ...(isReady ? { oauthToken: buildOAuthTokenPayload(latestTokAfter, fin) || undefined } : {}),
                        events: vaultEvents,
                        ...(vaultPhoneUsage.length ? { phoneUsage: vaultPhoneUsage } : {}),
                    }, { vaultClient: ctx?.vaultClient || null, log }).catch((e) => {
                        log('Vault 同步验证结果失败（已入队/忽略）: ' + String(e?.message || e).slice(0, 120));
                    });
                }

                if (tracker && tracker.enabled) {
                    tracker.stage(landed ? 'auth_success' : (stopReason || 'timeout'));
                    tracker.finish(isReady ? 'succeeded' : 'failed', landed ? {} : { errorCode: stopReason || 'validation-not-landed' });
                    await tracker.flush(2000);
                }
                if (process.env.HOLD === '1' && !leaseRevoked) {
                    const quit = '/tmp/hold_quit_' + r.nativeProfileId;
                    log('浏览器保持打开；退出：touch ' + quit);
                    while (!fs.existsSync(quit) && !leaseRevoked) await sleep(4000);
                    try { fs.rmSync(quit, { force: true }); } catch {}
                }
                try { if (B) await B.stop(); } catch {}
                session = r.session;
            } catch (e) {
                log('验证失败: ' + String((e && e.message) || e).slice(0, 200));
                if (tracker && tracker.enabled) {
                    try { tracker.finish('failed', { errorCode: 'validation-error', errorMessage: String((e && e.message) || e).slice(0, 400) }); await tracker.flush(1500); } catch {}
                }
                const errAt = new Date().toISOString();
                if (ctx?.vaultClient || isVaultServerMode()) {
                    await pushOrEnqueueIngest({
                        email: EMAIL,
                        acctId: ACCT_PROFILE_ID,
                        accountPatch: { lastEvent: 'antigravity-validation-error', lastCheckedAt: errAt },
                        events: [{
                            eventType: 'antigravity-validation',
                            occurredAt: errAt,
                            payload: { ok: false, error: String((e && e.message) || e).slice(0, 200), exitSn: t.sn, exitIp, nativeProfile: nativeId },
                        }],
                    }, { vaultClient: ctx?.vaultClient || null, log }).catch(() => {});
                }
                process.exitCode = 6;
            } finally {
                if (sendLock) { try { await sendLock.release(); } catch {} sendLock = null; }
                if (session) {
                    try { await AP.saveLoginState(session, { page: pa, profilesDir }).catch(() => null); } catch {}
                    AP.trackGoodStorageState(nativeId, { profilesDir });
                    try { await session.stop(); } catch {}
                }
                if (local) { try { local.stop(); } catch {} }
                log('结束');
            }
        }
    );
} catch (err) {
    log('Vault 会话失败: ' + String(err?.message || err).slice(0, 200));
    process.exitCode = err?.status === 409 ? 4 : 6;
}
process.exit(process.exitCode || 0);
