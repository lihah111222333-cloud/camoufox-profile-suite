// antigravity-validate.mjs —— 用最新票据把反重力的资格校验走掉
//
// 用法：V_EMAIL=xxx@gmail.com [HOLD=1] node ops/scripts/antigravity-validate.mjs
// 流程：读落盘令牌 → loadCodeAssist 取新 validationUrl → 打开账号浏览器 → goto →
//       自动处理 sessionexpired（点 Try again）→ 等落点 →
//       auth_success 则回读资格；要求密码则停手报人工（账本无密码）
import fs from 'node:fs';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');

// 优先使用自动二维码 + SMS 发码验证；需要人工扫码时设 ANTIGRAVITY_VALIDATE_MODE=manual。
if (process.env.ANTIGRAVITY_VALIDATE_MODE !== 'manual') {
    const { spawnSync } = await import('node:child_process');
    const child = spawnSync(process.execPath, [ROOT + '/ops/scripts/antigravity-validate-qr.mjs'], { stdio: 'inherit', env: process.env });
    process.exit(child.status ?? 1);
}
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = String(process.env.V_EMAIL || '').trim();
if (!EMAIL) { console.error('用法: V_EMAIL=xxx@gmail.com node ops/scripts/antigravity-validate.mjs'); process.exit(2); }
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));


import { spawn } from 'node:child_process';
function curlGet(url, timeoutSec = 25) {
    return new Promise((resolve) => {
        const c = spawn('curl', ['-s', '--max-time', String(timeoutSec), url]);
        let out = '';
        c.stdout.on('data', (d) => { out += d; });
        c.on('exit', () => resolve(out));
        c.on('error', () => resolve(''));
    });
}

const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const AO = await import(ROOT + '/farm/core/antigravity-oauth.mjs');
const { loadVaultClientIfConfigured } = await import(ROOT + '/farm/core/vault-session.mjs');
const { pushOrEnqueueIngest } = await import(ROOT + '/farm/core/vault-outbox.mjs');
const { passUplevelingGate } = await import(ROOT + '/farm/core/gmail-phone-verify.mjs');

// 1) 读令牌
const recs = fs.readFileSync(AO.TOKEN_FILE, 'utf8').split('\n').filter((l) => l.includes(EMAIL));
if (!recs.length) { console.error('令牌文件里没有这个账号'); process.exit(2); }
let rec = JSON.parse(recs[recs.length - 1]);
log('令牌就绪 | eligibility=' + rec.eligibility + ' | project=' + (rec.project_id || '(空)'));
if (!rec.access_token && !rec.refresh_token) { console.error('令牌记录里没有可用 access_token / refresh_token'); process.exit(2); }

// 2) 先取绑定出口（所有反重力 API 与浏览器请求强制走账号绑定出口，严禁直连物理出口）
const allowDirect = process.env.NO_EXIT_PROXY === '1'
    && process.env.CAMOUFOX_ALLOW_DIRECT_EGRESS === '1'
    && process.env.CAMOUFOX_DISABLE_DIRECT_EGRESS !== '1';
if (process.env.NO_EXIT_PROXY === '1' && !allowDirect) {
    console.error('禁止直连物理出口：NO_EXIT_PROXY=1 需要显式 CAMOUFOX_ALLOW_DIRECT_EGRESS=1（且未禁用直连）');
    process.exit(5);
}
const exitSn = String(rec.exit || '').trim();
let entry = String(process.env.V_PROXY || rec.proxy || '').trim();
if (!entry && exitSn) {
    const raw = await curlGet(EDGE + '/api/v1/frontend/tunnels?limit=400');
    try {
        const items = JSON.parse(raw).items || [];
        const hit = items.find((x) => x && x.sn === exitSn);
        entry = (hit && hit.scanner_entry) || '';
    } catch { /* ignore */ }
    log('出口 SN=' + exitSn + ' | 隧道=' + (entry ? '已取到' : '未取到'));
}
if (!allowDirect && !entry) {
    console.error('取不到账号绑定代理/隧道出口，触发断流保护停止（严禁使用本机物理出口）');
    process.exit(5);
}
const requireProxy = !allowDirect;
const apiProxy = allowDirect ? '' : AO.normalizeCurlProxy(entry, { requireProxy: true, targetUrl: 'https://oauth2.googleapis.com/token' });
if (!allowDirect) {
    const probe = await AO.curlRequest({ url: 'https://api.ipify.org', proxy: apiProxy, requireProxy: true, timeoutMs: 12 });
    if (!probe.ok || !probe.body.trim()) {
        console.error('账号绑定代理断流或不可达，已阻止任何请求走物理出口');
        process.exit(5);
    }
    log('出口连通确认: ' + probe.body.trim());
}

// 3) 刷新令牌并取新票据（全程走 apiProxy）
const nowSec = Math.floor(Date.now() / 1000);
if (rec.refresh_token && (!rec.access_token || (Number(rec.expires_at || 0) > 0 && Number(rec.expires_at) <= nowSec + 60))) {
    const refreshed = await AO.refreshAccessToken({ refreshToken: rec.refresh_token, proxy: apiProxy, requireProxy });
    rec = {
        ...rec,
        access_token: refreshed.access_token,
        refresh_token: refreshed.refresh_token || rec.refresh_token,
        id_token: refreshed.id_token || rec.id_token || '',
        scope: refreshed.scope || rec.scope || '',
        expires_at: nowSec + Number(refreshed.expires_in || 3600),
    };
}
const st = await AO.ensureProject({ accessToken: rec.access_token, version: rec.hub_version || '1.5.31', proxy: apiProxy, requireProxy, log: () => {} });
if (st.eligibility === 'ready') {
    log('已经是 ready 状态 | project=' + st.projectId + '，同步回写最新资格');
    await AO.finalizeAccountEligibility({ email: EMAIL, version: rec.hub_version || '1.5.31', proxy: apiProxy, requireProxy, log: (m) => log(m), tokenRecord: rec }).catch(() => {});
    process.exit(0);
}
if (!st.validationUrl) { log('后端没给 validationUrl，eligibility=' + st.eligibility); process.exit(3); }
const url = String(st.validationUrl);
log('新票据已生成 | 目标=' + (() => { const m = url.match(/continue=([^&]+)/); return m ? decodeURIComponent(m[1]) : '(未解析)'; })());

const proxy = allowDirect ? null : entry.replace(/^socks5h:\/\//i, 'socks5://');
const P = { humanize: true, os: 'windows', window: [1360, 900] }; // 窗口尺寸与 antigravity-rt.mjs 一致：本机显示器宽 1728，默认窗口 2560 起不来（2026-12-13 实测 exit 4）
let out;
try {
    out = await AP.openAccountBrowser({
        email: EMAIL,
        proxy,
        options: P,
        log,
        nativeProfileId: rec.native_profile || null
    });
} catch (e) {
    console.error('打开浏览器失败:', String((e && e.message) || e).slice(0, 200));
    process.exit(4);
}
const session = out.session;
const page = await session.getPage();
log('浏览器已开 | profile=' + out.profileId);

const readState = async () => {
    const u = String(page.url() || '');
    const title = await page.title().catch(() => '');
    return { u, title };
};

// 4) 打开票据页
await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch((e) => log('goto 异常: ' + String((e && e.message) || e).slice(0, 90)));
await sleep(4000);

let triedAgain = 0;
let landed = '';
for (let i = 0; i < 24; i += 1) {
    const { u, title } = await readState();
    const low = u.toLowerCase();
    const pathname = (() => { try { return new URL(u).pathname; } catch { return ''; } })();
    const lowPath = pathname.toLowerCase();

    if (lowPath.includes('auth_success') || lowPath.includes('code-assist') || lowPath.includes('/gemini-code-assist/')) {
        landed = 'auth_success';
        log('落点 ' + u.slice(0, 120) + ' | ' + title.slice(0, 60));
        break;
    }
    if (low.includes('sessionexpired') || /not signed in/i.test(title)) {
        if (triedAgain === 0) {
            const btn = page.getByRole('button', { name: /try again|再试一次/i }).first();
            const n = await btn.count().catch(() => 0);
            if (n > 0) {
                await btn.click({ timeout: 8000 }).catch(async () => {
                    await page.evaluate(() => {
                        const b = Array.from(document.querySelectorAll('button')).find((x) => /try again|再试一次/i.test(x.innerText || ''));
                        if (b) b.click();
                    }).catch(() => {});
                });
                triedAgain += 1;
                log('点了 Try again');
                await sleep(5000);
                continue;
            }
        }
        landed = 'session-expired';
        break;
    }
    if (lowPath.includes('uplevelingstep') || lowPath.includes('/challenge/iap')) {
        log('检测到 Google upleveling，开始 QR 自动验证: ' + u.slice(0, 120));
        try {
            let gate;
            if (/challenge\/iap\/qrcode/i.test(lowPath)) {
                // 票据直接落在二维码页时没有「Scan QR code」按钮，直接等人工扫码
                log('已在二维码页，直接等你扫码: ' + u.slice(0, 120));
                const QR = await import(ROOT + '/farm/core/qr-verify.mjs');
                try { await page.screenshot({ path: '/tmp/antigravity_manual_qr.png' }); } catch { /* ignore */ }
                const landing = await QR.waitForPhoneScan(page, { log, blockedRe: /uplevelingstep|challenge\/iap|termsofservice/ });
                gate = { ok: Boolean(landing), landing };
            } else {
                gate = await passUplevelingGate(page, { mode: 'qr', log });
            }
            log('upleveling QR 结果: ' + JSON.stringify({ ok: Boolean(gate && gate.ok), landing: (gate && gate.landing) || '' }));
            if (gate && gate.ok) { await sleep(3000); landed = 'auth_success'; break; }
            landed = 'upleveling-failed'; break;
        } catch (e) {
            log('upleveling QR 异常: ' + String((e && e.message) || e).slice(0, 160));
            landed = 'upleveling-error'; break;
        }
    }
    if (low.includes('/v3/signin') || /sign in/i.test(title) || low.includes('challenge')) {
        landed = 'login-required';
        log('落点 ' + u.slice(0, 120) + ' | ' + title.slice(0, 60));
        break;
    }
    await sleep(2500);
}

if (!landed) landed = 'unknown';
log('阶段结果: ' + landed + ' | 点过 Try again 次数=' + triedAgain);

// 5) 回读资格并统一回写 Token 记录（强制走账号绑定出口 apiProxy），避免界面继续显示旧 verification / 0 模型
let finalized = null;
try {
    finalized = await AO.finalizeAccountEligibility({ email: EMAIL, version: rec.hub_version || '1.5.31', proxy: apiProxy, requireProxy, log: (m) => log(m), tokenRecord: rec });
} catch (e) {
    log('资格回读失败: ' + String((e && e.message) || e).slice(0, 140));
}
if (finalized) log('资格回读并落账: eligibility=' + finalized.eligibility + ' | project=' + (finalized.projectId || '(空)') + (finalized.eligibility === 'ready' ? ' | models=' + finalized.modelsCount : ''));

// 手动扫码后同样回写 Account Vault；否则后台仍显示旧的 verification/0 模型。
if (finalized && finalized.eligibility === 'ready') {
    try {
        const tokenRows = fs.readFileSync(AO.TOKEN_FILE, 'utf8').split('\n').filter((l) => l.includes(EMAIL)).map((l) => JSON.parse(l));
        const latest = tokenRows[tokenRows.length - 1] || rec;
        const nowIso = new Date().toISOString();
        const vaultClient = loadVaultClientIfConfigured();
        await pushOrEnqueueIngest({
            email: EMAIL,
            acctId: out.nativeProfileId || rec.native_profile || AP.profileIdForAccount(EMAIL),
            rotate: true,
            accountPatch: {
                lastEvent: 'antigravity-validation-ready',
                eligibility: 'ready',
                validationRequired: false,
                projectId: finalized.projectId || 'aicode-consumers',
                modelsCount: Number(finalized.modelsCount || latest.models_count || 0),
                lastCheckedAt: nowIso,
            },
            oauthToken: {
                provider: 'antigravity',
                refresh_token: latest.refresh_token,
                access_token: latest.access_token,
                id_token: latest.id_token || '',
                scope: latest.scope || '',
                tier_id: latest.tier_id || null,
                project_id: finalized.projectId || latest.project_id || null,
                eligibility: 'ready',
                validation_required: false,
                models_count: Number(finalized.modelsCount || latest.models_count || 0),
                expires_at: latest.expires_at,
            },
            events: [{ eventType: 'antigravity-validation', occurredAt: nowIso, payload: { ok: true, landed: landed || '', eligibility: 'ready', projectId: finalized.projectId || '', modelsCount: finalized.modelsCount || 0, validationRequired: false } }],
        }, { vaultClient, log: (m) => log(String(m).slice(0, 160)) });
    } catch (e) {
        log('Vault 同步失败: ' + String((e && e.message) || e).slice(0, 160));
    }
}

// 人工扫码通过后：把登录态写回账号的指纹 profile（storage-state.json），否则重开可能丢状态
if (finalized && finalized.eligibility === 'ready') {
    try {
        const SD = await import(ROOT + '/farm/core/state-dir.mjs');
        const profilesDir = SD.resolveAccountProfilesDir();
        await AP.saveLoginState(session, { page, profilesDir });
        log('登录态已写回指纹 profile');
    } catch (e) {
        log('保存登录态失败: ' + String((e && e.message) || e).slice(0, 160));
    }
}

if (process.env.HOLD === '1') {
    log('浏览器保持打开；退出：touch /tmp/hold_quit_' + (out.nativeProfileId || '') );
    const quitFile = '/tmp/hold_quit_' + (out.nativeProfileId || '');
    for (let i = 0; i < 600; i += 1) {
        if (fs.existsSync(quitFile)) { log('收到退出指令'); break; }
        await sleep(2000);
    }
    try { if (fs.existsSync(quitFile)) fs.unlinkSync(quitFile); } catch { /* ignore */ }
    try { await session.stop(); log('浏览器已关'); } catch { /* ignore */ }
}
process.exit(0);
