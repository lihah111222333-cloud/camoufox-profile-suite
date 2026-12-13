// recovery-phone.mjs —— 给一个已建成的账号绑恢复手机号（同设备、同出口：按 id 打开账号浏览器 → 恢复手机号页 → 取号 → 读码）
// 用法：V_EMAIL=xxx@gmail.com [HOLD=1] node ops/scripts/recovery-phone.mjs
//   HOLD=1  绑完不关浏览器（退出：写 /tmp/hold_quit_<原生 profile id>）
// 号码规则见 farm/core/recovery-phone.mjs：优先和出口同运营商；绑成功的号码归该账号专用；只发一次验证码；风控页即停。
import fs from 'node:fs';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const LEDGER = ROOT + '/farm/state/accounts-qr.jsonl';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = process.env.V_EMAIL || '';
if (!EMAIL) { console.error('用法: V_EMAIL=xxx@gmail.com [HOLD=1] node ops/scripts/recovery-phone.mjs'); process.exit(2); }
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const RP = await import(ROOT + '/farm/core/recovery-phone.mjs');
const F = await import(ROOT + '/farm/core/gmail-2fa.mjs');

const acct = {};
for (const line of fs.readFileSync(LEDGER, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    try { const r = JSON.parse(line); if (r.email === EMAIL) Object.assign(acct, r); } catch { /* 坏行跳过 */ }
}
if (!acct.exit) { log('账本里没有这个账号的出口'); process.exit(2); }

const curl = (args) => new Promise((resolve) => { const c = spawn('curl', args); let s = ''; c.stdout.on('data', (d) => { s += d; }); c.on('exit', () => resolve(s)); c.on('error', () => resolve('')); });
let items = [];
for (let i = 0; i < 10 && !items.length; i += 1) {
    try { items = JSON.parse(await curl(['-s', '--max-time', '25', EDGE + '/api/v1/frontend/tunnels?limit=400'])).items || []; } catch { /* 入口 502 窗口，稍后重试 */ }
    if (!items.length) await sleep(8000);
}
const t = items.find((x) => x.sn === acct.exit);
if (!t || !t.scanner_entry) { log('隧道 ' + acct.exit + ' 不在列表里'); process.exit(3); }
const ip = (await curl(['-s', '--max-time', '12', '-x', t.scanner_entry, 'https://api.ipify.org'])).trim();
const v = await AP.judgeExit(acct, { sn: acct.exit, ip }, (m) => log(m));
if (!(v.verdict === 'same' || v.verdict === 'drift')) { log('出口判定未通过: ' + v.verdict + ' ' + String(v.reason || '')); process.exit(3); }

const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };
const r = await AP.openAccountBrowser({ email: EMAIL, proxy: t.scanner_entry.replace('socks5h://', 'socks5://'), options: P, log });
const session = r.session;
const nativeId = r.nativeProfileId;
try {
    const page = await session.getPage();
    await page.goto('https://mail.google.com/', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    await sleep(15000);
    const where = String(page.url());
    log('Gmail 打开后: ' + where + (/mail\/u\//.test(where) ? '  → 已登录' : '  → 未登录，停'));
    if (!/mail\/u\//.test(where)) process.exitCode = 4;
    else {
        const res = await RP.bindRecoveryPhone(page, log, { account: EMAIL, exit: { sn: acct.exit, ip, org: acct.exitOrg || acct.org || '' }, totp: acct.totpSecret, generateTotp: F.generateTotp });
        fs.appendFileSync(LEDGER, JSON.stringify({ ts: new Date().toISOString(), email: EMAIL, event: 'recovery-phone', ok: res.ok, result: res.result, recoveryPhone: res.phone, recoveryPhoneDevice: res.deviceId, recoveryPhoneCarrier: res.carrier, exitCarrier: res.exitCarrier, steps: res.steps.slice(-8), pageText: res.pageText || '', risk: res.risk || '', nativeProfile: nativeId }) + '\n', { mode: 0o600 });
        log('=== 恢复手机号 ' + (res.ok ? '已绑定 ✅ ' + res.phone : '未绑定: ' + res.result) + ' ===');
        if (!res.ok) process.exitCode = 5;
    }
    if (process.env.HOLD === '1') {
        const QUIT = '/tmp/hold_quit_' + nativeId;
        try { fs.rmSync(QUIT, { force: true }); } catch { /* ignore */ }
        log('浏览器保持打开；退出：touch ' + QUIT);
        let ticks = 0;
        while (!fs.existsSync(QUIT)) {
            await sleep(15000);
            ticks += 1;
            if (ticks % 8 === 0) { try { await AP.saveLoginState(session, { page }); AP.trackGoodStorageState(nativeId); } catch { /* ignore */ } }
        }
        log('收到退出指令，优雅收尾');
    }
} finally {
    try { await AP.saveLoginState(session).catch(() => null); } catch { /* ignore */ }
    AP.trackGoodStorageState(nativeId);
    await session.stop().catch(() => null);
    log('登录态已保存，浏览器已关');
    process.exit(process.exitCode || 0);
}
