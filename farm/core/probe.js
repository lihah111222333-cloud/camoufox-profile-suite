// SPDX-License-Identifier: AGPL-3.0-or-later
//
// probe.js —— 只读探活 v2：把「原始页面事实」与「候选池命中」拆成两层。
//
// v1 的问题（2026-12-06 外部评审指出，实测复核成立）：用「全局候选池是否命中」
// 反推页面有没有表单，导致 NO-FORM 成了大杂烩 —— google 首屏是 firstName/lastName、
// bybit 有 email+password、okx 首屏本来就有输入框，只因候选池没覆盖就被错归成 NO-FORM。
//
// v2 每站记录四组零副作用信号：
//   S1 原始可见输入计数（脱离候选池，含同源 iframe 与开放 Shadow DOM），有输入但池 0 命中 → CUSTOM-FORM
//   S2 URL/重定向指纹：HTTP 状态码、signupUrl 与 finalUrl 的路径差异、title 与 h1/h2
//   S3 只读 CTA 盘点（不点击）：区分「<a href=注册路径>」（入口 URL 指错页）与「<button>继续」（展示页需先点）
//   S4 都不明显 → NO-FORM-UNKNOWN，留给人工抽查，不用脆弱启发式硬猜
//
// 运行前提（2026-12-06 实测）：浏览器经 socks 代理必须开
// firefox pref network.proxy.socks_remote_dns=true，否则本机代理软件把域名解析成
// 198.18.x 假地址，代理侧直接拒绝连接；出口 10–20 分钟掉线一次，前后都要验健康。

import { TARGETS, SELECTORS } from './registry.js';

const DEFAULT_KEYS = ['emailInput', 'passwordInput', 'submitButton'];

const CTA_TEXT_RE = /sign\s?up|signup|create (an )?account|get started|continue with email|register|join (now|free)|注册|创建账号|立即注册/i;
const SIGNUP_PATH_RE = /(sign[\s_-]?up|register|create[-_]?account|join|registrieren|inscription)/i;
const LOGIN_PATH_RE = /(login|log-in|sign[\s_-]?in|auth|passport)/i;

/** S1：原始可见输入（脱离候选池） */
async function rawVisibleInputs(page) {
    return page.evaluate(() => {
        const ok = ['text', 'email', 'password', 'tel', 'search', ''];
        const out = [];
        const push = (el, scope) => {
            const r = el.getBoundingClientRect();
            const st = getComputedStyle(el);
            if (r.width <= 2 || r.height <= 2) return;
            if (st.visibility === 'hidden' || st.display === 'none' || Number(st.opacity) === 0) return;
            const type = (el.getAttribute('type') || 'text').toLowerCase();
            if (!ok.includes(type)) return;
            // 站内搜索框不是注册输入（lbank 的「迷路页」里就只有一个搜索框 + 一个诱饵框）
            if (type === 'search') return;
            const nm = String(el.getAttribute('name') || '');
            const idv = String(el.id || '');
            if (/^(fake_|honeypot|trap_)/i.test(nm) || /^(fake_|honeypot|trap_)/i.test(idv)) return;
            out.push({
                name: el.getAttribute('name') || null,
                id: el.id || null,
                type,
                scope
                // 蜜罐/搜索框已在上面直接 return 掉：lbank 在非允许地区返回「迷路页」，
                // 只有一个 search 输入 + 一个 name=fake_username 的诱饵。把它们计入原始输入
                // 会把分型误判成 CUSTOM-FORM，掩盖「注册入口根本不存在」这个事实。
            });
        };
        for (const el of document.querySelectorAll('input')) push(el, 'main');
        for (const f of Array.from(document.querySelectorAll('iframe'))) {
            try {
                const d = f.contentDocument;
                if (!d) continue;
                for (const el of d.querySelectorAll('input')) push(el, 'iframe');
            } catch { /* 跨源 */ }
        }
        const walk = (root) => {
            for (const el of root.querySelectorAll('*')) {
                if (el.shadowRoot) {
                    for (const inner of el.shadowRoot.querySelectorAll('input')) push(inner, 'shadow');
                    walk(el.shadowRoot);
                }
            }
        };
        try { walk(document); } catch { /* 忽略 */ }
        return out.slice(0, 20);
    }).catch(() => []);
}

/** S3：只读 CTA 盘点（不点击） */
async function ctaInventory(page) {
    return page.evaluate(() => {
        const re = /sign\s?up|signup|create (an )?account|get started|continue with email|register|join (now|free)/i;
        const links = [];
        for (const a of document.querySelectorAll('a[href]')) {
            const txt = (a.innerText || a.textContent || '').trim().slice(0, 40);
            if (!txt || !re.test(txt)) continue;
            const r = a.getBoundingClientRect();
            if (r.width <= 2 || r.height <= 2) continue;
            links.push({ text: txt, href: a.getAttribute('href') });
        }
        const buttons = [];
        for (const b of document.querySelectorAll('button, [role="button"]')) {
            const txt = (b.innerText || b.textContent || '').trim().slice(0, 40);
            if (!txt || !re.test(txt)) continue;
            const r = b.getBoundingClientRect();
            if (r.width <= 2 || r.height <= 2) continue;
            buttons.push({ text: txt });
        }
        return { links: links.slice(0, 8), buttons: buttons.slice(0, 8) };
    }).catch(() => ({ links: [], buttons: [] }));
}

function pathOf(u) {
    try { return new URL(u).pathname + new URL(u).search; } catch { return ''; }
}

/** 结构分型（v2） */
/**
 * 地区变体检测：站点按 IP 把 /signup 302 到 /vi_vn/、/vn-vi/、/ja-jp/ 这类前缀时，
 * 用英文站文案写的选择器必然全失配 —— 这不是选择器问题，是入口问题。
 * 探活阶段就必须把这一维记下来，否则后面会按错误的假设批量补采。
 * 返回 { region, samePage } —— region 是检测到的地区前缀，samePage 表示路径除前缀外是否一致。
 */
const WEB_ISO_LANG_2 = new Set([
    'ar', 'bg', 'bn', 'ca', 'cs', 'da', 'de', 'el', 'en', 'es', 'et', 'fa', 'fi', 'fr',
    'gu', 'he', 'hi', 'hr', 'hu', 'id', 'it', 'ja', 'km', 'kn', 'ko', 'lo', 'lt', 'lv',
    'ml', 'mr', 'ms', 'my', 'nb', 'nl', 'nn', 'no', 'pl', 'pt', 'ro', 'ru', 'sk', 'sl',
    'sr', 'sv', 'sw', 'ta', 'te', 'th', 'tl', 'tr', 'uk', 'ur', 'vi', 'zh'
]);

const ISO_COUNTRY_2 = new Set([
    'ae', 'ar', 'at', 'au', 'bd', 'be', 'bg', 'br', 'ca', 'ch', 'cl', 'cn', 'co', 'cz',
    'de', 'dk', 'eg', 'es', 'fi', 'fr', 'gb', 'gr', 'hk', 'hr', 'hu', 'id', 'ie', 'il',
    'in', 'it', 'jp', 'kh', 'kr', 'kz', 'la', 'lt', 'lv', 'mm', 'mx', 'my', 'ng', 'nl',
    'no', 'nz', 'pe', 'ph', 'pk', 'pl', 'pt', 'ro', 'rs', 'ru', 'sa', 'se', 'sg', 'si',
    'sk', 'th', 'tr', 'tw', 'ua', 'uk', 'us', 'vn', 'za'
]);

const ISO_SCRIPT_OR_REGION_EXT = new Set(['hans', 'hant', 'latn', 'cyrl', '419']);

// 单两字母路径段白名单：严格排除 my (/my/account)、id (/id/login)、in、it、no 等高碰撞英文路由词
const SAFE_BARE_REGION_SEGS = new Set([
    'us', 'uk', 'gb', 'vn', 'jp', 'kr', 'sg', 'th', 'ph',
    'br', 'mx', 'de', 'fr', 'nl', 'au', 'ca', 'tw', 'hk'
]);

function isRegionalPathSegment(seg) {
    if (!seg) return false;
    const lower = String(seg).toLowerCase();
    if (SAFE_BARE_REGION_SEGS.has(lower)) return true;
    const m = /^([a-z]{2})[-_]([a-z]{2,4}|\d{3})$/.exec(lower);
    if (!m) return false;
    const [, p1, p2] = m;
    if (WEB_ISO_LANG_2.has(p1) && (ISO_COUNTRY_2.has(p2) || ISO_SCRIPT_OR_REGION_EXT.has(p2))) {
        return true;
    }
    if (ISO_COUNTRY_2.has(p1) && WEB_ISO_LANG_2.has(p2)) {
        return true;
    }
    return false;
}

export function detectRegionVariant(signupUrl, finalUrl) {
    try {
        const a = new URL(signupUrl);
        const b = new URL(finalUrl);
        if (a.host !== b.host) return { region: null, samePage: false, crossHost: true };
        const normPath = (p) => p.replace(/\/+$/, '') || '/';
        const parsePath = (pathname) => {
            const m = /^\/([a-z]{2}(?:[-_](?:[a-z]{2,4}|\d{3}))?)(?=\/|$)/i.exec(pathname);
            const seg = m ? m[1].toLowerCase() : null;
            if (!isRegionalPathSegment(seg)) return { region: null, rest: normPath(pathname) };
            const rest = normPath(pathname.slice(m[0].length));
            return { region: seg, rest };
        };
        const pa = parsePath(a.pathname);
        const pb = parsePath(b.pathname);
        if (!pb.region) return { region: null, samePage: normPath(a.pathname) === normPath(b.pathname) };
        // 若入口 URL 本身已携带完全相同的地区前缀（如 /en-us/signup -> /en-us/signup），未发生跨区变体跳转
        if (pa.region && pa.region === pb.region) {
            return { region: null, samePage: pa.rest === pb.rest };
        }
        return { region: pb.region, samePage: pa.rest === pb.rest };
    } catch { return { region: null, samePage: false }; }
}

export function classifyV2({ keysFound, rawInputs, signupUrl, finalUrl, cta, status }) {
    const hasEmail = Boolean(keysFound.emailInput);
    const hasPwd = Boolean(keysFound.passwordInput);
    const hasSubmit = Boolean(keysFound.submitButton);
    const poolHit = Boolean(hasEmail || hasPwd || hasSubmit);
    const rawCount = Array.isArray(rawInputs) ? rawInputs.length : 0;

    if (hasEmail && hasPwd && hasSubmit) return 'FULL';
    if (hasEmail && hasSubmit && !hasPwd) return 'STAGED-EMAIL-FIRST';
    if (hasSubmit && !hasEmail && !hasPwd) return 'SUBMIT-ONLY';
    if (hasEmail || hasPwd) return 'PARTIAL';

    // 池 0 命中，但页面确有可见输入框 → 候选池未覆盖（不是没有表单）
    if (rawCount > 0) return 'CUSTOM-FORM';

    const sp = pathOf(signupUrl);
    const fp = pathOf(finalUrl || signupUrl);
    const redirectedToLogin = LOGIN_PATH_RE.test(fp) && !LOGIN_PATH_RE.test(sp);
    const hasSignupLink = (cta.links || []).some((l) => SIGNUP_PATH_RE.test(String(l.href || '')));
    const hasSignupButton = (cta.buttons || []).length > 0;

    if (redirectedToLogin || (hasSignupLink && !SIGNUP_PATH_RE.test(fp))) return 'ENTRY-URL-WRONG';
    if (hasSignupButton && SIGNUP_PATH_RE.test(fp)) return 'CTA-REQUIRED';
    if (status && status >= 400) return 'ENTRY-URL-WRONG';
    return 'NO-FORM-UNKNOWN';
}

/** 单站探活 */
export async function probeTarget(page, id, { timeoutMs = 30000, settleMs = 3000, keys = DEFAULT_KEYS } = {}) {
    const t = TARGETS[id];
    if (!t) return { target: id, cls: 'UNKNOWN-TARGET' };
    const signupUrl = t.signupUrl || ((t.flow || []).find((s) => s.kind === 'goto') || {}).url || '';
    const out = { target: id, signupUrl, keys: {} };
    try {
        const resp = await page.goto(signupUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
        out.status = resp ? resp.status() : null;
        await page.waitForTimeout(settleMs);
        out.finalUrl = page.url();
        out.redirected = pathOf(out.finalUrl) !== pathOf(signupUrl);
        out.title = (await page.title().catch(() => '')).slice(0, 40);
        out.h1 = await page.evaluate(() => {
            const h = document.querySelector('h1, h2');
            return h ? (h.innerText || '').trim().slice(0, 60) : '';
        }).catch(() => '');

        for (const key of keys) {
            let hit = null;
            for (const sel of (SELECTORS[key] || [])) {
                try {
                    const loc = page.locator(sel);
                    const n = await loc.count();
                    if (n > 0 && await loc.first().isVisible().catch(() => false)) { hit = sel; break; }
                } catch { /* 下一个候选 */ }
            }
            out.keys[key] = hit;
        }
        out.rawInputs = await rawVisibleInputs(page);
        out.cta = await ctaInventory(page);
        // 地区变体先行：落到 /vi_vn/ 这类前缀时，后面所有「选择器失配」都不该按选择器问题处理
        out.regionVariant = detectRegionVariant(signupUrl, out.finalUrl);
        if (out.regionVariant.region) {
            out.cls = 'REGION-VARIANT';
            return out;
        }
        out.cls = classifyV2({
            keysFound: out.keys,
            rawInputs: out.rawInputs,
            signupUrl,
            finalUrl: out.finalUrl,
            cta: out.cta,
            status: out.status
        });
    } catch (err) {
        out.err = String(err?.message || err).split('\n')[0].slice(0, 60);
        out.cls = /REFUSED|RESET|UNKNOWN_HOST|CONNECTION/i.test(out.err) ? 'NAV-FAIL' : 'TIMEOUT';
    }
    return out;
}

/** 批量探活（复用同一个浏览器） */
export async function probeAll({
    page, targets = null, log = () => {}, keys = DEFAULT_KEYS, settleMs = 3000, shouldStop = () => false
} = {}) {
    const ids = targets && targets.length ? targets : Object.keys(TARGETS);
    const rows = [];
    for (const id of ids) {
        if (shouldStop()) break;
        const row = await probeTarget(page, id, { keys, settleMs });
        rows.push(row);
        log(row);
    }
    const summary = {};
    for (const r of rows) summary[r.cls] = (summary[r.cls] || 0) + 1;
    return { rows, summary, total: rows.length };
}

/** 出口国别校验：探活前先看真实出口，与请求国家比对（2026-12-06 实测请求 US 落地 VN） */
export async function checkExitCountry(page, expectedCountry) {
    try {
        const res = await page.goto('https://ipinfo.io/json', { waitUntil: 'domcontentloaded', timeout: 20000 });
        const body = await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => '');
        const json = JSON.parse(String(body || '{}'));
        const actual = String(json.country || '').toUpperCase();
        const expected = String(expectedCountry || '').toUpperCase();
        return {
            ip: json.ip || null,
            actualCountry: actual || null,
            expectedCountry: expected || null,
            match: expected ? actual === expected : null,
            org: json.org || null
        };
    } catch (err) {
        return { error: String(err?.message || err).split('\n')[0].slice(0, 60) };
    }
}

export function formatProbeTable(rows) {
    const head = ['目标'.padEnd(13), '结构分型'.padEnd(19), '池命中', '原始输入', '重定向', 'CTA'].join(' | ');
    const lines = [head, '-'.repeat(head.length + 10)];
    for (const r of rows) {
        const pool = ['emailInput', 'passwordInput', 'submitButton'].filter((k) => r.keys?.[k]).length;
        lines.push([
            String(r.target).padEnd(13),
            String(r.cls).padEnd(19),
            String(pool) + '/3',
            String((r.rawInputs || []).length),
            r.redirected ? 'Y' : '-',
            r.cta?.buttons?.length || r.cta?.links?.length ? 'Y' : '-'
        ].join(' | '));
    }
    return lines.join('\n');
}

export default probeAll;
