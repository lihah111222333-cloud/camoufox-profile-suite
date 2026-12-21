// dpv-sms.mjs —— 不依赖手机/云手机：从浏览器 RPC 响应里取「目标号码 + 短信正文」
//
// 实测依据（2026-12-10）：
//   打开一次性验证 URL → /devicephoneverification/consent → 点 Send SMS
//   → accounts.google.com 的 batchexecute 响应里出现：
//     ["wrb.fr","MTflnb","[\"+27639092022\",\"Send this message without editing. (v0fKwNRfusyt)\"]",...]
//   即 [目标号码, 短信正文] 二元组。
//
// 这条路替代了原先「云手机打开 URL + uiautomator dump 读屏」的做法：
//   · 不消耗真机扫码配额、不需要云手机 API 凭据、可并行、且拿到的是结构化数据

export function isDpvAccountHostUrl(rawUrl) {
    try {
        const u = new URL(String(rawUrl || ''));
        return /^(?:[a-z0-9-]+\.)*accounts\.google\.com$/i.test(u.hostname);
    } catch {
        return false;
    }
}

function unescapeProto(inner) {
    return inner.replace(/\\"/g, '"').replace(/\\\\/g, '\\');
}

/** 从 batchexecute 响应体里抠出 [号码, 正文] */
export function parseSmsTargetFromBody(body) {
    if (!body || typeof body !== 'string') return null;
    const m = /wrb\.fr","MTflnb","(.+?)",null/.exec(body);
    if (!m) return null;
    try {
        const arr = JSON.parse(unescapeProto(m[1]));
        if (Array.isArray(arr) && /^\+\d{6,16}$/.test(String(arr[0] || ''))) {
            return { number: String(arr[0]), body: String(arr[1] || '') };
        }
    } catch { /* 落到下面兜底 */ }
    const loose = /\"(\+\d{6,16})\"\s*,\s*\"([^\"]+)\"/.exec(m[1]);
    if (loose) return { number: loose[1], body: loose[2] };
    return null;
}

/**
 * 打开验证 URL 并点 Send SMS，抓取目标号码与正文。
 * @param {import('playwright').Page} page 一个空白的页面（会做导航）
 * @param {string} url 一次性验证 URL
 * @param {{log?:Function, timeoutMs?:number}} [opts]
 * @returns {Promise<{number:string, body:string}|null>}
 */
export async function captureSmsTarget(page, url, opts = {}) {
    const log = opts.log || (() => {});
    const timeoutMs = opts.timeoutMs || 45000;
    let hit = null;
    const onResponse = async (res) => {
        try {
            if (!isDpvAccountHostUrl(res.url())) return;
            if (hit) return;
            let text = '';
            try { text = await res.text(); } catch { return; }
            const parsed = parseSmsTargetFromBody(text);
            if (parsed) { hit = parsed; log('dpv: 抓到号码 ' + parsed.number); }
        } catch { /* 忽略单条响应失败 */ }
    };
    page.on('response', onResponse);
    try {
        await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
        await page.waitForTimeout(3000);
        // POLL_FOR_BUTTON: consent 页正文比地址栏晚渲染，只等一次常常拿不到按钮。
        // 轮询最多 20 次 × 1.5 秒（30 秒），拿到就点。
        let btn = page.locator('button, a, [role=button]').filter({ hasText: /send sms/i }).first();
        let found = false;
        for (let i = 1; i <= 20; i += 1) {
            if (await btn.count().catch(() => 0)) { found = true; break; }
            await page.waitForTimeout(1500);
        }
        if (!found) {
            const pth = await page.evaluate(() => location.pathname).catch(() => '');
            const btxt = await page.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 300)).catch(() => '');
            log('dpv: 30 秒内没等到 Send SMS 按钮 | path=' + pth + ' | ' + btxt);
            try { await page.screenshot({ path: '/tmp/dpv-no-target-' + Date.now() + '.png' }); } catch { /* ignore */ }
            return null;
        }
        await btn.click({ noWaitAfter: true }).catch(() => {});
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline && !hit) await page.waitForTimeout(500);
        if (!hit) log('dpv: 超时没抓到号码/正文');
        return hit;
    } finally {
        try { page.off('response', onResponse); } catch { /* 忽略 */ }
    }
}

/** 用 phone-edge 建一条 SMS 任务；service_center 必须写 SMS，否则会走 iMessage */
export async function sendSmsViaEdge(edgeBase, { sn, number, body, force = false, attempts = 3, retryDelayMs = 10000, fetchTimeoutMs = 15000 }) {
    const payload = { sys_device_uid: sn, to_number: number, message_text: body, service_center: 'SMS' };
    if (force) payload.force = true;
    const url = String(edgeBase).replace(/\/+$/, '') + '/api/v1/sms/tasks';
    const maxAttempts = Number.isFinite(Number(attempts)) && Number(attempts) >= 1 ? Math.floor(Number(attempts)) : 1;
    const delayMs = Number.isFinite(Number(retryDelayMs)) && Number(retryDelayMs) >= 0 ? Number(retryDelayMs) : 10000;
    const perReqTimeout = Number.isFinite(Number(fetchTimeoutMs)) && Number(fetchTimeoutMs) > 0 ? Number(fetchTimeoutMs) : 15000;
    let last = { ok: false, status: 0, data: {} };
    // 边缘偶发 502/503/504（本地转发/中继边缘抖动）：重试，不把瞬时网关抖动当失败
    for (let i = 1; i <= maxAttempts; i += 1) {
        try {
            const res = await fetch(url, {
                method: 'POST',
                headers: { 'content-type': 'application/json', 'accept-encoding': 'identity' },
                body: JSON.stringify(payload),
                signal: AbortSignal.timeout(perReqTimeout),
            });
            const json = await res.json().catch(() => ({}));
            const ok = res.status === 201 || res.status === 200;
            last = { ok, status: res.status, data: json };
            if (ok) return last;
            if (res.status !== 502 && res.status !== 503 && res.status !== 504) return last;
        } catch (e) {
            last = { ok: false, status: 0, data: { error: String(e && e.message || e).slice(0, 80) } };
        }
        if (i < maxAttempts) await new Promise((r) => setTimeout(r, delayMs));
    }
    return last;
}

/** 轮询任务状态直到 delivered / failed / 超时 */
export async function waitSmsResult(edgeBase, taskId, { timeoutMs = 90000, stepMs = 5000, limit = 200, fetchTimeoutMs = 15000 } = {}) {
    const safeLimit = Number.isFinite(Number(limit)) && Number(limit) >= 1 ? Math.floor(Number(limit)) : 200;
    const perReqTimeout = Number.isFinite(Number(fetchTimeoutMs)) && Number(fetchTimeoutMs) > 0 ? Number(fetchTimeoutMs) : 15000;
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            const res = await fetch(
                String(edgeBase).replace(/\/+$/, '') + '/api/v1/sms/tasks?limit=' + safeLimit,
                { headers: { 'accept-encoding': 'identity' }, signal: AbortSignal.timeout(perReqTimeout) },
            );
            const j = await res.json().catch(() => ({}));
            const items = j.items || j.devices || j.tasks || [];
            const t = items.find((x) => x.task_id === taskId || x.id === taskId);
            if (t && /delivered|failed|sent/i.test(String(t.status))) return t;
        } catch { /* 忽略单次失败 */ }
        await new Promise((r) => setTimeout(r, stepMs));
    }
    return null;
}
