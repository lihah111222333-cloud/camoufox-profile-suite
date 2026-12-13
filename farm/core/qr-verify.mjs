/**
 * qr-verify.mjs —— 「二维码交给手机扫」模式的通用实现
 *
 * 背景（2026-12-09 实测）：
 *   iOS 26 的相机会把 Google 的验证链接（accounts.google.com / g.co 短链）交给 YouTube 打开，
 *   YouTube 在自己的 webview 里访问 accounts.google.com，Google 判定为可信设备，直接放行，
 *   全程不发短信。注册阶段和 upleveling 阶段用的是同一套 devicephoneverification 机制，
 *   所以同一个办法对两道闸都有效（两次实测均通过）。
 *
 * 本模块只做「把二维码呈现出来 + 等人扫 + 轮询是否推进」，不驱动云手机、不占号、不发短信。
 */
import { createRequire } from 'node:module';
// 从仓库自身解析依赖（node_modules 里有 pngjs/jsqr），不要硬编码 /tmp 路径
const require = createRequire(import.meta.url);
let jsQR = null;
let PNG = null;
try { jsQR = require('jsqr'); PNG = require('pngjs').PNG; } catch (e) { /* 由调用方降级 */ }

export const QR_SCAN_TIMEOUT_MS = Number(process.env.QR_SCAN_TIMEOUT_MS || 600000);

/** 从页面上任意 data:image/png 的 <img> 里解出二维码内容 */
export async function decodeQrFromPage(page) {
    if (!jsQR || !PNG) return '';
    const b64List = await page.evaluate(() => (
        Array.from(document.querySelectorAll('img'))
            .filter((x) => (x.src || '').startsWith('data:image/png'))
            .map((x) => x.src.split(',')[1])
            .filter(Boolean)
    )).catch(() => null);
    // 主路径：遍历页面里所有以 data:image/png 内联的图片（避免前序非二维码小图标遮蔽真二维码）
    if (Array.isArray(b64List)) {
        for (const b64 of b64List) {
            try {
                const png = PNG.sync.read(Buffer.from(b64, 'base64'));
                const q = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
                if (q && q.data) return q.data;
            } catch (e) { /* 继续尝试下一张或落到截图兜底 */ }
        }
    }
    // SCREENSHOT_FALLBACK：新版页面二维码不一定再是 data:image/png（可能是 canvas/blob），
    // 这时直接对整页截图再解码。实测整页截图（1360x812）能稳定解出。
    try {
        const shot = await page.screenshot({ type: 'png' });
        const png2 = PNG.sync.read(shot);
        const q2 = jsQR(new Uint8ClampedArray(png2.data), png2.width, png2.height);
        if (q2 && q2.data) return q2.data;
    } catch (e) { /* 忽略 */ }
    return '';
}

/** 反复尝试解二维码，直到拿到或超时 */
export async function waitForQr(page, { log = () => {}, tries = 14, gapMs = 2500 } = {}) {
    for (let i = 0; i < tries; i += 1) {
        const qr = await decodeQrFromPage(page);
        if (qr) return qr;
        await page.waitForTimeout(gapMs);
    }
    log('qr: 页面上没解到二维码');
    return '';
}

/**
 * 把二维码亮出来，等手机扫码把页面推走。
 * 判据：URL 路径离开 blockedRe 描述的页面（默认任何变化都算）。
 */
export async function waitForPhoneScan(page, { log = () => {}, blockedRe = null, timeoutMs = QR_SCAN_TIMEOUT_MS, shotPath = null, signal = null } = {}) {
    const start0 = String(await page.evaluate(() => location.pathname).catch(() => ''));
    const blocked = blockedRe || new RegExp('^' + start0.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$');
    if (shotPath) { try { await page.screenshot({ path: shotPath }); log('qr: 二维码截图 ' + shotPath); } catch (e) { /* 忽略 */ } }
    log('qr: 等手机扫码（最长 ' + Math.round(timeoutMs / 1000) + ' 秒），当前 ' + start0);
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
        signal?.throwIfAborted();
        await page.waitForTimeout(5000);
        const p = String(await page.evaluate(() => location.pathname).catch(() => ''));
        if (!blocked.test(p)) { log('qr: 页面已推进 → ' + p); return p; }
    }
    log('qr: 超时未推进');
    return '';
}

/** 页面文本，便于诊断「这一屏到底给了什么选项」 */
export async function pageText(page, max = 400) {
    const t = String(await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => ''));
    return t.replace(/\s+/g, ' ').slice(0, max);
}