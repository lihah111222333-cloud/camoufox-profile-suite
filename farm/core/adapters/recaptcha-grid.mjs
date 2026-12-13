// SPDX-License-Identifier: AGPL-3.0-or-later
//
// recaptcha-grid.mjs —— reCAPTCHA 图片网格（3x3 / 4x4）适配层。
//
// 复用：farm/core/grid.js（切格）、deepseek-vision.mjs（askJson 契约）。
// 网格尺寸按 bframe 内实际 img 数量推断：9 -> 3x3，16 -> 4x4。
// bframe 里 img 的 boundingBox 已是主视口坐标（含 iframe 偏移），不再叠加。

import { gridBoxes } from '../grid.js';

const BFRAME_RE = new RegExp('/recaptcha/(enterprise|api2)/bframe');
const rand = (a, b) => a + Math.random() * (b - a);
const clamp = (v, a, b) => Math.min(b, Math.max(a, v));

function cubic(p0, p1, p2, p3, t) {
    const mt = 1 - t;
    const a = mt * mt * mt, b = 3 * mt * mt * t, c = 3 * mt * t * t, d = t * t * t;
    return { x: a * p0.x + b * p1.x + c * p2.x + d * p3.x, y: a * p0.y + b * p1.y + c * p2.y + d * p3.y };
}
const ease = (t) => (t < 0.15 ? (t / 0.15) * 0.12 : t > 0.75 ? 0.88 + ((t - 0.75) / 0.25) * 0.12 : 0.12 + ((t - 0.15) / 0.6) * 0.76);


function nativeMouse(page) {
    const m = page.mouse;
    const proto = Object.getPrototypeOf(m) || {};
    const pick = (k) => (typeof proto[k] === 'function' ? proto[k] : m[k]).bind(m);
    return { move: pick('move'), down: pick('down'), up: pick('up') };
}

function createPointer(page) {
    const nm = nativeMouse(page);
    let pos = { x: rand(120, 420), y: rand(160, 420) };
    return {
        async tap(target) {
            const dist = Math.hypot(target.x - pos.x, target.y - pos.y) || 1;
            const nx = -(target.y - pos.y) / dist, ny = (target.x - pos.x) / dist;
            const b1 = rand(-0.16, 0.16) * dist, b2 = rand(-0.1, 0.1) * dist;
            const p1 = { x: pos.x + (target.x - pos.x) * 0.3 + nx * b1, y: pos.y + (target.y - pos.y) * 0.3 + ny * b1 };
            const p2 = { x: pos.x + (target.x - pos.x) * 0.68 + nx * b2, y: pos.y + (target.y - pos.y) * 0.68 + ny * b2 };
            const n = clamp(Math.round(dist / 9) + 10, 12, 44);
            for (let i = 1; i <= n; i++) {
                const pt = cubic(pos, p1, p2, target, ease(i / n));
                await nm.move(pt.x, pt.y);
                await page.waitForTimeout(Math.round(rand(5, 12)));
            }
            await page.waitForTimeout(Math.round(rand(60, 160)));
            await nm.down();
            await page.waitForTimeout(Math.round(rand(60, 120)));
            await nm.up();
            pos = { x: target.x, y: target.y };
        }
    };
}

function gridShape(n) {
    if (n >= 16) return { rows: 4, cols: 4 };
    if (n >= 12) return { rows: 4, cols: 3 };
    return { rows: 3, cols: 3 };
}

/** 返回 { boxes:[{x,y,width,height}], rows, cols } —— 主视口坐标 */
async function tileBoxes(bFrame) {
    const boxes = [];
    const imgs = await bFrame.locator('td.rc-imageselect-tile').all().catch(() => []);
    for (const img of imgs) {
        const b = await img.boundingBox().catch(() => null);
        if (b && b.width > 8 && b.height > 8) boxes.push({ x: b.x, y: b.y, width: b.width, height: b.height });
    }
    if (boxes.length >= 6) {
        boxes.sort((a, b) => (Math.abs(a.y - b.y) < 12 ? a.x - b.x : a.y - b.y));
        return { boxes, ...gridShape(boxes.length) };
    }
    const host = bFrame.locator('table').first();
    const body = (await host.count().catch(() => 0))
        ? await host.boundingBox().catch(() => null)
        : await bFrame.locator('body').first().boundingBox().catch(() => null);
    if (!body) return { boxes: [], rows: 3, cols: 3 };
    const shape = { rows: 3, cols: 3 };
    const cells = gridBoxes(body, shape).map((c) => ({ x: c.clip.x, y: c.clip.y, width: c.clip.width, height: c.clip.height }));
    return { boxes: cells, ...shape };
}

async function challengeText(bFrame) {
    return bFrame.evaluate(() => (document.body ? document.body.innerText.replace(/\s+/g, ' ').trim().slice(0, 240) : '')).catch(() => '');
}

function categoryOf(text) {
    const m = String(text).match(/select all (?:images|squares) with (.+?)(?:\s+if there are none|\s+click|\s+verify|\.|$)/i);
    return m ? m[1].trim().toLowerCase() : '';
}

function buildPrompt(category, rows, cols) {
    const mapping = [];
    for (let r = 0; r < rows; r++) {
        const line = [];
        for (let c = 0; c < cols; c++) line.push(r * cols + c);
        mapping.push(line.join(','));
    }
    return [
        '你在看一张 reCAPTCHA ' + rows + 'x' + cols + ' 图片验证码。',
        category ? '目标类别：' + category : '按题干判断目标类别。',
        '格子下标按行优先排列：' + mapping.join(' / ') + '（共 ' + rows * cols + ' 格）。',
        '只报确实包含目标的格子；目标可能只出现在部分格子里，也可能一格都没有。',
        '严格只输出一行 JSON，不要解释、不要代码围栏：{"match":[下标...]}'
    ].join('\n');
}



async function shootBframe(page, bFrame) {
    const handle = await page.$('iframe[src*="bframe"]').catch(() => null);
    if (handle) {
        const buf = await handle.screenshot({ type: 'png' }).catch(() => null);
        if (buf) return buf.toString('base64');
    }
    const buf = await bFrame.locator('body').first().screenshot({ type: 'png' }).catch(() => null);
    return buf ? buf.toString('base64') : null;
}

async function tileSelected(bFrame, idx) {
    return bFrame.evaluate((i) => {
        const tds = document.querySelectorAll('td.rc-imageselect-tile');
        const el = tds[i];
        if (!el) return null;
        return String(el.className) + '|' + String(el.getAttribute('aria-checked') || '');
    }, idx).catch(() => null);
}

async function clickControl(bFrame, page, ptr, mode) {
    const wantSkip = mode === 'skip';
    const byId = wantSkip
        ? bFrame.locator('#recaptcha-skip-button').first()
        : bFrame.locator('#recaptcha-verify-button').first();
    const byText = wantSkip
        ? bFrame.locator('button, [role="button"], a').filter({ hasText: /^s*skips*$/i }).first()
        : bFrame.locator('button, [role="button"], a').filter({ hasText: /^s*verifys*$/i }).first();
    for (const [tag, loc] of [['id', byId], ['text', byText]]) {
        if (!(await loc.count().catch(() => 0))) continue;
        const b = await loc.boundingBox().catch(() => null);
        if (b) {
            try {
                await ptr.tap({ x: b.x + b.width / 2, y: b.y + b.height / 2 });
                return (wantSkip ? 'skip-' : 'verify-') + tag;
            } catch {
                await loc.click({ timeout: 4000 }).catch(() => {});
                return (wantSkip ? 'skip-' : 'verify-') + tag + '-locator';
            }
        }
        const ok = await loc.click({ timeout: 4000 }).then(() => true).catch(() => false);
        if (ok) return (wantSkip ? 'skip-' : 'verify-') + tag + '-click';
    }
    return null;
}

export function createRecaptchaGrid({ vision = null, log = () => {} } = {}) {
    return {
        name: 'recaptcha-grid',
        vision,

        findFrame(page) {
            return page.frames().find((f) => BFRAME_RE.test(f.url())) || null;
        },

        async solveOnce(page) {
            const v = this.vision;
            const bFrame = this.findFrame(page);
            if (!bFrame) return { ok: false, reason: 'no-bframe' };
            if (!v) return { ok: false, reason: 'no-vision' };

            const text = await challengeText(bFrame);
            const category = categoryOf(text);
            const { boxes, rows, cols } = await tileBoxes(bFrame);
            if (boxes.length < 6) return { ok: false, reason: 'tiles<6', text, tiles: boxes.length };

            const ptr = createPointer(page);
            const tileLocs = await bFrame.locator('td.rc-imageselect-tile').all().catch(() => []);

            let totalClicked = 0, iterations = 0, selectedTotal = 0, clickErr = null;
            const perRound = [];

            // 动态题型：点中一格后该格会换成新图，必须重新识别，直到再无命中格才 VERIFY
            for (let it = 0; it < 6; it += 1) {
                const shot = await shootBframe(page, bFrame);
                if (!shot) return { ok: false, reason: 'screenshot-failed', text, iterations };

                const res = await v.askJson({
                    imageBase64: shot,
                    prompt: buildPrompt(category, rows, cols),
                    mime: 'image/png'
                });
                const data = res && res.ok ? res.data : null;
                const match = data && Array.isArray(data.match)
                    ? data.match.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n >= 0 && n < boxes.length)
                    : null;

                if (!match || match.length === 0) {
                    perRound.push({ it, match: [], selected: 0 });
                    break;
                }

                let selected = 0;
                for (const idx of match) {
                    const b = boxes[idx];
                    if (!b) continue;
                    try {
                        await ptr.tap({ x: b.x + b.width / 2, y: b.y + b.height / 2 });
                    } catch (e) {
                        clickErr = String((e && e.message) || e).slice(0, 100);
                        const el = tileLocs[idx];
                        if (el) {
                            await el.click({ timeout: 4000 }).catch((e2) => {
                                clickErr = String((e2 && e2.message) || e2).slice(0, 100);
                            });
                        }
                    }
                    await page.waitForTimeout(420);
                    const selText = String((await tileSelected(bFrame, idx)) || '');
                    if (/selected/i.test(selText) || /true/.test(selText)) selected += 1;
                    await page.waitForTimeout(Math.round(rand(140, 320)));
                }

                totalClicked += match.length;
                selectedTotal += selected;
                iterations += 1;
                perRound.push({ it, match, selected });
                log({ at: 'pass', it, match, selected });

                // 等被点中的格子刷新出新图
                await page.waitForTimeout(1100);
            }

            const control = await clickControl(bFrame, page, ptr, 'verify');
            return {
                ok: true, category, rows, cols, iterations, totalClicked, selectedTotal,
                control, text, perRound, clickErr
            };
        },

        async solve(page, { maxRounds = 3, waitPerRoundMs = 3500 } = {}) {
            const rounds = [];
            const readToken = async () => page.evaluate(() => {
                const ta = document.querySelector('textarea[name="g-recaptcha-response"], #g-recaptcha-response');
                return ta && ta.value ? ta.value.length : 0;
            }).catch(() => 0);

            for (let r = 1; r <= maxRounds; r++) {
                if ((await readToken()) > 0) return { ok: true, token: true, rounds };
                const one = await this.solveOnce(page);
                rounds.push({ round: r, ...one });
                log({ at: 'round', round: r, ...one });
                if (!one.ok) return { ok: false, reason: one.reason, rounds };
                await page.waitForTimeout(waitPerRoundMs);
                if ((await readToken()) > 0) return { ok: true, token: true, rounds };
                if (!this.findFrame(page)) return { ok: true, bframeGone: true, rounds };
            }
            return { ok: false, reason: 'rounds-exhausted', rounds };
        }
    };
}

export default createRecaptchaGrid;
