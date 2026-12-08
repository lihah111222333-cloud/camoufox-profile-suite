// SPDX-License-Identifier: AGPL-3.0-or-later
//
// arkose-coords.mjs —— Arkose「coordinatesmatch」题型的求解适配器。
//
// 分工（这条线是实测出来的，别改顺序）：
//   1. 几何（确定性）：farm/tools/arkose_coords.py 负责 9 座位网格、每块画面的被占座位、
//      3 行字母 + 3 列图标的位置、题目字母/图标的包围盒，并顺带产出两张对比图。
//   2. 身份（符号读出）：字形与图标跨渲染风格（场景里是细描边白剪影，题目里是粗黑边）
//      像素相似度不可靠 —— 实测 4 例只有 2 例对。所以身份交给「窄任务读出」：
//      一次只判一个符号的三选一，并多次采样取众数；低于一致率门槛就交人工热交接。
//   3. 落点（页面契约）：候选画面 <img> 的 background-position 就是当前格号
//      （第 k 格 = -200k px 0px），点右箭头逐格推进，提交前必须回读 bgp 对齐。
//
// 硬边界：本模块只做「看懂并选出题目要求的那一块」，不伪造判定、不自动解 PoW。

import { execFileSync, execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SOLVER = path.resolve(HERE, '../../tools/arkose_coords.py');

/** 题目图片 → 几何结构（同步调用 Python 求解器） */
export function solveGeometry(imagePath, { python = 'python3', pairsDir = null, timeoutMs = 90000 } = {}) {
    const args = [SOLVER, imagePath];
    if (pairsDir) args.push('--emit-pairs', pairsDir);
    const out = execFileSync(python, args, { encoding: 'utf8', timeout: timeoutMs }).trim().split('\n').pop();
    return JSON.parse(out);
}

/** 异步版求解（不阻塞事件循环；flow 里用这个，避免 execFileSync 卡住 Playwright 的响应回调） */
export function solveGeometryAsync(imagePath, { python = 'python3', pairsDir = null, timeoutMs = 90000 } = {}) {
    const args = [SOLVER, imagePath];
    if (pairsDir) args.push('--emit-pairs', pairsDir);
    return new Promise((resolve, reject) => {
        execFile(python, args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => {
            if (err) return reject(err);
            const last = String(stdout || '').trim().split('\n').pop();
            try { resolve(JSON.parse(last)); } catch (e) { reject(new Error('求解输出不是 JSON: ' + String(last).slice(0, 160))); }
        });
    });
}

/** (行, 列) → 候选格号；没有画面落在该座位则返回 null */
export function answerTile(geom, row, col) {
    const hit = (geom.occupied || []).find((o) => o.seat[0] === row && o.seat[1] === col);
    return hit ? hit.tile : null;
}

/** 一次解答的完整自洽性判断：几何层必须先立住，再谈答案 */
export function geometryIsSound(geom) {
    const reasons = [];
    if (!geom) return { ok: false, reasons: ['no-geometry'] };
    if (!geom.seats_ok) reasons.push('seats-grid-invalid');
    if (geom.n_glyphs !== 6) reasons.push('glyph-count-' + geom.n_glyphs);
    if (!geom.distinct_seats) reasons.push('occupied-seats-collide');
    if (!geom.tgt_letter_box) reasons.push('no-target-letter');
    if (!geom.tgt_icon_box) reasons.push('no-target-icon');
    return { ok: reasons.length === 0, reasons };
}

const P_LETTERS = [
    '这是一张横向对比图。前三张小图下方分别标注 L0、L1、L2，是同一场景左侧的三个行字母。',
    '最后一张小图下方标注 TGT-L，是题目给出的目标字母。',
    '只比较字形本身，忽略背景、字号与描边粗细。',
    '严格只输出 JSON：{"reads":["L0","L1","L2","目标"],"match":0或1或2或-1,"confidence":0到1}',
].join('\n');

const P_ICONS = [
    '这是一张横向对比图。前三张小图下方分别标注 I0、I1、I2，是同一场景顶部的三个列图标（白色剪影）。',
    '最后一张小图下方标注 TGT-I，是题目给出的目标图标（白色填充 + 黑色粗描边）。',
    '只比较形状轮廓，忽略填充细节与描边粗细。',
    '严格只输出 JSON：{"desc":["I0","I1","I2","目标"],"match":0或1或2或-1,"confidence":0到1}',
].join('\n');

/**
 * 用窄任务投票读出身份。
 * @param {object} p
 * @param {object} p.vision  createVisionCaptcha() 实例
 * @param {object} p.geom    solveGeometry() 的结果（需带 pairs）
 * @param {number} [p.samples=3]
 * @param {number} [p.minAgree=2]
 * @returns {Promise<{ok:boolean, row:number|null, col:number|null, detail:object}>}
 */
export async function readIdentity({ vision, geom, samples = 3, minAgree = 2 }) {
    const vote = async (file, prompt) => {
        if (!file || !fs.existsSync(file)) return { ok: false, reason: 'no-sheet', votes: [] };
        const b64 = fs.readFileSync(file).toString('base64');
        const votes = [];
        for (let i = 0; i < samples; i += 1) {
            const r = await vision.askJson({ imageBase64: b64, prompt, maxTokens: 300 }).catch(() => ({ ok: false }));
            if (r?.ok && r.data && Number.isInteger(r.data.match)) votes.push(r.data.match);
        }
        if (!votes.length) return { ok: false, reason: 'no-valid-votes', votes };
        const tally = new Map();
        for (const v of votes) tally.set(v, (tally.get(v) || 0) + 1);
        const [top, count] = [...tally.entries()].sort((a, b) => b[1] - a[1])[0];
        const ok = top >= 0 && count >= minAgree;
        return { ok, match: ok ? top : null, agree: count, samples: votes.length, votes };
    };
    const L = await vote(geom?.pairs?.letters, P_LETTERS);
    const I = await vote(geom?.pairs?.icons, P_ICONS);
    return {
        ok: L.ok && I.ok,
        row: L.ok ? L.match : null,
        col: I.ok ? I.match : null,
        detail: { letters: L, icons: I },
    };
}

/** 页面契约：候选画面的 background-position 即当前格号 */
export function tileFromBgPosition(bgPosition) {
    const m = /(-?\d+(?:\.\d+)?)px\s+(-?\d+(?:\.\d+)?)px/.exec(String(bgPosition || ''));
    if (!m) return null;
    const x = Number(m[1]);
    return Number.isFinite(x) ? Math.round(-x / 200) : null;
}

/**
 * 在 style-manager frame 里把候选画面切到第 k 格，并回读确认。
 * @returns {Promise<{ok:boolean, from:number|null, to:number|null, clicks:number}>}
 */
export async function selectTile(frame, k, { readCandidates, log = () => {}, maxClicks = 8 } = {}) {
    const cur = async () => {
        const list = await readCandidates(frame);
        const cand = list.find((o) => o.w >= 190) || list[list.length - 1];
        return cand ? tileFromBgPosition(cand.bgp) : null;
    };
    let from = await cur();
    const arrows = [];
    for (const a of await frame.$$('a')) {
        const box = await a.boundingBox().catch(() => null);
        if (box && box.width > 25 && box.width < 60 && box.height > 25 && box.height < 60) arrows.push({ a, box });
    }
    arrows.sort((x, y) => x.box.x - y.box.x);
    const right = arrows[arrows.length - 1];
    let clicks = 0;
    for (let i = 0; i < maxClicks && from !== k && right; i += 1) {
        await right.a.click({ timeout: 5000 }).catch(() => {});
        await new Promise((r) => setTimeout(r, 850));
        const now = await cur();
        if (now === from) { log('[arkose] 切格未生效，停'); break; }
        from = now; clicks += 1;
    }
    return { ok: from === k, from, to: from, clicks };
}

/** 读候选画面列表（供 selectTile 用） */
export async function readCandidates(frame) {
    return frame.evaluate(() => {
        const out = [];
        for (const el of document.querySelectorAll('img')) {
            const r = el.getBoundingClientRect();
            if (r.width < 40 || r.height < 40) continue;
            out.push({ x: Math.round(r.x), w: Math.round(r.width), h: Math.round(r.height),
                       bgp: getComputedStyle(el).backgroundPosition });
        }
        out.sort((a, b) => a.x - b.x);
        return out;
    });
}

export default { solveGeometry, solveGeometryAsync, answerTile, geometryIsSound, readIdentity, tileFromBgPosition, selectTile, readCandidates };
