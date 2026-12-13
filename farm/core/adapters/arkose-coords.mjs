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

// 第二通道：只做「逐字转写」，不做选择。
// 为什么要它（2026-12-08 实测）：farm W1 那张 i/j/k 的题，match 通道 3 票全一致地答成 L2，
// 而服务端实际接受的是 L0 —— 属于「自信地错」，投票救不了。转写通道在同一张图上读出
// TGT = "l"，不在 {i,j,k} 里，于是**弃权**，把错误提交变成不提交。四个样本里它 3 对 1 弃权。

// 提示词设计（2026-12-08 实测对比得出，别随手改）：
//   V1「只输出数字 match:0|1|2」→ 会数错基（把第三个答成 3），且对图标出现过 3 次投票
//      全一致却选错（confidence 还给到 1.0），属于「自信地错」，不能靠投票救。
//   V2「先各自用几个字描述轮廓 → 再在封闭集合里选 → 回答标签字符串」→ 同一张图
//      当场改对，而且描述本身就是可审计的中间证据。
// 所以这里固定三件事：①先描述后选择；②声明目标必在三者之中（封闭世界）；
// ③回答标签字符串而不是数字。数字基数的坑就是这么绕开的。
const P_LETTERS = [
    '图里有四个面板，下方红字分别是 L0 L1 L2 TGT-L。L0/L1/L2 是场景左侧的三个行字母（细描边），TGT-L 是目标字母（粗黑边）。',
    '任务：找出哪一个候选字母与目标是**同一个字符**。目标一定是 L0/L1/L2 三者之一，不会出现「都不像」。',
    '做法：先用不超过 6 个字分别描述四张图的字形（有没有竖笔、有没有圈、有没有下伸的尾巴、有几个笔画），再比对。',
    '第二步：再把四个面板的字符各自**转写**出来（只读字符，不要受第一步结论影响）。',
    '只输出 JSON：{"desc":{"L0":"..","L1":"..","L2":"..","TGT":".."},"reads":{"L0":"a","L1":"b","L2":"c","TGT":"d"},"match":"L0"}',
    'match 必须写成 "L0" 或 "L1" 或 "L2" 这样的标签字符串，不要写数字。',
    'reads 里如果某个字符读不准就写 "?"。',
].join('\n');

const P_ICONS = [
    '图里有四个面板，下方红字分别是 I0 I1 I2 TGT-I。I0/I1/I2 是同一场景的三个候选图标（细描边白剪影），TGT-I 是目标图标（粗黑边白填充）。',
    '任务：找出哪一个候选与目标是**同一个图形**。目标一定是 I0/I1/I2 三者之一，不会出现「都不像」。',
    '做法：先用不超过 8 个字分别描述四张图的轮廓（有没有圆头、几个黑洞/眼睛、有没有长条突起、底部有没有腿），再比对。',
    '只输出 JSON：{"desc":{"I0":"..","I1":"..","I2":"..","TGT":".."},"match":"I0"}',
    'match 必须写成 "I0" 或 "I1" 或 "I2" 这样的标签字符串，不要写数字。',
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
export async function readIdentity({
    vision,
    visionSecondary = null,
    visionFallback = null,
    geom,
    samples = 3,
    minAgree = 2,
    vetoReads = null,
}) {
    // 双模型互校优先。语义：
    //   · 只有一个模型 → 用 reads 否决当保险（vetoReads 默认 true）
    //   · 给了第二模型 → 两路各出结论，一致才采信、不一致弃权；
    //     这时 reads 否决自动关掉 —— 实测它对 DeepSeek 会误杀正确答案（3/16），
    //     而「跨模型一致」本身就是一个更强的独立信号，不需要再叠一个按单模型口味调的文本规则。
    const useCross = Boolean(visionSecondary);
    // 否决规则必须按模型标定，不能全局一刀切：
    //   · Qwen3-VL-8B 会把加粗目标读成集合外字符，这一票能救「自信地错」→ 开
    //   · DeepSeek-V4.1-Flash 把 TGT 系统性读成 I/l，而正确结论往往就在同一个响应里
    //     → 开了会误杀正确答案（实测 3/16，直接 9/9 掉到 6/9）→ 由适配器自己声明关掉
    // 适配器可用 preferNoVeto: true 表达「我的 reads 不可用于否决」。
    const vetoFor = (v) => (vetoReads === null ? !(useCross || v?.preferNoVeto === true) : Boolean(vetoReads));
    // 把「模型回答的标签」解析成索引，并且**只认集合内**的标签。
    // 数字答案在这里一律不采信：实测出现过把第三个答成 3（1 基）以及
    // 3 次投票全一致却选错的情况，数字通道既不可验证也不可审计。
    const parseLabel = (raw, prefix, n) => {
        const s = String(raw == null ? '' : raw).trim().toUpperCase().replace(/\s+/g, '');
        if (!s) return null;
        const m = new RegExp('^' + prefix + '([0-' + (n - 1) + '])').exec(s);
        if (!m) return null;
        const idx = Number(m[1]);
        return idx >= 0 && idx < n ? idx : null;
    };

    // 用模型自己写的描述做一次自洽校验：如果 TGT 的描述恰好等于某一个候选，
    // 而 match 指的却是另一个，说明它在「看」和「选」之间不一致 —— 这种情况直接判不可信。
    const normalizeDesc = (s) => String(s == null ? '' : s).replace(/[\s，,。.、:：;；"'（）()]+/g, '');
    const crossCheck = (desc, matchLabel, prefix, n) => {
        if (!desc || typeof desc !== 'object') return { agree: null, byDesc: null };
        const tgt = normalizeDesc(desc.TGT);
        if (!tgt) return { agree: null, byDesc: null };
        const hits = [];
        for (let i = 0; i < n; i += 1) {
            if (normalizeDesc(desc[prefix + i]) === tgt) hits.push(i);
        }
        if (hits.length !== 1) return { agree: null, byDesc: null };   // 一个都没中 / 多个都中，描述不可用于裁决
        return { agree: hits[0] === matchLabel, byDesc: hits[0] };
    };

// 并发限制 + 超时：实测这台 8B 在并发图片请求下会显著变慢（单张 6-14s → 60s+），
    // 并发太高时部分请求会直接抛错，于是「全部样本失败 → no-valid-votes」。
    // 宁可慢一点，也不要让采样因为自己把服务打满而失败。
    const askOne = async (b64, prompt, maxTokens, v = vision) => {
        let timer = null;
        const timeout = new Promise((resolve) => {
            timer = setTimeout(() => resolve({ ok: false, reason: 'timeout' }), 120000);
        });
        try {
            return await Promise.race([
                v.askJson({ imageBase64: b64, prompt, maxTokens }).catch(() => ({ ok: false, reason: 'throw' })),
                timeout,
            ]);
        } finally {
            if (timer) clearTimeout(timer);
        }
    };
    const askBatch = async (b64, prompt, maxTokens, n, concurrency = 2, v = vision) => {
        const total = Number.isFinite(Number(n)) && Number(n) > 0 ? Math.floor(Number(n)) : 0;
        const step = Number.isFinite(Number(concurrency)) && Number(concurrency) >= 1
            ? Math.floor(Number(concurrency))
            : 1;
        const out = [];
        for (let i = 0; i < total; i += step) {
            const chunk = [];
            for (let k = i; k < Math.min(i + step, total); k += 1) chunk.push(askOne(b64, prompt, maxTokens, v));
            out.push(...await Promise.all(chunk));
        }
        return out;
    };

    const vote = async (file, prompt, prefix, n, v = vision, veto = null) => {
        const useVeto = veto === null ? vetoFor(v) : Boolean(veto);
        if (!file || !fs.existsSync(file)) return { ok: false, reason: 'no-sheet', votes: [] };
        let b64 = '';
        try {
            b64 = fs.readFileSync(file).toString('base64');
        } catch {
            return { ok: false, reason: 'no-sheet', votes: [] };
        }
        const raw = await askBatch(b64, prompt, 400, samples, 2, v);

        const votes = [];
        const descs = [];
        const outs = [];
        for (const r of raw) {
            if (!r?.ok || !r.data) continue;
            // 否决信号来自同一次生成的 reads：目标转写出的字符明确，却不在候选集里
            // → 模型看到的不是三者之一，直接否决（farmW1 实测就是这么抓到的）
            const rd = r.data.reads;
            if (rd && typeof rd === 'object') {
                const pick = (k) => {
                    const v = rd[k] != null ? rd[k] : (rd[k + '-L'] != null ? rd[k + '-L'] : (rd[k + '-I'] != null ? rd[k + '-I'] : ''));
                    return String(v).trim().toLowerCase();
                };
                const tgt = pick('TGT');
                if (tgt && tgt !== '?') {
                    const hit = [];
                    for (let i = 0; i < n; i += 1) { const v = pick(prefix + i); if (v && v !== '?' && v === tgt) hit.push(i); }
                    if (hit.length === 0) outs.push(tgt);
                }
            }
            const idx = parseLabel(r.data.match, prefix, n);
            if (idx === null) continue;
            const cc = crossCheck(r.data.desc, idx, prefix, n);
            votes.push(idx);
            descs.push({ match: prefix + idx, desc: r.data.desc || null, reads: r.data.reads || null, selfConsistent: cc.agree });
        }
        if (outs.length && useVeto) return { ok: false, reason: 'reads-out-of-set(' + outs.join('/') + ')', match: null, agree: 0, samples: votes.length, votes, descs, readsOutOfSet: outs };
        if (!votes.length) return { ok: false, reason: 'no-valid-votes', votes: [], descs };

        const tally = new Map();
        for (const v of votes) tally.set(v, (tally.get(v) || 0) + 1);
        const ranked = [...tally.entries()].sort((a, b) => b[1] - a[1]);
        const [top, count] = ranked[0];

        // 自洽性一票否决：只要有一票「描述指向 A、却选了 B」，就降级为不可信。
        const inconsistent = descs.filter((d) => d.selfConsistent === false).length;
        if (inconsistent > 0) {
            return { ok: false, reason: 'self-inconsistent(' + inconsistent + '/' + votes.length + ')', match: null, agree: count, samples: votes.length, votes, descs };
        }
        const ok = count >= Math.max(minAgree, Math.ceil(votes.length * 0.5)) && count === votes.length;
        return { ok, match: ok ? top : null, agree: count, samples: votes.length, votes, descs };
    };

    // 第二通道：逐字转写，只用来**否决**，不用来选。
    // 通道一给出标签 → 通道二把目标转写出来 → 只有当目标的字符唯一等于某个候选的字符，
    // 并且这个候选正好等于通道一的结论时才采信。否则弃权。
    // 三种结局，语义不同：
    //   label   —— 读出一个明确字符，且唯一等于某个候选 → 可用于确认
    //   out     —— 读出一个明确字符，但不在候选集里 → **否决票**（模型看到的不是三者之一）
    //   unknown —— 读不出 / 写 "?" → 弃权，不否决
    // farmW1 实测就是这样被抓出来的：真值 L0(i)，match 通道 3 票全答 L2，转写通道读出 "l"
    // → out → 否决，把「自信地错」变成「不提交」。
    // 否决信号由 vote() 内部从同一次生成的 reads 里取，不再单独发一轮请求。
    // 曾经做过「独立转写通道」，功能有效（farmW1 被抓出来了），但这台 8B 在并发图片请求下
    // 单张会从 6-14s 恶化到 60s+，并出现样本整体失败；折进同一次生成后零额外成本。
    const judge = async (file, pMatch, prefix, v = vision) => {
        const m = await vote(file, pMatch, prefix, 3, v);
        if (!m.ok) return { ok: false, reason: m.reason || 'match-vote-failed', match: null, matchDetail: m };
        return { ok: true, match: m.match, agree: m.agree, samples: m.samples, votes: m.votes, descs: m.descs };
    };

    const runOne = async (v) => {
        const [L, I] = await Promise.all([
            judge(geom?.pairs?.letters, P_LETTERS, 'L', v),
            judge(geom?.pairs?.icons, P_ICONS, 'I', v),
        ]);
        return { L, I, row: L.ok ? L.match : null, col: I.ok ? I.match : null, ok: L.ok && I.ok };
    };

    // 两路并行：主模型与（可选的）第二模型互不依赖，各自采样
    const [A, B] = await Promise.all([
        runOne(vision),
        visionSecondary ? runOne(visionSecondary) : Promise.resolve(null),
    ]);

    const reasonOf = (x) => [x.L.ok ? null : 'letters:' + x.L.reason, x.I.ok ? null : 'icons:' + x.I.reason]
        .filter(Boolean).join('; ') || null;

    // 单模型路径。若配了备份模型且主模型没给出结论，用备份重试一次 ——
    // 注意这是**串行补救**，不是并行互校：实测互校会把主模型的正确结论和备模型的
    // 错误结论摆成同等权重（DeepSeek+Qwen 只有 8/9，而 DeepSeek 单独 9/9）。
    if (!B) {
        if (A.ok || !visionFallback) {
            return {
                ok: A.ok,
                row: A.row,
                col: A.col,
                verdict: A.ok ? 'single-model' : null,
                reason: reasonOf(A),
                detail: { letters: A.L, icons: A.I },
            };
        }
        const F = await runOne(visionFallback);
        return {
            ok: F.ok,
            row: F.row,
            col: F.col,
            verdict: F.ok ? 'fallback-model' : null,
            reason: F.ok ? null : 'primary-failed(' + (reasonOf(A) || '?') + '); fallback-failed(' + (reasonOf(F) || '?') + ')',
            detail: { letters: F.L, icons: F.I, primaryReason: reasonOf(A) },
        };
    }

    // 互校：两路都得出结论且完全一致才采信；任何一路没结论、或结论不同，一律弃权。
    const agree = A.ok && B.ok && A.row === B.row && A.col === B.col;
    const reason = agree ? null
        : (!A.ok || !B.ok)
            ? 'model-abstain(' + [reasonOf(A), reasonOf(B)].filter(Boolean).join(' | ') + ')'
            : 'models-disagree(primary=' + A.row + ',' + A.col + ' secondary=' + B.row + ',' + B.col + ')';
    return {
        ok: agree,
        row: agree ? A.row : null,
        col: agree ? A.col : null,
        verdict: agree ? 'cross-model-agree' : null,
        reason,
        detail: { letters: A.L, icons: A.I, secondaryLetters: B.L, secondaryIcons: B.I },
    };
}

/** 页面契约：候选画面的 background-position 即当前格号 */
export function tileFromBgPosition(bgPosition) {
    const m = /(-?\d+(?:\.\d+)?)px\s+(-?\d+(?:\.\d+)?)px/.exec(String(bgPosition || ''));
    if (!m) return null;
    const x = Number(m[1]);
    return Number.isFinite(x) ? (Math.round(-x / 200) || 0) : null;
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
