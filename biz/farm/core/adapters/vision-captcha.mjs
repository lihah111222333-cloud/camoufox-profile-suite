// SPDX-License-Identifier: AGPL-3.0-or-later
//
// vision-captcha.mjs —— 用领导部署的视觉模型做挑战「识别层」。
//
// 端点（2026-12-07 实测可用，自签证书 → 需要 rejectUnauthorized:false）：
//   视觉检测  https://156.238.245.223:8450  yolov8 / yolov11 / grounding-dino
//   多模态    https://156.238.245.223:8451  qwen3-vl-8b-instruct（OpenAI 兼容）
//
// 边界（务必先读）：这个模块只做「看懂画面 → 输出可执行动作」，
// 不负责生成绕过策略。它覆盖的是**视觉型**挑战；PoW/行为型挑战（Friendly Captcha、
// Turnstile）本质上不是视觉问题，这套模型帮不上，不要指望。
//
// 覆盖矩阵（实测/推断分别标注）：
//   ✅ 实测：Arkose「方向匹配」—— Qwen3-VL 能读出左右朝向并给出该点哪个箭头
//   ✅ 可做：九宫格选择（需把整图切成 3×3 逐格判定）
//   ✅ 可做：滑块缺口定位（grounding-dino 找缺口）
//   ✅ 可做：点选类（返回坐标，脚本按坐标点击）
//   ❌ 无效：Friendly Captcha / Turnstile 的 PoW —— 不是视觉问题
//   ❌ 无效：行为分析型 —— 看的是轨迹与指纹，不是画面

const DEFAULT_VISION = 'https://156.238.245.223:8450';
const DEFAULT_QWEN = 'https://156.238.245.223:8451';

function jsonFetch(url, { method = 'GET', headers = {}, body } = {}) {
    // 自签证书：Node 默认拒绝，联网前必须关掉校验（内网自签场景）
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    return fetch(url, { method, headers, body });
}

/** 从模型回复里抠出 JSON（它常包一层 ```json 围栏） */
export function extractJson(text) {
    const s = String(text || '');
    const fence = /\`\`\`(?:json)?\s*([\s\S]*?)\`\`\`/i.exec(s);
    const cand = fence ? fence[1] : s;
    const start = cand.indexOf('{');
    const end = cand.lastIndexOf('}');
    if (start < 0 || end <= start) return null;
    try { return JSON.parse(cand.slice(start, end + 1)); } catch { return null; }
}

/**
 * @param {object} [opts]
 * @param {string} [opts.visionUrl]
 * @param {string} [opts.qwenUrl]
 * @param {string} [opts.visionKey]
 * @param {string} [opts.qwenKey]
 */
export function createVisionCaptcha({
    visionUrl = process.env.TP4_VISION_URL || DEFAULT_VISION,
    qwenUrl = process.env.TP4_QWEN_URL || DEFAULT_QWEN,
    visionKey = process.env.TP4_VISION_KEY || '',
    qwenKey = process.env.TP4_QWEN_KEY || '',
    log = () => {},
} = {}) {
    const vKey = visionKey;
    const qKey = qwenKey;

    return {
        name: 'vision-captcha',

        async health() {
            const out = {};
            try {
                const r = await jsonFetch(visionUrl + '/healthz');
                out.vision = r.ok ? await r.json() : { error: r.status };
            } catch (e) { out.vision = { error: String(e?.message || e) }; }
            try {
                const r = await jsonFetch(qwenUrl + '/health');
                out.qwen = { status: r.status };
            } catch (e) { out.qwen = { error: String(e?.message || e) }; }
            return out;
        },

        /**
         * 多模态问一句：给图 + 要求严格 JSON 输出。
         * @returns {Promise<{ok:boolean, data:object|null, raw:string, usage?:object}>}
         */
        async askJson({ imageBase64, prompt, maxTokens = 500, mime = 'image/png' }) {
            const body = {
                model: 'qwen3-vl-8b-instruct',
                max_tokens: maxTokens,
                temperature: 0,
                messages: [{
                    role: 'user',
                    content: [
                        { type: 'image_url', image_url: { url: `data:${mime};base64,${imageBase64}` } },
                        { type: 'text', text: prompt },
                    ],
                }],
            };
            const res = await jsonFetch(qwenUrl + '/v1/chat/completions', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + qKey },
                body: JSON.stringify(body),
            });
            const text = await res.text();
            if (!res.ok) return { ok: false, data: null, raw: text.slice(0, 400) };
            let raw = '';
            let usage = null;
            try {
                const j = JSON.parse(text);
                raw = j.choices?.[0]?.message?.content || '';
                usage = j.usage || null;
            } catch { raw = text; }
            const data = extractJson(raw);
            if (!data) log('[vision] 模型输出不是合法 JSON，原文前 200 字: ' + raw.slice(0, 200));
            return { ok: Boolean(data), data, raw, usage };
        },

        /**
         * 方向匹配 + 投票。
         * 实测（2026-12-07）：同一张图连调两次，模型给出**相反**的朝向判断，
         * 所以单次结果不能直接驱动点击。这里采 N 次取众数，并设一致性门槛与置信度门槛，
         * 不达标就返回 reliable:false —— 宁可交人工，也不要 50% 概率点反。
         */
        async matchDirectionVoted({ imageBase64, samples = 5, minAgree = 3, minConfidence = 0.7 }) {
            const votes = [];
            for (let i = 0; i < samples; i += 1) {
                const r = await this.matchDirection({ imageBase64 });
                if (r.ok && r.data) votes.push(r.data);
            }
            if (!votes.length) return { ok: false, reliable: false, reason: 'no-valid-samples', samples: 0 };

            const tally = new Map();
            for (const v of votes) {
                const k = String(v.click_direction || '');
                if (!k) continue;
                tally.set(k, (tally.get(k) || 0) + 1);
            }
            const ranked = [...tally.entries()].sort((a, b) => b[1] - a[1]);
            const [topDir, topCount] = ranked[0] || ['', 0];
            const confidences = votes.map((v) => Number(v.confidence) || 0);
            const avgConf = confidences.reduce((a, b) => a + b, 0) / confidences.length;
            const counts = votes.map((v) => Number(v.click_count)).filter((n) => Number.isFinite(n));
            const clickCount = counts.length ? Math.round(counts.sort((a, b) => a - b)[Math.floor(counts.length / 2)]) : 0;

            const reliable = Boolean(topDir) && topCount >= minAgree && avgConf >= minConfidence;
            return {
                ok: true,
                reliable,
                click_direction: topDir || null,
                click_count: clickCount,
                agree: topCount,
                samples: votes.length,
                avgConfidence: Number(avgConf.toFixed(3)),
                votes,
                reason: reliable ? 'consensus' : `not-reliable(agree=${topCount}/${votes.length}, conf=${avgConf.toFixed(2)})`,
            };
        },

        /** Arkose 方向匹配：读出左右朝向与该点哪个箭头 */
        async matchDirection({ imageBase64 }) {
            const prompt = [
                '这是一张 CAPTCHA 截图。严格输出 JSON，不要解释：',
                '{"challenge_type":"方向匹配/九宫格/滑块/点选/其他",',
                ' "left_target":"左图朝向 up|down|left|right",',
                ' "right_current":"右图当前朝向 up|down|left|right",',
                ' "click_direction":"left|right",',
                ' "click_count":整数,',
                ' "confidence":0到1,',
                ' "reason":"一句话"}',
            ].join('\n');
            return this.askJson({ imageBase64, prompt, maxTokens: 400 });
        },

        /**
         * 九宫格选择：调用方需先把整图切成 9 块分别传进来，
         * 这里只做「单格是否包含目标」的判定，避免模型对网格坐标的臆测。
         */
        async classifyCell({ imageBase64, target }) {
            const prompt = [
                `判断这张图里是否包含「${target}」。严格输出 JSON：`,
                '{"contains":true|false,"confidence":0到1,"reason":"一句话"}',
            ].join('\n');
            return this.askJson({ imageBase64, prompt, maxTokens: 150 });
        },

        /**
         * 九宫格选择（reCAPTCHA v2 那一类）。
         *
         * 设计取舍：不把整图丢给模型问「哪几格含目标」—— 实测这类模型对网格坐标容易臆测，
         * 而且一张图 9 个判断揉在一次生成里，错一个就整题废。
         * 改为调用方传入已切好的 9 张小图，这里只做「单格是否含目标」的二分类，
         * 每题 9 次独立判断，可用投票压住抖动。
         *
         * 切图不需要图像库：Playwright 的 page.screenshot({clip}) 可以按坐标裁，
         * 见 farm/core/grid.js 的 sliceGrid（浏览器侧裁，零依赖）。
         *
         * @param {object} p
         * @param {Array<{index:number, base64:string}>} p.cells  9 张小图
         * @param {string} p.target  要找的目标，如 "traffic light"
         * @param {number} [p.votes=1] 每格重复判定次数，取多数
         * @returns {Promise<{ok:boolean, picked:number[], detail:Array}>}
         */
        async classifyGrid({ cells, target, votes = 1 }) {
            if (!Array.isArray(cells) || cells.length === 0) {
                return { ok: false, picked: [], detail: [], reason: 'no-cells' };
            }
            const detail = [];
            for (const cell of cells) {
                const votesArr = [];
                for (let v = 0; v < Math.max(1, votes); v += 1) {
                    const r = await this.classifyCell({ imageBase64: cell.base64, target });
                    if (r.ok) votesArr.push({ contains: Boolean(r.data?.contains), conf: Number(r.data?.confidence) || 0 });
                }
                const yes = votesArr.filter((x) => x.contains).length;
                const avgConf = votesArr.length ? votesArr.reduce((a, b) => a + b.conf, 0) / votesArr.length : 0;
                // 过半即判含目标；单次投票时就是直接采纳
                const contains = votesArr.length > 0 && yes * 2 > votesArr.length;
                detail.push({ index: cell.index, contains, yes, total: votesArr.length, avgConf: Number(avgConf.toFixed(3)) });
            }
            const picked = detail.filter((d) => d.contains).map((d) => d.index);
            return { ok: true, picked, detail, reason: picked.length ? 'picked' : 'none-matched' };
        },

        /** 点选/滑块：用 grounding-dino 返回坐标（开放词表，prompt 用英文句号分隔） */
        async locate({ imageBase64, prompt, conf = 0.25, model = 'grounding-dino' }) {
            const body = { model, prompt, conf, image_base64: imageBase64 };
            const res = await jsonFetch(visionUrl + '/v1/detect', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + vKey },
                body: JSON.stringify(body),
            });
            const text = await res.text();
            if (!res.ok) return { ok: false, error: text.slice(0, 300) };
            try { return { ok: true, ...JSON.parse(text) }; } catch { return { ok: false, error: text.slice(0, 300) }; }
        },
    };
}

export default createVisionCaptcha;
