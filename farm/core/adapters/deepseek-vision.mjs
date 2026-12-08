// SPDX-License-Identifier: AGPL-3.0-or-later
//
// deepseek-vision.mjs —— DeepSeek 视觉接口的窄适配器。
//
// 存在的理由：arkose-coords 的 readIdentity 只依赖一个形状
//   vision.askJson({ imageBase64, prompt, maxTokens }) -> { ok, data, raw }
// 所以换模型根本不需要动几何/落点/波次，只要满足这个契约。
//
// 实测要点（2026-12-08，model=deepseek-flash / DeepSeek-V4.1-Flash）：
//   · 该模型是**推理模型**：不给足 max_tokens 会把预算全花在 reasoning_tokens 上，
//     content 返回空串。实测 max_tokens=800 时 completion=800 全是推理、content 为空。
//     所以这里默认 4000，并默认 reasoning_effort=low。
//   · 单次图像调用约 5s（对比自部署 Qwen3-VL-8B 约 14s）。
//   · 输出可能带 json 围栏，统一交给 extractJson 处理。
//
// 凭据：只从环境变量取，不落日志、不回显。

import { extractJson } from './vision-captcha.mjs';

const DEFAULT_BASE = 'https://api.deepseek.com';
const DEFAULT_MODEL = 'deepseek-flash';   // DeepSeek-V4.1-Flash，input_modalities 含 image

export function createDeepseekVision({
    apiKey = process.env.DEEPSEEK_API_KEY,
    baseUrl = process.env.DEEPSEEK_BASE_URL || DEFAULT_BASE,
    model = process.env.DEEPSEEK_MODEL || DEFAULT_MODEL,
    maxTokens = 24000,
    effort = process.env.DEEPSEEK_EFFORT || 'low',
    log = () => {},
} = {}) {
    if (!apiKey) throw Object.assign(new Error('缺少 DEEPSEEK_API_KEY'), { code: 'DEEPSEEK_CONFIG' });
    const root = String(baseUrl).replace(/\/+$/, '');

    return {
        name: 'deepseek-vision',
        provider: 'deepseek',
        model,
        // 声明：不要把本适配器的 reads 当否决依据。
        // 实测它会把加粗目标系统性读成 I/l（候选是 i/j/k 之类），而 match 往往是对的，
        // 开了否决会把正确答案误判成无效（同一批 9 题：关掉 9/9，开着 6/9）。
        preferNoVeto: true,

        async health() {
            try {
                const r = await fetch(root + '/v1/models', { headers: { Authorization: 'Bearer ' + apiKey } });
                if (!r.ok) return { ok: false, status: r.status };
                const j = await r.json();
                return { ok: true, models: (j.data || []).map((m) => m.id) };
            } catch (e) { return { ok: false, error: String(e?.message || e) }; }
        },

        async askJson({ imageBase64, prompt, maxTokens: mt, mime = 'image/png', effort: eff } = {}) {
            // 注意：这里**不能**直接用调用方传进来的 maxTokens，也不能只给 4000。
            // 这是推理模型：reasoning_tokens 会吃掉预算，命中上限就 finish_reason=length、
            // content 返回空串。实测（同一张难图，4 次对照）：
            //   max=4000 不给 effort → reasoning=4000 finish=length content 空 ← 失败
            //   max=4000 reasoning_effort=low → reasoning=3416 finish=stop content 131 ✓
            //   max=32000 不给 effort → reasoning=2088 finish=stop content 131 ✓
            // 即 effort 参数有效但抖动大，真正稳的是给足预算（只按实际生成计费）。
            // 于是取「调用方要求」与「推理模型下限」的较大值。
            const budget = Math.max(Number(mt) || 0, Number(maxTokens) || 24000);
            const body = {
                model,
                max_tokens: budget,
                reasoning_effort: eff || effort,
                messages: [{
                    role: 'user',
                    content: [
                        { type: 'image_url', image_url: { url: 'data:' + mime + ';base64,' + imageBase64 } },
                        { type: 'text', text: prompt },
                    ],
                }],
            };
            let res;
            try {
                res = await fetch(root + '/v1/chat/completions', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + apiKey },
                    body: JSON.stringify(body),
                });
            } catch (e) {
                return { ok: false, data: null, raw: 'fetch-error: ' + String(e?.message || e).slice(0, 160) };
            }
            const text = await res.text();
            if (!res.ok) return { ok: false, data: null, raw: text.slice(0, 300) };
            let raw = '';
            let usage = null;
            try {
                const j = JSON.parse(text);
                raw = j.choices?.[0]?.message?.content || '';
                usage = j.usage || null;
            } catch { raw = text; }
            const data = extractJson(raw);
            if (!data) {
                // 推理模型在 token 用尽时会返回空 content：这条日志是排查这类失败的唯一线索
                log('[deepseek] 输出不是合法 JSON（completion=' + (usage?.completion_tokens ?? '?') +
                    ' reasoning=' + (usage?.completion_tokens_details?.reasoning_tokens ?? '?') + '）');
            }
            return { ok: Boolean(data), data, raw, usage };
        },
    };
}

export default createDeepseekVision;
