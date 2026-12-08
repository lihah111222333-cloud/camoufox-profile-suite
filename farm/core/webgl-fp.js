// SPDX-License-Identifier: AGPL-3.0-or-later
//
// webgl-fp.js —— 给 camoufox 的 WebGL renderer 去掉 ", or similar" 破绽。
//
// 为什么：camoufox 指纹预设库（dist/data-files/fingerprint-presets-v150.json）里
// 284 条 renderer 100% 以 ", or similar" 结尾。真实浏览器永不返回这个后缀，
// 它是一个所有 camoufox profile 共用的可识别标记。
//
// 约束（2026-12-08 二分实测）：
//   · 只能覆盖 webGl:renderer，覆盖 webGl:vendor 会让 camoufox 启动直接失败
//     （H 组：renderer+vendor 配套传也失败；F/G 组：只传 renderer 正常）
//   · vendor 由 camoufox 随机抽，所以 renderer 必须与「本次抽到的 vendor」配套，
//     否则会制造新的不自洽（实测出现过 vendor=NVIDIA 配 renderer=AMD）
//
// 策略：按 vendor 名从预设库里反查配套 renderer（剥掉后缀），保证 GPU 厂商一致。
// 预设库里每个 vendor 都有若干候选，随机挑一个，让不同 profile 之间仍有差异。

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const PRESET_FILE = path.join(path.dirname(require.resolve('camoufox/package.json')), 'dist', 'data-files', 'fingerprint-presets-v150.json');
const SUFFIX = ', or similar';

let cache = null;

/**
 * 加载预设库，返回 { byVendor: Map<vendor, renderer[]>, byOs: Map<os, preset[]> }。
 * 真实结构：{ presets: { macos: [...], windows: [...], linux: [...] } }，
 * 每个元素是 { navigator, screen, webgl: { unmaskedVendor, unmaskedRenderer } }。
 * 按 OS 分组这点很有用：preset 自带配套的 screen，
 * 能顺带解掉「1728x1080 配 Windows UA」那个不自洽。
 */
function loadPresets() {
    if (cache) return cache;
    const raw = JSON.parse(fs.readFileSync(PRESET_FILE, 'utf8'));
    const groups = raw.presets || {};
    const byOs = {};
    const byVendor = new Map();
    for (const os of Object.keys(groups)) {
        for (const p of (Array.isArray(groups[os]) ? groups[os] : [])) {
            if (!p || typeof p !== 'object') continue;
            const w = p.webgl || {};
            const vendor = String(w.unmaskedVendor || '').trim();
            const renderer = String(w.unmaskedRenderer || '').trim();
            if (!vendor || !renderer) continue;
            const clean = renderer.endsWith(SUFFIX) ? renderer.slice(0, -SUFFIX.length) : renderer;
            const entry = { ...p, os, cleanRenderer: clean };
            (byOs[os] ||= []).push(entry);
            if (!byVendor.has(vendor)) byVendor.set(vendor, []);
            byVendor.get(vendor).push(entry);
        }
    }
    cache = { byVendor, byOs };
    return cache;
}

/**
 * 给定 camoufox 抽到的 vendor，返回一个「同厂商、已剥掉 or similar 后缀」的 renderer。
 * 必须与本次抽到的 vendor 配套：实测出现过 vendor=NVIDIA 配 renderer=AMD 的新矛盾，
 * 那等于用一个破绽换另一个破绽。
 */
export function pickRendererFor(vendor, rand = Math.random) {
    const { byVendor } = loadPresets();
    const v = String(vendor || '').trim();
    const pick = (list) => (list && list.length ? list[Math.floor(rand() * list.length)].cleanRenderer : null);
    if (byVendor.has(v)) return pick(byVendor.get(v));
    // 预设库里没这个 vendor：按厂商关键词兜底，仍保证不出现后缀
    const kw = /nvidia/i.test(v) ? 'NVIDIA' : /amd|radeon|ati/i.test(v) ? 'AMD' : /intel/i.test(v) ? 'Intel' : /apple/i.test(v) ? 'Apple' : null;
    if (!kw) return null;
    for (const [key, list] of byVendor) {
        if (key.includes(kw)) return pick(list);
    }
    return null;
}

/** 取某个 OS 下的全部预设（含配套 screen），供做 OS/分辨率自洽时挑选用 */
export function presetsForOs(os) {
    const { byOs } = loadPresets();
    return byOs[String(os || '').toLowerCase()] || [];
}

/** 读当前页面真实暴露的 WebGL vendor/renderer */
export async function readWebgl(page) {
    return page.evaluate(() => {
        const gl = document.createElement('canvas').getContext('webgl');
        const d = gl && gl.getExtension('WEBGL_debug_renderer_info');
        return {
            vendor: d ? gl.getParameter(d.UNMASKED_VENDOR_WEBGL) : null,
            renderer: d ? gl.getParameter(d.UNMASKED_RENDERER_WEBGL) : null,
        };
    }).catch(() => ({ vendor: null, renderer: null }));
}

export const OR_SIMILAR_SUFFIX = SUFFIX;
export default { pickRendererFor, presetsForOs, readWebgl, OR_SIMILAR_SUFFIX };
