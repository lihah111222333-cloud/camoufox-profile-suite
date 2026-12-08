// SPDX-License-Identifier: AGPL-3.0-or-later
//
// webgl-fp.js —— 给 camoufox 的 WebGL renderer 去掉 ", or similar" 破绽，
//                并保证 vendor / renderer / screen / UA 四者来自同一份预设。
//
// 为什么：camoufox 预设库里 284 条 renderer 100% 以 ", or similar" 结尾，
// 真实浏览器永不返回这个后缀，它是一个所有 camoufox profile 共用的可识别标记。
//
// 演进过程（三次都被实测否掉，留作教训）：
//   ① 逐字段覆盖 webGl:renderer + webGl:vendor → 启动直接失败
//   ② 只覆盖 webGl:renderer，启动后读 vendor 再重启 → 重启时 camoufox 按 screen
//      重新采样 GPU，vendor 从 NVIDIA 变成 Intel，与给定 renderer 不配套
//      （等于用一个破绽换另一个破绽）
//   ③ 现方案：用 camoufox 原生的 fingerprint_preset 参数，整份 preset 一次传进去。
//      utils.js:1706 那条分支会同时用 vendor 与 renderer，四者天然自洽。
//
// 用法：把 buildPatchedPreset() 的返回值作为 fingerprint_preset 传给
//       createAndStartProfile 的 launchOptions（client.js 会 structuredClone 透传）。

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const SUFFIX = ', or similar';

/** 取 camoufox 导出的 getRandomPreset（避免硬编码预设文件路径与内部结构） */
async function loadCamoufox() {
    return import('camoufox');
}

/**
 * 取一份指定 OS 的完整预设，并把 renderer 的 ", or similar" 剥掉。
 * @param {string} os 'windows' | 'macos' | 'linux'
 * @returns {Promise<{preset: object, vendor: string, renderer: string, screen: string}|null>}
 */
// 软件光栅器的特征串：抽到就重抽。camoufox 自己的 isSoftwareRenderer 也在防这个，
// 说明预设库里确实混了这类条目。真实用户很少用无 GPU 的机器，抽到反而更可疑。
const SOFTWARE_RENDERER_RE = /Basic Render Driver|SwiftShader|llvmpipe|Software Rasterizer|Mesa OffScreen/i;

export async function buildPatchedPreset(os = 'windows', { maxDraws = 12 } = {}) {
    const mod = await loadCamoufox();
    if (typeof mod.getRandomPreset !== 'function') return null;
    let preset = null;
    for (let i = 0; i < maxDraws; i += 1) {
        const cand = await mod.getRandomPreset(os);
        if (!cand || typeof cand !== 'object') continue;
        const r = String(cand.webgl?.unmaskedRenderer || '');
        if (SOFTWARE_RENDERER_RE.test(r)) continue; // 软件渲染器，重抽
        preset = cand;
        break;
    }
    if (!preset) return null;

    const patched = structuredClone(preset);
    const w = patched.webgl || (patched.webgl = {});
    if (typeof w.unmaskedRenderer === 'string' && w.unmaskedRenderer.endsWith(SUFFIX)) {
        w.unmaskedRenderer = w.unmaskedRenderer.slice(0, -SUFFIX.length);
    }
    return {
        preset: patched,
        vendor: w.unmaskedVendor || null,
        renderer: w.unmaskedRenderer || null,
        screen: preset.screen ? preset.screen.width + 'x' + preset.screen.height : null,
        ua: preset.navigator?.userAgent || null,
    };
}

/** 读当前页面真实暴露的 WebGL vendor/renderer（用于启动后验收） */
export async function readWebgl(page) {
    return page.evaluate(() => {
        const gl = document.createElement('canvas').getContext('webgl');
        const d = gl && gl.getExtension('WEBGL_debug_renderer_info');
        return {
            vendor: d ? gl.getParameter(d.UNMASKED_VENDOR_WEBGL) : null,
            renderer: d ? gl.getParameter(d.UNMASKED_RENDERER_WEBGL) : null,
            screen: screen.width + 'x' + screen.height,
            ua: navigator.userAgent,
        };
    }).catch(() => ({ vendor: null, renderer: null, screen: null, ua: null }));
}

export const OR_SIMILAR_SUFFIX = SUFFIX;
export default { buildPatchedPreset, readWebgl, OR_SIMILAR_SUFFIX };
