// SPDX-License-Identifier: AGPL-3.0-or-later
//
// webgl-fp.js —— 给 camoufox 选一份「renderer 不带 ", or similar"」的预设。
//
// 背景：camoufox 预设库里 windows 的 400 次抽样，381 条带后缀、19 条是软件光栅器、
// 0 条干净。真实浏览器永不返回 ", or similar"，它是所有 camoufox profile 共用的可识别标记。
//
// 关键约束（实测）：camoufox 内部有一份「真实采集的 WebGL 数据库」，启动时会校验
// vendor+renderer 组合是否在库里。报错原文：
//   No recorded WebGL data for vendor '...' and renderer '...' from Firefox on Windows
// 所以不能随便剥后缀 —— 剥完的串可能不在采集库里。哪些能过取决于 camoufox 内部数据，
// 外部无法预测，只能「试到过为止」。
//
// 传法：fingerprint_preset 必须放在 createAndStartProfile 的【顶层】，
// 放进 launchOptions 会失败（实测 A/B/C 三组对照）。
//
// 演进教训：
//   ① 传 webGl:vendor 会让启动直接失败
//   ② 只传 renderer 再重启，camoufox 按 screen 重采样 GPU，vendor 变了 renderer 没变
//   ③ 剥后缀后可能不在采集库 —— 所以要重试

import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

const SUFFIX = ', or similar';
const SOFTWARE_RE = /Basic Render Driver|SwiftShader|llvmpipe|Software Rasterizer|Mesa OffScreen/i;

async function loadCamoufox() {
    return import('camoufox');
}

/**
 * 抽一份预设：过滤软件光栅器，并剥掉 renderer 后缀。
 * 注意：剥完后是否在 camoufox 采集库里，要靠启动时的重试验证。
 */
export async function buildPatchedPreset(os = 'windows') {
    const mod = await loadCamoufox();
    if (typeof mod.getRandomPreset !== 'function') return null;
    for (let i = 0; i < 12; i += 1) {
        const cand = await mod.getRandomPreset(os);
        if (!cand || typeof cand !== 'object') continue;
        const r = String(cand.webgl?.unmaskedRenderer || '');
        if (SOFTWARE_RE.test(r)) continue;
        const preset = structuredClone(cand);
        const w = preset.webgl || (preset.webgl = {});
        if (typeof w.unmaskedRenderer === 'string' && w.unmaskedRenderer.endsWith(SUFFIX)) {
            w.unmaskedRenderer = w.unmaskedRenderer.slice(0, -SUFFIX.length);
        }
        return {
            preset,
            vendor: w.unmaskedVendor || null,
            renderer: w.unmaskedRenderer || null,
            screen: preset.screen ? preset.screen.width + 'x' + preset.screen.height : null,
        };
    }
    return null;
}

/** 读页面真实暴露的 WebGL / screen / UA，用于启动后验收 */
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

/**
 * 带 preset 启动，失败就换一份重试。
 * @param {Function} start  (profileId, proxy, opts) => Promise<manager>
 * @param {Function} stop   (manager) => Promise<void>
 */
export async function startWithCleanFingerprint(start, stop, profileId, proxy, baseOpts, { maxAttempts = 6, log = () => {} } = {}) {
    let lastErr = null;
    for (let i = 0; i < maxAttempts; i += 1) {
        const picked = await buildPatchedPreset(baseOpts.os || 'windows');
        if (!picked) { lastErr = new Error('预设构建失败'); continue; }
        const id = i === 0 ? profileId : profileId + '-fp' + i;
        log('[' + profileId + '] 指纹尝试 ' + (i + 1) + '/' + maxAttempts + ': vendor=' + picked.vendor + ' screen=' + picked.screen + ' renderer=' + String(picked.renderer).slice(0, 50));
        let mgr = null;
        try {
            mgr = await start(id, proxy, { ...baseOpts, fingerprint_preset: picked.preset });
        } catch (e) {
            lastErr = e;
            const msg = String(e?.cause?.message || e?.message || e);
            // 只有「不在采集库」才值得换一份重试；其它错误（代理/显示尺寸）换 preset 没用
            if (!/No recorded WebGL data/i.test(msg)) throw e;
            continue;
        }
        const fp = await readWebgl(await mgr.getPage()).catch(() => ({}));
        const broken = String(fp.renderer || '').includes(SUFFIX);
        log('[' + profileId + '] 指纹验收: vendor=' + fp.vendor + ' screen=' + fp.screen + ' renderer=' + String(fp.renderer || '').slice(0, 52) + (broken ? ' [仍带破绽]' : ' [干净]'));
        return { manager: mgr, fp, attempts: i + 1 };
    }
    throw lastErr || new Error('指纹预设重试耗尽');
}

export const OR_SIMILAR_SUFFIX = SUFFIX;
export default { buildPatchedPreset, readWebgl, startWithCleanFingerprint, OR_SIMILAR_SUFFIX };
