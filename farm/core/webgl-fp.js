// SPDX-License-Identifier: AGPL-3.0-or-later
//
// webgl-fp.js —— 给 camoufox 选一份非软件光栅器的原生 WebGL 预设。
//
// 关键事实（实装核验）：
//   真实 Firefox Gecko（Windows / macOS / Linux）始终对 GPU 名称做归桶，返回带 ", or similar" 的串；
//   Camoufox `firefoxGpus()` 采集库中 100% 都是带该归桶格式的真实 Firefox 记录，强行剥离后缀会 0% 命中并破坏自洽。
//   此外 `getRandomPreset(os, ffVersion)` 必须传入当前 Firefox 主版本（>= 149 才会选 v150 现代预设库，否则落回旧库）。

const SUFFIX = ', or similar';
const SOFTWARE_RE = /Basic Render Driver|SwiftShader|llvmpipe|Software Rasterizer|Mesa OffScreen/i;
const DEFAULT_MODERN_FF_MAJOR = 150;

async function loadCamoufox() {
    return import('camoufox');
}

function resolveCamoufoxMajorVersion(mod, explicitFfVersion = null) {
    if (explicitFfVersion !== null && explicitFfVersion !== undefined) {
        const m = String(explicitFfVersion).match(/(\d+)/);
        if (m) return Number(m[1]);
    }
    if (typeof mod?.installedVerStr === 'function') {
        try {
            const ver = mod.installedVerStr();
            const m = String(ver || '').match(/(\d+)/);
            if (m) return Number(m[1]);
        } catch {
            // 未安装二进制时退回现代预设库版本下限，避免命中 pre-v149 旧库
        }
    }
    return DEFAULT_MODERN_FF_MAJOR;
}

/**
 * 抽一份现代预设：仅过滤软件光栅器，完整保留 Firefox 原生 WebGL 归桶串（不剥离 ", or similar"）。
 */
export async function buildPatchedPreset(os = 'windows', { ffVersion = null } = {}) {
    const mod = await loadCamoufox();
    if (typeof mod.getRandomPreset !== 'function') return null;
    const major = resolveCamoufoxMajorVersion(mod, ffVersion);
    for (let i = 0; i < 12; i += 1) {
        const cand = await mod.getRandomPreset(os, major);
        if (!cand || typeof cand !== 'object') continue;
        const r = String(cand.webgl?.unmaskedRenderer || '');
        if (SOFTWARE_RE.test(r)) continue;
        const preset = structuredClone(cand);
        const w = preset.webgl || (preset.webgl = {});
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
export async function startWithCleanFingerprint(start, stop, profileId, proxy, baseOpts = {}, { maxAttempts = 6, log = () => {} } = {}) {
    let lastErr = null;
    for (let i = 0; i < maxAttempts; i += 1) {
        const picked = await buildPatchedPreset(baseOpts.os || 'windows', {
            ffVersion: baseOpts.ff_version ?? null,
        });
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
        const isSoftware = SOFTWARE_RE.test(String(fp.renderer || ''));
        log('[' + profileId + '] 指纹验收: vendor=' + fp.vendor + ' screen=' + fp.screen + ' renderer=' + String(fp.renderer || '').slice(0, 52) + (isSoftware ? ' [软件光栅器]' : ' [原生WebGL]'));
        return { manager: mgr, fp, attempts: i + 1 };
    }
    throw lastErr || new Error('指纹预设重试耗尽');
}

export const OR_SIMILAR_SUFFIX = SUFFIX;
export default { buildPatchedPreset, readWebgl, startWithCleanFingerprint, OR_SIMILAR_SUFFIX };
