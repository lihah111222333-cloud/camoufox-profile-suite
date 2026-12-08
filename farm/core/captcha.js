/**
 * farm/core/captcha.js
 * 验证码适配器，满足 FlowRunner 契约：
 *   captcha.solve({ page, kind }) -> Promise<void>
 *
 * 复用仓库现有的 src/captcha/omo-handler.js（Chromium/GPM/Dolphin CRX 扩展路径）。
 * 注意：Camoufox 基于 Firefox/Gecko，不加载 Chrome CRX 扩展；在该模式下若配置了
 * FARM_CAPTCHA_POLICY=wait（默认），会等待挑战消失；若显式接入外部求解器回调则由回调处理。
 */

export function createCaptchaAdapter(opts = {}) {
    const mode = String(opts.mode || process.env.FARM_CAPTCHA_MODE || 'omo').toLowerCase();

    return {
        kind: mode,
        async solve({ page, kind } = {}) {
            if (!page) return false;
            if (typeof opts.solver === 'function') {
                return opts.solver({ page, kind });
            }
            // 懒加载 src/captcha/omo-handler.js，避免仅执行 list/plan/pool-status 等只读子命令时触发全局 config 告警
            // 真实路径：captcha 已迁到 farm/src/，不再走仓库根软链
            const { clickRecaptchaRefreshButton, setupOMOCaptchaExtension } = await import('../../farm/src/captcha/omo-handler.js');
            // 复用 src/captcha/omo-handler.js 的扩展触发逻辑（Firefox/Camoufox 会安全跳过）
            await setupOMOCaptchaExtension(page).catch(() => false);
            if (kind === 'recaptcha-v2') {
                await clickRecaptchaRefreshButton(page).catch(() => false);
            }
            return true;
        }
    };
}

export function createCaptchaFromConfig(opts = {}, env = process.env) {
    const policy = String(opts.captchaPolicy || env.FARM_CAPTCHA_POLICY || 'wait').toLowerCase();
    if (policy === 'skip') return null;
    if (opts.captcha || env.FARM_CAPTCHA_MODE || env.OMOCAPTCHA_KEY) {
        return createCaptchaAdapter({ mode: opts.captcha || env.FARM_CAPTCHA_MODE || 'omo' });
    }
    return null;
}

export default { createCaptchaAdapter, createCaptchaFromConfig };
