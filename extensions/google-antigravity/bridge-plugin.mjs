// SPDX-License-Identifier: AGPL-3.0-or-later
// Business extension: Google Antigravity Desktop Bridge RPC & HUD Plugin.
// Encapsulates `profile.verifyAccount` (QR→SMS downgrade), `antigravity.link` / `antigravity.links`,
// and the Google-specific HUD action slot (`qr_to_sms`).
//
// Zero depth-sensitive relative imports (all runtime dependencies are injected via BridgeRuntimeContext)
// so this plugin works identically in source repo, staged desktop bundles, and flat cloud deployments.

import { execFile as nodeExecFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export const GOOGLE_ANTIGRAVITY_PLUGIN_ID = 'google-antigravity';
export const ANTIGRAVITY_VERIFY_CLI_ENV = 'CAMOUFOX_ANTIGRAVITY_VERIFY_CLI';
export const ANTIGRAVITY_VERIFY_CLI_LEGACY_ENV = 'ANTIGRAVITY_CLI';

export const GOOGLE_QR_TO_SMS_HUD_ACTION = Object.freeze({
    id: 'qr_to_sms',
    label: '转短信',
    icon: '📲',
    buttonLabel: '📲 转短信',
    busyLabel: '⏳ 处理中',
    defaultSuccessLabel: '✓ 已转短信',
    defaultErrorLabel: '⚠ 转换失败',
    rpcMethod: 'profile.verifyAccount',
    resultMapper: 'qr_failure_label',
    timeoutEnv: 'CAMOUFOX_QR_RPC_TIMEOUT',
    timeoutPayloadKey: 'qr_rpc_timeout',
    defaultTimeoutSec: 45,
    bgColor: [0.52, 0.28, 0.86, 0.94],
    width: 76,
    tooltip: '将 Google 二维码验证降级为短信验证'
});

function createPluginError(ctx, status, message, code = null, body = null) {
    if (ctx && typeof ctx.createRpcError === 'function') {
        return ctx.createRpcError(status, message, code, body);
    }
    if (ctx && typeof ctx.RpcError === 'function') {
        return new ctx.RpcError(status, message, code, body);
    }
    const err = new Error(message);
    err.status = status;
    err.code = code;
    err.body = body;
    return err;
}

/**
 * Resolve the Antigravity verification CLI script strictly from configuration or environment
 * variables (`CAMOUFOX_ANTIGRAVITY_VERIFY_CLI`, legacy fallback `ANTIGRAVITY_CLI`).
 * Never probes hardcoded developer-machine paths.
 */
export function resolveAntigravityVerifyCliPath({
    env = process.env,
    config = null,
    existsSync = fs.existsSync
} = {}) {
    const candidates = [];
    const pushCandidate = (rawPath, source) => {
        const clean = String(rawPath || '').trim();
        if (!clean) return;
        candidates.push({ path: path.resolve(clean), raw: clean, source });
    };

    if (config && typeof config === 'object') {
        pushCandidate(config.antigravityVerifyCli, 'config.antigravityVerifyCli');
        pushCandidate(config.verifyCliPath, 'config.verifyCliPath');
    }
    if (env && typeof env === 'object') {
        pushCandidate(env[ANTIGRAVITY_VERIFY_CLI_ENV], `env.${ANTIGRAVITY_VERIFY_CLI_ENV}`);
        pushCandidate(env[ANTIGRAVITY_VERIFY_CLI_LEGACY_ENV], `env.${ANTIGRAVITY_VERIFY_CLI_LEGACY_ENV}`);
    }

    if (candidates.length === 0) {
        return {
            ok: false,
            code: 'antigravity_verify_cli_not_configured',
            envVar: ANTIGRAVITY_VERIFY_CLI_ENV,
            error: `未配置 Antigravity 验证 CLI 路径，请设置环境变量 ${ANTIGRAVITY_VERIFY_CLI_ENV} 或在配置中指定 antigravityVerifyCli。`
        };
    }

    for (const candidate of candidates) {
        try {
            if (existsSync(candidate.path)) {
                return {
                    ok: true,
                    cliPath: candidate.path,
                    source: candidate.source
                };
            }
        } catch {
            // ignore stat error and try next configured candidate
        }
    }

    return {
        ok: false,
        code: 'antigravity_verify_cli_not_found',
        envVar: ANTIGRAVITY_VERIFY_CLI_ENV,
        cliPath: candidates[0].path,
        source: candidates[0].source,
        error: `已配置的 Antigravity 验证 CLI 文件不存在：${candidates[0].path}（请检查 ${ANTIGRAVITY_VERIFY_CLI_ENV}）。`
    };
}

export function createGoogleAntigravityBridgePlugin(options = {}) {
    const requiredFeatures = Array.isArray(options.requiredFeatures) ? [...options.requiredFeatures] : [];
    const clientAllowedMethods = Array.isArray(options.clientAllowedMethods)
        ? [...options.clientAllowedMethods]
        : ['profile.verifyAccount'];
    const adminGateLockedAllowedMethods = Array.isArray(options.adminGateLockedAllowedMethods)
        ? [...options.adminGateLockedAllowedMethods]
        : ['profile.verifyAccount'];

    return {
        id: GOOGLE_ANTIGRAVITY_PLUGIN_ID,
        requiredFeatures,
        clientAllowedMethods,
        adminGateLockedAllowedMethods,
        hudActions: [GOOGLE_QR_TO_SMS_HUD_ACTION],
        register(ctx, registry) {
            // One-button entry (HUD「转短信」): acquire a challenge when the tab has none, then run the
            // full QR→SMS downgrade and always answer with an actionable verdict.
            registry.register('profile.verifyAccount', async (params = {}, reqCtx = {}) => {
                const activeLocalProcesses = ctx.activeLocalProcesses;
                const profileId = String(params?.profileId || '').trim();
                const target = activeLocalProcesses?.get?.(profileId);
                if (!target?.pwContext) {
                    throw createPluginError(ctx, 409, '请先打开该环境的浏览器窗口后再执行二维码转短信');
                }
                const pages = target.pwContext.pages?.() || [];
                const hasChallenge = pages.some((p) => {
                    try {
                        const u = String(p.url() || '');
                        return u.includes('/challenge/iap');
                    } catch {
                        return false;
                    }
                });
                if (!hasChallenge) {
                    try {
                        await ctx.openCloudShellVerifyChallenge(target, { timeoutMs: 60000 });
                    } catch (err) {
                        const reason = String(err?.message || err).split('\n')[0];
                        const outcome = { ok: false, stage: 'no_challenge', error: reason };
                        const classified = typeof ctx.classifyQrOutcome === 'function'
                            ? ctx.classifyQrOutcome(outcome)
                            : { verdict: 'environment-blocked', hint: reason };
                        return {
                            ...classified,
                            ok: false,
                            code: 'environment_blocked',
                            error: `拿不到验证挑战：${reason}`
                        };
                    }
                }
                const state = reqCtx?.state || ctx.loadState?.() || {};
                return await ctx.downgradeGoogleQrForProfile(state, { profileId: params?.profileId });
            });

            // Antigravity verification link discovery via configured external CLI (no hardcoded dev paths).
            const handleAntigravityLink = async (params = {}, reqCtx = {}) => {
                const state = reqCtx?.state || (typeof ctx.loadState === 'function' ? ctx.loadState() : null);
                const pluginConfig = typeof ctx.getAntigravityConfig === 'function'
                    ? ctx.getAntigravityConfig(state)
                    : (ctx.antigravityConfig || state?.antigravityConfig || null);
                const env = reqCtx?.env || ctx.env || process.env;
                const existsSync = ctx.fs?.existsSync || fs.existsSync;
                const resolved = resolveAntigravityVerifyCliPath({ env, config: pluginConfig, existsSync });
                if (!resolved.ok) {
                    return {
                        ok: false,
                        code: resolved.code,
                        error: resolved.error,
                        envVar: resolved.envVar,
                        ...(resolved.cliPath ? { cliPath: resolved.cliPath } : {}),
                        rows: [],
                        links: []
                    };
                }

                const execFileFn = ctx.execFile || nodeExecFile;
                const argv = [resolved.cliPath, params?.account || params?.home ? 'link' : 'accounts'];
                if (params?.home) argv.push('--home', String(params.home));
                const out = await new Promise((resolve, reject) => {
                    execFileFn(
                        process.execPath,
                        argv,
                        { timeout: 180000, maxBuffer: 8 * 1024 * 1024 },
                        (err, stdout, stderr) => {
                            if (err) {
                                return reject(createPluginError(
                                    ctx,
                                    502,
                                    `CLI 失败：${String(stderr || err.message).split('\n')[0]}`,
                                    'antigravity_verify_cli_failed'
                                ));
                            }
                            resolve(String(stdout || ''));
                        }
                    );
                });

                const rows = out
                    .split('\n')
                    .map((line) => line.trim())
                    .filter((line) => line.startsWith('{'))
                    .map((line) => {
                        try {
                            return JSON.parse(line);
                        } catch {
                            return null;
                        }
                    })
                    .filter(Boolean);

                const needle = String(params?.account || '').toLowerCase();
                const filtered = needle
                    ? rows.filter((row) => {
                        let decodedUrl = '';
                        try {
                            decodedUrl = decodeURIComponent(String(row.validation_url || '')).toLowerCase();
                        } catch {
                            decodedUrl = String(row.validation_url || '').toLowerCase();
                        }
                        return (
                            String(row.email || '').toLowerCase() === needle
                            || String(row.hash || '').toLowerCase().startsWith(needle.slice(0, 12))
                            || decodedUrl.includes(needle)
                        );
                    })
                    : rows;

                return {
                    ok: filtered.some((row) => row.validation_url) || filtered.some((row) => row.needsVerification === false),
                    rows: filtered,
                    links: filtered
                        .filter((row) => row.validation_url)
                        .map((row) => ({ hash: row.hash, email: row.email, url: row.validation_url }))
                };
            };

            registry.register('antigravity.link', handleAntigravityLink);
            registry.register('antigravity.links', handleAntigravityLink);
        }
    };
}

export const googleAntigravityBridgePlugin = createGoogleAntigravityBridgePlugin();
export default googleAntigravityBridgePlugin;
