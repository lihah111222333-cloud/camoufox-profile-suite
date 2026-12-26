// SPDX-License-Identifier: AGPL-3.0-or-later
// Promo Channel CloudRoutePlugin (L1 optional business extension for promo-cloud).
// Enforces field-promotion security policies:
//   - Forced anti-screenshot watermark (never blank)
//   - Restricted clipboard mode (default to_remote_only; blocks remote-to-local exfiltration via 'both')
//   - Session duration ceiling
//   - Public read-only policy & status endpoints under /api/ext/promo/*
//
// Zero dependency on sibling extensions/*, farm/, or biz/.

export const CLOUD_PLUGIN_ID = 'promo-channel';
export const CLOUD_PLUGIN_MOUNT_PREFIX = '/api/ext/promo';
export const CLOUD_PLUGIN_ALLOWED_MODES = Object.freeze(['public_baas']);

export const DEFAULT_PROMO_CHANNEL_POLICY = Object.freeze({
    executionPolicy: 'cloud_only',
    forceWatermark: true,
    defaultClipboardMode: 'to_remote_only',
    allowedClipboardModes: Object.freeze(['to_remote_only', 'disabled']),
    defaultMaxDurationSec: 1800,
    hardMaxDurationSec: 3600,
    watermarkTemplate: 'PROMO · {channel} · {operatorId} · {sessionShort} · {timestamp}'
});

function renderPromoWatermark(template, draft) {
    const ts = new Date().toISOString().slice(0, 16).replace('T', ' ');
    return String(template || DEFAULT_PROMO_CHANNEL_POLICY.watermarkTemplate)
        .replace(/\{channel\}/g, String(draft.channel || draft.tenantId || 'promo'))
        .replace(/\{tenantId\}/g, String(draft.tenantId || 'promo'))
        .replace(/\{operatorId\}/g, String(draft.operatorId || 'agent'))
        .replace(/\{subjectId\}/g, String(draft.subjectId || ''))
        .replace(/\{sessionShort\}/g, String(draft.sessionId || '').slice(0, 8))
        .replace(/\{timestamp\}/g, ts);
}

/**
 * Factory conforming to the CloudRoutePlugin contract:
 *   { id, mountPrefix, allowedModes, capabilities, register(ctx, router) }
 */
export function createPromoChannelCloudPlugin({
    allowedModes = [...CLOUD_PLUGIN_ALLOWED_MODES],
    defaultClipboardMode = DEFAULT_PROMO_CHANNEL_POLICY.defaultClipboardMode,
    defaultMaxDurationSec = DEFAULT_PROMO_CHANNEL_POLICY.defaultMaxDurationSec,
    hardMaxDurationSec = DEFAULT_PROMO_CHANNEL_POLICY.hardMaxDurationSec,
    watermarkTemplate = DEFAULT_PROMO_CHANNEL_POLICY.watermarkTemplate
} = {}) {
    const normalizedModes = Array.isArray(allowedModes) && allowedModes.length > 0
        ? Object.freeze([...allowedModes])
        : CLOUD_PLUGIN_ALLOWED_MODES;

    const effectiveDefaultClipboard = defaultClipboardMode === 'disabled' ? 'disabled' : 'to_remote_only';
    const effectiveHardCapSec = Math.max(60, Math.min(7200, Math.floor(Number(hardMaxDurationSec) || 3600)));
    const effectiveDefaultDurationSec = Math.max(
        60,
        Math.min(effectiveHardCapSec, Math.floor(Number(defaultMaxDurationSec) || 1800))
    );

    const policySnapshot = Object.freeze({
        plugin: CLOUD_PLUGIN_ID,
        executionPolicy: 'cloud_only',
        forceWatermark: true,
        defaultClipboardMode: effectiveDefaultClipboard,
        allowedClipboardModes: Object.freeze(['to_remote_only', 'disabled']),
        defaultMaxDurationSec: effectiveDefaultDurationSec,
        hardMaxDurationSec: effectiveHardCapSec,
        watermarkTemplate: String(watermarkTemplate || DEFAULT_PROMO_CHANNEL_POLICY.watermarkTemplate)
    });

    function applySessionPolicy(draft = {}) {
        const requestedClipboard = String(draft.clipboardMode || effectiveDefaultClipboard).trim().toLowerCase();
        // Never permit 'both' (remote -> local exfiltration) on promo channels
        const clipboardMode = requestedClipboard === 'disabled' ? 'disabled' : 'to_remote_only';

        const rawDuration = Number(draft.maxDurationSec);
        const maxDurationSec = Number.isFinite(rawDuration) && rawDuration > 0
            ? Math.max(60, Math.min(effectiveHardCapSec, Math.floor(rawDuration)))
            : effectiveDefaultDurationSec;

        const baseWatermark = typeof draft.watermarkText === 'string' ? draft.watermarkText.trim() : '';
        const watermarkText = baseWatermark
            ? baseWatermark.slice(0, 200)
            : renderPromoWatermark(policySnapshot.watermarkTemplate, draft);

        return {
            ...draft,
            executionPolicy: 'cloud_only',
            forceWatermark: true,
            clipboardMode,
            maxDurationSec,
            watermarkText
        };
    }

    const capability = Object.freeze({
        getPolicy: () => policySnapshot,
        applySessionPolicy
    });

    return {
        id: CLOUD_PLUGIN_ID,
        mountPrefix: CLOUD_PLUGIN_MOUNT_PREFIX,
        allowedModes: normalizedModes,
        capabilities: {
            promoChannelPolicy: capability
        },
        register(ctx, router) {
            if (ctx && typeof ctx.registerCapability === 'function') {
                ctx.registerCapability('promoChannelPolicy', capability);
            }
            if (ctx && typeof ctx.registerPolicyHook === 'function') {
                ctx.registerPolicyHook(applySessionPolicy);
            }
            if (router && typeof router.add === 'function') {
                router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/policy`, ({ res, sendJson }) => {
                    sendJson(res, 200, {
                        ok: true,
                        policy: policySnapshot
                    });
                    return true;
                });
                router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/status`, ({ res, sendJson }) => {
                    sendJson(res, 200, {
                        ok: true,
                        plugin: CLOUD_PLUGIN_ID,
                        mountPrefix: CLOUD_PLUGIN_MOUNT_PREFIX,
                        enabled: true,
                        policy: policySnapshot
                    });
                    return true;
                });
            }
        }
    };
}

export const cloudPlugin = createPromoChannelCloudPlugin();
export default cloudPlugin;
