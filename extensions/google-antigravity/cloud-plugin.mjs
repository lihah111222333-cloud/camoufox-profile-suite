// SPDX-License-Identifier: AGPL-3.0-or-later
// Google Antigravity CloudRoutePlugin for Camoufox Cloud Gateway (L1 optional extension).
// Exposes Antigravity OAuth eligibility verification capabilities and optional status route
// without forcing core cloud-server builds to bundle Google-specific logic.

import {
    ANTIGRAVITY_CLIENT_ID,
    ANTIGRAVITY_CLOUDCODE_BASE_URL,
    ANTIGRAVITY_HUB_PROFILE,
    AntigravityEligibilityError,
    GOOGLE_OAUTH_TOKEN_URL,
    GOOGLE_USERINFO_URL,
    buildAntigravityUserAgent,
    callAntigravityRpc,
    ensureAntigravityProject,
    extractProjectId,
    extractReasonCode,
    extractTierId,
    extractUsesGcpTos,
    extractValidationChallenge,
    fetchAntigravityAvailableModels,
    formatValidationUrlForAccount,
    isDefaultTier,
    normalizeProxyForCurl,
    probeAndEnsureAntigravityEligibility,
    proxiedCurlRequest,
    redactAntigravitySecrets,
    refreshAntigravityAccessToken,
    requiresUserDefinedProject,
    resolveAntigravityClientSecret,
    sanitizeAntigravityValidationUrl,
    selectManagedOnboardTier,
    tiersOf
} from './antigravity-eligibility.mjs';

export {
    ANTIGRAVITY_CLIENT_ID,
    ANTIGRAVITY_CLOUDCODE_BASE_URL,
    ANTIGRAVITY_HUB_PROFILE,
    AntigravityEligibilityError,
    GOOGLE_OAUTH_TOKEN_URL,
    GOOGLE_USERINFO_URL,
    buildAntigravityUserAgent,
    callAntigravityRpc,
    ensureAntigravityProject,
    extractProjectId,
    extractReasonCode,
    extractTierId,
    extractUsesGcpTos,
    extractValidationChallenge,
    fetchAntigravityAvailableModels,
    formatValidationUrlForAccount,
    isDefaultTier,
    normalizeProxyForCurl,
    probeAndEnsureAntigravityEligibility,
    proxiedCurlRequest,
    redactAntigravitySecrets,
    refreshAntigravityAccessToken,
    requiresUserDefinedProject,
    resolveAntigravityClientSecret,
    sanitizeAntigravityValidationUrl,
    selectManagedOnboardTier,
    tiersOf
};

export const CLOUD_PLUGIN_ID = 'google-antigravity';
export const CLOUD_PLUGIN_MOUNT_PREFIX = '/api/ext/antigravity';
export const CLOUD_PLUGIN_ALLOWED_MODES = Object.freeze(['internal_knock']);

export const ANTIGRAVITY_ELIGIBILITY_CAPABILITY = Object.freeze({
    normalizeProxyForCurl,
    probeAndEnsureAntigravityEligibility,
    redactAntigravitySecrets,
    ensureAntigravityProject,
    refreshAntigravityAccessToken,
    fetchAntigravityAvailableModels,
    formatValidationUrlForAccount,
    AntigravityEligibilityError
});

/**
 * Factory conforming to the CloudRoutePlugin contract:
 *   { id, mountPrefix, allowedModes, capabilities, register(ctx, router) }
 */
export function createAntigravityCloudPlugin({
    allowedModes = [...CLOUD_PLUGIN_ALLOWED_MODES]
} = {}) {
    const normalizedModes = Array.isArray(allowedModes) && allowedModes.length > 0
        ? Object.freeze([...allowedModes])
        : CLOUD_PLUGIN_ALLOWED_MODES;

    return {
        id: CLOUD_PLUGIN_ID,
        mountPrefix: CLOUD_PLUGIN_MOUNT_PREFIX,
        allowedModes: normalizedModes,
        capabilities: {
            antigravityEligibility: ANTIGRAVITY_ELIGIBILITY_CAPABILITY
        },
        register(ctx, router) {
            if (ctx && typeof ctx.registerCapability === 'function') {
                ctx.registerCapability('antigravityEligibility', ANTIGRAVITY_ELIGIBILITY_CAPABILITY);
            }
            if (router && typeof router.add === 'function') {
                router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/status`, ({ res, sendJson }) => {
                    sendJson(res, 200, {
                        ok: true,
                        plugin: CLOUD_PLUGIN_ID,
                        mountPrefix: CLOUD_PLUGIN_MOUNT_PREFIX,
                        enabled: true
                    });
                    return true;
                });
            }
        }
    };
}

export const cloudPlugin = createAntigravityCloudPlugin();
export default cloudPlugin;
