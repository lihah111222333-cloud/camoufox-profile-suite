// SPDX-License-Identifier: AGPL-3.0-or-later
// Minimal Promo Channel CloudRoutePlugin skeleton (L1 optional business extension for promo-cloud).
// Intentionally carries no hard-coded business restrictions; extend here as concrete promo features arise.
//
// Zero dependency on sibling extensions/*, farm/, or biz/.

export const CLOUD_PLUGIN_ID = 'promo-channel';
export const CLOUD_PLUGIN_MOUNT_PREFIX = '/api/ext/promo';
export const CLOUD_PLUGIN_ALLOWED_MODES = Object.freeze(['public_baas']);

/**
 * Factory conforming to the CloudRoutePlugin contract:
 *   { id, mountPrefix, allowedModes, register(ctx, router) }
 */
export function createPromoChannelCloudPlugin({
    allowedModes = [...CLOUD_PLUGIN_ALLOWED_MODES]
} = {}) {
    const normalizedModes = Array.isArray(allowedModes) && allowedModes.length > 0
        ? Object.freeze([...allowedModes])
        : CLOUD_PLUGIN_ALLOWED_MODES;

    return {
        id: CLOUD_PLUGIN_ID,
        mountPrefix: CLOUD_PLUGIN_MOUNT_PREFIX,
        allowedModes: normalizedModes,
        register(_ctx, router) {
            if (router && typeof router.add === 'function') {
                router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/health`, ({ res, sendJson }) => {
                    sendJson(res, 200, {
                        ok: true,
                        plugin: CLOUD_PLUGIN_ID
                    });
                    return true;
                });
            }
        }
    };
}

export const cloudPlugin = createPromoChannelCloudPlugin();
export default cloudPlugin;
