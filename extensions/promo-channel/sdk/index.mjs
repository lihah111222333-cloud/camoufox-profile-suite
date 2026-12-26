// SPDX-License-Identifier: AGPL-3.0-or-later
// Project-dedicated lightweight browser SDK for field promotion channels.
// Enforces ephemeral cloud_only sessions, to_remote_only clipboard, forced channel watermark, and <=3600s duration cap.

import {
    CloudBrowserSdkError,
    assertValidHttpUrl,
    buildViewerUrl,
    createCloudBrowserClient,
    openCloudBrowserModal,
    subscribeCloudBrowserEvents,
    verifyWebhookSignature
} from '../../../fingerprint/shared/sdk-core/index.mjs';

export const SDK_PRODUCT_ID = 'sdk-promo';
export const PROMO_DEFAULT_DURATION_SEC = 1800;
export const PROMO_MAX_DURATION_CEILING_SEC = 3600;

function formatChannelWatermark(channelId, operatorId, customWatermark) {
    const cleanChannel = String(channelId || '').trim();
    const cleanOperator = String(operatorId || '').trim();
    const custom = typeof customWatermark === 'string' ? customWatermark.trim() : '';
    if (!custom) {
        return `PROMO · ${cleanChannel} · ${cleanOperator}`.slice(0, 200);
    }
    if (custom.includes(cleanChannel)) {
        return custom.slice(0, 200);
    }
    return `PROMO · ${cleanChannel} · ${custom}`.slice(0, 200);
}

export function createPromoBrowserSdk({
    baseUrl,
    s2sToken,
    tenantId,
    channelId,
    webhookSecret = '',
    fetchImpl = globalThis.fetch
} = {}) {
    const cleanChannelId = String(channelId || '').trim();
    if (!cleanChannelId) {
        throw new CloudBrowserSdkError('channelId is required for promo browser SDK', {
            code: 'invalid_channel_id'
        });
    }

    const client = createCloudBrowserClient({
        baseUrl,
        s2sToken,
        tenantId,
        fetchImpl
    });
    const defaultWebhookSecret = String(webhookSecret || '');

    async function fetchPromoPolicy() {
        return client.requestJson('GET', '/api/ext/promo/policy');
    }

    async function openPromoBrowser({
        startUrl,
        operatorId,
        proxy = undefined,
        watermarkText = undefined,
        maxDurationSec = PROMO_DEFAULT_DURATION_SEC,
        embed = true,
        webhookUrl = undefined
    } = {}) {
        const safeStartUrl = assertValidHttpUrl(startUrl, 'startUrl');
        const cleanOperator = String(operatorId || '').trim();
        if (!cleanOperator) {
            throw new CloudBrowserSdkError('operatorId is required to open a promo browser session', {
                code: 'invalid_operator_id'
            });
        }

        const rawDuration = Number(maxDurationSec);
        const boundedDuration = Number.isFinite(rawDuration) && rawDuration > 0
            ? Math.max(60, Math.min(PROMO_MAX_DURATION_CEILING_SEC, Math.floor(rawDuration)))
            : PROMO_DEFAULT_DURATION_SEC;

        const payload = {
            sessionMode: 'ephemeral',
            executionPolicy: 'cloud_only',
            startUrl: safeStartUrl,
            operatorId: cleanOperator,
            channel: cleanChannelId,
            clipboardMode: 'to_remote_only',
            forceWatermark: true,
            watermarkText: formatChannelWatermark(cleanChannelId, cleanOperator, watermarkText),
            maxDurationSec: boundedDuration,
            embed: Boolean(embed)
        };
        if (proxy !== undefined && proxy !== null) payload.proxy = proxy;
        if (webhookUrl) payload.webhookUrl = assertValidHttpUrl(webhookUrl, 'webhookUrl');

        return client.openEphemeral(payload);
    }

    function verifyPromoWebhook({
        rawBody,
        signatureHeader,
        timestamp = null,
        secret = defaultWebhookSecret,
        maxSkewSec = null,
        nowSec = undefined
    } = {}) {
        return verifyWebhookSignature({
            rawBody,
            signatureHeader,
            timestamp,
            secret,
            maxSkewSec,
            ...(nowSec !== undefined ? { nowSec } : {})
        });
    }

    return {
        productId: SDK_PRODUCT_ID,
        channelId: cleanChannelId,
        baseUrl: client.baseUrl,
        tenantId: client.tenantId,
        fetchPromoPolicy,
        openPromoBrowser,
        refreshTicket: (sessionId, opts) => client.refreshTicket(sessionId, opts),
        getSession: (sessionId) => client.getSession(sessionId),
        stopSession: (sessionId, opts) => client.stopSession(sessionId, opts),
        verifyPromoWebhook,
        buildViewerUrl: (launchTicket, opts) => buildViewerUrl(client.baseUrl, launchTicket, opts)
    };
}

export function mountPromoBrowserModal(viewerUrl, {
    allowedOrigin,
    sessionId = null,
    title = 'Camoufox Promo Cloud Browser',
    onReady = null,
    onConnected = null,
    onDisconnected = null,
    onStopped = null,
    onExpired = null,
    onClose = null,
    autoCloseModalOnStopped = true,
    windowObj = globalThis.window,
    documentObj = globalThis.document,
    mountTarget = null
} = {}) {
    let unsubscribe = () => {};
    let modal = null;

    const cleanup = () => {
        unsubscribe();
        if (typeof onClose === 'function') {
            onClose();
        }
    };

    modal = openCloudBrowserModal(viewerUrl, {
        title,
        onClose: cleanup,
        documentObj,
        mountTarget
    });

    unsubscribe = subscribeCloudBrowserEvents(
        allowedOrigin,
        {
            onReady,
            onConnected,
            onDisconnected,
            onStopped(eventData, rawEvent) {
                if (typeof onStopped === 'function') onStopped(eventData, rawEvent);
                if (autoCloseModalOnStopped) modal.close();
            },
            onExpired(eventData, rawEvent) {
                if (typeof onExpired === 'function') onExpired(eventData, rawEvent);
                if (autoCloseModalOnStopped) modal.close();
            }
        },
        { windowObj, sessionId }
    );

    return {
        ...modal,
        unsubscribe,
        close() {
            modal.close();
        }
    };
}
