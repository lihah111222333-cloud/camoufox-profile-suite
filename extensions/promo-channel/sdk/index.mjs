// SPDX-License-Identifier: AGPL-3.0-or-later
// Project-dedicated lightweight browser SDK skeleton for promo-cloud.
// Minimal clean passthrough over shared sdk-core; extend with project-specific helpers as needed.

import {
    assertValidHttpUrl,
    buildViewerUrl,
    createCloudBrowserClient,
    openCloudBrowserModal,
    subscribeCloudBrowserEvents,
    verifyWebhookSignature
} from '../../../fingerprint/shared/sdk-core/index.mjs';

export const SDK_PRODUCT_ID = 'sdk-promo';

export function createPromoBrowserSdk({
    baseUrl,
    s2sToken,
    tenantId,
    webhookSecret = '',
    fetchImpl = globalThis.fetch
} = {}) {
    const client = createCloudBrowserClient({
        baseUrl,
        s2sToken,
        tenantId,
        fetchImpl
    });
    const defaultWebhookSecret = String(webhookSecret || '');

    async function openPromoBrowser({
        startUrl = undefined,
        operatorId = 'operator',
        proxy = undefined,
        sessionMode = 'ephemeral',
        embed = true,
        ...rest
    } = {}) {
        const safeStartUrl = startUrl !== undefined && startUrl !== null && startUrl !== ''
            ? assertValidHttpUrl(startUrl, 'startUrl')
            : undefined;

        const payload = {
            ...rest,
            executionPolicy: 'cloud_only',
            operatorId: String(operatorId || 'operator').trim() || 'operator',
            embed: Boolean(embed)
        };
        if (safeStartUrl !== undefined) payload.startUrl = safeStartUrl;
        if (proxy !== undefined && proxy !== null) payload.proxy = proxy;

        if (sessionMode === 'persistent') {
            return client.openPersistent(payload);
        }
        return client.openEphemeral(payload);
    }

    function verifyPromoWebhook({
        rawBody,
        headers = null,
        signatureHeader = null,
        timestamp = null,
        secret = defaultWebhookSecret,
        toleranceSec = null,
        maxSkewSec = null,
        nowSec = undefined
    } = {}) {
        return verifyWebhookSignature({
            rawBody,
            headers,
            signatureHeader,
            timestamp,
            secret,
            toleranceSec,
            maxSkewSec,
            ...(nowSec !== undefined ? { nowSec } : {})
        });
    }

    return {
        productId: SDK_PRODUCT_ID,
        baseUrl: client.baseUrl,
        tenantId: client.tenantId,
        openPromoBrowser,
        promoteSession: (sessionId, opts) => client.promoteSession(sessionId, opts),
        listSessions: (filters) => client.listSessions(filters),
        listEnvironments: (filters) => client.listEnvironments(filters),
        getEnvironment: (subjectId, opts) => client.getEnvironment(subjectId, opts),
        deleteEnvironment: (subjectId, opts) => client.deleteEnvironment(subjectId, opts),
        getStats: (filters) => client.getStats(filters),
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
