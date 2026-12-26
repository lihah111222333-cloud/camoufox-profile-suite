// SPDX-License-Identifier: AGPL-3.0-or-later
// Project-dedicated lightweight browser SDK for Account Pool Platforms.
// Supports visual ephemeral OAuth onboarding (with callback capture) and persistent cloud account sessions.

import {
    CloudBrowserSdkError,
    assertValidHttpUrl,
    buildViewerUrl,
    createCloudBrowserClient,
    openCloudBrowserModal,
    openCloudBrowserTab,
    subscribeCloudBrowserEvents,
    verifyWebhookSignature
} from '../../../fingerprint/shared/sdk-core/index.mjs';

export const SDK_PRODUCT_ID = 'sdk-pool-platform';

export function createPoolPlatformBrowserSdk({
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

    async function openOAuthOnboarding({
        oauthUrl,
        proxy = undefined,
        fingerprintPreset = undefined,
        operatorId,
        callbackPattern = undefined,
        redirectHosts = undefined,
        loopbackPorts = undefined,
        autoCloseOnCallback = true,
        promoteOnClose = undefined,
        webhookUrl = undefined,
        maxDurationSec = undefined,
        embed = true
    } = {}) {
        const startUrl = assertValidHttpUrl(oauthUrl, 'oauthUrl');
        const cleanOperator = String(operatorId || '').trim();
        if (!cleanOperator) {
            throw new CloudBrowserSdkError('operatorId is required for OAuth onboarding', {
                code: 'invalid_operator_id'
            });
        }

        const cleanPattern = typeof callbackPattern === 'string' && callbackPattern.trim()
            ? callbackPattern.trim()
            : '';
        const cleanHosts = Array.isArray(redirectHosts)
            ? redirectHosts.map((h) => String(h).trim()).filter(Boolean)
            : [];
        const cleanPorts = Array.isArray(loopbackPorts)
            ? loopbackPorts
                .map((p) => Number(p))
                .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
            : [];

        const payload = {
            sessionMode: 'ephemeral',
            executionPolicy: 'cloud_only',
            startUrl,
            operatorId: cleanOperator,
            embed: Boolean(embed)
        };

        if (cleanPattern || cleanHosts.length > 0 || cleanPorts.length > 0) {
            const captureCallback = {
                autoCloseOnCallback: Boolean(autoCloseOnCallback)
            };
            if (cleanPattern) captureCallback.urlPattern = cleanPattern;
            if (cleanHosts.length > 0) captureCallback.redirectHosts = cleanHosts;
            if (cleanPorts.length > 0) captureCallback.loopbackPorts = cleanPorts;
            payload.captureCallback = captureCallback;
        }

        if (proxy !== undefined && proxy !== null) payload.proxy = proxy;
        if (fingerprintPreset !== undefined && fingerprintPreset !== null) payload.fingerprintPreset = fingerprintPreset;
        if (promoteOnClose !== undefined && promoteOnClose !== null) {
            if (typeof promoteOnClose === 'object' && !Array.isArray(promoteOnClose)) {
                payload.promoteOnClose = { ...promoteOnClose };
            } else if (typeof promoteOnClose === 'boolean') {
                payload.promoteOnClose = promoteOnClose;
            }
        }
        if (webhookUrl) payload.webhookUrl = assertValidHttpUrl(webhookUrl, 'webhookUrl');
        if (maxDurationSec !== undefined && maxDurationSec !== null) payload.maxDurationSec = maxDurationSec;

        return client.openEphemeral(payload);
    }

    async function openPoolAccount({
        accountId,
        operatorId = 'operator',
        proxyOverride = undefined,
        maxDurationSec = undefined,
        embed = false
    } = {}) {
        const cleanAccountId = String(accountId || '').trim();
        if (!cleanAccountId) {
            throw new CloudBrowserSdkError('accountId is required', { code: 'invalid_account_id' });
        }
        const payload = {
            subjectId: cleanAccountId,
            sessionMode: 'persistent',
            executionPolicy: 'cloud_only',
            operatorId: String(operatorId || 'operator').trim() || 'operator',
            embed: Boolean(embed)
        };
        if (proxyOverride !== undefined && proxyOverride !== null) payload.proxyOverride = proxyOverride;
        if (maxDurationSec !== undefined && maxDurationSec !== null) payload.maxDurationSec = maxDurationSec;

        return client.openPersistent(payload);
    }

    function verifyOAuthWebhook({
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
        openOAuthOnboarding,
        openPoolAccount,
        refreshTicket: (sessionId, opts) => client.refreshTicket(sessionId, opts),
        getSession: (sessionId) => client.getSession(sessionId),
        stopSession: (sessionId, opts) => client.stopSession(sessionId, opts),
        verifyOAuthWebhook,
        buildViewerUrl: (launchTicket, opts) => buildViewerUrl(client.baseUrl, launchTicket, opts)
    };
}

export function mountOAuthOnboardingModal(viewerUrl, {
    allowedOrigin,
    sessionId = null,
    title = 'OAuth Onboarding Browser',
    onReady = null,
    onConnected = null,
    onDisconnected = null,
    onOAuthCallback = null,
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
            onOAuthCallback,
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

export function openOAuthOnboardingTab(viewerUrl, opts = {}) {
    return openCloudBrowserTab(viewerUrl, {
        windowName: opts.windowName || '_blank',
        features: opts.features ?? 'noopener,noreferrer',
        windowObj: opts.windowObj || globalThis.window
    });
}
