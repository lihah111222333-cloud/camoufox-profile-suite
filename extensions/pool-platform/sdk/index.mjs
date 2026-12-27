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

    function normalizePoolPromoteOnClose(promoteOnClose) {
        if (promoteOnClose === undefined || promoteOnClose === null) return undefined;
        if (typeof promoteOnClose === 'boolean') return promoteOnClose;
        if (typeof promoteOnClose === 'object' && !Array.isArray(promoteOnClose)) {
            const { accountId, ...rest } = promoteOnClose;
            const out = { ...rest };
            const cleanAccountId = accountId !== undefined && accountId !== null ? String(accountId).trim() : '';
            if (cleanAccountId) {
                if (!out.targetSubjectId || !String(out.targetSubjectId).trim()) {
                    out.targetSubjectId = cleanAccountId;
                }
                if (!out.subjectId || !String(out.subjectId).trim()) {
                    out.subjectId = cleanAccountId;
                }
            }
            return out;
        }
        throw new CloudBrowserSdkError('promoteOnClose must be a boolean or plain object', {
            code: 'invalid_promote_on_close'
        });
    }

    async function openOAuthOnboarding({
        oauthUrl,
        accountId = undefined,
        subjectId = undefined,
        subjectLabel = undefined,
        sessionMode = undefined,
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
        metadata = undefined,
        embed = true
    } = {}) {
        const startUrl = assertValidHttpUrl(oauthUrl, 'oauthUrl');
        const cleanOperator = String(operatorId || '').trim();
        if (!cleanOperator) {
            throw new CloudBrowserSdkError('operatorId is required for OAuth onboarding', {
                code: 'invalid_operator_id'
            });
        }

        const resolvedSubjectId = String(accountId || subjectId || '').trim();
        let resolvedMode;
        if (sessionMode !== undefined && sessionMode !== null && String(sessionMode).trim() !== '') {
            const normalizedMode = String(sessionMode).trim().toLowerCase();
            if (normalizedMode !== 'persistent' && normalizedMode !== 'ephemeral') {
                throw new CloudBrowserSdkError('sessionMode must be "persistent" or "ephemeral"', {
                    code: 'invalid_session_mode'
                });
            }
            if (normalizedMode === 'persistent' && !resolvedSubjectId) {
                throw new CloudBrowserSdkError('accountId or subjectId is required when sessionMode is "persistent"', {
                    code: 'invalid_subject_id'
                });
            }
            resolvedMode = normalizedMode;
        } else {
            resolvedMode = resolvedSubjectId ? 'persistent' : 'ephemeral';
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
            sessionMode: resolvedMode,
            executionPolicy: 'cloud_only',
            startUrl,
            operatorId: cleanOperator,
            embed: Boolean(embed)
        };

        if (resolvedSubjectId) payload.subjectId = resolvedSubjectId;
        if (subjectLabel !== undefined && subjectLabel !== null && String(subjectLabel).trim() !== '') {
            payload.subjectLabel = String(subjectLabel).trim();
        }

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
            payload.promoteOnClose = normalizePoolPromoteOnClose(promoteOnClose);
        }
        if (webhookUrl) payload.webhookUrl = assertValidHttpUrl(webhookUrl, 'webhookUrl');
        if (maxDurationSec !== undefined && maxDurationSec !== null) payload.maxDurationSec = maxDurationSec;
        if (metadata !== undefined && metadata !== null) {
            if (typeof metadata !== 'object' || Array.isArray(metadata)) {
                throw new CloudBrowserSdkError('metadata must be a plain object', { code: 'invalid_metadata' });
            }
            payload.metadata = { ...metadata };
        }

        if (resolvedMode === 'persistent') {
            return client.openPersistent(payload);
        }
        return client.openEphemeral(payload);
    }

    async function openPoolAccount({
        accountId,
        operatorId = 'operator',
        startUrl = undefined,
        subjectLabel = undefined,
        proxy = undefined,
        proxyOverride = undefined,
        fingerprintPreset = undefined,
        captureCallback = undefined,
        webhookUrl = undefined,
        maxDurationSec = undefined,
        metadata = undefined,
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
        if (startUrl !== undefined && startUrl !== null && String(startUrl).trim() !== '') {
            payload.startUrl = assertValidHttpUrl(startUrl, 'startUrl');
        }
        if (subjectLabel !== undefined && subjectLabel !== null && String(subjectLabel).trim() !== '') {
            payload.subjectLabel = String(subjectLabel).trim();
        }
        if (proxy !== undefined && proxy !== null) payload.proxy = proxy;
        if (proxyOverride !== undefined && proxyOverride !== null) payload.proxyOverride = proxyOverride;
        if (fingerprintPreset !== undefined && fingerprintPreset !== null) payload.fingerprintPreset = fingerprintPreset;
        if (captureCallback !== undefined && captureCallback !== null) {
            if (typeof captureCallback !== 'object' || Array.isArray(captureCallback)) {
                throw new CloudBrowserSdkError('captureCallback must be a plain object', {
                    code: 'invalid_capture_callback'
                });
            }
            payload.captureCallback = { ...captureCallback };
        }
        if (webhookUrl !== undefined && webhookUrl !== null && String(webhookUrl).trim() !== '') {
            payload.webhookUrl = assertValidHttpUrl(webhookUrl, 'webhookUrl');
        }
        if (maxDurationSec !== undefined && maxDurationSec !== null) payload.maxDurationSec = maxDurationSec;
        if (metadata !== undefined && metadata !== null) {
            if (typeof metadata !== 'object' || Array.isArray(metadata)) {
                throw new CloudBrowserSdkError('metadata must be a plain object', { code: 'invalid_metadata' });
            }
            payload.metadata = { ...metadata };
        }

        return client.openPersistent(payload);
    }

    function promoteSession(sessionId, opts = {}) {
        const { accountId, subjectId, ...rest } = opts || {};
        const resolvedSubjectId = String(accountId || subjectId || '').trim();
        return client.promoteSession(sessionId, {
            ...rest,
            subjectId: resolvedSubjectId
        });
    }

    function stopSession(sessionId, opts = {}) {
        if (!opts || typeof opts !== 'object') {
            return client.stopSession(sessionId, opts);
        }
        if (opts.promoteOnClose !== undefined && opts.promoteOnClose !== null) {
            return client.stopSession(sessionId, {
                ...opts,
                promoteOnClose: normalizePoolPromoteOnClose(opts.promoteOnClose)
            });
        }
        return client.stopSession(sessionId, opts);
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
        promoteSession,
        listSessions: (filters) => client.listSessions(filters),
        listEnvironments: (filters) => client.listEnvironments(filters),
        getEnvironment: (accountId, opts) => client.getEnvironment(accountId, opts),
        deleteEnvironment: (accountId, opts) => client.deleteEnvironment(accountId, opts),
        getStats: (filters) => client.getStats(filters),
        refreshTicket: (sessionId, opts) => client.refreshTicket(sessionId, opts),
        getSession: (sessionId) => client.getSession(sessionId),
        stopSession,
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
