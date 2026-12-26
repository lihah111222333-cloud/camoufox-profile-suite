// SPDX-License-Identifier: AGPL-3.0-or-later
// Pure ESM browser embed helpers for Camoufox Cloud Viewer (tab, iframe, modal, postMessage events).
// Zero third-party dependencies, zero Node-only built-ins.

import { assertValidHttpUrl, CloudBrowserSdkError } from './client.mjs';

export const CLOUD_BROWSER_EVENT_TYPES = Object.freeze([
    'cfx:ready',
    'cfx:connected',
    'cfx:disconnected',
    'cfx:stopped',
    'cfx:expired',
    'cfx:oauth-callback'
]);

const EVENT_HANDLER_MAP = Object.freeze({
    'cfx:ready': 'onReady',
    'cfx:connected': 'onConnected',
    'cfx:disconnected': 'onDisconnected',
    'cfx:stopped': 'onStopped',
    'cfx:expired': 'onExpired',
    'cfx:oauth-callback': 'onOAuthCallback'
});

function normalizeStrictOrigin(rawOrigin, label = 'allowedOrigin') {
    const trimmed = String(rawOrigin || '').trim();
    if (!trimmed || trimmed === '*') {
        throw new CloudBrowserSdkError(`${label} must be an explicit http(s) origin (wildcard "*" is forbidden)`, {
            code: 'invalid_allowed_origin'
        });
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new CloudBrowserSdkError(`${label} must be a valid http(s) origin`, {
            code: 'invalid_allowed_origin'
        });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new CloudBrowserSdkError(`${label} only supports http: or https: origins`, {
            code: 'invalid_allowed_origin'
        });
    }
    return parsed.origin.toLowerCase();
}

export function openCloudBrowserTab(viewerUrl, {
    windowName = '_blank',
    features = 'noopener,noreferrer',
    windowObj = globalThis.window
} = {}) {
    const safeUrl = assertValidHttpUrl(viewerUrl, 'viewerUrl');
    if (!windowObj || typeof windowObj.open !== 'function') {
        throw new CloudBrowserSdkError('window.open is unavailable in this environment', {
            code: 'window_unavailable'
        });
    }
    return windowObj.open(safeUrl, String(windowName || '_blank'), String(features ?? ''));
}

export function mountCloudBrowserIframe(container, viewerUrl, {
    title = 'Camoufox Cloud Browser',
    allow = 'clipboard-read; clipboard-write',
    className = '',
    style = {},
    sandbox = null,
    documentObj = globalThis.document
} = {}) {
    const safeUrl = assertValidHttpUrl(viewerUrl, 'viewerUrl');
    if (!container || typeof container.appendChild !== 'function') {
        throw new CloudBrowserSdkError('container element with appendChild() is required', {
            code: 'invalid_container'
        });
    }
    if (!documentObj || typeof documentObj.createElement !== 'function') {
        throw new CloudBrowserSdkError('document.createElement is unavailable in this environment', {
            code: 'document_unavailable'
        });
    }

    const iframe = documentObj.createElement('iframe');
    iframe.src = safeUrl;
    iframe.title = String(title || 'Camoufox Cloud Browser');
    if (allow) iframe.allow = String(allow);
    if (className) iframe.className = String(className);
    if (sandbox && typeof iframe.setAttribute === 'function') {
        iframe.setAttribute('sandbox', String(sandbox));
    }
    if (iframe.style && typeof iframe.style === 'object') {
        Object.assign(iframe.style, {
            width: '100%',
            height: '100%',
            border: '0',
            display: 'block',
            backgroundColor: '#0f172a'
        }, style || {});
    }

    container.appendChild(iframe);
    let destroyed = false;

    return {
        iframe,
        destroy() {
            if (destroyed) return;
            destroyed = true;
            if (typeof iframe.remove === 'function') {
                iframe.remove();
            } else if (iframe.parentNode && typeof iframe.parentNode.removeChild === 'function') {
                iframe.parentNode.removeChild(iframe);
            }
        }
    };
}

export function openCloudBrowserModal(viewerUrl, {
    title = 'Camoufox Cloud Browser',
    width = '92vw',
    height = '88vh',
    maxWidth = '1440px',
    zIndex = 99999,
    closeOnBackdrop = false,
    onClose = null,
    allow = 'clipboard-read; clipboard-write',
    documentObj = globalThis.document,
    mountTarget = null
} = {}) {
    const safeUrl = assertValidHttpUrl(viewerUrl, 'viewerUrl');
    if (!documentObj || typeof documentObj.createElement !== 'function') {
        throw new CloudBrowserSdkError('document.createElement is unavailable in this environment', {
            code: 'document_unavailable'
        });
    }
    const target = mountTarget || documentObj.body;
    if (!target || typeof target.appendChild !== 'function') {
        throw new CloudBrowserSdkError('mount target (document.body) is unavailable', {
            code: 'invalid_container'
        });
    }

    const overlay = documentObj.createElement('div');
    if (typeof overlay.setAttribute === 'function') {
        overlay.setAttribute('role', 'dialog');
        overlay.setAttribute('aria-modal', 'true');
        overlay.setAttribute('data-cfx-modal', '1');
    }
    if (overlay.style) {
        Object.assign(overlay.style, {
            position: 'fixed',
            inset: '0',
            zIndex: String(zIndex),
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            backgroundColor: 'rgba(2, 6, 23, 0.72)',
            padding: '16px',
            boxSizing: 'border-box'
        });
    }

    const dialog = documentObj.createElement('div');
    if (dialog.style) {
        Object.assign(dialog.style, {
            width: String(width),
            height: String(height),
            maxWidth: String(maxWidth),
            display: 'flex',
            flexDirection: 'column',
            borderRadius: '12px',
            overflow: 'hidden',
            backgroundColor: '#0f172a',
            boxShadow: '0 24px 64px rgba(0, 0, 0, 0.5)'
        });
    }

    const header = documentObj.createElement('div');
    if (header.style) {
        Object.assign(header.style, {
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '10px 14px',
            backgroundColor: '#1e293b',
            color: '#f8fafc',
            fontFamily: 'system-ui, -apple-system, sans-serif',
            fontSize: '13px',
            fontWeight: '600'
        });
    }

    const titleEl = documentObj.createElement('span');
    titleEl.textContent = String(title || 'Camoufox Cloud Browser');

    const closeBtn = documentObj.createElement('button');
    closeBtn.type = 'button';
    closeBtn.textContent = 'Close';
    if (closeBtn.style) {
        Object.assign(closeBtn.style, {
            background: '#334155',
            color: '#f8fafc',
            border: '0',
            borderRadius: '6px',
            padding: '4px 10px',
            cursor: 'pointer',
            fontSize: '12px'
        });
    }

    header.appendChild(titleEl);
    header.appendChild(closeBtn);

    const body = documentObj.createElement('div');
    if (body.style) {
        Object.assign(body.style, {
            flex: '1 1 auto',
            minHeight: '0',
            width: '100%'
        });
    }

    const mounted = mountCloudBrowserIframe(body, safeUrl, { title, allow, documentObj });
    dialog.appendChild(header);
    dialog.appendChild(body);
    overlay.appendChild(dialog);
    target.appendChild(overlay);

    let closed = false;
    function close() {
        if (closed) return;
        closed = true;
        mounted.destroy();
        if (typeof overlay.remove === 'function') {
            overlay.remove();
        } else if (overlay.parentNode && typeof overlay.parentNode.removeChild === 'function') {
            overlay.parentNode.removeChild(overlay);
        }
        if (typeof onClose === 'function') {
            onClose();
        }
    }

    if (typeof closeBtn.addEventListener === 'function') {
        closeBtn.addEventListener('click', close);
    }
    if (closeOnBackdrop && typeof overlay.addEventListener === 'function') {
        overlay.addEventListener('click', (evt) => {
            if (evt && evt.target === overlay) close();
        });
    }

    return {
        overlay,
        dialog,
        iframe: mounted.iframe,
        close
    };
}

/**
 * Subscribe to Cloud Viewer postMessage lifecycle events with strict origin verification.
 * Dispatches: cfx:ready, cfx:connected, cfx:disconnected, cfx:stopped, cfx:expired, cfx:oauth-callback.
 */
export function subscribeCloudBrowserEvents(allowedOrigin, handlers = {}, {
    windowObj = globalThis.window,
    sessionId = null
} = {}) {
    const expectedOrigin = normalizeStrictOrigin(allowedOrigin, 'allowedOrigin');
    if (!windowObj || typeof windowObj.addEventListener !== 'function') {
        throw new CloudBrowserSdkError('window.addEventListener is unavailable in this environment', {
            code: 'window_unavailable'
        });
    }

    const safeHandlers = handlers && typeof handlers === 'object' ? handlers : {};
    const expectedSessionId = sessionId ? String(sessionId).trim() : null;

    const listener = (event) => {
        if (!event || typeof event.origin !== 'string') return;
        let actualOrigin;
        try {
            actualOrigin = new URL(event.origin).origin.toLowerCase();
        } catch {
            return;
        }
        if (actualOrigin !== expectedOrigin) return;

        const data = event.data;
        if (!data || typeof data !== 'object' || typeof data.type !== 'string') return;
        const handlerName = EVENT_HANDLER_MAP[data.type];
        if (!handlerName) return;

        if (expectedSessionId && data.sessionId && String(data.sessionId) !== expectedSessionId) {
            return;
        }

        const handler = safeHandlers[handlerName];
        if (typeof handler === 'function') {
            handler(data, event);
        }
        if (typeof safeHandlers.onEvent === 'function') {
            safeHandlers.onEvent(data, event);
        }
    };

    windowObj.addEventListener('message', listener);
    let active = true;

    return function unsubscribe() {
        if (!active) return;
        active = false;
        if (typeof windowObj.removeEventListener === 'function') {
            windowObj.removeEventListener('message', listener);
        }
    };
}
