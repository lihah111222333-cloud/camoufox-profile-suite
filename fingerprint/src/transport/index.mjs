// SPDX-License-Identifier: AGPL-3.0-or-later
// L0 Transport Layer Facade: exposes the unified ProxyTransport contract
// (`direct-proxy`, `netd-tunnel`, plus pluggable extension providers such as `phone-edge`)
// and re-exports all L0 transport primitives.

import crypto from 'node:crypto';
import * as netdBridge from './netd-bridge.mjs';
import * as proxyRelay from './proxy-relay.mjs';
import * as ipReputation from './ip-reputation.mjs';
import * as ping0Gate from './ping0-gate.mjs';
import * as cloudBridge from './cloud-bridge.mjs';
import * as edgeClient from './edge-client.mjs';
import * as accountVaultClient from './account-vault-client.mjs';

export const TRANSPORT_KINDS = Object.freeze({
    DIRECT_PROXY: 'direct-proxy',
    NETD_TUNNEL: 'netd-tunnel',
    PHONE_EDGE: 'phone-edge'
});

const customTransportProviders = new Map();

function generateEndpointId(prefix) {
    return `${prefix}-${crypto.randomBytes(6).toString('hex')}`;
}

export function normalizeProxySpec(rawProxy) {
    if (!rawProxy) {
        throw new Error('ProxyTransport.prepareEndpoint requires a proxy specification');
    }
    if (typeof rawProxy === 'string') {
        const trimmed = rawProxy.trim();
        if (!trimmed) {
            throw new Error('ProxyTransport.prepareEndpoint received an empty proxy URL');
        }
        const parsed = new URL(trimmed.includes('://') ? trimmed : `socks5://${trimmed}`);
        const type = parsed.protocol.replace(/:$/, '').toLowerCase();
        const port = Number(parsed.port || (type === 'https' ? 443 : (type === 'http' ? 80 : 1080)));
        if (!parsed.hostname || !Number.isInteger(port) || port < 1 || port > 65535) {
            throw new Error(`Invalid proxy endpoint URL: ${trimmed}`);
        }
        return {
            type,
            host: parsed.hostname,
            port,
            ...(parsed.username ? { username: decodeURIComponent(parsed.username) } : {}),
            ...(parsed.password ? { password: decodeURIComponent(parsed.password) } : {})
        };
    }
    if (typeof rawProxy === 'object') {
        const host = String(rawProxy.host || rawProxy.server || '').trim();
        const port = Number(rawProxy.port);
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
            throw new Error('ProxyTransport proxy object must include valid host and port');
        }
        const type = String(rawProxy.type || rawProxy.protocol || 'socks5').trim().toLowerCase().replace(/:$/, '');
        return {
            ...rawProxy,
            type,
            host,
            port
        };
    }
    throw new Error('Unsupported proxy specification type');
}

export function formatProxyUrl(proxy) {
    const spec = normalizeProxySpec(proxy);
    const scheme = spec.type || 'socks5';
    const hostPart = spec.host.includes(':') && !spec.host.startsWith('[') ? `[${spec.host}]` : spec.host;
    const authPart = spec.username
        ? `${encodeURIComponent(spec.username)}${spec.password ? `:${encodeURIComponent(spec.password)}` : ''}@`
        : '';
    return `${scheme}://${authPart}${hostPart}:${spec.port}`;
}

/**
 * L0 direct-proxy implementation of the ProxyTransport contract.
 */
export function createDirectProxyTransport({
    preflightFn = netdBridge.preflightProxyHandshake,
    checkReputationFn = ipReputation.checkIpReputation
} = {}) {
    const active = new Map();

    return Object.freeze({
        kind: TRANSPORT_KINDS.DIRECT_PROXY,

        async prepareEndpoint(req = {}) {
            const proxy = normalizeProxySpec(req.proxy || req.endpoint || req.proxyUrl);
            const endpointId = String(req.endpointId || generateEndpointId('direct')).trim();
            let preflight = null;
            if (req.preflight === true && typeof preflightFn === 'function') {
                preflight = await preflightFn(proxy, req.timeoutMs || 4000);
            }
            const resolved = {
                endpointId,
                kind: TRANSPORT_KINDS.DIRECT_PROXY,
                proxy,
                proxyUrl: formatProxyUrl(proxy),
                exitIp: req.exitIp ? String(req.exitIp).trim() : null,
                preflight,
                meta: req.meta ? { ...req.meta } : {}
            };
            active.set(endpointId, resolved);
            return resolved;
        },

        async probePurity(endpoint, opts = {}) {
            const target = typeof endpoint === 'string' ? active.get(endpoint) : endpoint;
            if (!target?.proxy) {
                throw new Error('probePurity requires a resolved proxy endpoint');
            }
            return checkReputationFn({
                proxy: target.proxy,
                ip: opts.ip ?? target.exitIp ?? null,
                ...opts
            });
        },

        async teardown(endpointId) {
            active.delete(String(endpointId || ''));
        },

        getActiveEndpoint(endpointId) {
            return active.get(String(endpointId || '')) || null;
        },

        listActiveEndpoints() {
            return [...active.values()];
        }
    });
}

/**
 * L0 netd-tunnel implementation of the ProxyTransport contract.
 */
export function createNetdTunnelTransport({
    startEngineFn = netdBridge.startProfileNetworkEngine,
    checkReputationFn = ipReputation.checkIpReputation
} = {}) {
    const active = new Map();

    return Object.freeze({
        kind: TRANSPORT_KINDS.NETD_TUNNEL,

        async prepareEndpoint(req = {}) {
            const proxy = normalizeProxySpec(req.proxy || req.endpoint || req.proxyUrl);
            const endpointId = String(req.endpointId || generateEndpointId('netd')).trim();
            const profileId = String(req.profileId || endpointId).trim();
            const handle = await startEngineFn(profileId, proxy, req.netConfig || {}, req.internalOpts || {});
            const effectiveProxy = handle?.browserProxy || handle?.proxy || proxy;
            const resolved = {
                endpointId,
                kind: TRANSPORT_KINDS.NETD_TUNNEL,
                profileId,
                proxy: effectiveProxy,
                proxyUrl: formatProxyUrl(effectiveProxy),
                exitIp: req.exitIp ? String(req.exitIp).trim() : null,
                handle,
                meta: req.meta ? { ...req.meta } : {}
            };
            active.set(endpointId, resolved);
            return resolved;
        },

        async probePurity(endpoint, opts = {}) {
            const target = typeof endpoint === 'string' ? active.get(endpoint) : endpoint;
            if (!target?.proxy) {
                throw new Error('probePurity requires a resolved proxy endpoint');
            }
            return checkReputationFn({
                proxy: target.proxy,
                ip: opts.ip ?? target.exitIp ?? null,
                ...opts
            });
        },

        async teardown(endpointId) {
            const key = String(endpointId || '');
            const entry = active.get(key);
            if (!entry) return;
            active.delete(key);
            const handle = entry.handle;
            if (handle && typeof handle.stop === 'function') {
                await handle.stop();
            } else if (handle && typeof handle.close === 'function') {
                await handle.close();
            }
        },

        getActiveEndpoint(endpointId) {
            return active.get(String(endpointId || '')) || null;
        },

        listActiveEndpoints() {
            return [...active.values()];
        }
    });
}

export function registerProxyTransportProvider(kind, factory) {
    const key = String(kind || '').trim().toLowerCase();
    if (!key) throw new Error('Transport kind must be a non-empty string');
    if (typeof factory !== 'function') throw new Error(`Transport provider for "${key}" must be a factory function`);
    customTransportProviders.set(key, factory);
}

export function unregisterProxyTransportProvider(kind) {
    return customTransportProviders.delete(String(kind || '').trim().toLowerCase());
}

export function listProxyTransportKinds() {
    return [
        TRANSPORT_KINDS.DIRECT_PROXY,
        TRANSPORT_KINDS.NETD_TUNNEL,
        ...customTransportProviders.keys()
    ];
}

export function createProxyTransport(options = {}) {
    const kind = String(options.kind || TRANSPORT_KINDS.DIRECT_PROXY).trim().toLowerCase();
    if (customTransportProviders.has(kind)) {
        return customTransportProviders.get(kind)(options);
    }
    if (kind === TRANSPORT_KINDS.DIRECT_PROXY) {
        return createDirectProxyTransport(options);
    }
    if (kind === TRANSPORT_KINDS.NETD_TUNNEL) {
        return createNetdTunnelTransport(options);
    }
    throw new Error(
        `Unknown ProxyTransport kind "${kind}". Built-in kinds: ${TRANSPORT_KINDS.DIRECT_PROXY}, ${TRANSPORT_KINDS.NETD_TUNNEL}.` +
        (customTransportProviders.size ? ` Registered providers: ${[...customTransportProviders.keys()].join(', ')}.` : '')
    );
}

// Namespaced module exports
export {
    netdBridge,
    proxyRelay,
    ipReputation,
    ping0Gate,
    cloudBridge,
    edgeClient,
    accountVaultClient
};

// Direct flat re-exports of core L0 transport modules
export * from './netd-bridge.mjs';
export * from './proxy-relay.mjs';
export * from './ip-reputation.mjs';
export * from './ping0-gate.mjs';
export * from './cloud-bridge.mjs';
export * from './edge-client.mjs';
export * from './account-vault-client.mjs';
