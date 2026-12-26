// SPDX-License-Identifier: AGPL-3.0-or-later
// Business Extension: phone-edge-transport
// Thin ProxyTransport adapter wrapping L0 edge-client (phone-edge reverse tunnel + SIM pool)
// behind the standard L0 ProxyTransport contract (`kind: 'phone-edge'`).

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveL0TransportIndexPath() {
    const candidates = [
        path.resolve(__dirname, '..', '..', 'fingerprint', 'src', 'transport', 'index.mjs'),
        path.resolve(__dirname, '..', '..', 'src', 'transport', 'index.mjs'),
        path.resolve(__dirname, '..', '..', '..', 'src', 'transport', 'index.mjs'),
        path.resolve(__dirname, '..', '..', '..', 'fingerprint', 'src', 'transport', 'index.mjs'),
        process.env.CAMOUFOX_REPO_ROOT
            ? path.resolve(process.env.CAMOUFOX_REPO_ROOT, 'fingerprint', 'src', 'transport', 'index.mjs')
            : null,
        path.resolve(process.cwd(), 'fingerprint', 'src', 'transport', 'index.mjs'),
        path.resolve(process.cwd(), 'src', 'transport', 'index.mjs')
    ].filter(Boolean);

    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            try {
                return fs.realpathSync(candidate);
            } catch {
                return candidate;
            }
        }
    }

    throw new Error(
        `Unable to locate L0 transport/index.mjs from ${__dirname} (checked: ${candidates.join(', ')})`
    );
}

const l0Transport = await import(pathToFileURL(resolveL0TransportIndexPath()).href);

const {
    TRANSPORT_KINDS,
    EDGE_DEFAULT_BASE,
    EDGE_DEFAULT_TOKEN_FILE,
    EdgeApiError,
    createEdgeClient,
    extractVerificationCode,
    normalizeTunnelEgress,
    normalizeProxySpec,
    formatProxyUrl,
    checkIpReputation,
    registerProxyTransportProvider
} = l0Transport;

export const EXTENSION_ID = 'phone-edge-transport';
export const PHONE_EDGE_TRANSPORT_KIND = TRANSPORT_KINDS.PHONE_EDGE;

function generateEndpointId() {
    return `phone-edge-${crypto.randomBytes(6).toString('hex')}`;
}

function buildProxyFromTunnel(tunnel, egress = null, defaultHost = '127.0.0.1') {
    if (!tunnel || typeof tunnel !== 'object') {
        throw new Error('phone-edge-transport: missing tunnel payload');
    }
    if (egress && egress.host && Number.isInteger(Number(egress.port)) && Number(egress.port) >= 1) {
        return normalizeProxySpec({
            type: String(egress.kind || 'socks5').trim().toLowerCase(),
            host: egress.host,
            port: Number(egress.port),
            ...(egress.username ? { username: egress.username } : {}),
            ...(egress.password ? { password: egress.password } : {})
        });
    }
    if (tunnel.proxy && typeof tunnel.proxy === 'object') {
        return normalizeProxySpec(tunnel.proxy);
    }
    const proxyUrl = tunnel.proxyUrl || tunnel.socksUrl || tunnel.socks5Url || '';
    if (proxyUrl) {
        return normalizeProxySpec(proxyUrl);
    }
    const host = String(tunnel.socksHost || tunnel.listen_host || tunnel.host || defaultHost).trim();
    const port = Number(tunnel.socksPort || tunnel.listen_port || tunnel.port || tunnel.local_port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error('phone-edge-transport: tunnel entry does not contain a valid socks port');
    }
    return normalizeProxySpec({
        type: String(tunnel.protocol || tunnel.type || 'socks5').trim().toLowerCase(),
        host,
        port,
        ...(tunnel.username ? { username: tunnel.username } : {}),
        ...(tunnel.password ? { password: tunnel.password } : {})
    });
}

/**
 * Create a ProxyTransport implementation backed by phone-edge (`kind: 'phone-edge'`).
 * Implements the L0 ProxyTransport contract:
 *   - readonly kind = 'phone-edge'
 *   - prepareEndpoint(req) -> Promise<ResolvedProxyEndpoint>
 *   - probePurity(endpoint, opts) -> Promise<IpPurityReport>
 *   - teardown(endpointId) -> Promise<void>
 */
export function createPhoneEdgeTransport(options = {}) {
    const client = options.client || createEdgeClient({
        baseUrl: options.baseUrl,
        username: options.username,
        password: options.password,
        shellKey: options.shellKey,
        tokenFile: options.tokenFile,
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs
    });
    const checkReputationFn = options.checkReputationFn || checkIpReputation;
    const defaultSocksHost = String(options.defaultSocksHost || '127.0.0.1').trim() || '127.0.0.1';
    const active = new Map();

    return Object.freeze({
        kind: PHONE_EDGE_TRANSPORT_KIND,
        extensionId: EXTENSION_ID,

        getClient() {
            return client;
        },

        async prepareEndpoint(req = {}) {
            const endpointId = String(req.endpointId || generateEndpointId()).trim();
            let tunnelRecord = req.tunnel || null;
            let openedByTransport = false;

            if (!tunnelRecord && req.proxy) {
                const proxy = normalizeProxySpec(req.proxy);
                const egress = req.egress ? normalizeTunnelEgress(req.egress) : null;
                const resolved = {
                    endpointId,
                    kind: PHONE_EDGE_TRANSPORT_KIND,
                    proxy,
                    proxyUrl: formatProxyUrl(proxy),
                    exitIp: req.exitIp || egress?.ip || req.egress?.egress_ip || req.egress?.exit_ip || null,
                    deviceSerial: req.serial || req.deviceSerial || null,
                    egress,
                    openedByTransport: false,
                    meta: req.meta ? { ...req.meta } : {}
                };
                active.set(endpointId, resolved);
                return resolved;
            }

            if (!tunnelRecord) {
                const serial = String(req.serial || req.deviceSerial || '').trim();
                if (serial && typeof client.openTunnel === 'function') {
                    tunnelRecord = await client.openTunnel(serial, req.openOptions || {});
                    openedByTransport = true;
                } else if (typeof client.listTunnels === 'function') {
                    const res = await client.listTunnels(req.listOptions || {});
                    const list = Array.isArray(res) ? res : (res?.tunnels || res?.items || []);
                    tunnelRecord = serial
                        ? list.find((item) => String(item?.serial || item?.device_serial || '').trim() === serial) || null
                        : list[0] || null;
                }
            }

            if (!tunnelRecord) {
                throw new Error('phone-edge-transport: no tunnel available to prepare endpoint');
            }

            const egress = normalizeTunnelEgress(tunnelRecord);
            const proxy = buildProxyFromTunnel(tunnelRecord, egress, defaultSocksHost);
            const exitIp = req.exitIp
                || egress?.ip
                || tunnelRecord.egress_ip
                || tunnelRecord.egressIp
                || tunnelRecord.exit_ip
                || tunnelRecord.exitIp
                || null;
            const resolved = {
                endpointId,
                kind: PHONE_EDGE_TRANSPORT_KIND,
                proxy,
                proxyUrl: formatProxyUrl(proxy),
                exitIp,
                deviceSerial: String(tunnelRecord.serial || tunnelRecord.device_serial || egress?.sn || req.serial || '').trim() || null,
                egress,
                tunnel: tunnelRecord,
                openedByTransport,
                onTeardown: typeof req.onTeardown === 'function' ? req.onTeardown : null,
                meta: req.meta ? { ...req.meta } : {}
            };
            active.set(endpointId, resolved);
            return resolved;
        },

        async probePurity(endpoint, opts = {}) {
            const target = typeof endpoint === 'string' ? active.get(endpoint) : endpoint;
            if (!target?.proxy) {
                throw new Error('phone-edge-transport: probePurity requires a resolved endpoint');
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
            if (typeof entry.onTeardown === 'function') {
                await entry.onTeardown(entry);
                return;
            }
            if (entry.openedByTransport && entry.deviceSerial && typeof client.closeTunnel === 'function') {
                await client.closeTunnel(entry.deviceSerial);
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

export function registerPhoneEdgeTransport(defaultOptions = {}) {
    registerProxyTransportProvider(PHONE_EDGE_TRANSPORT_KIND, (opts = {}) =>
        createPhoneEdgeTransport({ ...defaultOptions, ...opts })
    );
    return PHONE_EDGE_TRANSPORT_KIND;
}

export {
    EDGE_DEFAULT_BASE,
    EDGE_DEFAULT_TOKEN_FILE,
    EdgeApiError,
    createEdgeClient,
    extractVerificationCode,
    normalizeTunnelEgress
};
