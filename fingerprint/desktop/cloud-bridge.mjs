// SPDX-License-Identifier: AGPL-3.0-or-later
// Thin re-export shim for L0 fingerprint/src/transport/cloud-bridge.mjs.
// Resolves cleanly across source repo, desktop staging, cloud flat release, and isolated tests
// (including bundled sibling cloud-defaults.json discovery).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TRANSPORT_FILE = 'cloud-bridge.mjs';

function resolveCanonicalTransportPath() {
    const candidates = [
        path.resolve(__dirname, '..', 'src', 'transport', TRANSPORT_FILE),
        path.resolve(__dirname, '..', '..', 'fingerprint', 'src', 'transport', TRANSPORT_FILE),
        path.resolve(__dirname, '..', '..', 'src', 'transport', TRANSPORT_FILE),
        process.env.CAMOUFOX_TRANSPORT_DIR
            ? path.resolve(process.env.CAMOUFOX_TRANSPORT_DIR, TRANSPORT_FILE)
            : null,
        process.env.CAMOUFOX_REPO_ROOT
            ? path.resolve(process.env.CAMOUFOX_REPO_ROOT, 'fingerprint', 'src', 'transport', TRANSPORT_FILE)
            : null,
        path.resolve(process.cwd(), 'fingerprint', 'src', 'transport', TRANSPORT_FILE),
        path.resolve(process.cwd(), 'src', 'transport', TRANSPORT_FILE),
        path.resolve(process.cwd(), '..', 'fingerprint', 'src', 'transport', TRANSPORT_FILE),
        path.resolve(process.cwd(), '..', 'src', 'transport', TRANSPORT_FILE)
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
        `Unable to locate src/transport/${TRANSPORT_FILE} from ${__dirname} (checked: ${candidates.join(', ')})`
    );
}

function buildImportHref() {
    const canonicalHref = pathToFileURL(resolveCanonicalTransportPath()).href;
    const localDefaults = path.join(__dirname, 'cloud-defaults.json');
    const ownSearch = new URL(import.meta.url).search;
    if (fs.existsSync(localDefaults)) {
        const params = new URLSearchParams();
        params.set('defaults', localDefaults);
        if (ownSearch) params.set('q', ownSearch);
        return `${canonicalHref}?${params.toString()}`;
    }
    if (ownSearch) {
        return `${canonicalHref}${ownSearch}`;
    }
    return canonicalHref;
}

const mod = await import(buildImportHref());

export const {
    DEFAULT_CLOUD_CONFIG,
    OFFICIAL_CLOUD_GATEWAY_PINS,
    normalizeFingerprint,
    resolveCloudTlsPinForServer,
    decodeKnockToken,
    assertCurrentCloudHost,
    normalizeCloudConfig,
    buildKnockPacket,
    sendCloudKnockSequence,
    checkCloudPeerCertificate,
    createPinnedHttpsAgent,
    probeCloudHealth,
    extractCloudSessionCookieFromHeaders,
    extractCookiePairFromCookieHeader,
    requestCloudGatewayBinary,
    streamCloudGatewayRequest,
    requestCloudGatewayJson,
    proxyCloudHttpRequest,
    proxyCloudWebSocketUpgrade
} = mod;
