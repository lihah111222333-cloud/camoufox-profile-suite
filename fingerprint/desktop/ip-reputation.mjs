// SPDX-License-Identifier: AGPL-3.0-or-later
// Thin re-export shim for L0 fingerprint/src/transport/ip-reputation.mjs.
// Resolves cleanly across source repo, desktop staging, cloud flat release, and isolated tests.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TRANSPORT_FILE = 'ip-reputation.mjs';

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

const mod = await import(pathToFileURL(resolveCanonicalTransportPath()).href);

export const {
    IP_REPUTATION_SCHEMA_VERSION,
    isChallengeHtml,
    buildCurlConfigLines,
    curlFetchText,
    parseIpPureResponse,
    probeIpPure,
    parsePing0Geo,
    parsePing0DetailHtml,
    acquirePing0Session,
    probePing0,
    parseScamalyticsHtml,
    probeScamalytics,
    decodeSpamhausRecords,
    querySpamhausZen,
    probeWhoer,
    parseCloudflareTrace,
    probeSkkConnectivity,
    parseIpqsResponse,
    probeIpqs,
    parseTrustIpResponse,
    probeTrustIp,
    parseBrowserLeaksHtml,
    probeBrowserLeaks,
    evaluateIpAdoption,
    clearIpReputationCache,
    checkIpReputation
} = mod;
