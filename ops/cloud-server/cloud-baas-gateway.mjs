#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Standalone Knock-Free Cloud Gateway Entrypoint for Product: cloud-baas (Camoufox Cloud BaaS).
//
// Security & Isolation Guarantees:
//   - Hard-locked to product="cloud-baas", mode="public_baas", executionPolicy="cloud_only"
//   - allowRawSecretReveal=false, zero business extensions loaded by default
//   - Zero static dependency on Admin/Vault/Sync gateway.mjs, PostgreSQL, farm/, or biz/
//   - Cold-starts cleanly in isolated product tarballs (zero DB / zero desktop backend required)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
    createPublicBaasServer,
    parsePublicGatewayCliArgs
} from './core/cloud-baas-sessions.mjs';

const __filename = fileURLToPath(import.meta.url);
const DEFAULT_PORT = 8450;

function printUsage() {
    console.log(`Usage:
  node ops/cloud-server/cloud-baas-gateway.mjs [options]

Options:
  --host <host>                     Listen host (default: 127.0.0.1 or CLOUD_HOST)
  --port <port>                     Listen port (default: ${DEFAULT_PORT} or CLOUD_PORT)
  --data-dir <dir>                  Runtime data directory (default: CLOUD_DATA_DIR)
  --no-tls                          Disable TLS (for reverse-proxy behind Nginx/Caddy)
  --tls-cert <path>                 TLS certificate path (or CLOUD_TLS_CERT)
  --tls-key <path>                  TLS private key path (or CLOUD_TLS_KEY)
  --web-dist <dir>                  Static web frontend directory (or CLOUD_WEB_DIST_DIR / public-app)
  --plugin-dir <dir>                Extension plugin root directory (repeatable / comma-separated)
  --novnc-dir <dir>                 noVNC static asset directory (or CLOUD_NOVNC_DIR)
  --allowed-frame-ancestors <csv>   Comma-separated iframe parent origins
  --help, -h                        Show this help message
`);
}

export function parseCloudBaasGatewayArgs(argv = process.argv.slice(2)) {
    return parsePublicGatewayCliArgs(argv, { defaultPort: DEFAULT_PORT });
}

export function createCloudBaasGateway(options = {}) {
    const envExt = String(process.env.CLOUD_ALLOWED_EXTENSIONS || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    const allowedExtensions = Array.isArray(options.allowedExtensions)
        ? options.allowedExtensions
        : envExt;

    return createPublicBaasServer({
        ...options,
        productId: 'cloud-baas',
        serviceName: 'camoufox-cloud-baas-gateway',
        forceWatermark: options.forceWatermark ?? (process.env.CLOUD_FORCE_WATERMARK === '1'),
        defaultClipboardMode: options.defaultClipboardMode || process.env.CLOUD_DEFAULT_CLIPBOARD_MODE || 'both',
        allowedExtensions
    });
}

export async function startCloudBaasGateway(options = {}) {
    const host = options.host || process.env.CLOUD_HOST || '127.0.0.1';
    const port = Number.isInteger(options.port) ? options.port : Number(process.env.CLOUD_PORT || DEFAULT_PORT);
    const gw = createCloudBaasGateway(options);
    await gw.ensurePluginsReady();
    await new Promise((resolve, reject) => {
        gw.server.once('error', reject);
        gw.server.listen(port, host, () => {
            gw.server.removeListener('error', reject);
            resolve();
        });
    });
    return gw;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
    const cli = parseCloudBaasGatewayArgs(process.argv.slice(2));
    if (cli.help) {
        printUsage();
        process.exit(0);
    }
    const useTls = !cli.noTls
        && Boolean(cli.tlsCertPath && cli.tlsKeyPath && fs.existsSync(cli.tlsCertPath) && fs.existsSync(cli.tlsKeyPath));
    const gw = await startCloudBaasGateway({
        host: cli.host,
        port: cli.port,
        dataDir: cli.dataDir || undefined,
        useTls,
        tlsCertPath: cli.tlsCertPath,
        tlsKeyPath: cli.tlsKeyPath,
        webDistDir: cli.webDistDir || undefined,
        pluginDirs: cli.pluginDirs.length > 0 ? cli.pluginDirs : null,
        novncDir: cli.novncDir || undefined,
        allowedFrameAncestors: cli.allowedFrameAncestors
    });
    const addr = gw.server.address();
    const listenPort = typeof addr === 'object' && addr ? addr.port : cli.port;
    const proto = useTls ? 'https' : 'http';
    console.log(`[Camoufox Cloud BaaS Gateway] Listening on ${proto}://${cli.host}:${listenPort} | product=${gw.product} | mode=${gw.mode} | policy=${gw.executionPolicy} | plugins=${gw.getLoadedPlugins().join(',') || 'none'}`);

    let shuttingDown = false;
    const shutdown = async () => {
        if (shuttingDown) return;
        shuttingDown = true;
        console.log('[Camoufox Cloud BaaS Gateway] Shutting down...');
        await gw.close();
        process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
}
