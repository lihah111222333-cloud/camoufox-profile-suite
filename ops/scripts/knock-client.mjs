#!/usr/bin/env node
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);

export const DEFAULT_DELAY_MS = 120;
export const DEFAULT_TARGET_PORT = 8443;
export const MAX_TOTAL_DELAY_MS = 1500;

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function printUsage() {
    console.log(`Usage:
  node scripts/knock-client.mjs --host <ip-or-host> --ports <p1,p2,p3> --secret <hex> [options]
  node scripts/knock-client.mjs --config <knock-config.json> --host <ip-or-host> [options]
  node scripts/knock-client.mjs --token <base64url-token> [--open [url]]

Options:
  --host <host>        Target server IP or hostname
  --ports <p1,p2,p3>   Three comma-separated UDP knock ports
  --secret <hex>       HMAC-SHA256 shared secret (hex)
  --config <path>      Path to knock-config.json (loads ports, secret, targetPort)
  --token <token>      One-line base64url token encoding { host, ports, secret, url }
  --delay <ms>         Delay in ms between packets (default: ${DEFAULT_DELAY_MS}, range: 0..${MAX_TOTAL_DELAY_MS})
  --open [url]         After knocking, test TCP connectivity and open gateway URL
  --no-browser         With --open, only verify TCP connectivity without launching a browser
  --check-port <port>  TCP port to verify when --open is used (default: URL port or ${DEFAULT_TARGET_PORT})
  --help               Show this help message
`);
}

export function computeKnockHmac(secret, step, port, timestampMs, nonceHex) {
    const payload = `v1:${step}:${port}:${timestampMs}:${nonceHex}`;
    return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

export function buildKnockPacket({ step, port, secret, timestampMs = Date.now(), nonce = crypto.randomBytes(8).toString('hex') }) {
    const stepNum = Number(step);
    const portNum = Number(port);
    const tsNum = Math.trunc(Number(timestampMs));
    if (!Number.isInteger(stepNum) || stepNum < 1 || stepNum > 3) {
        throw new Error(`Invalid knock step: ${String(step)}`);
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        throw new Error(`Invalid knock port: ${String(port)}`);
    }
    if (!Number.isFinite(tsNum) || tsNum <= 0) {
        throw new Error(`Invalid timestampMs: ${String(timestampMs)}`);
    }
    if (typeof nonce !== 'string' || !/^[0-9a-f]{16}$/.test(nonce)) {
        throw new Error('Nonce must be 16 lowercase hex characters');
    }
    if (typeof secret !== 'string' || secret.length === 0) {
        throw new Error('Knock secret is required');
    }
    const hmacHex = computeKnockHmac(secret, stepNum, portNum, tsNum, nonce);
    return `v1:${stepNum}:${tsNum}:${nonce}:${hmacHex}`;
}

export function parsePortsInput(portsInput) {
    const list = Array.isArray(portsInput)
        ? portsInput
        : String(portsInput || '')
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean);

    if (list.length !== 3) {
        throw new Error('Exactly 3 UDP ports are required (e.g. --ports 31001,42002,53003)');
    }
    const nums = list.map((p) => Number(p));
    const seen = new Set();
    for (const p of nums) {
        if (!Number.isInteger(p) || p < 1 || p > 65535) {
            throw new Error(`Invalid UDP port: ${String(p)}`);
        }
        if (seen.has(p)) {
            throw new Error(`Duplicate UDP port: ${p}`);
        }
        seen.add(p);
    }
    return nums;
}

export function encodeKnockToken({ host, ports, secret, url }) {
    if (typeof host !== 'string' || !host.trim()) {
        throw new Error('Token host is required');
    }
    const validPorts = parsePortsInput(ports);
    if (typeof secret !== 'string' || secret.length === 0) {
        throw new Error('Token secret is required');
    }
    const payload = {
        host: host.trim(),
        ports: validPorts,
        secret
    };
    if (url) {
        payload.url = String(url).trim();
    }
    return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

export function decodeKnockToken(token) {
    if (typeof token !== 'string' || !token.trim()) {
        throw new Error('Knock token is empty');
    }
    let parsed;
    try {
        const raw = Buffer.from(token.trim(), 'base64url').toString('utf8');
        parsed = JSON.parse(raw);
    } catch {
        throw new Error('Invalid knock token format (expected base64url JSON)');
    }
    if (!parsed || typeof parsed !== 'object') {
        throw new Error('Invalid knock token payload');
    }
    const host = typeof parsed.host === 'string' ? parsed.host.trim() : '';
    if (!host) {
        throw new Error('Knock token missing host');
    }
    const ports = parsePortsInput(parsed.ports);
    const secret = typeof parsed.secret === 'string' ? parsed.secret : '';
    if (!secret) {
        throw new Error('Knock token missing secret');
    }
    const url = typeof parsed.url === 'string' && parsed.url.trim() ? parsed.url.trim() : '';
    return { host, ports, secret, url };
}

export function parseArgs(argv = process.argv.slice(2)) {
    const opts = {
        host: process.env.KNOCK_HOST || '',
        ports: process.env.KNOCK_PORTS || '',
        secret: process.env.KNOCK_SECRET || '',
        config: process.env.CLOUD_KNOCK_CONFIG || '',
        token: process.env.KNOCK_TOKEN || '',
        delayMs: DEFAULT_DELAY_MS,
        open: false,
        openUrl: '',
        noBrowser: false,
        checkPort: null,
        help: false
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            opts.help = true;
        } else if (arg === '--host' && argv[i + 1]) {
            opts.host = argv[++i];
        } else if (arg.startsWith('--host=')) {
            opts.host = arg.slice('--host='.length);
        } else if (arg === '--ports' && argv[i + 1]) {
            opts.ports = argv[++i];
        } else if (arg.startsWith('--ports=')) {
            opts.ports = arg.slice('--ports='.length);
        } else if (arg === '--secret' && argv[i + 1]) {
            opts.secret = argv[++i];
        } else if (arg.startsWith('--secret=')) {
            opts.secret = arg.slice('--secret='.length);
        } else if (arg === '--config' && argv[i + 1]) {
            opts.config = argv[++i];
        } else if (arg.startsWith('--config=')) {
            opts.config = arg.slice('--config='.length);
        } else if (arg === '--token' && argv[i + 1]) {
            opts.token = argv[++i];
        } else if (arg.startsWith('--token=')) {
            opts.token = arg.slice('--token='.length);
        } else if (arg === '--delay' && argv[i + 1]) {
            opts.delayMs = Number(argv[++i]);
        } else if (arg.startsWith('--delay=')) {
            opts.delayMs = Number(arg.slice('--delay='.length));
        } else if (arg === '--open') {
            opts.open = true;
            if (argv[i + 1] && !argv[i + 1].startsWith('-')) {
                opts.openUrl = argv[++i];
            }
        } else if (arg.startsWith('--open=')) {
            opts.open = true;
            opts.openUrl = arg.slice('--open='.length);
        } else if (arg === '--no-browser') {
            opts.noBrowser = true;
        } else if (arg === '--check-port' && argv[i + 1]) {
            opts.checkPort = Number(argv[++i]);
        } else if (arg.startsWith('--check-port=')) {
            opts.checkPort = Number(arg.slice('--check-port='.length));
        } else {
            throw new Error(`Unknown argument: ${arg}`);
        }
    }

    return opts;
}

export function resolveClientOptions(opts) {
    let host = opts.host || '';
    let ports = opts.ports ? parsePortsInput(opts.ports) : null;
    let secret = opts.secret || '';
    let url = opts.openUrl || '';
    let targetPort = opts.checkPort || DEFAULT_TARGET_PORT;

    if (opts.token) {
        const decoded = decodeKnockToken(opts.token);
        if (!host) host = decoded.host;
        if (!ports) ports = decoded.ports;
        if (!secret) secret = decoded.secret;
        if (!url && decoded.url) url = decoded.url;
    }

    if (opts.config) {
        const resolved = path.resolve(opts.config);
        const cfg = JSON.parse(fs.readFileSync(resolved, 'utf8'));
        if (!ports && cfg.ports) ports = parsePortsInput(cfg.ports);
        if (!secret && cfg.secret) secret = String(cfg.secret);
        if (!host && cfg.host) host = String(cfg.host);
        if (!opts.checkPort && Number.isInteger(cfg.targetPort)) {
            targetPort = cfg.targetPort;
        }
    }

    if (!host && url) {
        try {
            const parsedUrl = new URL(url);
            host = parsedUrl.hostname;
            if (!opts.checkPort && parsedUrl.port) {
                targetPort = Number(parsedUrl.port);
            }
        } catch {
            // validate below
        }
    }

    if (!host) {
        throw new Error('Missing --host (or --token containing host)');
    }
    if (!ports) {
        throw new Error('Missing --ports (or --config / --token)');
    }
    if (!secret) {
        throw new Error('Missing --secret (or --config / --token)');
    }

    const delayMs = Number.isFinite(opts.delayMs) ? Math.trunc(opts.delayMs) : DEFAULT_DELAY_MS;
    if (delayMs < 0 || delayMs > MAX_TOTAL_DELAY_MS) {
        throw new Error(`Invalid --delay (expected 0..${MAX_TOTAL_DELAY_MS}ms): ${opts.delayMs}`);
    }

    if (url) {
        let parsedUrl;
        try {
            parsedUrl = new URL(url);
        } catch {
            throw new Error(`Invalid --open URL: ${url}`);
        }
        if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
            throw new Error(`Unsupported --open URL protocol: ${parsedUrl.protocol}`);
        }
        if (!opts.checkPort) {
            targetPort = parsedUrl.port ? Number(parsedUrl.port) : parsedUrl.protocol === 'https:' ? 443 : 80;
        }
    } else if (opts.open) {
        const hostForUrl = net.isIPv6(host) ? `[${host}]` : host;
        url = `https://${hostForUrl}:${targetPort}`;
    }

    return {
        host,
        ports,
        secret,
        delayMs,
        open: Boolean(opts.open),
        url,
        noBrowser: Boolean(opts.noBrowser),
        targetPort
    };
}

function sendUdpDatagram(socket, packet, port, host) {
    return new Promise((resolve, reject) => {
        const buf = Buffer.from(packet, 'utf8');
        socket.send(buf, port, host, (err) => {
            if (err) reject(err);
            else resolve();
        });
    });
}

function sendTcpPacket(packet, port, host, timeoutMs = 3500) {
    return new Promise((resolve, reject) => {
        const ipVersion = net.isIP(host);
        const connOpts = { host, port };
        if (ipVersion === 4 || ipVersion === 6) {
            connOpts.family = ipVersion;
        }
        const sock = net.createConnection(connOpts);
        sock.setNoDelay(true);
        let connected = false;
        let written = false;
        let settled = false;
        let lastErr = null;

        const finishOk = () => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { sock.destroy(); } catch {}
            resolve();
        };

        const finishErr = (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { sock.destroy(); } catch {}
            reject(err);
        };

        const timer = setTimeout(() => {
            if (connected && written) {
                finishOk();
                return;
            }
            finishErr(new Error(`TCP knock timeout (${host}:${port})`));
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();

        sock.once('connect', () => {
            connected = true;
            sock.write(Buffer.from(`${packet}\n`, 'utf8'), (writeErr) => {
                if (writeErr) {
                    lastErr = writeErr;
                    finishErr(writeErr);
                    return;
                }
                written = true;
                // Wait for knockd's zero-byte FIN after '\n' so TUN/VPN proxies never abort on early half-close.
            });
        });

        sock.on('end', () => {
            if (connected && written) {
                finishOk();
            }
        });

        sock.on('error', (err) => {
            if (connected && written) {
                finishOk();
                return;
            }
            lastErr = err;
            finishErr(err);
        });

        sock.on('close', () => {
            if (connected && written) {
                finishOk();
            } else if (!settled) {
                finishErr(lastErr || new Error(`TCP knock closed before delivery (${host}:${port})`));
            }
        });
    });
}

/**
 * Send the 3-step HMAC-authenticated knock sequence (TCP primary with automatic UDP fallback).
 */
export async function sendKnockSequence({
    host,
    ports,
    secret,
    delayMs = DEFAULT_DELAY_MS,
    now = () => Date.now(),
    protocol = 'auto',
    tcpTimeoutMs = 3500
}) {
    if (typeof host !== 'string' || !host.trim()) {
        throw new Error('Knock host is required');
    }
    const cleanHost = host.trim();
    const validPorts = parsePortsInput(ports);
    if (typeof secret !== 'string' || secret.length === 0) {
        throw new Error('Knock secret is required');
    }
    const spacingMs = Number.isFinite(Number(delayMs)) ? Math.max(0, Math.trunc(Number(delayMs))) : DEFAULT_DELAY_MS;
    const mode = String(protocol || 'auto').trim().toLowerCase();
    const startedAt = Date.now();

    if (mode === 'tcp' || mode === 'auto') {
        const tcpSpacingMs = Math.min(spacingMs, 60);
        const tcpSent = [];
        try {
            for (let i = 0; i < 3; i++) {
                const step = i + 1;
                const port = validPorts[i];
                const timestampMs = now();
                const nonce = crypto.randomBytes(8).toString('hex');
                const packet = buildKnockPacket({ step, port, secret, timestampMs, nonce });
                await sendTcpPacket(packet, port, cleanHost, tcpTimeoutMs);
                tcpSent.push({ step, port, timestampMs, nonce });
                if (i < 2 && tcpSpacingMs > 0) {
                    await sleep(tcpSpacingMs);
                }
            }
            return {
                ok: true,
                host: cleanHost,
                ports: validPorts,
                protocol: 'tcp',
                sent: tcpSent,
                elapsedMs: Date.now() - startedAt
            };
        } catch (tcpErr) {
            if (mode === 'tcp') {
                throw tcpErr;
            }
        }
    }

    const socketType = net.isIPv6(cleanHost) ? 'udp6' : 'udp4';
    const socket = dgram.createSocket(socketType);
    const sent = [];

    try {
        for (let i = 0; i < 3; i++) {
            const step = i + 1;
            const port = validPorts[i];
            const timestampMs = now();
            const nonce = crypto.randomBytes(8).toString('hex');
            const packet = buildKnockPacket({ step, port, secret, timestampMs, nonce });
            await sendUdpDatagram(socket, packet, port, cleanHost);
            sent.push({ step, port, timestampMs, nonce });
            if (i < 2 && spacingMs > 0) {
                await sleep(spacingMs);
            }
        }
    } finally {
        await new Promise((resolve) => {
            try {
                socket.close(() => resolve());
            } catch {
                resolve();
            }
        });
    }

    return {
        ok: true,
        host: cleanHost,
        ports: validPorts,
        protocol: 'udp',
        sent,
        elapsedMs: Date.now() - startedAt
    };
}

export function testTcpConnectivity(host, port, timeoutMs = 3000) {
    return new Promise((resolve) => {
        const sock = net.createConnection({ host, port });
        let settled = false;
        const finish = (ok, error = null) => {
            if (settled) return;
            settled = true;
            sock.destroy();
            resolve({ ok, error });
        };
        sock.setTimeout(timeoutMs, () => finish(false, 'timeout'));
        sock.once('connect', () => finish(true, null));
        sock.once('error', (err) => finish(false, err?.code || err?.message || 'error'));
    });
}

function openUrlInBrowser(url) {
    return new Promise((resolve) => {
        let cmd;
        let args;
        if (process.platform === 'darwin') {
            cmd = 'open';
            args = [url];
        } else if (process.platform === 'win32') {
            cmd = 'cmd';
            args = ['/c', 'start', '', url];
        } else {
            cmd = 'xdg-open';
            args = [url];
        }
        execFile(cmd, args, (err) => {
            resolve({ launched: !err, error: err ? err.message : null });
        });
    });
}

async function runMain() {
    const rawOpts = parseArgs(process.argv.slice(2));
    if (rawOpts.help) {
        printUsage();
        return;
    }

    const opts = resolveClientOptions(rawOpts);
    const result = await sendKnockSequence({
        host: opts.host,
        ports: opts.ports,
        secret: opts.secret,
        delayMs: opts.delayMs
    });

    console.log(
        `[knock-client] Sent 3-step knock sequence to ${result.host} ` +
        `(ports: ${result.ports.join(' -> ')}, elapsed: ${result.elapsedMs}ms)`
    );

    if (opts.open) {
        // Brief pause for firewall rule application on the server
        await sleep(200);
        const probe = await testTcpConnectivity(opts.host, opts.targetPort, 3500);
        if (probe.ok) {
            console.log(`[knock-client] TCP ${opts.host}:${opts.targetPort} is OPEN!`);
        } else {
            console.log(
                `[knock-client] TCP ${opts.host}:${opts.targetPort} probe returned "${probe.error}" ` +
                `(rule may still be applying or service may be stopped).`
            );
        }

        if (!opts.noBrowser && opts.url) {
            const opened = await openUrlInBrowser(opts.url);
            if (opened.launched) {
                console.log(`[knock-client] Opened ${opts.url}`);
            } else {
                console.log(`[knock-client] Gateway URL: ${opts.url}`);
            }
        } else if (opts.url) {
            console.log(`[knock-client] Gateway URL: ${opts.url}`);
        }
    }
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
    runMain().catch((err) => {
        console.error('[knock-client] Error:', err?.message || err);
        process.exit(1);
    });
}
