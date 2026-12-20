#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Zero-dependency pre-boot crash telemetry reporter.
// Invoked by the Tauri shell when `desktop/server.mjs` exits before `/api/health` comes up
// (e.g. ESM `ERR_MODULE_NOT_FOUND`, syntax error, or early native runtime failure).
//
// CRITICAL INVARIANT: MUST NOT contain any relative ESM imports (`./*` or `../*`) or npm
// package imports — ONLY Node.js built-in `node:*` modules — so it executes reliably even
// if another file in the bundle is missing or corrupted.

import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const OFFICIAL_PINS = Object.freeze({
    '156.240.236.16:8443': 'F952BB9108ECB8B409AF7EF611F7478B7AE7BEAD987B3E9ADCB4DB81AC888E57',
    '156.240.236.16:8444': 'F952BB9108ECB8B409AF7EF611F7478B7AE7BEAD987B3E9ADCB4DB81AC888E57',
    '156.238.245.223:9443': '9A007B260633F6DD5315C7E7A83D5204BAC662E99559F60F16BA922C52C257FD',
    '156.238.245.223:9444': '9A007B260633F6DD5315C7E7A83D5204BAC662E99559F60F16BA922C52C257FD'
});

function normalizePin(fp) {
    return String(fp || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();
}

function readJsonSafe(p) {
    try {
        if (!p || !fs.existsSync(p)) return null;
        return JSON.parse(fs.readFileSync(p, 'utf8'));
    } catch {
        return null;
    }
}

function resolveDefaultStateDir() {
    if (process.env.CAMOUFOX_STATE_DIR) return process.env.CAMOUFOX_STATE_DIR;
    const home = os.homedir();
    if (process.platform === 'win32') {
        const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
        return path.join(localAppData, 'gmail-account-creator');
    }
    return path.join(home, '.local', 'state', 'gmail-account-creator');
}

function decodeKnockToken(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return null;
    try {
        const norm = trimmed.replace(/-/g, '+').replace(/_/g, '/');
        const pad = norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4));
        const obj = JSON.parse(Buffer.from(norm + pad, 'base64').toString('utf8'));
        const host = String(obj?.host || '').trim();
        const secret = String(obj?.secret || '').trim();
        const ports = Array.isArray(obj?.ports) ? obj.ports.map(Number).filter((p) => Number.isInteger(p) && p > 0 && p <= 65535) : [];
        const url = String(obj?.url || '').trim();
        if (!host || !secret || ports.length !== 3) return null;
        return { host, ports, secret, url };
    } catch {
        return null;
    }
}

function buildKnockPacket(step, port, secret) {
    const ts = Date.now();
    const nonce = crypto.randomBytes(8).toString('hex');
    const hmac = crypto.createHmac('sha256', String(secret)).update(`v1:${step}:${port}:${ts}:${nonce}`).digest('hex');
    return Buffer.from(`v1:${step}:${ts}:${nonce}:${hmac}`, 'utf8');
}

async function sendBestEffortKnock({ host, ports, secret }) {
    // Try TCP knock first (TUN-friendly), then UDP knock
    try {
        for (let i = 0; i < ports.length; i += 1) {
            const port = ports[i];
            const pkt = Buffer.concat([buildKnockPacket(i + 1, port, secret), Buffer.from('\n', 'utf8')]);
            await new Promise((resolve) => {
                const sock = net.createConnection({ host, port });
                const timer = setTimeout(() => { try { sock.destroy(); } catch {} resolve(); }, 1200);
                sock.once('connect', () => {
                    sock.write(pkt, () => {
                        setTimeout(() => { clearTimeout(timer); try { sock.destroy(); } catch {} resolve(); }, 80);
                    });
                });
                sock.on('error', () => { clearTimeout(timer); resolve(); });
            });
        }
    } catch {
        // ignore
    }
    try {
        const udp = dgram.createSocket(net.isIP(host) === 6 ? 'udp6' : 'udp4');
        for (let i = 0; i < ports.length; i += 1) {
            const pkt = buildKnockPacket(i + 1, ports[i], secret);
            await new Promise((resolve) => udp.send(pkt, ports[i], host, () => resolve()));
            await new Promise((r) => setTimeout(r, 70));
        }
        udp.close();
    } catch {
        // ignore
    }
}

export function buildBootCrashEvent({
    crashMessage,
    edition = 'admin',
    appVersion = 'unknown',
    stateDir = resolveDefaultStateDir()
} = {}) {
    let machineId = '';
    const midFile = path.join(stateDir, '.telemetry-machine-id');
    try {
        if (fs.existsSync(midFile)) {
            machineId = fs.readFileSync(midFile, 'utf8').trim();
        }
        if (!machineId) {
            machineId = crypto.randomBytes(16).toString('hex');
            fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
            fs.writeFileSync(midFile, `${machineId}\n`, { mode: 0o600 });
        }
    } catch {
        machineId = crypto.createHash('sha256').update(`${os.hostname()}|${os.userInfo().username}`).digest('hex').slice(0, 32);
    }
    const msg = String(crashMessage || 'Unknown startup error').slice(0, 16_000);
    return {
        machineId,
        hostname: os.hostname(),
        username: (() => { try { return os.userInfo().username; } catch { return 'unknown'; } })(),
        edition,
        appVersion,
        event: {
            id: crypto.randomUUID(),
            ts: new Date().toISOString(),
            level: 'error',
            category: 'startup-crash',
            message: msg.split('\n')[0].slice(0, 500) || 'Camoufox Studio Startup Error',
            stack: msg,
            context: {
                platform: process.platform,
                arch: process.arch,
                osRelease: os.release(),
                nodeVersion: process.version,
                baseDir: __dirname
            }
        }
    };
}

function appendToTelemetrySpool(stateDir, evt) {
    try {
        fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
        const spoolPath = path.join(stateDir, 'telemetry-spool.json');
        let list = [];
        if (fs.existsSync(spoolPath)) {
            const parsed = readJsonSafe(spoolPath);
            if (Array.isArray(parsed)) list = parsed;
            else if (Array.isArray(parsed?.events)) list = parsed.events;
        }
        list.push(evt);
        if (list.length > 200) list = list.slice(-200);
        fs.writeFileSync(spoolPath, JSON.stringify(list), { mode: 0o600 });
    } catch {
        // ignore spool errors
    }
}

export async function reportBootCrash({
    crashMessage = process.env.CAMOUFOX_BOOT_CRASH_MSG || process.argv[2] || '',
    edition = process.env.CAMOUFOX_BOOT_EDITION || (process.env.CAMOUFOX_EDITION === 'client' ? 'client' : 'admin'),
    appVersion = process.env.CAMOUFOX_BOOT_VERSION || '',
    stateDir = resolveDefaultStateDir(),
    cloudConfigOverride = null,
    timeoutMs = 5000
} = {}) {
    if (process.env.CAMOUFOX_DISABLE_TELEMETRY === '1' || process.env.CAMOUFOX_TELEMETRY_DISABLED === '1') {
        return { ok: false, skipped: true };
    }
    if (!String(crashMessage || '').trim()) {
        return { ok: false, skipped: true };
    }

    const pkg = readJsonSafe(path.join(__dirname, 'package.json')) || readJsonSafe(path.join(__dirname, '..', 'package.json'));
    const resolvedVersion = String(appVersion || pkg?.version || 'unknown').trim();
    const defaults = readJsonSafe(path.join(__dirname, 'cloud-defaults.json')) || {};
    const savedState = readJsonSafe(path.join(stateDir, 'desktop-state.json')) || readJsonSafe(path.join(stateDir, 'cloud-client-state.json')) || {};
    const savedCfg = savedState?.cloudConfig || {};

    const serverUrl = String(
        cloudConfigOverride?.serverUrl
        || savedCfg.serverUrl
        || defaults.serverUrl
        || 'https://156.240.236.16:8443'
    ).trim().replace(/\/+$/, '');
    const knockToken = String(
        cloudConfigOverride?.knockToken !== undefined
            ? cloudConfigOverride.knockToken
            : (savedCfg.knockToken || defaults.knockToken || '')
    ).trim();

    let parsedUrl;
    try {
        parsedUrl = new URL(`${serverUrl}/api/telemetry/report`);
    } catch {
        return { ok: false, error: 'invalid_server_url' };
    }
    const hostPort = `${parsedUrl.hostname.toLowerCase()}:${parsedUrl.port || (parsedUrl.protocol === 'https:' ? '443' : '80')}`;
    const rawPin = cloudConfigOverride?.tlsFingerprintSha256 !== undefined
        ? cloudConfigOverride.tlsFingerprintSha256
        : (OFFICIAL_PINS[hostPort] || savedCfg.tlsFingerprintSha256 || defaults.tlsFingerprintSha256 || '');
    const expectedPin = normalizePin(rawPin);

    const built = buildBootCrashEvent({ crashMessage, edition, appVersion: resolvedVersion, stateDir });
    const bodyBuf = Buffer.from(JSON.stringify({
        machineId: built.machineId,
        hostname: built.hostname,
        username: built.username,
        platform: process.platform,
        arch: process.arch,
        osRelease: os.release(),
        edition: built.edition,
        appVersion: built.appVersion,
        events: [built.event]
    }), 'utf8');

    const postOnce = () => new Promise((resolve) => {
        const isHttps = parsedUrl.protocol === 'https:';
        const mod = isHttps ? https : http;
        const port = Number(parsedUrl.port) || (isHttps ? 443 : 80);
        const opts = {
            protocol: parsedUrl.protocol,
            hostname: parsedUrl.hostname,
            port,
            path: `${parsedUrl.pathname}${parsedUrl.search}`,
            method: 'POST',
            timeout: timeoutMs,
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': String(bodyBuf.length),
                Origin: parsedUrl.origin,
                Connection: 'keep-alive'
            }
        };
        if (isHttps) {
            const agent = new https.Agent({ keepAlive: false });
            agent.createConnection = (cOpts, cb) => {
                const sock = tls.connect({
                    host: cOpts.host || cOpts.hostname || parsedUrl.hostname,
                    port: Number(cOpts.port || port),
                    servername: net.isIP(parsedUrl.hostname) ? undefined : parsedUrl.hostname,
                    rejectUnauthorized: false
                });
                sock.once('secureConnect', () => {
                    if (expectedPin) {
                        const actual = normalizePin(sock.getPeerCertificate(false)?.fingerprint256 || '');
                        if (!actual || actual !== expectedPin) {
                            const pinErr = new Error(`TLS pin mismatch (${actual})`);
                            sock.destroy(pinErr);
                            cb(pinErr);
                            return;
                        }
                    }
                    cb(null, sock);
                });
                sock.once('error', (err) => cb(err));
                return sock;
            };
            opts.agent = agent;
        }
        const req = mod.request(opts, (res) => {
            res.resume();
            res.on('end', () => resolve({ ok: (res.statusCode || 0) >= 200 && (res.statusCode || 0) < 300, status: res.statusCode || 0 }));
        });
        req.on('timeout', () => { try { req.destroy(); } catch {} resolve({ ok: false, error: 'ETIMEDOUT' }); });
        req.on('error', (err) => resolve({ ok: false, error: err?.message || String(err) }));
        req.write(bodyBuf);
        req.end();
    });

    let res = await postOnce();
    if (!res.ok) {
        const decoded = decodeKnockToken(knockToken);
        if (decoded) {
            await sendBestEffortKnock(decoded);
            await new Promise((r) => setTimeout(r, 150));
            res = await postOnce();
        }
    }
    if (!res.ok) {
        appendToTelemetrySpool(stateDir, built.event);
    }
    return res;
}

const isMain = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
    reportBootCrash()
        .catch(() => {})
        .finally(() => process.exit(0));
}
