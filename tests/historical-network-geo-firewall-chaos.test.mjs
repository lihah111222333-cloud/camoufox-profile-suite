// SPDX-License-Identifier: AGPL-3.0-or-later
// High-intensity historical chaos regression suite for:
//   1. Transport-layer loopback/RFC1918/link-local/ULA/CGNAT firewall, dynamic getProtectedPorts(),
//      DNS fail-closed (DoT/DoH SERVFAIL & UDP ASSOCIATE domain BND.ADDR guard), child cleanup,
//      and scoped IPv6 ATYP=0x04 encoding (commits 78a993a, 2a6908e).
//   2. Follow-IP locales (SEA + multi-lingual), metro micro-jitter coordinates, SEA speechVoices,
//      last_timezone preservation, offline/corrupt MMDB fallback, and host-gpu-cache concurrency
//      deduplication (commits feb49e0, cb93f19, 031cb78).
//   3. QR->SMS downgrade anti-302-loop state machine, dual-layer browserinfo/UA rules unification,
//      RPC-id anti-forgery, chaotic CSV/seller-line/bulk-proxy parsing, stale proxy check clearing,
//      and UI preferences hydration conflict determinism (commits b92ef12, 9f36633, ad6d286, aef9f5f, 1f3361f).

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import Module, { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import tls from 'node:tls';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const DESKTOP_ROOT = path.join(REPO_ROOT, 'fingerprint', 'desktop');
const EXT_DIR = path.join(DESKTOP_ROOT, 'vendor', 'extensions', 'google-qr-sms-helper');
const QR_RULES_PATH = path.join(EXT_DIR, 'qr-ua-rules.js');
const QR_BACKGROUND_PATH = path.join(EXT_DIR, 'background.js');

const ENV_SNAPSHOT_KEYS = [
    'PING0_GATE',
    'NODE_ENV',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'GMAIL_CREATOR_STATE_DIR',
    'GMAIL_CREATOR_LEGACY_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'CAMOUFOX_MANAGED_EGRESS_ORIGIN',
    'CAMOUFOX_EXECUTABLE_PATH',
    'CAMOUFOX_BINARY',
    'CAMOUFOX_PORT_SCAN_MODE'
];
const ORIGINAL_ENV = new Map(
    ENV_SNAPSHOT_KEYS.map((k) => [k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined])
);

const SUITE_TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'hist-net-geo-fw-chaos-'));
const SUITE_STATE_DIR = path.join(SUITE_TMP_ROOT, 'state');
const SUITE_PROFILES_DIR = path.join(SUITE_TMP_ROOT, 'profiles');
fs.mkdirSync(SUITE_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(SUITE_PROFILES_DIR, { recursive: true, mode: 0o700 });

process.env.PING0_GATE = 'off';
process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = SUITE_STATE_DIR;
process.env.CAMOUFOX_PROFILES_DIR = SUITE_PROFILES_DIR;

const {
    classifyPrivateOrLoopbackHost,
    evaluateRelayTargetPolicy,
    startLocalProxyRelay
} = await import('../fingerprint/desktop/proxy-relay.mjs');

const {
    buildSyntheticLocalhostDnsReply,
    dialTargetThroughProxy,
    encodeSocks5Address,
    ensurePrivateDnsIdentity,
    parseDnsQuestionKey,
    startPersistentProxyEncryptedDnsStack,
    startProfileNetworkEngine
} = await import('../fingerprint/desktop/netd-bridge.mjs');

const {
    assertManagedProxyBinding,
    assertManagedProxyLaunchEnvironment,
    assertManagedProxyReuse,
    bindManagedProxy,
    resolveNetworkPolicyMode
} = await import('../fingerprint/src/camoufox/network-policy.js');

const {
    COUNTRY_GEO_PROFILE_CATALOG,
    OS_SPEECH_VOICES_CATALOG,
    USABLE_DEVICE_PRESET_CATALOG,
    buildAcceptLanguageHeader,
    expandCompatibleLanguages,
    resolveCountryGeoProfile,
    selectCoherentSpeechVoices
} = await import('../fingerprint/src/camoufox/device-presets.js');

const {
    COUNTRY_METRO_COORDINATES_CATALOG,
    resolveGeoCoordinatesWithDeterministicJitter
} = await import('../fingerprint/src/camoufox/ziniao-security.js');

const { installPersistentHostGpuCache } = await import('../fingerprint/src/camoufox/host-gpu-cache.js');
const { ensureGeoipMmdbReady } = await import('../ops/scripts/ensure-camoufox-baseline.js');
const {
    formatProxyHost,
    parseProxyAddress,
    parseProxyPort,
    requireProxyProtocol
} = await import('../fingerprint/src/utils/proxy-protocol.js');
const { default: proxyManager } = await import('../fingerprint/src/utils/proxy-manager.js');
const { ensurePrivateDirectory, writePrivateFile } = await import('../fingerprint/src/utils/private-storage.js');

const {
    __serverTestHooks: H,
    GOOGLE_VERIF_IPAD_MINI_UA,
    GOOGLE_VERIF_IPHONE_UA,
    attachStandardStudioContextHooks,
    classifyQrOutcome,
    executeGoogleQrDowngradeViaApiRequest,
    getGoogleVerificationSpoofUa,
    isQrTransportError,
    isThirdPartyVerificationChallenge,
    openSessionApiRequestContext,
    parseDeviceSmsChallenge,
    resolveSessionProxyOption,
    withQrTransportRetry
} = await import('../fingerprint/desktop/server.mjs');

const qrRules = globalThis.CamoufoxQrUaRules;

test.after(() => {
    try {
        H.flushPendingStateSync();
    } catch {
        // best-effort flush before temp cleanup
    }
    for (const [k, v] of ORIGINAL_ENV.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
    }
    fs.rmSync(SUITE_TMP_ROOT, { recursive: true, force: true });
});

function resolveTypeScriptTranspiler() {
    const req = createRequire(import.meta.url);
    for (const candidate of [
        path.join(DESKTOP_ROOT, 'node_modules', 'typescript'),
        path.join(REPO_ROOT, 'node_modules', 'typescript'),
        'typescript'
    ]) {
        try {
            const ts = req(candidate);
            if (ts && typeof ts.transpileModule === 'function') {
                return (code, fileName) =>
                    ts.transpileModule(code, {
                        compilerOptions: {
                            module: ts.ModuleKind.ESNext,
                            target: ts.ScriptTarget.ES2022,
                            strict: true
                        },
                        fileName
                    }).outputText;
            }
        } catch {
            // try next candidate
        }
    }
    if (typeof Module.stripTypeScriptTypes === 'function') {
        return (code) => Module.stripTypeScriptTypes(code, { mode: 'strip' });
    }
    throw new Error('Neither TypeScript compiler nor Module.stripTypeScriptTypes is available');
}

const transpileTs = resolveTypeScriptTranspiler();

async function loadDesktopTsBundle() {
    const outDir = path.join(SUITE_TMP_ROOT, 'ts-transpiled');
    fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });

    fs.writeFileSync(
        path.join(outDir, 'react-stub.mjs'),
        `export function useState(init) {
            const val = typeof init === 'function' ? init() : init;
            return [val, () => {}];
        }
        export function useEffect() {}
        `,
        'utf8'
    );
    fs.writeFileSync(
        path.join(outDir, 'api-stub.mjs'),
        `export const api = {
            setUiPrefs: async () => ({})
        };
        `,
        'utf8'
    );
    fs.writeFileSync(
        path.join(outDir, 'i18n-stub.mjs'),
        `export const languageNames = {
            en: { tag: 'en-US', label: 'English' },
            zh: { tag: 'zh-CN', label: '中文' },
            ru: { tag: 'ru-RU', label: 'Русский' }
        };
        `,
        'utf8'
    );

    const files = ['csv.ts', 'proxyUrl.ts', 'consistency.ts', 'theme.ts', 'when.ts', 'sort.ts'];
    const loaded = {};
    for (const file of files) {
        const absPath = path.join(DESKTOP_ROOT, 'src', file);
        const rawTs = fs.readFileSync(absPath, 'utf8');
        let js = transpileTs(rawTs, absPath);
        js = js
            .replace(/from\s+["']react["']/g, 'from "./react-stub.mjs"')
            .replace(/from\s+["']\.\/api["']/g, 'from "./api-stub.mjs"')
            .replace(/from\s+["']\.\/i18n["']/g, 'from "./i18n-stub.mjs"');
        const mjsPath = path.join(outDir, `${path.basename(file, '.ts')}.mjs`);
        fs.writeFileSync(mjsPath, js, 'utf8');
        loaded[path.basename(file, '.ts')] = await import(pathToFileURL(mjsPath).href);
    }
    return loaded;
}

function buildDnsQueryWire(qname, qtype = 1, txid = 0x4242) {
    const labels = qname
        .split('.')
        .filter(Boolean)
        .map((part) => Buffer.concat([Buffer.from([Buffer.byteLength(part, 'ascii')]), Buffer.from(part, 'ascii')]));
    const hdr = Buffer.alloc(12);
    hdr.writeUInt16BE(txid & 0xffff, 0);
    hdr.writeUInt16BE(0x0100, 2); // RD=1
    hdr.writeUInt16BE(1, 4); // QDCOUNT=1
    const qTail = Buffer.alloc(4);
    qTail.writeUInt16BE(qtype, 0);
    qTail.writeUInt16BE(1, 2); // IN
    return Buffer.concat([hdr, ...labels, Buffer.from([0x00]), qTail]);
}

function buildDnsAReplyWire(queryWire, ipv4Octets = [93, 184, 216, 34], ttlSec = 120) {
    const txid = queryWire.readUInt16BE(0);
    const questionPart = queryWire.subarray(12);
    const hdr = Buffer.alloc(12);
    hdr.writeUInt16BE(txid, 0);
    hdr.writeUInt16BE(0x8180, 2); // QR=1, RD=1, RA=1, RCODE=0
    hdr.writeUInt16BE(1, 4); // QDCOUNT=1
    hdr.writeUInt16BE(1, 6); // ANCOUNT=1
    const ans = Buffer.alloc(16);
    ans.writeUInt16BE(0xc00c, 0); // pointer to question name
    ans.writeUInt16BE(1, 2); // TYPE A
    ans.writeUInt16BE(1, 4); // CLASS IN
    ans.writeUInt32BE(ttlSec, 6);
    ans.writeUInt16BE(4, 10);
    ans[12] = ipv4Octets[0];
    ans[13] = ipv4Octets[1];
    ans[14] = ipv4Octets[2];
    ans[15] = ipv4Octets[3];
    return Buffer.concat([hdr, questionPart, ans]);
}

function isPidAlive(pid) {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try {
        process.kill(pid, 0);
        return true;
    } catch {
        return false;
    }
}

function createQrExtensionVm({
    apiMode = 'promise',
    activeTabUrl = 'https://accounts.google.com/v3/signin/challenge/iap/qrcode?TL=ADG-1&cid=1',
    qrScanResult = 'https://g.co/verify/vm-token'
} = {}) {
    let beforeSendHeadersListener = null;
    let onMessageListener = null;
    let onRemovedListener = null;
    let updatedTab = null;

    const makeTabs = (mode) => ({
        onRemoved: {
            addListener: (cb) => {
                onRemovedListener = cb;
            }
        },
        query: (...args) => {
            if (mode === 'promise') {
                if (args.length !== 1) throw new TypeError('tabs.query takes 1 arg in Firefox');
                return Promise.resolve([{ id: 101, url: activeTabUrl }]);
            }
            const cb = args[args.length - 1];
            cb([{ id: 101, url: activeTabUrl }]);
            return undefined;
        },
        executeScript: (...args) => {
            const details = args[1] || {};
            const out = [details.file === 'content.js' ? qrScanResult : null];
            if (mode === 'promise') {
                if (args.length !== 2) throw new TypeError('tabs.executeScript takes 2 args in Firefox');
                return Promise.resolve(out);
            }
            args[args.length - 1](out);
            return undefined;
        },
        update: (...args) => {
            updatedTab = { tabId: args[0], ...(args[1] || {}) };
            if (mode === 'promise') {
                if (args.length !== 2) throw new TypeError('tabs.update takes 2 args in Firefox');
                return Promise.resolve({ id: args[0] });
            }
            args[args.length - 1]({ id: args[0] });
            return undefined;
        }
    });

    const shared = {
        webRequest: {
            onBeforeSendHeaders: {
                addListener: (cb) => {
                    beforeSendHeadersListener = cb;
                }
            }
        },
        runtime: {
            lastError: null,
            onMessage: {
                addListener: (cb) => {
                    onMessageListener = cb;
                }
            }
        }
    };

    const sandbox = {
        ...(apiMode === 'promise'
            ? { browser: { tabs: makeTabs('promise'), ...shared } }
            : { chrome: { tabs: makeTabs('callback'), ...shared } }),
        fetch: async (url) => {
            const u = String(url);
            if (u.includes('g.co/verify/')) {
                return { url: 'https://accounts.google.com/devicephoneverification/begin?tl=ADG-vm', text: async () => '' };
            }
            if (u.includes('devicephoneverification/begin')) {
                return { url: u, text: async () => '"SNlM0e":"AT_VM","Qzxixc":"DSH_VM","ADG-vm"' };
            }
            if (u.includes('devicephoneverification/consent')) {
                return { url: u, text: async () => 'session=123e4567-e89b-12d3-a456-426614174000' };
            }
            if (u.includes('rpcids=YDtwf')) {
                return { url: u, text: async () => '[3,null,4]' };
            }
            return { url: u, text: async () => '' };
        },
        URL,
        URLSearchParams,
        Set,
        Map,
        Object,
        Promise,
        setTimeout,
        clearTimeout,
        console
    };

    vm.runInNewContext(fs.readFileSync(QR_RULES_PATH, 'utf8'), sandbox, { filename: QR_RULES_PATH });
    vm.runInNewContext(fs.readFileSync(QR_BACKGROUND_PATH, 'utf8'), sandbox, { filename: QR_BACKGROUND_PATH });

    return {
        beforeSendHeadersListener,
        onMessageListener,
        onRemovedListener,
        getUpdatedTab: () => updatedTab
    };
}

// ============================================================================
// 1. Transport-Layer Firewall, DNS Fail-Closed & Scoped IPv6 ATYP=0x04
// ============================================================================

test('Chaos 1 [78a993a, 2a6908e]: scoped IPv6 %zone literals encode as RFC 1928 ATYP=0x04 across encodeSocks5Address and live dialTargetThroughProxy', async (t) => {
    const scopedVectors = [
        ['fe80::1%en0', 'fe800000000000000000000000000001'],
        ['[fe80::1%en0]', 'fe800000000000000000000000000001'],
        ['fe80::abcd:ef01%utun4', 'fe8000000000000000000000abcdef01'],
        ['[fe80:0:0:0:202:b3ff:fe1e:8329%eth0.100]', 'fe800000000000000202b3fffe1e8329'],
        ['::1%lo0', '00000000000000000000000000000001'],
        ['[::ffff:192.168.1.99%en0]', '00000000000000000000ffffc0a80163'],
        ['2606:4700:4700::1111%wlan0', '26064700470000000000000000001111'],
        ['::', '00000000000000000000000000000000']
    ];

    for (const [literal, expectedHex] of scopedVectors) {
        const encoded = encodeSocks5Address(literal);
        assert.equal(encoded[0], 0x04, `${literal} must encode as ATYP=0x04 (not ATYP=0x03 domain)`);
        assert.equal(encoded.length, 17, `${literal} ATYP=0x04 frame must be 1 + 16 bytes`);
        assert.equal(encoded.subarray(1).toString('hex'), expectedHex, `IPv6 binary mismatch for ${literal}`);
    }

    // Overlong >255-byte domain fails closed instead of truncating length byte modulo 256
    const hugeDomain = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(63)}.example`;
    assert.throws(
        () => encodeSocks5Address(hugeDomain),
        /SOCKS5 domain target too long/
    );

    // Live SOCKS5 wire verification via dialTargetThroughProxy with scoped IPv6 + auth
    const wireRequests = [];
    const mockSocks = net.createServer((sock) => {
        let stage = 0;
        let rx = Buffer.alloc(0);
        sock.on('error', () => {});
        sock.on('data', (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 2 || rx.length < 2 + rx[1]) return;
                const methods = Array.from(rx.subarray(2, 2 + rx[1]));
                rx = rx.subarray(2 + rx[1]);
                stage = methods.includes(0x02) ? 1 : 2;
                sock.write(Buffer.from([0x05, methods.includes(0x02) ? 0x02 : 0x00]));
            }
            if (stage === 1) {
                if (rx.length < 2) return;
                const uLen = rx[1];
                if (rx.length < 3 + uLen) return;
                const pLen = rx[2 + uLen];
                if (rx.length < 3 + uLen + pLen) return;
                rx = rx.subarray(3 + uLen + pLen);
                stage = 2;
                sock.write(Buffer.from([0x01, 0x00]));
            }
            if (stage === 2) {
                if (rx.length < 4) return;
                const atyp = rx[3];
                if (atyp === 0x04 && rx.length >= 22) {
                    wireRequests.push({
                        cmd: rx[1],
                        atyp,
                        addrHex: rx.subarray(4, 20).toString('hex'),
                        port: rx.readUInt16BE(20)
                    });
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    stage = 3;
                } else if (atyp === 0x03 && rx.length >= 5 && rx.length >= 5 + rx[4] + 2) {
                    const l = rx[4];
                    wireRequests.push({
                        cmd: rx[1],
                        atyp,
                        domain: rx.subarray(5, 5 + l).toString('utf8'),
                        port: rx.readUInt16BE(5 + l)
                    });
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    stage = 3;
                }
            }
        });
    });

    await new Promise((r) => mockSocks.listen(0, '127.0.0.1', r));
    t.after(() => new Promise((r) => mockSocks.close(() => r())));

    for (const [targetHost, targetPort, expectedHex] of [
        ['fe80::1234%en0', 8443, 'fe800000000000000000000000001234'],
        ['[2001:db8:85a3::8a2e:370:7334%eth0]', 853, '20010db885a3000000008a2e03707334']
    ]) {
        const s = await dialTargetThroughProxy(
            { kind: 'socks5', host: '127.0.0.1', port: mockSocks.address().port, username: 'u1', password: 'p1' },
            '127.0.0.1',
            targetHost,
            targetPort,
            4000
        );
        s.destroy();
        const last = wireRequests[wireRequests.length - 1];
        assert.equal(last.cmd, 0x01);
        assert.equal(last.atyp, 0x04, `${targetHost} must never leak %zone as ATYP=0x03 on SOCKS5 wire`);
        assert.equal(last.addrHex, expectedHex);
        assert.equal(last.port, targetPort);
    }
});

test('Chaos 2 [78a993a, 2a6908e]: concurrent SOCKS5 (CONNECT + UDP) & HTTP firewall storm blocks loopback/RFC1918/link-local/ULA/CGNAT/protectedPorts with zero upstream leak', async (t) => {
    let secretTrapHits = 0;
    const secretTrap = net.createServer((s) => {
        secretTrapHits += 1;
        s.end('LEAKED_SECRET');
    });
    await new Promise((r) => secretTrap.listen(0, '127.0.0.1', r));
    const trapPort = secretTrap.address().port;

    let oauthHits = 0;
    const oauthLoopback = http.createServer((req, res) => {
        oauthHits += 1;
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`CB:${req.url}`);
    });
    await new Promise((r) => oauthLoopback.listen(0, '127.0.0.1', r));
    const oauthPort = oauthLoopback.address().port;

    const upstreamSocksConnects = [];
    const upstreamUdpDatagrams = [];
    const upstreamUdp = dgram.createSocket('udp4');
    upstreamUdp.on('message', (msg) => upstreamUdpDatagrams.push(Buffer.from(msg)));
    await new Promise((r) => upstreamUdp.bind(0, '127.0.0.1', r));
    const upUdpPort = upstreamUdp.address().port;

    const mockUpstreamSocks = net.createServer((sock) => {
        let stage = 0;
        let rx = Buffer.alloc(0);
        sock.on('error', () => {});
        sock.on('data', (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 2 || rx.length < 2 + rx[1]) return;
                rx = rx.subarray(2 + rx[1]);
                stage = 1;
                sock.write(Buffer.from([0x05, 0x00]));
            }
            if (stage === 1) {
                if (rx.length < 4) return;
                const cmd = rx[1];
                const atyp = rx[3];
                let host = '';
                let portOff = 0;
                if (atyp === 0x01) {
                    if (rx.length < 10) return;
                    host = `${rx[4]}.${rx[5]}.${rx[6]}.${rx[7]}`;
                    portOff = 8;
                } else if (atyp === 0x03) {
                    if (rx.length < 5 || rx.length < 5 + rx[4] + 2) return;
                    host = rx.subarray(5, 5 + rx[4]).toString('utf8');
                    portOff = 5 + rx[4];
                } else if (atyp === 0x04) {
                    if (rx.length < 22) return;
                    const words = [];
                    for (let i = 0; i < 16; i += 2) words.push(rx.readUInt16BE(4 + i).toString(16));
                    host = words.join(':');
                    portOff = 20;
                }
                const port = rx.readUInt16BE(portOff);
                if (cmd === 0x01) {
                    upstreamSocksConnects.push(`${host}:${port}`);
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    sock.end();
                } else if (cmd === 0x03) {
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, (upUdpPort >> 8) & 0xff, upUdpPort & 0xff]));
                }
                stage = 2;
            }
        });
    });
    await new Promise((r) => mockUpstreamSocks.listen(0, '127.0.0.1', r));

    const upstreamHttpRequests = [];
    const mockUpstreamHttp = net.createServer((sock) => {
        sock.on('error', () => {});
        sock.once('data', (chunk) => {
            upstreamHttpRequests.push(chunk.toString('latin1').split('\r\n')[0]);
            sock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK');
        });
    });
    await new Promise((r) => mockUpstreamHttp.listen(0, '127.0.0.1', r));

    const s5Engine = await startProfileNetworkEngine(
        'chaos-fw-socks5',
        { kind: 'socks5', host: '127.0.0.1', port: mockUpstreamSocks.address().port },
        { engine: 'node-relay', dns_disguise: 'remote-proxy', udp_mode: 'socks5-udp' },
        { protectedPorts: [trapPort, 17420], allowLoopbackCallbacks: true }
    );
    const httpRelay = await startLocalProxyRelay(
        { kind: 'http', host: '127.0.0.1', port: mockUpstreamHttp.address().port },
        { protectedPorts: [trapPort, 17420], allowLoopbackCallbacks: true }
    );

    t.after(async () => {
        await s5Engine?.close?.();
        httpRelay?.close?.();
        upstreamUdp.close();
        await Promise.all([
            new Promise((r) => mockUpstreamSocks.close(() => r())),
            new Promise((r) => mockUpstreamHttp.close(() => r())),
            new Promise((r) => secretTrap.close(() => r())),
            new Promise((r) => oauthLoopback.close(() => r()))
        ]);
    });

    // Dynamic getProtectedPorts() contract
    assert.equal(typeof s5Engine.getProtectedPorts, 'function');
    const dynPorts = s5Engine.getProtectedPorts();
    assert.ok(dynPorts.includes(s5Engine.port), 'engine port must be self-protected');
    assert.ok(dynPorts.includes(trapPort), 'extra protected port must be included');
    if (s5Engine.tcp2udpPort) assert.ok(dynPorts.includes(s5Engine.tcp2udpPort));

    // Classification exhaustive edge matrix (including CGNAT 100.64/10, 0.0.0.0/8, trailing root dots, scoped IPv6, IPv4-mapped IPv6)
    for (const [host, expectedCat] of [
        ['127.0.0.1', 'loopback'],
        ['127.255.255.254', 'loopback'],
        ['0.0.0.0', 'loopback'],
        ['0.255.255.255', 'loopback'],
        ['LOCALHOST.', 'loopback'],
        ['evil.sub.localhost...', 'loopback'],
        ['[::1]', 'loopback'],
        ['::ffff:127.0.0.5', 'loopback'],
        ['10.255.0.1', 'rfc1918'],
        ['172.16.0.1', 'rfc1918'],
        ['172.31.255.254', 'rfc1918'],
        ['192.168.99.1', 'rfc1918'],
        ['::ffff:192.168.1.1', 'rfc1918'],
        ['169.254.169.254', 'link-local'],
        ['[fe80::dead:beef%en0]', 'link-local'],
        ['fc00::1', 'ula'],
        ['fdff:ffff::1', 'ula'],
        ['100.64.0.1', 'cgnat'],
        ['100.127.255.254', 'cgnat']
    ]) {
        assert.equal(classifyPrivateOrLoopbackHost(host), expectedCat, `misclassified ${host}`);
    }
    for (const pub of ['1.1.1.1', '172.15.255.254', '172.32.0.1', '100.63.255.255', '100.128.0.1', '2606:4700:4700::1111']) {
        assert.equal(classifyPrivateOrLoopbackHost(pub), null, `${pub} must remain public`);
    }

    const socksDial = (targetHost, targetPort) =>
        new Promise((resolve, reject) => {
            const c = net.createConnection({ host: '127.0.0.1', port: s5Engine.port });
            let step = 0;
            c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
            c.on('data', (d) => {
                if (step === 0) {
                    step = 1;
                    const addr = encodeSocks5Address(targetHost);
                    c.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addr, Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff])]));
                } else {
                    const rep = d[1];
                    c.destroy();
                    resolve(rep);
                }
            });
            c.once('error', reject);
        });

    // Fire 20 concurrent blocked SOCKS5 CONNECT attempts + 3 valid public attempts
    const blockedSocksTargets = [
        ['127.0.0.1', trapPort],
        ['127.0.0.1', s5Engine.port],
        ['localhost', 17420],
        ['sub.localhost.', trapPort],
        ['127.0.0.1', 9222], // critical debugger port blocked even with allowLoopbackCallbacks=true
        ['127.0.0.1', 6379], // critical redis port blocked
        ['127.0.0.1', 22],   // critical ssh port blocked
        ['127.0.0.1', 80],   // privileged <1024 port blocked
        ['::1', trapPort],
        ['0.0.0.0', trapPort],
        ['10.0.0.1', 80],
        ['172.20.10.2', 443],
        ['192.168.1.1', oauthPort], // RFC1918 blocked even on oauthPort!
        ['169.254.169.254', 80],
        ['100.64.10.20', 443],
        ['fe80::1%en0', 80],
        ['fc00::99', 443],
        ['fd12:3456::1', 8080],
        ['::ffff:10.1.2.3', 80],
        ['::ffff:169.254.169.254', 80]
    ];

    const socksBlockedReplies = await Promise.all(blockedSocksTargets.map(([h, p]) => socksDial(h, p)));
    for (let i = 0; i < socksBlockedReplies.length; i += 1) {
        assert.equal(
            socksBlockedReplies[i],
            0x02,
            `blocked target ${blockedSocksTargets[i].join(':')} must return SOCKS5 0x02, got ${socksBlockedReplies[i]}`
        );
    }
    assert.equal(secretTrapHits, 0, 'local secret trap must receive 0 hits');
    assert.equal(upstreamSocksConnects.length, 0, 'blocked SOCKS5 CONNECT storm must leak 0 requests to upstream');

    // Dynamic updateTargetPolicy immediately blocks newly protected port while keeping self-port protected
    s5Engine.updateTargetPolicy({ protectedPorts: [trapPort, oauthPort] });
    assert.equal(await socksDial('localhost', oauthPort), 0x02, 'newly protected oauthPort must now be blocked');
    assert.equal(await socksDial('127.0.0.1', s5Engine.port), 0x02, 'relay self-port must remain protected after updateTargetPolicy');

    // Restore oauthPort by removing it from protectedPorts -> direct loopback OAuth callback succeeds without touching upstream
    s5Engine.updateTargetPolicy({ protectedPorts: [trapPort, 17420] });
    const oauthResp = await new Promise((resolve, reject) => {
        const c = net.createConnection({ host: '127.0.0.1', port: s5Engine.port });
        let step = 0;
        let out = '';
        c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
        c.on('data', (d) => {
            if (step === 0) {
                step = 1;
                const addr = encodeSocks5Address('app.localhost');
                c.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addr, Buffer.from([(oauthPort >> 8) & 0xff, oauthPort & 0xff])]));
            } else if (step === 1) {
                assert.equal(d[1], 0x00);
                step = 2;
                c.write(`GET /cb?code=ok HTTP/1.1\r\nHost: app.localhost:${oauthPort}\r\nConnection: close\r\n\r\n`);
            } else {
                out += d.toString('utf8');
            }
        });
        c.once('end', () => resolve(out));
        c.once('error', reject);
    });
    assert.match(oauthResp, /CB:\/cb\?code=ok/);
    assert.equal(oauthHits, 1);
    assert.equal(upstreamSocksConnects.length, 0, 'direct local OAuth callback must not forward to upstream');

    // Public targets still flow to upstream cleanly
    assert.equal(await socksDial('1.1.1.1', 443), 0x00);
    assert.equal(await socksDial('example.com', 443), 0x00);
    assert.equal(upstreamSocksConnects.length, 2);

    // SOCKS5 UDP ASSOCIATE datagram firewall storm (IPv4 + domain + IPv6 ATYP=0x04)
    const udpCtrl = net.createConnection({ host: '127.0.0.1', port: s5Engine.port });
    const relayUdpPort = await new Promise((resolve, reject) => {
        let step = 0;
        udpCtrl.once('connect', () => udpCtrl.write(Buffer.from([0x05, 0x01, 0x00])));
        udpCtrl.on('data', (d) => {
            if (step === 0) {
                step = 1;
                udpCtrl.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            } else {
                assert.equal(d[1], 0x00);
                resolve(d.readUInt16BE(8));
            }
        });
        udpCtrl.once('error', reject);
    });
    const udpClient = dgram.createSocket('udp4');
    await new Promise((r) => udpClient.bind(0, '127.0.0.1', r));
    t.after(() => {
        udpCtrl.destroy();
        udpClient.close();
    });

    const mkUdpFrame = (host, port, payloadStr) =>
        Buffer.concat([
            Buffer.from([0x00, 0x00, 0x00]),
            encodeSocks5Address(host),
            Buffer.from([(port >> 8) & 0xff, port & 0xff]),
            Buffer.from(payloadStr, 'utf8')
        ]);

    for (const pkt of [
        mkUdpFrame('127.0.0.1', trapPort, 'DROP1'),
        mkUdpFrame('localhost', 53, 'DROP2'),
        mkUdpFrame('192.168.1.1', 53, 'DROP3'),
        mkUdpFrame('169.254.169.254', 53, 'DROP4'),
        mkUdpFrame('fe80::1%en0', 53, 'DROP5'),
        mkUdpFrame('fd00::1', 53, 'DROP6'),
        mkUdpFrame('1.1.1.1', 53, 'ALLOW_PUB_V4'),
        mkUdpFrame('2606:4700:4700::1111', 53, 'ALLOW_PUB_V6')
    ]) {
        udpClient.send(pkt, relayUdpPort, '127.0.0.1');
    }
    await new Promise((r) => setTimeout(r, 90));
    assert.equal(upstreamUdpDatagrams.length, 2, 'only the 2 public UDP frames may traverse relay');

    // HTTP relay firewall storm (CONNECT, absolute-URI, and origin-form Host-header smuggling)
    const sendHttpRaw = (raw) =>
        new Promise((resolve, reject) => {
            const c = net.createConnection({ host: '127.0.0.1', port: httpRelay.port });
            let out = '';
            c.once('connect', () => c.write(raw));
            c.on('data', (d) => {
                out += d.toString('latin1');
            });
            c.once('close', () => resolve(out.split('\r\n')[0]));
            c.once('error', reject);
        });

    const blockedHttpPayloads = [
        `CONNECT 127.0.0.1:${trapPort} HTTP/1.1\r\nHost: 127.0.0.1:${trapPort}\r\n\r\n`,
        `CONNECT 127.0.0.1:${httpRelay.port} HTTP/1.1\r\nHost: 127.0.0.1:${httpRelay.port}\r\n\r\n`,
        'CONNECT [fe80::1]:443 HTTP/1.1\r\nHost: [fe80::1]:443\r\n\r\n',
        'CONNECT [fd00::1]:443 HTTP/1.1\r\nHost: [fd00::1]:443\r\n\r\n',
        'GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n',
        'GET http://100.64.0.1/internal HTTP/1.1\r\nHost: 100.64.0.1\r\n\r\n',
        'GET http://127.0.0.1:9222/json/version HTTP/1.1\r\nHost: 127.0.0.1:9222\r\n\r\n',
        // Origin-form smuggling with private Host header
        'GET /metadata HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n',
        `GET /secret HTTP/1.1\r\nHost: localhost.:${trapPort}\r\n\r\n`
    ];
    const httpBlockedStatuses = await Promise.all(blockedHttpPayloads.map(sendHttpRaw));
    for (const statusLine of httpBlockedStatuses) {
        assert.match(statusLine, /^HTTP\/1\.1 403/, `expected 403 Forbidden, got ${statusLine}`);
    }
    assert.equal(secretTrapHits, 0);
    assert.equal(upstreamHttpRequests.length, 0, 'blocked HTTP requests must never hit upstream proxy');

    assert.match(await sendHttpRaw('GET http://example.org/ok HTTP/1.1\r\nHost: example.org\r\n\r\n'), /^HTTP\/1\.1 200/);
    assert.equal(upstreamHttpRequests.length, 1);
});

test('Chaos 3 [2a6908e, 78a993a]: encrypted DNS stack fail-closed SERVFAIL storm (DoT + DoH), hedged failover recovery, and UDP ASSOCIATE domain BND.ADDR rejection', async (t) => {
    const dnsTmp = fs.mkdtempSync(path.join(SUITE_TMP_ROOT, 'dns-fail-closed-'));
    t.after(() => fs.rmSync(dnsTmp, { recursive: true, force: true }));

    const { identityPath, caPath } = ensurePrivateDnsIdentity(dnsTmp);
    const caPem = fs.readFileSync(caPath, 'utf8');

    // 1. Missing proxy & dead proxy upfront probe fail closed immediately
    await assert.rejects(
        () =>
            startPersistentProxyEncryptedDnsStack({
                identityPath,
                caPath,
                endpoints: [{ kind: 'dot', host: '1.1.1.1', port: 853, sni: 'cloudflare-dns.com' }],
                proxy: null,
                resolvedProxyHost: '127.0.0.1'
            }),
        /Fail-closed: persistent proxy encrypted DNS stack requires an active upstream proxy/
    );

    const closedListener = net.createServer();
    await new Promise((r) => closedListener.listen(0, '127.0.0.1', r));
    const deadPort = closedListener.address().port;
    await new Promise((r) => closedListener.close(() => r()));

    await assert.rejects(
        () =>
            startPersistentProxyEncryptedDnsStack({
                identityPath,
                caPath,
                endpoints: [{ kind: 'dot', host: '1.1.1.1', port: 853, sni: 'cloudflare-dns.com' }],
                proxy: { kind: 'socks5', host: '127.0.0.1', port: deadPort },
                resolvedProxyHost: '127.0.0.1',
                requireUpfrontProbe: true
            }),
        /Proxy tunnel dial to encrypted DNS upstream failed/
    );

    // 2. Local TLS DoT upstream server + controllable local SOCKS5 proxy (simulate blackhole/timeout -> recovery)
    let upstreamMode = 'blackhole'; // 'blackhole' | 'reset' | 'healthy'
    const dotUpstream = tls.createServer(
        { key: fs.readFileSync(identityPath, 'utf8'), cert: caPem, minVersion: 'TLSv1.2' },
        (tlsSock) => {
            let rx = Buffer.alloc(0);
            tlsSock.on('error', () => {});
            tlsSock.on('data', (chunk) => {
                if (upstreamMode === 'blackhole') return; // intentionally hang to trigger queryTimeoutMs
                if (upstreamMode === 'reset') {
                    tlsSock.destroy();
                    return;
                }
                rx = Buffer.concat([rx, chunk]);
                while (rx.length >= 2) {
                    const len = rx.readUInt16BE(0);
                    if (rx.length < 2 + len) break;
                    const q = rx.subarray(2, 2 + len);
                    rx = rx.subarray(2 + len);
                    const reply = buildDnsAReplyWire(q, [198, 51, 100, 42], 90);
                    const prefix = Buffer.alloc(2);
                    prefix.writeUInt16BE(reply.length, 0);
                    tlsSock.write(Buffer.concat([prefix, reply]));
                }
            });
        }
    );
    await new Promise((r) => dotUpstream.listen(0, '127.0.0.1', r));
    const dotUpstreamPort = dotUpstream.address().port;

    const tunnelSockets = new Set();
    const tunnelProxy = net.createServer((sock) => {
        tunnelSockets.add(sock);
        sock.once('close', () => tunnelSockets.delete(sock));
        let stage = 0;
        let rx = Buffer.alloc(0);
        sock.on('error', () => {});
        sock.on('data', (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 2 || rx.length < 2 + rx[1]) return;
                rx = rx.subarray(2 + rx[1]);
                stage = 1;
                sock.write(Buffer.from([0x05, 0x00]));
            }
            if (stage === 1) {
                if (rx.length < 10) return;
                stage = 2;
                const targetPort = rx.readUInt16BE(8);
                const rest = rx.subarray(10);
                if (targetPort !== dotUpstreamPort) {
                    // Primary dead endpoint -> reject SOCKS5 CONNECT
                    sock.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    sock.end();
                    return;
                }
                const up = net.createConnection({ host: '127.0.0.1', port: dotUpstreamPort }, () => {
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    if (rest.length > 0) up.write(rest);
                    sock.pipe(up);
                    up.pipe(sock);
                });
                tunnelSockets.add(up);
                up.once('close', () => tunnelSockets.delete(up));
                up.on('error', () => sock.destroy());
                sock.on('close', () => up.destroy());
            }
        });
    });
    await new Promise((r) => tunnelProxy.listen(0, '127.0.0.1', r));

    const failureEvents = [];
    let recoveredCount = 0;
    const dnsStack = await startPersistentProxyEncryptedDnsStack({
        identityPath,
        caPath,
        customCaFile: caPath,
        endpoints: [
            // Primary always fails CONNECT (dead port), forcing hedged fallback to secondary
            { kind: 'dot', host: '127.0.0.1', port: deadPort, sni: 'localhost' },
            { kind: 'dot', host: '127.0.0.1', port: dotUpstreamPort, sni: 'localhost' }
        ],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: tunnelProxy.address().port },
        resolvedProxyHost: '127.0.0.1',
        queryTimeoutMs: 220,
        hedgeDelayMs: 30,
        onUpstreamFailure: (info) => failureEvents.push(info),
        onUpstreamRecovered: () => {
            recoveredCount += 1;
        }
    });

    t.after(async () => {
        await dnsStack.close();
        for (const s of tunnelSockets) {
            try { s.destroy(); } catch {}
        }
        await Promise.all([
            new Promise((r) => dotUpstream.close(() => r())),
            new Promise((r) => tunnelProxy.close(() => r()))
        ]);
    });

    const queryDot = (qname, qtype, txid) =>
        new Promise((resolve, reject) => {
            const wire = buildDnsQueryWire(qname, qtype, txid);
            const lenPrefix = Buffer.alloc(2);
            lenPrefix.writeUInt16BE(wire.length, 0);
            const client = tls.connect(
                { host: '127.0.0.1', port: dnsStack.dotBridgePort, ca: caPem, servername: 'localhost' },
                () => client.write(Buffer.concat([lenPrefix, wire]))
            );
            let rx = Buffer.alloc(0);
            client.on('data', (chunk) => {
                rx = Buffer.concat([rx, chunk]);
                if (rx.length >= 2) {
                    const rLen = rx.readUInt16BE(0);
                    if (rx.length >= 2 + rLen) {
                        const reply = Buffer.from(rx.subarray(2, 2 + rLen));
                        client.destroy();
                        resolve(reply);
                    }
                }
            });
            client.once('error', reject);
        });

    const queryDohPost = (qname, qtype, txid) =>
        new Promise((resolve, reject) => {
            const wire = buildDnsQueryWire(qname, qtype, txid);
            const req = https.request(
                {
                    hostname: '127.0.0.1',
                    port: dnsStack.dohPort,
                    path: '/dns-query',
                    method: 'POST',
                    ca: caPem,
                    servername: 'localhost',
                    headers: {
                        'content-type': 'application/dns-message',
                        'content-length': wire.length
                    }
                },
                (res) => {
                    const chunks = [];
                    res.on('data', (d) => chunks.push(d));
                    res.once('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
                }
            );
            req.once('error', reject);
            req.end(wire);
        });

    // Storm under blackhole timeout: ALL non-localhost DoT & DoH queries MUST fail-closed with SERVFAIL (RCODE=2)
    upstreamMode = 'blackhole';
    const dotServfails = await Promise.all(
        Array.from({ length: 6 }, (_, idx) => queryDot(`timeout-${idx}.invalid.test`, 1, 0x3100 + idx))
    );
    for (let idx = 0; idx < dotServfails.length; idx += 1) {
        const rep = dotServfails[idx];
        assert.equal(rep.readUInt16BE(0), 0x3100 + idx, 'SERVFAIL must preserve exact DNS TXID');
        assert.equal(rep[3] & 0x0f, 2, 'DoT timeout must return strict SERVFAIL (RCODE=2), never OS DNS');
        assert.equal(rep.readUInt16BE(6), 0, 'SERVFAIL must have ANCOUNT=0');
    }

    const dohServfail = await queryDohPost('doh-timeout.invalid.test', 1, 0x55aa);
    assert.equal(dohServfail.status, 502, 'DoH timeout must fail closed with HTTP 502 Bad Gateway (RFC 8484), never OS DNS');
    assert.equal(dohServfail.body.length, 0);
    assert.ok(failureEvents.length >= 1, 'onUpstreamFailure must fire on proxy DNS failure');

    // Synthetic localhost queries still resolve deterministically offline even while upstream is down
    const localAReply = await queryDot('oauth.localhost', 1, 0x7711);
    assert.equal(localAReply.readUInt16BE(0), 0x7711);
    assert.equal(localAReply[3] & 0x0f, 0);
    assert.deepEqual(localAReply.subarray(localAReply.length - 4), Buffer.from([127, 0, 0, 1]));

    const localAaaaWire = buildDnsQueryWire('callback.localhost', 28, 0x7712);
    const synthAaaa = buildSyntheticLocalhostDnsReply(localAaaaWire, parseDnsQuestionKey(localAaaaWire));
    assert.ok(synthAaaa);
    assert.equal(synthAaaa[synthAaaa.length - 1], 1);

    // Flip secondary upstream to healthy -> hedged failover succeeds and triggers onUpstreamRecovered!
    upstreamMode = 'healthy';
    for (const s of tunnelSockets) {
        try { s.destroy(); } catch {}
    }
    const recoveredReply = await queryDot('recovered.example.test', 1, 0x8899);
    assert.equal(recoveredReply.readUInt16BE(0), 0x8899);
    assert.equal(recoveredReply[3] & 0x0f, 0, 'hedged secondary upstream must resolve NOERROR');
    assert.equal(recoveredReply.readUInt16BE(6), 1);
    assert.deepEqual(recoveredReply.subarray(recoveredReply.length - 4), Buffer.from([198, 51, 100, 42]));
    assert.equal(recoveredCount, 1, 'onUpstreamRecovered must fire once after recovery');

    // 3. SOCKS5 UDP ASSOCIATE returning ATYP=0x03 domain BND.ADDR must fail closed (rep=0x01)
    const domainBndSocks = net.createServer((sock) => {
        sock.on('error', () => {});
        sock.once('data', () => {
            sock.write(Buffer.from([0x05, 0x00]));
            sock.once('data', () => {
                const domain = Buffer.from('udp-leak.example.test', 'utf8');
                sock.write(Buffer.concat([Buffer.from([0x05, 0x00, 0x00, 0x03, domain.length]), domain, Buffer.from([0x13, 0x88])]));
            });
        });
    });
    await new Promise((r) => domainBndSocks.listen(0, '127.0.0.1', r));
    const udpRelay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: domainBndSocks.address().port
    });
    t.after(async () => {
        udpRelay.close();
        await new Promise((r) => domainBndSocks.close(() => r()));
    });

    const udpDomainRep = await new Promise((resolve, reject) => {
        const c = net.createConnection({ host: '127.0.0.1', port: udpRelay.port });
        let step = 0;
        c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
        c.on('data', (d) => {
            if (step === 0) {
                step = 1;
                c.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            } else {
                const code = d[1];
                c.destroy();
                resolve(code);
            }
        });
        c.once('error', reject);
    });
    assert.equal(udpDomainRep, 0x01, 'domain BND.ADDR in UDP ASSOCIATE must fail closed with rep=0x01');
});

test('Chaos 4 [2a6908e]: managed-proxy policy guards, stale DNS lock recovery, explicit netd fail-closed, and multi-process worker exit cleanup', async (t) => {
    const prevOrigin = process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN;
    t.after(() => {
        if (prevOrigin === undefined) delete process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN;
        else process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN = prevOrigin;
    });

    // 1. resolveNetworkPolicyMode & managed-proxy binding tampering chaos
    assert.equal(resolveNetworkPolicyMode({ mode: 'url-only' }), 'url-only');
    assert.equal(resolveNetworkPolicyMode({ mode: 'managed-proxy' }, undefined), 'managed-proxy');
    assert.throws(() => resolveNetworkPolicyMode({ mode: 'bogus' }), TypeError);
    assert.throws(
        () => resolveNetworkPolicyMode({ mode: 'transport' }),
        { code: 'ERR_CAMOUFOX_NETWORK_BOUNDARY_UNAVAILABLE' }
    );
    assert.throws(
        () => resolveNetworkPolicyMode({ mode: 'managed-proxy' }, { mode: 'url-only' }),
        { code: 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING' }
    );

    process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN = 'socks5h://managed.gateway.invalid:1080';
    const validBinding = bindManagedProxy(
        { server: 'SOCKS5H://MANAGED.GATEWAY.INVALID:1080/', username: 'u', password: 'p' },
        { firefox_user_prefs: { 'dom.ipc.processCount': 8 } }
    );
    assertManagedProxyBinding(validBinding);
    assertManagedProxyReuse(validBinding, {
        origin: 'socks5h://managed.gateway.invalid:1080',
        proxy: { username: 'u', password: 'p' }
    });

    assert.throws(
        () => assertManagedProxyBinding({ origin: validBinding.origin, proxy: validBinding.proxy }),
        { code: 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING' },
        'forged un-registered binding object must fail WeakSet check'
    );
    assert.throws(
        () =>
            assertManagedProxyReuse(validBinding, {
                origin: 'socks5h://managed.gateway.invalid:1080',
                proxy: { username: 'u', password: 'changed' }
            }),
        { code: 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING' }
    );
    for (const envVar of ['HTTP_PROXY', 'https_proxy', 'ALL_PROXY', 'no_proxy']) {
        assert.throws(
            () => assertManagedProxyLaunchEnvironment({ [envVar]: 'http://127.0.0.1:8888' }),
            { code: 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING' }
        );
    }
    for (const badOpt of [
        { proxy: { server: 'socks5h://managed.gateway.invalid:1080', bypass: 'localhost' }, opts: {} },
        { proxy: { server: 'socks5://managed.gateway.invalid:1080' }, opts: {} },
        { proxy: { server: 'socks5h://managed.gateway.invalid:1080' }, opts: { enablePortScanProtection: false } },
        { proxy: { server: 'socks5h://managed.gateway.invalid:1080' }, opts: { allowedLocalPorts: [3000] } },
        { proxy: { server: 'socks5h://managed.gateway.invalid:1080' }, opts: { useSharedBrowser: true } },
        { proxy: { server: 'socks5h://managed.gateway.invalid:1080' }, opts: { launchOptions: { args: ['-foreground'] } } },
        { proxy: { server: 'socks5h://managed.gateway.invalid:1080' }, opts: { firefox_user_prefs: { 'network.trr.mode': 2 } } },
        { proxy: { server: 'socks5h://managed.gateway.invalid:1080' }, opts: { firefox_user_prefs: { 'network.dns.disableIPv6': false } } },
        { proxy: { server: 'socks5h://managed.gateway.invalid:1080' }, opts: { firefox_user_prefs: { 'media.peerconnection.ice.proxy_only': false } } }
    ]) {
        assert.throws(
            () => bindManagedProxy(badOpt.proxy, badOpt.opts),
            { code: 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING' }
        );
    }

    // 2. Stale .dns-identity.lock (>30s old from a crashed process) + concurrent child workers with abnormal sibling crash
    const lockRuntime = fs.mkdtempSync(path.join(SUITE_TMP_ROOT, 'stale-dns-lock-'));
    t.after(() => fs.rmSync(lockRuntime, { recursive: true, force: true }));

    const staleLockDir = path.join(lockRuntime, 'private-dns', '.dns-identity.lock');
    fs.mkdirSync(staleLockDir, { recursive: true, mode: 0o700 });
    const staleDate = new Date(Date.now() - 120_000);
    fs.utimesSync(staleLockDir, staleDate, staleDate);

    const netdBridgeModuleUrl = pathToFileURL(path.join(DESKTOP_ROOT, 'netd-bridge.mjs')).href;
    const workerScript = `
        import crypto from 'node:crypto';
        import fs from 'node:fs';
        import { ensurePrivateDnsIdentity } from ${JSON.stringify(netdBridgeModuleUrl)};
        if (process.env.SIMULATE_CRASH === '1') {
            process.exit(17);
        }
        const { identityPath, caPath } = ensurePrivateDnsIdentity(${JSON.stringify(lockRuntime)});
        const x509 = new crypto.X509Certificate(fs.readFileSync(caPath, 'utf8'));
        console.log(JSON.stringify({ pid: process.pid, fp: x509.fingerprint256 }));
    `;

    const spawnedPids = [];
    const workerResults = await Promise.all(
        Array.from({ length: 6 }, (_, idx) =>
            new Promise((resolve, reject) => {
                const crashing = idx === 2;
                const child = spawn(process.execPath, ['--input-type=module', '-e', workerScript], {
                    env: { ...process.env, PING0_GATE: 'off', SIMULATE_CRASH: crashing ? '1' : '0' },
                    stdio: ['ignore', 'pipe', 'pipe']
                });
                spawnedPids.push(child.pid);
                let out = '';
                let err = '';
                child.stdout.on('data', (d) => { out += d.toString('utf8'); });
                child.stderr.on('data', (d) => { err += d.toString('utf8'); });
                child.once('exit', (code) => {
                    if (crashing) {
                        resolve({ crashed: true, code });
                    } else if (code !== 0) {
                        reject(new Error(`worker ${idx} failed (${code}): ${err}`));
                    } else {
                        resolve(JSON.parse(out.trim().split('\n').pop()));
                    }
                });
            })
        )
    );

    const crashedWorker = workerResults.find((r) => r.crashed);
    assert.equal(crashedWorker.code, 17);
    const healthyWorkers = workerResults.filter((r) => !r.crashed);
    assert.equal(healthyWorkers.length, 5);
    assert.equal(new Set(healthyWorkers.map((r) => r.fp)).size, 1, 'all surviving workers must converge on one X.509 cert');
    assert.equal(fs.existsSync(staleLockDir), false, 'stale lock must be reclaimed and removed cleanly');
    for (const pid of spawnedPids) {
        assert.equal(isPidAlive(pid), false, `child worker PID ${pid} must have exited cleanly`);
    }

    // 3. startProfileNetworkEngine fail-closed under explicit dot-private or crashing netdBin override (zero fallback leak)
    const dummySrv = net.createServer((s) => s.destroy());
    await new Promise((r) => dummySrv.listen(0, '127.0.0.1', r));
    t.after(() => new Promise((r) => dummySrv.close(() => r())));

    const crashBin = path.join(lockRuntime, 'crash-netd.sh');
    fs.writeFileSync(crashBin, '#!/bin/sh\necho "fatal netd crash" >&2\nexit 3\n', { mode: 0o755 });

    await assert.rejects(
        () =>
            startProfileNetworkEngine(
                'chaos-fail-closed-dot-private',
                { kind: 'socks5', host: '127.0.0.1', port: dummySrv.address().port },
                {
                    engine: 'xfrpc-netd',
                    dns_disguise: 'dot-private',
                    dns_custom_servers: '1.1.1.1:853#cloudflare-dns.com'
                },
                { netdBin: crashBin }
            ),
        /Fail-closed:.*dot-private/
    );

    await assert.rejects(
        () =>
            startProfileNetworkEngine(
                'chaos-fail-closed-xfrpc-private',
                { kind: 'socks5', host: '127.0.0.1', port: dummySrv.address().port },
                { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns' },
                { netdBin: crashBin }
            ),
        /Fail-closed:.*xfrpc-private-dns/
    );
});

// ============================================================================
// 2. Follow-IP Locales, Metro Coords, SEA Speech Voices, MMDB Offline & GPU Cache
// ============================================================================

test('Chaos 5 [feb49e0, cb93f19, 031cb78]: SEA & multi-lingual Follow-IP locales, preferredTimeZone preservation, Accept-Language q-factors, and 4-way catalog lockstep', () => {
    const seaExpectations = [
        { cc: 'KH', primaryLang: 'km-KH', defaultTz: 'Asia/Phnom_Penh', mustInclude: 'km' },
        { cc: 'PH', primaryLang: 'en-PH', defaultTz: 'Asia/Manila', mustInclude: 'fil-PH' },
        { cc: 'VN', primaryLang: 'vi-VN', defaultTz: 'Asia/Ho_Chi_Minh', mustInclude: 'vi' },
        { cc: 'TH', primaryLang: 'th-TH', defaultTz: 'Asia/Bangkok', mustInclude: 'th' },
        { cc: 'MY', primaryLang: 'ms-MY', defaultTz: 'Asia/Kuala_Lumpur', mustInclude: 'ms' },
        { cc: 'ID', primaryLang: 'id-ID', defaultTz: 'Asia/Jakarta', mustInclude: 'id' },
        { cc: 'LA', primaryLang: 'lo-LA', defaultTz: 'Asia/Vientiane', mustInclude: 'lo' },
        { cc: 'MM', primaryLang: 'my-MM', defaultTz: 'Asia/Yangon', mustInclude: 'my' },
        { cc: 'SG', primaryLang: 'en-US', defaultTz: 'Asia/Singapore', mustInclude: 'en' },
        { cc: 'BD', primaryLang: 'bn-BD', defaultTz: 'Asia/Dhaka', mustInclude: 'bn' }
    ];

    for (const exp of seaExpectations) {
        const geo = resolveCountryGeoProfile(exp.cc.toLowerCase());
        assert.equal(geo.country, exp.cc);
        assert.equal(geo.primaryLang, exp.primaryLang, `${exp.cc} primaryLang mismatch`);
        assert.equal(geo.timeZone, exp.defaultTz, `${exp.cc} default timezone mismatch`);
        assert.equal(geo.languages[0], exp.primaryLang);
        assert.ok(geo.languages.includes(exp.mustInclude), `${exp.cc} fallback chain missing ${exp.mustInclude}`);
        assert.ok(geo.acceptLanguage.startsWith(exp.primaryLang));
    }

    // Bare 'fil' / 'fil-PH' and 'km' / 'vi' / 'ms' / 'th' / 'id' expansion rules
    assert.equal(expandCompatibleLanguages('fil')[0], 'fil-PH');
    assert.equal(expandCompatibleLanguages('fil-PH')[0], 'fil-PH');
    assert.equal(expandCompatibleLanguages('en-PH')[0], 'en-PH');
    assert.ok(expandCompatibleLanguages('en-PH').includes('fil-PH'));
    assert.equal(expandCompatibleLanguages('km')[0], 'km-KH');
    assert.equal(expandCompatibleLanguages('vi')[0], 'vi-VN');
    assert.equal(expandCompatibleLanguages('th')[0], 'th-TH');
    assert.equal(expandCompatibleLanguages('ms')[0], 'ms-MY');
    assert.equal(expandCompatibleLanguages('id')[0], 'id-ID');

    // Multi-timezone countries preserve preferredTimeZone (including sub-zones like Asia/Pontianak) and fall back to entry.timeZone when absent
    assert.equal(resolveCountryGeoProfile('ID', 'Asia/Makassar').timeZone, 'Asia/Makassar');
    assert.equal(resolveCountryGeoProfile('ID', 'Asia/Pontianak').timeZone, 'Asia/Pontianak');
    assert.equal(resolveCountryGeoProfile('ID', '').timeZone, 'Asia/Jakarta');
    assert.equal(resolveCountryGeoProfile('ID', null).timeZone, 'Asia/Jakarta');
    assert.equal(resolveCountryGeoProfile('US', 'America/Los_Angeles').timeZone, 'America/Los_Angeles');
    assert.equal(resolveCountryGeoProfile('AU', 'Australia/Perth').timeZone, 'Australia/Perth');
    assert.equal(resolveCountryGeoProfile('CA', 'America/Vancouver').timeZone, 'America/Vancouver');

    // RFC-9110 Accept-Language q-factor monotonicity & deduplication under chaotic input
    const hdr = buildAcceptLanguageHeader(['en_ph', 'FIL-ph', 'en-PH', 'en-US', 'en', 'tl', 'ms-MY']);
    const parts = hdr.split(',').map((s) => s.trim());
    let prevQ = 1.0;
    const seenTags = new Set();
    for (let idx = 0; idx < parts.length; idx += 1) {
        const [tag, qPart] = parts[idx].split(';');
        const lowerTag = tag.toLowerCase();
        assert.equal(seenTags.has(lowerTag), false, `duplicate language tag ${tag} in Accept-Language: ${hdr}`);
        seenTags.add(lowerTag);
        const q = qPart ? Number(qPart.replace(/^q=/, '')) : 1.0;
        assert.ok(Number.isFinite(q) && q > 0 && q <= 1.0, `invalid q=${q} in ${hdr}`);
        assert.ok(q <= prevQ, `non-monotonic q-factor ${q} > ${prevQ} in ${hdr}`);
        prevQ = q;
    }

    // 4-way catalog lockstep: COUNTRY_GEO_PROFILE_CATALOG <-> COUNTRY_METRO_COORDINATES_CATALOG <-> server ISO3/TZ/Metro
    for (const [cc, entry] of Object.entries(COUNTRY_GEO_PROFILE_CATALOG)) {
        assert.ok(COUNTRY_METRO_COORDINATES_CATALOG[cc], `COUNTRY_METRO_COORDINATES_CATALOG missing ${cc}`);
        assert.ok(H.ISO2_TO_ISO3_COUNTRY[cc], `ISO2_TO_ISO3_COUNTRY missing ${cc}`);
        assert.ok(H.TIMEZONE_METRO_COORDINATES[entry.timeZone], `TIMEZONE_METRO_COORDINATES missing ${entry.timeZone} (${cc})`);
        assert.equal(H.TZ_COUNTRY_MAP[entry.timeZone], cc, `TZ_COUNTRY_MAP mismatch for ${entry.timeZone}`);
    }
});

test('Chaos 6 [feb49e0, cb93f19]: metro coordinates deterministic micro-jitter & SEA speechVoices OS-namespace isolation across macOS, Windows, and Linux', () => {
    const seaCountries = ['KH', 'PH', 'VN', 'TH', 'MY', 'ID', 'LA', 'MM'];
    for (const cc of seaCountries) {
        const baseMetro = COUNTRY_METRO_COORDINATES_CATALOG[cc];
        const coordsSet = new Set();
        for (let i = 0; i < 20; i += 1) {
            const pid = `sea-chaos-${cc}-${i}`;
            const c1 = resolveGeoCoordinatesWithDeterministicJitter(pid, cc);
            const c2 = resolveGeoCoordinatesWithDeterministicJitter(pid, cc);
            assert.deepEqual(c1, c2, 'micro-jitter must be 100% deterministic for identical (profileId, country)');
            assert.equal(c1.country, cc);
            assert.notEqual(c1.city, 'New York');
            assert.ok(Math.abs(c1.latitude - baseMetro.latitude) < 0.15, `${cc} lat jitter exceeded metro radius`);
            assert.ok(Math.abs(c1.longitude - baseMetro.longitude) < 0.15, `${cc} lon jitter exceeded metro radius`);
            coordsSet.add(`${c1.latitude.toFixed(6)},${c1.longitude.toFixed(6)}`);
        }
        assert.ok(coordsSet.size >= 18, `distinct profiles in ${cc} must not collapse onto identical coordinates`);
    }

    // SpeechSynthesis voice selection & server sanitizers across all 3 OS families and SEA languages
    const isMacUri = (u) => /^(?:urn:moz-tts:osx:)?com\.apple\./.test(String(u || ''));
    const isWinUri = (u) => String(u || '').startsWith('urn:moz-tts:sapi:');
    const isLinuxUri = (u) => String(u || '').startsWith('urn:moz-tts:speechd:');

    const seaLangs = ['km-KH', 'en-PH', 'fil-PH', 'vi-VN', 'th-TH', 'ms-MY', 'id-ID', 'lo-LA', 'my-MM', 'bn-BD'];
    for (const lang of seaLangs) {
        const macVoices = selectCoherentSpeechVoices('macos', lang);
        assert.ok(macVoices.length > 0);
        assert.ok(macVoices.every((v) => isMacUri(v.voiceURI) && v.localService === true));
        assert.equal(macVoices.filter((v) => v.default === true).length, 1);
        assert.equal(macVoices[0].default, true);

        const sanitizedMac = H.sanitizeMacOsSpeechVoices(
            macVoices.map((v) => ({ ...v, default: true, isDefault: true })),
            { primaryLang: lang }
        );
        assert.ok(sanitizedMac.every((v) => isMacUri(v.voiceURI)));
        assert.equal(
            sanitizedMac.filter((v) => v.isDefault === true).length,
            1,
            'sanitizeMacOsSpeechVoices must collapse duplicate isDefault flags to strictly 1'
        );

        const winVoices = selectCoherentSpeechVoices('windows', lang);
        assert.ok(winVoices.length > 0);
        assert.ok(winVoices.every((v) => isWinUri(v.voiceURI) && v.name.includes('Microsoft')));
        assert.ok(winVoices.every((v) => v.isDefault === false && v.default === false), 'Windows SapiService exposes 0 default voices');
        const normalizedWin = H.normalizeNonMacSpeechVoices(
            winVoices.map((v) => ({ ...v, isDefault: true }))
        );
        assert.ok(normalizedWin.every((v) => v.isDefault === false));

        const linuxVoices = selectCoherentSpeechVoices('linux', lang);
        assert.ok(linuxVoices.length > 0);
        assert.ok(linuxVoices.every((v) => isLinuxUri(v.voiceURI)));
        assert.ok(linuxVoices.every((v) => v.default === false && v.isDefault === false), 'Linux speechd has 0 default voices');
    }

    // Native Linux SEA prefixes must sort first
    for (const [lang, prefix] of [
        ['vi-VN', 'vi'],
        ['ms-MY', 'ms'],
        ['th-TH', 'th'],
        ['id-ID', 'id'],
        ['my-MM', 'my'],
        ['bn-BD', 'bn']
    ]) {
        const lv = selectCoherentSpeechVoices('linux', lang);
        assert.ok(lv[0].lang.toLowerCase().startsWith(prefix), `Linux voice for ${lang} must start with ${prefix}, got ${lv[0].lang}`);
    }

    // OS catalog purity check
    assert.ok(OS_SPEECH_VOICES_CATALOG.macos.every((v) => isMacUri(v.voiceURI)));
    assert.ok(OS_SPEECH_VOICES_CATALOG.windows.every((v) => isWinUri(v.voiceURI)));
    assert.ok(OS_SPEECH_VOICES_CATALOG.linux.every((v) => isLinuxUri(v.voiceURI)));
});

test('Chaos 7 [feb49e0, cb93f19, 1f3361f]: offline/corrupt MMDB fallback, last_timezone preservation across multi-zone proxies, and launch geo fail-closed', async (t) => {
    const mmdbTmp = fs.mkdtempSync(path.join(SUITE_TMP_ROOT, 'mmdb-offline-chaos-'));
    t.after(() => fs.rmSync(mmdbTmp, { recursive: true, force: true }));

    const localMmdb = path.join(mmdbTmp, 'GeoLite2-City.mmdb');
    fs.writeFileSync(localMmdb, 'LOCAL-VALID-MMDB');

    // 1. ensureGeoipMmdbReady offline matrix: disabled geoip, needsUpdate() throwing offline, downloadMmdb() throwing offline with vs without local file
    const disabledRes = await ensureGeoipMmdbReady({ allowGeoip: () => false }, { quiet: true });
    assert.equal(disabledRes.skipped, true);

    let dlCount = 0;
    const needsUpdateThrows = await ensureGeoipMmdbReady(
        {
            allowGeoip: () => true,
            getMmdbPath: () => localMmdb,
            needsUpdate: async () => {
                throw new Error('DNS EAI_AGAIN while checking GitHub release');
            },
            downloadMmdb: async () => {
                dlCount += 1;
            }
        },
        { quiet: true }
    );
    assert.equal(dlCount, 0, 'offline needsUpdate() failure with existing local mmdb must skip download');
    assert.equal(needsUpdateThrows.downloaded, false);

    const offlineKept = await ensureGeoipMmdbReady(
        {
            allowGeoip: () => true,
            getMmdbPath: () => localMmdb,
            needsUpdate: async () => true,
            downloadMmdb: async () => {
                throw new Error('connect ETIMEDOUT 140.82.114.4:443');
            }
        },
        { quiet: true }
    );
    assert.equal(offlineKept.keptLocalOnError, true);
    assert.equal(offlineKept.downloaded, false);

    await assert.rejects(
        () =>
            ensureGeoipMmdbReady(
                {
                    allowGeoip: () => true,
                    getMmdbPath: () => path.join(mmdbTmp, 'absent.mmdb'),
                    needsUpdate: async () => true,
                    downloadMmdb: async () => {
                        throw new Error('ENETUNREACH_NO_LOCAL_MMDB');
                    }
                },
                { quiet: true }
            ),
        /ENETUNREACH_NO_LOCAL_MMDB/
    );

    // 2. hydrateBundledCamoufoxAssets + getLocalGeoipReader corrupt cache -> bundled fallback -> total corruption returns null safely
    const bundleRoot = path.join(mmdbTmp, 'bundled');
    const cacheRoot = path.join(mmdbTmp, 'cache');
    fs.mkdirSync(path.join(bundleRoot, 'fpgen'), { recursive: true });
    fs.mkdirSync(path.join(bundleRoot, 'geoip', 'mmdb'), { recursive: true });
    fs.mkdirSync(path.join(cacheRoot, 'fpgen'), { recursive: true });
    fs.mkdirSync(path.join(cacheRoot, 'geoip', 'mmdb'), { recursive: true });

    fs.writeFileSync(path.join(bundleRoot, 'fpgen', '.pinned-model'), 'sha256:v99\n');
    fs.writeFileSync(path.join(bundleRoot, 'fpgen', 'weights.zst'), 'BUNDLE-FPGEN-V99');
    fs.writeFileSync(path.join(cacheRoot, 'fpgen', '.pinned-model'), 'sha256:v01\n');
    fs.writeFileSync(path.join(bundleRoot, 'geoip', 'mmdb', 'city.mmdb'), 'GOOD_BUNDLED_MMDB');
    fs.writeFileSync(path.join(cacheRoot, 'geoip', 'mmdb', 'city.mmdb'), 'TRUNCATED_CORRUPT_CACHE');

    H.hydrateBundledCamoufoxAssets({ bundledRoot: bundleRoot, cacheRoot, syncMmdb: false });
    await new Promise((r) => setImmediate(r));
    assert.equal(fs.readFileSync(path.join(cacheRoot, 'fpgen', 'weights.zst'), 'utf8'), 'BUNDLE-FPGEN-V99');

    class StrictMmdbReader {
        constructor(buf) {
            const s = buf.toString('utf8');
            if (s !== 'GOOD_BUNDLED_MMDB') throw new Error('Invalid MaxMind DB metadata');
            this.tag = s;
        }
    }
    const fallbackReader = await H.getLocalGeoipReader({
        cacheRoot,
        bundledRoot: bundleRoot,
        readerCtor: StrictMmdbReader,
        bypassCache: true
    });
    assert.equal(fallbackReader?.tag, 'GOOD_BUNDLED_MMDB');

    // Corrupt BOTH cache and bundle MMDB -> returns null cleanly instead of throwing uncaught exception
    fs.writeFileSync(path.join(bundleRoot, 'geoip', 'mmdb', 'city.mmdb'), 'ALSO_CORRUPT');
    const bothCorruptReader = await H.getLocalGeoipReader({
        cacheRoot,
        bundledRoot: bundleRoot,
        readerCtor: StrictMmdbReader,
        bypassCache: true
    });
    assert.equal(bothCorruptReader, null);

    // 3. last_timezone preservation in resolveProfileGeoAndLocale & ensureProxyExitGeoBeforeLaunch
    const preset = USABLE_DEVICE_PRESET_CATALOG[0];
    const makassarProxy = {
        id: 'px-id-makassar',
        kind: 'socks5',
        host: '198.51.100.88',
        port: 1080,
        last_ip: '198.51.100.88',
        last_country: 'ID',
        last_timezone: 'Asia/Makassar',
        last_lat: -5.1477,
        last_lon: 119.4327
    };
    const resolvedIdGeo = H.resolveProfileGeoAndLocale({ id: 'prof-id-1', overrides: {} }, preset, makassarProxy);
    assert.equal(resolvedIdGeo.country, 'ID');
    assert.equal(resolvedIdGeo.timezone, 'Asia/Makassar', 'last_timezone Asia/Makassar must not be clobbered by Asia/Jakarta');
    assert.equal(resolvedIdGeo.primaryLang, 'id-ID');

    const phProxy = {
        id: 'px-ph-manila',
        kind: 'socks5',
        host: '198.51.100.89',
        port: 1080,
        last_ip: '198.51.100.89',
        last_country: 'PH',
        last_timezone: 'Asia/Manila'
    };
    const resolvedPhGeo = H.resolveProfileGeoAndLocale({ id: 'prof-ph-1', overrides: {} }, preset, phProxy);
    assert.equal(resolvedPhGeo.country, 'PH');
    assert.equal(resolvedPhGeo.timezone, 'Asia/Manila');
    assert.equal(resolvedPhGeo.primaryLang, 'en-PH');

    // Rotating proxy exit IP clears stale coordinates while preserving freshly probed last_timezone
    const rotatingProxy = {
        id: 'px-rot-sea',
        kind: 'socks5',
        host: '198.51.100.90',
        port: 1080,
        rotate_url: 'http://rotate.invalid/now',
        last_ip: '203.0.113.5',
        last_country: 'JP',
        last_timezone: 'Asia/Tokyo',
        last_lat: 35.68,
        last_lon: 139.76
    };
    await H.ensureProxyExitGeoBeforeLaunch(rotatingProxy, null, {
        probeFn: async () => ({ kind: 'socks5', ip: '198.51.100.211', country: 'MY', timezone: 'Asia/Kuching' }),
        mmdbFn: async () => null
    });
    assert.equal(rotatingProxy.last_country, 'MY');
    assert.equal(rotatingProxy.last_timezone, 'Asia/Kuching');
    assert.equal(rotatingProxy.last_lat, null);
    assert.equal(rotatingProxy.last_lon, null);

    // Total probe failure without cached exit geo fails closed with PROXY_GEO_UNAVAILABLE and never queries ingress host
    let mmdbQueriedIp = null;
    const unprobedProxy = {
        id: 'px-unprobed',
        kind: 'socks5',
        host: '198.51.100.91',
        port: 1080,
        last_ip: null,
        last_country: null,
        last_timezone: null
    };
    await assert.rejects(
        () =>
            H.ensureProxyExitGeoBeforeLaunch(unprobedProxy, null, {
                probeFn: async () => null,
                mmdbFn: async (ip) => {
                    mmdbQueriedIp = ip;
                    return { country: 'US', timezone: 'America/New_York' };
                }
            }),
        (err) => err?.code === 'PROXY_GEO_UNAVAILABLE'
    );
    assert.equal(mmdbQueriedIp, null, 'must never look up proxy ingress host IP when exit probe fails');
});

test('Chaos 8 [feb49e0]: host-gpu-cache 32-way concurrent Browser-<serial>.app dedup, caller mutation isolation, invalid probe rejection, and corrupt disk recovery', async (t) => {
    const gpuTmp = fs.mkdtempSync(path.join(SUITE_TMP_ROOT, 'gpu-cache-chaos-'));
    const prevExec = process.env.CAMOUFOX_EXECUTABLE_PATH;
    const prevBin = process.env.CAMOUFOX_BINARY;
    t.after(() => {
        if (prevExec === undefined) delete process.env.CAMOUFOX_EXECUTABLE_PATH;
        else process.env.CAMOUFOX_EXECUTABLE_PATH = prevExec;
        if (prevBin === undefined) delete process.env.CAMOUFOX_BINARY;
        else process.env.CAMOUFOX_BINARY = prevBin;
        fs.rmSync(gpuTmp, { recursive: true, force: true });
    });

    // Seed corrupt host-gpu-cache.json on disk to ensure loadDiskHostGpuCacheOnce never crashes
    writePrivateFile(path.join(gpuTmp, 'host-gpu-cache.json'), '{corrupt-json:::[[[');

    const baseAppExec = path.join(gpuTmp, 'runtime', 'Camoufox.app', 'Contents', 'MacOS', 'camoufox');
    fs.mkdirSync(path.dirname(baseAppExec), { recursive: true });
    fs.writeFileSync(baseAppExec, '');
    fs.writeFileSync(
        path.join(gpuTmp, 'runtime', 'version.json'),
        JSON.stringify({ version: '146.0', release: 'chaos.77' })
    );

    process.env.CAMOUFOX_EXECUTABLE_PATH = baseAppExec;
    delete process.env.CAMOUFOX_BINARY;

    let hostGpuInvocations = 0;
    let displayInvocations = 0;
    let nextGpuReturn = ['Apple', 'Apple M4 Max'];

    const fakeUtilsMod = {
        utilsDeps: {
            launchPath() {
                throw new Error('CamoufoxNotInstalled');
            },
            installedVerStr() {
                return 'unknown';
            },
            largestDisplay() {
                displayInvocations += 1;
                return { width: 2560, height: 1600 };
            },
            async hostGpu() {
                hostGpuInvocations += 1;
                await new Promise((r) => setTimeout(r, 25));
                return nextGpuReturn;
            }
        }
    };

    const patched = await installPersistentHostGpuCache(gpuTmp, fakeUtilsMod);
    assert.equal(patched, true);

    // 1. Fire 32 concurrent calls across 32 different Browser-<serial>.app Dock clones -> must dedup to 1 in-flight probe!
    const concurrentResults = await Promise.all(
        Array.from({ length: 32 }, (_, idx) => {
            const cloneExec = path.join(gpuTmp, 'clones', `Browser-${5000 + idx}.app`, 'Contents', 'MacOS', 'camoufox');
            return fakeUtilsMod.utilsDeps.hostGpu(cloneExec, false, { DISPLAY: ':0' }, { 'webgl.disabled': false });
        })
    );
    assert.equal(hostGpuInvocations, 1, '32 concurrent Dock-clone probes must coalesce into 1 underlying probe');
    for (const r of concurrentResults) {
        assert.deepEqual(r, ['Apple', 'Apple M4 Max']);
    }

    // 2. Caller mutation isolation: mutating returned array must NOT poison in-memory cache
    concurrentResults[0][0] = 'POISONED_VENDOR';
    concurrentResults[0][1] = 'POISONED_RENDERER';
    const afterMutation = await fakeUtilsMod.utilsDeps.hostGpu(
        path.join(gpuTmp, 'clones', 'Browser-9999.app', 'Contents', 'MacOS', 'camoufox'),
        false,
        { DISPLAY: ':0' },
        { 'webgl.disabled': false }
    );
    assert.deepEqual(afterMutation, ['Apple', 'Apple M4 Max'], 'caller mutation must not poison cached GPU tuple');
    assert.equal(hostGpuInvocations, 1);

    // 3. Corrupt disk file was healed with valid JSON keyed by version.json ('146.0-chaos.77') and baseAppExec
    const persisted = JSON.parse(fs.readFileSync(path.join(gpuTmp, 'host-gpu-cache.json'), 'utf8'));
    const matchingKey = Object.keys(persisted.entries).find((k) => k.includes('146.0-chaos.77'));
    assert.ok(matchingKey, 'persisted cache must heal corrupt file and record version from version.json');
    assert.equal(JSON.parse(matchingKey)[3], baseAppExec);

    // 4. Invalid GPU probe return value (e.g. ['', 'Bad']) under a distinct cache key (headless=true) must NOT be cached
    nextGpuReturn = ['', 'EmptyVendor'];
    const badRes1 = await fakeUtilsMod.utilsDeps.hostGpu(baseAppExec, true, { DISPLAY: ':99' }, {});
    assert.deepEqual(badRes1, ['', 'EmptyVendor']);
    assert.equal(hostGpuInvocations, 2);

    nextGpuReturn = ['Mesa', 'llvmpipe'];
    const healedRes2 = await fakeUtilsMod.utilsDeps.hostGpu(baseAppExec, true, { DISPLAY: ':99' }, {});
    assert.deepEqual(healedRes2, ['Mesa', 'llvmpipe'], 'malformed probe output must not stick in cache');
    assert.equal(hostGpuInvocations, 3);

    // 5. largestDisplay caching & caller mutation isolation
    const d1 = fakeUtilsMod.utilsDeps.largestDisplay();
    d1.width = 1;
    const d2 = fakeUtilsMod.utilsDeps.largestDisplay();
    assert.deepEqual(d2, { width: 2560, height: 1600 });
    assert.equal(displayInvocations, 1);
});

// ============================================================================
// 3. QR->SMS Anti-Loop, Dual-Layer UA/browserinfo Unification & Bulk Proxy/CSV
// ============================================================================

test('Chaos 9 [b92ef12, 9f36633, ad6d286]: QR->SMS redirect anti-302-loop convergence, nested TL preservation, 10x idempotence, and transport retry boundaries', async () => {
    assert.ok(qrRules, 'globalThis.CamoufoxQrUaRules must be initialized');

    // 1. Multi-step QR downgrade loop simulation: QR page with nested continue -> uplevelingstep -> bounced IAP -> stationary
    const qrWithNestedContinue =
        'https://accounts.google.com/v3/signin/challenge/iap/qrcode?tl=OUTER-QR-TL&flowName=GlifWebSignIn&sarp=1&scc=1&continue=' +
        encodeURIComponent(
            'https://accounts.google.com/uplevelingstep/selection?TL=NESTED-UPLEVEL-TL&authuser=0&flowName=GlifWebSignIn'
        );

    const step1 = qrRules.buildDowngradeRedirectUrl(qrWithNestedContinue);
    const step1Url = new URL(step1);
    assert.equal(step1Url.pathname, '/uplevelingstep/selection');
    assert.equal(step1Url.searchParams.get('TL'), 'NESTED-UPLEVEL-TL', 'nested continue TL must never be overwritten by outer QR TL');
    assert.equal(step1Url.searchParams.get('idv_xdevice'), '1');

    // Simulate Google bouncing back to /challenge/iap carrying idv_xdevice=1 AND continue=/uplevelingstep/selection
    const bouncedIapWithContinue =
        'https://accounts.google.com/v3/signin/challenge/iap?TL=IAP-LIVE-TL&cid=1&idv_xdevice=1&flowName=GlifWebSignIn&continue=' +
        encodeURIComponent('https://accounts.google.com/uplevelingstep/selection?TL=NESTED-UPLEVEL-TL&idv_xdevice=1');

    let cur = bouncedIapWithContinue;
    for (let iter = 0; iter < 10; iter += 1) {
        cur = qrRules.buildDowngradeRedirectUrl(cur);
        assert.equal(cur.includes('/uplevelingstep/selection?TL=NESTED-UPLEVEL-TL&idv_xdevice=1&idv_xdevice=1'), false);
        const parsed = new URL(cur);
        assert.equal(parsed.pathname, '/v3/signin/challenge/iap', `iteration ${iter} must NOT jump back to /uplevelingstep/`);
        assert.equal(parsed.searchParams.get('TL'), 'IAP-LIVE-TL');
        assert.equal(parsed.searchParams.get('idv_xdevice'), '1');
        assert.equal((cur.match(/idv_xdevice=/g) || []).length, 1 + (cur.includes('idv_xdevice%3D1') ? 0 : 0));
    }
    // Stationary byte-identical check on clean downgraded challenge URL
    const cleanDowngraded = 'https://accounts.google.com/v3/signin/challenge/iap?TL=ADG-STAY&cid=1&flowName=GlifWebSignIn&idv_xdevice=1';
    assert.equal(qrRules.buildDowngradeRedirectUrl(cleanDowngraded), cleanDowngraded);

    // lowercase tl normalization + envelope passthrough + fallback URL builder
    const qrNoContinue = 'https://accounts.google.com/v3/signin/challenge/iap/qrcode?tl=lower-tl-99&flowName=GlifWebSignIn&sarp=1&scc=1';
    const directIap = new URL(qrRules.buildDowngradeRedirectUrl(qrNoContinue));
    assert.equal(directIap.pathname, '/v3/signin/challenge/iap');
    assert.equal(directIap.searchParams.get('TL'), 'lower-tl-99');
    assert.equal(directIap.searchParams.has('tl'), false);
    assert.equal(directIap.searchParams.get('cid'), '1');
    assert.equal(directIap.searchParams.get('flowName'), 'GlifWebSignIn');
    assert.equal(directIap.searchParams.get('sarp'), '1');
    assert.equal(directIap.searchParams.get('scc'), '1');
    assert.equal(directIap.searchParams.get('idv_xdevice'), '1');

    const fallbackUrl = new URL(qrRules.buildChallengeFallbackUrl(qrWithNestedContinue));
    assert.equal(fallbackUrl.pathname, '/v3/signin/challenge/iap');
    assert.equal(fallbackUrl.searchParams.get('TL'), 'OUTER-QR-TL');
    assert.equal(fallbackUrl.searchParams.get('cid'), '1');
    assert.equal(fallbackUrl.searchParams.get('idv_xdevice'), '1');

    // Malformed URL resilience (never throws)
    assert.equal(qrRules.buildDowngradeRedirectUrl('http://[::invalid'), 'http://[::invalid?idv_xdevice=1');

    // Third-party challenge classification, outcome verdicts, SMS deep-link parser & transport retry boundaries
    const geminiChallenge =
        'https://accounts.google.com/v3/signin/challenge/iap/qrcode?TL=T1&continue=' +
        encodeURIComponent(
            'https://accounts.google.com/uplevelingstep/selection?continue=' +
                encodeURIComponent('https://developers.google.com/gemini-code-assist/auth')
        );
    assert.equal(isThirdPartyVerificationChallenge(geminiChallenge), true);
    assert.equal(isThirdPartyVerificationChallenge(qrNoContinue), false);
    assert.equal(classifyQrOutcome({ ok: true, stage: 'selection' }).verdict, 'sms-selection');
    assert.equal(classifyQrOutcome({ ok: false, stage: 'bounced', error: 'POST /cloudshell/setupsession 403' }).verdict, 'environment-blocked');

    const smsParsed = parseDeviceSmsChallenge({ links: ['smsto:+447700900123?body=G-998877'] });
    assert.equal(smsParsed.number, '+447700900123');
    assert.equal(smsParsed.message, 'G-998877');

    assert.equal(isQrTransportError(new Error('apiRequestContext.get: socket hang up')), true);
    assert.equal(isQrTransportError(new Error('ECONNRESET')), true);
    assert.equal(isQrTransportError(new Error('Invalid QR token format')), false);

    let flakyCalls = 0;
    const retriedClient = withQrTransportRetry(
        {
            get: async (u) => {
                flakyCalls += 1;
                if (flakyCalls < 3) throw new Error('socket hang up');
                return { url: u, text: async () => 'ok' };
            },
            post: async (u) => ({ url: u, text: async () => 'ok' })
        },
        3
    );
    const okGet = await retriedClient.get('https://accounts.google.com/test');
    assert.equal(await okGet.text(), 'ok');
    assert.equal(flakyCalls, 3);
});

test('Chaos 10 [b92ef12, 9f36633, ad6d286]: 4-layer UA spoofing parity, hostile host & RPC-id forgery rejection, subresource state survival, and browserinfo UTF-8 vs binary sanitization', async () => {
    // 1. Parity & anti-forgery matrix across qr-ua-rules.js, server getGoogleVerificationSpoofUa, WebExtension VM, and Playwright route hook
    const matrix = [
        // Host spoofing attacks -> MUST NEVER receive iPad/iPhone UA
        { url: 'https://accounts.google.com.attacker.tld/challenge/iap?idv_xdevice=1', expected: null },
        { url: 'https://evil-accounts.google.com/devicephoneverification/begin?tl=1', expected: null },
        { url: 'https://myaccount.google.com/challenge/iap?idv_xdevice=1', expected: null },
        // QR presentation page & QR subresources -> keep Desktop UA
        { url: 'https://accounts.google.com/v3/signin/challenge/iap/qrcode?idv_xdevice=1', expected: null },
        {
            url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo',
            referer: 'https://accounts.google.com/v3/signin/challenge/iap/qrcode',
            expected: null
        },
        // Anti-RPC-id forgery: B4hajb / QDvE4b / w262nb without downgrade evidence MUST keep Desktop UA
        { url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=B4hajb', expected: null },
        { url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=QDvE4b', expected: null },
        {
            url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=w262nb&source-path=%2Fv3%2Fsignin%2Fidentifier',
            referer: 'https://accounts.google.com/v3/signin/identifier',
            expected: null
        },
        {
            url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=B4hajb&source-path=%2Fchallenge%2Fiap%2Fqrcode',
            referer: 'https://accounts.google.com/challenge/iap/qrcode',
            expected: null
        },
        // Genuine verification RPCs & downgraded IAP / upleveling / browserinfo -> iPad Mini UA
        {
            url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=B4hajb&source-path=%2Fv3%2Fsignin%2Fchallenge%2Fiap',
            expected: GOOGLE_VERIF_IPAD_MINI_UA
        },
        {
            url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=QDvE4b',
            isDowngradedTab: true,
            expected: GOOGLE_VERIF_IPAD_MINI_UA
        },
        {
            url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo?f.sid=123',
            referer: 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1',
            expected: GOOGLE_VERIF_IPAD_MINI_UA
        },
        {
            url: 'https://accounts.google.com/uplevelingstep/selection?TL=ADG-1&idv_xdevice=1',
            referer: 'https://accounts.google.com/v3/signin/challenge/iap/qrcode',
            expected: GOOGLE_VERIF_IPAD_MINI_UA
        },
        // Clean sign-in endpoints override even downgraded referer -> Desktop UA
        {
            url: 'https://accounts.google.com/v3/signin/continue?TL=ADG-1',
            referer: 'https://accounts.google.com/uplevelingstep/selection?idv_xdevice=1',
            isDowngradedTab: true,
            expected: null
        },
        // Phone scan simulation -> iPhone UA
        {
            url: 'https://accounts.google.com/devicephoneverification/consent?tl=ADG-9',
            expected: GOOGLE_VERIF_IPHONE_UA
        }
    ];

    for (const c of matrix) {
        const fromShared = qrRules.computeGoogleVerificationUa(c.url, {
            referer: c.referer,
            initiatorUrl: c.initiatorUrl,
            isDowngradedTab: Boolean(c.isDowngradedTab)
        });
        const fromServer = getGoogleVerificationSpoofUa(
            c.url,
            c.referer ? { referer: c.referer } : null,
            c.initiatorUrl || '',
            { isDowngradedTab: Boolean(c.isDowngradedTab) }
        );
        assert.equal(fromShared, c.expected, `qr-ua-rules mismatch for ${c.url}`);
        assert.equal(fromServer, fromShared, `server/rules drift for ${c.url}`);
    }

    // 2. Simultaneous WebExtension background.js + Playwright attachStandardStudioContextHooks lifecycle chaos
    const ext = createQrExtensionVm({ apiMode: 'promise' });
    const extUa = (res) => res?.requestHeaders?.find((h) => h.name.toLowerCase() === 'user-agent')?.value ?? null;

    let pwRouteHandler = null;
    const navListeners = [];
    let frameUrl = 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1';
    const fakePage = {
        mainFrame: () => fakeFrame,
        on: (ev, fn) => {
            if (ev === 'framenavigated') navListeners.push(fn);
        }
    };
    const fakeFrame = {
        url: () => frameUrl,
        page: () => fakePage,
        parentFrame: () => null
    };
    const { downgradedPages } = await attachStandardStudioContextHooks(
        {
            pages: () => [fakePage],
            on: () => {},
            addInitScript: async () => {
                throw new Error('attachStandardStudioContextHooks must never inject init scripts');
            },
            route: async (_pat, fn) => {
                pwRouteHandler = fn;
            }
        },
        { profileId: 'chaos-dual-layer', qrHelperEnabled: true }
    );

    // Enter downgraded IAP on tabId=55 / fakePage
    const enterExt = ext.beforeSendHeadersListener({
        url: 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1',
        tabId: 55,
        type: 'main_frame',
        requestHeaders: [{ name: 'User-Agent', value: 'Mozilla/5.0 Desktop' }]
    });
    assert.equal(extUa(enterExt), GOOGLE_VERIF_IPAD_MINI_UA);
    downgradedPages.add(fakePage);

    // Fire subresources /_/bscframe, /generate_204, and bare RPC B4hajb -> tab state MUST survive!
    for (const subUrl of [
        'https://accounts.google.com/_/bscframe',
        'https://accounts.google.com/generate_204'
    ]) {
        assert.equal(qrRules.shouldResetDowngradeState(subUrl), false);
        ext.beforeSendHeadersListener({
            url: subUrl,
            tabId: 55,
            type: 'sub_frame',
            requestHeaders: [{ name: 'User-Agent', value: 'Mozilla/5.0 Desktop' }]
        });
    }

    const bareIapUrl = 'https://accounts.google.com/v3/signin/challenge/iap';
    const extAfterSub = ext.beforeSendHeadersListener({
        url: bareIapUrl,
        tabId: 55,
        type: 'main_frame',
        requestHeaders: [{ name: 'User-Agent', value: 'Mozilla/5.0 Desktop' }]
    });
    let pwOverrides = null;
    await pwRouteHandler({
        request: () => ({
            url: () => bareIapUrl,
            method: () => 'GET',
            resourceType: () => 'document',
            headers: () => ({ 'user-agent': 'Mozilla/5.0 Desktop' }),
            frame: () => fakeFrame,
            isNavigationRequest: () => true
        }),
        continue: async (o = {}) => {
            pwOverrides = o;
        },
        abort: async () => {}
    });
    assert.equal(extUa(extAfterSub), GOOGLE_VERIF_IPAD_MINI_UA);
    assert.equal(pwOverrides?.headers?.['user-agent'], GOOGLE_VERIF_IPAD_MINI_UA);

    // Navigate main_frame to /v3/signin/continue -> BOTH layers immediately clear downgrade state
    frameUrl = 'https://accounts.google.com/v3/signin/continue?TL=done';
    for (const fn of navListeners) fn(fakeFrame);
    ext.beforeSendHeadersListener({
        url: frameUrl,
        tabId: 55,
        type: 'main_frame',
        requestHeaders: [{ name: 'User-Agent', value: 'Mozilla/5.0 Desktop' }]
    });
    assert.equal(downgradedPages.has(fakePage), false);
    assert.equal(
        ext.beforeSendHeadersListener({
            url: bareIapUrl,
            tabId: 55,
            type: 'main_frame',
            requestHeaders: [{ name: 'User-Agent', value: 'Mozilla/5.0 Desktop' }]
        }),
        undefined
    );

    // 3. handleSanitizedTelemetryRoute on browserinfo: aligns UTF-8 geo/locale/ISO3/TZ + spoofs iPad UA + strips sec-ch-ua, while leaving gzipped binary body untouched
    const khGeoLocale = {
        country: 'KH',
        timezone: 'Asia/Phnom_Penh',
        primaryLang: 'km-KH',
        languages: ['km-KH', 'km', 'en-US', 'en']
    };
    const utf8LeakyBody = Buffer.from('f.req=[["zh-CN","CHN","Asia/Shanghai","zh"]]', 'utf8');
    let telemetryOverrides = null;
    await H.handleSanitizedTelemetryRoute(
        {
            continue: async (o = {}) => {
                telemetryOverrides = o;
            }
        },
        {
            method: () => 'POST',
            url: () => 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo?hl=zh-CN&gl=CN&ctz=Asia/Shanghai',
            headers: () => ({
                'user-agent': 'Mozilla/5.0 Desktop',
                'sec-ch-ua': '"Not A(Brand";v="99"',
                'content-type': 'application/x-www-form-urlencoded;charset=UTF-8',
                'content-length': String(utf8LeakyBody.length),
                referer: 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1'
            }),
            postDataBuffer: () => utf8LeakyBody
        },
        { kind: 'browserinfo' },
        {
            profileId: 'chaos-kh-browserinfo',
            geoLocale: khGeoLocale,
            initiatorUrl: 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1',
            allowGoogleUaSpoof: true
        }
    );

    const rewrittenBiUrl = new URL(telemetryOverrides.url);
    assert.equal(rewrittenBiUrl.searchParams.get('hl'), 'km-KH');
    assert.equal(rewrittenBiUrl.searchParams.get('gl'), 'KH');
    assert.equal(rewrittenBiUrl.searchParams.get('ctz'), 'Asia/Phnom_Penh');
    const sanitizedBodyStr = telemetryOverrides.postData.toString('utf8');
    assert.equal(sanitizedBodyStr, 'f.req=[["km-KH","KHM","Asia/Phnom_Penh","km"]]');
    assert.equal(telemetryOverrides.headers['user-agent'], GOOGLE_VERIF_IPAD_MINI_UA);
    assert.equal('sec-ch-ua' in telemetryOverrides.headers, false);
    assert.equal('content-length' in telemetryOverrides.headers, false);

    // Gzipped binary payload (0x1f 0x8b) MUST NOT be corrupted by UTF-8 string replacement
    const gzipPayload = zlib.gzipSync(utf8LeakyBody);
    let gzipOverrides = null;
    await H.handleSanitizedTelemetryRoute(
        {
            continue: async (o = {}) => {
                gzipOverrides = o;
            }
        },
        {
            method: () => 'POST',
            url: () => 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo',
            headers: () => ({
                'user-agent': 'Mozilla/5.0 Desktop',
                'content-encoding': 'gzip',
                'content-type': 'application/x-www-form-urlencoded'
            }),
            postDataBuffer: () => gzipPayload
        },
        { kind: 'browserinfo' },
        { profileId: 'chaos-kh-gzip', geoLocale: khGeoLocale, allowGoogleUaSpoof: false }
    );
    assert.equal(gzipOverrides.postData, undefined, 'gzipped binary stream must never be decoded/mutated as UTF-8');
});

test('Chaos 11 [aef9f5f, 1f3361f]: desktop/src/csv.ts deterministic parsing under UTF-8 BOM, CRLF/CR, nested quotes/newlines, seller bar-lines, and cookie cells', async () => {
    const { csv } = await loadDesktopTsBundle();

    // 1. UTF-8 BOM (unquoted & quoted), CRLF + lone CR + LF, embedded newlines & commas, doubled quotes, Russian/alias headers
    const chaoticCsv =
        '\uFEFF"Profile_Name",прокси,"Tags","Notes","2FA Secret"\r\n' +
        '"Shop ""Alpha"", #1","socks5://u:p@ss:1@198.51.100.10:1080","vip;sea, ph","Line 1\r\nLine 2, ""quoted""","JBSWY3DPEHPK3PXP"\r' +
        '\r\n' + // blank row must be skipped
        'Shop Beta,198.51.100.11:8080:user:p:a:s:s,kh|tier1,"Plain note",\n';

    assert.equal(csv.isBarSeparated(chaoticCsv), false);
    const rows = csv.parseCsv(chaoticCsv);
    assert.equal(rows.length, 3, 'header + 2 non-empty data rows');
    assert.equal(csv.looksLikeHeader(rows[0]), true);
    assert.deepEqual(csv.mapHeader(rows[0]), ['name', 'proxy', 'tags', 'notes', 'totp']);

    assert.equal(rows[1][0], 'Shop "Alpha", #1');
    assert.equal(rows[1][1], 'socks5://u:p@ss:1@198.51.100.10:1080');
    assert.deepEqual(csv.splitMulti(rows[1][2]), ['vip', 'sea', 'ph']);
    assert.equal(rows[1][3], 'Line 1\r\nLine 2, "quoted"');
    assert.equal(rows[1][4], 'JBSWY3DPEHPK3PXP');

    assert.equal(rows[2][0], 'Shop Beta');
    assert.equal(rows[2][1], '198.51.100.11:8080:user:p:a:s:s');
    assert.deepEqual(csv.splitMulti(rows[2][2]), ['kh', 'tier1']);

    // 2. Semicolon & Tab delimiter auto-detection
    const semiRows = csv.parseCsv('имя;прокси;часовой пояс\r\nAcc1;1.2.3.4:8080;Asia/Phnom_Penh');
    assert.deepEqual(csv.mapHeader(semiRows[0]), ['name', 'proxy', 'timezone']);
    assert.equal(semiRows[1][2], 'Asia/Phnom_Penh');

    const tabRows = csv.parseCsv('login\tpass\tbackup_email\nuser1\tpw1\trec@mail.example');
    assert.deepEqual(csv.mapHeader(tabRows[0]), ['login', 'password', 'backup_email']);

    // 3. Seller bar-separated account lines: quotes and heavy semicolons inside cookies MUST NOT trigger semicolon CSV or quote merging
    const sellerLine =
        '1000998877|p"ass;word,1|JBSWY3DPEHPK3PXP|c_user=1000998877; xs=44%3Asecret_val; locale=en_PH; fr=tok=1|EAAB_TOKEN|acct@gmail.com|mailpw|bak@yahoo.com|socks5://u:p@198.51.100.50:1080\r\n';
    assert.equal(csv.isBarSeparated(sellerLine), true);
    const barRows = csv.parseCsv(sellerLine);
    assert.equal(barRows.length, 1);
    assert.equal(barRows[0].length, 9);
    assert.equal(barRows[0][1], 'p"ass;word,1');
    assert.equal(barRows[0][8], 'socks5://u:p@198.51.100.50:1080');

    // 4. Cookie cell parsing: READABLE_COOKIES (httpOnly=false) vs session secrets (httpOnly=true), JSON array/object, invalid cells
    const nowSec = 1_800_000_000;
    const parsedCookies = csv.parseCookieCell(barRows[0][3], 'https://www.facebook.com/login', nowSec);
    assert.equal(Array.isArray(parsedCookies), true);
    assert.equal(parsedCookies.length, 4);
    const cUser = parsedCookies.find((c) => c.name === 'c_user');
    const xsCookie = parsedCookies.find((c) => c.name === 'xs');
    assert.equal(cUser.domain, '.facebook.com');
    assert.equal(cUser.httpOnly, false, 'c_user is readable in page JS');
    assert.equal(xsCookie.httpOnly, true, 'xs must remain HttpOnly');
    assert.equal(xsCookie.value, '44%3Asecret_val');
    assert.equal(cUser.expires, nowSec + 365 * 24 * 3600);

    assert.equal(csv.parseCookieCell('{"cookies":[{"name":"SID","value":"1"}]}', 'accounts.google.com', nowSec)?.length, 1);
    assert.equal(csv.parseCookieCell('not-a-cookie-pair', 'https://facebook.com', nowSec), null);
    assert.equal(csv.emailSite('User@Gmail.COM '), 'https://gmail.com');
});

test('Chaos 12 [aef9f5f, 1f3361f]: bulk proxy parsing, special credentials, deduplication vs distinct ports, proxyUrl/WireGuard, and ProxyManager inventory guard', async (t) => {
    const { proxyUrl: proxyUrlMod } = await loadDesktopTsBundle();

    // 1. proxy-protocol.js edge cases
    assert.equal(formatProxyHost('2001:db8::1'), '[2001:db8::1]');
    assert.equal(formatProxyHost('evil host/path'), null);
    assert.equal(parseProxyPort('65535'), '65535');
    assert.equal(parseProxyPort('0'), null);
    assert.equal(parseProxyPort('65536'), null);

    const colonPassCompact = parseProxyAddress('198.51.100.12:1080:alice:pa:ss:wo:rd');
    assert.equal(colonPassCompact.ip, '198.51.100.12');
    assert.equal(colonPassCompact.port, '1080');
    assert.equal(colonPassCompact.username, 'alice');
    assert.equal(colonPassCompact.password, 'pa:ss:wo:rd');

    const ipv6Compact = parseProxyAddress('[2001:db8::42]:1080:bob:sec:ret');
    assert.equal(ipv6Compact.ip, '[2001:db8::42]');
    assert.equal(ipv6Compact.port, '1080');
    assert.equal(ipv6Compact.password, 'sec:ret');

    const pctUrl = parseProxyAddress('socks5://user%40name:p%40ss%231%3F2@proxy.example.com:1080');
    assert.equal(pctUrl.type, 'socks5');
    assert.equal(pctUrl.username, 'user@name');
    assert.equal(pctUrl.password, 'p@ss#1?2');

    // Competing authority / path injection rejected
    assert.equal(parseProxyAddress('http://1.2.3.4:8080@5.6.7.8:9090/evil'), null);
    assert.throws(
        () => requireProxyProtocol({ type: 'http', protocol: 'socks5' }, ['http', 'socks5'], 'Camoufox'),
        /Conflicting proxy protocols/
    );
    assert.throws(
        () => requireProxyProtocol({ type: 'https' }, ['http', 'socks5'], 'TestProvider'),
        /TestProvider does not support HTTPS proxies/
    );

    // 2. desktop/src/proxyUrl.ts formatting & WireGuard base64url endpoint extraction
    const builtIpv6Url = proxyUrlMod.proxyUrl('socks5', '2001:db8::9', 1080, 'u;sess=1', 'p@ss#1');
    assert.equal(builtIpv6Url, 'socks5://u%3Bsess%3D1:p%40ss%231@[2001:db8::9]:1080');
    const wgConf = '[Interface]\nPrivateKey = abc=\n[Peer]\nEndpoint = [2606:4700::1]:51820\n';
    assert.deepEqual(proxyUrlMod.wgEndpoint(wgConf), { host: '2606:4700::1', port: 51820 });
    assert.match(proxyUrlMod.proxyUrl('wireguard', '198.51.100.1', 51820, null, wgConf), /^wireguard:\/\/wg:[A-Za-z0-9_-]+@198\.51\.100\.1:51820$/);

    // 3. server.mjs parseSingleProxyLine & import_proxies bulk paste chaos (special passwords, duplicate ports vs distinct ports, comments)
    const bulkPaste = [
        '# leading hash comment',
        '// leading slash comment',
        '   ',
        'socks5h://user1:p@ss#word?x=1%25@198.51.100.70:1080',
        'socks5://user1:p@ss#word?x=1%25@198.51.100.70:1080', // exact duplicate endpoint + normalized kind + creds -> reused!
        'socks5://user1:p@ss#word?x=1%25@198.51.100.70:1081', // distinct port -> distinct record!
        'socks5://user2:otherpass@198.51.100.70:1080',        // same port, distinct creds -> distinct record!
        'http://198.51.100.71:8080@revUser:revPass',          // reversed host:port@user:pass
        'u_front:p_front:198.51.100.72:3128',                 // user:pass:host:port
        '198.51.100.73,8888,csvUser,csvPass',                 // CSV proxy line
        'NOT_A_VALID_PROXY_LINE_AT_ALL'
    ].join('\r\n');

    const impRes = await H.handleRpc('import_proxies', { text: bulkPaste, namePrefix: 'ChaosBatch' });
    assert.equal(impRes.rejected.length, 1);
    assert.equal(impRes.rejected[0].line, 11);
    assert.equal(impRes.saved.length, 7);
    assert.equal(impRes.saved[0].id, impRes.saved[1].id, 'socks5h and socks5 with identical endpoint+creds must deduplicate');
    assert.notEqual(impRes.saved[0].id, impRes.saved[2].id, 'distinct port on same host must create distinct proxy');
    assert.notEqual(impRes.saved[0].id, impRes.saved[3].id, 'distinct credentials on same host:port must create distinct proxy');

    const allProxies = await H.handleRpc('proxies', {});
    const p0 = allProxies.find((x) => x.id === impRes.saved[0].id);
    assert.equal(p0.kind, 'socks5');
    assert.equal(p0.password, 'p@ss#word?x=1%');

    // 4. ProxyManager (proxy-manager.js) private inventory file loading, rotation exhaustion reset, and malformed fail-closed
    ensurePrivateDirectory(path.join(SUITE_STATE_DIR, 'config'), { requireOwner: true });
    const suiteProxiesFile = path.join(SUITE_STATE_DIR, 'config', 'proxies.txt');
    const prevProxiesTxt = fs.existsSync(suiteProxiesFile) ? fs.readFileSync(suiteProxiesFile, 'utf8') : null;
    t.after(() => {
        if (prevProxiesTxt !== null) writePrivateFile(suiteProxiesFile, prevProxiesTxt);
        else fs.rmSync(suiteProxiesFile, { force: true });
    });

    const ProxyManagerClass = proxyManager.constructor;
    const pm = new ProxyManagerClass();
    writePrivateFile(
        suiteProxiesFile,
        '# comment\r\n198.51.100.1:8080:u1:p:1\r\n[2001:db8::8]:1080:u2:p2\r\nsocks5://u3:p3%40x@198.51.100.3:1080\r\n'
    );
    pm.loadProxies();
    assert.equal(pm.proxies.length, 3);
    assert.deepEqual(pm.getCamoufoxFormat(pm.proxies[1]), {
        server: 'http://[2001:db8::8]:1080',
        username: 'u2',
        password: 'p2'
    });
    const drawn = [pm.getNextProxy(), pm.getNextProxy(), pm.getNextProxy()];
    assert.equal(new Set(drawn.map((x) => x.raw)).size, 3);
    assert.equal(pm.getAvailableCount(), 0);
    const wrappedAround = pm.getNextProxy();
    assert.equal(wrappedAround.raw, pm.proxies[0].raw, 'exhausted pool must deterministically reset and return first proxy');

    // Malformed line in config/proxies.txt must throw PROXY_CONFIGURATION_ERROR (never silently skip)
    writePrivateFile(suiteProxiesFile, '198.51.100.1:8080\nbroken_garbage_line\n');
    assert.throws(() => pm.loadProxies(), { code: 'PROXY_CONFIGURATION_ERROR' });
});

test('Chaos 13 [1f3361f, aef9f5f, cb93f19]: stale proxy check clearing, consistency.ts legacy timezone aliases & SEA assessment, and UI prefs hydration conflict determinism', async (t) => {
    const { consistency, theme, when, sort } = await loadDesktopTsBundle();

    // 1. Stale proxy check & reputation clearing on credential/port mutation + rotate_proxy
    const createdPx = await H.handleRpc('save_proxy', {
        proxy: {
            name: 'StaleCheckTarget',
            kind: 'socks5',
            host: '198.51.100.120',
            port: 1080,
            username: 'sess-vn',
            password: 'pw1',
            last_ip: '203.0.113.120',
            last_country: 'VN',
            last_timezone: 'Asia/Ho_Chi_Minh',
            last_lat: 10.8231,
            last_lon: 106.6297,
            last_reputation: { score: 12, risk: 'low' }
        }
    });

    // Mutate port only while passing stale last_* (as UI spread `{ ...editing, port: 1081 }` does) -> must clear ALL stale geo & reputation fields!
    await H.handleRpc('save_proxy', {
        proxy: {
            id: createdPx.id,
            name: 'StaleCheckTargetPortChanged',
            kind: 'socks5',
            host: '198.51.100.120',
            port: 1081,
            username: 'sess-vn',
            password: 'pw1',
            last_ip: '203.0.113.120',
            last_country: 'VN',
            last_timezone: 'Asia/Ho_Chi_Minh',
            last_lat: 10.8231,
            last_lon: 106.6297,
            last_reputation: { score: 12, risk: 'low' }
        }
    });
    const afterPortChange = (await H.handleRpc('proxies', {})).find((p) => p.id === createdPx.id);
    assert.equal(afterPortChange.last_ip, null);
    assert.equal(afterPortChange.last_country, null);
    assert.equal(afterPortChange.last_timezone, null);
    assert.equal(afterPortChange.last_lat, null);
    assert.equal(afterPortChange.last_lon, null);
    assert.equal(afterPortChange.last_reputation, null);

    // 2. consistency.ts canonicalizeTimezone & assess() across legacy IANA aliases and SEA countries
    assert.equal(consistency.canonicalizeTimezone('Asia/Saigon'), 'Asia/Ho_Chi_Minh');
    assert.equal(consistency.canonicalizeTimezone('Asia/Calcutta'), 'Asia/Kolkata');
    assert.equal(consistency.canonicalizeTimezone('Europe/Kiev'), 'Europe/Kyiv');
    assert.equal(consistency.canonicalizeTimezone('Asia/Rangoon'), 'Asia/Yangon');

    const validPersonas = new Set(['win-preset-1']);
    // Asia/Saigon profile on VN Asia/Ho_Chi_Minh exit must NOT raise tzMismatch!
    const vnCoherentVerdict = consistency.assess(
        {
            id: 'p-vn',
            name: 'VN Shop',
            persona_id: 'win-preset-1',
            timezone: 'Asia/Saigon',
            languages: ['vi-VN', 'en-US'],
            proxy: { id: 'px1', last_country: 'VN', last_timezone: 'Asia/Ho_Chi_Minh' }
        },
        validPersonas
    );
    assert.equal(vnCoherentVerdict.level, 'ok');
    assert.equal(Boolean(vnCoherentVerdict.geoMismatch), false);

    // PH en-PH / fil-PH on PH Asia/Manila exit -> coherent 'ok'
    const phCoherentVerdict = consistency.assess(
        {
            id: 'p-ph',
            name: 'PH Shop',
            persona_id: 'win-preset-1',
            timezone: 'Asia/Manila',
            languages: ['en-PH', 'fil-PH', 'en-US'],
            proxy: { id: 'px2', last_country: 'PH', last_timezone: 'Asia/Manila' }
        },
        validPersonas
    );
    assert.equal(phCoherentVerdict.level, 'ok');

    // Contradictory pinned Europe/Moscow timezone on KH Asia/Phnom_Penh exit -> flagged!
    const khMismatchVerdict = consistency.assess(
        {
            id: 'p-kh-bad',
            name: 'KH Bad TZ',
            persona_id: 'win-preset-1',
            timezone: 'Europe/Moscow',
            languages: ['ru-RU'],
            proxy: { id: 'px3', last_country: 'KH', last_timezone: 'Asia/Phnom_Penh' }
        },
        validPersonas
    );
    assert.notEqual(khMismatchVerdict.level, 'ok');
    assert.ok(khMismatchVerdict.notes.some((n) => n.key === 'cons.tzMismatch' || n.key === 'cons.langCountry'));

    // Unknown persona -> hardBlock 'block'
    const unknownPersonaVerdict = consistency.assess(
        {
            id: 'p-missing-persona',
            name: 'Retired',
            persona_id: 'deleted-persona-xyz',
            timezone: null,
            languages: null,
            proxy: null,
            allow_no_proxy: true
        },
        validPersonas
    );
    assert.equal(unknownPersonaVerdict.level, 'block');
    assert.equal(unknownPersonaVerdict.hardBlock, true);

    // 3. UI preferences hydration & conflict resolution (server RPC allowlist + client localStorage hydrators)
    const fakeStorageMap = new Map();
    const prevLocalStorage = globalThis.localStorage;
    globalThis.localStorage = {
        getItem: (k) => (fakeStorageMap.has(k) ? fakeStorageMap.get(k) : null),
        setItem: (k, v) => fakeStorageMap.set(String(k), String(v)),
        removeItem: (k) => fakeStorageMap.delete(k)
    };
    t.after(() => {
        if (prevLocalStorage === undefined) delete globalThis.localStorage;
        else globalThis.localStorage = prevLocalStorage;
    });

    // Seed conflicting stale localStorage values from an old ephemeral port session
    fakeStorageMap.set('fury.theme', 'light');
    fakeStorageMap.set('fury.when', 'date');
    fakeStorageMap.set('fury.profiles.sort', JSON.stringify({ key: 'name', dir: 'desc' }));

    // Server receives overlapping patches + prototype pollution attempts + null deletion
    const rawPatch = JSON.parse(
        '{"language":"zh","theme":"dark","when":"ago","sort":"{\\"fury.profiles.sort\\":{\\"key\\":\\"last_opened\\",\\"dir\\":\\"asc\\"}}","update_auto":"on","__proto__":{"polluted":true},"constructor":"bad","rogue_key":"drop"}'
    );
    const savedPrefs1 = await H.handleRpc('set_ui_prefs', { patch: rawPatch });
    assert.equal(({}).polluted, undefined, 'set_ui_prefs must never pollute Object.prototype');
    assert.equal('rogue_key' in savedPrefs1, false);
    assert.equal('constructor' in savedPrefs1 && savedPrefs1.constructor === 'bad', false);
    assert.equal(savedPrefs1.theme, 'dark');
    assert.equal(savedPrefs1.when, 'ago');

    // Partial conflicting patch updates 'theme' and deletes 'update_auto' while preserving 'language', 'when', 'sort'
    await H.handleRpc('set_ui_prefs', { patch: { theme: 'system', update_auto: null } });
    const hydratedFromServer = await H.handleRpc('get_ui_prefs', {});
    assert.equal(hydratedFromServer.theme, 'system');
    assert.equal(hydratedFromServer.language, 'zh');
    assert.equal(hydratedFromServer.when, 'ago');
    assert.equal('update_auto' in hydratedFromServer, false);

    // Apply client hydrators with server state + adversarial invalid tokens
    theme.hydrateTheme(hydratedFromServer.theme);
    theme.hydrateTheme('neon-invalid-theme'); // invalid theme must be ignored, keeping 'system'
    assert.equal(fakeStorageMap.get('fury.theme'), 'system');

    when.hydrateWhenStyle(hydratedFromServer.when);
    when.hydrateWhenStyle('invalid-when'); // invalid style ignored, keeping 'ago'
    assert.equal(fakeStorageMap.get('fury.when'), 'ago');
    // Clock skew defense in ago(): future timestamp never renders "in X minutes"
    const futureIso = new Date(Date.now() + 5 * 60_000).toISOString();
    const agoText = when.ago(futureIso, 'en', Date.now());
    assert.equal(/in\s+\d+/i.test(agoText), false, `clock-ahead timestamp must clamp to now, got "${agoText}"`);

    sort.hydrateSortPrefs(hydratedFromServer.sort);
    sort.hydrateSortPrefs('{malformed-json-sort'); // corrupt JSON must not clobber hydrated sort state
    assert.deepEqual(JSON.parse(fakeStorageMap.get('fury.profiles.sort')), { key: 'last_opened', dir: 'asc' });

    // Verify disk persistence of final resolved UI prefs
    H.flushPendingStateSync();
    const persistedDiskState = JSON.parse(fs.readFileSync(path.join(SUITE_STATE_DIR, 'desktop-state.json'), 'utf8'));
    assert.equal(persistedDiskState.uiPrefs.theme, 'system');
    assert.equal(persistedDiskState.uiPrefs.language, 'zh');
    assert.equal('update_auto' in persistedDiskState.uiPrefs, false);

    // 4. [P2-1] save_proxy with a fresh last_ip (ipChanged=true) without passing last_country/last_timezone
    // must clear stale last_country & last_timezone alongside last_lat/last_lon/last_reputation!
    const pxGeoSeed = await H.handleRpc('save_proxy', {
        proxy: {
            name: 'Geo IP Drift Proxy',
            kind: 'socks5',
            host: '198.51.100.210',
            port: 1080,
            last_ip: '203.0.113.10',
            last_country: 'DE',
            last_timezone: 'Europe/Berlin',
            last_lat: 52.52,
            last_lon: 13.405,
            last_reputation: { score: 95, risk: 'low' }
        }
    });
    await H.handleRpc('save_proxy', {
        proxy: {
            id: pxGeoSeed.id,
            name: 'Geo IP Drift Proxy',
            kind: 'socks5',
            host: '198.51.100.210',
            port: 1080,
            last_ip: '198.51.100.99'
        }
    });
    const afterFreshIpOnly = (await H.handleRpc('proxies', {})).find((p) => p.id === pxGeoSeed.id);
    assert.equal(afterFreshIpOnly.last_ip, '198.51.100.99');
    assert.equal(afterFreshIpOnly.last_country, null, 'Stale last_country from old exit IP must be cleared when new last_ip omits country');
    assert.equal(afterFreshIpOnly.last_timezone, null, 'Stale last_timezone from old exit IP must be cleared when new last_ip omits timezone');
    assert.equal(afterFreshIpOnly.last_lat, null);
    assert.equal(afterFreshIpOnly.last_lon, null);
    assert.equal(afterFreshIpOnly.last_reputation, null);

    // 5. [P0-6b] parseDeviceSmsChallenge across sms:// double-slash, iOS &body=/;body=/?&body=, sms://open?addresses=, and raw % URIError resilience
    const { parseDeviceSmsChallenge } = await import('../fingerprint/desktop/server.mjs');
    assert.deepEqual(
        parseDeviceSmsChallenge({ links: ['sms://+16502530000?body=G-123456'] }),
        { number: '+16502530000', message: 'G-123456', source: 'sms-link' }
    );
    assert.deepEqual(
        parseDeviceSmsChallenge({ links: ['sms:+16502530000&body=G-654321'] }),
        { number: '+16502530000', message: 'G-654321', source: 'sms-link' }
    );
    assert.deepEqual(
        parseDeviceSmsChallenge({ links: ['sms:+16502530000;body=G-111222'] }),
        { number: '+16502530000', message: 'G-111222', source: 'sms-link' }
    );
    assert.deepEqual(
        parseDeviceSmsChallenge({ links: ['sms:+16502530000?&body=G-333444'] }),
        { number: '+16502530000', message: 'G-333444', source: 'sms-link' }
    );
    assert.deepEqual(
        parseDeviceSmsChallenge({ links: ['sms://open?addresses=%2B16502530000&body=G-777888'] }),
        { number: '+16502530000', message: 'G-777888', source: 'sms-link' }
    );
    const malformedPctSms = parseDeviceSmsChallenge({ links: ['sms:+16502530000?body=Code%20G-999000%20(100%)'] });
    assert.equal(malformedPctSms.number, '+16502530000');
    assert.equal(malformedPctSms.message, 'Code G-999000 (100%)');
    assert.equal(malformedPctSms.source, 'sms-link');
});
