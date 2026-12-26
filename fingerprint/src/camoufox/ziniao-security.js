/**
 * Ziniao SuperBrowser V6 Absorbed Security, Per-Domain Canvas/WebGL Consistency Ledger,
 * Local Port-Scan Protection, Internal Scheme Guard & Deterministic Geo-Jitter Engine
 *
 * Absorbs and upgrades the core architectural strengths discovered by reverse-engineering
 * Ziniao Browser V6 (`entries/main.index.js`, `workbench/main2.js`, `envkit/env-kit`,
 * `envkit/ziniao-gateway`, and the `ziniaobrowser` Chromium 137 C++ kernel):
 *
 *   1. URL-Level Localhost / Private-LAN Port-Scan Guard:
 *      Classifies the host in an intercepted request URL. Connection-level isolation requires an
 *      egress policy that checks the actual destination before connecting, including at the proxy.
 *   2. Per-Domain Canvas & WebGL Consistency Ledger with 64-Bit Hamming Distance (`hanming_distance` +
 *      `AddCanvasFingerprint`/`AddWebGlFingerprint` + `canvas_fingerprint_skip_hosts` + `is_skip_cpu_canvas_mask`):
 *      Persists per-profile, per-domain 64-bit Canvas/WebGL hashes, computes bitwise Hamming distance
 *      and similarity %, detects cross-session fingerprint drift, and skips pixel noise on Canvas productivity apps.
 *   3. Internal Browser Scheme & Extension Probing Guard (`defaultSpecialList` / `debugSpecialList`):
 *      Blocks web pages from probing `about:config`, `about:debugging`, `about:support`, `about:telemetry`,
 *      `chrome://`, `moz-extension://`, `resource://`, etc.
 *   4. OS & Hardware Release Generation vs Browser Version Floor Guard (`checkDarwinSystemAndKernelVersionMatch`):
 *      Prevents pairing 2024–2025 OS/SoC hardware (macOS 15/26, Win11 24H2, M3/M4/M5, Lunar Lake) with
 *      anachronistic older browser engine versions.
 *   5. Deterministic Metropolitan Geolocation Micro-Jitter Resolver (`followIP` / `base_on_ip` upgraded):
 *      Maps 40+ countries to real metropolitan coordinates with deterministic `MD5(profileId)` street-level
 *      jitter (±0.015° lat/lng, 18..65m accuracy), eliminating Ziniao's hardcoded Ningxia fallback bug.
 */

import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { readPrivateFile, writePrivateFile } from '../utils/private-storage.js';
import { assertManagedProxyBinding, resolveNetworkPolicyMode } from './network-policy.js';
import { acquireDirectoryLease, releaseProfileLease } from './profile-storage.js';
import { redactDiagnosticText, redactUrlSecrets } from './traffic-redaction.js';

/**
 * 1. Sensitive Local Ports Probed by E-Commerce & Anti-Bot Scripts
 *    (Amazon, eBay, Shopee, TikTok Shop, ThreatMetrix / LexisNexis, Arkose)
 */
export const SENSITIVE_LOCAL_PORT_CATALOG = Object.freeze({
    22: Object.freeze({ port: 22, service: 'SSH Server', category: 'remote-admin', severity: 'high' }),
    1080: Object.freeze({ port: 1080, service: 'SOCKS5 Proxy', category: 'local-proxy', severity: 'critical' }),
    10808: Object.freeze({ port: 10808, service: 'v2rayN SOCKS5 Proxy', category: 'local-proxy', severity: 'critical' }),
    10809: Object.freeze({ port: 10809, service: 'v2rayN HTTP Proxy', category: 'local-proxy', severity: 'critical' }),
    2828: Object.freeze({ port: 2828, service: 'Firefox Marionette Automation', category: 'automation-debugger', severity: 'critical' }),
    3128: Object.freeze({ port: 3128, service: 'Squid / HTTP Proxy', category: 'local-proxy', severity: 'high' }),
    3389: Object.freeze({ port: 3389, service: 'Windows Remote Desktop (RDP)', category: 'remote-desktop', severity: 'critical' }),
    4444: Object.freeze({ port: 4444, service: 'Selenium / WebDriver Server', category: 'automation-debugger', severity: 'critical' }),
    4723: Object.freeze({ port: 4723, service: 'Appium Automation Server', category: 'automation-debugger', severity: 'critical' }),
    5037: Object.freeze({ port: 5037, service: 'Android ADB Daemon', category: 'device-bridge', severity: 'critical' }),
    5900: Object.freeze({ port: 5900, service: 'VNC Remote Desktop (Display :0)', category: 'remote-desktop', severity: 'critical' }),
    5901: Object.freeze({ port: 5901, service: 'VNC Remote Desktop (Display :1)', category: 'remote-desktop', severity: 'critical' }),
    5938: Object.freeze({ port: 5938, service: 'TeamViewer Remote Control', category: 'remote-desktop', severity: 'critical' }),
    6379: Object.freeze({ port: 6379, service: 'Redis Local Instance', category: 'dev-service', severity: 'medium' }),
    7070: Object.freeze({ port: 7070, service: 'AnyDesk Remote Control', category: 'remote-desktop', severity: 'critical' }),
    7890: Object.freeze({ port: 7890, service: 'Clash Mixed Proxy', category: 'local-proxy', severity: 'critical' }),
    7891: Object.freeze({ port: 7891, service: 'Clash SOCKS Proxy', category: 'local-proxy', severity: 'critical' }),
    8080: Object.freeze({ port: 8080, service: 'Local HTTP Proxy / Mitmproxy', category: 'local-proxy', severity: 'high' }),
    8118: Object.freeze({ port: 8118, service: 'Privoxy HTTP Proxy', category: 'local-proxy', severity: 'high' }),
    8888: Object.freeze({ port: 8888, service: 'Charles / Fiddler HTTP Proxy', category: 'local-proxy', severity: 'critical' }),
    9050: Object.freeze({ port: 9050, service: 'Tor SOCKS5 Proxy', category: 'local-proxy', severity: 'critical' }),
    9150: Object.freeze({ port: 9150, service: 'Tor Browser SOCKS5', category: 'local-proxy', severity: 'critical' }),
    9222: Object.freeze({ port: 9222, service: 'Chrome DevTools Protocol (CDP)', category: 'automation-debugger', severity: 'critical' }),
    9229: Object.freeze({ port: 9229, service: 'Node.js V8 Inspector', category: 'automation-debugger', severity: 'critical' }),
    9515: Object.freeze({ port: 9515, service: 'ChromeDriver Server', category: 'automation-debugger', severity: 'critical' })
});

/**
 * Determine whether a hostname or IP address targets loopback (`localhost`, `127.0.0.0/8`, `[::1]`, `0.0.0.0`)
 * or private RFC1918 / link-local LAN ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`).
 *
 * @param {string} rawHost
 * @returns {{ isLocalOrPrivate: boolean, scope: 'loopback' | 'private-lan' | 'link-local' | 'public' }}
 */
export function isLocalOrPrivateTarget(rawHost) {
    if (!rawHost || typeof rawHost !== 'string') {
        return { isLocalOrPrivate: false, scope: 'public' };
    }
    let host = rawHost
        .replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '')
        .replace(/[\t\r\n]/g, '')
        .toLowerCase();

    if (!host) {
        return { isLocalOrPrivate: false, scope: 'public' };
    }

    // Unwrap nested wrapper schemes and WebRTC stun:/stuns:/turn:/turns: URIs
    while (
        /^(?:blob|view-source|filesystem):/i.test(host) ||
        (/^jar:/i.test(host) && !/^jar:file:/i.test(host))
    ) {
        host = host.replace(/^(?:blob|view-source|filesystem|jar):/i, '').trim();
    }
    if (/^(?:stuns?|turns?):/i.test(host)) {
        host = `http://${host.replace(/^(?:stuns?|turns?):(?:\/\/)?/i, '')}`;
    }

    // Strip RFC 6874 IPv6 zone identifiers inside bracketed literals BEFORE WHATWG URL parsing
    // (Node's WHATWG URL throws TypeError on `[::1%25lo0]` / `[fe80::1%en0]`, which would fail open).
    host = host.replace(/(\[[0-9a-f:.]+)%(?:25)?[^\]/?#]+(\])/gi, '$1$2');

    // If a full URL, protocol-relative URL, userinfo@host, [ipv6]:port, or host:port was passed directly, extract the hostname
    if (host.includes('://') || host.startsWith('//')) {
        try {
            host = new URL(host.startsWith('//') ? `http:${host}` : host).hostname.toLowerCase();
        } catch {
            // Fall through to manual stripping (strip scheme first so `[::1]` / userinfo@host are extracted)
            host = host.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/^\/\//, '');
            host = host.split(/[/?#]/)[0];
            if (host.includes('@')) {
                host = host.slice(host.lastIndexOf('@') + 1);
            }
            if (host.startsWith('[') && host.includes(']')) {
                host = host.slice(1, host.indexOf(']'));
            } else if (host.indexOf(':') !== -1 && host.indexOf(':') === host.lastIndexOf(':')) {
                host = host.slice(0, host.indexOf(':'));
            }
        }
    } else {
        host = host.split(/[/?#]/)[0];
        if (host.includes('@')) {
            host = host.slice(host.lastIndexOf('@') + 1);
        }
        if (host.startsWith('[') && host.includes(']')) {
            host = host.slice(1, host.indexOf(']'));
        } else if (host.indexOf(':') !== -1 && host.indexOf(':') === host.lastIndexOf(':')) {
            host = host.slice(0, host.indexOf(':'));
        }
    }

    host = host
        .replace(/^\[|\]$/g, '')
        .replace(/%.*$/, '')
        .replace(/\.+$/, '');

    if (!host) {
        return { isLocalOrPrivate: false, scope: 'public' };
    }

    // Strip RFC 6874 IPv6 zone identifiers (e.g. ::1%25lo0 or fe80::1%en0) before WHATWG normalization
    if (host.includes(':') && host.includes('%')) {
        host = host.replace(/%(?:25)?[^/?#\]]+$/i, '');
    }

    // Normalize 1-to-4 segment hex / octal / integer IPv4 literals (e.g. "2130706433", "0x7f000001", "0177.0.0.1", "0x7f.1", "012.0.0.1")
    if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(host)) {
        try {
            host = new URL(`http://${host}`).hostname.toLowerCase().replace(/\.+$/, '');
        } catch {
            // Keep original host
        }
    } else if (host.includes(':')) {
        // Canonicalize compressed/expanded IPv6 literals via WHATWG URL parser (e.g. "0::1" -> "::1", "::0001" -> "::1", "::127.0.0.1" -> "::7f00:1")
        try {
            host = new URL(`http://[${host}]`).hostname.toLowerCase().replace(/^\[|\]$/g, '');
        } catch {
            // Keep original host
        }
    }

    // Check pure IPv6 loopback (::1), unspecified (::), and RFC 6666 discard prefix (100::/64)
    if (
        host === '::1' ||
        host === '::' ||
        /^(?:0+:){7}0*1$/.test(host) ||
        /^(?:0+:){7}0+$/.test(host)
    ) {
        return { isLocalOrPrivate: true, scope: 'loopback' };
    }
    if (/^100:(?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,3})?|(?:0+:){3}[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){3})$/i.test(host)) {
        return { isLocalOrPrivate: true, scope: 'private-lan' };
    }

    // Unwrap IPv4-mapped (::ffff:w.x.y.z), SIIT (::ffff:0:w.x.y.z), IPv4-compatible (::w.x.y.z),
    // RFC 6052 NAT64 (64:ff9b::/96), and RFC 8215 Local-Use NAT64 (64:ff9b:1::/48) IPv6 addresses:
    // 1. Dotted-quad form: "::ffff:127.0.0.1", "::127.0.0.1", "64:ff9b::127.0.0.1", "64:ff9b:1::127.0.0.1"
    const mappedDottedMatch = host.match(
        /^(?:64:ff9b:(?:1:(?:(?:0+:){0,2}0*:|:)|(?:0+:){0,3}0*:|:)|(?:(?:0+:){0,5}0*:|::)(?:ffff:(?:0+:)?|0+:)?)+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i
    );
    if (mappedDottedMatch) {
        host = mappedDottedMatch[1];
    } else {
        // 2. WHATWG URL canonical hex-pair form: "::ffff:7f00:1", "::7f00:1", "64:ff9b::7f00:1", "64:ff9b:1::7f00:1"
        const mappedHexMatch = host.match(
            /^(?:64:ff9b:(?:1:(?:(?:0+:){0,2}0*:|:)|(?:0+:){0,3}0*:|:)|(?:(?:0+:){0,5}0*:|::)(?:ffff:(?:0+:)?|0+:)?)+([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i
        );
        if (mappedHexMatch) {
            const hi = parseInt(mappedHexMatch[1], 16);
            const lo = parseInt(mappedHexMatch[2], 16);
            host = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        } else {
            // 3. 6to4 IPv6 addresses (2002:WWXX:YYZZ::) embedding an IPv4 address
            const sixToFourMatch = host.match(/^2002:([0-9a-f]{1,4}):([0-9a-f]{1,4}):/i);
            if (sixToFourMatch) {
                const hi = parseInt(sixToFourMatch[1], 16);
                const lo = parseInt(sixToFourMatch[2], 16);
                host = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
            }
        }
    }

    // Hostname / mDNS / local / DNS-rebinding domain checks
    if (
        host === 'localhost' ||
        host.endsWith('.localhost') ||
        host === 'ip6-localhost' ||
        host.endsWith('.ip6-localhost') ||
        host === 'ip6-loopback' ||
        host.endsWith('.ip6-loopback') ||
        host === 'localdomain' ||
        host.endsWith('.localdomain') ||
        host === 'localtest.me' ||
        host.endsWith('.localtest.me') ||
        host === 'lvh.me' ||
        host.endsWith('.lvh.me') ||
        host === 'vcap.me' ||
        host.endsWith('.vcap.me')
    ) {
        return { isLocalOrPrivate: true, scope: 'loopback' };
    }
    if (
        host === 'local' ||
        host === 'lan' ||
        host === 'internal' ||
        host === 'intranet' ||
        host === 'home.arpa' ||
        host.endsWith('.local') ||
        host.endsWith('.lan') ||
        host.endsWith('.internal') ||
        host.endsWith('.home.arpa') ||
        host.endsWith('.intranet') ||
        host.endsWith('.svc') ||
        host.endsWith('.nip.io') ||
        host.endsWith('.sslip.io') ||
        host.endsWith('.xip.io')
    ) {
        return { isLocalOrPrivate: true, scope: 'private-lan' };
    }

    // IPv6 link-local (fe80::/10), ULA (fc00::/7), and multicast (ff00::/8)
    if (/^fe[89ab][0-9a-f]:/i.test(host)) {
        return { isLocalOrPrivate: true, scope: 'link-local' };
    }
    if (/^(?:fc|fd)[0-9a-f]{2}:/i.test(host)) {
        return { isLocalOrPrivate: true, scope: 'private-lan' };
    }
    if (/^ff[0-9a-f]{2}:/i.test(host)) {
        return { isLocalOrPrivate: true, scope: 'multicast' };
    }

    // Strict IPv4 octet check (0..255)
    const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4Match) {
        const a = Number(ipv4Match[1]);
        const b = Number(ipv4Match[2]);
        const c = Number(ipv4Match[3]);
        const d = Number(ipv4Match[4]);
        if (a <= 255 && b <= 255 && c <= 255 && d <= 255) {
            if (a === 127 || a === 0) {
                return { isLocalOrPrivate: true, scope: 'loopback' };
            }
            if (a === 169 && b === 254) {
                return { isLocalOrPrivate: true, scope: 'link-local' };
            }
            if (a >= 224 && a <= 239) {
                return { isLocalOrPrivate: true, scope: 'multicast' };
            }
            if (a >= 240) {
                return { isLocalOrPrivate: true, scope: 'reserved' };
            }
            if (
                a === 10 ||
                (a === 192 && b === 168) ||
                (a === 172 && b >= 16 && b <= 31) ||
                (a === 100 && b >= 64 && b <= 127) ||
                (a === 198 && (b === 18 || b === 19)) ||
                (a === 192 && b === 0 && c === 0)
            ) {
                return { isLocalOrPrivate: true, scope: 'private-lan' };
            }
        }
    }

    return { isLocalOrPrivate: false, scope: 'public' };
}

/**
 * Classify the risk of a scanned local/private TCP port.
 *
 * @param {number} port
 * @returns {{ port: number, service: string, category: string, severity: string }}
 */
export function classifyScannedPortRisk(port) {
    const numPort = Number(port);
    if (SENSITIVE_LOCAL_PORT_CATALOG[numPort]) {
        return SENSITIVE_LOCAL_PORT_CATALOG[numPort];
    }
    if (numPort >= 5900 && numPort <= 5910) {
        return {
            port: numPort,
            service: `VNC Remote Desktop (Display :${numPort - 5900})`,
            category: 'remote-desktop',
            severity: 'critical'
        };
    }
    return {
        port: numPort,
        service: `Local TCP Port ${numPort}`,
        category: 'local-port-probe',
        severity: 'high'
    };
}

/**
 * Evaluate the requested URL host for the localhost / private-LAN port guard.
 * This classification uses the URL alone. It has no resolved destination or proxy peer.
 *
 * @param {string} targetUrl
 * @param {{
 *   initiatorUrl?: string | null,
 *   enabled?: boolean,
 *   allowedPorts?: number[],
 *   allowSameOriginLocalDev?: boolean
 * }} [options]
 * @returns {{
 *   shouldBlock: boolean,
 *   isPortScanProbe: boolean,
 *   host: string | null,
 *   port: number | null,
 *   scope: string,
 *   service: string | null,
 *   category: string | null,
 *   severity: string | null,
 *   reason: string | null
 * }}
 */
export function evaluatePortScanRequest(targetUrl, options = {}) {
    const enabled = options.enabled !== undefined ? Boolean(options.enabled) : true;
    const allowedPorts = new Set((options.allowedPorts || []).map(Number));
    const allowSameOriginLocalDev =
        options.allowSameOriginLocalDev !== undefined ? Boolean(options.allowSameOriginLocalDev) : false;

    let normalizedTarget =
        typeof targetUrl === 'string'
            ? targetUrl.replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '').replace(/[\t\r\n]/g, '')
            : '';
    while (
        /^(?:blob|view-source|filesystem):/i.test(normalizedTarget) ||
        (/^jar:/i.test(normalizedTarget) && !/^jar:file:/i.test(normalizedTarget))
    ) {
        normalizedTarget = normalizedTarget
            .replace(/^(?:blob|view-source|filesystem|jar):/i, '')
            .replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '');
    }
    let webrtcScheme = null;
    if (/^(?:stuns?|turns?):/i.test(normalizedTarget)) {
        webrtcScheme = normalizedTarget.split(':')[0].toLowerCase() + ':';
        normalizedTarget = `http://${normalizedTarget.replace(/^(?:stuns?|turns?):(?:\/\/)?/i, '')}`;
    } else if (normalizedTarget.startsWith('//')) {
        normalizedTarget = `http:${normalizedTarget}`;
    }
    // Strip RFC 6874 IPv6 zone identifiers inside bracketed literals so WHATWG URL never fails open
    normalizedTarget = normalizedTarget.replace(/(\[[0-9a-fA-F:.]+)%(?:25)?[^\]/?#]+(\])/g, '$1$2');

    let parsed;
    try {
        parsed = new URL(normalizedTarget);
    } catch {
        return {
            shouldBlock: false,
            isPortScanProbe: false,
            host: null,
            port: null,
            scope: 'public',
            service: null,
            category: null,
            severity: null,
            reason: null
        };
    }

    const protocol = webrtcScheme || parsed.protocol.toLowerCase();
    const cleanHostname = parsed.hostname.replace(/^\[|\]$/g, '');
    if (!['http:', 'https:', 'ws:', 'wss:', 'ftp:', 'stun:', 'stuns:', 'turn:', 'turns:'].includes(protocol)) {
        return {
            shouldBlock: false,
            isPortScanProbe: false,
            host: cleanHostname,
            port: null,
            scope: 'public',
            service: null,
            category: null,
            severity: null,
            reason: null
        };
    }

    const hostCheck = isLocalOrPrivateTarget(cleanHostname);
    if (!hostCheck.isLocalOrPrivate) {
        return {
            shouldBlock: false,
            isPortScanProbe: false,
            host: cleanHostname,
            port: parsed.port ? Number(parsed.port) : null,
            scope: 'public',
            service: null,
            category: null,
            severity: null,
            reason: null
        };
    }

    const getDefaultPortForProtocol = (proto) =>
        proto === 'stuns:' || proto === 'turns:'
            ? 5349
            : proto === 'stun:' || proto === 'turn:'
              ? 3478
              : proto === 'https:' || proto === 'wss:'
                ? 443
                : proto === 'ftp:'
                  ? 21
                  : 80;
    const defaultPort = getDefaultPortForProtocol(protocol);
    const port = parsed.port ? Number(parsed.port) : defaultPort;
    const risk = classifyScannedPortRisk(port);

    if (allowSameOriginLocalDev && options.initiatorUrl && !parsed.username && !parsed.password) {
        try {
            let cleanInitiator = String(options.initiatorUrl).trim();
            while (/^(?:blob|view-source|filesystem):/i.test(cleanInitiator)) {
                cleanInitiator = cleanInitiator.replace(/^(?:blob|view-source|filesystem):/i, '').trim();
            }
            cleanInitiator = cleanInitiator.replace(/(\[[0-9a-fA-F:.]+)%(?:25)?[^\]/?#]+(\])/g, '$1$2');
            const initParsed = new URL(cleanInitiator);
            const initDefaultPort = getDefaultPortForProtocol(initParsed.protocol.toLowerCase());
            const initPort = initParsed.port ? Number(initParsed.port) : initDefaultPort;
            const normInitHost = initParsed.hostname.toLowerCase().replace(/\.+$/, '');
            const normTargetHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
            if (normInitHost === normTargetHost && initPort === port) {
                return {
                    shouldBlock: false,
                    isPortScanProbe: false,
                    host: parsed.hostname,
                    port,
                    scope: hostCheck.scope,
                    service: risk.service,
                    category: risk.category,
                    severity: 'low',
                    reason: 'Allowed same-origin local development request'
                };
            }
        } catch {
            // Ignore invalid initiatorUrl
        }
    }

    if (allowedPorts.has(port)) {
        return {
            shouldBlock: false,
            isPortScanProbe: true,
            host: parsed.hostname,
            port,
            scope: hostCheck.scope,
            service: risk.service,
            category: risk.category,
            severity: 'low',
            reason: `Permitted by port_scan_protection allowlist (port ${port})`
        };
    }

    return {
        shouldBlock: enabled,
        isPortScanProbe: true,
        host: parsed.hostname,
        port,
        scope: hostCheck.scope,
        service: risk.service,
        category: risk.category,
        severity: risk.severity,
        reason: `Blocked local/intranet port-scan probe to ${parsed.hostname}:${port} (${risk.service})`
    };
}

const TRUSTED_OAUTH_IDP_HOSTS = new Set([
    'accounts.google.com',
    'oauth2.googleapis.com',
    'accounts.youtube.com',
    'login.microsoftonline.com',
    'github.com',
    'appleid.apple.com',
    'auth.openai.com',
    'claude.ai'
]);

const OAUTH_LOOPBACK_CALLBACK_PATH_RE = /^\/(?:oauth-callback|oauth2callback|auth\/callback|oauth\/callback|callback)\/?$/i;

/**
 * Check whether a loopback request is a genuine RFC 8252 top-level OAuth 2.0 authorization
 * redirect from a trusted HTTPS identity provider (e.g. accounts.google.com -> http://localhost:<port>/oauth-callback?state=...&code=...).
 * Never permits XHR/fetch/WebSocket/subresource/iframe probes, sensitive ports, userinfo URLs, or untrusted initiators.
 */
export function isTrustedOAuthLoopbackCallback(
    targetUrl,
    { initiatorUrl = null, method = 'GET', resourceType = 'other', isMainFrame = false } = {}
) {
    if (typeof targetUrl !== 'string' || !targetUrl) return false;
    if (String(method || '').toUpperCase() !== 'GET') return false;
    if (String(resourceType || '').toLowerCase() !== 'document' || !isMainFrame) return false;
    if (typeof initiatorUrl !== 'string' || !initiatorUrl.trim()) return false;

    let initParsed;
    try {
        initParsed = new URL(initiatorUrl.trim());
    } catch {
        return false;
    }
    if (initParsed.protocol.toLowerCase() !== 'https:') return false;
    const initHost = initParsed.hostname.toLowerCase().replace(/\.+$/, '');
    if (!TRUSTED_OAUTH_IDP_HOSTS.has(initHost)) return false;

    const trimmedTarget = targetUrl.trim();
    // Require literal `localhost` or `127.0.0.1` authority in raw URL so WHATWG URL canonicalization
    // of obfuscated decimal/hex/octal/shorthand IPv4 (e.g. `http://2130706433:54321/...` or
    // `http://0x7f000001:54321/...`) can never slip through as `127.0.0.1`.
    if (!/^http:\/\/(?:localhost|127\.0\.0\.1)\.?:(\d+)\//i.test(trimmedTarget)) return false;

    let parsed;
    try {
        parsed = new URL(trimmedTarget);
    } catch {
        return false;
    }
    if (parsed.protocol.toLowerCase() !== 'http:') return false;
    if (parsed.username || parsed.password) return false;
    const targetHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    if (targetHost !== 'localhost' && targetHost !== '127.0.0.1') return false;
    if (!parsed.port) return false;
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1024 || port > 65535) return false;
    if (SENSITIVE_LOCAL_PORT_CATALOG[port] || (port >= 5900 && port <= 5910)) return false;
    if (!OAUTH_LOOPBACK_CALLBACK_PATH_RE.test(parsed.pathname)) return false;

    const state = parsed.searchParams.get('state');
    const code = parsed.searchParams.get('code');
    const oauthErr = parsed.searchParams.get('error');
    if (!state || (!code && !oauthErr)) return false;

    return true;
}

/**
 * 2. Internal Browser Scheme & Extension Probing Guard
 *    Absorbed from Ziniao `defaultSpecialList` / `debugSpecialList` (`main.index.js`).
 */
export const BLOCKED_INTERNAL_URL_PATTERNS = Object.freeze([
    /^about:(?:config|debugging|devtools|support|telemetry|networking|memory|cache|processes|profiles|serviceworkers|webrtc|addons|plugins|buildconfig|preferences|logins|policies|crashes|crashcontent|sync-log|url-classifier|logging|fingerprintingprotection|performance|studies|protections|certificate|third-party)\b/i,
    /^chrome:\/\//i,
    /^devtools:\/\//i,
    /^chrome-extension:\/\//i,
    /^moz-extension:\/\//i,
    /^resource:\/\//i,
    /^jar:file:/i,
    /^file:/i,
    /^view-source:about:/i
]);

/**
 * Check whether a URL targets a sensitive internal browser / extension scheme.
 *
 * @param {string} targetUrl
 * @param {{ allowedExtensionIds?: string[] }} [options]
 * @returns {{ shouldBlock: boolean, matchedScheme: string | null, reason: string | null }}
 */
export function evaluateInternalSchemeAccess(targetUrl, options = {}) {
    if (!targetUrl || typeof targetUrl !== 'string') {
        return { shouldBlock: false, matchedScheme: null, reason: null };
    }
    // Strip WHATWG leading/trailing C0 controls (\u0000-\u0020) and embedded ASCII tabs/newlines (\t, \r, \n)
    let cleaned = targetUrl
        .replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '')
        .replace(/[\t\r\n]/g, '');

    // Recursively unwrap nested wrapper schemes (blob:, filesystem:, view-source:, jar: except jar:file:)
    while (/^(?:blob|filesystem|view-source):/i.test(cleaned) || (/^jar:/i.test(cleaned) && !/^jar:file:/i.test(cleaned))) {
        cleaned = cleaned
            .replace(/^(?:blob|filesystem|view-source|jar):/i, '')
            .replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '');
    }

    // Normalize percent-encoded or slash-prefixed about: URLs (e.g. "about://%63onfig" -> "about:config")
    if (/^about:/i.test(cleaned)) {
        const rawAboutRest = cleaned.slice(6).replace(/^\/+/, '');
        let decodedAboutRest = rawAboutRest;
        try {
            decodedAboutRest = decodeURIComponent(rawAboutRest);
        } catch {
            // Keep rawAboutRest if malformed percent-encoding
        }
        cleaned = `about:${decodedAboutRest}`;
    }

    const allowedExt = new Set((options.allowedExtensionIds || []).map((s) => String(s).toLowerCase()));

    if (/^(?:moz-extension|chrome-extension):\/\//i.test(cleaned)) {
        try {
            const u = new URL(cleaned);
            if (allowedExt.has(u.hostname.toLowerCase())) {
                return { shouldBlock: false, matchedScheme: u.protocol, reason: null };
            }
        } catch {
            // Fall through to block
        }
    }

    for (const pattern of BLOCKED_INTERNAL_URL_PATTERNS) {
        if (pattern.test(cleaned)) {
            const scheme = cleaned.split(':')[0].toLowerCase();
            return {
                shouldBlock: true,
                matchedScheme: scheme,
                reason: `Blocked untrusted access to internal browser/extension resource "${targetUrl.trim()}"`
            };
        }
    }

    return { shouldBlock: false, matchedScheme: null, reason: null };
}

/**
 * 3. Per-Domain Canvas & WebGL Consistency Ledger + 64-Bit Hamming Distance Engine
 *    Absorbed from Ziniao `AddCanvasFingerprint` / `AddWebGlFingerprint`, `hanming_distance`,
 *    `canvas_fingerprint_keep_consistent_setting`, `canvas_fingerprint_skip_hosts`, and `is_skip_cpu_canvas_mask`.
 */
export const DEFAULT_CANVAS_SKIP_HOSTS = Object.freeze([
    'canva.com',
    'www.canva.com',
    'figma.com',
    'www.figma.com',
    'photopea.com',
    'www.photopea.com',
    'docs.google.com',
    'sheets.google.com',
    'slides.google.com',
    'excalidraw.com',
    'miro.com'
]);

const POPCOUNT_NIBBLE = Object.freeze([0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4]);

function resolveCanonicalHexLength(rawMaxLen) {
    if (rawMaxLen <= 8) return 8;
    if (rawMaxLen <= 16) return 16;
    if (rawMaxLen <= 32) return 32;
    if (rawMaxLen <= 64) return 64;
    return rawMaxLen;
}

/**
 * Compute the exact bitwise Hamming distance between two hexadecimal fingerprint hashes
 * (e.g. 32-bit / 8-hex-char FNV-1a, 64-bit / 16-hex-char, or 256-bit / 64-hex-char Canvas/WebGL hashes).
 *
 * @param {string} hexHashA
 * @param {string} hexHashB
 * @returns {number} Number of differing bits
 */
export function computeHexHammingDistance(hexHashA, hexHashB) {
    const cleanA = String(hexHashA ?? '').trim().toLowerCase().replace(/^0x/, '');
    const cleanB = String(hexHashB ?? '').trim().toLowerCase().replace(/^0x/, '');
    if (!cleanA || !cleanB || !/^[0-9a-f]+$/.test(cleanA) || !/^[0-9a-f]+$/.test(cleanB)) {
        throw new Error(`Invalid hexadecimal hash input for Hamming distance: "${hexHashA}" vs "${hexHashB}"`);
    }

    const maxLen = resolveCanonicalHexLength(Math.max(cleanA.length, cleanB.length));
    const padA = cleanA.padStart(maxLen, '0');
    const padB = cleanB.padStart(maxLen, '0');

    let distance = 0;
    for (let i = 0; i < maxLen; i++) {
        const nibA = parseInt(padA[i], 16);
        const nibB = parseInt(padB[i], 16);
        distance += POPCOUNT_NIBBLE[nibA ^ nibB];
    }
    return distance;
}

/**
 * Compute bitwise similarity percentage (`0..100`) between two hex hashes.
 *
 * @param {string} hexHashA
 * @param {string} hexHashB
 * @param {number | null} [totalBits]
 * @returns {number}
 */
export function computeHashSimilarity(hexHashA, hexHashB, totalBits = null) {
    const cleanA = String(hexHashA ?? '').trim().toLowerCase().replace(/^0x/, '');
    const cleanB = String(hexHashB ?? '').trim().toLowerCase().replace(/^0x/, '');
    const dist = computeHexHammingDistance(cleanA, cleanB);
    const canonicalBits = resolveCanonicalHexLength(Math.max(cleanA.length, cleanB.length)) * 4;
    const effectiveBits =
        totalBits !== null &&
        totalBits !== undefined &&
        Number.isFinite(Number(totalBits)) &&
        Number(totalBits) > 0 &&
        Number(totalBits) >= dist &&
        Number(totalBits) <= canonicalBits
            ? Number(totalBits)
            : canonicalBits;
    return Number((Math.max(0, (effectiveBits - dist) / effectiveBits) * 100).toFixed(2));
}

/**
 * Check whether Canvas 2D noise injection should be skipped for a given host/URL
 * (`canvas_fingerprint_skip_hosts` absorbed from Ziniao `main.index.js`).
 *
 * @param {string} urlOrHost
 * @param {string[]} [customSkipHosts]
 * @returns {boolean}
 */
export function shouldSkipCanvasNoiseForHost(urlOrHost, customSkipHosts = []) {
    if (!urlOrHost || typeof urlOrHost !== 'string') return false;
    let hostname = urlOrHost.trim().toLowerCase();
    if (hostname.includes('://')) {
        try {
            hostname = new URL(hostname).hostname.toLowerCase();
        } catch {
            // Keep raw string
        }
    } else {
        hostname = hostname.split('/')[0].split(':')[0];
    }
    hostname = hostname.replace(/\.+$/, '');

    const skipList = [...DEFAULT_CANVAS_SKIP_HOSTS, ...(customSkipHosts || [])].map((h) =>
        String(h).trim().toLowerCase().replace(/\.+$/, '')
    );

    return skipList.some((pattern) => hostname === pattern || hostname.endsWith(`.${pattern}`));
}

/**
 * Absorbed from Ziniao `is_skip_cpu_canvas_mask`:
 * Checks whether a WebGL renderer is a CPU software rasterizer (SwiftShader / llvmpipe / Basic Render Driver).
 *
 * @param {string} renderer
 * @returns {boolean}
 */
export function isSoftwareRasterizerRenderer(renderer) {
    if (!renderer || typeof renderer !== 'string') return false;
    return /\b(?:SwiftShader|llvmpipe|softpipe|Microsoft Basic Render Driver|Mesa OffScreen)\b/i.test(renderer);
}

function readLedgerBytes(filePath) {
    try {
        return readPrivateFile(filePath, null);
    } catch (error) {
        if (error.code === 'ENOENT') return null;
        throw error;
    }
}

function ledgerRevision(content) {
    return content === null ? null : crypto.createHash('sha256').update(content).digest('hex');
}

/**
 * Per-Profile, Per-Domain Canvas & WebGL Fingerprint Consistency Ledger
 * (`CanvasWebglConsistencyLedger`).
 *
 * Ensures that for a given `profileId` and website `domain` (e.g. `accounts.google.com`),
 * every Canvas `(width, height, drewText)` and WebGL `(width, height)` probe produces a
 * consistent 64-bit hash within `maxHammingDistance`, detecting any cross-session GPU/font drift.
 */
export class CanvasWebglConsistencyLedger {
    #assertStorageOwner;
    #loadFailed = false;
    #storageRevision = null;

    /**
     * @param {{
     *   profileId: string,
     *   ledgerPath?: string | null,
     *   assertStorageOwner?: () => void,
     *   maxHammingDistance?: number,
     *   skipHosts?: string[]
     * }} options
     */
    constructor(options = {}) {
        this.profileId = String(options.profileId || 'default-profile');
        this.ledgerPath = options.ledgerPath || null;
        this.#assertStorageOwner = options.assertStorageOwner;
        if (this.#assertStorageOwner) {
            Object.defineProperty(this, 'ledgerPath', { writable: false, configurable: false });
        }
        const parsedMax =
            options.maxHammingDistance !== undefined ? Number(options.maxHammingDistance) : 0;
        this.maxHammingDistance =
            Number.isFinite(parsedMax) && parsedMax >= 0 ? Math.floor(parsedMax) : 0;
        this.skipHosts = [...DEFAULT_CANVAS_SKIP_HOSTS, ...(options.skipHosts || [])];
        this.entries = new Map();
        this.driftAlerts = [];

        if (this.ledgerPath) this.loadFromDisk();
    }

    get loadFailed() {
        return this.#loadFailed;
    }

    static extractDomain(urlOrDomain) {
        let raw = String(urlOrDomain || 'unknown').trim().toLowerCase();
        while (/^(?:blob|view-source|filesystem|jar):/i.test(raw)) {
            raw = raw.replace(/^(?:blob|view-source|filesystem|jar):/i, '').trim();
        }
        if (/^about:/i.test(raw)) {
            return raw.split(/[?#]/)[0] || 'about:blank';
        }
        if (raw.includes('://') || raw.startsWith('//')) {
            try {
                const u = new URL(raw.startsWith('//') ? `http:${raw}` : raw);
                return u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '') || 'unknown';
            } catch {
                return raw.replace(/\.+$/, '');
            }
        }
        const authority = raw.split(/[/?#]/)[0];
        if (authority.startsWith('[') && authority.includes(']')) {
            return authority.slice(1, authority.indexOf(']')).replace(/\.+$/, '');
        }
        return authority.split(':')[0].replace(/\.+$/, '') || 'unknown';
    }

    buildEntryKey({ kind = 'canvas', domain, width = 300, height = 150, drewText = '' }) {
        const normDomain = CanvasWebglConsistencyLedger.extractDomain(domain);
        const normKind = kind === 'webgl' ? 'webgl' : 'canvas';
        const textKey = drewText ? String(drewText).trim() : '*';
        return `${normKind}::${normDomain}::${Number(width)}x${Number(height)}::${textKey}`;
    }

    /**
     * Record or verify a Canvas / WebGL fingerprint observation for a domain.
     *
     * @param {{
     *   kind?: 'canvas' | 'webgl',
     *   url?: string,
     *   domain?: string,
     *   width?: number,
     *   height?: number,
     *   drewText?: string,
     *   hash: string,
     *   dataUrl?: string | null
     * }} observation
     * @returns {{
     *   status: 'recorded-initial' | 'consistent' | 'drift-detected' | 'skipped-host',
     *   key: string,
     *   domain: string,
     *   hammingDistance: number,
     *   similarityPct: number,
     *   canonicalHash: string,
     *   canonicalDataUrl: string | null,
     *   driftDetected: boolean
     * }}
     */
    recordOrVerify(observation = {}) {
        this.#assertWritableStorage();
        const domain = CanvasWebglConsistencyLedger.extractDomain(
            observation.domain || observation.url || 'unknown'
        );
        const kind = observation.kind === 'webgl' ? 'webgl' : 'canvas';
        const width = Number(observation.width ?? 300);
        const height = Number(observation.height ?? 150);
        const drewText = observation.drewText ? String(observation.drewText) : '';
        const observedHash = String(observation.hash ?? '')
            .trim()
            .toLowerCase()
            .replace(/^0x/, '');
        if (!observedHash || !/^[0-9a-f]+$/.test(observedHash)) {
            throw new Error(`Invalid hexadecimal fingerprint hash in recordOrVerify: "${observation.hash}"`);
        }

        if (kind === 'canvas' && shouldSkipCanvasNoiseForHost(domain, this.skipHosts)) {
            return {
                status: 'skipped-host',
                key: this.buildEntryKey({ kind, domain, width, height, drewText }),
                domain,
                hammingDistance: 0,
                similarityPct: 100,
                canonicalHash: observedHash,
                canonicalDataUrl: observation.dataUrl || null,
                driftDetected: false
            };
        }

        const key = this.buildEntryKey({ kind, domain, width, height, drewText });
        const existing = this.entries.get(key);

        if (!existing) {
            const entry = {
                key,
                kind,
                domain,
                width,
                height,
                drewText,
                hash: observedHash,
                dataUrl: observation.dataUrl || null,
                firstSeenAt: new Date().toISOString(),
                lastVerifiedAt: new Date().toISOString(),
                verificationCount: 1
            };
            this.#commitObservation(entry);
            return {
                status: 'recorded-initial',
                key,
                domain,
                hammingDistance: 0,
                similarityPct: 100,
                canonicalHash: entry.hash,
                canonicalDataUrl: entry.dataUrl,
                driftDetected: false
            };
        }

        const hammingDistance = computeHexHammingDistance(existing.hash, observedHash);
        const similarityPct = computeHashSimilarity(existing.hash, observedHash);
        const driftDetected = hammingDistance > this.maxHammingDistance;

        const entry = {
            ...existing,
            lastVerifiedAt: new Date().toISOString(),
            verificationCount: existing.verificationCount + 1
        };
        const alert = driftDetected ? {
            timestamp: entry.lastVerifiedAt,
            profileId: this.profileId,
            key,
            kind,
            domain,
            expectedHash: existing.hash,
            observedHash,
            hammingDistance,
            similarityPct,
            maxAllowedDistance: this.maxHammingDistance
        } : null;
        this.#commitObservation(entry, alert);

        return {
            status: driftDetected ? 'drift-detected' : 'consistent',
            key,
            domain,
            hammingDistance,
            similarityPct,
            canonicalHash: existing.hash,
            canonicalDataUrl: existing.dataUrl,
            driftDetected
        };
    }

    getSummary() {
        return {
            profileId: this.profileId,
            maxHammingDistance: this.maxHammingDistance,
            ...(this.#loadFailed ? { loadFailed: true } : {}),
            totalEntries: this.#loadFailed ? null : this.entries.size,
            driftAlertCount: this.#loadFailed ? null : this.driftAlerts.length,
            domains: Array.from(new Set(Array.from(this.entries.values()).map((e) => e.domain))),
            driftAlerts: [...this.driftAlerts]
        };
    }

    loadFromDisk() {
        if (!this.ledgerPath) return false;
        try {
            this.#assertStorageOwner?.();
        } catch {
            this.#loadFailed = true;
            return false;
        }

        try {
            const bytes = readLedgerBytes(this.ledgerPath);
            if (bytes === null) return false;
            const raw = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
            if (!Array.isArray(raw?.entries) ||
                (raw.profileId !== undefined && raw.profileId !== this.profileId) ||
                (raw.driftAlerts !== undefined && !Array.isArray(raw.driftAlerts)) ||
                raw.entries.some((entry) => typeof entry?.key !== 'string' || !entry.key ||
                    typeof entry.hash !== 'string' || !/^[0-9a-f]+$/i.test(entry.hash))) {
                throw new Error('Invalid Camoufox fingerprint ledger');
            }
            const entries = new Map(raw.entries.map((entry) => [entry.key, entry]));
            if (entries.size !== raw.entries.length) throw new Error('Duplicate Camoufox fingerprint ledger entries');
            this.entries = entries;
            this.driftAlerts = raw.driftAlerts ?? [];
            this.#storageRevision = ledgerRevision(bytes);
            this.#loadFailed = false;
            return true;
        } catch {
            this.#loadFailed = true;
            return false;
        }
    }

    saveToDisk() {
        if (!this.ledgerPath) return false;
        try {
            this.#assertWritableStorage();
            this.#writeToDisk();
            return true;
        } catch {
            return false;
        }
    }

    #assertWritableStorage() {
        this.#assertStorageOwner?.();
        if (this.#loadFailed) {
            throw Object.assign(new Error('Could not load Camoufox fingerprint ledger'), {
                code: 'ERR_CAMOUFOX_FINGERPRINT_LEDGER_UNREADABLE'
            });
        }
    }

    #commitObservation(entry, alert = null) {
        this.#writeToDisk(entry, alert);
        this.entries.set(entry.key, entry);
        if (alert) this.driftAlerts.push(alert);
    }

    #writeToDisk(entry = null, alert = null) {
        if (!this.ledgerPath) return;
        const directory = path.dirname(this.ledgerPath);
        if (!this.#assertStorageOwner) {
            fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
        }
        const entries = Array.from(this.entries, ([key, stored]) => key === entry?.key ? entry : stored);
        if (entry && !this.entries.has(entry.key)) entries.push(entry);
        const payload = {
            profileId: this.profileId,
            maxHammingDistance: this.maxHammingDistance,
            updatedAt: new Date().toISOString(),
            entries,
            driftAlerts: alert ? [...this.driftAlerts, alert] : this.driftAlerts
        };
        const content = JSON.stringify(payload, null, 2);
        const filePath = path.join(fs.realpathSync.native(directory), path.basename(this.ledgerPath));
        const lease = acquireDirectoryLease(filePath + '.ledger-lock');
        try {
            if (ledgerRevision(readLedgerBytes(filePath)) !== this.#storageRevision) {
                throw Object.assign(new Error('Camoufox fingerprint ledger changed. Reload it before writing.'), {
                    code: 'ERR_CAMOUFOX_FINGERPRINT_LEDGER_CONFLICT'
                });
            }
            writePrivateFile(filePath, content);
            this.#storageRevision = ledgerRevision(content);
        } finally {
            try {
                releaseProfileLease(lease);
            } catch {
                process.emitWarning('Could not release the fingerprint ledger lease', {
                    code: 'CAMOUFOX_FINGERPRINT_LEDGER_LEASE_CLEANUP_FAILED'
                });
            }
        }
    }
}

/**
 * 4. OS & Hardware Generation vs Browser Engine Version Floor Validator
 *    Absorbed and upgraded from Ziniao `checkDarwinSystemAndKernelVersionMatch` (`main.index.js`).
 *
 * @param {{
 *   os: 'windows' | 'macos' | 'linux' | 'win' | 'mac' | 'lin',
 *   osVersion?: string | null,
 *   browserVersion?: string | number | null,
 *   cpuModel?: string | null
 * }} params
 * @returns {{ passed: boolean, minRequiredBrowserMajor: number, actualBrowserMajor: number | null, issues: string[] }}
 */
export function validateOsAndBrowserVersionMatch(params = {}) {
    const issues = [];
    const rawOs = String(params.os || 'windows').toLowerCase();
    const normOs = rawOs.startsWith('mac') ? 'macos' : rawOs.startsWith('lin') ? 'linux' : 'windows';
    const osVersion = String(params.osVersion || '').trim();
    const cpuModel = String(params.cpuModel || '').trim();

    let actualMajor = null;
    if (params.browserVersion !== undefined && params.browserVersion !== null) {
        const rawVer = String(params.browserVersion);
        const m =
            rawVer.match(/\b(?:Firefox|FxiOS|Chrome|CriOS|Chromium|Edg|Version)\/(\d{2,3})\b/i) ||
            rawVer.match(/\brv:(\d{2,3})(?:\.\d+)?/i) ||
            rawVer.match(/(\d{2,3})/);
        if (m) actualMajor = Number(m[1]);
    }

    let minRequired = 115; // Baseline modern desktop Firefox ESR floor

    if (normOs === 'macos' && osVersion) {
        const verMatch = osVersion.match(/^(\d+)/);
        const macMajor = verMatch ? Number(verMatch[1]) : 0;
        // Ziniao rule: macOS 15 Sequoia (late 2024) requires >= 128; macOS 26 Tahoe (late 2025) requires >= 133
        if (macMajor >= 26) {
            minRequired = Math.max(minRequired, 133);
        } else if (macMajor >= 15) {
            minRequired = Math.max(minRequired, 128);
        } else if (macMajor >= 14) {
            minRequired = Math.max(minRequired, 118);
        }
    }

    if (normOs === 'windows' && osVersion) {
        // Windows 11 24H2 (Build 26100, late 2024) requires >= 128
        if (/26100|24H2/i.test(osVersion)) {
            minRequired = Math.max(minRequired, 128);
        }
    }

    // 2024-2025 Silicon generation floor
    if (/\bApple\s+M5\b/i.test(cpuModel)) {
        minRequired = Math.max(minRequired, 133);
    } else if (
        /\b(?:Apple\s+M4|Core\s+Ultra\s+[579]\s+2\d\d[VKU]|Ryzen\s+AI\s+9|Ryzen\s+[579]\s+9\d{3}X|Snapdragon\s+X)\b/i.test(
            cpuModel
        )
    ) {
        minRequired = Math.max(minRequired, 128);
    } else if (/\b(?:Apple\s+M3|Core\s+Ultra\s+[579]\s+1\d\d[HU])\b/i.test(cpuModel)) {
        minRequired = Math.max(minRequired, 120);
    }

    if (actualMajor !== null && actualMajor < minRequired) {
        issues.push(
            `Browser engine version floor violation: browser major version ${actualMajor} is too old for OS="${normOs} ${osVersion}" / CPU="${cpuModel || 'generic'}" (minimum required version: >= ${minRequired})`
        );
    }

    return {
        passed: issues.length === 0,
        minRequiredBrowserMajor: minRequired,
        actualBrowserMajor: actualMajor,
        issues
    };
}

/**
 * 5. Deterministic Metropolitan Geolocation Micro-Jitter Resolver
 *    Absorbed and upgraded from Ziniao `followIP` (`location_follow_ip` / `base_on_ip`),
 *    replacing Ziniao's hardcoded Ningxia (`37.2534, 105.9976`) fallback with 40+ authentic
 *    metropolitan business hubs and per-profile deterministic street-level micro-jitter.
 */
export const COUNTRY_METRO_COORDINATES_CATALOG = Object.freeze({
    US: Object.freeze({ city: 'New York', latitude: 40.7128, longitude: -74.006 }),
    CA: Object.freeze({ city: 'Toronto', latitude: 43.6532, longitude: -79.3832 }),
    GB: Object.freeze({ city: 'London', latitude: 51.5074, longitude: -0.1278 }),
    AU: Object.freeze({ city: 'Sydney', latitude: -33.8688, longitude: 151.2093 }),
    DE: Object.freeze({ city: 'Berlin', latitude: 52.52, longitude: 13.405 }),
    AT: Object.freeze({ city: 'Vienna', latitude: 48.2082, longitude: 16.3738 }),
    CH: Object.freeze({ city: 'Zurich', latitude: 47.3769, longitude: 8.5417 }),
    FR: Object.freeze({ city: 'Paris', latitude: 48.8566, longitude: 2.3522 }),
    NL: Object.freeze({ city: 'Amsterdam', latitude: 52.3676, longitude: 4.9041 }),
    ES: Object.freeze({ city: 'Madrid', latitude: 40.4168, longitude: -3.7038 }),
    IT: Object.freeze({ city: 'Milan', latitude: 45.4642, longitude: 9.19 }),
    PL: Object.freeze({ city: 'Warsaw', latitude: 52.2297, longitude: 21.0122 }),
    SE: Object.freeze({ city: 'Stockholm', latitude: 59.3293, longitude: 18.0686 }),
    NO: Object.freeze({ city: 'Oslo', latitude: 59.9139, longitude: 10.7522 }),
    FI: Object.freeze({ city: 'Helsinki', latitude: 60.1699, longitude: 24.9384 }),
    DK: Object.freeze({ city: 'Copenhagen', latitude: 55.6761, longitude: 12.5683 }),
    CZ: Object.freeze({ city: 'Prague', latitude: 50.0755, longitude: 14.4378 }),
    RO: Object.freeze({ city: 'Bucharest', latitude: 44.4268, longitude: 26.1025 }),
    HU: Object.freeze({ city: 'Budapest', latitude: 47.4979, longitude: 19.0402 }),
    GR: Object.freeze({ city: 'Athens', latitude: 37.9838, longitude: 23.7275 }),
    PT: Object.freeze({ city: 'Lisbon', latitude: 38.7223, longitude: -9.1393 }),
    TR: Object.freeze({ city: 'Istanbul', latitude: 41.0082, longitude: 28.9784 }),
    UA: Object.freeze({ city: 'Kyiv', latitude: 50.4501, longitude: 30.5234 }),
    RU: Object.freeze({ city: 'Moscow', latitude: 55.7558, longitude: 37.6173 }),
    JP: Object.freeze({ city: 'Tokyo', latitude: 35.6762, longitude: 139.6503 }),
    KR: Object.freeze({ city: 'Seoul', latitude: 37.5665, longitude: 126.978 }),
    CN: Object.freeze({ city: 'Shanghai', latitude: 31.2304, longitude: 121.4737 }),
    TW: Object.freeze({ city: 'Taipei', latitude: 25.033, longitude: 121.5654 }),
    HK: Object.freeze({ city: 'Hong Kong', latitude: 22.3193, longitude: 114.1694 }),
    MO: Object.freeze({ city: 'Macau', latitude: 22.1987, longitude: 113.5439 }),
    SG: Object.freeze({ city: 'Singapore', latitude: 1.3521, longitude: 103.8198 }),
    MY: Object.freeze({ city: 'Kuala Lumpur', latitude: 3.139, longitude: 101.6869 }),
    TH: Object.freeze({ city: 'Bangkok', latitude: 13.7563, longitude: 100.5018 }),
    VN: Object.freeze({ city: 'Ho Chi Minh City', latitude: 10.8231, longitude: 106.6297 }),
    KH: Object.freeze({ city: 'Phnom Penh', latitude: 11.5564, longitude: 104.9282 }),
    LA: Object.freeze({ city: 'Vientiane', latitude: 17.9757, longitude: 102.6331 }),
    MM: Object.freeze({ city: 'Yangon', latitude: 16.8661, longitude: 96.1951 }),
    ID: Object.freeze({ city: 'Jakarta', latitude: -6.2088, longitude: 106.8456 }),
    PH: Object.freeze({ city: 'Manila', latitude: 14.5995, longitude: 120.9842 }),
    IN: Object.freeze({ city: 'Mumbai', latitude: 19.076, longitude: 72.8777 }),
    PK: Object.freeze({ city: 'Karachi', latitude: 24.8607, longitude: 67.0011 }),
    BD: Object.freeze({ city: 'Dhaka', latitude: 23.8103, longitude: 90.4125 }),
    IL: Object.freeze({ city: 'Tel Aviv', latitude: 32.0853, longitude: 34.7818 }),
    AE: Object.freeze({ city: 'Dubai', latitude: 25.2048, longitude: 55.2708 }),
    SA: Object.freeze({ city: 'Riyadh', latitude: 24.7136, longitude: 46.6753 }),
    EG: Object.freeze({ city: 'Cairo', latitude: 30.0444, longitude: 31.2357 }),
    ZA: Object.freeze({ city: 'Johannesburg', latitude: -26.2041, longitude: 28.0473 }),
    NG: Object.freeze({ city: 'Lagos', latitude: 6.5244, longitude: 3.3792 }),
    NZ: Object.freeze({ city: 'Auckland', latitude: -36.8485, longitude: 174.7633 }),
    IE: Object.freeze({ city: 'Dublin', latitude: 53.3498, longitude: -6.2603 }),
    BE: Object.freeze({ city: 'Brussels', latitude: 50.8503, longitude: 4.3517 }),
    BG: Object.freeze({ city: 'Sofia', latitude: 42.6977, longitude: 23.3219 }),
    SK: Object.freeze({ city: 'Bratislava', latitude: 48.1486, longitude: 17.1077 }),
    HR: Object.freeze({ city: 'Zagreb', latitude: 45.815, longitude: 15.9819 }),
    RS: Object.freeze({ city: 'Belgrade', latitude: 44.7866, longitude: 20.4489 }),
    KZ: Object.freeze({ city: 'Almaty', latitude: 43.222, longitude: 76.8512 }),
    BR: Object.freeze({ city: 'Sao Paulo', latitude: -23.5505, longitude: -46.6333 }),
    MX: Object.freeze({ city: 'Mexico City', latitude: 19.4326, longitude: -99.1332 }),
    AR: Object.freeze({ city: 'Buenos Aires', latitude: -34.6037, longitude: -58.3816 }),
    CL: Object.freeze({ city: 'Santiago', latitude: -33.4489, longitude: -70.6693 }),
    CO: Object.freeze({ city: 'Bogota', latitude: 4.711, longitude: -74.0721 }),
    PE: Object.freeze({ city: 'Lima', latitude: -12.0464, longitude: -77.0428 })
});

/**
 * Resolve deterministic street-level geolocation coordinates for a `profileId` and `countryCode`.
 * Ensures two profiles in the same city never share identical 6-decimal GPS coordinates.
 *
 * @param {string} profileId
 * @param {string} [countryCode='US']
 * @param {{ baseLatitude?: number, baseLongitude?: number, radiusDegrees?: number }} [options]
 * @returns {{ country: string, city: string, latitude: number, longitude: number, accuracy: number }}
 */
export function resolveGeoCoordinatesWithDeterministicJitter(profileId = 'default-profile', countryCode = 'US', options = {}) {
    const code = String(countryCode || 'US').trim().toUpperCase();
    const metro = COUNTRY_METRO_COORDINATES_CATALOG[code] || COUNTRY_METRO_COORDINATES_CATALOG.US;
    const baseLat = Number.isFinite(options.baseLatitude) ? Number(options.baseLatitude) : metro.latitude;
    const baseLng = Number.isFinite(options.baseLongitude) ? Number(options.baseLongitude) : metro.longitude;
    const radius =
        Number.isFinite(options.radiusDegrees) && Number(options.radiusDegrees) >= 0
            ? Math.min(5, Number(options.radiusDegrees))
            : 0.015;

    const digest = crypto.createHash('md5').update(`${profileId}:geo:${code}`).digest();
    const u1 = digest.readUInt32BE(0) / 0xffffffff; // 0..1
    const u2 = digest.readUInt32BE(4) / 0xffffffff; // 0..1
    const u3 = digest.readUInt32BE(8) / 0xffffffff; // 0..1

    const latOffset = (u1 * 2 - 1) * radius;
    const lngOffset = (u2 * 2 - 1) * radius;
    const clampedLat = Math.max(-90, Math.min(90, baseLat + latOffset));
    let wrappedLng = baseLng + lngOffset;
    if (wrappedLng > 180 || wrappedLng < -180) {
        wrappedLng = ((((wrappedLng + 180) % 360) + 360) % 360) - 180;
    }
    const latitude = Number(clampedLat.toFixed(6));
    const longitude = Number(wrappedLng.toFixed(6));
    const accuracy = Math.round(18 + u3 * 47); // 18m .. 65m realistic Wi-Fi geolocation accuracy

    return {
        country: code,
        city: metro.city,
        latitude,
        longitude,
        accuracy
    };
}

/**
 * 6. Active Playwright BrowserContext Security Guard Attachment
 *    (`attachZiniaoSecurityGuardsToContext`)
 *
 * Attaches Ziniao-absorbed active network guards to a Playwright/Camoufox `BrowserContext`:
 *   - Blocks localhost / private-LAN port-scanning requests (`127.0.0.1`, `localhost`, `[::1]`, RFC1918)
 *   - Blocks untrusted navigation / subresource requests to internal browser schemes
 *   - Counts every blocked attempt and keeps a bounded sample for security auditing
 *
 * @param {object} context Playwright BrowserContext
 * @param {{
 *   profileId?: string,
 *   portScanProtection?: { enabled?: boolean, allowedPorts?: number[], allowSameOriginLocalDev?: boolean },
 *   allowedExtensionIds?: string[],
 *   onBlockedAttempt?: (event: object) => void,
 *   blockedHistoryMaxEntries?: number,
 *   blockedHistoryMaxBytes?: number,
 *   blockedNotificationsPerSecond?: number
 * }} [options]
 * @returns {Promise<{
 *   blockedPortScans: Array<object>,
 *   blockedInternalSchemes: Array<object>,
 *   detach: () => Promise<void>
 * }>}
 */
/**
 * Sanitize a WebRTC `RTCConfiguration` object by stripping localhost, loopback, link-local,
 * and private-LAN `stun:` / `stuns:` / `turn:` / `turns:` ICE server URLs before Gecko's
 * C++ `nICEr` stack can open UDP/TCP port-scan sockets.
 *
 * Supports `urls: string`, `urls: string[]`, and legacy `url: string` per W3C WebRTC spec.
 *
 * @param {object} rtcConfig
 * @param {{
 *   profileId?: string,
 *   initiatorUrl?: string | null,
 *   enabled?: boolean,
 *   allowedPorts?: number[],
 *   allowSameOriginLocalDev?: boolean,
 *   allowedExtensionIds?: string[],
 *   onBlockedAttempt?: (event: object) => void
 * }} [options]
 * @returns {object}
 */
function createRtcConfigSnapshot() {
    const { defineProperty, freeze } = Object;
    const isArray = Array.isArray;
    const iteratorKey = Symbol.iterator;
    const isDictionary = (value) => value !== null && (typeof value === 'object' || typeof value === 'function');

    const snapshotSequence = (source, select) => {
        const values = [];
        for (const item of source) {
            const value = select(item);
            if (value !== undefined) {
                defineProperty(values, values.length, { __proto__: null, value, enumerable: true });
            }
        }
        // Native dictionary conversion iterates these arrays. Use only the saved entries.
        defineProperty(values, iteratorKey, {
            __proto__: null,
            value() {
                let index = 0;
                return {
                    __proto__: null,
                    next() {
                        if (index === values.length) return { __proto__: null, done: true };
                        return { __proto__: null, done: false, value: values[index++] };
                    }
                };
            }
        });
        return freeze(values);
    };

    return (rtcConfig, allowUrl) => {
        if (!isDictionary(rtcConfig)) return rtcConfig;

        const { iceServers, ...fields } = rtcConfig;
        const config = { __proto__: null, ...fields };
        if (iceServers === undefined) return config;
        if (!isArray(iceServers)) throw new TypeError('RTC ICE servers must be provided as an array');

        const selectUrl = (url) => typeof url === 'string' && allowUrl(url) ? url : undefined;
        config.iceServers = snapshotSequence(iceServers, (server) => {
            if (!isDictionary(server)) return undefined;
            const { urls, url, ...serverFields } = server;
            const allowedUrls = isArray(urls) ? snapshotSequence(urls, selectUrl) : selectUrl(urls);
            const allowedUrl = selectUrl(url);
            if (!allowedUrls?.length && !allowedUrl) return undefined;

            const entry = { __proto__: null, ...serverFields };
            if (allowedUrls?.length) entry.urls = allowedUrls;
            if (allowedUrl) entry.url = allowedUrl;
            return freeze(entry);
        });
        return config;
    };
}

const snapshotRtcConfig = createRtcConfigSnapshot();

export function sanitizeRtcConfigurationIceServers(rtcConfig, options = {}) {
    if (!rtcConfig || (typeof rtcConfig !== 'object' && typeof rtcConfig !== 'function')) {
        return rtcConfig;
    }
    const enabled = options.enabled !== undefined ? Boolean(options.enabled) : true;
    if (!enabled) {
        return { ...rtcConfig };
    }

    const profileId = String(options.profileId || 'default-profile');
    const initiatorUrl = options.initiatorUrl || null;
    const blockedProbes = [];

    const checkIceCandidateUrl = (rawUrl) => {
        if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
            return false;
        }
        const schemeEval = evaluateInternalSchemeAccess(rawUrl, {
            allowedExtensionIds: options.allowedExtensionIds
        });
        if (schemeEval.shouldBlock) {
            const ev = {
                type: 'internal-scheme-probe',
                timestamp: new Date().toISOString(),
                profileId,
                initiatorUrl,
                targetUrl: rawUrl,
                method: 'ICE',
                resourceType: 'webrtc',
                matchedScheme: schemeEval.matchedScheme,
                reason: schemeEval.reason
            };
            blockedProbes.push(ev);
            if (typeof options.onBlockedAttempt === 'function') {
                try {
                    options.onBlockedAttempt(ev);
                } catch {}
            }
            return false;
        }

        const portEval = evaluatePortScanRequest(rawUrl, {
            initiatorUrl,
            enabled: true,
            allowedPorts: options.allowedPorts || [],
            allowSameOriginLocalDev: options.allowSameOriginLocalDev ?? false
        });
        if (portEval.shouldBlock) {
            const ev = {
                type: 'local-port-scan-probe',
                timestamp: new Date().toISOString(),
                profileId,
                initiatorUrl,
                targetUrl: rawUrl,
                method: 'ICE',
                resourceType: 'webrtc',
                host: portEval.host,
                port: portEval.port,
                scope: portEval.scope,
                service: portEval.service,
                category: portEval.category,
                severity: portEval.severity,
                reason: portEval.reason
            };
            blockedProbes.push(ev);
            if (typeof options.onBlockedAttempt === 'function') {
                try {
                    options.onBlockedAttempt(ev);
                } catch {}
            }
            return false;
        }

        return true;
    };

    const sanitizedConfig = snapshotRtcConfig(rtcConfig, checkIceCandidateUrl);
    Object.defineProperty(sanitizedConfig, 'blockedProbes', {
        value: blockedProbes,
        enumerable: false
    });
    return Object.freeze(sanitizedConfig);
}

/**
 * Build a self-contained in-browser initialization script that wraps `RTCPeerConnection`
 * and `RTCPeerConnection.prototype.setConfiguration` with `Function.prototype.toString`
 * cloaking so local/private `stun:`/`stuns:`/`turn:`/`turns:` ICE server probes are stripped
 * before Gecko's C++ `nICEr` stack opens local UDP/TCP sockets.
 *
 * @param {{
 *   enabled?: boolean,
 *   allowedPorts?: number[],
 *   allowSameOriginLocalDev?: boolean
 * }} [options]
 * @returns {string}
 */
export function buildZiniaoWebRtcSecurityInitScript(options = {}) {
    const cfgPayload = JSON.stringify({
        enabled: options.enabled !== undefined ? Boolean(options.enabled) : true,
        allowedPorts: Array.isArray(options.allowedPorts)
            ? options.allowedPorts.map(Number).filter(Number.isFinite)
            : [],
        allowSameOriginLocalDev: Boolean(options.allowSameOriginLocalDev)
    });

    return `(() => {
    'use strict';
    const CFG = ${cfgPayload};
    if (!CFG.enabled) return;

    const allowedPortSet = new Set(CFG.allowedPorts || []);
    const OrigURL = typeof URL === 'function' ? URL : null;
    const snapshotRtcConfig = (${createRtcConfigSnapshot.toString()})();
    const freezeRtcConfig = Object.freeze;
    const { apply: applyNative, construct: constructNative } = Reflect;
    const nativeToString = Function.prototype.toString;
    const cloakedFns = new WeakMap();

    const sanitizeThrownError = (err) => {
        try {
            if (!err || (typeof err !== 'object' && typeof err !== 'function') || typeof err.stack !== 'string') {
                return err;
            }
            const rawLines = err.stack.split('\\n');
            const internalPattern =
                /sanitizeThrownError|createNative(?:Method|Getter)Wrapper|defineCloaked(?:Method|Getter)|patchedToStr|iframePatchedToString|wrappedSetConfig|sanitizeRtcConfig|shouldAllowIceUrl|isLocalOrPrivateHost|hookRtcConstructorsInRealm|hookSameOriginIframeRealm|ProxiedRTC|\\b(?:construct|apply)\\b/i;
            const cleanedLines = rawLines.filter((line) => !internalPattern.test(line));
            Object.defineProperty(err, 'stack', {
                value: cleanedLines.join('\\n'),
                writable: true,
                enumerable: false,
                configurable: true
            });
        } catch {}
        return err;
    };

    const createNativeMethodWrapper = (methodName, impl) =>
        ({
            [methodName](...args) {
                try {
                    return impl.apply(this, args);
                } catch (err) {
                    throw sanitizeThrownError(err);
                }
            }
        })[methodName];

    const createNativeGetterWrapper = (propName, impl) =>
        Object.getOwnPropertyDescriptor(
            {
                get [propName]() {
                    try {
                        return impl.call(this);
                    } catch (err) {
                        throw sanitizeThrownError(err);
                    }
                }
            },
            propName
        ).get;

    const cloak = (wrappedFn, origFn) => {
        try {
            const origProto = Object.getPrototypeOf(origFn);
            if (origProto && Object.getPrototypeOf(wrappedFn) !== origProto) {
                Object.setPrototypeOf(wrappedFn, origProto);
            }
            const nameDesc = Object.getOwnPropertyDescriptor(origFn, 'name');
            if (nameDesc) Object.defineProperty(wrappedFn, 'name', nameDesc);
            const lenDesc = Object.getOwnPropertyDescriptor(origFn, 'length');
            if (lenDesc) Object.defineProperty(wrappedFn, 'length', lenDesc);
            let src;
            if (cloakedFns.has(origFn)) {
                src = cloakedFns.get(origFn);
            } else if (origProto && origProto !== Function.prototype && typeof origProto.toString === 'function') {
                src = origProto.toString.call(origFn);
            } else {
                src = nativeToString.call(origFn);
            }
            cloakedFns.set(wrappedFn, src);
        } catch {}
        return wrappedFn;
    };

    const defineCloakedMethod = (targetObj, propName, wrappedFn, origFn) => {
        if (!targetObj) return;
        const origDesc = Object.getOwnPropertyDescriptor(targetObj, propName);
        cloak(wrappedFn, origFn);
        Object.defineProperty(targetObj, propName, {
            value: wrappedFn,
            writable: origDesc ? Boolean(origDesc.writable) : true,
            enumerable: origDesc ? Boolean(origDesc.enumerable) : false,
            configurable: origDesc ? Boolean(origDesc.configurable) : true
        });
    };

    const defineCloakedGetter = (targetObj, propName, impl) => {
        if (!targetObj) return;
        const origDesc = Object.getOwnPropertyDescriptor(targetObj, propName);
        if (!origDesc || typeof origDesc.get !== 'function') return;
        const origGetter = origDesc.get;
        const wrappedGetter = createNativeGetterWrapper(propName, function () {
            const nativeVal = origGetter.call(this);
            return impl.call(this, nativeVal);
        });
        cloak(wrappedGetter, origGetter);
        Object.defineProperty(targetObj, propName, {
            get: wrappedGetter,
            set: origDesc.set,
            enumerable: Boolean(origDesc.enumerable),
            configurable: Boolean(origDesc.configurable)
        });
    };

    const isLocalOrPrivateHost = (rawHost) => {
        if (!rawHost || typeof rawHost !== 'string') return false;
        let host = rawHost
            .replace(/^[\\u0000-\\u0020]+|[\\u0000-\\u0020]+$/g, '')
            .replace(/[\\t\\r\\n]/g, '')
            .toLowerCase()
            .replace(/^\\[|\\]$/g, '')
            .replace(/%.*$/, '')
            .replace(/\\.+$/, '');
        if (!host) return false;
        if (OrigURL) {
            if (/^(?:0x[0-9a-f]+|\\d+)(?:\\.(?:0x[0-9a-f]+|\\d+)){0,3}$/i.test(host)) {
                try {
                    const canon = new OrigURL('http://' + host).hostname;
                    if (canon) host = canon.toLowerCase().replace(/^\\[|\\]$/g, '');
                } catch {
                    return true;
                }
            } else if (host.includes(':')) {
                try {
                    const canon6 = new OrigURL('http://[' + host + ']').hostname;
                    if (canon6) host = canon6.toLowerCase().replace(/^\\[|\\]$/g, '');
                } catch {}
            }
        }
        if (
            host === '::1' ||
            host === '::' ||
            /^(?:0+:){7}0*1$/i.test(host) ||
            /^(?:0+:){7}0+$/i.test(host) ||
            host === 'localhost' ||
            host.endsWith('.localhost') ||
            host === 'ip6-localhost' ||
            host.endsWith('.ip6-localhost') ||
            host === 'ip6-loopback' ||
            host.endsWith('.ip6-loopback')
        ) {
            return true;
        }
        if (
            host === 'local' ||
            host === 'localdomain' ||
            host === 'lan' ||
            host === 'internal' ||
            host === 'intranet' ||
            host === 'home.arpa' ||
            host.endsWith('.local') ||
            host.endsWith('.localdomain') ||
            host.endsWith('.lan') ||
            host.endsWith('.internal') ||
            host.endsWith('.intranet') ||
            host.endsWith('.home.arpa') ||
            host.endsWith('.svc') ||
            host.endsWith('.nip.io') ||
            host.endsWith('.sslip.io') ||
            host.endsWith('.xip.io') ||
            host === 'localtest.me' ||
            host.endsWith('.localtest.me') ||
            host === 'lvh.me' ||
            host.endsWith('.lvh.me') ||
            host === 'vcap.me' ||
            host.endsWith('.vcap.me')
        ) {
            return true;
        }
        if (
            /^fe[89ab][0-9a-f]:/i.test(host) ||
            /^(?:fc|fd)[0-9a-f]{2}:/i.test(host) ||
            /^ff[0-9a-f]{2}:/i.test(host) ||
            /^100:(?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,3})?|(?:0+:){3}[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){3})$/i.test(host)
        ) {
            return true;
        }
        const mappedDottedMatch = host.match(
            /^(?:(?:::(?:ffff:(?:0:)?)?)|(?:(?:0+:){5}(?:ffff|0+))|(?:64:ff9b:(?:0+:){4}|64:ff9b::)|(?:64:ff9b:1:(?:[0-9a-f]{1,4}:){0,3}:|64:ff9b:1:(?:[0-9a-f]{1,4}:){4}))(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})$/i
        );
        const mappedHexMatch = !mappedDottedMatch
            ? host.match(
                  /^(?:(?:::(?:ffff:(?:0:)?)?)|(?:(?:0+:){5}(?:ffff|0+):)|(?:64:ff9b:(?:0+:){4}|64:ff9b::)|(?:64:ff9b:1:(?:[0-9a-f]{1,4}:){0,3}:|64:ff9b:1:(?:[0-9a-f]{1,4}:){4}))([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i
              )
            : null;
        const sixToFourMatch =
            !mappedDottedMatch && !mappedHexMatch
                ? host.match(/^2002:([0-9a-f]{1,4}):([0-9a-f]{1,4})(?::|$)/i)
                : null;
        if (mappedDottedMatch) {
            host = mappedDottedMatch[1];
        } else if (mappedHexMatch) {
            const hi = parseInt(mappedHexMatch[1], 16);
            const lo = parseInt(mappedHexMatch[2], 16);
            host = ((hi >> 8) & 0xff) + '.' + (hi & 0xff) + '.' + ((lo >> 8) & 0xff) + '.' + (lo & 0xff);
        } else if (sixToFourMatch) {
            const hi = parseInt(sixToFourMatch[1], 16);
            const lo = parseInt(sixToFourMatch[2], 16);
            host = ((hi >> 8) & 0xff) + '.' + (hi & 0xff) + '.' + ((lo >> 8) & 0xff) + '.' + (lo & 0xff);
        }
        const ipv4 = host.match(/^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$/);
        if (ipv4) {
            const a = Number(ipv4[1]);
            const b = Number(ipv4[2]);
            const c = Number(ipv4[3]);
            const d = Number(ipv4[4]);
            if (a > 255 || b > 255 || c > 255 || d > 255) return false;
            if (
                a === 127 ||
                a === 0 ||
                (a === 169 && b === 254) ||
                a === 10 ||
                (a === 192 && b === 168) ||
                (a === 192 && b === 0 && c === 0) ||
                (a === 172 && b >= 16 && b <= 31) ||
                (a === 100 && b >= 64 && b <= 127) ||
                (a === 198 && (b === 18 || b === 19)) ||
                a >= 224
            ) {
                return true;
            }
        }
        return false;
    };

    const shouldAllowIceUrl = (rawUrl) => {
        if (typeof rawUrl !== 'string') return false;
        let cleaned = rawUrl.replace(/^[\\u0000-\\u0020]+|[\\u0000-\\u0020]+$/g, '').replace(/[\\t\\r\\n]/g, '');
        if (!cleaned || !/^(?:stuns?|turns?):/i.test(cleaned)) return false;
        const proto = cleaned.split(':')[0].toLowerCase() + ':';
        const normalized = 'http://' + cleaned.replace(/^(?:stuns?|turns?):(?:\\/\\/)?/i, '');
        let host = '';
        let port = proto === 'stuns:' || proto === 'turns:' ? 5349 : 3478;
        if (OrigURL) {
            try {
                const parsed = new OrigURL(normalized);
                host = parsed.hostname.replace(/^\\[|\\]$/g, '');
                if (parsed.port) port = Number(parsed.port);
            } catch {
                return false;
            }
        }
        if (!host) return false;
        if (!isLocalOrPrivateHost(host)) return true;
        if (allowedPortSet.has(port)) return true;
        if (CFG.allowSameOriginLocalDev && typeof location === 'object' && location) {
            try {
                const locHost = String(location.hostname || '').replace(/^\\[|\\]$/g, '').toLowerCase();
                const locPort = location.port ? Number(location.port) : location.protocol === 'https:' ? 443 : 80;
                if (locHost && locHost === host.toLowerCase() && locPort === port) {
                    return true;
                }
            } catch {}
        }
        return false;
    };

    const sanitizeRtcArgs = (args) => {
        if (args.length > 0) {
            args[0] = freezeRtcConfig(snapshotRtcConfig(args[0], shouldAllowIceUrl));
        }
    };

    if (typeof Function !== 'undefined' && Function.prototype && typeof Function.prototype.toString === 'function') {
        const origToStr = Function.prototype.toString;
        const patchedToStr = createNativeMethodWrapper('toString', function () {
            if (typeof this === 'function' && cloakedFns.has(this)) {
                return cloakedFns.get(this);
            }
            return origToStr.call(this);
        });
        defineCloakedMethod(Function.prototype, 'toString', patchedToStr, origToStr);
    }

    const hookedRtcProtos = new WeakSet();
    const proxiedRtcCtors = new WeakMap();
    const hookRtcConstructorsInRealm = (realmObj, realmToString) => {
        if (!realmObj || (typeof realmObj !== 'object' && typeof realmObj !== 'function')) return;
        const toStr = typeof realmToString === 'function' ? realmToString : nativeToString;
        for (const ctorName of ['RTCPeerConnection', 'mozRTCPeerConnection', 'webkitRTCPeerConnection']) {
            const OrigRTC = realmObj[ctorName];
            if (typeof OrigRTC !== 'function') continue;

            if (OrigRTC.prototype && !hookedRtcProtos.has(OrigRTC.prototype)) {
                hookedRtcProtos.add(OrigRTC.prototype);
                if (typeof OrigRTC.prototype.setConfiguration === 'function') {
                    const origSetConfig = OrigRTC.prototype.setConfiguration;
                    const wrappedSetConfig = createNativeMethodWrapper('setConfiguration', function (...args) {
                        sanitizeRtcArgs(args);
                        return applyNative(origSetConfig, this, args);
                    });
                    defineCloakedMethod(OrigRTC.prototype, 'setConfiguration', wrappedSetConfig, origSetConfig);
                }
            }

            let ProxiedRTC = proxiedRtcCtors.get(OrigRTC);
            if (!ProxiedRTC) {
                ProxiedRTC = new Proxy(OrigRTC, {
                    construct(target, args, newTarget) {
                        try {
                            sanitizeRtcArgs(args);
                            return constructNative(target, args, newTarget);
                        } catch (err) {
                            throw sanitizeThrownError(err);
                        }
                    },
                    apply(target, thisArg, args) {
                        try {
                            sanitizeRtcArgs(args);
                            return applyNative(target, thisArg, args);
                        } catch (err) {
                            throw sanitizeThrownError(err);
                        }
                    }
                });
                cloakedFns.set(ProxiedRTC, cloakedFns.has(OrigRTC) ? cloakedFns.get(OrigRTC) : toStr.call(OrigRTC));
                proxiedRtcCtors.set(OrigRTC, ProxiedRTC);
                if (OrigRTC.prototype) {
                    Object.defineProperty(OrigRTC.prototype, 'constructor', {
                        value: ProxiedRTC,
                        writable: true,
                        enumerable: false,
                        configurable: true
                    });
                }
            }
            const origCtorDesc = Object.getOwnPropertyDescriptor(realmObj, ctorName);
            Object.defineProperty(realmObj, ctorName, {
                value: ProxiedRTC,
                writable: origCtorDesc ? Boolean(origCtorDesc.writable) : true,
                enumerable: origCtorDesc ? Boolean(origCtorDesc.enumerable) : false,
                configurable: origCtorDesc ? Boolean(origCtorDesc.configurable) : true
            });
        }
    };

    hookRtcConstructorsInRealm(globalThis, nativeToString);

    const hookedRealms = new WeakSet();
    const hookSameOriginIframeRealm = (win) => {
        if (!win || (typeof win !== 'object' && typeof win !== 'function') || hookedRealms.has(win)) {
            return win;
        }
        try {
            let iframeOrigToString = nativeToString;
            if (win.Function && win.Function.prototype && typeof win.Function.prototype.toString === 'function') {
                hookedRealms.add(win);
                iframeOrigToString = win.Function.prototype.toString;
                const iframePatchedToString = createNativeMethodWrapper('toString', function () {
                    if (typeof this === 'function') {
                        if (cloakedFns.has(this)) {
                            return cloakedFns.get(this);
                        }
                        if (
                            Function.prototype !== win.Function.prototype &&
                            Function.prototype.isPrototypeOf(this)
                        ) {
                            return Function.prototype.toString.call(this);
                        }
                    }
                    return iframeOrigToString.call(this);
                });
                defineCloakedMethod(win.Function.prototype, 'toString', iframePatchedToString, iframeOrigToString);
            }
            hookRtcConstructorsInRealm(win, iframeOrigToString);
        } catch {}
        return win;
    };

    const hookFrameElementProto = (Proto) => {
        if (!Proto) return;
        defineCloakedGetter(Proto, 'contentWindow', function (cw) {
            return hookSameOriginIframeRealm(cw);
        });
        defineCloakedGetter(Proto, 'contentDocument', function (cd) {
            if (cd && cd.defaultView) {
                hookSameOriginIframeRealm(cd.defaultView);
            }
            return cd;
        });
        if (Object.getOwnPropertyDescriptor(Proto, 'getSVGDocument')) {
            const origGetSvg = Proto.getSVGDocument;
            if (typeof origGetSvg === 'function') {
                const wrappedGetSvg = createNativeMethodWrapper('getSVGDocument', function (...args) {
                    const doc = applyNative(origGetSvg, this, args);
                    if (doc && doc.defaultView) hookSameOriginIframeRealm(doc.defaultView);
                    return doc;
                });
                defineCloakedMethod(Proto, 'getSVGDocument', wrappedGetSvg, origGetSvg);
            }
        }
    };

    if (typeof HTMLIFrameElement !== 'undefined') hookFrameElementProto(HTMLIFrameElement.prototype);
    if (typeof HTMLFrameElement !== 'undefined') hookFrameElementProto(HTMLFrameElement.prototype);
    if (typeof HTMLObjectElement !== 'undefined') hookFrameElementProto(HTMLObjectElement.prototype);

    const hookInsertedSubtreeFrames = (node) => {
        if (!node || typeof node !== 'object') return;
        try {
            const tag = typeof node.tagName === 'string' ? node.tagName.toUpperCase() : '';
            if (tag === 'IFRAME' || tag === 'FRAME' || tag === 'OBJECT') {
                if (node.contentWindow) hookSameOriginIframeRealm(node.contentWindow);
            }
            if (typeof node.querySelectorAll === 'function') {
                const nested = node.querySelectorAll('iframe, frame, object');
                for (let i = 0; i < nested.length; i++) {
                    if (nested[i].contentWindow) hookSameOriginIframeRealm(nested[i].contentWindow);
                }
            }
        } catch {}
    };

    if (typeof Node !== 'undefined' && Node.prototype) {
        for (const mName of ['appendChild', 'insertBefore', 'replaceChild']) {
            const origFn = Node.prototype[mName];
            if (typeof origFn !== 'function') continue;
            const wrappedFn = createNativeMethodWrapper(mName, function (...args) {
                const res = applyNative(origFn, this, args);
                hookInsertedSubtreeFrames(args[0]);
                return res;
            });
            defineCloakedMethod(Node.prototype, mName, wrappedFn, origFn);
        }
    }
    if (typeof Element !== 'undefined' && Element.prototype) {
        for (const mName of ['append', 'prepend', 'after', 'before', 'replaceWith']) {
            const origFn = Element.prototype[mName];
            if (typeof origFn !== 'function') continue;
            const wrappedFn = createNativeMethodWrapper(mName, function (...args) {
                const res = applyNative(origFn, this, args);
                for (let i = 0; i < args.length; i++) hookInsertedSubtreeFrames(args[i]);
                return res;
            });
            defineCloakedMethod(Element.prototype, mName, wrappedFn, origFn);
        }
    }
})();`;
}

export function assertPrivateNetworkIsolationAvailable(portScanProtection, managedProxyBinding) {
    const mode = resolveNetworkPolicyMode(portScanProtection);
    if (mode === 'managed-proxy') assertManagedProxyBinding(managedProxyBinding);
    return mode;
}

const MAX_BLOCKED_HISTORY_ENTRIES = 128;
const MAX_BLOCKED_HISTORY_BYTES = 128 * 1024;
const MAX_BLOCKED_NOTIFICATIONS_PER_SECOND = 16;

function blockedDiagnosticText(value, redact = redactDiagnosticText) {
    if (value == null) return null;
    const text = String(value);
    return text.length <= 1024 ? redact(text) : '[omitted: diagnostic field too long]';
}

export async function attachZiniaoSecurityGuardsToContext(context, options = {}) {
    const portProtOpts = options.portScanProtection || {};
    const mode = assertPrivateNetworkIsolationAvailable(portProtOpts, options.managedProxyBinding);

    const limit = (value, max) => Number.isSafeInteger(value) && value >= 0 ? Math.min(value, max) : max;
    const maxHistoryEntries = limit(options.blockedHistoryMaxEntries, MAX_BLOCKED_HISTORY_ENTRIES);
    const maxHistoryBytes = limit(options.blockedHistoryMaxBytes, MAX_BLOCKED_HISTORY_BYTES);
    const maxNotifications = limit(options.blockedNotificationsPerSecond, MAX_BLOCKED_NOTIFICATIONS_PER_SECOND);
    const history = [];
    let historyBytes = 0;
    let blockedPortScanCount = 0;
    let blockedInternalSchemeCount = 0;
    let suppressedBlockedAttemptNotifications = 0;
    let notificationWindowStart = -Infinity;
    let notificationsThisWindow = 0;
    let detached = false;

    const samples = (type) => history
        .filter(({ event }) => event.type === type)
        .map(({ event }) => ({ ...event }));

    const recordBlockedAttempt = (event) => {
        if (event.type === 'internal-scheme-probe') {
            blockedInternalSchemeCount += 1;
        } else {
            blockedPortScanCount += 1;
        }
        if (detached) return;

        const sample = Object.fromEntries(Object.entries(event).map(([key, value]) => [
            key,
            typeof value === 'string'
                ? blockedDiagnosticText(value, key.endsWith('Url') ? redactUrlSecrets : redactDiagnosticText)
                : value
        ]));
        const bytes = Buffer.byteLength(JSON.stringify(sample), 'utf8');
        if (maxHistoryEntries > 0 && bytes <= maxHistoryBytes) {
            while (history.length >= maxHistoryEntries || historyBytes + bytes > maxHistoryBytes) {
                historyBytes -= history.shift().bytes;
            }
            history.push({ event: sample, bytes });
            historyBytes += bytes;
        }

        if (typeof options.onBlockedAttempt === 'function') {
            const now = performance.now();
            if (now - notificationWindowStart >= 1_000) {
                notificationWindowStart = now;
                notificationsThisWindow = 0;
            }
            if (notificationsThisWindow < maxNotifications) {
                notificationsThisWindow += 1;
                try {
                    options.onBlockedAttempt({ ...sample });
                } catch {}
            } else {
                suppressedBlockedAttemptNotifications += 1;
            }
        }
    };
    const profileId = String(options.profileId || 'default-profile');
    const portScanProtectionEnabled =
        portProtOpts.enabled !== undefined ? Boolean(portProtOpts.enabled) : true;
    const allowOAuthLoopbackCallback =
        mode === 'url-only' && portProtOpts.allowOAuthLoopbackCallback !== false;
    const dynamicAllowedPorts = new Set(
        Array.isArray(portProtOpts.allowedPorts)
            ? portProtOpts.allowedPorts
                  .map(Number)
                  .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
            : []
    );
    const allowLocalPort = (port) => {
        if (mode === 'managed-proxy') {
            const err = new Error('Camoufox managed-proxy mode requires the URL guard without local exceptions.');
            err.code = 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING';
            throw err;
        }
        const numPort = Number(port);
        if (!Number.isInteger(numPort) || numPort < 1 || numPort > 65535) {
            throw new RangeError(`Invalid local allowlist port: ${port}`);
        }
        dynamicAllowedPorts.add(numPort);
        return numPort;
    };
    const revokeLocalPort = (port) => {
        const numPort = Number(port);
        if (!Number.isInteger(numPort)) return false;
        return dynamicAllowedPorts.delete(numPort);
    };
    const getAllowedLocalPorts = () => [...dynamicAllowedPorts];
    let webrtcInitScriptAttached = false;

    // Default off on Camoufox C++ (which enforces ICE/IP isolation natively via Necko/libwebrtc prefs
    // and CAMOU_CONFIG['webrtc:ipv4']) so Function.prototype.toString, RTCPeerConnection, and DOM
    // prototypes remain 100% untouched [native code] unless explicitly opted in via injectWebRtcInitScript: true.
    if (
        options.injectWebRtcInitScript === true &&
        context &&
        typeof context.addInitScript === 'function' &&
        portProtOpts.enabled !== false
    ) {
        const webrtcInitScript = buildZiniaoWebRtcSecurityInitScript({
            enabled: true,
            allowedPorts: portProtOpts.allowedPorts || [],
            allowSameOriginLocalDev: portProtOpts.allowSameOriginLocalDev ?? false
        });
        await context.addInitScript(webrtcInitScript);
        webrtcInitScriptAttached = true;
    }

    const getStats = () => ({
        profileId,
        portScanProtectionEnabled,
        portScanProtectionMode: portScanProtectionEnabled ? mode : 'disabled',
        ...(mode === 'managed-proxy' ? { destinationIpPolicy: 'managed-proxy-unverified' } : {}),
        webrtcInitScriptAttached,
        blockedPortScanCount,
        blockedInternalSchemeCount,
        suppressedBlockedAttemptNotifications,
        blockedPortScans: samples('local-port-scan-probe'),
        blockedInternalSchemes: samples('internal-scheme-probe')
    });

    const routeHandler = async (route, request) => {
        const req =
            request ||
            (typeof route?.request === 'function' ? route.request() : route?.request) ||
            {};
        const reqUrl = typeof req.url === 'function' ? req.url() : String(req.url || '');
        const method = typeof req.method === 'function' ? req.method() || 'GET' : String(req.method || 'GET');
        const resourceType =
            typeof req.resourceType === 'function'
                ? req.resourceType() || 'other'
                : String(req.resourceType || 'other');
        let initiatorUrl = null;
        let isMainFrame = false;
        try {
            const frame = typeof req.frame === 'function' ? req.frame() : null;
            if (frame) {
                if (typeof frame.url === 'function') {
                    initiatorUrl = frame.url() || null;
                }
                isMainFrame =
                    typeof frame.parentFrame === 'function' ? frame.parentFrame() === null : true;
            } else if (typeof req.isNavigationRequest === 'function') {
                isMainFrame = Boolean(req.isNavigationRequest());
            } else {
                isMainFrame = String(resourceType).toLowerCase() === 'document';
            }
        } catch {
            initiatorUrl = null;
            isMainFrame = false;
        }

        // 1. Check internal browser scheme probing
        const schemeEval = evaluateInternalSchemeAccess(reqUrl, {
            allowedExtensionIds: options.allowedExtensionIds
        });
        if (schemeEval.shouldBlock) {
            const ev = {
                type: 'internal-scheme-probe',
                timestamp: new Date().toISOString(),
                profileId,
                initiatorUrl,
                targetUrl: reqUrl,
                method,
                resourceType,
                matchedScheme: schemeEval.matchedScheme,
                reason: `Blocked untrusted access to internal browser/extension resource "${blockedDiagnosticText(reqUrl.trim(), redactUrlSecrets)}"`
            };
            recordBlockedAttempt(ev);
            await route.abort('accessdenied');
            return;
        }

        // 2. Check localhost / private-LAN port-scan probe
        const portEval = evaluatePortScanRequest(reqUrl, {
            initiatorUrl,
            enabled: portProtOpts.enabled !== undefined ? portProtOpts.enabled : true,
            allowedPorts: [...dynamicAllowedPorts],
            allowSameOriginLocalDev: portProtOpts.allowSameOriginLocalDev ?? false
        });
        if (portEval.shouldBlock) {
            if (
                allowOAuthLoopbackCallback &&
                isTrustedOAuthLoopbackCallback(reqUrl, {
                    initiatorUrl,
                    method,
                    resourceType,
                    isMainFrame
                })
            ) {
                await route.continue();
                return;
            }
            const ev = {
                type: 'local-port-scan-probe',
                timestamp: new Date().toISOString(),
                profileId,
                initiatorUrl,
                targetUrl: reqUrl,
                method,
                resourceType,
                host: portEval.host,
                port: portEval.port,
                scope: portEval.scope,
                service: portEval.service,
                category: portEval.category,
                severity: portEval.severity,
                reason: portEval.reason
            };
            recordBlockedAttempt(ev);
            await route.abort('connectionrefused');
            return;
        }

        await route.continue();
    };

    const hasRoute = typeof context?.route === 'function';
    if (hasRoute) await context.route('**/*', routeHandler);

    return {
        get blockedPortScans() { return samples('local-port-scan-probe'); },
        get blockedInternalSchemes() { return samples('internal-scheme-probe'); },
        getStats,
        allowLocalPort,
        revokeLocalPort,
        getAllowedLocalPorts,
        detach: async () => {
            if (detached) return;
            if (hasRoute && typeof context.unroute === 'function') {
                await context.unroute('**/*', routeHandler);
            }
            detached = true;
            history.length = 0;
            historyBytes = 0;
        }
    };
}

export default {
    SENSITIVE_LOCAL_PORT_CATALOG,
    BLOCKED_INTERNAL_URL_PATTERNS,
    DEFAULT_CANVAS_SKIP_HOSTS,
    COUNTRY_METRO_COORDINATES_CATALOG,
    isLocalOrPrivateTarget,
    classifyScannedPortRisk,
    evaluatePortScanRequest,
    isTrustedOAuthLoopbackCallback,
    evaluateInternalSchemeAccess,
    computeHexHammingDistance,
    computeHashSimilarity,
    shouldSkipCanvasNoiseForHost,
    isSoftwareRasterizerRenderer,
    CanvasWebglConsistencyLedger,
    validateOsAndBrowserVersionMatch,
    resolveGeoCoordinatesWithDeterministicJitter,
    sanitizeRtcConfigurationIceServers,
    buildZiniaoWebRtcSecurityInitScript,
    attachZiniaoSecurityGuardsToContext
};
