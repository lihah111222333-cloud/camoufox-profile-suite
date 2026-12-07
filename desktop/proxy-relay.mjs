// SPDX-License-Identifier: AGPL-3.0-or-later
// Zero-dependency local loopback proxy relay for Camoufox Studio.
// - Translates local unauthenticated SOCKS5 (TCP CONNECT + UDP ASSOCIATE, RFC 1928)
//   to an upstream SOCKS5 server with RFC 1929 username/password authentication.
// - Translates local unauthenticated HTTP/CONNECT proxy to an upstream HTTP/HTTPS proxy
//   with Proxy-Authorization injection.
// Strictly binds to 127.0.0.1 on an ephemeral port and never logs credentials.

import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import net from 'node:net';
import { pipeline } from 'node:stream';
import tls from 'node:tls';

const SOCKS_VER = 0x05;
const MAX_HANDSHAKE_BUFFER_BYTES = 65536;
const IDLE_SOCKET_TIMEOUT_MS = 180_000;
const DNS_CACHE_TTL_MS = 30_000;

function configureRelaySocket(socket, onTimeout) {
    try {
        socket.setNoDelay(true);
        socket.setKeepAlive(true, 30_000);
        if (typeof onTimeout === 'function') {
            socket.setTimeout(IDLE_SOCKET_TIMEOUT_MS, onTimeout);
        }
    } catch {
        // ignore socket option errors on closing fds
    }
}

function createCachedHostResolver(rawHost) {
    const host = String(rawHost || '').trim();
    if (!host || net.isIP(host) !== 0) {
        return {
            resolve: async () => host,
            invalidate: () => {}
        };
    }
    let cachedIp = null;
    let expiresAt = 0;
    let inflight = null;

    return {
        async resolve() {
            const now = Date.now();
            if (cachedIp && now < expiresAt) return cachedIp;
            if (inflight) return inflight;
            inflight = dns.lookup(host)
                .then((res) => {
                    if (res?.address) {
                        cachedIp = res.address;
                        expiresAt = Date.now() + DNS_CACHE_TTL_MS;
                        return res.address;
                    }
                    return host;
                })
                .catch(() => host)
                .finally(() => {
                    inflight = null;
                });
            return inflight;
        },
        invalidate() {
            cachedIp = null;
            expiresAt = 0;
        }
    };
}

function readExact(socket, length, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
        if (length <= 0) {
            resolve(Buffer.alloc(0));
            return;
        }
        if (!socket.__rxBuf) socket.__rxBuf = Buffer.alloc(0);
        if (socket.__rxBuf.length >= length) {
            const head = socket.__rxBuf.subarray(0, length);
            socket.__rxBuf = socket.__rxBuf.subarray(length);
            resolve(head);
            return;
        }
        let done = false;

        const cleanup = () => {
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('error', onErr);
            socket.off('close', onClose);
        };

        const finish = (err, buf) => {
            if (done) return;
            done = true;
            cleanup();
            if (err) reject(err);
            else resolve(buf);
        };

        const timer = setTimeout(() => finish(new Error('SOCKS5 handshake timeout')), timeoutMs);

        const onData = (chunk) => {
            if (socket.__rxBuf.length + chunk.length > MAX_HANDSHAKE_BUFFER_BYTES) {
                finish(new Error('SOCKS5 handshake buffer limit exceeded'));
                return;
            }
            socket.__rxBuf = Buffer.concat([socket.__rxBuf, chunk]);
            if (socket.__rxBuf.length >= length) {
                const head = socket.__rxBuf.subarray(0, length);
                socket.__rxBuf = socket.__rxBuf.subarray(length);
                finish(null, head);
            }
        };

        const onErr = (err) => finish(err);
        const onClose = () => finish(new Error('SOCKS5 socket closed prematurely'));

        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('close', onClose);
    });
}

function drainBuffered(socket) {
    const buf = socket.__rxBuf;
    socket.__rxBuf = Buffer.alloc(0);
    return buf && buf.length > 0 ? buf : null;
}

async function readSocks5Address(socket) {
    const atypBuf = await readExact(socket, 1);
    const atyp = atypBuf[0];
    let addrRaw;
    let host;

    if (atyp === 0x01) {
        addrRaw = await readExact(socket, 4);
        host = Array.from(addrRaw).join('.');
    } else if (atyp === 0x03) {
        const lenBuf = await readExact(socket, 1);
        const nameBuf = await readExact(socket, lenBuf[0]);
        addrRaw = Buffer.concat([lenBuf, nameBuf]);
        host = nameBuf.toString('utf8');
    } else if (atyp === 0x04) {
        addrRaw = await readExact(socket, 16);
        const parts = [];
        for (let i = 0; i < 16; i += 2) {
            parts.push(addrRaw.readUInt16BE(i).toString(16));
        }
        host = parts.join(':');
    } else {
        throw new Error(`Unsupported SOCKS5 address type: ${atyp}`);
    }

    const portBuf = await readExact(socket, 2);
    const port = portBuf.readUInt16BE(0);
    return {
        atyp,
        host,
        port,
        raw: Buffer.concat([atypBuf, addrRaw, portBuf])
    };
}

function buildSocks5Reply(rep, ip = '127.0.0.1', port = 0) {
    const parts = ip.split('.').map((n) => Number.parseInt(n, 10) & 0xff);
    const buf = Buffer.alloc(10);
    buf[0] = SOCKS_VER;
    buf[1] = rep;
    buf[2] = 0x00;
    buf[3] = 0x01; // IPv4
    buf[4] = parts[0] || 0;
    buf[5] = parts[1] || 0;
    buf[6] = parts[2] || 0;
    buf[7] = parts[3] || 0;
    buf.writeUInt16BE(port & 0xffff, 8);
    return buf;
}

async function connectUpstreamSocks5(upstream, { hostResolver, activeSockets, isCancelled }) {
    const connectHost = await hostResolver.resolve();
    if (isCancelled()) {
        throw new Error('Client cancelled before upstream dial');
    }

    const socket = net.createConnection({
        host: connectHost,
        port: Number(upstream.port),
        noDelay: true,
        keepAlive: true,
        keepAliveInitialDelay: 30_000
    });
    socket.on('error', () => {});
    activeSockets.add(socket);
    socket.once('close', () => activeSockets.delete(socket));

    try {
        await new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                hostResolver.invalidate();
                socket.destroy();
                reject(new Error('Upstream SOCKS5 connect timeout'));
            }, 15000);
            const onConnect = () => {
                clearTimeout(timer);
                socket.off('error', onErr);
                resolve();
            };
            const onErr = (err) => {
                clearTimeout(timer);
                socket.off('connect', onConnect);
                hostResolver.invalidate();
                reject(err);
            };
            socket.once('connect', onConnect);
            socket.once('error', onErr);
        });

        if (isCancelled()) {
            socket.destroy();
            throw new Error('Client cancelled during upstream connect');
        }

        const hasAuth = Boolean(upstream.username || upstream.password);
        const methods = hasAuth ? [0x00, 0x02] : [0x00];
        socket.write(Buffer.from([SOCKS_VER, methods.length, ...methods]));

        const greeting = await readExact(socket, 2);
        if (greeting[0] !== SOCKS_VER || greeting[1] === 0xff) {
            socket.destroy();
            throw new Error('Upstream SOCKS5 rejected auth methods');
        }

        if (greeting[1] === 0x02) {
            const userBuf = Buffer.from(String(upstream.username || ''), 'utf8').subarray(0, 255);
            const passBuf = Buffer.from(String(upstream.password || ''), 'utf8').subarray(0, 255);
            const authReq = Buffer.concat([
                Buffer.from([0x01, userBuf.length]),
                userBuf,
                Buffer.from([passBuf.length]),
                passBuf
            ]);
            socket.write(authReq);
            const authResp = await readExact(socket, 2);
            if (authResp[1] !== 0x00) {
                socket.destroy();
                throw new Error('Upstream SOCKS5 authentication failed');
            }
        }

        if (isCancelled()) {
            socket.destroy();
            throw new Error('Client cancelled after upstream auth');
        }

        return socket;
    } catch (err) {
        try { socket.destroy(); } catch { /* ignore */ }
        throw err;
    }
}

async function readLocalSocks5Request(clientSocket) {
    const head = await readExact(clientSocket, 2);
    if (head[0] !== SOCKS_VER) {
        throw new Error('Invalid SOCKS5 version');
    }
    await readExact(clientSocket, head[1]);
    clientSocket.write(Buffer.from([SOCKS_VER, 0x00]));

    const reqHead = await readExact(clientSocket, 3);
    const cmd = reqHead[1];
    const target = await readSocks5Address(clientSocket);
    return { cmd, target };
}

async function handleSocks5Client(clientSocket, upstream, { activeSockets, activeClosers, hostResolver, blockUdp = false }) {
    activeSockets.add(clientSocket);
    clientSocket.on('error', () => {});

    let closed = false;
    let upstreamSocket = null;
    let localUdp = null;
    let upstreamUdp = null;

    const cleanup = () => {
        if (closed) return;
        closed = true;
        activeClosers.delete(cleanup);
        activeSockets.delete(clientSocket);
        try { upstreamSocket?.destroy(); } catch { /* ignore */ }
        try { clientSocket.destroy(); } catch { /* ignore */ }
        try { localUdp?.close(); } catch { /* ignore */ }
        try { upstreamUdp?.close(); } catch { /* ignore */ }
        localUdp = null;
        upstreamUdp = null;
    };

    activeClosers.add(cleanup);
    configureRelaySocket(clientSocket, cleanup);
    clientSocket.once('close', cleanup);
    clientSocket.once('error', cleanup);

    // Overlap WAN TCP + SOCKS5 auth handshake with local loopback SOCKS5 greeting
    const upstreamPromise = connectUpstreamSocks5(upstream, {
        hostResolver,
        activeSockets,
        isCancelled: () => closed || clientSocket.destroyed
    });
    upstreamPromise.catch(() => {});

    try {
        const { cmd, target } = await readLocalSocks5Request(clientSocket);
        upstreamSocket = await upstreamPromise;
        if (closed || clientSocket.destroyed) {
            cleanup();
            return;
        }
        configureRelaySocket(upstreamSocket, cleanup);
        upstreamSocket.once('error', cleanup);
        upstreamSocket.once('close', cleanup);

        if (cmd === 0x01) {
            // ---- TCP CONNECT ----
            const upstreamReq = Buffer.concat([Buffer.from([SOCKS_VER, 0x01, 0x00]), target.raw]);
            upstreamSocket.write(upstreamReq);

            const respHead = await readExact(upstreamSocket, 3);
            const bound = await readSocks5Address(upstreamSocket);
            if (respHead[1] !== 0x00) {
                try {
                    clientSocket.write(buildSocks5Reply(respHead[1]));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }

            clientSocket.write(Buffer.concat([Buffer.from([SOCKS_VER, 0x00, 0x00]), bound.raw]));
            const leftC = drainBuffered(clientSocket);
            const leftU = drainBuffered(upstreamSocket);
            if (leftC) upstreamSocket.write(leftC);
            if (leftU) clientSocket.write(leftU);
            pipeline(clientSocket, upstreamSocket, cleanup);
            pipeline(upstreamSocket, clientSocket, cleanup);
            return;
        }

        if (cmd === 0x03) {
            if (blockUdp) {
                try {
                    clientSocket.write(buildSocks5Reply(0x07));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            // ---- UDP ASSOCIATE (RFC 1928 §7) ----
            const udpAssocReq = Buffer.from([
                SOCKS_VER, 0x03, 0x00,
                0x01, 0, 0, 0, 0,
                0, 0
            ]);
            upstreamSocket.write(udpAssocReq);

            const respHead = await readExact(upstreamSocket, 3);
            const upstreamBound = await readSocks5Address(upstreamSocket);
            if (respHead[1] !== 0x00 || !upstreamBound.port) {
                try {
                    clientSocket.write(buildSocks5Reply(respHead[1] || 0x01));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }

            const rawUdpHost = (!upstreamBound.host || upstreamBound.host === '0.0.0.0' || upstreamBound.host === '::' || upstreamBound.host === '0:0:0:0:0:0:0:0')
                ? upstream.host
                : upstreamBound.host;
            const upstreamUdpHost = rawUdpHost === upstream.host
                ? await hostResolver.resolve()
                : rawUdpHost;
            if (!upstreamUdpHost || net.isIP(upstreamUdpHost) === 0) {
                // Fail-closed: never resolve an unproxied SOCKS5 UDP ASSOCIATE domain BND.ADDR via host OS DNS.
                try {
                    clientSocket.write(buildSocks5Reply(0x01));
                    clientSocket.end();
                } catch { /* ignore */ }
                cleanup();
                return;
            }
            const upstreamUdpPort = upstreamBound.port;

            localUdp = dgram.createSocket('udp4');
            upstreamUdp = dgram.createSocket(net.isIP(upstreamUdpHost) === 6 ? 'udp6' : 'udp4');

            await new Promise((resolve, reject) => {
                localUdp.once('error', reject);
                localUdp.bind(0, '127.0.0.1', () => {
                    localUdp.off('error', reject);
                    resolve();
                });
            });

            await new Promise((resolve, reject) => {
                upstreamUdp.once('error', reject);
                upstreamUdp.connect(upstreamUdpPort, upstreamUdpHost, () => {
                    upstreamUdp.off('error', reject);
                    resolve();
                });
            });

            if (closed || clientSocket.destroyed) {
                cleanup();
                return;
            }

            let clientUdpEndpoint = null;

            localUdp.on('message', (msg, rinfo) => {
                if (rinfo.address !== '127.0.0.1') return;
                if (!clientUdpEndpoint) {
                    clientUdpEndpoint = { address: rinfo.address, port: rinfo.port };
                } else if (clientUdpEndpoint.port !== rinfo.port) {
                    return;
                }
                try {
                    upstreamUdp?.send(msg);
                } catch {
                    // ignore transient send errors
                }
            });

            upstreamUdp.on('message', (msg) => {
                if (!clientUdpEndpoint) return;
                try {
                    localUdp?.send(msg, clientUdpEndpoint.port, clientUdpEndpoint.address);
                } catch {
                    // ignore transient send errors
                }
            });

            localUdp.on('error', cleanup);
            upstreamUdp.on('error', cleanup);

            const localUdpPort = localUdp.address().port;
            clientSocket.write(buildSocks5Reply(0x00, '127.0.0.1', localUdpPort));

            clientSocket.on('data', () => {});
            upstreamSocket.on('data', () => {});
            return;
        }

        try {
            clientSocket.write(buildSocks5Reply(0x07));
            clientSocket.end();
        } catch { /* ignore */ }
        cleanup();
    } catch {
        try {
            const up = await upstreamPromise.catch(() => null);
            up?.destroy();
        } catch { /* ignore */ }
        try {
            if (!clientSocket.destroyed) {
                clientSocket.write(buildSocks5Reply(0x01));
                clientSocket.end();
            }
        } catch {
            // ignore
        }
        cleanup();
    }
}

function handleHttpProxyClient(clientSocket, upstream, { activeSockets, activeClosers, hostResolver, tlsSessionBox }) {
    activeSockets.add(clientSocket);
    clientSocket.on('error', () => {});

    const authHeader = (upstream.username || upstream.password)
        ? `Proxy-Authorization: Basic ${Buffer.from(`${upstream.username || ''}:${upstream.password || ''}`).toString('base64')}\r\n`
        : '';

    let buffered = Buffer.alloc(0);
    let upstreamSocket = null;
    let closed = false;
    let connectTimer = setTimeout(() => cleanup(), 15000);

    const clearConnectTimer = () => {
        if (connectTimer) {
            clearTimeout(connectTimer);
            connectTimer = null;
        }
    };

    const cleanup = () => {
        if (closed) return;
        closed = true;
        clearConnectTimer();
        activeClosers.delete(cleanup);
        activeSockets.delete(clientSocket);
        try { upstreamSocket?.destroy(); } catch { /* ignore */ }
        try { clientSocket.destroy(); } catch { /* ignore */ }
    };

    activeClosers.add(cleanup);
    configureRelaySocket(clientSocket, cleanup);
    clientSocket.once('error', cleanup);
    clientSocket.once('close', cleanup);

    const onData = (chunk) => {
        if (buffered.length + chunk.length > MAX_HANDSHAKE_BUFFER_BYTES) {
            cleanup();
            return;
        }
        buffered = Buffer.concat([buffered, chunk]);
        const headerEnd = buffered.indexOf('\r\n\r\n');
        if (headerEnd === -1) {
            return;
        }
        clientSocket.off('data', onData);
        clientSocket.pause();

        const rawHead = buffered.subarray(0, headerEnd).toString('latin1');
        const rest = buffered.subarray(headerEnd + 4);
        buffered = Buffer.alloc(0);

        const lines = rawHead.split('\r\n');
        const isConnectTunnel = /^CONNECT\s+/i.test(lines[0] || '');
        const hasUpgrade = lines.some((l, i) => i > 0 && /^upgrade:/i.test(l));
        const forceClosePlainHttp = !isConnectTunnel && !hasUpgrade;
        const filtered = lines.filter((line, idx) => {
            if (idx === 0) return true;
            if (/^proxy-authorization:/i.test(line)) return false;
            if (forceClosePlainHttp && /^(?:connection|proxy-connection):/i.test(line)) return false;
            return true;
        });
        const connHeaders = forceClosePlainHttp ? 'Connection: close\r\nProxy-Connection: close\r\n' : '';
        const injected = `${filtered.join('\r\n')}\r\n${authHeader}${connHeaders}\r\n`;

        void (async () => {
            const connectHost = await hostResolver.resolve();
            if (closed || clientSocket.destroyed) {
                cleanup();
                return;
            }
            const isTlsUpstream = String(upstream.kind || '').toLowerCase() === 'https';
            const connectEvent = isTlsUpstream ? 'secureConnect' : 'connect';
            upstreamSocket = isTlsUpstream
                ? tls.connect({
                    host: connectHost,
                    port: Number(upstream.port),
                    servername: net.isIP(upstream.host) ? undefined : upstream.host,
                    noDelay: true,
                    keepAlive: true,
                    keepAliveInitialDelay: 30_000,
                    ...(tlsSessionBox.session ? { session: tlsSessionBox.session } : {})
                })
                : net.createConnection({
                    host: connectHost,
                    port: Number(upstream.port),
                    noDelay: true,
                    keepAlive: true,
                    keepAliveInitialDelay: 30_000
                });
            activeSockets.add(upstreamSocket);
            upstreamSocket.once('close', () => activeSockets.delete(upstreamSocket));
            configureRelaySocket(upstreamSocket, cleanup);

            if (isTlsUpstream) {
                upstreamSocket.once('session', (sess) => {
                    tlsSessionBox.session = sess;
                });
            }

            upstreamSocket.once(connectEvent, () => {
                clearConnectTimer();
                if (closed || clientSocket.destroyed) {
                    cleanup();
                    return;
                }
                upstreamSocket.write(Buffer.from(injected, 'latin1'));
                if (rest.length > 0) upstreamSocket.write(rest);
                clientSocket.resume();
                pipeline(clientSocket, upstreamSocket, cleanup);
                pipeline(upstreamSocket, clientSocket, cleanup);
            });
            upstreamSocket.once('error', () => {
                hostResolver.invalidate();
                cleanup();
            });
            upstreamSocket.once('close', cleanup);
        })().catch(cleanup);
    };

    clientSocket.on('data', onData);
}

/**
 * Start a local loopback proxy relay for a single browser profile session.
 * Returns `{ host: '127.0.0.1', port, kind, udpSupported, close() }`.
 */
export async function startLocalProxyRelay(proxy, { blockUdp = false } = {}) {
    if (!proxy || !proxy.host || !proxy.port || proxy.kind === 'wireguard') {
        return null;
    }

    const kind = String(proxy.kind || 'http').toLowerCase();
    const isSocks5 = kind === 'socks5' || kind === 'socks5h';
    const isHttp = kind === 'http' || kind === 'https';

    if (!isSocks5 && !isHttp) {
        return null;
    }

    const activeSockets = new Set();
    const activeClosers = new Set();
    // upstream 可变：隧道/代理会"假活"（上一秒可用、下一秒 rep=1），支持热切换而不用重启浏览器。
    // 只在“新连接”上生效，已在传输中的连接保持原路径，避免把正在跑的页面打断。
    let hostResolver = createCachedHostResolver(proxy.host);
    const tlsSessionBox = { session: null };

    // Pre-warm DNS resolution of upstream gateway asynchronously on relay creation
    void hostResolver.resolve();

    const server = net.createServer((socket) => {
        socket.on('error', () => {});
        if (isSocks5) {
            void handleSocks5Client(socket, proxy, {
                activeSockets,
                activeClosers,
                hostResolver,
                blockUdp
            });
        } else {
            handleHttpProxyClient(socket, proxy, {
                activeSockets,
                activeClosers,
                hostResolver,
                tlsSessionBox
            });
        }
    });
    server.on('error', () => {});

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            server.off('error', reject);
            resolve();
        });
    });

    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    return {
        host: '127.0.0.1',
        port,
        kind: isSocks5 ? 'socks5' : 'http',
        udpSupported: isSocks5 && !blockUdp,
        /** 热切换上游代理（无需重启浏览器）；返回是否接受 */
        setUpstream: (next) => {
            if (!next || !next.host || !next.port) return false;
            const nextKind = String(next.kind || 'http').toLowerCase();
            const nextIsSocks = nextKind === 'socks5' || nextKind === 'socks5h';
            if (nextIsSocks !== isSocks5) return false; // 协议必须一致，否则要重建监听
            Object.assign(proxy, {
                host: next.host,
                port: Number(next.port),
                kind: next.kind,
                username: next.username ?? null,
                password: next.password ?? null
            });
            // Reset cached TLS session ticket when switching upstreams so the new server never receives a stale ticket.
            tlsSessionBox.session = null;
            // 连接处理器每条新连接都会读取这两个变量，所以重新绑定即可生效
            hostResolver = createCachedHostResolver(proxy.host);
            void hostResolver.resolve();
            return true;
        },
        close: () => {
            for (const closeFn of [...activeClosers]) {
                try { closeFn(); } catch { /* ignore */ }
            }
            activeClosers.clear();
            for (const sock of activeSockets) {
                try { sock.destroy(); } catch { /* ignore */ }
            }
            activeSockets.clear();
            try { server.close(); } catch { /* ignore */ }
        }
    };
}
