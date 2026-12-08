/**
 * farm/core/proxy-pool.js
 * 出口代理健康检查、轮换与掉线自动摘除池。
 *
 * 解决的问题：
 *   旧实现只是 `proxyPool[index % proxyPool.length]`，某条出口手机掉线（REFUSED / curl 000）
 *   后会把后面整段任务全部打挂，且没有自动切换、冷却恢复和最小健康池告警。
 *
 * 支持两种来源（也可混用）：
 *   1. 静态出口列表（`--proxy` / `FARM_PROXIES` / 代理文件）
 *   2. 可选动态补池回调 `refill({ country, excludeIds })`（用于接 netd-edge TunnelPool）
 */

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { parseProxyAddress } from '../../../fingerprint/src/utils/proxy-protocol.js';

const execFileAsync = promisify(execFile);

const DEFAULT_PROBE_URLS = Object.freeze([
    'https://api.ipify.org',
    'https://1.1.1.1/cdn-cgi/trace'
]);

const DEFAULT_MIN_HEALTHY = 3;

/**
 * 将代理条目的 scheme 转为浏览器（Camoufox/Firefox/Playwright）可识别格式。
 * curl 认 socks5h://，但 Firefox/Camoufox 不认 socks5h://，必须规范化为 socks5://。
 */
export function toBrowserProxyUrl(url) {
    if (!url) return null;
    return String(url).replace(/^socks5h:\/\//i, 'socks5://');
}

/** 仅对 URL userinfo 中会破坏 authority 解析的字符做转义，保留 `+`（如 scanner+SN） */
function encodeUserinfoPart(value) {
    return encodeURIComponent(String(value ?? '')).replace(/%2B/gi, '+');
}

export function normalizeProxyEntry(raw, index = 0) {
    if (!raw) return null;
    if (typeof raw === 'object') {
        const host = raw.host || raw.ip || '';
        const port = raw.port ? String(raw.port) : '';
        if (!host || !port) return null;
        const type = String(raw.type || raw.kind || raw.protocol || 'http').toLowerCase();
        const username = raw.username || '';
        const password = raw.password || '';
        const auth = username ? `${encodeUserinfoPart(username)}:${encodeUserinfoPart(password)}@` : '';
        const hostFmt = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
        const url = raw.url || raw.entry || `${type}://${auth}${hostFmt}:${port}`;
        return {
            id: raw.id || raw.sn || (username ? `${username}@${host}:${port}` : `proxy-${index}-${host}:${port}`),
            url,
            browserUrl: toBrowserProxyUrl(url),
            type: type === 'socks5h' ? 'socks5' : type,
            ip: host,
            port,
            username,
            password,
            country: raw.country ? String(raw.country).toUpperCase() : null,
            sn: raw.sn || null,
            raw: url
        };
    }

    const parsed = parseProxyAddress(String(raw));
    if (!parsed) return null;
    const rawType = String(parsed.type || 'http').toLowerCase();
    const auth = parsed.username
        ? `${encodeUserinfoPart(parsed.username)}:${encodeUserinfoPart(parsed.password || '')}@`
        : '';
    const url = `${rawType}://${auth}${parsed.ip}:${parsed.port}`;
    return {
        id: parsed.username ? `${parsed.username}@${parsed.ip}:${parsed.port}` : `proxy-${index}-${parsed.ip}:${parsed.port}`,
        url,
        browserUrl: toBrowserProxyUrl(url),
        type: rawType === 'socks5h' ? 'socks5' : rawType,
        ip: parsed.ip,
        port: parsed.port,
        username: parsed.username || '',
        password: parsed.password || '',
        country: null,
        sn: null,
        raw: url
    };
}

/** 隐藏代理串里的口令，避免打进日志和账本 */
export function redactProxyUrl(url) {
    if (!url) return '';
    return String(url).replace(/([a-z0-9+.-]+:\/\/)([^:@/]+)(?::([^@/]*))?@/i, '$1$2:***@');
}

/**
 * 默认健康探针：通过 curl 走指定代理访问探活地址，确认出口真正可通且返回有效出口 IP。
 * 区分 HTTP 000 / 连接被拒 / 超时 等隧道掉线与目标站 403。
 */
export async function probeProxyWithCurl(entry, {
    probeUrls = DEFAULT_PROBE_URLS,
    timeoutMs = 10_000
} = {}) {
    const proxyUrl = typeof entry === 'string' ? entry : entry?.url;
    if (!proxyUrl) return { ok: false, reason: 'empty_proxy', exitIp: null, latencyMs: 0 };

    // curl 用 socks5h 走远端 DNS，避免本机 DNS 污染
    const curlProxy = proxyUrl.replace(/^socks5:\/\//i, 'socks5h://');
    const started = Date.now();
    let lastReason = 'probe_failed';

    for (const targetUrl of probeUrls) {
        try {
            const maxSec = Math.max(2, Math.ceil(timeoutMs / 1000));
            const { stdout } = await execFileAsync(
                'curl',
                ['-sS', '-m', String(maxSec), '--connect-timeout', String(Math.min(maxSec, 6)), '--proxy', curlProxy, '-w', '\n%{http_code}', targetUrl],
                { encoding: 'utf8', timeout: timeoutMs + 2000 }
            );
            const lines = String(stdout || '').trim().split('\n');
            const httpCode = Number(lines.pop() || 0);
            const body = lines.join('\n').trim();
            if (httpCode >= 200 && httpCode < 400) {
                const ipMatch = body.match(/^ip=([^\s]+)/m) || body.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
                return {
                    ok: true,
                    httpCode,
                    exitIp: ipMatch ? ipMatch[1] : null,
                    latencyMs: Date.now() - started
                };
            }
            lastReason = `http_${httpCode}`;
        } catch (err) {
            const msg = String(err?.stderr || err?.message || err);
            if (/refused/i.test(msg)) lastReason = 'connection_refused';
            else if (/timed out|28/i.test(msg)) lastReason = 'timeout';
            else if (/could not resolve/i.test(msg)) lastReason = 'dns_failed';
            else lastReason = msg.split('\n')[0].slice(0, 120);
        }
    }

    return { ok: false, reason: lastReason, exitIp: null, latencyMs: Date.now() - started };
}

/** 判定一个运行时错误是否属于「出口隧道掉线 / 代理故障」，而非站点业务失败 */
export function isProxyTransportError(err) {
    const msg = String(err?.message || err || '').toLowerCase();
    return /err_proxy|err_tunnel|err_connection_refused|econnrefused|econnreset|etimedout|socket hang up|socks|proxy connection failed|ns_error_proxy|ns_error_connection_refused|ns_error_net_reset|ns_error_net_timeout|exit_dead/.test(msg);
}

export class ProxyPool {
    /**
     * @param {object} opts
     * @param {Array<string|object>} [opts.proxies]
     * @param {Function} [opts.probe]          async (entry) => { ok, exitIp?, reason?, latencyMs? }
     * @param {Function} [opts.refill]         async ({ country, excludeIds }) => entry | null
     * @param {Function} [opts.release]        async (entry) => void
     * @param {number}   [opts.healthCheckTtlMs=60000]  健康缓存有效期
     * @param {number}   [opts.cooldownMs=120000]       掉线冷却期（期内不复用）
     * @param {number}   [opts.maxConsecutiveFailures=2] 连续失败达到此值进入冷却
     * @param {number}   [opts.minHealthy=3]            建议最小健康出口数（低于此值打告警）
     * @param {Function} [opts.log]
     */
    constructor(opts = {}) {
        this.probe = opts.probe || probeProxyWithCurl;
        this.refill = opts.refill || null;
        this.releaseHook = opts.release || null;
        this.healthCheckTtlMs = Number(opts.healthCheckTtlMs ?? 60_000);
        this.cooldownMs = Number(opts.cooldownMs ?? 120_000);
        this.maxConsecutiveFailures = Math.max(1, Number(opts.maxConsecutiveFailures ?? 2));
        this.minHealthy = Math.max(1, Number(opts.minHealthy ?? DEFAULT_MIN_HEALTHY));
        this.log = opts.log || (() => {});
        this.now = opts.now || (() => Date.now());

        this.slots = [];
        this._cursor = 0;

        for (const [idx, raw] of (opts.proxies || []).entries()) {
            this.addProxy(raw, idx);
        }
    }

    addProxy(raw, idx = this.slots.length) {
        const entry = normalizeProxyEntry(raw, idx);
        if (!entry) return null;
        if (this.slots.some((s) => s.entry.url === entry.url)) return null;
        const slot = {
            entry,
            status: 'unknown', // unknown | healthy | cooldown | retired
            consecutiveFailures: 0,
            lastCheckedAt: 0,
            cooldownUntil: 0,
            exitIp: null,
            lastError: null,
            inFlight: 0,
            totalUses: 0
        };
        this.slots.push(slot);
        return slot;
    }

    size() {
        return this.slots.length;
    }

    stats() {
        const now = this.now();
        let healthy = 0;
        let cooldown = 0;
        let unknown = 0;
        let retired = 0;
        const items = this.slots.map((s) => {
            const cooling = s.status === 'cooldown' && s.cooldownUntil > now;
            const effectiveStatus = cooling ? 'cooldown' : (s.status === 'cooldown' ? 'unknown' : s.status);
            if (effectiveStatus === 'healthy') healthy += 1;
            else if (effectiveStatus === 'cooldown') cooldown += 1;
            else if (effectiveStatus === 'retired') retired += 1;
            else unknown += 1;
            return {
                id: s.entry.id,
                url: redactProxyUrl(s.entry.url),
                country: s.entry.country,
                status: effectiveStatus,
                exitIp: s.exitIp,
                failures: s.consecutiveFailures,
                inFlight: s.inFlight,
                lastError: s.lastError
            };
        });
        return {
            total: this.slots.length,
            healthy,
            cooldown,
            unknown,
            retired,
            belowMinimum: healthy < this.minHealthy,
            minHealthy: this.minHealthy,
            items
        };
    }

    /** 并发对全池执行一次健康探活，返回摘要 */
    async checkAll({ concurrency = 4 } = {}) {
        if (this.slots.length === 0) return this.stats();
        const queue = [...this.slots];
        const worker = async () => {
            while (queue.length > 0) {
                const slot = queue.shift();
                if (!slot || slot.status === 'retired') continue;
                await this._probeSlot(slot);
            }
        };
        const lanes = Math.max(1, Math.min(concurrency, this.slots.length));
        await Promise.all(Array.from({ length: lanes }, worker));
        const st = this.stats();
        if (st.healthy < this.minHealthy) {
            this.log(`[proxy-pool] 警告: 当前健康出口仅 ${st.healthy}/${st.total} 条（建议 >= ${this.minHealthy} 条以防单线掉线打断批次）`);
        }
        return st;
    }

    async _probeSlot(slot) {
        const res = await this.probe(slot.entry);
        const now = this.now();
        slot.lastCheckedAt = now;
        if (res?.ok) {
            slot.status = 'healthy';
            slot.consecutiveFailures = 0;
            slot.cooldownUntil = 0;
            slot.exitIp = res.exitIp || slot.exitIp;
            slot.lastError = null;
            return true;
        }
        slot.consecutiveFailures += 1;
        slot.lastError = res?.reason || 'probe_failed';
        slot.status = 'cooldown';
        slot.cooldownUntil = now + this.cooldownMs;
        this.log(`[proxy-pool] 出口不健康，进入冷却 ${Math.round(this.cooldownMs / 1000)}s: ${redactProxyUrl(slot.entry.url)} (${slot.lastError})`);
        return false;
    }

    /**
     * 轮换挑选一条健康出口：
     *   1) 跳过冷却中 / 已退役 / excludeIds 里的出口
     *   2) 优先匹配 country（若出口未标注国家则视为通用）
     *   3) 超过 healthCheckTtlMs 的出口在签出前即时探活，不健康立即顺延下一条
     *   4) 全部耗尽时若配置了 refill 回调，尝试动态拉新出口补池
     */
    async acquire({ country = null, excludeIds = new Set(), verify = true } = {}) {
        const cc = country ? String(country).toUpperCase() : null;
        const excluded = excludeIds instanceof Set ? excludeIds : new Set(excludeIds || []);
        const now = this.now();

        const candidates = this._orderedCandidates(cc, excluded, now);
        for (const slot of candidates) {
            const stale = !slot.lastCheckedAt || (now - slot.lastCheckedAt) >= this.healthCheckTtlMs;
            if (verify && (slot.status !== 'healthy' || stale)) {
                const ok = await this._probeSlot(slot);
                if (!ok) continue;
            }
            slot.inFlight += 1;
            slot.totalUses += 1;
            const chosenIdx = this.slots.indexOf(slot);
            if (chosenIdx >= 0 && this.slots.length > 0) {
                this._cursor = (chosenIdx + 1) % this.slots.length;
            }
            return {
                id: slot.entry.id,
                url: slot.entry.url,
                browserUrl: slot.entry.browserUrl || toBrowserProxyUrl(slot.entry.url),
                entry: slot.entry,
                exitIp: slot.exitIp,
                proxyString: slot.entry.browserUrl || toBrowserProxyUrl(slot.entry.url),
                slot
            };
        }

        if (typeof this.refill === 'function') {
            const created = await this.refill({
                country: cc,
                excludeIds: new Set([...excluded, ...this.slots.map((s) => s.entry.id)])
            });
            if (created) {
                const slot = this.addProxy(created);
                if (slot) {
                    const ok = verify ? await this._probeSlot(slot) : true;
                    if (ok) {
                        slot.status = 'healthy';
                        slot.inFlight += 1;
                        slot.totalUses += 1;
                        return {
                            id: slot.entry.id,
                            url: slot.entry.url,
                            browserUrl: slot.entry.browserUrl || toBrowserProxyUrl(slot.entry.url),
                            entry: slot.entry,
                            exitIp: slot.exitIp,
                            proxyString: slot.entry.browserUrl || toBrowserProxyUrl(slot.entry.url),
                            slot
                        };
                    }
                }
            }
        }

        return null;
    }

    _orderedCandidates(country, excluded, now) {
        const len = this.slots.length;
        if (len === 0) return [];
        const start = this._cursor % len;

        const matching = [];
        const generic = [];
        for (let offset = 0; offset < len; offset += 1) {
            const slot = this.slots[(start + offset) % len];
            if (slot.status === 'retired') continue;
            if (excluded.has(slot.entry.id) || excluded.has(slot.entry.url)) continue;
            if (slot.status === 'cooldown' && slot.cooldownUntil > now) continue;
            if (country && slot.entry.country && slot.entry.country !== country) continue;
            if (country && slot.entry.country === country) matching.push(slot);
            else generic.push(slot);
        }
        // 并发签出时优先挑空闲（inFlight 最小）出口，避免多任务撞到同一条线路
        const byLoad = (a, b) => (a.inFlight - b.inFlight) || (a.totalUses - b.totalUses);
        matching.sort(byLoad);
        generic.sort(byLoad);
        return [...matching, ...generic];
    }

    /** 正常归还出口 */
    release(lease) {
        const slot = lease?.slot;
        if (!slot) return;
        slot.inFlight = Math.max(0, slot.inFlight - 1);
    }

    /** 标记某条出口在任务执行中发生掉线/传输失败，达到阈值立即摘除进入冷却 */
    reportFailure(lease, reason = 'transport_error', { immediate = false } = {}) {
        const slot = lease?.slot;
        if (!slot) return;
        slot.inFlight = Math.max(0, slot.inFlight - 1);
        slot.consecutiveFailures += 1;
        slot.lastError = String(reason || 'transport_error').slice(0, 120);
        if (immediate || slot.consecutiveFailures >= this.maxConsecutiveFailures) {
            slot.status = 'cooldown';
            slot.cooldownUntil = this.now() + this.cooldownMs;
            this.log(`[proxy-pool] 出口运行时掉线，已摘除冷却 ${Math.round(this.cooldownMs / 1000)}s: ${redactProxyUrl(slot.entry.url)} (${slot.lastError})`);
        }
    }

    reportSuccess(lease) {
        const slot = lease?.slot;
        if (!slot) return;
        slot.inFlight = Math.max(0, slot.inFlight - 1);
        slot.consecutiveFailures = 0;
        slot.status = 'healthy';
        slot.lastCheckedAt = this.now();
        slot.lastError = null;
    }

    async close() {
        if (typeof this.releaseHook !== 'function') return;
        for (const slot of this.slots) {
            try { await this.releaseHook(slot.entry); } catch { /* best-effort */ }
        }
    }
}

export default {
    ProxyPool,
    normalizeProxyEntry,
    toBrowserProxyUrl,
    redactProxyUrl,
    probeProxyWithCurl,
    isProxyTransportError
};
