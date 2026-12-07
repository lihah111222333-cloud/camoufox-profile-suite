// SPDX-License-Identifier: AGPL-3.0-or-later
//
// mailbox-reader.mjs —— 邮箱池的取信通道：从 Cloudflare Worker + KV 拉验证码。
//
// 契约（与 worker 端 index.js 严格一致）：
//   GET {baseUrl}/?secret=<INGEST_SECRET>&to=<address>&since=<ms>&limit=<n>
//   200 {to, count, items:[{ts,to,from,subject,codes:[...],text}]}
//   403 secret 不符
//
// 为什么不用 IMAP / 不用转发到自己 Gmail：
//   catch-all 转发到同账号 Gmail 会形成回环（同域再投一次），而且 Gmail 侧没有
//   「按收件地址 + 时间戳」的可程序化查询。Worker 直接落 KV 是唯一同时满足
//   「按地址取」「按时间戳取」「无回环」的形态。
//
// 关键设计：
//   · sinceTs 是硬边界，只认 `ts >= since`，避免读到上一封的历史验证码；
//   · matcher 支持 RegExp / 函数，用来过滤掉非本次业务的码；
//   · 轮询到 timeoutMs 仍无命中返回 null（不抛），由 flow 决定重试还是放弃。

const DEFAULT_POLL_MS = 3000;

function pickCode(item, matcher) {
    const codes = Array.isArray(item?.codes) ? item.codes : [];
    if (!codes.length) return null;
    if (!matcher) return { code: String(codes[0]), source: 'codes' };
    if (matcher instanceof RegExp) {
        for (const c of codes) {
            matcher.lastIndex = 0; // 带 g 标志的 RegExp 复用会漏判
            if (matcher.test(String(c))) return { code: String(c), source: 'regexp' };
        }
        return null;
    }
    if (typeof matcher === 'function') {
        for (const c of codes) if (matcher(String(c), item)) return { code: String(c), source: 'fn' };
        return null;
    }
    return { code: String(codes[0]), source: 'codes' };
}

/**
 * @param {object} opts
 * @param {string} opts.baseUrl   worker 地址，如 https://mcbql3-mail.zampanico176.workers.dev
 * @param {string} opts.secret    INGEST_SECRET
 * @param {number} [opts.pollMs]  轮询间隔（默认 3000ms）
 * @param {Function} [opts.fetchImpl]
 * @param {Function} [opts.log]
 */
export function createWorkerMailboxReader({ baseUrl, secret, pollMs = DEFAULT_POLL_MS, fetchImpl, log = () => {} } = {}) {
    if (!baseUrl) throw Object.assign(new Error('缺少 baseUrl（worker 地址）'), { code: 'MAILBOX_READER_CONFIG' });
    if (!secret) throw Object.assign(new Error('缺少 secret（INGEST_SECRET）'), { code: 'MAILBOX_READER_CONFIG' });
    const doFetch = fetchImpl || globalThis.fetch;
    if (typeof doFetch !== 'function') throw Object.assign(new Error('当前运行时没有 fetch'), { code: 'MAILBOX_READER_CONFIG' });
    const root = String(baseUrl).replace(/\/+$/, '');

    async function query({ address, sinceTs, limit = 20 }) {
        const u = new URL(root + '/');
        u.searchParams.set('secret', secret);
        u.searchParams.set('to', String(address || '').toLowerCase());
        u.searchParams.set('since', String(Number(sinceTs) || 0));
        u.searchParams.set('limit', String(limit));
        const res = await doFetch(u, { method: 'GET', headers: { accept: 'application/json' } });
        const text = await res.text();
        if (res.status === 403) {
            throw Object.assign(new Error('worker 拒绝：secret 不符'), { code: 'MAILBOX_READER_FORBIDDEN' });
        }
        if (!res.ok) {
            throw Object.assign(new Error(`worker ${res.status}: ${text.slice(0, 200)}`), {
                code: 'MAILBOX_READER_HTTP', status: res.status,
            });
        }
        try {
            return JSON.parse(text);
        } catch {
            throw Object.assign(new Error(`worker 返回非 JSON：${text.slice(0, 200)}`), { code: 'MAILBOX_READER_BAD_JSON' });
        }
    }

    return {
        name: 'worker-mailbox-reader',
        query,

        /** flow 的 emailOtp 契约：({address, sinceTs, matcher, timeoutMs}) → {code,...} | null */
        async readMailbox({ address, sinceTs, matcher = null, timeoutMs = 120000 } = {}) {
            const since = Number(sinceTs) || 0;
            const budget = Number(timeoutMs);
            const deadline = Date.now() + (Number.isFinite(budget) && budget >= 0 ? budget : 120000);
            let lastCount = 0;
            for (;;) {
                const body = await query({ address, sinceTs: since });
                const items = Array.isArray(body?.items) ? body.items : [];
                lastCount = items.length;
                const sorted = [...items].sort((a, b) => Number(b?.ts || 0) - Number(a?.ts || 0));
                for (const item of sorted) {
                    const hit = pickCode(item, matcher);
                    if (hit) {
                        log(`[mailbox] ${address} 命中验证码 ${hit.code}（subject=${item?.subject || ''} ts=${item?.ts}）`);
                        return {
                            code: hit.code,
                            codes: Array.isArray(item?.codes) ? item.codes : [],
                            messageId: `${address}:${item?.ts}`,
                            receivedAt: Number(item?.ts || Date.now()),
                            subject: item?.subject || '',
                            from: item?.from || '',
                        };
                    }
                }
                if (Date.now() >= deadline) {
                    log(`[mailbox] ${address} 超时未取到验证码（since=${since} items=${lastCount}）`);
                    return null;
                }
                await new Promise((r) => setTimeout(r, pollMs));
            }
        },
    };
}

export default createWorkerMailboxReader;

// ── 自检 CLI ────────────────────────────────────────────────────────────────
// node farm/core/adapters/mailbox-reader.mjs --to dev@mcbql3.cc --since 0 --wait 0
// 环境变量：MAILBOX_WORKER_URL / MAILBOX_INGEST_SECRET
if (import.meta.url === `file://${process.argv[1]}`) {
    const argv = process.argv.slice(2);
    const arg = (k, d = null) => {
        const i = argv.indexOf('--' + k);
        return i >= 0 && argv[i + 1] ? argv[i + 1] : d;
    };
    const to = arg('to');
    const since = Number(arg('since', 0)) || 0;
    const limit = Number(arg('limit', 20)) || 20;
    const baseUrl = arg('url', process.env.MAILBOX_WORKER_URL);
    const secret = arg('secret', process.env.MAILBOX_INGEST_SECRET);
    if (!to || !baseUrl || !secret) {
        console.error('用法: node farm/core/adapters/mailbox-reader.mjs --to <address> [--since ms] [--limit n]');
        console.error('需要 MAILBOX_WORKER_URL 与 MAILBOX_INGEST_SECRET（或 --url/--secret）');
        process.exit(2);
    }
    try {
        const reader = createWorkerMailboxReader({ baseUrl, secret, log: console.log });
        const body = await reader.query({ address: to, sinceTs: since, limit });
        console.log(JSON.stringify(body, null, 2));
    } catch (e) {
        console.error('读取失败:', e.code || '', e.message);
        process.exit(1);
    }
}
