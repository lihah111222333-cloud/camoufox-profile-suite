// SPDX-License-Identifier: AGPL-3.0-or-later
//
// mailbox-reader.mjs —— 邮箱池的取信通道：从 Cloudflare Worker + KV 拉验证码。
//
// 契约（与 worker 端 index.js 严格一致）：
//   GET {baseUrl}/?secret=<INGEST_SECRET>&to=<address>&since=<ms>&limit=<n>
//   200 {to, count, items:[{ts,to,from,subject,codes,codeDetails,plain,html}]}
//   403 secret 不符
//
// 为什么不用 IMAP / 不用转发到自己 Gmail：
//   catch-all 转发到同账号 Gmail 会形成回环（同域再投一次），而且 Gmail 侧没有
//   「按收件地址 + 时间戳」的可程序化查询。
//
// 取码纪律（2026-12-07 外部复核采纳）：
//   · sinceTs 是硬下界，但调用方应从「点击发码之前」打点并留 10s 时钟冗余；
//   · excludeIds 做同址重发去重：点击前快照已有 messageId，只接受新增的那封；
//   · 超时返回 {code:null, reason, evidence} 而不是裸 null，
//     evidence 里带 readerStatus / rawMailCount / matchedCodeCount，
//     供池子区分「链路异常」「有信没提出码」「真没收到信」，避免误判邮箱死亡。

const DEFAULT_POLL_MS = 3000;
const DEFAULT_TIMEOUT_MS = 120000;

function msgId(address, item) {
    return `${String(address || '').toLowerCase()}:${Number(item?.ts || 0)}`;
}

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

    async function query({ address, sinceTs, limit = 20 } = {}) {
        const u = new URL(root + '/');
        u.searchParams.set('secret', secret);
        u.searchParams.set('to', String(address || '').toLowerCase());
        u.searchParams.set('since', String(Number(sinceTs) || 0));
        u.searchParams.set('limit', String(limit));
        let res;
        try {
            res = await doFetch(u, { method: 'GET', headers: { accept: 'application/json' } });
        } catch (e) {
            throw Object.assign(new Error(`worker 不可达: ${e?.message || e}`), { code: 'MAILBOX_READER_UNREACHABLE' });
        }
        const text = await res.text();
        if (res.status === 403) {
            throw Object.assign(new Error('worker 拒绝：secret 不符'), { code: 'MAILBOX_READER_FORBIDDEN', status: 403 });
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

        /** 当前该地址已有的 messageId 快照（发码前调用，用于同址重发去重） */
        async snapshot({ address, limit = 50 } = {}) {
            const body = await query({ address, sinceTs: 0, limit });
            const items = Array.isArray(body?.items) ? body.items : [];
            return items.map((it) => msgId(address, it));
        },

        /**
         * magic-link 型取信：figma 实测只发「Verify your email address」链接，不发 6 位码。
         * 命中条件是「邮件里出现匹配的链接」而不是「出现验证码」。
         */
        async readLink({ address, sinceTs, linkMatch = null, excludeIds = [], fromMatch = null, timeoutMs } = {}) {
            const since = Number(sinceTs) || 0;
            const budget = Number(timeoutMs);
            const deadline = Date.now() + (Number.isFinite(budget) && budget >= 0 ? budget : DEFAULT_TIMEOUT_MS);
            const seen = new Set((excludeIds || []).map(String));
            const re = linkMatch instanceof RegExp ? linkMatch : (linkMatch ? new RegExp(linkMatch, 'i') : null);
            let rawMailCount = 0;

            for (;;) {
                const body = await query({ address, sinceTs: since });
                const items = Array.isArray(body?.items) ? body.items : [];
                rawMailCount = items.length;
                const fresh = items
                    .filter((it) => !seen.has(msgId(address, it)))
                    .filter((it) => !fromMatch || fromMatch.test(String(it?.from || '')))
                    .sort((a, b) => Number(b?.ts || 0) - Number(a?.ts || 0));

                for (const item of fresh) {
                    // &amp; 可能被编码多次（实测对方模板里就有 &amp;amp;），循环解码到稳定为止
                    // 邮件里的链接可能被编码多次，而且实体类型不止 &amp;：
                    // notion 实测是 &#37;（= %），只解 &amp; 会把 state=...%3A... 变成乱码，链接直接 400。
                    const decodeEntities = (u) => {
                        let s = String(u || '');
                        for (let i = 0; i < 4; i++) {
                            const next = s
                                .replace(/&amp;/gi, '&')
                                .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(Number(d)))
                                .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
                            if (next === s) break;
                            s = next;
                        }
                        return s;
                    };
                    const links = (Array.isArray(item?.links) ? item.links : []).map(decodeEntities);
                    const link = re ? links.find((u) => re.test(u)) : links[0];
                    if (link) {
                        log(`[mailbox] ${address} 命中链接 ${link.slice(0, 90)}（subject=${item?.subject || ''}）`);
                        return {
                            link: String(link).replace(/&amp;/g, '&'),
                            links,
                            messageId: msgId(address, item),
                            receivedAt: Number(item?.ts || Date.now()),
                            subject: item?.subject || '',
                            from: item?.from || '',
                        };
                    }
                }

                if (Date.now() >= deadline) {
                    log(`[mailbox] ${address} 超时未取到链接（since=${since} 原始来信=${rawMailCount} 去重后=${fresh.length}）`);
                    const anyLinks = fresh.flatMap((it) => (Array.isArray(it?.links) ? it.links : []));
                    return {
                        link: null,
                        reason: rawMailCount > 0 ? 'LINK_MISS' : 'MAILBOX_EMPTY',
                        evidence: { readerStatus: 200, rawMailCount, excluded: seen.size, linkCount: anyLinks.length },
                    };
                }
                await new Promise((r) => setTimeout(r, pollMs));
            }
        },

        /** flow 的 emailOtp 契约：({address, sinceTs, matcher, excludeIds, timeoutMs}) → 命中对象 | {code:null,...} */
        async readMailbox({ address, sinceTs, matcher = null, excludeIds = [], fromMatch = null, timeoutMs } = {}) {
            const since = Number(sinceTs) || 0;
            const budget = Number(timeoutMs);
            const deadline = Date.now() + (Number.isFinite(budget) && budget >= 0 ? budget : DEFAULT_TIMEOUT_MS);
            const seen = new Set((excludeIds || []).map(String));
            let rawMailCount = 0;

            for (;;) {
                const body = await query({ address, sinceTs: since });
                const items = Array.isArray(body?.items) ? body.items : [];
                rawMailCount = items.length;

                // 多封新信按到达时间降序，重发场景优先取最新
                const fresh = items
                    .filter((it) => !seen.has(msgId(address, it)))
                    .filter((it) => !fromMatch || fromMatch.test(String(it?.from || '')))
                    .sort((a, b) => Number(b?.ts || 0) - Number(a?.ts || 0));

                for (const item of fresh) {
                    const hit = pickCode(item, matcher);
                    if (hit) {
                        log(`[mailbox] ${address} 命中验证码 ${hit.code}（subject=${item?.subject || ''} ts=${item?.ts}）`);
                        return {
                            code: hit.code,
                            codes: Array.isArray(item?.codes) ? item.codes : [],
                            messageId: msgId(address, item),
                            receivedAt: Number(item?.ts || Date.now()),
                            subject: item?.subject || '',
                            from: item?.from || '',
                        };
                    }
                }

                if (Date.now() >= deadline) {
                    log(`[mailbox] ${address} 超时未取到验证码（since=${since} 原始来信=${rawMailCount} 去重后=${fresh.length}）`);
                    return {
                        code: null,
                        reason: rawMailCount > 0 ? 'OTP_PARSE_MISS' : 'MAILBOX_EMPTY',
                        evidence: { readerStatus: 200, rawMailCount, excluded: seen.size, matchedCodeCount: 0 },
                    };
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
