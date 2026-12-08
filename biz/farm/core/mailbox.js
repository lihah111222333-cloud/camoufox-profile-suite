/**
 * farm/core/mailbox.js
 * Catch-all 邮箱验证码适配器，满足 FlowRunner 契约：
 *   mailbox.readCode({ address, timeoutMs, sinceMs, codePattern }) -> string | null
 *
 * 支持三种后端（零第三方依赖，Node 原生 tls/net/fetch/fs）：
 *   1. imap  ：标准 IMAP over TLS (993) 或明文 (143)，收自有域名 catch-all 邮箱验证码
 *              环境变量：FARM_IMAP_HOST / FARM_IMAP_PORT / FARM_IMAP_USER / FARM_IMAP_PASS / FARM_IMAP_FOLDER
 *   2. http  ：自建收信 API / Cloudflare Email Routing Worker 接口
 *              GET `${baseUrl}?to=<address>&since=<ms>` 返回 JSON（{code} 或 {messages:[{subject,text,html,to,date}]}）
 *              环境变量：FARM_MAILBOX_HTTP_URL / FARM_MAILBOX_HTTP_TOKEN
 *   3. dir   ：本地邮件目录（.eml / .txt / .json），用于本地 catch-all 投递或集成测试
 *              环境变量：FARM_MAILBOX_DIR
 */

import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import net from 'node:net';
import { normalizeEmailProvider } from './email-pool.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const DEFAULT_OTP_PATTERNS = [
    /(?:verification|verify|security|login|confirm|confirmation|one[- ]time|otp|passcode|pin|验证码|校验码)[^\d]{0,40}\b(\d{4,8})\b/i,
    /\b(\d{4,8})\b[^\n]{0,30}(?:verification|verify|code|otp|valid|expire|分钟|有效)/i,
    /\bG-(\d{6})\b/i,
    /(?:^|[^\d])(\d{6})(?!\d)/
];

/** 解码常见 Quoted-Printable / Base64 邮件正文，剥离 HTML 标签 */
export function decodeEmailPayload(raw) {
    let text = String(raw || '');
    // Quoted-Printable 软换行与 =XX 解码
    if (/=[0-9A-Fa-f]{2}/.test(text) || /=\r?\n/.test(text)) {
        text = text.replace(/=\r?\n/g, '').replace(/=([0-9A-Fa-f]{2})/g, (_, hex) => {
            try { return String.fromCharCode(parseInt(hex, 16)); } catch { return _; }
        });
    }
    // 去掉 HTML 样式/脚本和标签，避免颜色值或 CSS 数字干扰 6 位码提取
    text = text
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();
    return text;
}

/** 从邮件主题 + 正文中提取验证码 */
export function extractEmailOtp(text, { codePattern = null } = {}) {
    const cleaned = decodeEmailPayload(text);
    if (!cleaned) return null;

    if (codePattern) {
        const re = codePattern instanceof RegExp ? codePattern : new RegExp(codePattern, 'i');
        const m = cleaned.match(re);
        if (m) return m[1] || m[0];
    }

    for (const pattern of DEFAULT_OTP_PATTERNS) {
        const m = cleaned.match(pattern);
        if (m && m[1]) {
            // 过滤明显像年份的 4 位数字（如 2025/2026）
            if (m[1].length === 4 && /^(19|20)\d{2}$/.test(m[1])) continue;
            return m[1];
        }
    }
    return null;
}

function escapeImapString(str) {
    return `"${String(str ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/**
 * 轻量 IMAP 客户端：只实现 LOGIN / SELECT / SEARCH / FETCH / LOGOUT。
 * 每次轮询使用短连接，避免长连接被邮箱服务商踢断导致死等。
 */
class MinimalImapClient {
    constructor({ host, port = 993, secure = true, user, pass, timeoutMs = 15_000 }) {
        this.host = host;
        this.port = Number(port) || (secure ? 993 : 143);
        this.secure = secure;
        this.user = user;
        this.pass = pass;
        this.timeoutMs = timeoutMs;
        this.socket = null;
        this.buffer = '';
        this.tagSeq = 0;
        this._waiter = null;
    }

    async connect() {
        await new Promise((resolve, reject) => {
            const onError = (err) => reject(err);
            const onConnect = () => {
                this.socket.off('error', onError);
                resolve();
            };
            this.socket = this.secure
                ? tls.connect({ host: this.host, port: this.port, servername: this.host }, onConnect)
                : net.connect({ host: this.host, port: this.port }, onConnect);
            this.socket.setEncoding('utf8');
            this.socket.setTimeout(this.timeoutMs, () => {
                this.socket?.destroy(new Error(`IMAP 超时 (${this.host}:${this.port})`));
            });
            this.socket.once('error', onError);
            this.socket.on('data', (chunk) => {
                this.buffer += chunk;
                this._checkWaiter();
            });
            this.socket.on('close', () => {
                if (this._waiter) {
                    const w = this._waiter;
                    this._waiter = null;
                    w.reject(new Error('IMAP 连接提前关闭'));
                }
            });
        });
        // 等待服务器 greeting (* OK ...)
        await this._waitForLine(/^\* (OK|PREAUTH|BYE)[^\r\n]*\r?\n/m);
    }

    _checkWaiter() {
        if (!this._waiter) return;
        const m = this._waiter.regex.exec(this.buffer);
        if (!m) return;
        const endIndex = m.index + m[0].length;
        const consumed = this.buffer.slice(0, endIndex);
        this.buffer = this.buffer.slice(endIndex);
        const w = this._waiter;
        this._waiter = null;
        clearTimeout(w.timer);
        w.resolve({ consumed, match: m });
    }

    _waitForLine(regex) {
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this._waiter = null;
                reject(new Error('IMAP 响应超时'));
            }, this.timeoutMs);
            this._waiter = { regex, resolve, reject, timer };
            this._checkWaiter();
        });
    }

    async command(cmd) {
        const tag = `A${++this.tagSeq}`;
        const line = `${tag} ${cmd}\r\n`;
        this.socket.write(line);
        const { consumed, match } = await this._waitForLine(new RegExp(`^${tag} (OK|NO|BAD)[^\\r\\n]*\\r?\\n`, 'm'));
        if (match[1] !== 'OK') {
            throw new Error(`IMAP 命令失败 (${cmd.split(' ')[0]}): ${match[0].trim()}`);
        }
        return consumed;
    }

    async close() {
        if (!this.socket) return;
        try {
            if (!this.socket.destroyed) {
                await this.command('LOGOUT').catch(() => {});
                this.socket.end();
            }
        } catch { /* ignore */ }
        this.socket = null;
    }
}

/** 从 IMAP 拉取匹配收件地址的最新若干封邮件并提取验证码 */
async function pollImapOnce(cfg, { address, seenUids, codePattern }) {
    const client = new MinimalImapClient({
        host: cfg.host,
        port: cfg.port,
        secure: cfg.secure !== false,
        user: cfg.user,
        pass: cfg.pass,
        timeoutMs: cfg.socketTimeoutMs || 15_000
    });
    try {
        await client.connect();
        await client.command(`LOGIN ${escapeImapString(cfg.user)} ${escapeImapString(cfg.pass)}`);
        await client.command(`SELECT ${escapeImapString(cfg.folder || 'INBOX')}`);

        // 优先按 TO 精准检索；不支持或无结果时退回最近 10 封再做本地地址过滤
        let searchResp = '';
        try {
            searchResp = await client.command(`UID SEARCH TO ${escapeImapString(address)}`);
        } catch {
            searchResp = await client.command('UID SEARCH ALL');
        }
        const searchLine = searchResp.split(/\r?\n/).find((l) => l.startsWith('* SEARCH')) || '';
        let uids = searchLine.replace(/^\* SEARCH\s*/i, '').trim().split(/\s+/).filter((u) => /^\d+$/.test(u));

        // 有些 catch-all 邮局在 Envelope/Delivered-To 里写目标地址，TO 搜不到时补查最近 8 封
        if (uids.length === 0) {
            const allResp = await client.command('UID SEARCH ALL');
            const allLine = allResp.split(/\r?\n/).find((l) => l.startsWith('* SEARCH')) || '';
            uids = allLine.replace(/^\* SEARCH\s*/i, '').trim().split(/\s+/).filter((u) => /^\d+$/.test(u)).slice(-8);
        } else {
            uids = uids.slice(-6);
        }

        const targetAddr = String(address || '').toLowerCase();
        // 从最新到最旧检查
        for (const uid of [...uids].reverse()) {
            if (seenUids.has(uid)) continue;
            const fetched = await client.command(`UID FETCH ${uid} (BODY.PEEK[])`);
            seenUids.add(uid);
            // 校验这封邮件确实投递给当前注册地址（防止并发注册串码）
            if (targetAddr && !fetched.toLowerCase().includes(targetAddr)) continue;
            const code = extractEmailOtp(fetched, { codePattern });
            if (code) return code;
        }
        return null;
    } finally {
        await client.close();
    }
}

/** 创建 IMAP catch-all 收码适配器 */
export function createImapMailbox(cfg) {
    if (!cfg?.host || !cfg?.user || !cfg?.pass) {
        throw new Error('IMAP mailbox 需要 host / user / pass');
    }
    const pollIntervalMs = Math.max(1000, Number(cfg.pollIntervalMs) || 4000);
    return {
        kind: 'imap',
        host: cfg.host,
        async readCode({ address, timeoutMs = 120_000, codePattern = null } = {}) {
            if (!address) return null;
            const deadline = Date.now() + timeoutMs;
            const seenUids = new Set();
            let lastErr = null;
            while (Date.now() < deadline) {
                try {
                    const code = await pollImapOnce(cfg, { address, seenUids, codePattern });
                    if (code) return code;
                } catch (err) {
                    lastErr = err;
                }
                const left = deadline - Date.now();
                if (left <= 0) break;
                await sleep(Math.min(pollIntervalMs, left));
            }
            if (lastErr && cfg.log) cfg.log(`[mailbox:imap] 超时前最后错误: ${lastErr.message}`);
            return null;
        }
    };
}

/** 创建 HTTP Webhook/Worker 收码适配器（兼容 Cloudflare Email Routing Worker） */
export function createHttpMailbox(cfg) {
    if (!cfg?.url) throw new Error('HTTP mailbox 需要 url');
    const fetchImpl = cfg.fetchImpl || globalThis.fetch;
    const pollIntervalMs = Math.max(500, Number(cfg.pollIntervalMs) || 3000);
    return {
        kind: 'http',
        url: cfg.url,
        async readCode({ address, timeoutMs = 120_000, sinceMs = Date.now() - 5000, codePattern = null } = {}) {
            if (!address) return null;
            const deadline = Date.now() + timeoutMs;
            while (Date.now() < deadline) {
                try {
                    const u = new URL(cfg.url);
                    u.searchParams.set('to', address);
                    u.searchParams.set('since', String(sinceMs));
                    const headers = { Accept: 'application/json' };
                    if (cfg.token) headers.Authorization = `Bearer ${cfg.token}`;
                    const res = await fetchImpl(u.toString(), {
                        method: 'GET',
                        headers,
                        ...(typeof AbortSignal !== 'undefined' ? { signal: AbortSignal.timeout(10_000) } : {})
                    });
                    if (res.ok) {
                        const data = await res.json().catch(() => null);
                        if (data?.code) return String(data.code).trim();
                        const list = Array.isArray(data?.messages) ? data.messages
                            : Array.isArray(data?.items) ? data.items
                                : Array.isArray(data) ? data : [];
                        for (const msg of list) {
                            const toStr = String(msg?.to || msg?.recipient || '').toLowerCase();
                            if (toStr && !toStr.includes(String(address).toLowerCase())) continue;
                            if (msg?.code) return String(msg.code).trim();
                            const blob = [msg?.subject, msg?.text, msg?.body, msg?.html].filter(Boolean).join('\n');
                            const code = extractEmailOtp(blob, { codePattern });
                            if (code) return code;
                        }
                    }
                } catch { /* 轮询容错 */ }
                const left = deadline - Date.now();
                if (left <= 0) break;
                await sleep(Math.min(pollIntervalMs, left));
            }
            return null;
        }
    };
}

/** 创建本地目录收码适配器（适合本地 Maildir / 测试夹具） */
export function createDirMailbox(cfg) {
    if (!cfg?.dir) throw new Error('Dir mailbox 需要 dir');
    const pollIntervalMs = Math.max(100, Number(cfg.pollIntervalMs) || 500);
    return {
        kind: 'dir',
        dir: cfg.dir,
        async readCode({ address, timeoutMs = 30_000, sinceMs = 0, codePattern = null } = {}) {
            if (!address) return null;
            const target = String(address).toLowerCase();
            const deadline = Date.now() + timeoutMs;
            while (Date.now() < deadline) {
                try {
                    if (fs.existsSync(cfg.dir)) {
                        const files = fs.readdirSync(cfg.dir)
                            .map((name) => {
                                const full = path.join(cfg.dir, name);
                                const st = fs.statSync(full);
                                return { full, mtimeMs: st.mtimeMs, isFile: st.isFile() };
                            })
                            .filter((f) => f.isFile && f.mtimeMs >= sinceMs)
                            .sort((a, b) => b.mtimeMs - a.mtimeMs);
                        for (const f of files) {
                            const raw = fs.readFileSync(f.full, 'utf8');
                            if (!raw.toLowerCase().includes(target)) continue;
                            if (f.full.endsWith('.json')) {
                                try {
                                    const j = JSON.parse(raw);
                                    if (j.code) return String(j.code).trim();
                                    const c = extractEmailOtp([j.subject, j.text, j.body, j.html].join('\n'), { codePattern });
                                    if (c) return c;
                                    continue;
                                } catch { /* 退回纯文本解析 */ }
                            }
                            const code = extractEmailOtp(raw, { codePattern });
                            if (code) return code;
                        }
                    }
                } catch { /* 轮询容错 */ }
                const left = deadline - Date.now();
                if (left <= 0) break;
                await sleep(Math.min(pollIntervalMs, left));
            }
            return null;
        }
    };
}

/**
 * 各主流邮箱的网页收件箱入口与默认 IMAP 参数（用于 Stage 2 读验证码）
 */
export const WEBMAIL_CONFIG = Object.freeze({
    google: {
        inboxUrl: 'https://mail.google.com/mail/u/0/#inbox',
        messageRowSelectors: ['tr.zA', '[role="row"]'],
        imapHost: 'imap.gmail.com',
        imapPort: 993
    },
    outlook: {
        inboxUrl: 'https://outlook.live.com/mail/0/inbox',
        messageRowSelectors: ['[role="option"]', '[data-convid]'],
        imapHost: 'outlook.office365.com',
        imapPort: 993
    },
    proton: {
        inboxUrl: 'https://mail.proton.me/u/0/inbox',
        messageRowSelectors: ['[data-testid="message-item:message-row"]', '.item-container'],
        imapHost: null,
        imapPort: null
    },
    zoho: {
        inboxUrl: 'https://mail.zoho.com/zm/#mail/folder/inbox',
        messageRowSelectors: ['.zmList', '[role="listitem"]'],
        imapHost: 'imap.zoho.com',
        imapPort: 993
    }
});

/**
 * 在同一个已登录的浏览器 context 中新开一个标签页读取 Webmail 验证码，读完关闭标签页。
 * 适合「邮箱池账号在 Stage 1 已落盘 storageState / 同浏览器已登录」的场景，无需第三方域名。
 */
export async function readOtpFromWebmailTab({ context, provider, timeoutMs = 120_000, pollIntervalMs = 5000, codePattern = null, excludeCodes = null, log } = {}) {
    if (!context || typeof context.newPage !== 'function') return null;
    const normalizedProvider = normalizeEmailProvider(provider);
    const cfg = WEBMAIL_CONFIG[normalizedProvider];
    if (!cfg?.inboxUrl) return null;

    const ignored = new Set(Array.isArray(excludeCodes) ? excludeCodes.map((c) => String(c).trim()) : []);
    const acceptCode = (code) => {
        if (!code) return null;
        const clean = String(code).trim();
        return clean && !ignored.has(clean) ? clean : null;
    };

    const mailPage = await context.newPage();
    const deadline = Date.now() + timeoutMs;
    try {
        while (Date.now() < deadline) {
            try {
                await mailPage.goto(cfg.inboxUrl, { waitUntil: 'domcontentloaded', timeout: 45_000 });
                await sleep(2500);
                // 1) 先扫收件箱列表前几封的标题 + 预览摘要（多数 OTP 就在预览或标题里）
                const listText = await mailPage.evaluate(() => (document.body?.innerText || '').slice(0, 6000)).catch(() => '');
                const previewCode = acceptCode(extractEmailOtp(listText, { codePattern }));
                if (previewCode) return previewCode;

                // 2) 点开第一封未读/最新邮件正文再提取
                for (const sel of cfg.messageRowSelectors) {
                    const row = await mailPage.waitForSelector(sel, { state: 'visible', timeout: 2500 }).catch(() => null);
                    if (row) {
                        await row.click().catch(() => {});
                        await sleep(2000);
                        const detailText = await mailPage.evaluate(() => (document.body?.innerText || '').slice(0, 12000)).catch(() => '');
                        const detailCode = acceptCode(extractEmailOtp(detailText, { codePattern }));
                        if (detailCode) return detailCode;
                        break;
                    }
                }
            } catch (err) {
                log?.(`[mailbox:webmail:${normalizedProvider}] 轮询异常: ${String(err?.message || err).slice(0, 100)}`);
            }
            const left = deadline - Date.now();
            if (left <= 0) break;
            await sleep(Math.min(pollIntervalMs, left));
        }
        return null;
    } finally {
        await mailPage.close().catch(() => {});
    }
}

/**
 * 邮箱池驱动的复合收码适配器：
 *   1) 账号本身带有 IMAP 凭据时走该账号的 IMAP；
 *   2) 否则若提供了浏览器 context（如 Stage 1 持久化下来的已登录 profile/storageState），
 *      新开 Webmail 标签页直接读码；
 *   3) 否则降级到 fallbackMailbox（如全局 IMAP/HTTP/Dir）。
 */
export function createPoolMailbox({ emailPool, fallbackMailbox = null, pollIntervalMs = 5000, log } = {}) {
    return {
        kind: 'email-pool',
        async readCode({ address, timeoutMs = 120_000, codePattern = null, context = null, account = null, excludeCodes = null } = {}) {
            const acc = account || emailPool?.get(address) || null;
            const provider = acc ? normalizeEmailProvider(acc.provider, acc.email) : normalizeEmailProvider('', address);

            if (acc?.imap?.host && acc?.imap?.user && acc?.imap?.pass) {
                const imapBox = createImapMailbox({ ...acc.imap, pollIntervalMs, log });
                const code = await imapBox.readCode({ address: acc.email, timeoutMs, codePattern });
                if (code) return code;
            }

            // 仅当账号具备已落盘的登录态（或未提供 emailPool 且调用方显式注入了已登录 context）时才尝试 Webmail 读码；
            // 纯文本导入的无 storageState 账号打开 Webmail 只会被跳去登录页白等满 120s。
            const hasSavedState = Boolean(acc?.storageStatePath && fs.existsSync(acc.storageStatePath));
            const canTryWebmail = Boolean(context && WEBMAIL_CONFIG[provider] && (hasSavedState || !acc));
            if (canTryWebmail) {
                const code = await readOtpFromWebmailTab({
                    context,
                    provider,
                    timeoutMs,
                    pollIntervalMs,
                    codePattern,
                    excludeCodes,
                    log
                });
                if (code) return code;
            } else if (acc && context && WEBMAIL_CONFIG[provider] && !hasSavedState) {
                log?.(`[mailbox:pool] 账号 ${acc.email} 未绑定 storageState/IMAP，跳过同浏览器 Webmail 轮询`);
            }

            if (fallbackMailbox?.readCode) {
                return fallbackMailbox.readCode({ address, timeoutMs, codePattern });
            }

            return null;
        }
    };
}

/**
 * 从 CLI 参数或环境变量自动构造 mailbox 适配器；未配置任何后端时返回 null（保持降级语义）。
 */
export function createMailboxFromConfig(opts = {}, env = process.env) {
    const httpUrl = opts.mailboxUrl || env.FARM_MAILBOX_HTTP_URL;
    if (httpUrl) {
        return createHttpMailbox({
            url: httpUrl,
            token: opts.mailboxToken || env.FARM_MAILBOX_HTTP_TOKEN || '',
            pollIntervalMs: opts.pollIntervalMs
        });
    }

    const imapHost = opts.imapHost || env.FARM_IMAP_HOST;
    const imapUser = opts.imapUser || env.FARM_IMAP_USER;
    const imapPass = opts.imapPass || env.FARM_IMAP_PASS;
    if (imapHost && imapUser && imapPass) {
        return createImapMailbox({
            host: imapHost,
            port: Number(opts.imapPort || env.FARM_IMAP_PORT || 993),
            secure: String(opts.imapSecure ?? env.FARM_IMAP_SECURE ?? 'true') !== 'false',
            user: imapUser,
            pass: imapPass,
            folder: opts.imapFolder || env.FARM_IMAP_FOLDER || 'INBOX',
            pollIntervalMs: opts.pollIntervalMs,
            log: opts.log
        });
    }

    const mailDir = opts.mailboxDir || env.FARM_MAILBOX_DIR;
    if (mailDir) {
        return createDirMailbox({ dir: mailDir, pollIntervalMs: opts.pollIntervalMs });
    }

    return null;
}

export default {
    WEBMAIL_CONFIG,
    extractEmailOtp,
    decodeEmailPayload,
    readOtpFromWebmailTab,
    createImapMailbox,
    createHttpMailbox,
    createDirMailbox,
    createPoolMailbox,
    createMailboxFromConfig
};
