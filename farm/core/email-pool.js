/**
 * farm/core/email-pool.js
 * 邮箱号池（Stage 1 产出 → Stage 2 消费）。
 *
 * 业务闭环：
 *   1. Stage 1 先注册邮箱池（google / outlook / proton / zoho），把成功注册出的账号
 *      （email / password / provider / country / profileId / storageStatePath / proxy）
 *      持久化写入 `farm/state/email-pool.jsonl`（同时支持导入 `accounts/netd-gmail.jsonl`
 *      或已有 CSV/TXT/JSONL 邮箱清单）。
 *   2. Stage 2 注册交易所/AI/云/SaaS/流媒体时，不再依赖 catch-all 域名，而是从邮箱池
 *      按「同一目标站不重复、优先同国家、并发不撞车」借出一个邮箱账号；
 *      若绑定了已登录的 Camoufox profile/storageState 或 IMAP 凭据，收码适配器可以直接读验证码。
 */

import fs from 'node:fs';
import path from 'node:path';

export const EMAIL_POOL_PROVIDERS = Object.freeze(new Set([
    'google',
    'gmail',
    'chatgpt',
    'outlook',
    'proton',
    'zoho'
]));

export function normalizeEmailProvider(provider, email = '') {
    const raw = String(provider || '').trim().toLowerCase();
    if (raw === 'gmail' || raw === 'google' || raw === 'chatgpt') return 'google';
    if (raw === 'outlook' || raw === 'hotmail' || raw === 'live' || raw === 'msn') return 'outlook';
    if (raw === 'proton' || raw === 'protonmail') return 'proton';
    if (raw === 'zoho' || raw === 'zohomail') return 'zoho';
    return inferProviderFromEmail(email, raw || 'unknown');
}

export function inferProviderFromEmail(email, fallback = 'unknown') {
    const domain = String(email || '').split('@')[1]?.toLowerCase() || '';
    if (domain === 'gmail.com' || domain === 'googlemail.com') return 'google';
    if (/^(outlook|hotmail|live|msn)\./.test(domain)) return 'outlook';
    if (domain === 'proton.me' || domain === 'protonmail.com' || domain === 'pm.me') return 'proton';
    if (/^zoho(mail)?\./.test(domain)) return 'zoho';
    return fallback;
}

/** 根据目标站点推算 Stage 1 生成出的完整邮箱地址 */
export function buildSelfEmailAddress(targetId, localpart) {
    const clean = String(localpart || '').trim().toLowerCase();
    if (!clean) return '';
    if (clean.includes('@')) return clean;
    switch (String(targetId || '').toLowerCase()) {
        case 'google':
        case 'gmail':
        case 'chatgpt':
            return `${clean}@gmail.com`;
        case 'outlook':
            return `${clean}@outlook.com`;
        case 'proton':
            return `${clean}@proton.me`;
        case 'zoho':
            return `${clean}@zohomail.com`;
        default:
            return '';
    }
}

export class EmailPool {
    constructor(filePath = path.join(process.cwd(), 'farm', 'state', 'email-pool.jsonl')) {
        this.filePath = filePath;
        fs.mkdirSync(path.dirname(filePath), { recursive: true });
        this.accounts = new Map(); // email(lower) -> account object
        this.inUse = new Set();    // email(lower) currently leased in-process
        this.#load();
    }

    #load() {
        if (!fs.existsSync(this.filePath)) return;
        const raw = fs.readFileSync(this.filePath, 'utf8');
        for (const line of raw.split(/\r?\n/)) {
            const t = line.trim();
            if (!t) continue;
            try {
                const ev = JSON.parse(t);
                if (ev.event === 'used' && ev.email) {
                    const key = String(ev.email).toLowerCase();
                    const acc = this.accounts.get(key);
                    if (acc && ev.targetId) {
                        if (!acc.usedBy.includes(ev.targetId)) acc.usedBy.push(ev.targetId);
                        acc.updatedAt = ev.ts || acc.updatedAt;
                    }
                    continue;
                }
                if (ev.event === 'status' && ev.email) {
                    const key = String(ev.email).toLowerCase();
                    const acc = this.accounts.get(key);
                    if (acc) {
                        acc.status = ev.status || acc.status;
                        acc.note = ev.note || acc.note;
                        acc.updatedAt = ev.ts || acc.updatedAt;
                    }
                    continue;
                }
                if (ev.email) {
                    const key = String(ev.email).toLowerCase();
                    const prev = this.accounts.get(key);
                    this.accounts.set(key, {
                        email: ev.email,
                        password: ev.password || prev?.password || '',
                        provider: normalizeEmailProvider(ev.provider || prev?.provider, ev.email),
                        country: ev.country ? String(ev.country).toUpperCase() : (prev?.country || null),
                        profileId: ev.profileId || prev?.profileId || null,
                        storageStatePath: ev.storageStatePath || prev?.storageStatePath || null,
                        proxy: ev.proxy || prev?.proxy || null,
                        imap: ev.imap || prev?.imap || null,
                        totpSecret: ev.totpSecret || prev?.totpSecret || null,
                        status: ev.status || prev?.status || 'active',
                        usedBy: Array.isArray(ev.usedBy)
                            ? [...new Set([...(prev?.usedBy || []), ...ev.usedBy])]
                            : [...(prev?.usedBy || [])],
                        createdAt: ev.createdAt || ev.ts || prev?.createdAt || new Date().toISOString(),
                        updatedAt: ev.ts || new Date().toISOString()
                    });
                }
            } catch { /* 跳过损坏行 */ }
        }
    }

    #append(record) {
        const entry = { ts: new Date().toISOString(), ...record };
        fs.appendFileSync(this.filePath, JSON.stringify(entry) + '\n', { mode: 0o600 });
        return entry;
    }

    /** 写入/更新一个可用邮箱账号到池中 */
    addAccount(account) {
        if (!account?.email || !String(account.email).includes('@')) {
            throw new Error(`无效邮箱地址: ${account?.email}`);
        }
        const email = String(account.email).trim();
        const key = email.toLowerCase();
        const prev = this.accounts.get(key);
        const normalized = {
            email,
            password: account.password || prev?.password || '',
            provider: normalizeEmailProvider(account.provider || prev?.provider, email),
            country: account.country ? String(account.country).toUpperCase() : (prev?.country || null),
            profileId: account.profileId || prev?.profileId || null,
            storageStatePath: account.storageStatePath || prev?.storageStatePath || null,
            proxy: account.proxy || prev?.proxy || null,
            imap: account.imap || prev?.imap || null,
            totpSecret: account.totpSecret || prev?.totpSecret || null,
            status: account.status || 'active',
            usedBy: Array.isArray(account.usedBy)
                ? [...new Set([...(prev?.usedBy || []), ...account.usedBy])]
                : [...(prev?.usedBy || [])],
            createdAt: prev?.createdAt || new Date().toISOString()
        };
        this.accounts.set(key, normalized);
        this.#append({ event: 'upsert', ...normalized });
        return normalized;
    }

    /**
     * 批量导入已有邮箱文件：
     *   - JSONL（兼容 accounts/netd-gmail.jsonl / farm/state/ledger.jsonl / email-pool.jsonl）
     *   - 文本行：`email:password` 或 `email,password,provider,country`
     */
    importFromFile(sourcePath) {
        if (!fs.existsSync(sourcePath)) throw new Error(`导入文件不存在: ${sourcePath}`);
        const raw = fs.readFileSync(sourcePath, 'utf8');
        let imported = 0;
        let skipped = 0;
        for (const line of raw.split(/\r?\n/)) {
            const t = line.trim();
            if (!t || t.startsWith('#')) continue;
            if (t.startsWith('{')) {
                try {
                    const obj = JSON.parse(t);
                    if (obj.error && (!obj.status || (obj.status !== 'success' && obj.status !== 'active' && obj.status !== 'ok'))) {
                        skipped += 1;
                        continue;
                    }
                    if (obj.status && obj.status !== 'success' && obj.status !== 'active' && obj.status !== 'ok') {
                        skipped += 1;
                        continue;
                    }
                    const email = obj.email || obj.account?.email || (obj.username && obj.username.includes('@') ? obj.username : '');
                    if (!email || !email.includes('@')) { skipped += 1; continue; }
                    this.addAccount({
                        email,
                        password: obj.password || obj.account?.password || '',
                        provider: normalizeEmailProvider(obj.provider || obj.targetId, email),
                        country: obj.country || null,
                        profileId: obj.profileId || null,
                        storageStatePath: obj.storageStatePath || null,
                        proxy: obj.proxy || null,
                        imap: obj.imap || null,
                        totpSecret: obj.totpSecret || obj.totp?.secret || null
                    });
                    imported += 1;
                } catch {
                    skipped += 1;
                }
                continue;
            }
            // 纯文本：优先 CSV（email,password,provider,country）；否则按首个冒号拆分 email:password，避免密码中的冒号被截断
            let emailField = '';
            let passwordField = '';
            let providerField = '';
            let countryField = null;
            if (t.includes(',')) {
                const parts = t.split(',').map((s) => s.trim());
                emailField = parts[0] || '';
                passwordField = parts[1] || '';
                providerField = parts[2] || '';
                countryField = parts[3] || null;
            } else {
                const sepIdx = t.indexOf(':');
                if (sepIdx > 0) {
                    emailField = t.slice(0, sepIdx).trim();
                    passwordField = t.slice(sepIdx + 1).trim();
                } else {
                    emailField = t;
                }
            }
            if (emailField && emailField.includes('@')) {
                this.addAccount({
                    email: emailField,
                    password: passwordField,
                    provider: normalizeEmailProvider(providerField, emailField),
                    country: countryField || null
                });
                imported += 1;
            } else {
                skipped += 1;
            }
        }
        return { imported, skipped, total: this.accounts.size };
    }

    list({ status = null, provider = null, unusedBy = null } = {}) {
        const wantProvider = provider ? normalizeEmailProvider(provider) : null;
        const out = [];
        for (const acc of this.accounts.values()) {
            if (status && acc.status !== status) continue;
            if (wantProvider && acc.provider !== wantProvider) continue;
            if (unusedBy && acc.usedBy.includes(unusedBy)) continue;
            out.push(acc);
        }
        return out;
    }

    get(email) {
        if (!email) return null;
        return this.accounts.get(String(email).trim().toLowerCase()) || null;
    }

    /**
     * 为某个目标站点借出一个可用邮箱账号：
     *   - 仅选 status === 'active' 且当前不在 inUse 中
     *   - 跳过已经注册过该 targetId 的邮箱（避免重复注册同一站）
     *   - 优先同 country、其次已使用次数最少的账号（均衡复用）
     */
    acquire({ targetId, country = null, providers = null } = {}) {
        const cc = country ? String(country).toUpperCase() : null;
        const allowSet = Array.isArray(providers) && providers.length
            ? new Set(providers.map((p) => normalizeEmailProvider(p)))
            : null;

        const candidates = [];
        for (const acc of this.accounts.values()) {
            const key = acc.email.toLowerCase();
            if (acc.status !== 'active') continue;
            if (this.inUse.has(key)) continue;
            if (targetId && acc.usedBy.includes(targetId)) continue;
            if (allowSet && !allowSet.has(String(acc.provider || '').toLowerCase())) continue;
            candidates.push(acc);
        }
        if (candidates.length === 0) return null;

        candidates.sort((a, b) => {
            const aMatch = cc && a.country === cc ? 0 : 1;
            const bMatch = cc && b.country === cc ? 0 : 1;
            if (aMatch !== bMatch) return aMatch - bMatch;
            return a.usedBy.length - b.usedBy.length;
        });

        const chosen = candidates[0];
        this.inUse.add(chosen.email.toLowerCase());
        return chosen;
    }

    /** 归还占用（若注册成功则记账该 targetId 已占用此邮箱） */
    release(email, { targetId = null, succeeded = false } = {}) {
        if (!email) return;
        const key = String(email).trim().toLowerCase();
        this.inUse.delete(key);
        const acc = this.accounts.get(key);
        if (!acc) return;
        if (succeeded && targetId && !acc.usedBy.includes(targetId)) {
            acc.usedBy.push(targetId);
            this.#append({ event: 'used', email: acc.email, targetId });
        }
    }

    /** 标记失效/封禁的邮箱，后续不再分配 */
    markStatus(email, status, note = '') {
        const key = String(email || '').trim().toLowerCase();
        const acc = this.accounts.get(key);
        if (!acc) return false;
        acc.status = status;
        acc.note = note;
        this.inUse.delete(key);
        this.#append({ event: 'status', email: acc.email, status, note });
        return true;
    }

    stats() {
        const byProvider = {};
        let active = 0;
        let disabled = 0;
        for (const acc of this.accounts.values()) {
            if (acc.status === 'active') active += 1;
            else disabled += 1;
            byProvider[acc.provider] = (byProvider[acc.provider] || 0) + 1;
        }
        return {
            filePath: this.filePath,
            total: this.accounts.size,
            active,
            disabled,
            inUse: this.inUse.size,
            byProvider
        };
    }
}

export default {
    EmailPool,
    EMAIL_POOL_PROVIDERS,
    inferProviderFromEmail,
    normalizeEmailProvider,
    buildSelfEmailAddress
};
