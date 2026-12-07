// SPDX-License-Identifier: AGPL-3.0-or-later
//
// mailbox-pool.mjs —— 邮箱池：先批量产邮箱，再拿池内账号去注册其他站点。
//
// 与 netd-sms.mjs 同构：flow 的 emailOtp 步骤只吃 readCode({address,timeoutMs})，
// 但真实工程需要「租借 → 读码 → 结算/释放」四段，否则并发下会重复发同一个邮箱、
// 失败后邮箱被永久锁死。这里提供 acquire/readCode/commit/release，
// 并把当前状态放在 SQLite（node:sqlite，Node ≥22.5），ledger 只当审计流水。
//
// 关键设计（2026-12-07 外部评审采纳）：
//   · canonical_email = 小写 + 去 +tag + 去 Gmail 点号差异 → 防别名绕过去重；
//   · 租约带 TTL，进程中断后由 recompute/expireLeases 回收，不用人工清库；
//   · readCode 必须带 sinceTs，避免读到上一封历史验证码。

import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

/** 规范化：小写、去 +tag、gmail 去点号 */
export function canonicalEmail(address) {
    const raw = String(address || '').trim().toLowerCase();
    const at = raw.lastIndexOf('@');
    if (at < 1) return raw;
    let local = raw.slice(0, at);
    const domain = raw.slice(at + 1);
    const plus = local.indexOf('+');
    if (plus > 0) local = local.slice(0, plus);
    if (/(^|\.)gmail\.com$/.test(domain) || /(^|\.)googlemail\.com$/.test(domain)) {
        local = local.replace(/\./g, '');
    }
    return `${local}@${domain}`;
}

/**
 * @param {object} opts
 * @param {string} opts.dbPath           SQLite 文件（默认 farm/state/mailbox.sqlite）
 * @param {Function} [opts.readMailbox]  async ({address, sinceTs, matcher, timeoutMs}) => {code, messageId, receivedAt} | null
 * @param {number} [opts.leaseTtlMs]     租约 TTL（默认 30 分钟）
 */
export function createMailboxPool({ dbPath, readMailbox, leaseTtlMs = 30 * 60 * 1000 } = {}) {
    const file = dbPath || path.join(process.cwd(), 'farm', 'state', 'mailbox.sqlite');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const db = new DatabaseSync(file);
    db.exec(`
        CREATE TABLE IF NOT EXISTS mailbox (
            email TEXT PRIMARY KEY,
            canonical TEXT NOT NULL UNIQUE,
            provider TEXT NOT NULL,
            health TEXT NOT NULL DEFAULT 'active',
            created_at INTEGER NOT NULL,
            last_verified_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS lease (
            lease_id TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            canonical TEXT NOT NULL,
            target TEXT,
            state TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            UNIQUE(canonical, target)
        );
        CREATE INDEX IF NOT EXISTS idx_lease_state ON lease(state, expires_at);
    `);

    const now = () => Date.now();

    function expireLeases() {
        const r = db.prepare("UPDATE lease SET state='expired' WHERE state='leased' AND expires_at < ?").run(now());
        return Number(r.changes || 0);
    }

    return {
        name: 'mailbox-pool',
        path: file,

        /** 批量导入邮箱（产号后回填） */
        seed(addresses = [], provider = 'catchall') {
            const ins = db.prepare('INSERT OR IGNORE INTO mailbox (email, canonical, provider, health, created_at) VALUES (?,?,?,?,?)');
            let added = 0;
            for (const a of addresses) {
                const email = String(a || '').trim().toLowerCase();
                if (!email.includes('@')) continue;
                const r = ins.run(email, canonicalEmail(email), provider, 'active', now());
                added += Number(r.changes || 0);
            }
            return { added, total: this.balance().total };
        },

        /** 池状态 */
        balance() {
            expireLeases();
            const row = db.prepare("SELECT COUNT(*) AS total, SUM(CASE WHEN health='active' THEN 1 ELSE 0 END) AS active FROM mailbox").get();
            const leased = db.prepare("SELECT COUNT(*) AS n FROM lease WHERE state='leased'").get();
            return { total: Number(row.total || 0), active: Number(row.active || 0), leased: Number(leased.n || 0) };
        },

        /** 原子分配：对该 target 未绑过、且当前无有效租约的邮箱 */
        acquire({ target = 'generic', leaseTtlMs: ttl } = {}) {
            expireLeases();
            const t = now();
            const row = db.prepare(`
                SELECT m.email, m.canonical FROM mailbox m
                WHERE m.health = 'active'
                  AND NOT EXISTS (SELECT 1 FROM lease l WHERE l.canonical = m.canonical AND l.target = ?)
                  AND NOT EXISTS (SELECT 1 FROM lease l WHERE l.canonical = m.canonical AND l.state = 'leased' AND l.expires_at > ?)
                ORDER BY m.last_verified_at IS NULL DESC, m.created_at ASC
                LIMIT 1
            `).get(target, t);
            if (!row) {
                const err = new Error(`邮箱池没有可用邮箱（target=${target}）`);
                err.code = 'MAILBOX_POOL_EMPTY';
                throw err;
            }
            const leaseId = `${target}-${row.canonical}-${t}-${Math.random().toString(36).slice(2, 8)}`;
            db.prepare('INSERT INTO lease (lease_id, email, canonical, target, state, created_at, expires_at) VALUES (?,?,?,?,?,?,?)')
                .run(leaseId, row.email, row.canonical, target, 'leased', t, t + (ttl || leaseTtlMs));
            return { leaseId, address: row.email, canonical: row.canonical, target };
        },

        /** 读验证码：必须给 sinceTs，避免读到历史旧信 */
        async readCode({ address, sinceTs, matcher = null, timeoutMs = 120000 } = {}) {
            if (!readMailbox) {
                const err = new Error('未注入 readMailbox 实现（邮箱池只有状态，没有取信通道）');
                err.code = 'MAILBOX_READER_MISSING';
                throw err;
            }
            // sinceTs=0 是合法值（不限下界），不能被 || 吞成 Date.now()，否则会把已到达的信全部过滤掉
            const raw = Number(sinceTs);
            const since = Number.isFinite(raw) && raw >= 0 ? raw : Date.now();
            const res = await readMailbox({ address, sinceTs: since, matcher, timeoutMs });
            if (res?.code) {
                db.prepare('UPDATE mailbox SET last_verified_at = ? WHERE email = ?').run(now(), String(address).toLowerCase());
            }
            return res || null;
        },

        /** 结算：bound 表示该邮箱已用于该目标；dead 表示邮箱不可用 */
        commit({ leaseId, target, status = 'bound' } = {}) {
            const l = db.prepare('SELECT * FROM lease WHERE lease_id = ?').get(leaseId);
            if (!l) return { ok: false, reason: 'lease-not-found' };
            db.prepare("UPDATE lease SET state = ? WHERE lease_id = ?").run(status, leaseId);
            if (status === 'dead') {
                db.prepare("UPDATE mailbox SET health = 'dead' WHERE canonical = ?").run(l.canonical);
            }
            return { ok: true, state: status, email: l.email, target: target || l.target };
        },

        /** 释放租约（步骤提前失败/进程中断），邮箱可被再次分配 */
        release({ leaseId, reason = '' } = {}) {
            const r = db.prepare("UPDATE lease SET state = ? WHERE lease_id = ? AND state = 'leased'").run('released', leaseId);
            return { ok: Number(r.changes || 0) > 0, reason };
        },

        /** 供 flow 的 emailOtp 直接使用：按 address 读码（不需要 lease 语义时） */
        async readCodeFor(address, opts = {}) {
            return this.readCode({ address, ...opts });
        },

        close() { try { db.close(); } catch { /* 忽略 */ } }
    };
}

export default createMailboxPool;
