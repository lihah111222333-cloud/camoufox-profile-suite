// SPDX-License-Identifier: AGPL-3.0-or-later
//
// mailbox-pool.mjs —— 邮箱池：先批量产邮箱，再拿池内账号去注册其他站点。
//
// 与 netd-sms.mjs 同构：flow 的 emailOtp 步骤只吃 readCode({address,sinceTs,...})，
// 但真实工程需要「租借 → 读码 → 结算/释放」四段，否则并发下会重复发同一个邮箱、
// 失败后邮箱被永久锁死。
//
// 关键设计：
//   · canonical_email = 小写 + 去 +tag + 去 Gmail 点号 → 防别名绕过去重；
//   · 租约带 TTL，进程中断后由 recompute/expireLeases 回收，不用人工清库；
//   · readCode 必须带 sinceTs，避免读到上一封历史验证码；
//   · 判死有门禁（2026-12-07 外部复核采纳）：单次收不到码只 release，
//     只有「读信通道正常 + 原始来信为 0 + 跨 ≥2 个目标连续 ≥3 次」才标 dead。
//     读信通道异常、有信但没提出码，一律不判死（那是链路/提码规则的问题，不是邮箱死了）。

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
 * 保留前缀：这些地址若在 Email Routing 里有精确规则，信会被转走而不进 Worker，
 * 从池子里分配出去等于「死信箱」。在灌池时就拒掉，而不是等到注册失败才发现。
 */
export const RESERVED_LOCALPARTS = new Set(['dev', 'admin', 'postmaster', 'abuse', 'root', 'noreply', 'no-reply']);

const DEAD_MIN_STREAK = 3;
const DEAD_MIN_TARGETS = 2;

/**
 * @param {object} opts
 * @param {string} opts.dbPath           SQLite 文件（默认 farm/state/mailbox.sqlite）
 * @param {Function} [opts.readMailbox]  async ({address, sinceTs, matcher, excludeIds, timeoutMs}) => {code,evidence,...}
 * @param {number} [opts.leaseTtlMs]     租约 TTL（默认 30 分钟）
 */
export function createMailboxPool({ dbPath, readMailbox, reader = null, leaseTtlMs = 30 * 60 * 1000 } = {}) {
    // readMailbox 是取信函数；reader 是整个适配器对象（带 snapshot 等附加能力）。
    // 只给函数时快照能力缺席，去重退化为纯时间下界。
    const source = reader || readMailbox;
    const snapshotFn = source?.snapshot;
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
    // 判死门禁用的两列（老库就地补列；SQLite 没有 ADD COLUMN IF NOT EXISTS）
    for (const [col, ddl] of [['fail_streak', 'INTEGER NOT NULL DEFAULT 0'], ['fail_targets', "TEXT NOT NULL DEFAULT '[]'"]]) {
        try { db.exec(`ALTER TABLE mailbox ADD COLUMN ${col} ${ddl}`); } catch { /* 已存在 */ }
    }

    const now = () => Date.now();

    function expireLeases() {
        const r = db.prepare("UPDATE lease SET state='expired' WHERE state='leased' AND expires_at < ?").run(now());
        return Number(r.changes || 0);
    }

    return {
        name: 'mailbox-pool',
        path: file,

        /** 批量导入邮箱（产号后回填）；保留前缀直接拒收 */
        seed(addresses = [], provider = 'catchall') {
            const ins = db.prepare('INSERT OR IGNORE INTO mailbox (email, canonical, provider, health, created_at) VALUES (?,?,?,?,?)');
            let added = 0;
            const rejected = [];
            for (const a of addresses) {
                const email = String(a || '').trim().toLowerCase();
                if (!email.includes('@')) continue;
                const local = email.slice(0, email.lastIndexOf('@'));
                if (RESERVED_LOCALPARTS.has(local)) { rejected.push({ email, reason: 'reserved-localpart' }); continue; }
                const r = ins.run(email, canonicalEmail(email), provider, 'active', now());
                added += Number(r.changes || 0);
            }
            return { added, rejected, total: this.balance().total };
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

        /** 该地址当前已有的 messageId 快照（发码点击之前调用，取码时用作去重基线） */
        async snapshot({ address, limit = 50 } = {}) {
            if (typeof snapshotFn !== 'function') return [];
            return snapshotFn({ address, limit });
        },

        /** magic-link 取信：透传给 reader（figma 这类只发验证链接的站点用） */
        async readLink(opts = {}) {
            if (typeof source?.readLink !== 'function') {
                const err = new Error('取信通道没有 readLink 能力（magic-link 站点无法处理）');
                err.code = 'MAILBOX_READER_MISSING';
                throw err;
            }
            const res = await source.readLink(opts);
            if (res?.link) {
                db.prepare('UPDATE mailbox SET last_verified_at = ?, fail_streak = 0, fail_targets = ? WHERE email = ?')
                    .run(now(), '[]', String(opts.address || '').toLowerCase());
            }
            return res;
        },

        /** 读验证码：sinceTs 必给；excludeIds 排除发码前已存在的旧信 */
        async readCode({ address, sinceTs, matcher = null, excludeIds = [], fromMatch = null, timeoutMs = 120000 } = {}) {
            if (!readMailbox) {
                const err = new Error('未注入 readMailbox 实现（邮箱池只有状态，没有取信通道）');
                err.code = 'MAILBOX_READER_MISSING';
                throw err;
            }
            // sinceTs=0 是合法值（不限下界），不能被 || 吞成 Date.now()
            const raw = Number(sinceTs);
            const since = Number.isFinite(raw) && raw >= 0 ? raw : Date.now();
            const res = await readMailbox({ address, sinceTs: since, matcher, excludeIds, fromMatch, timeoutMs });
            if (res?.code) {
                db.prepare('UPDATE mailbox SET last_verified_at = ?, fail_streak = 0, fail_targets = ? WHERE email = ?')
                    .run(now(), '[]', String(address).toLowerCase());
            }
            return res || null;
        },

        /**
         * 收不到码时的失败记账。返回是否真的判死。
         * 判死门禁：读信通道异常 / 有原始来信 —— 一律不判死；
         * 只有「通道正常 + 原始来信 0」且跨 ≥2 目标、连续 ≥3 次才 dead。
         */
        noteFailure({ address, target = 'generic', evidence = null } = {}) {
            const email = String(address || '').toLowerCase();
            const row = db.prepare('SELECT * FROM mailbox WHERE email = ?').get(email);
            if (!row) return { dead: false, reason: 'unknown-mailbox' };

            const ev = evidence || {};
            if (ev.readerStatus != null && Number(ev.readerStatus) !== 200) {
                return { dead: false, reason: 'reader-error', detail: `readerStatus=${ev.readerStatus}` };
            }
            if (Number(ev.rawMailCount || 0) > 0) {
                // 有信但没提出码：问题在提码规则，邮箱是活的
                return { dead: false, reason: 'parse-miss', detail: `rawMailCount=${ev.rawMailCount}` };
            }

            const targets = new Set();
            try { for (const t of JSON.parse(row.fail_targets || '[]')) targets.add(t); } catch { /* 坏数据忽略 */ }
            targets.add(target);
            const streak = Number(row.fail_streak || 0) + 1;
            db.prepare('UPDATE mailbox SET fail_streak = ?, fail_targets = ? WHERE email = ?')
                .run(streak, JSON.stringify([...targets]), email);

            const dead = targets.size >= DEAD_MIN_TARGETS && streak >= DEAD_MIN_STREAK;
            if (dead) db.prepare("UPDATE mailbox SET health = 'dead' WHERE email = ?").run(email);
            return {
                dead,
                reason: dead ? 'cross-target-no-mail' : 'insufficient-evidence',
                streak, targets: [...targets],
            };
        },

        /** 结算：bound 表示该邮箱已用于该目标；dead 只用于「已确认地址不可用」 */
        commit({ leaseId, target, status = 'bound' } = {}) {
            const l = db.prepare('SELECT * FROM lease WHERE lease_id = ?').get(leaseId);
            if (!l) return { ok: false, reason: 'lease-not-found' };
            db.prepare('UPDATE lease SET state = ? WHERE lease_id = ?').run(status, leaseId);
            if (status === 'dead') {
                db.prepare("UPDATE mailbox SET health = 'dead' WHERE canonical = ?").run(l.canonical);
            }
            if (status === 'bound') {
                db.prepare('UPDATE mailbox SET fail_streak = 0, fail_targets = ? WHERE canonical = ?').run('[]', l.canonical);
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
