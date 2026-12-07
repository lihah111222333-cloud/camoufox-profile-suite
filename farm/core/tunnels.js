// SPDX-License-Identifier: AGPL-3.0-or-later
//
// tunnels.js — 隧道按「账号组」绑定。
//
// 为什么需要它：2026-12-07 实测 digitalocean 时发现，同一出口 IP 连续注册会让
// Friendly Captcha 的风险评分累积（第一次 action:pass，3 分钟后同 IP 直接进
// /security/registrations）。结论是——**同一个出口不能反复用来注册**。
// 而一批号本来就该共用同一个「身份」（同国别、同 ASN、同 IP 段更自然），
// 所以正确的粒度不是「一账号一隧道」，而是「一组号一隧道」。
//
// 设计取舍：
//   · 组是显式声明的，不自动分配 —— 自动分配会让「这批号是哪条隧道注册的」不可追溯，
//     出问题时要反查账号与出口的对应关系就断了。
//   · 隧道条目带 note / createdAt / lastUsedAt，便于判断「这条隧道还能不能再注册」。
//   · 不做引用计数：组是长期绑定，不是并发资源池（那是 tunnel-pool.mjs 的职责）。

import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_FILE = 'farm/state/tunnels.json';

function readJson(file) {
    try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {
        if (e.code === 'ENOENT') return { groups: {} };
        throw e;
    }
}

/**
 * @param {object} [opts]
 * @param {string} [opts.file] 绑定表路径
 * @param {Function} [opts.log]
 */
export function createTunnelRegistry({ file = DEFAULT_FILE, log = () => {} } = {}) {
    const abs = path.resolve(file);

    const load = () => {
        const data = readJson(abs);
        if (!data.groups || typeof data.groups !== 'object') data.groups = {};
        return data;
    };

    return {
        file: abs,

        /** 列出所有组（不含凭据明文） */
        list() {
            const { groups } = load();
            return Object.entries(groups).map(([name, g]) => ({
                name,
                country: g.country || null,
                hasProxy: Boolean(g.proxy),
                note: g.note || '',
                createdAt: g.createdAt || null,
                lastUsedAt: g.lastUsedAt || null,
                accounts: g.accounts || 0,
            }));
        },

        /**
         * 解析某组对应的代理串。
         * 找不到组就抛 —— 不做「找不到就退回默认隧道」的兜底，
         * 否则一条配错的组名会静默用上别的出口，注册记录与出口就对不上了。
         */
        resolve(group) {
            if (!group) throw new Error('未指定隧道组（--tunnel-group）');
            const { groups } = load();
            const g = groups[group];
            if (!g) throw new Error(`隧道组不存在: ${group}（可用: ${Object.keys(groups).join(', ') || '无'}）`);
            if (!g.proxy) throw new Error(`隧道组 ${group} 没有 proxy 字段`);
            return {
                group,
                proxy: String(g.proxy).replace(/^socks5h:\/\//i, 'socks5://'),
                country: g.country || null,
                note: g.note || '',
            };
        },

        /** 注册/更新一个组。已存在则覆盖 proxy，保留 createdAt。 */
        upsert(group, { proxy, country = null, note = '' }) {
            if (!group) throw new Error('组名必填');
            if (!proxy) throw new Error('proxy 必填');
            const data = load();
            const prev = data.groups[group] || {};
            data.groups[group] = {
                proxy: String(proxy),
                country,
                note,
                createdAt: prev.createdAt || new Date().toISOString(),
                lastUsedAt: prev.lastUsedAt || null,
                accounts: prev.accounts || 0,
            };
            fs.mkdirSync(path.dirname(abs), { recursive: true });
            fs.writeFileSync(abs, JSON.stringify(data, null, 2) + '\n');
            log(`[tunnels] 已写入组 ${group}`);
            return data.groups[group];
        },

        /** 记一次使用：把 lastUsedAt 与累计账号数推上去，用于判断该组还能不能继续注册 */
        touch(group, { addAccounts = 0 } = {}) {
            const data = load();
            const g = data.groups[group];
            if (!g) return null;
            g.lastUsedAt = new Date().toISOString();
            g.accounts = Number(g.accounts || 0) + addAccounts;
            fs.writeFileSync(abs, JSON.stringify(data, null, 2) + '\n');
            return g;
        },

        /** 最近一次使用距今多少毫秒（没有记录返回 null）—— 冷却判据用 */
        cooldownMs(group) {
            const { groups } = load();
            const g = groups[group];
            if (!g?.lastUsedAt) return null;
            const t = Date.parse(g.lastUsedAt);
            if (!Number.isFinite(t)) return null;
            return Date.now() - t;
        },
    };
}

export default createTunnelRegistry;
