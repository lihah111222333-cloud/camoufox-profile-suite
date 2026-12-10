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
    try {
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            return { groups: {} };
        }
        return parsed;
    } catch (e) {
        if (e && (e.code === 'ENOENT' || e instanceof SyntaxError)) return { groups: {} };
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
        if (!data.groups || typeof data.groups !== 'object' || Array.isArray(data.groups)) {
            data.groups = {};
        }
        return data;
    };

    return {
        file: abs,

        /** 列出所有组（不含凭据明文） */
        list() {
            const { groups } = load();
            return Object.entries(groups)
                .filter(([, g]) => g && typeof g === 'object' && !Array.isArray(g))
                .map(([name, g]) => ({
                name,
                country: g.country || null,
                hasProxy: Boolean(g.proxy),
                note: g.note || '',
                createdAt: g.createdAt || null,
                lastUsedAt: g.lastUsedAt || null,
                accounts: g.accounts || 0,
                // 探活结论：ALIVE / DEAD / PROBE_ERROR / undefined（从未探过）
                probeState: g.lastProbe?.state || null,
                probeAt: g.lastProbe?.at || null,
                exitIp: g.lastProbe?.ip || null,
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

        /**
         * 探活单个组：走它自己的 socks5 拉一次 ipinfo，返回 ALIVE/DEAD/PROBE_ERROR。
         *
         * 为什么必须做：2026-12-07 实测，8 条登记时全 ALIVE 的越南隧道，
         * 用 1 小时后 2 条开始返回 NS_ERROR_CONNECTION_REFUSED。
         * 不探活就直接跑，表现为「浏览器打开网站失败」，看起来像站点问题，
         * 实际是隧道死了 —— 排查方向会完全跑偏。
         *
         * 三态区分沿用隧道池纪律：只有明确的连接失败才算 DEAD，
         * 探针自身装配错误记 PROBE_ERROR，不当成设备死亡。
         */
        async probe(group, { timeoutMs = 15000 } = {}) {
            const r = this.resolve(group);
            const { execFile } = await import('node:child_process');
            const host = r.proxy.replace(/^socks5:\/\//i, '');
            return new Promise((resolve) => {
                execFile('curl', ['-s', '-m', String(Math.ceil(timeoutMs / 1000)), '--socks5-hostname', host, 'https://ipinfo.io/json'],
                    { timeout: timeoutMs + 5000 }, (err, stdout) => {
                        if (err && !stdout) {
                            const msg = String(err.message || err);
                            const dead = /refused|reset|timeout|timed out|could not resolve|exit code (6|7|28|52|56)/i.test(msg);
                            return resolve({ group, state: dead ? 'DEAD' : 'PROBE_ERROR', error: msg.slice(0, 90) });
                        }
                        try {
                            const j = JSON.parse(stdout);
                            this.markProbe(group, { state: 'ALIVE', ip: j.ip, country: j.country, org: (j.org || '').slice(0, 40) });
                            return resolve({ group, state: 'ALIVE', ip: j.ip, country: j.country, org: (j.org || '').slice(0, 40) });
                        } catch {
                            return resolve({ group, state: 'PROBE_ERROR', error: 'unparseable ipinfo output' });
                        }
                    });
            });
        },

        /** 探活全部组（并行）；DEAD 的写进 lastProbe 供下次选组时跳过 */
        async probeAll({ concurrency = 4, timeoutMs = 15000 } = {}) {
            const names = this.list().map((x) => x.name);
            const out = [];
            let i = 0;
            const worker = async () => {
                while (i < names.length) {
                    const name = names[i++];
                    const r = await this.probe(name, { timeoutMs }).catch((e) => ({ group: name, state: 'PROBE_ERROR', error: String(e?.message || e).slice(0, 80) }));
                    if (r.state === 'DEAD') this.markProbe(name, { state: 'DEAD', error: r.error });
                    out.push(r);
                }
            };
            await Promise.all(Array.from({ length: Math.min(concurrency, names.length) }, worker));
            return out;
        },

        /** 记录一次探活结果 */
        markProbe(group, { state, ip = null, country = null, org = null, error = null }) {
            const data = load();
            const g = data.groups[group];
            if (!g) return null;
            g.lastProbe = { state, ip, country, org, error, at: new Date().toISOString() };
            fs.writeFileSync(abs, JSON.stringify(data, null, 2) + '\n');
            return g.lastProbe;
        },

        /** 挑一个当前健康的组（lastProbe 为 ALIVE 或从未探过），供 run 自动降级用 */
        pickHealthy() {
            const rows = this.list();
            // 只跳过明确的 DEAD。PROBE_ERROR 是探针自身异常（超时/装配/解析），
            // 按隧道池纪律「代码异常一律保留」，不能被当成设备死亡而排除。
            const alive = rows.filter((x) => {
                const g = load().groups[x.name];
                return !g?.lastProbe || g.lastProbe.state !== 'DEAD';
            });
            return alive.length ? alive[0].name : null;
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
