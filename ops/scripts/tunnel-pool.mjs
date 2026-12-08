// SPDX-License-Identifier: AGPL-3.0-or-later
//
// tunnel-pool.mjs —— 出口隧道引用计数池。
//
// 背景：批量任务里「一个账号一条独占隧道」会让设备池变成硬上限
// （EDGE_PROXY_MAX_DEVICES 默认 8 → 第 9 个账号直接 edge_no_candidate 抛错）。
// 实际需要的是「单个出口 IP 承载多个浏览器」，所以把隧道做成可共享资源：
//
//   · 同一条隧道被 N 个 profile 共用（N = perTunnel），refs 归零才真正 DELETE
//   · acquire 内部单飞：一次只有一个 worker 在建新隧道，避免并发 worker
//     同时判定「没余量」各自建一条，反而多耗一台设备
//   · release 时必须先把服务端隧道 DELETE 掉，再从 usedSns 摘除设备。
//     顺序反了会出现「本地已放、服务端还在」的空窗，下一个 worker 挑到它
//     会被 exclude_has_tunnel 挡住，白等 2 分钟到 edge_tunnel_not_running。

export class TunnelPool {
    /**
     * @param {object} opts
     * @param {object} opts.client         netd-edge 客户端（需有 request 方法）
     * @param {Function} opts.create       async (country, usedSns) => { sn, country, proxy, scannerEntry, exitIp }
     * @param {Function} opts.releaseRemote async (sn) => void  真正 DELETE 隧道
     * @param {Set} [opts.usedSns]         设备占位集合（与 pickCandidate 共用同一份）
     * @param {number} [opts.perTunnel]   单条隧道承载的浏览器数
     * @param {object} [opts.journal]      流水账（tunnel-journal.mjs），用于精确圈定孤儿
     */
    constructor({ client, create, releaseRemote, usedSns, perTunnel = 4, journal = null }) {
        if (typeof create !== 'function') throw new TypeError('TunnelPool 需要 create 函数');
        if (typeof releaseRemote !== 'function') throw new TypeError('TunnelPool 需要 releaseRemote 函数');
        this.client = client;
        this.create = create;
        this.releaseRemote = releaseRemote;
        this.journal = journal; // 建隧道登记、释放销账；异常退出留下的条目即孤儿
        this.usedSns = usedSns || new Set();
        this.perTunnel = Math.max(1, Number(perTunnel) || 1);
        this.entries = new Map(); // sn -> { dev, refs, capacity }
        this._slot = Promise.resolve();
        this.createdCount = 0;
    }

    /** 当前池状态（给日志用）。 */
    stats() {
        const rows = [...this.entries.entries()].map(([sn, e]) => ({
            sn,
            refs: e.refs,
            capacity: e.capacity,
            country: e.dev.country
        }));
        return { tunnels: rows.length, browsers: rows.reduce((n, r) => n + r.refs, 0), perTunnel: this.perTunnel, rows };
    }

    /**
     * 取一个出口（可能复用已有隧道，也可能新建一条）。
     * @param {string} country 优先国家
     * @param {object} [opts]
     * @param {string} [opts.preferSn] profile 绑定过某台设备时的粘性优先
     */
    async acquire(country, { preferSn } = {}) {
        // 1) 粘性：这个 profile 上次走的就是这台设备，且它还有余量
        if (preferSn) {
            const hit = this.entries.get(preferSn);
            if (hit && hit.refs < hit.capacity) {
                hit.refs += 1;
                return { dev: hit.dev, reused: true, sticky: true };
            }
        }

        // 2) 复用还有余量的现有隧道。
        // 2026-12-06 实测出现过 capacity=5 却挂到 6 个 worker 的超订，
        // 这里加一条不变量日志：下次再现时能直接看到每次 acquire 前后的 refs。
        const reusable = this._findReusable(country);
        if (reusable) {
            const before = reusable.refs;
            reusable.refs += 1;
            if (reusable.refs > reusable.capacity) {
                console.log(JSON.stringify({
                    t: new Date().toISOString(),
                    warn: 'perTunnel 超订',
                    sn: reusable.dev.sn,
                    before,
                    after: reusable.refs,
                    capacity: reusable.capacity
                }));
            }
            return { dev: reusable.dev, reused: true, sticky: false };
        }

        // 3) 单飞建新隧道
        const free = await this._acquireSlot();
        try {
            // 双检：排队期间别的 worker 可能已经建好一条有余量的隧道
            const again = this._findReusable(country);
            if (again) {
                again.refs += 1;
                return { dev: again.dev, reused: true, sticky: false };
            }
            // preferSn 要一路传到 create：跨轮次的粘性靠设备选择落地，
            // 不能只查 entries（新进程启动时 entries 是空的）。
            const dev = await this.create(country, this.usedSns, { preferSn });
            this.entries.set(dev.sn, { dev, refs: 1, capacity: this.perTunnel });
            this.createdCount += 1;
            if (this.journal) {
                this.journal.add(dev.sn, { country: dev.country || null, exitIp: dev.exitIp || null, perTunnel: this.perTunnel });
            }
            return { dev, reused: false, sticky: false };
        } finally {
            free();
        }
    }

    /** 归还一个出口引用；refs 归零才释放服务端隧道并把设备放回候选池。
     *  顺序是硬约束：先远端 DELETE 成功，才销账 + 把设备放回候选池。
     *  远端 5xx / 网络抖动导致 DELETE 失败时，**保留账本条目**（它成了孤儿，
     *  交给 --reap-orphans 按账本回收），设备也不放回池——否则下一个 worker 挑到它
     *  会被 exclude_has_tunnel 挡住，白等到超时。 */
    async release(sn) {
        if (!sn) return { released: false };
        const e = this.entries.get(sn);
        if (!e) return { released: false, reason: 'not_pooled' };
        e.refs -= 1;
        if (e.refs > 0) return { released: false, refs: e.refs };
        this.entries.delete(sn);
        const remote = await this.releaseRemote(sn);
        if (remote === false) {
            // 远端没删掉：账本留着，把引用补回去，让 drainAll / reap 继续负责它
            e.refs = 0;
            this.entries.set(sn, e);
            return { released: false, orphan: true, sn };
        }
        if (this.journal) this.journal.remove(sn); // 销账：正常释放的隧道不该再被当孤儿
        this.usedSns.delete(sn); // 隧道确实删掉了，设备重新入池（Patch A）
        return { released: true };
    }

    /** 退出/信号兜底：把所有隧道一次性拆掉。远端删不掉的留在账本里当孤儿。 */
    async drainAll() {
        const sns = [...this.entries.keys()];
        this.entries.clear();
        const orphans = [];
        for (const sn of sns) {
            const remote = await this.releaseRemote(sn);
            if (remote === false) { orphans.push(sn); continue; }
            if (this.journal) this.journal.remove(sn);
            this.usedSns.delete(sn);
        }
        return { sns, orphans };
    }

    _findReusable(country) {
        const cc = String(country || '').toUpperCase();
        for (const e of this.entries.values()) {
            if (e.refs >= e.capacity) continue;
            if (!cc) return e;
            if (String(e.dev.country || '').toUpperCase() === cc) return e;
        }
        return null; // 国家不匹配不降级：宁可新开一条，也不打乱地理一致性
    }

    _acquireSlot() {
        const prev = this._slot;
        let release;
        this._slot = new Promise((resolve) => { release = resolve; });
        return prev.then(() => release);
    }
}

export default TunnelPool;
