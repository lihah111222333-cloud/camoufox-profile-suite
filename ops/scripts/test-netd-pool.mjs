// SPDX-License-Identifier: AGPL-3.0-or-later
//
// test-netd-pool.mjs —— tunnel-pool / profile-store 的离线自检（不连网、不建设备）。
//   node scripts/test-netd-pool.mjs
//
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { TunnelPool } from './tunnel-pool.mjs';
import { createJournal } from './tunnel-journal.mjs';
import {
    profileIdFor,
    profilePaths,
    loadProfile,
    saveStorageState,
    saveContextState,
    saveBinding,
    listProfiles
} from '../../biz/scripts/profile-store.mjs';

function makeFakeEdge() {
    const created = [];
    const deleted = [];
    let seq = 0;
    return {
        created,
        deleted,
        create: async (country, usedSns) => {
            seq += 1;
            const sn = `SN${String(seq).padStart(3, '0')}`;
            usedSns.add(sn);
            created.push(sn);
            return {
                sn,
                country: country || 'VN',
                proxy: { kind: 'socks5', host: '127.0.0.1', port: 11001 },
                scannerEntry: `socks5h://scanner+${sn}:pw@relay.cimetios.test:11001`,
                exitIp: `10.0.0.${seq}`
            };
        },
        releaseRemote: async (sn) => { deleted.push(sn); }
    };
}

test('perTunnel 内的并发共享一条隧道，超出才新开', async () => {
    const edge = makeFakeEdge();
    const usedSns = new Set();
    const pool = new TunnelPool({ client: {}, create: edge.create, releaseRemote: edge.releaseRemote, usedSns, perTunnel: 4 });

    const a1 = await pool.acquire('VN');
    const a2 = await pool.acquire('VN');
    const a3 = await pool.acquire('VN');
    const a4 = await pool.acquire('VN');
    assert.equal(a1.dev.sn, a2.dev.sn, '前四个应复用同一条隧道');
    assert.equal(a3.dev.sn, a1.dev.sn);
    assert.equal(a4.dev.sn, a1.dev.sn);
    assert.equal(edge.created.length, 1);

    const a5 = await pool.acquire('VN');
    assert.notEqual(a5.dev.sn, a1.dev.sn, '第 5 个应新开隧道');
    assert.equal(edge.created.length, 2);
    assert.deepEqual(pool.stats().rows.map((r) => r.refs).sort(), [1, 4]);
});

test('refs 归零才 DELETE 隧道并把设备放回候选池（Patch A）', async () => {
    const edge = makeFakeEdge();
    const usedSns = new Set();
    const pool = new TunnelPool({ client: {}, create: edge.create, releaseRemote: edge.releaseRemote, usedSns, perTunnel: 2 });
    const a1 = await pool.acquire('VN');
    const a2 = await pool.acquire('VN');
    const sn = a1.dev.sn;
    assert.ok(usedSns.has(sn));

    const r1 = await pool.release(sn);
    assert.equal(r1.released, false, '还有引用时不释放');
    assert.deepEqual(edge.deleted, [], '还有引用时不删隧道');
    assert.ok(usedSns.has(sn), '还有引用时设备留在占位集合');

    const r2 = await pool.release(a2.dev.sn);
    assert.equal(r2.released, true);
    assert.deepEqual(edge.deleted, [sn], '最后引用归还才删隧道');
    assert.equal(usedSns.has(sn), false, '删完隧道才把设备放回候选池');
});

test('粘性 preferSn 优先进同一条隧道', async () => {
    const edge = makeFakeEdge();
    const usedSns = new Set();
    const pool = new TunnelPool({ client: {}, create: edge.create, releaseRemote: edge.releaseRemote, usedSns, perTunnel: 4 });
    const first = await pool.acquire('VN');
    const other = await pool.acquire('VN', { preferSn: 'NOT_IN_POOL' });
    assert.equal(other.dev.sn, first.dev.sn);
    const sticky = await pool.acquire('VN', { preferSn: first.dev.sn });
    assert.equal(sticky.dev.sn, first.dev.sn);
    assert.equal(sticky.sticky, true);
});

test('并发 acquire 不会因为「同时判定没余量」而多建隧道', async () => {
    const edge = makeFakeEdge();
    const usedSns = new Set();
    const pool = new TunnelPool({ client: {}, create: edge.create, releaseRemote: edge.releaseRemote, usedSns, perTunnel: 5 });
    const results = await Promise.all(Array.from({ length: 20 }, () => pool.acquire('VN')));
    // 20 个浏览器 / 每条 5 个 → 恰好 4 条
    assert.equal(edge.created.length, 4, `应恰好建 4 条隧道，实际 ${edge.created.length}`);
    assert.equal(results.length, 20);
    assert.equal(pool.stats().browsers, 20);
});

test('国家不匹配不降级复用', async () => {
    const edge = makeFakeEdge();
    const usedSns = new Set();
    const pool = new TunnelPool({ client: {}, create: edge.create, releaseRemote: edge.releaseRemote, usedSns, perTunnel: 4 });
    await pool.acquire('VN');
    const id = await pool.acquire('ID');
    assert.equal(edge.created.length, 2, '换国家必须新开一条');
    assert.equal(id.dev.country, 'ID');
});

test('drainAll 清空所有隧道', async () => {
    const edge = makeFakeEdge();
    const usedSns = new Set();
    const pool = new TunnelPool({ client: {}, create: edge.create, releaseRemote: edge.releaseRemote, usedSns, perTunnel: 1 });
    await pool.acquire('VN');
    await pool.acquire('VN');
    const drained = await pool.drainAll();
    assert.equal(drained.sns.length, 2);
    assert.equal(drained.orphans.length, 0, '全部删除成功时没有孤儿');
    assert.equal(edge.deleted.length, 2);
    assert.equal(pool.stats().tunnels, 0);
    assert.equal(usedSns.size, 0);
});

test('远端 DELETE 失败时保留账本与设备占位，不假装释放成功', async () => {
    // 中继 502 窗口里 DELETE 会失败。以前的实现静默吞掉失败照样销账，
    // 服务端就留下一条没人认领的孤儿隧道，账本也查不到它。
    const journalDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'pg-journal-orphan-'));
    const journal = createJournal(journalDir);
    const usedSns = new Set();
    const edge = makeFakeEdge();
    const flaky = {
        create: edge.create,
        releaseRemote: async () => false // 远端删除失败
    };
    const pool = new TunnelPool({ client: {}, create: flaky.create, releaseRemote: flaky.releaseRemote, usedSns, perTunnel: 1, journal });

    const first = await pool.acquire('VN');
    assert.ok(journal.entries().some((e) => e.sn === first.dev.sn), '建隧道即登记账本');

    const res = await pool.release(first.dev.sn);
    assert.equal(res.released, false);
    assert.equal(res.orphan, true, '删除失败必须报 orphan');
    assert.ok(journal.entries().some((e) => e.sn === first.dev.sn), '账本条目必须留着，交给 --reap-orphans');
    assert.equal(usedSns.has(first.dev.sn), true, '设备不能放回候选池（服务端还有它的隧道）');
    assert.equal(pool.stats().tunnels, 1, '条目留在池里，等 drainAll 收尾');

    const drained = await pool.drainAll();
    assert.deepEqual(drained.orphans, [first.dev.sn], '收尾时仍删不掉就报进 orphans');
});

test('profileIdFor 生成稳定的三位序号', () => {
    assert.equal(profileIdFor('netd', 1), 'netd-001');
    assert.equal(profileIdFor('netd', 42), 'netd-042');
    assert.equal(profileIdFor('x/y', 3), 'x_y-003');
});

test('profile 落盘 → 回读 → 绑定，形成闭环', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-profile-'));
    const id = profileIdFor('netd', 1);

    const fresh = loadProfile(id, root);
    assert.equal(fresh.storageState, undefined, '首次运行没有 storage-state');
    assert.equal(fresh.binding, null);

    saveStorageState(id, { cookies: [{ name: 'SID', value: 'abc', domain: '.google.com' }], origins: [] }, root);
    const fakeContext = { storageState: async () => ({ cookies: [{ name: 'NID', value: 'xyz' }], origins: [] }) };
    const savedPath = await saveContextState(id, fakeContext, root);
    assert.ok(savedPath && fs.existsSync(savedPath), 'context 快照应落盘');

    saveBinding(id, { proxySn: 'SN001', country: 'VN', exitIp: '1.2.3.4', status: 'success' }, root);

    const back = loadProfile(id, root);
    assert.equal(back.storageState.cookies[0].name, 'NID', '应读到最新一次快照');
    assert.equal(back.binding.proxySn, 'SN001');
    assert.equal(back.binding.country, 'VN');
    assert.ok(back.binding.updatedAt, '绑定应带时间戳');

    const rows = listProfiles(root);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].profileId, id);
    assert.equal(rows[0].hasCookies, true);

    const indexFile = path.join(root, 'profile-index.jsonl');
    assert.equal(fs.readFileSync(indexFile, 'utf8').trim().split('\n').length, 1, '全局索引应追加一行');

    assert.ok(profilePaths(id, root).dir.includes(path.join('profiles', id)));
    fs.rmSync(root, { recursive: true, force: true });
});

test('坏掉的 storage-state 不影响启动（当新 profile 处理）', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-profile-bad-'));
    const id = 'netd-009';
    const p = profilePaths(id, root);
    fs.mkdirSync(p.dir, { recursive: true });
    fs.writeFileSync(p.state, '{ not json', 'utf8');
    const got = loadProfile(id, root);
    assert.equal(got.storageState, undefined);
    assert.equal(got.existed, false);
    fs.rmSync(root, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// tunnel-journal：孤儿只能认「本工具建的」，不能按 status=running 全删
// ---------------------------------------------------------------------------

test('journal 只在建隧道时登记、正常释放后销账', async () => {
    const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'pg-journal-'));
    const journal = createJournal(root);
    const edge = makeFakeEdge();
    const usedSns = new Set();
    const pool = new TunnelPool({
        client: {}, create: edge.create, releaseRemote: edge.releaseRemote, usedSns, perTunnel: 1, journal
    });

    const a1 = await pool.acquire('VN');
    assert.equal(journal.entries().length, 1, '建隧道即登记');
    assert.equal(journal.entries()[0].sn, a1.dev.sn);

    await pool.release(a1.dev.sn);
    assert.equal(journal.entries().length, 0, '正常释放后销账，不留孤儿');

    fs.rmSync(root, { recursive: true, force: true });
});

test('进程异常退出留下的账本条目就是孤儿，drainAll 后清空', async () => {
    const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'pg-journal-crash-'));
    const journal = createJournal(root);
    const edge = makeFakeEdge();
    const usedSns = new Set();
    const pool = new TunnelPool({
        client: {}, create: edge.create, releaseRemote: edge.releaseRemote, usedSns, perTunnel: 1, journal
    });

    const a = await pool.acquire('VN');
    const b = await pool.acquire('VN');
    assert.equal(journal.entries().length, 2);
    assert.deepEqual(edge.deleted, [], '异常退出前没有任何 DELETE');

    const drained = await pool.drainAll();
    assert.equal(drained.sns.length, 2);
    assert.equal(drained.orphans.length, 0);
    assert.equal(journal.entries().length, 0, 'drainAll 后账本清空');
    assert.equal(edge.deleted.length, 2);

    fs.rmSync(root, { recursive: true, force: true });
});

test('journal 是原子写：文件损坏时当空账本处理而不是抛错', () => {
    const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'pg-journal-bad-'));
    const journal = createJournal(root);
    fs.writeFileSync(journal.file, '{ broken', 'utf8');
    assert.deepEqual(journal.entries(), [], '坏账本读成空，不炸');
    journal.add('SN-X');
    assert.equal(journal.entries().length, 1, '坏账本之后仍可正常写入');
    assert.equal(JSON.parse(fs.readFileSync(journal.file, 'utf8'))['SN-X'] !== undefined, true);
    fs.rmSync(root, { recursive: true, force: true });
});

test('removeMany 只清指定 SN', () => {
    const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'pg-journal-many-'));
    const journal = createJournal(root);
    journal.add('SN-A');
    journal.add('SN-B');
    journal.add('SN-C');
    assert.equal(journal.removeMany(['SN-A', 'SN-C']), 2);
    assert.deepEqual(journal.entries().map((e) => e.sn), ['SN-B']);
    fs.rmSync(root, { recursive: true, force: true });
});
