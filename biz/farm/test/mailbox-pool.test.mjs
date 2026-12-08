// 邮箱池判死门禁 / 保留前缀 / 去重基线 回归测试
// 来源：2026-12-07 外部复核采纳的三条硬规则
import fs from 'node:fs';
import { createMailboxPool, RESERVED_LOCALPARTS } from '../core/adapters/mailbox-pool.mjs';

const db = '/tmp/farm-mailbox-test-' + Date.now() + '.sqlite';

/** 假取信通道：items 里 ts >= sinceTs 且不在 excludeIds 的算新信 */
function makeReader(items) {
  return {
    async snapshot({ address }) { return items.map((i) => `${address}:${i.ts}`); },
    async readMailbox({ address, sinceTs, excludeIds = [] }) {
      const fresh = items.filter((i) => i.ts >= sinceTs && !excludeIds.includes(`${address}:${i.ts}`));
      if (!fresh.length) {
        return { code: null, reason: 'MAILBOX_EMPTY', evidence: { readerStatus: 200, rawMailCount: 0 } };
      }
      return { code: fresh[0].codes[0], messageId: `${address}:${fresh[0].ts}`, receivedAt: fresh[0].ts };
    },
  };
}

const reader = makeReader([{ ts: 1000, codes: ['111111'] }, { ts: 9000, codes: ['222222'] }]);
const pool = createMailboxPool({ dbPath: db, readMailbox: reader.readMailbox, reader });

const results = [];
const check = (name, ok, detail) => results.push({ name, ok: !!ok, detail });

// ── 1. 保留前缀
const seeded = pool.seed(['a1@mcbql3.cc', 'dev@mcbql3.cc', 'admin@mcbql3.cc'], 'catchall');
check('保留前缀被拒收', seeded.rejected.length === 2 && seeded.added === 1, JSON.stringify(seeded));
check('dev 在保留名单里', RESERVED_LOCALPARTS.has('dev'), '');

// ── 2. 去重基线：快照里的旧信不被当成新码
const snap = await pool.snapshot({ address: 'a1@mcbql3.cc' });
check('快照返回全部 messageId', snap.length === 2, JSON.stringify(snap));
const hit = await pool.readCode({ address: 'a1@mcbql3.cc', sinceTs: 0, excludeIds: snap, timeoutMs: 0 });
check('全部排除后取不到码（不串旧信）', hit === null || hit.code == null, JSON.stringify(hit));
const hit2 = await pool.readCode({ address: 'a1@mcbql3.cc', sinceTs: 0, excludeIds: [snap[0]], timeoutMs: 0 });
check('只排除旧信时取到新信 222222', hit2?.code === '222222', JSON.stringify(hit2));

// ── 3. 判死门禁
pool.seed(['b1@mcbql3.cc'], 'catchall');
const vReader = pool.noteFailure({ address: 'b1@mcbql3.cc', target: 'figma', evidence: { readerStatus: 500, rawMailCount: 0 } });
check('读信通道异常不判死', vReader.dead === false && vReader.reason === 'reader-error', JSON.stringify(vReader));

const vParse = pool.noteFailure({ address: 'b1@mcbql3.cc', target: 'figma', evidence: { readerStatus: 200, rawMailCount: 2 } });
check('有信但没提出码不判死', vParse.dead === false && vParse.reason === 'parse-miss', JSON.stringify(vParse));

const noEv = pool.noteFailure({ address: 'b1@mcbql3.cc', target: 'figma', evidence: null });
check('无证据按「信箱空」记账但不判死', noEv.dead === false, JSON.stringify(noEv));
pool.noteFailure({ address: 'b1@mcbql3.cc', target: 'figma', evidence: null });
const single = pool.noteFailure({ address: 'b1@mcbql3.cc', target: 'figma', evidence: null });
check('单目标连续 3 次仍不判死', single.dead === false && single.targets.length === 1, JSON.stringify(single));

pool.noteFailure({ address: 'b1@mcbql3.cc', target: 'spotify', evidence: null });
const cross = pool.noteFailure({ address: 'b1@mcbql3.cc', target: 'spotify', evidence: null });
check('跨 2 目标连续达标才判死', cross.dead === true && cross.reason === 'cross-target-no-mail', JSON.stringify(cross));

const bal = pool.balance();
check('判死后 active 减少（a1 活、b1 死）', bal.total === 2 && bal.active === 1, JSON.stringify(bal));

// ── 4. 成功结算清零失败计数
pool.seed(['c1@mcbql3.cc'], 'catchall');
pool.noteFailure({ address: 'c1@mcbql3.cc', target: 'figma', evidence: null });
const lease = pool.acquire({ target: 'figma2' });
check('acquire 优先拿未验证过的地址', lease.address === 'c1@mcbql3.cc', JSON.stringify(lease));
await pool.readCode({ address: lease.address, sinceTs: 0, timeoutMs: 0 });
pool.release({ leaseId: lease.leaseId });
const afterReset = pool.noteFailure({ address: 'c1@mcbql3.cc', target: 'figma3', evidence: null });
check('读码成功会清零 fail_streak', afterReset.streak === 1, JSON.stringify(afterReset));

let fail = 0;
for (const r of results) {
  if (!r.ok) fail++;
  console.log((r.ok ? 'PASS' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   got=' + r.detail));
}
pool.close();
fs.rmSync(db, { force: true });
console.log('---');
console.log(fail === 0 ? 'ALL_PASS (' + results.length + ')' : 'FAILED ' + fail + '/' + results.length);
process.exit(fail === 0 ? 0 : 1);
