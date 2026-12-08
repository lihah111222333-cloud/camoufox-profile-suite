// 热接管状态机回归测试
import fs from 'node:fs';
import { createHandoffStore, createHandoffController, HANDOFF_STATE } from '../core/handoff.js';

const file = '/tmp/farm-handoff-test-' + Date.now() + '.jsonl';
const results = [];
const check = (name, ok, detail) => results.push({ name, ok: !!ok, detail });
const mkStore = (suffix = '') => createHandoffStore({ file: file + suffix });

// 1) 挑战一直存在 → TTL 过期
{
  const store = mkStore();
  const c = createHandoffController({ store, ttlMs: 400, pollMs: 80, receiptMs: 300 });
  const r = await c.awaitHuman({
    meta: { targetId: 'figma', profileId: 'p1', exitProxy: 'socks5://x:***@h:1' },
    isChallengePresent: async () => true,
    retrySubmit: async () => { throw new Error('不该被调用'); },
    hasSuccessReceipt: async () => false,
  });
  check('挑战不消失 → ttl-expired', r.resumed === false && r.evidence === 'ttl-expired', JSON.stringify(r));
  check('落盘 AWAITING_HUMAN → FAILED_OR_EXPIRED',
    store.readAll().map((x) => x.state).join(',') === 'AWAITING_HUMAN,FAILED_OR_EXPIRED',
    store.readAll().map((x) => x.state).join(','));
}

// 2) 挑战消失 + 业务回执 → 成功
{
  const store = mkStore('.2');
  const c = createHandoffController({ store, ttlMs: 2000, pollMs: 60, receiptMs: 1500 });
  // 模拟：人工在 200ms 后过完挑战（iframe 消失），系统随即自动重试提交
  const t0 = Date.now();
  let retried = 0;
  const r = await c.awaitHuman({
    meta: { targetId: 'figma', profileId: 'p2' },
    isChallengePresent: async () => Date.now() - t0 < 200,
    retrySubmit: async () => { retried += 1; },
    hasSuccessReceipt: async () => retried > 0,
  });
  check('挑战消失+回执 → 成功', r.resumed === true && r.evidence === 'signup-2xx', JSON.stringify(r));
  check('只重试一次提交', retried === 1, String(retried));
  const states = store.readAll().map((x) => x.state);
  check('状态序列完整', states.includes('HUMAN_RESUMING') && states.includes('POST_SUBMIT_VERIFYING') && states[states.length - 1] === 'COMPLETED', states.join(','));
}

// 3) 挑战消失但无回执 → 不算成功
{
  const store = mkStore('.3');
  const c = createHandoffController({ store, ttlMs: 2000, pollMs: 60, receiptMs: 300 });
  const r = await c.awaitHuman({
    meta: { targetId: 'x' },
    isChallengePresent: async () => false,
    retrySubmit: async () => {},
    hasSuccessReceipt: async () => false,
  });
  check('挑战消失但无回执 → 失败', r.resumed === false && r.evidence === 'challenge-gone-but-no-receipt', JSON.stringify(r));
}

// 4) 回执判定排除挑战类接口
{
  const c = createHandoffController({ store: mkStore('.4'), ttlMs: 100, pollMs: 50 });
  check('arkose 200 不算业务回执', c.isBusinessReceipt([{ url: 'https://www.figma.com/api/arkose/on_for_user', status: 200 }]) === false, '');
  check('signup 200 算业务回执', c.isBusinessReceipt([{ url: 'https://www.figma.com/api/signup', status: 200 }]) === true, '');
  check('4xx 不算业务回执', c.isBusinessReceipt([{ url: 'https://x.com/api/signup', status: 403 }]) === false, '');
}

let fail = 0;
for (const r of results) { if (!r.ok) fail++; console.log((r.ok ? 'PASS' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   got=' + r.detail)); }
for (const s of ['', '.2', '.3', '.4']) { try { fs.rmSync(file + s, { force: true }); } catch {} }
console.log('---');
console.log(fail === 0 ? 'ALL_PASS (' + results.length + ')' : 'FAILED ' + fail + '/' + results.length);
process.exit(fail === 0 ? 0 : 1);
