import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadCredentials, hasFullCredentials, hasPasswordOnly, assertPersisted, stats } from '../core/credentials.mjs';

function makeFile(rows) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-'));
    const f = path.join(dir, 'accounts-2fa.jsonl');
    fs.writeFileSync(f, rows.map((r) => JSON.stringify(r)).join('\n') + '\n', { mode: 0o600 });
    return f;
}

test('多行合并：凭据在早期行、后期行不带凭据，仍能读到', () => {
    const f = makeFile([
        { email: 'a@gmail.com', stage: 'form-done', password: 'Pw1', totpSecret: 'T1' },
        { email: 'a@gmail.com', stage: 'final' },
        { email: 'a@gmail.com', stage: 'login-check' },
        { email: 'a@gmail.com', stage: 'exit-meta' }
    ]);
    const c = loadCredentials('a@gmail.com', f);
    assert.equal(c.password, 'Pw1');
    assert.equal(c.totpSecret, 'T1');
    assert.equal(c.rows, 4);
    assert.equal(hasFullCredentials('a@gmail.com', f), true);
});

test('只有密码无 2FA：hasPasswordOnly 为 true、hasFullCredentials 为 false', () => {
    const f = makeFile([{ email: 'b@gmail.com', password: 'Pw2' }]);
    assert.equal(hasPasswordOnly('b@gmail.com', f), true);
    assert.equal(hasFullCredentials('b@gmail.com', f), false);
});

test('不存在的账号返回 null，不抛错', () => {
    const f = makeFile([{ email: 'c@gmail.com', password: 'Pw3' }]);
    assert.equal(loadCredentials('nobody@gmail.com', f), null);
});

test('assertPersisted：无记录抛 CRED_NOT_FOUND', () => {
    const f = makeFile([]);
    assert.throws(() => assertPersisted('x@gmail.com', {}, f), (e) => e.code === 'CRED_NOT_FOUND');
});

test('assertPersisted：有记录无密码抛 CRED_NO_PASSWORD', () => {
    const f = makeFile([{ email: 'y@gmail.com', stage: 'login-check' }]);
    assert.throws(() => assertPersisted('y@gmail.com', {}, f), (e) => e.code === 'CRED_NO_PASSWORD');
});

test('assertPersisted：requireTotp 缺 2FA 抛 CRED_NO_TOTP，不要求时通过', () => {
    const f = makeFile([{ email: 'z@gmail.com', password: 'Pw9' }]);
    assert.throws(() => assertPersisted('z@gmail.com', { requireTotp: true }, f), (e) => e.code === 'CRED_NO_TOTP');
    assert.equal(assertPersisted('z@gmail.com', {}, f).password, 'Pw9');
});

test('stats 按 email 去重并跨行合并', () => {
    const f = makeFile([
        { email: 'p@gmail.com', password: 'A', totpSecret: 'T' },
        { email: 'p@gmail.com', stage: 'final' },
        { email: 'q@gmail.com', password: 'B' },
        { email: 'r@gmail.com', stage: 'x' }
    ]);
    const s = stats(f);
    assert.equal(s.total, 3);
    assert.equal(s.withPassword, 2);
    assert.equal(s.withTotp, 1);
    assert.equal(s.full, 1);
});
