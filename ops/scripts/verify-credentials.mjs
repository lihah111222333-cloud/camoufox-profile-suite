// verify-credentials.mjs —— 核对账本里的账号是否都在凭据权威源里齐全
//
// 用法：node ops/scripts/verify-credentials.mjs [--quiet]
// 退出码：0 全部齐全；1 有缺失（并打印清单）
// 只读，不改任何文件。
import fs from 'node:fs';
const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const QR = ROOT + '/farm/state/accounts-qr.jsonl';
const CRED = await import(ROOT + '/farm/core/credentials.mjs');

const rows = [];
if (fs.existsSync(QR)) {
    const raw = fs.readFileSync(QR, 'utf8').replace(/^\uFEFF/, '');
    for (const line of raw.split(/\r\n|\r|\n/)) {
        const trimmed = line.trim().replace(/^\uFEFF/, '');
        if (!trimmed) continue;
        try {
            const j = JSON.parse(trimmed);
            if (j && typeof j === 'object' && !Array.isArray(j)) rows.push(j);
        } catch { /* skip */ }
    }
}

// 账本里"算建出来"的账号：有过 final 或 2fa-done 或 signup-done
const built = new Map();
for (const r of rows) {
    const e = String(r.email || '').toLowerCase().trim();
    if (!e) continue;
    const st = String(r.stage || r.event || '');
    if (!/final|2fa-done|signup-done/.test(st)) continue;
    if (!built.has(e)) built.set(e, { stages: new Set(), has2fa: false });
    built.get(e).stages.add(st);
    if (r.totpSecret) built.get(e).has2fa = true;
}

const missing = [];
const partial = [];
for (const [email, info] of built) {
    const c = CRED.loadCredentials(email);
    if (!c || !c.password) missing.push(email);
    else if (info.has2fa && !c.totpSecret) partial.push(email);
}

const s = CRED.stats();
console.log('账本中已建账号数 = ' + built.size);
console.log('权威源统计：总数=' + s.total + ' 有密码=' + s.withPassword + ' 有2FA=' + s.withTotp + ' 齐全=' + s.full);

if (missing.length) {
    console.log('\n❌ 权威源缺密码的账号（' + missing.length + '）：');
    for (const e of missing) console.log('   ' + e);
}
if (partial.length) {
    console.log('\n⚠ 账本有 2FA 但权威源缺 2FA 的账号（' + partial.length + '）：');
    for (const e of partial) console.log('   ' + e);
}
if (!missing.length && !partial.length) {
    console.log('\n✅ 全部齐全，无缺失');
    process.exit(0);
} else {
    process.exit(1);
}
