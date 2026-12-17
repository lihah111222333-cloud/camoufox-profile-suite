// phone-dedupe.mjs — 持久化手机号使用记录与最小去重
// 发现：Google 对共享接收号会提示 "used too many times"，这些号必须记住，不能下次再被选中。
import fs from 'node:fs';
import path from 'node:path';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
export const PHONE_USAGE_FILE = process.env.PHONE_USAGE_FILE || path.join(ROOT, 'farm/state/phone-usage.jsonl');

function ensureDir(file) { try { fs.mkdirSync(path.dirname(file), { recursive: true }); } catch { /* ignore */ } }
export function phoneKey(phone) {
    if (phone === null || phone === undefined || typeof phone === 'symbol') return '';
    let raw = '';
    try { raw = String(phone); } catch { return ''; }
    return raw.replace(/​/g, '').replace(/[^0-9]/g, '');
}

export function readPhoneUsage(file = PHONE_USAGE_FILE) {
    const rows = [];
    try {
        for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
            if (!line.trim()) continue;
            try {
                const parsed = JSON.parse(line);
                if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) rows.push(parsed);
            } catch { /* bad line */ }
        }
    } catch { /* file absent */ }
    return rows;
}

export function recordPhoneUsage(row, file = PHONE_USAGE_FILE) {
    ensureDir(file);
    const safeRow = row && typeof row === 'object' && !Array.isArray(row) ? row : {};
    const out = { ts: new Date().toISOString(), ...safeRow };
    try { fs.appendFileSync(file, JSON.stringify(out) + '\n', { mode: 0o600 }); fs.chmodSync(file, 0o600); } catch { /* ignore */ }
    return out;
}

/** 返回某接收号是否应被跳过：近期被 Google 拒绝，或近期成功使用次数达到上限。 */
export function isPhoneBlocked(phone, {
    records = null,
    maxUses = Number(process.env.RECEIVE_MAX_USES || 10),
    days = Number(process.env.RECEIVE_PHONE_COOLDOWN_DAYS || 30),
    now = Date.now(),
} = {}) {
    const key = phoneKey(phone);
    if (!key) return false;
    const rows = Array.isArray(records) ? records : readPhoneUsage();
    const rawMax = Number(maxUses);
    const effMaxUses = Number.isFinite(rawMax) && rawMax >= 1 ? rawMax : 10;
    const rawDays = Number(days);
    const effDays = Number.isFinite(rawDays) && rawDays > 0 ? rawDays : 30;
    const effNow = Number.isFinite(Number(now)) ? Number(now) : Date.now();
    const cutoff = effNow - effDays * 24 * 3600 * 1000;
    let uses = 0;
    for (const r of rows) {
        if (!r || typeof r !== 'object' || Array.isArray(r)) continue;
        if (phoneKey(r.phone || r.number || r.phoneE164 || r.recoveryPhone) !== key) continue;
        const at = Date.parse(String(r.ts || r.occurred_at || r.created_at || ''));
        if (Number.isFinite(at) && at < cutoff) continue;
        const result = String(r.result || r.status || '').toLowerCase();
        if (/rejected(?:-by-google)?|used-too-many|too-many|blocked/.test(result)) return true;
        if (String(r.kind || '') === 'receive' && /^(ok|code|submitted|delivered|success)$/.test(result)) uses += 1;
    }
    return uses >= effMaxUses;
}
