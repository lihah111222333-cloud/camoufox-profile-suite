/**
 * identity-store.mjs —— 身份根（一台设备 = 一个身份 = 一个指纹）
 *
 * 2026-12-09 定的模型（用户拍板）：
 *   一个 profileId 不再绑单个账号邮箱，而是绑「身份根 identityId」。
 *   一台设备上可以挂一串账号：
 *     ① 谷歌号 + 用它 SSO 登录的 chatgpt/oracle
 *     ② 谷歌号 + 用其他邮箱独立注册的 chatgpt/oracle
 *   同一 identityId 下所有账号共用同一个指纹与同一个出口。
 *
 * 存储用 append-only 事件日志（不用整文件重写）：
 *   farm/state/identities.jsonl，权限 600，每行一个事件：
 *     {"type":"identity.created", ...}
 *     {"type":"account.attached", ...}
 *     {"type":"exit.changed", ...}
 *   读的时候 replay 成当前状态。append 天然并发安全，不需要锁。
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const STATE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'state');
const EVENTS_FILE = path.join(STATE_DIR, 'identities.jsonl');

/** 身份根 id：id-<8 hex> */
export function newIdentityId() {
    return 'id-' + randomBytes(4).toString('hex');
}

/** profileId 由身份根推导（同一个身份永远同一个指纹目录） */
export function profileIdForIdentity(identityId) {
    const h = createHash('sha1').update(String(identityId || '')).digest('hex').slice(0, 12);
    return 'acct-' + h;
}

function appendEvent(ev) {
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.appendFileSync(EVENTS_FILE, JSON.stringify({ ...ev, at: ev.at || new Date().toISOString() }) + '\n', { mode: 0o600 });
}

/** replay 事件日志 → Map<identityId, identity> */
export function loadIdentities() {
    const map = new Map();
    if (!fs.existsSync(EVENTS_FILE)) return map;
    const lines = fs.readFileSync(EVENTS_FILE, 'utf8').split('\n').filter(Boolean);
    for (const line of lines) {
        let ev;
        try { ev = JSON.parse(line); } catch { continue; }
        if (!ev || !ev.type) continue;
        if (ev.type === 'identity.created') {
            map.set(ev.identityId, {
                identityId: ev.identityId, profileId: ev.profileId || profileIdForIdentity(ev.identityId),
                exit: ev.exit || null, note: ev.note || '', createdAt: ev.at, accounts: [], exitHistory: [],
            });
        } else if (ev.type === 'account.attached') {
            const id = map.get(ev.identityId);
            if (!id) continue;
            const dup = id.accounts.find((a) => a.target === ev.target && a.email === ev.email);
            if (dup) continue;
            id.accounts.push({
                target: ev.target, email: ev.email, password: ev.password || null,
                totpSecret: ev.totpSecret || null, authMethod: ev.authMethod || null,
                emailSource: ev.emailSource || null, addedAt: ev.at,
            });
        } else if (ev.type === 'exit.changed') {
            const id = map.get(ev.identityId);
            if (!id) continue;
            id.exitHistory.push({ from: ev.from || null, to: ev.to, reason: ev.reason || '', at: ev.at });
            id.exit = ev.to;
        }
    }
    return map;
}

/** 建一个身份根 */
export function createIdentity({ exit = null, note = '', identityId = null, profileId = null, log = () => {} } = {}) {
    const id = identityId || newIdentityId();
    const map = loadIdentities();
    if (map.has(id)) throw Object.assign(new Error('identity 已存在: ' + id), { code: 'EEXIST' });
    // profileId 允许显式指定：用于把历史账号（profileId 由邮箱推导）平滑迁到身份模型，
    // 保证迁移后仍然复用原来的指纹目录与登录态，不产生新设备。
    const pid = profileId || profileIdForIdentity(id);
    appendEvent({ type: 'identity.created', identityId: id, profileId: pid, exit, note });
    log('新建身份 ' + id + ' → profile ' + pid + (exit ? ' | 出口 ' + exit : ''));
    return { identityId: id, profileId: pid, exit, note, accounts: [], exitHistory: [] };
}

/** 往身份树上挂一个账号（同 target+email 幂等） */
export function attachAccount(identityId, account = {}, { log = () => {} } = {}) {
    const map = loadIdentities();
    const id = map.get(identityId);
    if (!id) throw Object.assign(new Error('identity 不存在: ' + identityId), { code: 'ENOENT' });
    if (!account.target || !account.email) throw Object.assign(new Error('attachAccount 需要 target 与 email'), { code: 'EINVAL' });
    const dup = id.accounts.find((a) => a.target === account.target && a.email === account.email);
    if (dup) { log('账号已在树上，跳过: ' + account.target + '/' + account.email); return dup; }
    appendEvent({
        type: 'account.attached', identityId,
        target: account.target, email: account.email,
        password: account.password || null, totpSecret: account.totpSecret || null,
        authMethod: account.authMethod || null, emailSource: account.emailSource || null,
    });
    log('挂账号 ' + account.target + '/' + account.email + ' → ' + identityId);
    return { ...account, addedAt: new Date().toISOString() };
}

/** 改身份根的出口（留痕） */
export function changeExit(identityId, to, { reason = '', log = () => {} } = {}) {
    const map = loadIdentities();
    const id = map.get(identityId);
    if (!id) throw Object.assign(new Error('identity 不存在: ' + identityId), { code: 'ENOENT' });
    if (id.exit === to) return id.exit;
    appendEvent({ type: 'exit.changed', identityId, from: id.exit, to, reason });
    log('身份 ' + identityId + ' 出口 ' + (id.exit || '(无)') + ' → ' + to + (reason ? ' | ' + reason : ''));
    return to;
}

export function getIdentity(identityId) {
    return loadIdentities().get(identityId) || null;
}

export function findIdentityByProfile(profileId) {
    for (const id of loadIdentities().values()) if (id.profileId === profileId) return id;
    return null;
}

export function findIdentityByAccount(target, email) {
    const t = String(target || '').toLowerCase();
    const e = String(email || '').toLowerCase();
    for (const id of loadIdentities().values()) {
        if (id.accounts.some((a) => String(a.target || '').toLowerCase() === t && String(a.email || '').toLowerCase() === e)) return id;
    }
    return null;
}

export const EVENTS_PATH = EVENTS_FILE;
export default { newIdentityId, profileIdForIdentity, loadIdentities, createIdentity, attachAccount, changeExit, getIdentity, findIdentityByProfile, findIdentityByAccount, EVENTS_PATH };