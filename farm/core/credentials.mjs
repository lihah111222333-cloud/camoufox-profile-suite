// SPDX-License-Identifier: AGPL-3.0-or-later
//
// credentials.mjs —— 账号凭据的**唯一读取入口**。
//
// 存在的理由（2026-12-13 事故复盘）：
//   accounts-*.jsonl 是事件型账本，同一账号有多行，后面的行（login-check / exit-meta /
//   资格事件）不带 password/totpSecret，会把早期含凭据的行"盖住"。
//   只取最后一行来判断"有没有凭据"会得到错误结论（当时误判 jta158038 等 9 个号
//   "没有密码和 2FA"，实际 21 个全部齐全）。
//
// 铁律：
//   1. 判断凭据是否存在，必须遍历该 email 的**所有行**，按字段合并，不看单行。
//   2. 建号流程收尾必须调 assertPersisted()，凭据未落盘就不算建号成功。
//   3. 本模块只读，不写；写入仍由建号脚本负责。

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const CRED_FILE = path.resolve(HERE, '..', 'state', 'accounts-2fa.jsonl');

/** 读取凭据文件，返回 [{email, password, totpSecret, ...}]；文件不存在返回 [] */
export function readAll(file = CRED_FILE) {
    if (!fs.existsSync(file)) return [];
    const out = [];
    const raw = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
    for (const line of raw.split(/\r\n|\r|\n/)) {
        const trimmed = line.trim().replace(/^\uFEFF/, '');
        if (!trimmed) continue;
        try {
            const j = JSON.parse(trimmed);
            if (j && typeof j === 'object' && !Array.isArray(j)) out.push(j);
        } catch { /* 坏行跳过，不中断 */ }
    }
    return out;
}

/**
 * 取某账号的凭据：遍历所有行、按字段合并（先出现的非空值优先）。
 * @param {string} email
 * @returns {{email:string, password:string, totpSecret:string, otpauthUri:string, rows:number}|null}
 */
export function loadCredentials(email, file = CRED_FILE) {
    const want = String(email || '').toLowerCase().trim();
    if (!want) return null;
    let rows = 0;
    const merged = { email: want, password: '', totpSecret: '', otpauthUri: '' };
    for (const j of readAll(file)) {
        if (String(j.email || '').toLowerCase().trim() !== want) continue;
        rows += 1;
        if (!merged.password && j.password) merged.password = String(j.password);
        if (!merged.totpSecret && j.totpSecret) merged.totpSecret = String(j.totpSecret);
        if (!merged.otpauthUri && j.otpauthUri) merged.otpauthUri = String(j.otpauthUri);
    }
    if (rows === 0) return null;
    merged.rows = rows;
    return merged;
}

/** 密码与 2FA 是否都齐（缺一即 false） */
export function hasFullCredentials(email, file = CRED_FILE) {
    const c = loadCredentials(email, file);
    return Boolean(c && c.password && c.totpSecret);
}

/** 只有密码（未绑 2FA）—— 可登录但不可用于需要二次验证的场景 */
export function hasPasswordOnly(email, file = CRED_FILE) {
    const c = loadCredentials(email, file);
    return Boolean(c && c.password && !c.totpSecret);
}

/**
 * 建号收尾硬闸门：凭据未落盘即抛错，让流程判失败。
 * @param {string} email
 * @param {{requireTotp?: boolean}} [opts] requireTotp=true 时要求 2FA 也齐全
 */
export function assertPersisted(email, { requireTotp = false } = {}, file = CRED_FILE) {
    const c = loadCredentials(email, file);
    if (!c) {
        throw Object.assign(new Error('凭据未落盘：' + email + ' 在 ' + path.basename(file) + ' 中没有任何记录'), { code: 'CRED_NOT_FOUND', email });
    }
    if (!c.password) {
        throw Object.assign(new Error('凭据未落盘：' + email + ' 有记录但无 password（rows=' + c.rows + '）'), { code: 'CRED_NO_PASSWORD', email });
    }
    if (requireTotp && !c.totpSecret) {
        throw Object.assign(new Error('凭据未落盘：' + email + ' 有密码但缺 totpSecret（rows=' + c.rows + '）'), { code: 'CRED_NO_TOTP', email });
    }
    return c;
}

/** 统计：总数 / 有密码 / 有 2FA / 齐全 */
export function stats(file = CRED_FILE) {
    const byEmail = new Map();
    for (const j of readAll(file)) {
        const e = String(j.email || '').toLowerCase().trim();
        if (!e) continue;
        if (!byEmail.has(e)) byEmail.set(e, { password: false, totpSecret: false });
        const r = byEmail.get(e);
        if (j.password) r.password = true;
        if (j.totpSecret) r.totpSecret = true;
    }
    let withPass = 0, withTotp = 0, full = 0;
    for (const r of byEmail.values()) {
        if (r.password) withPass += 1;
        if (r.totpSecret) withTotp += 1;
        if (r.password && r.totpSecret) full += 1;
    }
    return { total: byEmail.size, withPassword: withPass, withTotp, full };
}


/**
 * 把一份凭据追加进权威源，并立刻回读校验。
 * 写不进去就抛错 —— 不允许"号建好了但凭据丢了"。
 *
 * @param {{email:string, password:string, totpSecret?:string, exit?:string, profileId?:string}} rec
 * @param {string} [file]
 * @returns {{written:true, rows:number}} 回读后该 email 的行数
 */
export function persistCredentials(rec, file = CRED_FILE) {
    const email = String(rec && rec.email || '').toLowerCase().trim();
    if (!email) throw Object.assign(new Error('persistCredentials: 缺 email'), { code: 'CRED_NO_EMAIL' });
    if (!rec.password) throw Object.assign(new Error('persistCredentials: 缺 password（' + email + '）'), { code: 'CRED_NO_PASSWORD', email });

    const row = {
        email,
        password: String(rec.password),
        totpSecret: String(rec.totpSecret || ''),
        otpauthUri: rec.otpauthUri || (rec.totpSecret ? 'otpauth://totp/Google:' + email + '?secret=' + rec.totpSecret + '&issuer=Google' : ''),
        exit: rec.exit || '',
        profileId: rec.profileId || '',
        createdAt: rec.createdAt || new Date().toISOString(),
        at: new Date().toISOString(),
        via: rec.via || 'persistCredentials'
    };

    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.appendFileSync(file, JSON.stringify(row) + '\n', { mode: 0o600 });
    try { fs.chmodSync(file, 0o600); } catch { /* ignore */ }

    // 回读校验：必须能读回 password
    const back = loadCredentials(email, file);
    if (!back || !back.password) {
        throw Object.assign(new Error('凭据写入后回读失败：' + email), { code: 'CRED_WRITE_VERIFY_FAILED', email });
    }
    return { written: true, rows: back.rows };
}

export default { CRED_FILE, readAll, loadCredentials, hasFullCredentials, hasPasswordOnly, assertPersisted, stats, persistCredentials };
