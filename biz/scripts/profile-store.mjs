// SPDX-License-Identifier: AGPL-3.0-or-later
//
// profile-store.mjs —— 每个 profile 的持久化落盘：storage-state + 出口绑定。
//
// 目录约定（与 src/camoufox/client.js 的 profiles/<profileId>/ 保持一致，只是根在 accounts/ 下）：
//   accounts/profiles/<profileId>/storage-state.json   cookie / localStorage 快照
//   accounts/profiles/<profileId>/binding.json         profile → 出口设备绑定（粘性用）
//   accounts/profile-index.jsonl                       全局追加索引，便于事后审计
//
// 为什么需要它：批量脚本原先直接 Camoufox() + newPage()，每次运行都是全新临时 context，
// cookie 不落盘、指纹不延续、「同一 profile 固定同一出口 IP」无从谈起。
// 落盘之后，下一轮同名 profile 可以带着上次的 storage-state 启动，并按 binding 粘回同一台设备。

import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_ROOT = path.resolve('accounts');

function resolveRoot(root) {
    return root ? path.resolve(root) : DEFAULT_ROOT;
}

/** profileId → 目录/文件路径。 */
export function profilePaths(profileId, root) {
    const safeId = String(profileId || '').replace(/[^a-zA-Z0-9._-]/g, '_');
    if (!safeId) throw new Error('profileId 不能为空');
    const dir = path.join(resolveRoot(root), 'profiles', safeId);
    return {
        id: safeId,
        dir,
        state: path.join(dir, 'storage-state.json'),
        binding: path.join(dir, 'binding.json')
    };
}

/** 按序号生成稳定的 profileId：netd + 3 位序号（netd-001 / netd-002 ...）。 */
export function profileIdFor(prefix, index) {
    const p = String(prefix || 'netd').replace(/[^a-zA-Z0-9._-]/g, '_');
    const n = Math.max(1, Number(index) || 1);
    return `${p}-${String(n).padStart(3, '0')}`;
}

/**
 * 读取已有 profile。
 * @returns {{ storageState: object|undefined, binding: object|null, paths: object, existed: boolean }}
 */
export function loadProfile(profileId, root) {
    const p = profilePaths(profileId, root);
    let storageState;
    let binding = null;
    let existed = false;
    try {
        const raw = fs.readFileSync(p.state, 'utf8');
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
            storageState = parsed; // playwright 的 storageState 形状：{ cookies, origins }
            existed = true;
        }
    } catch { /* 首次运行或文件损坏 → 当新 profile */ }
    try {
        binding = JSON.parse(fs.readFileSync(p.binding, 'utf8'));
    } catch { binding = null; }
    return { storageState, binding, paths: p, existed };
}

/** 直接写一份 storageState 快照。 */
export function saveStorageState(profileId, state, root) {
    const p = profilePaths(profileId, root);
    fs.mkdirSync(p.dir, { recursive: true });
    fs.writeFileSync(p.state, JSON.stringify(state, null, 2), 'utf8');
    return p.state;
}

/** 从 context 取 storageState 并落盘（best-effort，失败只返回 null 不抛）。 */
export async function saveContextState(profileId, context, root) {
    if (!context || typeof context.storageState !== 'function') return null;
    try {
        const state = await context.storageState();
        if (!state) return null;
        return saveStorageState(profileId, state, root);
    } catch {
        return null;
    }
}

/** 写入出口绑定（profile → 设备/出口 IP），并追加一行全局索引。 */
export function saveBinding(profileId, binding, root) {
    const p = profilePaths(profileId, root);
    fs.mkdirSync(p.dir, { recursive: true });
    const merged = { ...(binding || {}), profileId: p.id, updatedAt: new Date().toISOString() };
    fs.writeFileSync(p.binding, JSON.stringify(merged, null, 2), 'utf8');
    try {
        const indexPath = path.join(resolveRoot(root), 'profile-index.jsonl');
        fs.mkdirSync(path.dirname(indexPath), { recursive: true });
        fs.appendFileSync(indexPath, JSON.stringify(merged) + '\n', 'utf8');
    } catch { /* 索引写失败不影响主流程 */ }
    return merged;
}

/** 列出所有已存在的 profile（审计用）。 */
export function listProfiles(root) {
    const dir = path.join(resolveRoot(root), 'profiles');
    let names = [];
    try {
        names = fs.readdirSync(dir, { withFileTypes: true })
            .filter((d) => d.isDirectory())
            .map((d) => d.name);
    } catch { return []; }
    return names.sort().map((name) => {
        const { binding, storageState, existed } = loadProfile(name, root);
        return { profileId: name, hasState: existed, hasCookies: Boolean(storageState?.cookies?.length), binding };
    });
}
