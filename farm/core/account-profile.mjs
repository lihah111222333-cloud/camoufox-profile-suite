/**
 * account-profile.mjs —— 账号级持久化 profile（一个账号固定一个浏览器身份）
 *
 * 为什么需要：2026-12-09 对 vzf524371 的 30 分钟内登录了 7 次，
 * 每次都 createAndStartProfile('xxx'+Date.now()) —— 每次都是全新指纹，
 * Google 看到「同一账号、同一 IP、30 分钟内从 10 台完全不同的电脑登录」，
 * 直接把风控从 reCAPTCHA 升级到「确认账号绑定手机号」，号被自己试废。
 *
 * 所以：profileId 必须由账号稳定推导（同一个 key 永远同一个 id）。
 * camoufox 的 profile 目录会把指纹 + Firefox profile 数据（含 cookie）一起留在磁盘，
 * 复用同一个 profileId = 同一个设备 + 同一个登录态。
 */
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

const ROOT_IMPORT = '../../fingerprint/src/camoufox/profile.js';

/**
 * 清掉死进程留下的 profile 租约（租约目录里标记文件名以 PID 开头）。
 * 只在 PID 确实不存在时删，避免误删正在跑的实例。
 */
export function clearStaleLease(profileId, log = () => {}) {
    try {
        const fs = require('node:fs');
        const path = require('node:path');
        const os = require('node:os');
        const candidates = [
            path.join(os.homedir(), '.local', 'state', 'gmail-account-creator', 'profiles', '.camoufox-leases~', profileId),
            path.join(os.homedir(), '.camoufox-profiles', '.camoufox-leases~', profileId),
        ];
        for (const dir of candidates) {
            if (!fs.existsSync(dir)) continue;
            const markers = fs.readdirSync(dir).filter((f) => /^\d+-/.test(f));
            const alive = markers.some((f) => {
                const pid = Number(f.split('-')[0]);
                if (!pid) return false;
                try { process.kill(pid, 0); return true; } catch { return false; }
            });
            if (alive) { log('租约仍被活进程持有，不清理'); return false; }
            fs.rmSync(dir, { recursive: true, force: true });
            log('已清理死进程留下的租约: ' + dir);
            return true;
        }
    } catch (e) { log('清理租约失败: ' + String(e.message).slice(0, 80)); }
    return false;
}

/** 由账号标识推导稳定的 profileId（同一个 key 永远同一个值） */
export function profileIdForAccount(key) {
    const h = createHash('sha1').update(String(key || '')).digest('hex').slice(0, 12);
    return 'acct-' + h;
}

/**
 * 打开（或复用）账号专属 profile。
 *   key      —— 稳定标识，一般用邮箱
 *   proxy    —— 出口；复用时会把它更新到该 profile 上
 *   options  —— 透传给 camoufox 的启动选项
 * 返回 { session, profileId, reused }
 */
export async function openAccountProfile({ key, proxy = null, options = {}, log = () => {} } = {}) {
    const mod = await import(ROOT_IMPORT);
    const { createAndStartProfile, CamoufoxProfile } = mod;
    const profileId = options.profileId || profileIdForAccount(key);
    const safeName = 'acct_' + String(key || '').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 36);

    try {
        const session = await createAndStartProfile(safeName, proxy, { ...options, profileId });
        log('新 profile ' + profileId);
        return { session, profileId, reused: false };
    } catch (err) {
        const isExist = err && (err.code === 'EEXIST' || /already exists/i.test(String(err.message || '')));
        if (!isExist) throw err;
        log('profile ' + profileId + ' 已存在，复用（指纹与登录态都保留）');

        // 复用前把出口更新到该 profile（换出口不该换指纹）
        if (proxy) {
            try {
                const client = await import('../../fingerprint/src/camoufox/client.js');
                if (typeof client.updateProfileProxy === 'function') {
                    await client.updateProfileProxy([profileId], proxy, options);
                    log('已把出口更新到该 profile');
                }
            } catch (e) { log('更新出口失败（继续用旧出口）: ' + String(e.message).slice(0, 80)); }
        }

        const profilesDir = options.profilesDir || undefined;
        const mgr = new CamoufoxProfile(profileId, profilesDir ? { ...options, profilesDir } : { ...options });
        try {
            await mgr.start();
        } catch (startErr) {
            // 进程被 kill 时租约不会释放，复用会撞 "in use by an active owner"。
            // 自救：标记文件名以 PID 开头，PID 已死就删租约再试一次。
            if (!/in use by an active owner/i.test(String(startErr && startErr.message || ''))) throw startErr;
            if (!clearStaleLease(profileId, log)) throw startErr;
            const retry = new CamoufoxProfile(profileId, profilesDir ? { ...options, profilesDir } : { ...options });
            await retry.start();
            return { session: retry, profileId, reused: true, recovered: true };
        }
        return { session: mgr, profileId, reused: true };
    }
}