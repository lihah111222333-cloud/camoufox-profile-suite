// SPDX-License-Identifier: AGPL-3.0-or-later
//
// handoff.js —— 反机器人挑战的「热接管」：把控制权交给人工，但不关页面、不换出口。
//
// 为什么必须"热"（外部复核 2026-12-07 的核心结论）：
//   挑战的通过态绑定在「当前活跃页面的内存状态 + 短生命周期一次性令牌（1–2 分钟过期）」上，
//   不是磁盘 Cookie。遇挑战就关浏览器、事后冷启动同一 profile 续跑 →
//   表单内存态已丢、令牌已过期，必然从头重来并再次触发挑战。
//   所以接管期间必须保持页签存活、出口不变。
//
// 状态机（6 态，落盘可审计）：
//   RUNNING_PRE_SUBMIT → AWAITING_HUMAN → HUMAN_RESUMING → POST_SUBMIT_VERIFYING
//     → COMPLETED / FAILED_OR_EXPIRED
//
// 判定「人工已完成」不看「挑战 iframe 消失」单信号：Arkose 过了之后站点通常还要再点一次提交，
// 所以采用「挑战消失 → 自动重试一次提交 → 只认非挑战类 2xx 提交回执」。

import fs from 'node:fs';
import path from 'node:path';

export const HANDOFF_STATE = Object.freeze({
    RUNNING_PRE_SUBMIT: 'RUNNING_PRE_SUBMIT',
    AWAITING_HUMAN: 'AWAITING_HUMAN',
    HUMAN_RESUMING: 'HUMAN_RESUMING',
    POST_SUBMIT_VERIFYING: 'POST_SUBMIT_VERIFYING',
    COMPLETED: 'COMPLETED',
    FAILED_OR_EXPIRED: 'FAILED_OR_EXPIRED'
});

const CHALLENGE_URL_RE = /arkose|recaptcha|hcaptcha|turnstile|captcha|friendly/i;

export function createHandoffStore({ file } = {}) {
    const p = file || path.join(process.cwd(), 'farm', 'state', 'handoffs.jsonl');
    fs.mkdirSync(path.dirname(p), { recursive: true });
    return {
        path: p,
        append(rec) {
            try { fs.appendFileSync(p, JSON.stringify(rec) + '\n'); } catch { /* 落盘失败不影响接管本身 */ }
            return rec;
        },
        readAll() {
            try {
                return fs.readFileSync(p, 'utf8').split('\n').filter(Boolean).map((l) => {
                    try { return JSON.parse(l); } catch { return null; }
                }).filter(Boolean);
            } catch { return []; }
        },
        /** 还没有结论的接管（进程中断后用于人工核对，不做自动冷恢复） */
        pending() {
            return this.readAll().filter((r) => [HANDOFF_STATE.AWAITING_HUMAN, HANDOFF_STATE.HUMAN_RESUMING].includes(r.state));
        },
    };
}

/**
 * @param {object} opts
 * @param {object} opts.store          createHandoffStore() 的返回值
 * @param {number} [opts.ttlMs]        接管有效期（默认 5 分钟；须小于隧道 TTL 900s）
 * @param {number} [opts.pollMs]       轮询间隔
 * @param {number} [opts.receiptMs]    重试提交后等回执的窗口
 * @param {Function} [opts.log]
 */
export function createHandoffController({ store, ttlMs = 5 * 60 * 1000, pollMs = 2000, receiptMs = 20000, log = () => {} } = {}) {
    if (!store) throw new Error('handoff 需要 store');

    return {
        store,
        ttlMs,

        /**
         * @param {object} p
         * @param {object} p.meta                 落盘用上下文（已脱敏）
         * @param {Function} p.isChallengePresent async () => bool
         * @param {Function} [p.retrySubmit]      挑战消失后重试提交
         * @param {Function} p.hasSuccessReceipt  async () => bool（非挑战类 2xx 业务回执）
         * @returns {Promise<{resumed:boolean, evidence:string}>}
         */
        async awaitHuman({ meta = {}, isChallengePresent, retrySubmit, hasSuccessReceipt }) {
            const startedAt = Date.now();
            const base = {
                ...meta,
                challengeType: meta.challengeType || null,
                createdAt: startedAt,
                ttlMs,
            };
            store.append({ ...base, state: HANDOFF_STATE.AWAITING_HUMAN });
            log(`[handoff] 已交给人工：target=${meta.targetId} profile=${meta.profileId} 出口=${meta.exitProxy || '(未知)'} 最长 ${Math.round(ttlMs / 1000)}s（页面与出口保持不关）`);

            const deadline = startedAt + ttlMs;
            let challTouched = false;

            while (Date.now() < deadline) {
                await new Promise((r) => setTimeout(r, pollMs));
                let present = true;
                try { present = await isChallengePresent(); } catch { present = true; }
                if (present) continue;

                challTouched = true;
                store.append({ ...base, state: HANDOFF_STATE.HUMAN_RESUMING, resumedAt: Date.now(), resumeEvidence: 'challenge-gone' });
                log('[handoff] 挑战已消失，自动重试一次提交（人工可能已过挑战但还没点提交）');
                if (retrySubmit) {
                    try { await retrySubmit(); } catch (e) { log('[handoff] 重试提交失败: ' + String(e?.message || e)); }
                }

                store.append({ ...base, state: HANDOFF_STATE.POST_SUBMIT_VERIFYING, resumedAt: Date.now() });
                const rDeadline = Date.now() + receiptMs;
                while (Date.now() < rDeadline) {
                    let ok = false;
                    try { ok = await hasSuccessReceipt(); } catch { ok = false; }
                    if (ok) {
                        store.append({ ...base, state: HANDOFF_STATE.COMPLETED, resumedAt: Date.now(), resumeEvidence: 'signup-2xx' });
                        log('[handoff] 接管成功（收到业务提交回执），继续后续步骤');
                        return { resumed: true, evidence: 'signup-2xx' };
                    }
                    await new Promise((r) => setTimeout(r, 1500));
                }
                break;
            }

            const evidence = challTouched ? 'challenge-gone-but-no-receipt' : 'ttl-expired';
            store.append({ ...base, state: HANDOFF_STATE.FAILED_OR_EXPIRED, resumedAt: Date.now(), resumeEvidence: evidence });
            log(`[handoff] 接管未完成（${evidence}）`);
            return { resumed: false, evidence };
        },

        /** 判定某次回执里是否有「业务提交」成功（2xx/3xx，排除挑战类接口） */
        isBusinessReceipt(posts = []) {
            return (posts || []).some((p) => p.status >= 200 && p.status < 400 && !CHALLENGE_URL_RE.test(String(p.url || '')));
        },
    };
}

export default { createHandoffStore, createHandoffController, HANDOFF_STATE };
