// SPDX-License-Identifier: AGPL-3.0-or-later
//
// trace.js —— 单站 step-trace 试跑器：逐步执行 flow，但**在提交/验证码前停住**。
//
// 为什么需要（2026-12-06 外部评审收尾结论）：
//   contract 只拦启动前的静态依赖，probe 只看首屏只读状态；
//   按站重写配置还缺一个「探活 → 改配置 → 试跑验收 → 回归」里的试跑环节：
//   要能看到每一步真实命中哪个选择器、耗时多少、哪一步开始失败，且**不产生副作用**（不提交、不取码）。
//
// 停住规则（默认）：遇到 captcha / sms / emailOtp / delegate 步骤、或 click 命中提交类按键时停。

import { FlowRunner, FAILURE } from './flow.js';

const STOP_KINDS = new Set(['captcha', 'sms', 'emailOtp', 'delegate']);
// 只有「最终提交」类点击算副作用边界；分步表单里的 Continue / Next 只是步骤推进，必须放行，
// 否则 trace 会在第 2 步就停住，看不到后面真实失败点（2026-12-06 实测踩到）。
const SUBMIT_KEY_RE = /submit/i;

/**
 * @param {object} o
 * @param {object} o.page
 * @param {object} o.target
 * @param {object} o.env
 * @param {object} o.identity
 * @param {object} [o.deps]
 * @param {number} [o.maxSteps]
 * @param {boolean} [o.runUntilStop]  默认 true：命中停住规则就停，不执行该步
 */
export async function traceTarget({ page, target, env, identity, deps = {}, maxSteps = 50, runUntilStop = true }) {
    const runner = new FlowRunner({ page, target, env, identity, deps });
    const steps = [];
    const flow = target.flow || [];

    for (let i = 0; i < Math.min(flow.length, maxSteps); i += 1) {
        const step = flow[i];
        const entry = {
            index: i,
            kind: step.kind,
            to: step.to ?? (step.url || null),
            startedAt: Date.now(),
            status: 'pending',
            cls: null,
            sel: null,
            ms: 0
        };

        // 停住规则
        if (runUntilStop) {
            const isSubmitClick = step.kind === 'click'
                && (step.sideEffect === true || SUBMIT_KEY_RE.test(String(step.to || '')));
            if (STOP_KINDS.has(step.kind) || isSubmitClick) {
                entry.status = 'stopped';
                entry.cls = 'STOP-BEFORE-SIDE-EFFECT';
                steps.push(entry);
                break;
            }
        }

        try {
            // 记录本步解析到的候选（只读，不改行为）
            if (step.to) {
                const keys = Array.isArray(step.to) ? step.to : [step.to];
                for (const k of keys) {
                    try {
                        const cands = runner.resolve(k);
                        for (const sel of cands) {
                            const loc = page.locator(sel);
                            const n = await loc.count();
                            if (n > 0 && await loc.first().isVisible().catch(() => false)) { entry.sel = sel; break; }
                        }
                    } catch { /* 未定义键 */ }
                    if (entry.sel) break;
                }
            }
            // click 步骤额外记录：匹配数与点击前禁用态（歧义/时序问题一眼可见）
            if (step.kind === 'click' && step.to) {
                try {
                    const keys = Array.isArray(step.to) ? step.to : [step.to];
                    let total = 0;
                    let disabledBefore = null;
                    for (const k of keys) {
                        for (const sel of runner.resolve(k)) {
                            const loc = page.locator(sel);
                            total += await loc.count().catch(() => 0);
                            if (disabledBefore === null) {
                                disabledBefore = await loc.first().evaluate((el) => el.disabled === true || el.getAttribute('aria-disabled') === 'true').catch(() => null);
                            }
                        }
                    }
                    entry.matchCount = total;
                    entry.disabledBeforeClick = disabledBefore;
                } catch { /* 只读采样失败不影响主流程 */ }
            }
            const out = await runner.step(step);
            entry.status = 'ok';
            if (out && typeof out === 'object' && out.ready) entry.ready = out.ready;
            if (out === false) entry.status = 'noop';
        } catch (err) {
            entry.status = 'failed';
            entry.cls = err?.code || FAILURE.UNKNOWN;
            entry.err = String(err?.message || err).split('\n')[0].slice(0, 120);
        } finally {
            entry.ms = Date.now() - entry.startedAt;
            steps.push(entry);
        }

        if (entry.status === 'failed') break;
    }

    const failed = steps.find((s) => s.status === 'failed');
    return {
        target: target.id,
        url: target.signupUrl,
        finalUrl: page.url(),
        steps,
        stoppedAt: steps.find((s) => s.status === 'stopped')?.index ?? null,
        ok: !failed,
        cls: failed ? failed.cls : (steps.some((s) => s.status === 'stopped') ? 'TRACE-STOPPED' : 'TRACE-OK')
    };
}

export function formatTrace(trace) {
    const lines = [`[${trace.target}] ${trace.cls}  finalUrl=${trace.finalUrl}`];
    for (const s of trace.steps) {
        lines.push(
            `  #${String(s.index).padStart(2)} ${String(s.kind).padEnd(12)} ${String(s.status).padEnd(8)}`
            + ` ${String(s.to || '').slice(0, 18).padEnd(18)} ${String(s.sel || '-').slice(0, 34).padEnd(34)}`
            + ` ${String(s.ms).padStart(5)}ms ${s.cls || ''} ${s.err || ''}`
            + (s.matchCount !== undefined ? ` [matches=${s.matchCount} disabledBefore=${s.disabledBeforeClick}]` : '')
        );
    }
    return lines.join('\n');
}

export default traceTarget;
