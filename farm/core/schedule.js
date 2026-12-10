// SPDX-License-Identifier: AGPL-3.0-or-later
//
// schedule.js —— 目标推进顺序：把「先做哪个」变成确定性判据，而不是凭感觉。
//
// 外部复核（2026-12-07）定下的判据是分层字典序（先分桶，桶内再排），
// 不用加权总分——加权会把「一个硬缺口」摊薄成小数，最后仍然拍脑袋决定。
//
// 静态字段来自 registry（必须显式声明，不猜）：
//   valueTier        1..3    业务优先级
//   requiresPhone    bool    强依赖尚未跑通的短信链路
//   emailVerification        'none' | 'otp' | 'magic_link'（由 flow 的步骤推断）
//   challengeType            'none' | 'turnstile' | 'recaptcha-v2' | 'arkose' | 'unknown'
// 观测字段来自 probe / trace（独立存储，不改 registry）：
//   probeClass       结构分型
//   challengeTriggerRate  最近 N 次触发率，未测为 null

import fs from 'node:fs';
import { TARGETS, listTargets } from './registry.js';

const RANKABLE_PROBE = new Set(['STAGED-EMAIL-FIRST', 'PARTIAL', 'CUSTOM-FORM']);
const NEED_FIX_PROBE = new Set(['SUBMIT-ONLY', 'ENTRY-URL-WRONG', 'NO-FORM-UNKNOWN', 'TIMEOUT']);

/** tier 名 → 数值（registry 里用的是 premium/standard/tier1/tier2 这类标签） */
function valueTierOf(target) {
    const t = String(target.tier || '').toLowerCase();
    if (t === 'premium' || t === 'tier1') return 3;
    if (t === 'standard' || t === 'tier2') return 2;
    return 1;
}

/** 从 flow 步骤推断邮箱验证通道类型 */
export function emailVerificationOf(target) {
    const kinds = new Set((target.flow || []).map((s) => s.kind));
    if (kinds.has('emailLink')) return 'magic_link';
    if (kinds.has('emailOtp')) return 'otp';
    return 'none';
}

/** challengeType：把 registry 的 captcha 标签收敛成四类 */
export function challengeTypeOf(target) {
    const c = String(target.captcha || 'unknown').toLowerCase();
    if (c === 'none') return 'none';
    if (c.includes('turnstile')) return 'turnstile';
    if (c.includes('recaptcha')) return 'recaptcha-v2';
    if (c.includes('arkose') || c.includes('funcaptcha')) return 'arkose';
    return 'unknown';
}

/**
 * 分桶：桶号越小越先做，桶内按 valueTier↓ / 触发率↑ / 验证通道短优先。
 * @param {object} target registry 目标
 * @param {object} [obs]    观测：{ probeClass, challengeTriggerRate }
 */
export function bucketOf(target, obs = {}) {
    // 「注册流程里有没有短信步骤」才算强依赖手机。
    // phoneStage 只说明「后续提现/KYC 会用到」，拿它当判据会把 lbank 这类
    // phoneStage=withdrawal 但注册只要邮箱的目标误排到最后。
    const needsPhone = (target.flow || []).some((s) => s.kind === 'sms');
    const challenge = challengeTypeOf(target);
    const probeClass = obs.probeClass || null;

    if (needsPhone) return 3;                      // 渠道未就绪，排最后
    if (probeClass && NEED_FIX_PROBE.has(probeClass)) return 2;   // 入口/表单待补采
    if (!probeClass) return 2;                     // 未探活 = 未知，不能当作可跑
    if (challenge === 'none') return 0;            // 无挑战：全自动闭环验证
    return 1;                                      // 有挑战：人工接管闭环验证
}

const EMAIL_RANK = { none: 0, otp: 1, magic_link: 2 };

/**
 * @param {object} opts
 * @param {object} [opts.observations]  { [targetId]: { probeClass, challengeTriggerRate } }
 * @param {string[]} [opts.ids]         只排这些（默认全部）
 */
/** 读 farm/state/probe-observations.json（probe 跑完落盘的分型），没有就返回空 */
export function loadObservations(file = null) {
    const p = file || 'farm/state/probe-observations.json';
    let raw;
    try { raw = JSON.parse(fs.readFileSync(p, 'utf8')); }
    catch (e) {
        // 只有「文件不存在」是可以静默返回空的；解析失败说明观测数据坏了，必须喊出来，
        // 否则排序会悄悄退回「全部未探活」，看起来像是没跑过 probe。
        if (e?.code !== 'ENOENT') console.error('[schedule] 读探活观测失败:', e?.message || e);
        return {};
    }
    const out = {};
    const classes = raw && typeof raw === 'object' && !Array.isArray(raw)
        && raw.classes && typeof raw.classes === 'object' && !Array.isArray(raw.classes)
        ? raw.classes
        : {};
    for (const [id, cls] of Object.entries(classes)) out[id] = { probeClass: cls };
    return out;
}

export function rankTargets({ observations = {}, ids = null } = {}) {
    // listTargets() 返回的是目标对象数组（不是 id 数组）
    const list = ids && ids.length
        ? ids.map((id) => TARGETS[String(id).toLowerCase()]).filter(Boolean)
        : listTargets();
    const rows = list.map((t) => {
        const obs = observations[t.id] || {};
        return {
            id: t.id,
            bucket: bucketOf(t, obs),
            valueTier: valueTierOf(t),
            challengeType: challengeTypeOf(t),
            emailVerification: emailVerificationOf(t),
            requiresPhone: (t.flow || []).some((s) => s.kind === 'sms'),
            probeClass: obs.probeClass || null,
            challengeTriggerRate: obs.challengeTriggerRate ?? null,
        };
    });
    const rateOf = (r) => (typeof r.challengeTriggerRate === 'number' && Number.isFinite(r.challengeTriggerRate) ? r.challengeTriggerRate : 9);
    rows.sort((a, b) =>
        a.bucket - b.bucket
        || b.valueTier - a.valueTier
        || rateOf(a) - rateOf(b)
        || EMAIL_RANK[a.emailVerification] - EMAIL_RANK[b.emailVerification]
        || a.id.localeCompare(b.id)
    );
    return rows;
}

export function formatRanking(rows) {
    const head = ['#', '目标', '桶', '价值', '挑战', '邮箱验证', '手机', '结构分型'];
    const lines = [head.map((h, i) => h.padEnd(i === 1 ? 12 : 10)).join('')];
    rows.forEach((r, i) => {
        lines.push([
            String(i + 1).padEnd(3),
            String(r.id).padEnd(12),
            String(r.bucket).padEnd(4),
            String(r.valueTier).padEnd(6),
            String(r.challengeType).padEnd(15),
            String(r.emailVerification).padEnd(14),
            String(r.requiresPhone ? 'Y' : '-').padEnd(6),
            String(r.probeClass || '-'),
        ].join(''));
    });
    return lines.join('\n');
}

export default { rankTargets, formatRanking, bucketOf, emailVerificationOf, challengeTypeOf };
