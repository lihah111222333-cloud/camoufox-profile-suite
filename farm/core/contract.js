// SPDX-License-Identifier: AGPL-3.0-or-later
//
// contract.js —— 「声明 × 注入」契约预检。
//
// 解决的问题（2026-12-06 实测）：
//   runner 读取 options.sms / mailbox / captcha / captchaPolicy，但 CLI 只注入了其中一部分；
//   而 25 个目标里有 24 个 flow 含 captcha 步骤。缺依赖时执行器会静默降级成等待轮询，
//   整单跑到中途才失败。这里把「步骤声明」和「依赖注入」在启动前对齐：
//     · 声明了但没注入 → 阻断（BLOCKER），启动即失败
//     · 注入了但没人声明 → 死能力（DEAD_CAPABILITY）告警
//
// 与 validateTargets 的分工：那个只管「选择器键是否定义」，这个只管「依赖是否齐备」。

import { TARGETS, SELECTORS } from './registry.js';

const STEP_DEP = {
    captcha: 'captcha',
    sms: 'sms',
    emailOtp: 'mailbox'
};

/** 统计每个目标声明的步骤种类 */
export function countStepKinds(targetIds = null) {
    const ids = targetIds && targetIds.length ? targetIds : Object.keys(TARGETS);
    const counts = {};
    const byKind = {};
    for (const id of ids) {
        const t = TARGETS[id];
        if (!t) continue;
        for (const step of t.flow || []) {
            counts[step.kind] = (counts[step.kind] || 0) + 1;
            if (STEP_DEP[step.kind]) {
                byKind[step.kind] = byKind[step.kind] || [];
                if (!byKind[step.kind].includes(id)) byKind[step.kind].push(id);
            }
        }
    }
    return { counts, byKind, total: ids.length };
}

/**
 * 契约检查
 * @param {object} opts
 * @param {string[]} [opts.targets]  目标 id 列表（缺省=全部）
 * @param {object}   [opts.deps]     实际注入的依赖：{ captcha, sms, mailbox }
 * @returns {{blockers: string[], warnings: string[], coverage: object}}
 */
export function checkContract({ targets = null, deps = {} } = {}) {
    const ids = targets && targets.length ? targets : Object.keys(TARGETS);
    const { byKind, total } = countStepKinds(ids);
    const blockers = [];
    const warnings = [];
    const coverage = {};

    for (const [kind, depKey] of Object.entries(STEP_DEP)) {
        const declared = byKind[kind] || [];
        const injected = Boolean(deps[depKey]);
        coverage[kind] = {
            declaredTargets: declared.length,
            totalTargets: total,
            injected,
            sample: declared.slice(0, 5)
        };
        if (declared.length && !injected) {
            blockers.push(
                `${declared.length}/${total} 个目标声明了 ${kind} 步骤，但未注入 options.${depKey}` +
                `（示例: ${declared.slice(0, 3).join(',')}）`
            );
        }
        if (!declared.length && injected) {
            warnings.push(`已注入 options.${depKey}，但没有目标声明 ${kind} 步骤（能力与声明脱节）`);
        }
    }

    // 选择器键覆盖（与原 validateTargets 同口径，但带计数）
    const missingSelector = [];
    for (const id of ids) {
        const t = TARGETS[id];
        if (!t) continue;
        for (const [i, step] of (t.flow || []).entries()) {
            const keys = [];
            if (step.to) keys.push(...(Array.isArray(step.to) ? step.to : [step.to]));
            if (step.codeTo) keys.push(step.codeTo);
            for (const k of keys) {
                const custom = (t.selectors || {})[k];
                if (!custom && !SELECTORS[k]) missingSelector.push(`${id} step#${i} 未定义选择器键: ${k}`);
            }
        }
    }
    coverage.missingSelectorKeys = missingSelector.length;

    return { blockers, warnings, coverage, missingSelector };
}

export default checkContract;
