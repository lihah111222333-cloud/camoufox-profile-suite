/**
 * 注册账本（append-only JSONL）
 * - 每条记录一次尝试，成功/失败都写
 * - 支持 resume：按 (target|profileId) 去重跳过已完成成功项
 */
import fs from 'node:fs';
import path from 'node:path';

export class Ledger {
    constructor(filePath) {
        this.filePath = filePath;
        fs.mkdirSync(path.dirname(filePath), { recursive: true });
        this.entries = this.#readAll();
    }

    #readAll() {
        if (!fs.existsSync(this.filePath)) return [];
        const out = [];
        const raw = fs.readFileSync(this.filePath, 'utf8');
        for (const line of raw.split('\n')) {
            const t = line.trim();
            if (!t) continue;
            try {
                const parsed = JSON.parse(t);
                if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                    out.push(parsed);
                }
            } catch { /* 跳过损坏行，不中断恢复 */ }
        }
        return out;
    }

    append(record) {
        const entry = { ts: new Date().toISOString(), ...record };
        fs.appendFileSync(this.filePath, JSON.stringify(entry) + '\n');
        this.entries.push(entry);
        return entry;
    }

    hasSucceeded(targetId, profileId) {
        return this.entries.some((e) => e.targetId === targetId && e.profileId === profileId && e.status === 'success');
    }

    /** 返回已成功的 `${targetId}:${country}` 集合，用于 resume */
    succeededKeys() {
        const out = new Set();
        for (const e of this.entries) {
            if (e.status === 'success') out.add(`${e.targetId}:${e.country}`);
        }
        return out;
    }

    counters() {
        const byTarget = {};
        const byFailure = {};
        let success = 0;
        let failed = 0;
        for (const e of this.entries) {
            const t = (byTarget[e.targetId] ??= { success: 0, failed: 0, attempts: 0 });
            t.attempts += 1;
            if (e.status === 'success') { t.success += 1; success += 1; }
            else { t.failed += 1; failed += 1; byFailure[e.failureCode || 'UNKNOWN'] = (byFailure[e.failureCode || 'UNKNOWN'] || 0) + 1; }
        }
        const attempts = success + failed;
        return { attempts, success, failed, rate: attempts ? Number((success / attempts).toFixed(4)) : 0, byTarget, byFailure };
    }
}

export default Ledger;
