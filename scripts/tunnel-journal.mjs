// SPDX-License-Identifier: AGPL-3.0-or-later
//
// tunnel-journal.mjs —— 本工具创建的隧道流水账，用来精确圈定「孤儿」。
//
// 为什么需要：netd-edge 的 /frontend/tunnels 是全局列表，不带 owner 字段，
// 中继上跑着几百条别人的会话。若按 status=running 全删，等于把整台中继的会话
// 一起打掉。所以只能认自己建的：建隧道时登记，正常释放时销账，
// 进程异常退出时条目不销 —— 下次 --reap-orphans 就只回收这些。
//
// 账本格式（accounts/.tunnel-journal.json）：
//   { "SNXXXX": { "createdAt": "...", "pid": 1234, "runId": "..." }, ... }

import fs from 'node:fs';
import path from 'node:path';

const FILE_NAME = '.tunnel-journal.json';

export function journalPath(root) {
    return path.join(path.resolve(root || 'accounts'), FILE_NAME);
}

function readAll(file) {
    try {
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
        return {};
    }
}

function writeAll(file, data) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
    fs.renameSync(tmp, file); // 原子替换，避免半截文件
}

export function createJournal(root) {
    const file = journalPath(root);

    return {
        file,
        /** 登记一条本进程创建的隧道。 */
        add(sn, meta = {}) {
            if (!sn) return;
            const all = readAll(file);
            all[sn] = { createdAt: new Date().toISOString(), pid: process.pid, ...meta };
            writeAll(file, all);
            return all[sn];
        },
        /** 正常释放后销账。 */
        remove(sn) {
            if (!sn) return;
            const all = readAll(file);
            if (!(sn in all)) return;
            delete all[sn];
            writeAll(file, all);
        },
        /** 当前账上所有 SN（= 可能成为孤儿的那批）。 */
        entries() {
            const all = readAll(file);
            return Object.entries(all).map(([sn, meta]) => ({ sn, ...meta }));
        },
        /** 清空账本（回收完成后调用）。 */
        clear() {
            writeAll(file, {});
        },
        /** 只清掉指定的几条。 */
        removeMany(sns = []) {
            const all = readAll(file);
            let n = 0;
            for (const sn of sns) {
                if (sn in all) { delete all[sn]; n += 1; }
            }
            if (n) writeAll(file, all);
            return n;
        }
    };
}
