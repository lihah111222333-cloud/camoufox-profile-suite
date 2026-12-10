#!/usr/bin/env node
// announce-qr.mjs —— 出码即提醒：生成二维码图片、自动打开、并发系统通知
//
// 背景（2026-12-10 实测）：验证二维码 token 的实际安全窗口只有 1~2 分钟，
// 而注册流程里一共要扫两次（crossflow 一次、upleveling 一次）。
// 人不在电脑前、或者码已经显示但没注意，就会超时 —— 今天至少两轮是这么废掉的。
// 所以把「出码」这个事件做成主动提醒：一发布就弹二维码窗口 + 系统通知 + 声音。
//
// 用法（程序内）：
//   import { announceQr } from './announce-qr.mjs';
//   await announceQr(url, { label: 'crossflow' });
//
// 用法（命令行）：
//   node ops/scripts/announce-qr.mjs 'https://...' --label upleveling

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { execFile } from 'node:child_process';

const require = createRequire(import.meta.url);

/** 找一个可用的 qrcode 实现：仓库依赖 → 临时工具目录 */
function loadQrcode() {
    const candidates = [
        path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..', 'node_modules', 'qrcode'),
        '/tmp/qrtool/node_modules/qrcode',
    ];
    for (const c of candidates) {
        try { return require(c); } catch { /* 继续找下一个 */ }
    }
    return null;
}

function sh(cmd, args) {
    return new Promise((resolve) => execFile(cmd, args, () => resolve()));
}

/**
 * 生成并展示二维码，同时发系统通知。
 * @param {string} url 一次性验证 URL
 * @param {{label?:string, outPath?:string, notify?:boolean, openImage?:boolean}} [opts]
 */
export async function announceQr(url, opts = {}) {
    const label = opts.label || 'verify';
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(11, 19);
    const outPath = opts.outPath || '/tmp/qr_' + label + '_' + stamp + '.png';
    const result = { outPath, rendered: false, opened: false, notified: false };

    const QR = loadQrcode();
    if (QR) {
        try {
            await QR.toFile(outPath, url, { width: 900, margin: 2 });
            result.rendered = true;
        } catch { /* 渲染失败不影响通知 */ }
    }

    if (result.rendered && opts.openImage !== false && process.platform === 'darwin') {
        await sh('open', [outPath]);
        result.opened = true;
    }

    if (opts.notify !== false && process.platform === 'darwin') {
        const msg = label + ' 的验证码已出，60 秒内扫（超时会失效）';
        await sh('osascript', ['-e',
            'display notification ' + JSON.stringify(msg) + ' with title ' + JSON.stringify('立即扫码') + ' sound name "Glass"']);
        result.notified = true;
    }

    return result;
}

// 命令行入口
const isMain = process.argv[1] && process.argv[1].endsWith('announce-qr.mjs');
if (isMain) {
    const url = process.argv[2];
    if (!url) { console.error('用法: node announce-qr.mjs <url> [--label NAME]'); process.exit(2); }
    const li = process.argv.indexOf('--label');
    const label = li >= 0 ? process.argv[li + 1] : 'verify';
    const r = await announceQr(url, { label });
    console.log(JSON.stringify(r, null, 2));
}
