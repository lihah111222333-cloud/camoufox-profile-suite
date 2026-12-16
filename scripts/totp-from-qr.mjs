#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// totp-from-qr.mjs —— 从二维码截图取出 TOTP 密钥（Google 的 setup key），并算出当前验证码。
//
// 用法：
//   node scripts/totp-from-qr.mjs <截图.png> [更多截图.png ...]
//       解码二维码（otpauth:// 或裸 base32 密钥），打印密钥、otpauth URI、当前 6 位码
//   node scripts/totp-from-qr.mjs --secret -
//       从 stdin 读 base32 密钥（可带空格/换行，粘贴后 Ctrl+D 结束），密钥不进命令行历史
//   选项：
//     --json          机器可读，每行一个对象；字段名对齐 farm 账本（totpSecret / otpauthUri）
//     --email <addr>  --json 时附带 email 字段，便于拼账本行
//     --quiet / -q    只打印密钥本身（便于重定向到 600 权限文件）
//     --self-test     跑 RFC 6238 / base32 测试向量
//
// 依赖：仓内 node_modules 的 jsqr + pngjs（只读 PNG 截图）。
// 截图：二维码每一格至少 2 像素（Cmd+Shift+4 把二维码连四周留白框进去即可）；实测 53×53 的码可读，40×40 失败。
//       在 camoufox-profile-suite 目录外的位置运行时，用 TOTP_QR_NODE_MODULES 指向其 node_modules。
// 注意：输出含密钥明文，只打到终端；要落盘请重定向到 600 权限文件，不要写进日志或贴进对话。

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const USAGE = [
  '用法:',
  '  node scripts/totp-from-qr.mjs <截图.png> [更多截图.png ...]',
  '  node scripts/totp-from-qr.mjs --secret -            # 从 stdin 读密钥',
  '选项: --json  --email <addr>  --quiet  --self-test',
].join('\n');

function loadDeps() {
    const bases = [
        import.meta.url,
        path.join(process.cwd(), 'package.json'),
        process.env.TOTP_QR_NODE_MODULES ? path.join(process.env.TOTP_QR_NODE_MODULES, 'package.json') : '',
    ].filter(Boolean);
    let lastErr = null;
    for (const base of bases) {
        try {
            const req = createRequire(base);
            const { PNG } = req('pngjs');
            const mod = req('jsqr');
            return { PNG, jsQR: mod.default || mod };
        } catch (e) { lastErr = e; }
    }
    throw new Error('缺少 jsqr / pngjs：请在 camoufox-profile-suite 目录下运行，'
        + '或设置 TOTP_QR_NODE_MODULES 指向其 node_modules'
        + (lastErr ? '（' + lastErr.message + '）' : ''));
}

/** base32（RFC 4648，无填充要求）→ Buffer */
export function base32Decode(s) {
    const out = [];
    let val = 0;
    let bits = 0;
    for (const ch of String(s || '').replace(/=+$/, '').toUpperCase()) {
        if (ch === ' ' || ch === '\n' || ch === '\r' || ch === '\t') continue;
        const i = BASE32.indexOf(ch);
        if (i < 0) throw new Error('base32 非法字符: ' + JSON.stringify(ch));
        val = (val << 5) | i;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push((val >>> bits) & 0xff);
        }
    }
    return Buffer.from(out);
}

/** TOTP（RFC 6238）：默认 SHA1 / 6 位 / 30 秒，与 Google Authenticator 一致 */
export function totp(secret, { algorithm = 'SHA1', digits = 6, period = 30, at = Date.now() } = {}) {
    let c = Math.floor(Math.floor(at / 1000) / period);
    const buf = Buffer.alloc(8);
    for (let i = 7; i >= 0; i--) {
        buf[i] = c % 256;
        c = Math.floor(c / 256);
    }
    const h = crypto.createHmac(algorithm.toLowerCase().replace(/-/g, ''), base32Decode(secret)).update(buf).digest();
    const o = h[h.length - 1] & 0xf;
    const bin = (((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) >>> 0;
    return String(bin % 10 ** digits).padStart(digits, '0');
}

function makeInvalidOtpauthError(detail) {
    const err = new Error('无效的 otpauth URI (' + detail + ')');
    err.code = 'ERR_INVALID_OTPAUTH_URI';
    return err;
}

/**
 * 解析二维码文本或手抄密钥 → { secret, otpauthUri, issuer, label, algorithm, digits, period, kind }
 * 识别两类：otpauth:// URI；裸 base32 密钥（允许空格/换行/小写/RFC 4648 '=' 填充）。
 */
export function parseSeed(text) {
    const t = String(text || '').trim();
    if (/^otpauth:\/\//i.test(t)) {
        let u;
        try {
            u = new URL(t);
        } catch {
            throw makeInvalidOtpauthError('malformed otpauth URL');
        }
        if (!u.hostname) {
            throw makeInvalidOtpauthError('missing otpauth type');
        }
        let label;
        try {
            label = decodeURIComponent(u.pathname.replace(/^\/+/, ''));
        } catch {
            throw makeInvalidOtpauthError('invalid percent-encoding in label');
        }
        const secret = (u.searchParams.get('secret') || '').replace(/\s+/g, '').toUpperCase().replace(/=+$/, '');
        if (!/^[A-Z2-7]{10,}$/.test(secret)) return null;
        const issuer = u.searchParams.get('issuer') || (label.includes(':') ? label.split(':')[0] : '');
        return {
            kind: 'otpauth', secret, otpauthUri: t, issuer, label,
            algorithm: (u.searchParams.get('algorithm') || 'SHA1').toUpperCase(),
            digits: Number(u.searchParams.get('digits') || 6),
            period: Number(u.searchParams.get('period') || 30),
        };
    }
    const compact = t.replace(/\s+/g, '').toUpperCase().replace(/=+$/, '');
    if (/^[A-Z2-7]{10,}$/.test(compact)) {
        return {
            kind: 'key', secret: compact, issuer: 'Google', label: '',
            otpauthUri: 'otpauth://totp/Google?secret=' + compact + '&issuer=Google',
            algorithm: 'SHA1', digits: 6, period: 30,
        };
    }
    return null;
}

/** PNG → 二维码文本；要求二维码每一格 ≥ 2 像素，太小会识别失败 */
function decodeImage(buf, { PNG, jsQR }) {
    const png = PNG.sync.read(buf);
    const q = jsQR(
        new Uint8ClampedArray(png.data.buffer, png.data.byteOffset, png.data.length), png.width, png.height,
        { inversionAttempts: 'attemptBoth' });
    return q && q.data ? q.data : null;
}


function describe(seed, extra) {
    const now = Math.floor(Date.now() / 1000);
    return {
        ...extra,
        totpSecret: seed.secret,
        otpauthUri: seed.otpauthUri,
        issuer: seed.issuer,
        label: seed.label,
        algorithm: seed.algorithm,
        digits: seed.digits,
        period: seed.period,
        code: totp(seed.secret, seed),
        expiresInSeconds: seed.period - (now % seed.period),
    };
}

function printHuman(r) {
    console.log('totpSecret: ' + r.totpSecret);
    console.log('otpauthUri: ' + r.otpauthUri);
    console.log('参数: ' + r.algorithm + ' · ' + r.digits + ' 位 · ' + r.period + ' 秒 · issuer=' + r.issuer
        + (r.label ? ' · label=' + r.label : ''));
    console.log('当前码: ' + r.code + '（剩余 ' + r.expiresInSeconds + ' 秒）');
}

function selfTest() {
    const rfc = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    const fails = [];
    let checks = 0;
    const check = (name, got, want) => { checks++; if (got !== want) fails.push(name + ': got ' + got + ' want ' + want); };
    check('base32 rfc', base32Decode(rfc).toString('latin1'), '12345678901234567890');
    check('base32 spaced', base32Decode('gezd gnbv gy3t qojq gezd gnbv gy3t qojq').toString('latin1'), '12345678901234567890');
    check('base32 hello', base32Decode('JBSWY3DPEHPK3PXP').toString('hex'), '48656c6c6f21deadbeef');
    for (const [t, want] of [[59, '94287082'], [1111111109, '07081804'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']]) {
        check('rfc6238 T=' + t, totp(rfc, { digits: 8, at: t * 1000 }), want);
    }
    check('rfc6238 6digit T=59', totp(rfc, { at: 59 * 1000 }), '287082');
    const p1 = parseSeed('otpauth://totp/Google:test@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Google');
    check('parse otpauth secret', p1 && p1.secret, 'JBSWY3DPEHPK3PXP');
    check('parse otpauth issuer', p1 && p1.issuer, 'Google');
    check('parse otpauth label', p1 && p1.label, 'Google:test@example.com');
    const p2 = parseSeed('  jbsw y3dp ehpk 3pxp\n');
    check('parse bare key', p2 && p2.secret, 'JBSWY3DPEHPK3PXP');
    const p3 = parseSeed('otpauth://totp/Google:pad@example.com?secret=jbswy3dpehpk3pxp====&issuer=Google');
    check('parse padded otpauth secret', p3 && p3.secret, 'JBSWY3DPEHPK3PXP');
    check('parse junk rejected', parseSeed('https://example.com/x?y=1'), null);
    for (const badUri of ['otpauth://[::1', 'otpauth://totp/bad%ZZ?secret=JBSWY3DPEHPK3PXP']) {
        let caught = null;
        try { parseSeed(badUri); } catch (e) { caught = e; }
        const cleanErr = Boolean(
            caught instanceof Error
            && !(caught instanceof TypeError)
            && !(caught instanceof URIError)
            && caught.code === 'ERR_INVALID_OTPAUTH_URI'
        );
        check('parse malformed ' + badUri, cleanErr, true);
    }
    if (fails.length) {
        console.error('self-test FAILED (' + fails.length + '/' + checks + '):\n  ' + fails.join('\n  '));
        return 1;
    }
    console.log('self-test OK (' + checks + ' checks: base32 x3, RFC 6238 x6, parseSeed x8)');
    return 0;
}

export function main(argv) {
    const opts = { json: false, quiet: false, selfTest: false, email: '', secretStdin: false };
    const files = [];
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === '--json') opts.json = true;
        else if (a === '--quiet' || a === '-q') opts.quiet = true;
        else if (a === '--self-test') opts.selfTest = true;
        else if (a === '--email') opts.email = String(argv[++i] || '').trim();
        else if (a === '--secret') {
            const v = argv[++i];
            if (v !== '-') throw new Error('--secret 只接受 - （从 stdin 读），密钥不走命令行');
            opts.secretStdin = true;
        } else if (a === '-h' || a === '--help') {
            console.log(USAGE);
            return 0;
        } else if (a.startsWith('-')) throw new Error('未知选项: ' + a + '\n' + USAGE);
        else files.push(a);
    }
    if (opts.selfTest) return selfTest();
    if (opts.secretStdin && files.length) throw new Error('--secret - 与图片文件不能同时给\n' + USAGE);
    if (!opts.secretStdin && !files.length) {
        console.error(USAGE);
        return 2;
    }
    const extra = opts.email ? { email: opts.email.toLowerCase() } : {};
    const emit = (r) => {
        if (opts.json) console.log(JSON.stringify(r));
        else if (opts.quiet) console.log(r.totpSecret);
        else printHuman(r);
    };

    if (opts.secretStdin) {
        let seed;
        try {
            seed = parseSeed(fs.readFileSync(0, 'utf8'));
        } catch (e) {
            console.error(e.message);
            return 1;
        }
        if (!seed) {
            console.error('stdin 内容不是 base32 密钥或 otpauth URI');
            return 1;
        }
        emit(describe(seed, { source: 'stdin', ...extra }));
        return 0;
    }

    const deps = loadDeps();
    let ok = 0;
    for (const f of files) {
        const source = path.resolve(f);
        try {
            if (!fs.existsSync(source)) throw new Error('文件不存在');
            const buf = fs.readFileSync(source);
            if (buf.length < 8 || buf.readUInt32BE(0) !== 0x89504e47) throw new Error('不是 PNG（仅支持 PNG 截图）');
            const text = decodeImage(buf, deps);
            if (!text) throw new Error('未识别到二维码（二维码每一格至少 2 像素，截图时把二维码连四周留白一起框进去）');
            const seed = parseSeed(text);
            if (!seed) throw new Error('二维码内容不是 TOTP 密钥: ' + JSON.stringify(text.slice(0, 60)));
            ok++;
            emit(describe(seed, { source, ...extra }));
        } catch (e) {
            if (opts.json) console.log(JSON.stringify({ source, error: e.message, ...extra }));
            else console.error('文件: ' + source + '\n失败: ' + e.message);
        }
    }
    return ok ? 0 : 1;
}

// 作为入口（文件或 stdin）时自动执行；被 import 时不执行。
const argv1 = process.argv[1];
const isStdinEntry = /\[eval\d*\]$/.test(import.meta.url);
const isMain = isStdinEntry || Boolean(argv1 && path.resolve(argv1) === fileURLToPath(import.meta.url));
if (isMain) {
    try {
        process.exitCode = main(process.argv.slice(2));
    } catch (e) {
        console.error(e.message);
        process.exitCode = 2;
    }
}
