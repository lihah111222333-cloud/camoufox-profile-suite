#!/usr/bin/env node
/**
 * 给指定环境设置摄像头来源（写 camera/inject/sources.json）。
 *
 * 用法:
 *   node camera/inject/set-source.mjs --profile acc001 --image face.jpg
 *   node camera/inject/set-source.mjs --profile acc001 --image face.jpg --fps 30 --size 1280x720
 *   node camera/inject/set-source.mjs --profile acc001 --url http://192.168.3.11:8089/frame.jpg
 *   node camera/inject/set-source.mjs --profile acc001 --off
 *   node camera/inject/set-source.mjs --list
 *
 * 图片会内联成 data URL 存进 sources.json，环境启动时零依赖可用。
 * 建议先压到 720p 以内：一张 200 KB 的图 base64 后约 270 KB，加载开销可忽略。
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const STORE = path.join(HERE, 'sources.json');

function parseArgs(argv) {
    const out = {};
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (!a.startsWith('--')) continue;
        const key = a.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) { out[key] = next; i += 1; } else { out[key] = true; }
    }
    return out;
}

const args = parseArgs(process.argv.slice(2));
const store = existsSync(STORE) ? JSON.parse(readFileSync(STORE, 'utf8')) : { profiles: {}, default: null };
store.profiles ||= {};

if (args.list || Object.keys(args).length === 0) {
    const entries = Object.entries(store.profiles);
    console.log(`sources.json: ${STORE}`);
    console.log(`default: ${store.default ? JSON.stringify({ ...store.default, image: undefined }) : 'null'}`);
    if (!entries.length) console.log('（还没有任何环境配置）');
    for (const [name, cfg] of entries) {
        const brief = { ...cfg, image: cfg.image ? `<data-url ${(cfg.image.length / 1024).toFixed(0)} KB>` : undefined };
        console.log(`  ${name}: ${JSON.stringify(brief)}`);
    }
    process.exit(0);
}

const profile = args.profile;
if (!profile) {
    console.error('缺少 --profile');
    process.exit(2);
}

if (args.off) {
    delete store.profiles[profile];
    writeFileSync(STORE, JSON.stringify(store, null, 2));
    console.log(`已关闭 ${profile} 的摄像头接入`);
    process.exit(0);
}

const [w, h] = String(args.size || '1280x720').toLowerCase().split('x').map(Number);
const base = {
    fps: Number(args.fps || 30),
    width: Number.isFinite(w) ? w : 1280,
    height: Number.isFinite(h) ? h : 720,
    label: args.label || 'FaceTime HD Camera',
    deviceId: args.device || 'default',
    noise: args.noise !== undefined ? Number(args.noise) : 2.0
};

let cfg;
if (args.image) {
    const imgPath = path.resolve(String(args.image));
    if (!existsSync(imgPath)) {
        console.error(`图片不存在: ${imgPath}`);
        process.exit(2);
    }
    const ext = path.extname(imgPath).toLowerCase();
    const mime = ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : 'image/jpeg';
    const b64 = readFileSync(imgPath).toString('base64');
    cfg = { mode: 'image', image: `data:${mime};base64,${b64}`, ...base };
    console.log(`图片来源: ${imgPath}  (${(b64.length / 1024).toFixed(0)} KB base64)`);
} else if (args.url) {
    cfg = { mode: 'frames', url: String(args.url), ...base };
    console.log(`帧源: ${cfg.url}`);
} else {
    console.error('需要 --image <path> 或 --url <endpoint>');
    process.exit(2);
}

store.profiles[profile] = cfg;
writeFileSync(STORE, JSON.stringify(store, null, 2));
console.log(`已写入 ${profile}: mode=${cfg.mode} ${cfg.width}x${cfg.height}@${cfg.fps}fps label="${cfg.label}"`);
console.log(`下次该环境启动时自动生效（不需要重启服务，见 fingerprint/src/camoufox/profile.js 的 bindContext 钩子）`);
