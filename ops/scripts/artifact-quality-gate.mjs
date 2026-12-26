#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified 3-layer Artifact Quality Gate (L1 visual & timing, L2 state persistence, L3 bundle & cold start)
// plus 5-case mutation self-test (`--self-test`).
//
// Usage:
//   npm run gate:artifact -- [--layer l1|l2|l3|all] [--pack <dir>] [--suite <dir>] [--json] [--local]
//   npm run gate:self-test

import crypto from 'node:crypto';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    buildSshBaseArgs,
    DEFAULT_REMOTE_CACHE_DIR,
    DEFAULT_REMOTE_DIR,
    DEFAULT_REMOTE_HOST,
    shellQuote,
    shouldExecuteDirectly
} from './remote-ops.mjs';
import { syncCameraSourcesFile } from './sync-studio-app.mjs';
import {
    runProductSecurityGate,
    runProductSecurityGateSelfTest
} from './product-security-gate.mjs';
import {
    prepareFacecamDiskConfig,
    writeFacecamDiskPack
} from '../../fingerprint/desktop/camera-fingerprint.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
export const REPO_ROOT = (!fs.existsSync(path.join(_oneUp, 'package.json')) && fs.existsSync(path.join(_twoUp, 'package.json')))
    ? _twoUp
    : _oneUp;

export const DEFAULT_APP_SUITE_ROOT = process.env.CAMOUFOX_STUDIO_APP_SUITE
    || '/Applications/Camoufox Studio.app/Contents/Resources/resources/suite';
export const DEFAULT_REPORT_PATH = path.join(REPO_ROOT, '.tmp', 'gate-report.json');
export const DEFAULT_COLD_START_TIMEOUT_MS = 5000;

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

export function resolvePythonBin(explicitBin = null) {
    if (explicitBin) return explicitBin;
    if (process.env.CAMOUFOX_GATE_PYTHON) return process.env.CAMOUFOX_GATE_PYTHON;
    const candidates = [
        path.join(os.homedir(), 'faceswap', 'venv', 'bin', 'python'),
        path.join(os.homedir(), 'faceswap', 'venv', 'bin', 'python3'),
        'python3'
    ];
    for (const cand of candidates) {
        if (cand === 'python3') return cand;
        try {
            if (fs.existsSync(cand)) return cand;
        } catch {
            // continue
        }
    }
    return 'python3';
}

export function discoverDefaultPackDir() {
    if (process.env.CAMOUFOX_GATE_PACK_DIR) {
        const p = path.resolve(process.env.CAMOUFOX_GATE_PACK_DIR);
        if (fs.existsSync(p)) return p;
    }
    const base = '/tmp/facecam';
    try {
        if (!fs.existsSync(base)) return null;
        const found = [];
        for (const entry of fs.readdirSync(base, { withFileTypes: true })) {
            if (!entry.isDirectory()) continue;
            const diffDir = path.join(base, entry.name, 'packs', 'diffusion');
            const manifest = path.join(diffDir, 'manifest.json');
            if (fs.existsSync(manifest)) {
                const st = fs.statSync(manifest);
                found.push({ dir: diffDir, mtimeMs: st.mtimeMs });
            }
        }
        found.sort((a, b) => b.mtimeMs - a.mtimeMs);
        return found[0]?.dir || null;
    } catch {
        return null;
    }
}

export function diffObjectKeys(beforeObj, afterObj) {
    const b = beforeObj && typeof beforeObj === 'object' && !Array.isArray(beforeObj) ? beforeObj : {};
    const a = afterObj && typeof afterObj === 'object' && !Array.isArray(afterObj) ? afterObj : {};
    const lost = [];
    const mutated = [];
    const added = [];
    const diffs = [];

    for (const key of Object.keys(b).sort()) {
        if (!(key in a)) {
            lost.push(key);
            diffs.push({ key, change: 'lost', before: b[key], after: undefined });
        } else if (JSON.stringify(b[key]) !== JSON.stringify(a[key])) {
            mutated.push(key);
            diffs.push({ key, change: 'mutated', before: b[key], after: a[key] });
        }
    }
    for (const key of Object.keys(a).sort()) {
        if (!(key in b)) {
            added.push(key);
            diffs.push({ key, change: 'added', before: undefined, after: a[key] });
        }
    }
    return { lost, mutated, added, diffs };
}

function writeJsonAtomic(filePath, obj) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, filePath);
}

// ---------------------------------------------------------------------------
// L1: Visual & Timing Gate (delegates to camera/live/pack_ops.py)
// ---------------------------------------------------------------------------

export function runL1Gate({
    packDir,
    heatmapDir = null,
    recordingMetaPath = null,
    modelsDir = null,
    embedder = 'auto',
    pythonBin = null,
    alwaysHeatmap = false
} = {}) {
    if (!packDir) {
        return {
            layer: 'L1',
            passed: false,
            packDir: null,
            gates: [
                {
                    layer: 'L1',
                    gateId: 'bg_f2f_max',
                    passed: false,
                    actual: null,
                    threshold: '<= 2.0',
                    culprit: { error: 'pack_dir_not_found', summary: 'No --pack specified and no /tmp/facecam/*/packs/diffusion found' }
                }
            ]
        };
    }

    const py = resolvePythonBin(pythonBin);
    const args = ['-m', 'camera.live.pack_ops', 'evaluate-l1', '--pack', path.resolve(packDir), '--embedder', embedder];
    if (heatmapDir) args.push('--heatmap-dir', path.resolve(heatmapDir));
    if (recordingMetaPath) args.push('--recording-meta', path.resolve(recordingMetaPath));
    if (modelsDir) args.push('--models-dir', path.resolve(modelsDir));
    if (alwaysHeatmap) args.push('--always-heatmap');

    const res = spawnSync(py, args, {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        env: {
            ...process.env,
            PYTHONPATH: REPO_ROOT + (process.env.PYTHONPATH ? `${path.delimiter}${process.env.PYTHONPATH}` : '')
        }
    });

    const stdout = (res.stdout || '').trim();
    const stderr = (res.stderr || '').trim();
    if (res.error) {
        throw new Error(`Failed to execute Python L1 gate (${py}): ${res.error.message}`);
    }
    if (!stdout) {
        throw new Error(`Python L1 gate exited ${res.status} with empty output. stderr:\n${stderr}`);
    }
    const lastLine = stdout.split(/\r?\n/).filter(Boolean).pop();
    let parsed;
    try {
        parsed = JSON.parse(lastLine);
    } catch (err) {
        throw new Error(`Invalid JSON from pack_ops evaluate-l1: ${err.message}\nstdout:\n${stdout.slice(0, 600)}\nstderr:\n${stderr.slice(0, 600)}`);
    }
    return parsed;
}

// ---------------------------------------------------------------------------
// L2: State Persistence Gates (`packsource_survives`, `sources_preserved`)
// ---------------------------------------------------------------------------

export function evaluatePackSourceSurvives(beforeDoc, afterDoc, configPath = null, extra = {}) {
    const beforeVal = beforeDoc && typeof beforeDoc === 'object' ? (beforeDoc.packSource ?? null) : null;
    const afterVal = afterDoc && typeof afterDoc === 'object' ? (afterDoc.packSource ?? null) : null;
    const beforeBatch = beforeDoc && typeof beforeDoc === 'object' ? (beforeDoc.recordingBatch ?? null) : null;
    const afterBatch = afterDoc && typeof afterDoc === 'object' ? (afterDoc.recordingBatch ?? null) : null;

    const diffs = [];
    if (beforeVal !== afterVal) {
        diffs.push({ key: 'packSource', before: beforeVal, after: afterVal });
    }
    if (beforeBatch && beforeBatch !== afterBatch) {
        diffs.push({ key: 'recordingBatch', before: beforeBatch, after: afterBatch });
    }

    const passed = Boolean(beforeVal) && afterVal === beforeVal && (!beforeBatch || afterBatch === beforeBatch);
    return {
        layer: 'L2',
        gateId: 'packsource_survives',
        passed,
        actual: afterVal,
        threshold: `preserve ${JSON.stringify(beforeVal || 'diffusion')}`,
        culprit: {
            configPath,
            before: { packSource: beforeVal, recordingBatch: beforeBatch },
            after: { packSource: afterVal, recordingBatch: afterBatch },
            diffs,
            ...extra,
            summary: passed
                ? `${configPath || 'config.json'}: packSource=${afterVal} preserved`
                : `${configPath || 'config.json'}: packSource ${JSON.stringify(beforeVal)} -> ${JSON.stringify(afterVal)}`
        }
    };
}

export function evaluateSourcesPreserved(beforeDoc, afterDoc, sourcesPath = null, extra = {}) {
    const beforeProfiles = beforeDoc?.profiles && typeof beforeDoc.profiles === 'object' && !Array.isArray(beforeDoc.profiles)
        ? beforeDoc.profiles
        : {};
    const afterProfiles = afterDoc?.profiles && typeof afterDoc.profiles === 'object' && !Array.isArray(afterDoc.profiles)
        ? afterDoc.profiles
        : {};
    const { lost, mutated, added, diffs } = diffObjectKeys(beforeProfiles, afterProfiles);
    const passed = lost.length === 0 && mutated.length === 0;
    return {
        layer: 'L2',
        gateId: 'sources_preserved',
        passed,
        actual: { lostCount: lost.length, mutatedCount: mutated.length, beforeCount: Object.keys(beforeProfiles).length, afterCount: Object.keys(afterProfiles).length },
        threshold: 'lost=[] & mutated=[]',
        culprit: {
            sourcesPath,
            lost,
            mutated,
            added,
            diffs,
            ...extra,
            summary: passed
                ? `${sourcesPath || 'sources.json'}: ${Object.keys(beforeProfiles).length} profile binding(s) preserved`
                : `${sourcesPath || 'sources.json'}: lost=[${lost.join(', ')}] mutated=[${mutated.join(', ')}]`
        }
    };
}

function makeTinyJpegBuffer() {
    // Valid minimal 1x1 JPEG bytes (SOI..EOI) for fast L2 disk pack simulation
    return Buffer.from(
        '/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=',
        'base64'
    );
}

function seedMinimalLocalDiffusionPack(profileDir) {
    const diffDir = path.join(profileDir, 'packs', 'diffusion');
    const jpg = makeTinyJpegBuffer();
    const actions = ['blink', 'down', 'left', 'mouth', 'nod', 'right', 'turn', 'up'];
    const frames = { idle: 16 };
    const files = {};

    const writeFrames = (seg, count) => {
        const segDir = path.join(diffDir, seg);
        fs.mkdirSync(segDir, { recursive: true });
        for (let i = 0; i < count; i += 1) {
            const name = `frame_${String(i).padStart(4, '0')}.jpg`;
            const fp = path.join(segDir, name);
            fs.writeFileSync(fp, jpg);
            const rel = `${seg}/${name}`;
            files[rel] = {
                sha256: crypto.createHash('sha256').update(jpg).digest('hex'),
                bytes: jpg.length
            };
        }
    };

    writeFrames('idle', 16);
    for (const act of actions) {
        frames[act] = 32;
        writeFrames(act, 32);
    }

    const manifest = {
        generatedAt: new Date().toISOString(),
        size: '1280x720',
        packSource: 'diffusion',
        recordingBatch: 'gate-l2-batch',
        frames,
        files
    };
    writeJsonAtomic(path.join(diffDir, 'manifest.json'), manifest);
    return { diffDir, jpgBase64: jpg.toString('base64') };
}

export function runL2Gate({ suiteDir = null } = {}) {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-gate-l2-'));
    try {
        // 1) packsource_survives: exercise real writeFacecamDiskPack + prepareFacecamDiskConfig + remote overwrite attempt
        const facecamRoot = path.join(tmpRoot, 'facecam');
        const profileId = 'gate-l2-profile';
        const profileDir = path.join(facecamRoot, profileId);
        const { diffDir, jpgBase64 } = seedMinimalLocalDiffusionPack(profileDir);

        const diffusionPack = {
            idle: Array.from({ length: 16 }, () => jpgBase64),
            blink: Array.from({ length: 32 }, () => jpgBase64),
            _packSource: 'diffusion',
            _fromDiffusionDir: diffDir
        };
        const preset = {
            id: 'mac-mbp16-m4-max-16c-128g',
            os: 'macos',
            deviceModel: 'MacBook Pro 16" (M4 Max, 2024)'
        };

        writeFacecamDiskPack(
            profileId,
            { mode: 'pack', width: 1280, height: 720, fps: 30, packSource: 'diffusion', recordingBatch: 'gate-l2-batch' },
            diffusionPack,
            { facecamRoot, preset, packSource: 'diffusion' }
        );
        const configPath = path.join(profileDir, 'config.json');
        const beforeConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));

        // Simulate startup flow refreshing disk config WITHOUT passing packSource explicitly
        prepareFacecamDiskConfig(
            profileId,
            { mode: 'pack', width: 1280, height: 720, fps: 30 },
            { facecamRoot, preset }
        );
        // Simulate post-launch remote/legacy pack sync attempting overwrite
        const legacyOverwriteRes = writeFacecamDiskPack(
            profileId,
            { mode: 'pack', width: 1280, height: 720, fps: 30 },
            { idle: [jpgBase64], blink: [jpgBase64] },
            { facecamRoot, preset }
        );
        const afterConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));

        const packSourceGate = evaluatePackSourceSurvives(beforeConfig, afterConfig, configPath, {
            rejectedRemoteOverwrite: Boolean(legacyOverwriteRes?.rejectedRemoteOverwrite)
        });
        if (!legacyOverwriteRes?.rejectedRemoteOverwrite) {
            packSourceGate.passed = false;
            packSourceGate.culprit.summary += ' (remote legacy overwrite was NOT rejected)';
        }

        // 2) sources_preserved: exercise real syncCameraSourcesFile preserving runtime bindings
        const repoSourcesPath = path.join(tmpRoot, 'repo-sources.json');
        const runtimeSourcesPath = path.join(tmpRoot, 'runtime-sources.json');
        writeJsonAtomic(repoSourcesPath, { default: null, profiles: {} });
        const beforeSources = {
            default: { type: 'pack', packSource: 'diffusion' },
            profiles: {
                'camoufox-684fc687-64b': {
                    type: 'live',
                    mode: 'live',
                    packSource: 'diffusion',
                    label: 'FaceTime HD Camera'
                },
                'gate-profile-02': {
                    type: 'pack',
                    mode: 'pack',
                    packSource: 'diffusion',
                    recordingBatch: 'user-real-01'
                }
            }
        };
        writeJsonAtomic(runtimeSourcesPath, beforeSources);

        const syncRes = syncCameraSourcesFile(repoSourcesPath, runtimeSourcesPath, { resetSources: false });
        const afterSources = JSON.parse(fs.readFileSync(runtimeSourcesPath, 'utf8'));

        // Optional check: if suiteDir exists, verify no conflicting duplicate real-dir camera/inject/sources.json
        let shadowConflict = null;
        if (suiteDir && fs.existsSync(suiteDir)) {
            const legacyCameraInject = path.resolve(suiteDir, '..', 'camera', 'inject');
            try {
                if (fs.existsSync(legacyCameraInject)) {
                    const lst = fs.lstatSync(legacyCameraInject);
                    if (!lst.isSymbolicLink() && fs.existsSync(path.join(legacyCameraInject, 'sources.json'))) {
                        shadowConflict = path.join(legacyCameraInject, 'sources.json');
                    }
                }
            } catch {
                // ignore
            }
        }

        const sourcesGate = evaluateSourcesPreserved(beforeSources, afterSources, runtimeSourcesPath, {
            syncReportedPreserved: Boolean(syncRes?.preserved),
            shadowConflict
        });
        if (!syncRes?.preserved || shadowConflict) {
            sourcesGate.passed = false;
            if (shadowConflict) {
                sourcesGate.culprit.summary += ` (shadow duplicate sources.json at ${shadowConflict})`;
            }
        }

        const gates = [packSourceGate, sourcesGate];
        return {
            layer: 'L2',
            passed: gates.every((g) => g.passed),
            gates
        };
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
}

// ---------------------------------------------------------------------------
// L3: Delivery Bundle ESM Closure & Isolated Cold-Start Health Gate
// ---------------------------------------------------------------------------

function stripJsComments(source) {
    // Strip // and /* */ comments while preserving string/template contents
    let out = '';
    let i = 0;
    const n = source.length;
    let state = 'code'; // code | single | double | template | line_comment | block_comment
    while (i < n) {
        const ch = source[i];
        const next = i + 1 < n ? source[i + 1] : '';
        if (state === 'code') {
            if (ch === '/' && next === '/') {
                state = 'line_comment';
                i += 2;
                continue;
            }
            if (ch === '/' && next === '*') {
                state = 'block_comment';
                i += 2;
                continue;
            }
            if (ch === "'") state = 'single';
            else if (ch === '"') state = 'double';
            else if (ch === '`') state = 'template';
            out += ch;
            i += 1;
        } else if (state === 'line_comment') {
            if (ch === '\n') {
                state = 'code';
                out += '\n';
            }
            i += 1;
        } else if (state === 'block_comment') {
            if (ch === '*' && next === '/') {
                state = 'code';
                out += ' ';
                i += 2;
            } else {
                if (ch === '\n') out += '\n';
                i += 1;
            }
        } else if (state === 'single' || state === 'double' || state === 'template') {
            out += ch;
            if (ch === '\\' && i + 1 < n) {
                out += next;
                i += 2;
                continue;
            }
            if ((state === 'single' && ch === "'") || (state === 'double' && ch === '"') || (state === 'template' && ch === '`')) {
                state = 'code';
            }
            i += 1;
        }
    }
    return out;
}

function computeTryCatchRanges(clean) {
    const ranges = [];
    const braceStack = [];
    const n = clean.length;
    let state = 'code'; // code | single | double | template
    let i = 0;

    while (i < n) {
        const ch = clean[i];
        if (state === 'code') {
            if (ch === "'") {
                state = 'single';
            } else if (ch === '"') {
                state = 'double';
            } else if (ch === '`') {
                state = 'template';
            } else if (ch === '{') {
                let prevEnd = i;
                while (prevEnd > 0 && /\s/.test(clean[prevEnd - 1])) prevEnd -= 1;
                const prefix = clean.slice(Math.max(0, prevEnd - 4), prevEnd);
                const isTryBlock = /(?:^|[^\w$.])try$/.test(prefix);
                braceStack.push({ openIdx: i, isTryBlock });
            } else if (ch === '}') {
                const top = braceStack.pop();
                if (top && top.isTryBlock) {
                    let nextStart = i + 1;
                    while (nextStart < n && /\s/.test(clean[nextStart])) nextStart += 1;
                    if (/^catch\s*[\(\{]/.test(clean.slice(nextStart, nextStart + 32))) {
                        ranges.push([top.openIdx, i]);
                    }
                }
            }
            i += 1;
        } else {
            if (ch === '\\' && i + 1 < n) {
                i += 2;
                continue;
            }
            if ((state === 'single' || state === 'double') && ch === '\n') {
                state = 'code';
            } else if (
                (state === 'single' && ch === "'")
                || (state === 'double' && ch === '"')
                || (state === 'template' && ch === '`')
            ) {
                state = 'code';
            }
            i += 1;
        }
    }
    return ranges;
}

export function extractModuleSpecifiers(sourceCode) {
    const clean = stripJsComments(sourceCode);
    const tryCatchRanges = computeTryCatchRanges(clean);
    const found = new Map(); // spec -> { spec, optional, tryCatchDynamic }
    const addSpec = (spec, optional, tryCatchDynamic = false) => {
        if (!spec || spec.includes('${')) return;
        const prev = found.get(spec);
        // If imported non-optionally anywhere in the file, mark required (optional=false)
        if (!prev) {
            found.set(spec, { spec, optional, tryCatchDynamic });
        } else {
            if (!optional) prev.optional = false;
            if (!tryCatchDynamic) prev.tryCatchDynamic = false;
        }
    };

    // 1) static import ... from 'spec' / export ... from 'spec' (always required)
    const staticRe = /\b(?:import|export)\s+(?:[^;'"`]*?\s+from\s+)?['"]([^'"\n]+)['"]/g;
    let m;
    while ((m = staticRe.exec(clean)) !== null) {
        addSpec(m[1], false, false);
    }

    // 2) dynamic import('spec') & require('spec')
    const dynRe = /\b(?:import|require)\s*\(\s*['"]([^'"\n]+)['"]\s*\)/g;
    while ((m = dynRe.exec(clean)) !== null) {
        const spec = m[1];
        const isRelative = spec.startsWith('./') || spec.startsWith('../');
        const inTryCatch = tryCatchRanges.some(([start, end]) => m.index > start && m.index < end);
        // Relative project files stay optional=false (in-suite imports like ../src/utils/tar-zst.mjs are always required;
        // out-of-suite optional sibling imports wrapped in try/catch are filtered in evaluateEsmImportClosure via tryCatchDynamic).
        // Bare third-party packages wrapped in `try { ... } catch` are treated as optional.
        const isOptionalBare = !isRelative && inTryCatch;
        addSpec(spec, isOptionalBare, inTryCatch);
    }
    return [...found.values()];
}

function resolveRelativeTarget(fromFile, specifier) {
    const baseDir = path.dirname(fromFile);
    const raw = path.resolve(baseDir, specifier);
    const candidates = [
        raw,
        `${raw}.mjs`,
        `${raw}.js`,
        `${raw}.cjs`,
        `${raw}.json`,
        path.join(raw, 'index.mjs'),
        path.join(raw, 'index.js')
    ];
    for (const c of candidates) {
        try {
            if (fs.existsSync(c) && fs.statSync(c).isFile()) {
                return c;
            }
        } catch {
            // continue
        }
    }
    return null;
}

function isBuiltinModule(spec) {
    if (spec.startsWith('node:')) return true;
    const bare = spec.split('/')[0];
    const builtins = new Set([
        'assert', 'async_hooks', 'buffer', 'child_process', 'cluster', 'console', 'constants',
        'crypto', 'dgram', 'diagnostics_channel', 'dns', 'domain', 'events', 'fs', 'http',
        'http2', 'https', 'inspector', 'module', 'net', 'os', 'path', 'perf_hooks', 'process',
        'punycode', 'querystring', 'readline', 'repl', 'sqlite', 'stream', 'string_decoder',
        'timers', 'tls', 'trace_events', 'tty', 'url', 'util', 'v8', 'vm', 'wasi', 'worker_threads', 'zlib'
    ]);
    return builtins.has(bare);
}

function hasBarePackage(suiteRoot, fromFile, spec) {
    const parts = spec.startsWith('@') ? spec.split('/').slice(0, 2) : [spec.split('/')[0]];
    const pkgName = parts.join('/');
    // Walk up from fromFile to suiteRoot checking node_modules
    let cur = path.dirname(fromFile);
    const rootAbs = path.resolve(suiteRoot);
    while (true) {
        const candidate = path.join(cur, 'node_modules', pkgName);
        if (fs.existsSync(candidate)) return true;
        if (cur === rootAbs || cur === path.dirname(cur)) break;
        cur = path.dirname(cur);
    }
    return fs.existsSync(path.join(rootAbs, 'node_modules', pkgName))
        || fs.existsSync(path.join(rootAbs, 'desktop', 'node_modules', pkgName));
}

export function evaluateEsmImportClosure(suiteRoot, {
    entryRel = 'desktop/server.mjs',
    checkBarePackages = true
} = {}) {
    const rootAbs = path.resolve(suiteRoot);
    const entryAbs = path.join(rootAbs, entryRel);
    if (!fs.existsSync(entryAbs)) {
        return {
            layer: 'L3',
            gateId: 'esm_import_closure',
            passed: false,
            actual: 1,
            threshold: 'missing = 0',
            culprit: {
                suiteRoot: rootAbs,
                missing: [{ importer: '<entry>', specifier: entryRel, resolved: entryRel, chain: `<entry> -> ${entryRel}` }],
                summary: `<entry> -> ${entryRel} (entry file missing)`
            }
        };
    }

    const visited = new Set();
    const queue = [entryAbs];
    const missing = [];
    const optionalMissing = [];
    const scannedFiles = [];

    while (queue.length > 0) {
        const curFile = queue.shift();
        const normCur = fs.existsSync(curFile) ? fs.realpathSync(curFile) : path.resolve(curFile);
        if (visited.has(normCur)) continue;
        visited.add(normCur);

        const relCur = path.relative(rootAbs, curFile);
        scannedFiles.push(relCur);
        if (curFile.endsWith('.json')) continue;

        let src;
        try {
            src = fs.readFileSync(curFile, 'utf8');
        } catch (err) {
            missing.push({
                importer: relCur,
                specifier: relCur,
                resolved: relCur,
                chain: `${relCur} -> unreadable (${err.message})`
            });
            continue;
        }

        const specEntries = extractModuleSpecifiers(src);
        for (const { spec, optional, tryCatchDynamic } of specEntries) {
            if (isBuiltinModule(spec)) continue;
            if (spec.startsWith('./') || spec.startsWith('../')) {
                const target = resolveRelativeTarget(curFile, spec);
                if (!target) {
                    const expectedRel = path.relative(rootAbs, path.resolve(path.dirname(curFile), spec));
                    const escapesSuiteRoot = expectedRel === '..'
                        || expectedRel.startsWith(`..${path.sep}`)
                        || expectedRel.startsWith('../');
                    if (escapesSuiteRoot && tryCatchDynamic) {
                        optionalMissing.push({ importer: relCur, specifier: spec, resolved: expectedRel });
                    } else {
                        missing.push({
                            importer: relCur,
                            specifier: spec,
                            resolved: expectedRel,
                            chain: `${relCur} -> ${spec} (missing: ${expectedRel})`
                        });
                    }
                } else {
                    const ext = path.extname(target).toLowerCase();
                    if (ext === '.mjs' || ext === '.js' || ext === '.cjs') {
                        queue.push(target);
                    }
                }
            } else if (checkBarePackages) {
                if (!hasBarePackage(rootAbs, curFile, spec)) {
                    if (optional) {
                        optionalMissing.push({ importer: relCur, specifier: spec });
                    } else {
                        missing.push({
                            importer: relCur,
                            specifier: spec,
                            resolved: `node_modules/${spec}`,
                            chain: `${relCur} -> ${spec} (missing package in node_modules)`
                        });
                    }
                }
            }
        }
    }

    const passed = missing.length === 0;
    return {
        layer: 'L3',
        gateId: 'esm_import_closure',
        passed,
        actual: missing.length,
        threshold: 'missing = 0',
        culprit: {
            suiteRoot: rootAbs,
            entry: entryRel,
            scannedCount: scannedFiles.length,
            missing,
            optionalMissing,
            summary: passed
                ? `${entryRel}: ${scannedFiles.length} modules scanned, 0 missing${optionalMissing.length ? ` (${optionalMissing.length} optional bare skipped)` : ''}`
                : missing.slice(0, 5).map((m) => m.chain).join('; ')
        }
    };
}

function getFreePort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.on('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            const port = typeof addr === 'object' && addr ? addr.port : 0;
            srv.close(() => resolve(port));
        });
    });
}

function fetchHealthOnce(port, timeoutMs = 400) {
    return new Promise((resolve) => {
        const req = http.get(
            { host: '127.0.0.1', port, path: '/api/health', timeout: timeoutMs },
            (res) => {
                let raw = '';
                res.setEncoding('utf8');
                res.on('data', (chunk) => { raw += chunk; });
                res.on('end', () => {
                    let json = null;
                    try { json = JSON.parse(raw); } catch { /* ignore */ }
                    resolve({ status: res.statusCode || 0, json, raw });
                });
            }
        );
        req.on('error', (err) => resolve({ status: 0, error: err.message }));
        req.on('timeout', () => {
            req.destroy();
            resolve({ status: 0, error: 'timeout' });
        });
    });
}

export async function evaluateColdStartHealth(suiteRoot, {
    entryRel = 'desktop/server.mjs',
    timeoutMs = DEFAULT_COLD_START_TIMEOUT_MS
} = {}) {
    const rootAbs = path.resolve(suiteRoot);
    const entryAbs = path.join(rootAbs, entryRel);
    if (!fs.existsSync(entryAbs)) {
        return {
            layer: 'L3',
            gateId: 'cold_start_health',
            passed: false,
            actual: 'missing_entry',
            threshold: `HTTP 200 within ${timeoutMs}ms`,
            culprit: {
                suiteRoot: rootAbs,
                entry: entryAbs,
                summary: `${entryAbs} does not exist`
            }
        };
    }

    const port = await getFreePort();
    const nonce = `gate-${crypto.randomBytes(6).toString('hex')}`;
    const tmpStateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-gate-l3-state-'));
    fs.chmodSync(tmpStateDir, 0o700);

    // Protect live /tmp/facecam/studio-url.txt so isolated probe never alters running Studio URL hint
    const studioUrlHintPath = '/tmp/facecam/studio-url.txt';
    const hadStudioUrlHint = fs.existsSync(studioUrlHintPath);
    const prevStudioUrlHint = hadStudioUrlHint ? fs.readFileSync(studioUrlHintPath) : null;

    let stderrBuf = '';
    let stdoutBuf = '';
    let exited = false;
    let exitCode = null;
    let exitSignal = null;

    const t0 = Date.now();
    const child = spawn(process.execPath, [entryAbs], {
        cwd: rootAbs,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
            ...process.env,
            CAMOUFOX_UI_HOST: '127.0.0.1',
            CAMOUFOX_UI_PORT: String(port),
            CAMOUFOX_UI_HEALTH_NONCE: nonce,
            GMAIL_CREATOR_STATE_DIR: tmpStateDir,
            CAMOUFOX_DISABLE_AUTO_FONTS: '1',
            CAMOUFOX_SKIP_XFRPC_LINK: '1'
        }
    });

    child.stdout.on('data', (d) => {
        if (stdoutBuf.length < 8192) stdoutBuf += d.toString('utf8');
    });
    child.stderr.on('data', (d) => {
        if (stderrBuf.length < 16384) stderrBuf += d.toString('utf8');
    });
    child.on('exit', (code, sig) => {
        exited = true;
        exitCode = code;
        exitSignal = sig;
    });

    let healthy = false;
    let healthBody = null;
    let lastStatus = 0;
    let bootMs = null;

    try {
        while (Date.now() - t0 < timeoutMs) {
            if (exited) break;
            const probe = await fetchHealthOnce(port, 350);
            lastStatus = probe.status;
            if (probe.status === 200 && probe.json && probe.json.ok === true && probe.json.nonce === nonce) {
                healthy = true;
                healthBody = probe.json;
                bootMs = Date.now() - t0;
                break;
            }
            await new Promise((r) => setTimeout(r, 100));
        }
    } finally {
        if (!exited) {
            try { child.kill('SIGTERM'); } catch { /* ignore */ }
            const waitKillStart = Date.now();
            while (!exited && Date.now() - waitKillStart < 1200) {
                await new Promise((r) => setTimeout(r, 50));
            }
            if (!exited) {
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
            }
        }
        // Restore live studio-url.txt if server.mjs touched it
        try {
            if (hadStudioUrlHint && prevStudioUrlHint !== null) {
                fs.writeFileSync(studioUrlHintPath, prevStudioUrlHint);
            } else if (!hadStudioUrlHint && fs.existsSync(studioUrlHintPath)) {
                fs.rmSync(studioUrlHintPath, { force: true });
            }
        } catch {
            // ignore
        }
        fs.rmSync(tmpStateDir, { recursive: true, force: true });
    }

    const firstStderrLine = stderrBuf
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 6)
        .join(' | ');

    return {
        layer: 'L3',
        gateId: 'cold_start_health',
        passed: healthy,
        actual: healthy ? `HTTP 200 in ${bootMs}ms` : (exited ? `exited(${exitCode ?? exitSignal})` : `timeout(${timeoutMs}ms, status=${lastStatus})`),
        threshold: `HTTP 200 within ${timeoutMs}ms`,
        culprit: {
            suiteRoot: rootAbs,
            entry: entryRel,
            port,
            bootMs,
            exitCode,
            exitSignal,
            health: healthBody ? { ok: healthBody.ok, pid: healthBody.pid, version: healthBody.version, port: healthBody.port } : null,
            stderrHead: firstStderrLine || null,
            summary: healthy
                ? `${entryRel} booted on 127.0.0.1:${port} in ${bootMs}ms (pid=${healthBody?.pid})`
                : `${entryRel} failed cold start: ${exited ? `exit=${exitCode ?? exitSignal}` : `timeout ${timeoutMs}ms`}${firstStderrLine ? ` — ${firstStderrLine}` : ''}`
        }
    };
}

export async function runL3Gate({
    suiteDir = DEFAULT_APP_SUITE_ROOT,
    timeoutMs = DEFAULT_COLD_START_TIMEOUT_MS,
    skipColdStart = false,
    checkBarePackages = true
} = {}) {
    const closureGate = evaluateEsmImportClosure(suiteDir, { checkBarePackages });
    const gates = [closureGate];
    if (!skipColdStart) {
        const healthGate = await evaluateColdStartHealth(suiteDir, { timeoutMs });
        gates.push(healthGate);
    }
    return {
        layer: 'L3',
        passed: gates.every((g) => g.passed),
        suiteDir: path.resolve(suiteDir),
        gates
    };
}

export async function runL4Gate({
    product,
    manifestPath = null,
    frontendDir = null,
    artifactPath = null,
    probe = false,
    repoRoot = REPO_ROOT,
    timeoutMs = DEFAULT_COLD_START_TIMEOUT_MS * 2
} = {}) {
    return runProductSecurityGate({
        product,
        manifestPath,
        frontendDir,
        artifactPath,
        probe,
        repoRoot,
        timeoutMs
    });
}

// ---------------------------------------------------------------------------
// Self-Test: 5 mandatory bad-sample mutations (MUST ALL FAIL & hit exact gateId)
// ---------------------------------------------------------------------------

function generateSyntheticBadPacks(tmpRoot, pythonBin) {
    const py = resolvePythonBin(pythonBin);
    const pyScript = `
import json, os, sys
from pathlib import Path
import numpy as np
try:
    import cv2
except ImportError:
    cv2 = None

root = Path(sys.argv[1])
ACTIONS = ["blink", "down", "left", "mouth", "nod", "right", "turn", "up"]

def save_img(path: Path, bgr: np.ndarray):
    path.parent.mkdir(parents=True, exist_ok=True)
    if cv2 is not None:
        # Use PNG for exact gray-level fidelity on synthetic flicker (pack_ops accepts .png/.jpg)
        cv2.imwrite(str(path), bgr)
    else:
        from PIL import Image
        Image.fromarray(bgr[:, :, ::-1]).save(str(path), format="PNG")

def make_base_frame(h=360, w=640):
    img = np.full((h, w, 3), 120, dtype=np.uint8)
    # Crisp textured central face ROI so face_grad_p95 >= 200 and HOG embedding is high-signal
    y0, y1 = int(h * 0.22), int(h * 0.78)
    x0, x1 = int(w * 0.32), int(w * 0.68)
    yy, xx = np.indices((y1 - y0, x1 - x0))
    pat = (((yy // 4) + (xx // 4)) % 2) * 180 + 35
    img[y0:y1, x0:x1, 0] = pat.astype(np.uint8)
    img[y0:y1, x0:x1, 1] = np.clip(pat + 10, 0, 255).astype(np.uint8)
    img[y0:y1, x0:x1, 2] = np.clip(pat - 10, 0, 255).astype(np.uint8)
    return img

base = make_base_frame(360, 640)

# Bad Sample 1: Outer background flicker of 14 gray levels (within 11-16) on a small 30px patch
# Outer bg on 640x360 = 72*640 + 288*192 = 101,376 px -> 30 * 14 / 101376 = 0.00414 (bg_mae ~= 0.004!)
p1 = root / "bad_bg_flicker"
(p1 / "idle").mkdir(parents=True, exist_ok=True)
for i in range(16):
    save_img(p1 / "idle" / f"frame_{i:04d}.png", base)
for act in ACTIONS:
    for i in range(75):
        fr = base.copy()
        if act == "blink" and i == 1:
            # 6x5 = 30 pixels inside top outer background (y: 10..16, x: 10..15) shifted by +14 gray levels
            fr[10:16, 10:15, :] = np.clip(fr[10:16, 10:15, :].astype(np.int32) + 14, 0, 255).astype(np.uint8)
        save_img(p1 / act / f"frame_{i:04d}.png", fr)
(p1 / "manifest.json").write_text(json.dumps({
    "size": "640x360",
    "fps": 30,
    "sourceDurationSec": 2.5,
    "packSource": "diffusion",
    "frames": {"idle": 16, **{a: 75 for a in ACTIONS}},
}), encoding="utf-8")

# Bad Sample 2: 32 frames pretending to cover 2.517s at 30fps -> speed_ratio = 2.36x
p2 = root / "bad_speed_ratio"
for i in range(16):
    save_img(p2 / "idle" / f"frame_{i:04d}.png", base)
for act in ACTIONS:
    for i in range(32):
        save_img(p2 / act / f"frame_{i:04d}.png", base)
(p2 / "manifest.json").write_text(json.dumps({
    "size": "640x360",
    "fps": 30,
    "sourceDurationSec": 2.5173,
    "packSource": "diffusion",
    "frames": {"idle": 16, **{a: 32 for a in ACTIONS}},
}), encoding="utf-8")

print(json.dumps({"p1": str(p1), "p2": str(p2)}))
`;
    const res = spawnSync(py, ['-c', pyScript, tmpRoot], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        maxBuffer: 8 * 1024 * 1024
    });
    if (res.status !== 0) {
        throw new Error(`Failed to generate synthetic self-test packs: ${res.stderr || res.stdout}`);
    }
    return JSON.parse(res.stdout.trim().split(/\r?\n/).pop());
}

function copyTreeFiltered(srcDir, dstDir) {
    if (!fs.existsSync(srcDir)) return;
    fs.mkdirSync(dstDir, { recursive: true });
    for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
        if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === 'src-tauri' || entry.name === 'netd' || entry.name === '.DS_Store') {
            continue;
        }
        const s = path.join(srcDir, entry.name);
        const d = path.join(dstDir, entry.name);
        if (entry.isDirectory()) {
            copyTreeFiltered(s, d);
        } else if (entry.isFile() && /\.(m?js|cjs|json)$/i.test(entry.name)) {
            fs.copyFileSync(s, d);
        }
    }
}

export async function runSelfTest({
    pythonBin = null,
    heatmapDir = null,
    keepTmp = false,
    includeL4 = false
} = {}) {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-gate-selftest-'));
    const hmDir = heatmapDir ? path.resolve(heatmapDir) : path.join(tmpRoot, 'heatmaps');
    fs.mkdirSync(hmDir, { recursive: true });

    try {
        const { p1, p2 } = generateSyntheticBadPacks(tmpRoot, pythonBin);
        const cases = [];

        // Case 1: Background 11-16 gray-level flicker with bg_mae ~= 0.004
        const l1BadBg = runL1Gate({
            packDir: p1,
            heatmapDir: hmDir,
            embedder: 'hog',
            pythonBin
        });
        const bgGate = l1BadBg.gates.find((g) => g.gateId === 'bg_f2f_max');
        const bgMae = bgGate?.culprit?.bgMaeVsFirst;
        const c1Hit = Boolean(
            !l1BadBg.passed
            && bgGate
            && !bgGate.passed
            && typeof bgGate.actual === 'number'
            && bgGate.actual >= 11
            && bgGate.actual <= 16
            && typeof bgMae === 'number'
            && bgMae < 0.01
            && bgGate.culprit?.heatmapPath
            && fs.existsSync(bgGate.culprit.heatmapPath)
        );
        cases.push({
            id: 1,
            name: 'bg_flicker_14gray_low_bg_mae',
            expectedGateId: 'bg_f2f_max',
            detected: c1Hit,
            gatePassed: bgGate?.passed ?? null,
            actual: bgGate?.actual ?? null,
            extra: { bgMaeVsFirst: bgMae, heatmapPath: bgGate?.culprit?.heatmapPath || null },
            culprit: bgGate?.culprit?.summary || null,
            rawGate: bgGate || null
        });

        // Case 2: 32 frames covering 2.517s @ 30fps -> speed_ratio 2.36
        const l1BadSpeed = runL1Gate({
            packDir: p2,
            heatmapDir: hmDir,
            embedder: 'hog',
            pythonBin
        });
        const speedGate = l1BadSpeed.gates.find((g) => g.gateId === 'speed_ratio');
        const c2Hit = Boolean(
            !l1BadSpeed.passed
            && speedGate
            && !speedGate.passed
            && typeof speedGate.actual === 'number'
            && speedGate.actual >= 2.30
            && speedGate.actual <= 2.42
        );
        cases.push({
            id: 2,
            name: 'speed_ratio_32f_2p5s_2p36x',
            expectedGateId: 'speed_ratio',
            detected: c2Hit,
            gatePassed: speedGate?.passed ?? null,
            actual: speedGate?.actual ?? null,
            extra: { frameCount: speedGate?.culprit?.frameCount, sourceDurationSec: speedGate?.culprit?.sourceDurationSec },
            culprit: speedGate?.culprit?.summary || null,
            rawGate: speedGate || null
        });

        // Case 3: Delete an indirectly/dynamically imported module from server.mjs (`src/utils/tar-zst.mjs`)
        const badSuiteDir = path.join(tmpRoot, 'bad_suite');
        copyTreeFiltered(path.join(REPO_ROOT, 'fingerprint', 'desktop'), path.join(badSuiteDir, 'desktop'));
        copyTreeFiltered(path.join(REPO_ROOT, 'fingerprint', 'shared'), path.join(badSuiteDir, 'shared'));
        copyTreeFiltered(path.join(REPO_ROOT, 'fingerprint', 'src'), path.join(badSuiteDir, 'src'));
        copyTreeFiltered(path.join(REPO_ROOT, 'fingerprint', 'scripts'), path.join(badSuiteDir, 'scripts'));
        const tarZstPath = path.join(badSuiteDir, 'src', 'utils', 'tar-zst.mjs');
        if (fs.existsSync(tarZstPath)) fs.unlinkSync(tarZstPath);

        const closureGate = evaluateEsmImportClosure(badSuiteDir, { checkBarePackages: false });
        const missingTarZst = (closureGate.culprit?.missing || []).some((m) => String(m.specifier).includes('tar-zst.mjs'));
        const c3Hit = Boolean(!closureGate.passed && closureGate.gateId === 'esm_import_closure' && closureGate.actual === 1 && missingTarZst);
        cases.push({
            id: 3,
            name: 'missing_server_import_tar_zst',
            expectedGateId: 'esm_import_closure',
            detected: c3Hit,
            gatePassed: closureGate.passed,
            actual: closureGate.actual,
            extra: { missingCount: closureGate.actual },
            culprit: closureGate.culprit?.summary || null,
            rawGate: closureGate
        });

        // Case 4: Simulate broken sync overwriting sources.json & losing profile bindings
        const beforeSources = {
            default: { type: 'pack', packSource: 'diffusion' },
            profiles: {
                'camoufox-684fc687-64b': { type: 'live', packSource: 'diffusion' },
                'profile-prod-02': { type: 'pack', packSource: 'diffusion' }
            }
        };
        const badSyncSourcesPath = path.join(tmpRoot, 'bad_sources.json');
        // Broken sync overwrites runtime file with empty repo template
        const afterBrokenSync = { default: null, profiles: {} };
        writeJsonAtomic(badSyncSourcesPath, afterBrokenSync);
        const sourcesGate = evaluateSourcesPreserved(beforeSources, afterBrokenSync, badSyncSourcesPath);
        const c4Hit = Boolean(
            !sourcesGate.passed
            && sourcesGate.gateId === 'sources_preserved'
            && sourcesGate.culprit.lost.length === 2
            && sourcesGate.culprit.diffs.length === 2
        );
        cases.push({
            id: 4,
            name: 'sync_overwrites_sources_bindings',
            expectedGateId: 'sources_preserved',
            detected: c4Hit,
            gatePassed: sourcesGate.passed,
            actual: sourcesGate.actual,
            extra: { lost: sourcesGate.culprit.lost },
            culprit: sourcesGate.culprit?.summary || null,
            rawGate: sourcesGate
        });

        // Case 5: Simulate broken startup flow wiping packSource from config.json
        const beforeCfg = { mode: 'pack', fps: 30, packSource: 'diffusion', recordingBatch: 'user-real-01' };
        const afterBrokenStartup = { mode: 'pack', fps: 30, recordingBatch: 'user-real-01' };
        const badCfgPath = path.join(tmpRoot, 'bad_config.json');
        writeJsonAtomic(badCfgPath, afterBrokenStartup);
        const packSourceGate = evaluatePackSourceSurvives(beforeCfg, afterBrokenStartup, badCfgPath);
        const c5Hit = Boolean(
            !packSourceGate.passed
            && packSourceGate.gateId === 'packsource_survives'
            && packSourceGate.culprit.diffs.some((d) => d.key === 'packSource' && d.before === 'diffusion' && d.after === null)
        );
        cases.push({
            id: 5,
            name: 'startup_wipes_packsource',
            expectedGateId: 'packsource_survives',
            detected: c5Hit,
            gatePassed: packSourceGate.passed,
            actual: packSourceGate.actual,
            extra: { diffs: packSourceGate.culprit.diffs },
            culprit: packSourceGate.culprit?.summary || null,
            rawGate: packSourceGate
        });

        if (includeL4) {
            const l4SelfTest = await runProductSecurityGateSelfTest({ repoRoot: REPO_ROOT });
            for (const c of l4SelfTest.cases || []) {
                cases.push({
                    ...c,
                    id: cases.length + 1
                });
            }
        }

        const detectedCount = cases.filter((c) => c.detected).length;
        return {
            mode: 'self-test',
            passed: detectedCount === cases.length,
            detectedCount,
            totalCount: cases.length,
            cases
        };
    } finally {
        if (!keepTmp) {
            fs.rmSync(tmpRoot, { recursive: true, force: true });
        }
    }
}

// ---------------------------------------------------------------------------
// Remote (TP5) Dispatch for L1/L2 & Self-Test (respects AGENTS.md macOS rule)
// ---------------------------------------------------------------------------

function rsyncRshQuote(arg) {
    const str = String(arg);
    if (str.length === 0) return '""';
    if (!/[\s'"\\]/.test(str)) return str;
    if (!str.includes("'")) return `'${str}'`;
    return `"${str.replace(/"/g, '\\"')}"`;
}

function runRemoteViaTp5({
    layer,
    packDir,
    recordingMetaPath,
    embedder,
    selfTest,
    product,
    artifactPath,
    frontendDir,
    probe,
    jsonOut,
    reportPath,
    heatmapDir
}) {
    const host = DEFAULT_REMOTE_HOST;
    const remoteDir = DEFAULT_REMOTE_DIR;
    const remoteCache = DEFAULT_REMOTE_CACHE_DIR;
    const sshCmd = ['ssh', ...buildSshBaseArgs({ host, repoRoot: REPO_ROOT })].map(rsyncRshQuote).join(' ');

    // Stage local-only pack directory to TP5 shared cache tmp if needed
    let remotePackDir = packDir;
    let remoteRecMeta = recordingMetaPath;
    if (!selfTest && packDir && (layer === 'l1' || layer === 'all') && fs.existsSync(packDir)) {
        const hash = crypto.createHash('sha256').update(path.resolve(packDir)).digest('hex').slice(0, 12);
        const stageBase = `${remoteCache}/tmp/gate-pack-${hash}`;
        const src = packDir.endsWith(path.sep) ? packDir : `${packDir}${path.sep}`;
        execFileSync('ssh', [...buildSshBaseArgs(), host, `mkdir -p ${shellQuote(stageBase)}`], { stdio: 'inherit' });
        execFileSync('rsync', ['-az', '--no-o', '--no-g', '--delete', '-e', sshCmd, src, `${host}:${stageBase}/`], { stdio: 'inherit' });
        remotePackDir = stageBase;

        // Also sync matching recording meta.json if present locally
        let localMeta = recordingMetaPath;
        if (!localMeta) {
            try {
                const m = JSON.parse(fs.readFileSync(path.join(packDir, 'manifest.json'), 'utf8'));
                if (m?.recordingBatch) {
                    const cand = path.join(os.homedir(), 'faceswap', 'recordings', m.recordingBatch, 'meta.json');
                    if (fs.existsSync(cand)) localMeta = cand;
                }
            } catch {
                // ignore
            }
        }
        if (localMeta && fs.existsSync(localMeta)) {
            const remoteMetaTarget = `${stageBase}/recording_meta.json`;
            execFileSync('rsync', ['-az', '--no-o', '--no-g', '-e', sshCmd, localMeta, `${host}:${remoteMetaTarget}`], { stdio: 'inherit' });
            remoteRecMeta = remoteMetaTarget;
        }
    }

    const runId = `${process.pid}-${Date.now()}`;
    const remoteReportPath = `${remoteCache}/tmp/gate-report-${runId}.json`;
    const remoteHeatmapDir = `${remoteCache}/tmp/gate-heatmaps-${runId}`;

    const remoteArgs = [
        'node',
        'ops/scripts/artifact-quality-gate.mjs',
        '--report', remoteReportPath,
        '--heatmap-dir', remoteHeatmapDir
    ];
    if (selfTest) {
        remoteArgs.push('--self-test');
        if (layer && layer !== 'all') remoteArgs.push('--layer', layer);
    } else {
        remoteArgs.push('--layer', layer);
        if (remotePackDir) remoteArgs.push('--pack', remotePackDir);
        if (remoteRecMeta) remoteArgs.push('--recording-meta', remoteRecMeta);
        if (embedder) remoteArgs.push('--embedder', embedder);
        if (product) remoteArgs.push('--product', product);
        if (artifactPath) remoteArgs.push('--artifact', artifactPath);
        if (frontendDir) remoteArgs.push('--frontend-dir', frontendDir);
        if (probe) remoteArgs.push('--probe');
    }
    if (jsonOut) remoteArgs.push('--json');

    const res = spawnSync(
        process.execPath,
        [path.join(REPO_ROOT, 'ops', 'scripts', 'remote-ops.mjs'), 'exec', '--ensure-deps', 'root', '--', ...remoteArgs],
        {
            cwd: REPO_ROOT,
            encoding: 'utf8',
            maxBuffer: 32 * 1024 * 1024,
            stdio: ['inherit', 'pipe', 'pipe']
        }
    );

    // Pull back remote report & any heatmaps if created
    let pulledReport = null;
    try {
        fs.mkdirSync(path.dirname(reportPath), { recursive: true });
        execFileSync('rsync', ['-az', '--no-o', '--no-g', '-e', sshCmd, `${host}:${remoteReportPath}`, reportPath], { stdio: 'ignore' });
        pulledReport = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    } catch {
        // ignore if report wasn't produced
    }
    try {
        fs.mkdirSync(heatmapDir, { recursive: true });
        execFileSync('rsync', ['-az', '--no-o', '--no-g', '-e', sshCmd, `${host}:${remoteHeatmapDir}/`, `${heatmapDir}${path.sep}`], { stdio: 'ignore' });
        // Rewrite remote heatmapPath references in pulled report to local pulled paths
        const rewriteHeatmapPaths = (gatesArr) => {
            if (!Array.isArray(gatesArr)) return;
            for (const g of gatesArr) {
                if (g?.culprit?.heatmapPath && String(g.culprit.heatmapPath).startsWith(remoteHeatmapDir)) {
                    const localHm = path.join(heatmapDir, path.basename(g.culprit.heatmapPath));
                    if (fs.existsSync(localHm)) {
                        g.culprit.heatmapPath = localHm;
                    }
                }
            }
        };
        if (pulledReport) {
            rewriteHeatmapPaths(pulledReport.gates);
            if (pulledReport.layers && typeof pulledReport.layers === 'object') {
                for (const layerObj of Object.values(pulledReport.layers)) {
                    rewriteHeatmapPaths(layerObj?.gates);
                }
            }
            writeJsonAtomic(reportPath, pulledReport);
        }
    } catch {
        // no heatmaps generated
    }

    return {
        status: res.status ?? 1,
        stdout: res.stdout || '',
        stderr: res.stderr || '',
        report: pulledReport
    };
}

// ---------------------------------------------------------------------------
// Formatting & CLI
// ---------------------------------------------------------------------------

function formatCell(val, width) {
    const s = String(val ?? '');
    return s.length >= width ? s : s + ' '.repeat(width - s.length);
}

export function formatGateTable(report) {
    const lines = [];
    lines.push('=== Artifact Quality Gate Report ===');
    lines.push(`Timestamp : ${report.generatedAt}`);
    lines.push(`Overall   : ${report.passed ? 'PASS' : 'FAIL'} (${report.passedCount}/${report.totalCount} gates passed)`);
    if (report.packDir) lines.push(`Pack      : ${report.packDir}`);
    if (report.suiteDir) lines.push(`Suite     : ${report.suiteDir}`);
    if (report.embedderBackend) lines.push(`Embedder  : ${report.embedderBackend}`);
    lines.push('');

    const header = [
        formatCell('LAYER', 6),
        formatCell('GATE_ID', 22),
        formatCell('STATUS', 7),
        formatCell('ACTUAL', 22),
        formatCell('THRESHOLD', 18),
        'CULPRIT'
    ].join(' | ');
    lines.push(header);
    lines.push('-'.repeat(Math.min(130, header.length + 32)));

    for (const g of report.gates || []) {
        const actualStr = typeof g.actual === 'object' && g.actual !== null ? JSON.stringify(g.actual) : String(g.actual ?? 'null');
        const culpritStr = g.culprit?.summary || JSON.stringify(g.culprit || '');
        lines.push([
            formatCell(g.layer, 6),
            formatCell(g.gateId, 22),
            formatCell(g.passed ? 'PASS' : 'FAIL', 7),
            formatCell(actualStr, 22),
            formatCell(g.threshold, 18),
            culpritStr
        ].join(' | '));
        if (!g.passed && g.culprit?.heatmapPath) {
            lines.push(`       -> heatmap: ${g.culprit.heatmapPath}`);
        }
    }
    return lines.join('\n');
}

export function formatSelfTestTable(result) {
    const lines = [];
    lines.push(`=== Artifact Quality Gate Self-Test (${result.totalCount} Bad-Sample Mutations) ===`);
    lines.push(`Result: ${result.passed ? 'PASS' : 'FAIL'} (${result.detectedCount}/${result.totalCount} bad samples caught with exact gateId)`);
    lines.push('');
    const header = [
        formatCell('#', 2),
        formatCell('BAD_SAMPLE', 33),
        formatCell('EXPECTED_GATE', 20),
        formatCell('GATE_OUT', 8),
        formatCell('CAUGHT', 6),
        'ACTUAL / CULPRIT'
    ].join(' | ');
    lines.push(header);
    lines.push('-'.repeat(120));
    for (const c of result.cases) {
        const act = typeof c.actual === 'object' && c.actual !== null ? JSON.stringify(c.actual) : String(c.actual);
        const detail = `${act}${c.extra?.bgMaeVsFirst !== undefined ? ` (bg_mae=${c.extra.bgMaeVsFirst})` : ''} | ${c.culprit || ''}`;
        lines.push([
            formatCell(c.id, 2),
            formatCell(c.name, 33),
            formatCell(c.expectedGateId, 20),
            formatCell(c.gatePassed === false ? 'FAIL' : 'PASS', 8),
            formatCell(c.detected ? 'YES' : 'NO', 6),
            detail
        ].join(' | '));
    }
    return lines.join('\n');
}

export function parseCliArgs(argv) {
    const opts = {
        layer: 'all',
        packDir: null,
        suiteDir: DEFAULT_APP_SUITE_ROOT,
        reportPath: DEFAULT_REPORT_PATH,
        heatmapDir: null,
        recordingMetaPath: null,
        modelsDir: null,
        embedder: 'auto',
        pythonBin: null,
        timeoutMs: DEFAULT_COLD_START_TIMEOUT_MS,
        product: null,
        artifactPath: null,
        frontendDir: null,
        probe: false,
        local: false,
        json: false,
        selfTest: false,
        alwaysHeatmap: false,
        help: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--layer' && argv[i + 1]) opts.layer = argv[++i].toLowerCase();
        else if (a.startsWith('--layer=')) opts.layer = a.slice('--layer='.length).toLowerCase();
        else if (a === '--pack' && argv[i + 1]) opts.packDir = argv[++i];
        else if (a.startsWith('--pack=')) opts.packDir = a.slice('--pack='.length);
        else if (a === '--suite' && argv[i + 1]) opts.suiteDir = argv[++i];
        else if (a.startsWith('--suite=')) opts.suiteDir = a.slice('--suite='.length);
        else if (a === '--report' && argv[i + 1]) opts.reportPath = argv[++i];
        else if (a.startsWith('--report=')) opts.reportPath = a.slice('--report='.length);
        else if (a === '--heatmap-dir' && argv[i + 1]) opts.heatmapDir = argv[++i];
        else if (a.startsWith('--heatmap-dir=')) opts.heatmapDir = a.slice('--heatmap-dir='.length);
        else if (a === '--recording-meta' && argv[i + 1]) opts.recordingMetaPath = argv[++i];
        else if (a.startsWith('--recording-meta=')) opts.recordingMetaPath = a.slice('--recording-meta='.length);
        else if (a === '--models-dir' && argv[i + 1]) opts.modelsDir = argv[++i];
        else if (a.startsWith('--models-dir=')) opts.modelsDir = a.slice('--models-dir='.length);
        else if (a === '--embedder' && argv[i + 1]) opts.embedder = argv[++i];
        else if (a.startsWith('--embedder=')) opts.embedder = a.slice('--embedder='.length);
        else if (a === '--python' && argv[i + 1]) opts.pythonBin = argv[++i];
        else if (a.startsWith('--python=')) opts.pythonBin = a.slice('--python='.length);
        else if (a === '--product' && argv[i + 1]) opts.product = argv[++i];
        else if (a.startsWith('--product=')) opts.product = a.slice('--product='.length);
        else if (a === '--artifact' && argv[i + 1]) opts.artifactPath = argv[++i];
        else if (a.startsWith('--artifact=')) opts.artifactPath = a.slice('--artifact='.length);
        else if (a === '--frontend-dir' && argv[i + 1]) opts.frontendDir = argv[++i];
        else if (a.startsWith('--frontend-dir=')) opts.frontendDir = a.slice('--frontend-dir='.length);
        else if (a === '--probe') opts.probe = true;
        else if (a === '--cold-start-timeout-ms' && argv[i + 1]) opts.timeoutMs = Number(argv[++i]) || DEFAULT_COLD_START_TIMEOUT_MS;
        else if (a === '--local') opts.local = true;
        else if (a === '--json') opts.json = true;
        else if (a === '--self-test') opts.selfTest = true;
        else if (a === '--always-heatmap') opts.alwaysHeatmap = true;
        else if (a === '--help' || a === '-h') opts.help = true;
    }
    if (!opts.heatmapDir) {
        opts.heatmapDir = path.join(path.dirname(path.resolve(opts.reportPath)), 'gate-heatmaps');
    }
    return opts;
}

async function main() {
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.help) {
        console.log(`Usage: node ops/scripts/artifact-quality-gate.mjs [options]
Options:
  --layer l1|l2|l3|l4|all     Layer(s) to run (default: all)
  --product <id>              Product ID for L4 security gate (e.g. promo-cloud, cloud-baas)
  --artifact <path>           Tarball or directory for L4 G3/G4 audit
  --frontend-dir <dir>        Frontend dist directory for L4 G2 byte scan
  --probe                     Enable L4 G4 isolated cold-start & disabled-route probe
  --pack <dir>                Disk pack directory for L1 (auto-discovers latest /tmp/facecam/*/packs/diffusion)
  --suite <dir>               Synced studio suite directory for L3 (default: ${DEFAULT_APP_SUITE_ROOT})
  --report <file>             Path to write gate-report.json (default: ${DEFAULT_REPORT_PATH})
  --heatmap-dir <dir>         Directory for L1 failure diff heatmap PNGs
  --recording-meta <file>     Optional recording meta.json for source durationSec
  --embedder auto|arcface|hog Identity embedder backend for adj_cos_min (default: auto)
  --local                     Force local execution on macOS (skip TP5 remote dispatch)
  --self-test                 Run L1-L3 (5) + L4 (4) bad-sample negative mutation self-tests
  --json                      Output pure JSON report to stdout
`);
        process.exit(0);
    }

    const validLayers = new Set(['l1', 'l2', 'l3', 'l4', 'all']);
    if (!opts.selfTest && !validLayers.has(opts.layer)) {
        console.error(`[gate] Invalid --layer "${opts.layer}". Expected one of: l1, l2, l3, l4, all`);
        process.exit(1);
    }

    const runDirectly = opts.local || shouldExecuteDirectly();

    // Mode A: Self-Test (L1-L3 + L4 negative mutations)
    if (opts.selfTest) {
        if (!runDirectly) {
            const remote = runRemoteViaTp5({
                layer: opts.layer,
                selfTest: true,
                jsonOut: opts.json,
                reportPath: path.resolve(opts.reportPath),
                heatmapDir: path.resolve(opts.heatmapDir)
            });
            if (remote.stdout) process.stdout.write(remote.stdout);
            if (remote.stderr) process.stderr.write(remote.stderr);
            process.exit(remote.status);
        }
        const st = opts.layer === 'l4'
            ? await runProductSecurityGateSelfTest({ repoRoot: REPO_ROOT })
            : await runSelfTest({
                pythonBin: opts.pythonBin,
                heatmapDir: opts.heatmapDir,
                includeL4: true
            });
        writeJsonAtomic(path.resolve(opts.reportPath), st);
        if (opts.json) {
            console.log(JSON.stringify(st, null, 2));
        } else {
            console.log(formatSelfTestTable(st));
            console.log(`\nReport written to: ${path.resolve(opts.reportPath)}`);
        }
        process.exit(st.passed ? 0 : 1);
    }

    // Mode B: Artifact Quality Gate (L1 / L2 / L3 / L4 / all)
    const packDir = opts.packDir ? path.resolve(opts.packDir) : discoverDefaultPackDir();
    const layers = {};
    const allGates = [];
    let embedderBackend = null;

    const effectiveLayer = (opts.product && opts.layer === 'all' && !opts.packDir) ? 'l4' : opts.layer;
    const needL1 = effectiveLayer === 'l1' || effectiveLayer === 'all';
    const needL2 = effectiveLayer === 'l2' || effectiveLayer === 'all';
    const needL3 = effectiveLayer === 'l3' || effectiveLayer === 'all';
    const needL4 = effectiveLayer === 'l4' || Boolean(opts.product);

    if ((needL1 || needL2) && !runDirectly) {
        // Dispatch L1/L2 to TP5 via remote-ops.mjs per AGENTS.md
        const remoteLayer = needL1 && needL2 ? 'all' : (needL1 ? 'l1' : 'l2');
        if (remoteLayer === 'all') {
            // Run L1 then L2 on TP5 separately? Better: run each requested remote layer cleanly
            const rL1 = runRemoteViaTp5({
                layer: 'l1',
                packDir,
                recordingMetaPath: opts.recordingMetaPath,
                embedder: opts.embedder,
                selfTest: false,
                jsonOut: true,
                reportPath: path.resolve(opts.reportPath) + '.l1.json',
                heatmapDir: path.resolve(opts.heatmapDir)
            });
            if (rL1.report?.layers?.L1) {
                layers.L1 = rL1.report.layers.L1;
                embedderBackend = rL1.report.embedderBackend || layers.L1.embedderBackend || null;
                allGates.push(...(layers.L1.gates || []));
            } else {
                throw new Error(`Remote L1 gate failed without JSON report (status=${rL1.status}): ${rL1.stderr || rL1.stdout}`);
            }
            const rL2 = runRemoteViaTp5({
                layer: 'l2',
                selfTest: false,
                jsonOut: true,
                reportPath: path.resolve(opts.reportPath) + '.l2.json',
                heatmapDir: path.resolve(opts.heatmapDir)
            });
            if (rL2.report?.layers?.L2) {
                layers.L2 = rL2.report.layers.L2;
                allGates.push(...(layers.L2.gates || []));
            } else {
                throw new Error(`Remote L2 gate failed without JSON report (status=${rL2.status}): ${rL2.stderr || rL2.stdout}`);
            }
            try { fs.rmSync(path.resolve(opts.reportPath) + '.l1.json', { force: true }); } catch {}
            try { fs.rmSync(path.resolve(opts.reportPath) + '.l2.json', { force: true }); } catch {}
        } else {
            const r = runRemoteViaTp5({
                layer: remoteLayer,
                packDir,
                recordingMetaPath: opts.recordingMetaPath,
                embedder: opts.embedder,
                selfTest: false,
                jsonOut: true,
                reportPath: path.resolve(opts.reportPath),
                heatmapDir: path.resolve(opts.heatmapDir)
            });
            const key = remoteLayer.toUpperCase();
            if (r.report?.layers?.[key]) {
                layers[key] = r.report.layers[key];
                embedderBackend = r.report.embedderBackend || layers[key].embedderBackend || null;
                allGates.push(...(layers[key].gates || []));
            } else {
                throw new Error(`Remote ${key} gate failed without JSON report (status=${r.status}): ${r.stderr || r.stdout}`);
            }
        }
    } else {
        if (needL1) {
            const l1 = runL1Gate({
                packDir,
                heatmapDir: opts.heatmapDir,
                recordingMetaPath: opts.recordingMetaPath,
                modelsDir: opts.modelsDir,
                embedder: opts.embedder,
                pythonBin: opts.pythonBin,
                alwaysHeatmap: opts.alwaysHeatmap
            });
            layers.L1 = l1;
            embedderBackend = l1.embedderBackend || null;
            allGates.push(...(l1.gates || []));
        }
        if (needL2) {
            const l2 = runL2Gate({ suiteDir: opts.suiteDir });
            layers.L2 = l2;
            allGates.push(...(l2.gates || []));
        }
    }

    if (needL3) {
        // L3 always runs against the target synced suite locally
        const l3 = await runL3Gate({
            suiteDir: opts.suiteDir,
            timeoutMs: opts.timeoutMs
        });
        layers.L3 = l3;
        allGates.push(...(l3.gates || []));
    }

    if (needL4) {
        if (!opts.product) {
            throw new Error('[gate] Layer L4 requires --product <id>');
        }
        if (!runDirectly) {
            const rL4 = runRemoteViaTp5({
                layer: 'l4',
                product: opts.product,
                artifactPath: opts.artifactPath,
                frontendDir: opts.frontendDir,
                probe: opts.probe,
                selfTest: false,
                jsonOut: true,
                reportPath: path.resolve(opts.reportPath) + '.l4.json',
                heatmapDir: path.resolve(opts.heatmapDir)
            });
            if (rL4.report?.layers?.L4) {
                layers.L4 = rL4.report.layers.L4;
                allGates.push(...(layers.L4.gates || []));
            } else {
                throw new Error(`Remote L4 gate failed without JSON report (status=${rL4.status}): ${rL4.stderr || rL4.stdout}`);
            }
            try { fs.rmSync(path.resolve(opts.reportPath) + '.l4.json', { force: true }); } catch {}
        } else {
            const l4 = await runL4Gate({
                product: opts.product,
                frontendDir: opts.frontendDir,
                artifactPath: opts.artifactPath,
                probe: opts.probe,
                timeoutMs: opts.timeoutMs * 2
            });
            layers.L4 = l4;
            allGates.push(...(l4.gates || []));
        }
    }

    const passedCount = allGates.filter((g) => g.passed).length;
    const report = {
        generatedAt: new Date().toISOString(),
        requestedLayer: opts.layer,
        executionMode: runDirectly ? 'direct' : 'tp5+local-l3',
        packDir: needL1 ? packDir : null,
        suiteDir: needL3 ? path.resolve(opts.suiteDir) : null,
        embedderBackend,
        passed: allGates.length > 0 && passedCount === allGates.length,
        passedCount,
        failedCount: allGates.length - passedCount,
        totalCount: allGates.length,
        gates: allGates,
        layers
    };

    writeJsonAtomic(path.resolve(opts.reportPath), report);
    if (opts.json) {
        console.log(JSON.stringify(report, null, 2));
    } else {
        console.log(formatGateTable(report));
        console.log(`\nReport written to: ${path.resolve(opts.reportPath)}`);
    }
    process.exit(report.passed ? 0 : 1);
}

const isDirectEntry = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === __filename;
    }
})();

if (isDirectEntry) {
    main().catch((err) => {
        console.error(`[artifact-quality-gate] ERROR: ${err?.stack || err?.message || err}`);
        process.exit(1);
    });
}
