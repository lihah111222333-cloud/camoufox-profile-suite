#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// 主仓统一版本号管理与提交绑定工具（起始版本 1.0.01，支持 1.0.01 -> 1.0.02 -> ...）。
//
// 用法:
//   node ops/scripts/version-guard.mjs current              # 打印当前主仓版本号
//   node ops/scripts/version-guard.mjs next                 # 打印下一个递增版本号
//   node ops/scripts/version-guard.mjs set 1.0.01           # 设置并同步版本号到主仓与子仓元数据
//   node ops/scripts/version-guard.mjs bump                 # 递增版本号（1.0.01 -> 1.0.02）
//   node ops/scripts/version-guard.mjs pre-commit           # Git pre-commit 钩子：任何代码改动自动绑定主仓版本号
//   node ops/scripts/version-guard.mjs commit-msg <file>    # Git commit-msg 钩子：自动注入/校验 [vX.Y.ZZ] + scope

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
export const REPO_ROOT = (!fs.existsSync(path.join(_oneUp, 'package.json')) && fs.existsSync(path.join(_twoUp, 'package.json')))
    ? _twoUp
    : _oneUp;

export const VERSION_FILE = path.join(REPO_ROOT, 'VERSION');
export const MANIFEST_FILE = path.join(REPO_ROOT, 'repo-manifest.json');
export const VERSION_RE = /^(\d+)\.(\d+)\.(\d{2,})$/;

export function parseMainVersion(raw) {
    const text = String(raw || '').trim();
    const m = VERSION_RE.exec(text);
    if (!m) {
        throw new Error(`Invalid main repo version "${text}" (expected MAJOR.MINOR.PP, e.g. 1.0.01)`);
    }
    return {
        major: Number(m[1]),
        minor: Number(m[2]),
        patch: Number(m[3]),
        width: Math.max(2, m[3].length)
    };
}

export function formatMainVersion({ major, minor, patch, width = 2 }) {
    return `${major}.${minor}.${String(patch).padStart(width, '0')}`;
}

export function compareMainVersions(a, b) {
    const pa = parseMainVersion(a);
    const pb = parseMainVersion(b);
    if (pa.major !== pb.major) return pa.major - pb.major;
    if (pa.minor !== pb.minor) return pa.minor - pb.minor;
    return pa.patch - pb.patch;
}

export function incrementMainVersion(current) {
    const parsed = parseMainVersion(current);
    return formatMainVersion({
        major: parsed.major,
        minor: parsed.minor,
        patch: parsed.patch + 1,
        width: parsed.width
    });
}

export function readMainVersion(repoRoot = REPO_ROOT) {
    const file = path.join(repoRoot, 'VERSION');
    if (!fs.existsSync(file)) return '1.0.01';
    const raw = fs.readFileSync(file, 'utf8').trim();
    parseMainVersion(raw);
    return raw;
}

export function toSemver(mainVer) {
    const { major, minor, patch } = parseMainVersion(mainVer);
    return `${major}.${minor}.${patch}`;
}

function updateJsonVersion(filePath, key, value) {
    if (!fs.existsSync(filePath)) return false;
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed[key] === value) return false;
    parsed[key] = value;
    fs.writeFileSync(filePath, JSON.stringify(parsed, null, 2) + '\n', 'utf8');
    return true;
}

export function syncVersionFiles(nextVersion, { repoRoot = REPO_ROOT } = {}) {
    parseMainVersion(nextVersion);
    const changed = [];

    const versionPath = path.join(repoRoot, 'VERSION');
    const prevVersion = fs.existsSync(versionPath) ? fs.readFileSync(versionPath, 'utf8').trim() : null;
    if (prevVersion !== nextVersion) {
        fs.writeFileSync(versionPath, `${nextVersion}\n`, 'utf8');
        changed.push('VERSION');
    }

    const manifestPath = path.join(repoRoot, 'repo-manifest.json');
    if (updateJsonVersion(manifestPath, 'version', nextVersion)) {
        changed.push('repo-manifest.json');
    }

    // Bind main repo root package.json (keep mainVersion exact "1.0.01" and semver-compatible version)
    const rootPkgPath = path.join(repoRoot, 'package.json');
    if (fs.existsSync(rootPkgPath)) {
        const pkg = JSON.parse(fs.readFileSync(rootPkgPath, 'utf8'));
        const semver = toSemver(nextVersion);
        let dirty = false;
        if (pkg.mainVersion !== nextVersion) {
            pkg.mainVersion = nextVersion;
            dirty = true;
        }
        if (pkg.version !== semver) {
            pkg.version = semver;
            dirty = true;
        }
        if (dirty) {
            fs.writeFileSync(rootPkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8');
            changed.push('package.json');
        }
    }

    // Bind sub-repo manifests (ops, fingerprint, biz, farm)
    for (const sub of ['ops', 'fingerprint', 'biz', 'farm']) {
        const subManifest = path.join(repoRoot, sub, 'subrepo.json');
        if (fs.existsSync(subManifest)) {
            const data = JSON.parse(fs.readFileSync(subManifest, 'utf8'));
            if (data.boundMainVersion !== nextVersion) {
                data.boundMainVersion = nextVersion;
                fs.writeFileSync(subManifest, JSON.stringify(data, null, 2) + '\n', 'utf8');
                changed.push(`${sub}/subrepo.json`);
            }
        }
    }

    return changed;
}

function git(args, { repoRoot = REPO_ROOT, allowFail = false } = {}) {
    try {
        return execFileSync('git', args, {
            cwd: repoRoot,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe']
        });
    } catch (err) {
        if (allowFail) return '';
        throw err;
    }
}

export function classifyChangedScopes(files) {
    const scopes = new Set();
    for (const rawFile of files) {
        const f = String(rawFile || '').replace(/\\/g, '/').replace(/^\.\//, '');
        if (!f || f === 'VERSION' || f === 'repo-manifest.json' || f === 'package.json' ||
            f.startsWith('.githooks/') || /^(?:ops|fingerprint|biz|farm)\/subrepo\.json$/.test(f)) {
            continue;
        }
        const productMatch = /^products\/([a-z0-9][a-z0-9_-]*)\//.exec(f);
        const extMatch = /^extensions\/([a-z0-9][a-z0-9_-]*)\//.exec(f);
        if (productMatch) scopes.add(`product:${productMatch[1]}`);
        else if (extMatch) scopes.add(`ext:${extMatch[1]}`);
        else if (f.startsWith('fingerprint/') || f.startsWith('desktop/')) scopes.add('fingerprint');
        else if (f.startsWith('farm/')) scopes.add('farm');
        else if (f.startsWith('biz/')) scopes.add('biz');
        else if (f.startsWith('ops/') || f.startsWith('cloud-server/') || f.startsWith('cloudflare/')) scopes.add('ops');
        else scopes.add('main');
    }
    if (scopes.size === 0) scopes.add('main');
    return [...scopes].sort();
}

function readHeadVersion(repoRoot = REPO_ROOT) {
    const out = git(['show', 'HEAD:VERSION'], { repoRoot, allowFail: true }).trim();
    if (!out || !VERSION_RE.test(out)) return null;
    return out;
}

function getStagedFiles(repoRoot = REPO_ROOT) {
    const out = git(['diff', '--cached', '--name-only'], { repoRoot, allowFail: true }).trim();
    return out ? out.split('\n').map((s) => s.trim()).filter(Boolean) : [];
}

function runPreCommit(repoRoot = REPO_ROOT) {
    if (process.env.MAIN_VERSION_SKIP_HOOK === '1') return;

    const staged = getStagedFiles(repoRoot);
    if (staged.length === 0) return;

    // 1. Refuse nested .git directories inside sub-repos so all commits stay bound to the main repo
    for (const sub of ['ops', 'fingerprint', 'biz', 'farm']) {
        if (fs.existsSync(path.join(repoRoot, sub, '.git'))) {
            throw new Error(`Nested .git detected in ${sub}/. All sub-repos must stay bound to the main repo.`);
        }
    }

    // 2. Determine target version:
    //    - If HEAD has no VERSION yet (initial 1.0.01 binding commit), lock to current VERSION (1.0.01).
    //    - If HEAD already has VERSION and working VERSION was not manually bumped higher, auto-increment!
    const headVer = readHeadVersion(repoRoot);
    const currentVer = readMainVersion(repoRoot);
    let targetVer = currentVer;

    if (headVer && compareMainVersions(currentVer, headVer) <= 0) {
        targetVer = incrementMainVersion(headVer);
    }

    const updated = syncVersionFiles(targetVer, { repoRoot });
    const toStage = new Set(updated);
    for (const core of ['VERSION', 'repo-manifest.json', 'package.json', 'ops/subrepo.json', 'fingerprint/subrepo.json', 'biz/subrepo.json', 'farm/subrepo.json']) {
        if (fs.existsSync(path.join(repoRoot, core))) toStage.add(core);
    }
    git(['add', '--', ...toStage], { repoRoot });

    const scopes = classifyChangedScopes(staged);
    console.log(`[main-repo-guard] Bound commit to main repo v${targetVer} (scopes: ${scopes.join(',')})`);
}

function runCommitMsg(msgFile, repoRoot = REPO_ROOT) {
    if (process.env.MAIN_VERSION_SKIP_HOOK === '1') return;
    if (!msgFile || !fs.existsSync(msgFile)) {
        throw new Error('commit-msg hook requires message file path');
    }

    const ver = readMainVersion(repoRoot);
    const raw = fs.readFileSync(msgFile, 'utf8');
    const lines = raw.split('\n');
    const subject = (lines[0] || '').trim();
    if (!subject) return;

    // Skip merge/revert auto-generated subjects if already versioned
    const tagRe = /^\[v\d+\.\d+\.\d{2,}\]/;
    if (tagRe.test(subject)) {
        const expectedPrefix = `[v${ver}]`;
        if (!subject.startsWith(expectedPrefix)) {
            lines[0] = subject.replace(tagRe, expectedPrefix);
            fs.writeFileSync(msgFile, lines.join('\n'), 'utf8');
        }
        return;
    }

    const staged = getStagedFiles(repoRoot);
    const scopes = classifyChangedScopes(staged);
    const hasMainTrailer = raw.includes('Main-Version:');

    lines[0] = `[v${ver}] ${subject}`;
    let nextBody = lines.join('\n');
    if (!hasMainTrailer) {
        nextBody = `${nextBody.trimEnd()}\n\nMain-Repo: ops-master\nMain-Version: ${ver}\nSub-Scopes: ${scopes.join(',')}\n`;
    }
    fs.writeFileSync(msgFile, nextBody, 'utf8');
}

const __filename = fileURLToPath(import.meta.url);
const isMain = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === __filename;
    }
})();
if (isMain) {
    const cmd = process.argv[2] || 'current';
    try {
        switch (cmd) {
            case 'current':
                console.log(readMainVersion());
                break;
            case 'next':
                console.log(incrementMainVersion(readMainVersion()));
                break;
            case 'set': {
                const target = process.argv[3];
                if (!target) throw new Error('Usage: version-guard.mjs set <MAJOR.MINOR.PP>');
                const changed = syncVersionFiles(target);
                console.log(`[version-guard] Set main version to ${target} (updated: ${changed.join(', ') || 'none'})`);
                break;
            }
            case 'bump': {
                const next = incrementMainVersion(readMainVersion());
                const changed = syncVersionFiles(next);
                console.log(`[version-guard] Bumped main version to ${next} (updated: ${changed.join(', ') || 'none'})`);
                break;
            }
            case 'pre-commit':
                runPreCommit();
                break;
            case 'commit-msg':
                runCommitMsg(process.argv[3]);
                break;
            default:
                throw new Error(`Unknown command: ${cmd}`);
        }
    } catch (err) {
        console.error(`[version-guard] ${err?.message || err}`);
        process.exit(1);
    }
}
