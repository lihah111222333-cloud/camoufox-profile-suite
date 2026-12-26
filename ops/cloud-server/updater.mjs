import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_APP_ROOT = path.resolve(__dirname, '..');

export const DEFAULT_MAX_ARCHIVE_BYTES = 150 * 1024 * 1024;
export const DEFAULT_MAX_CLIENT_ASSET_BYTES = Math.floor(2.5 * 1024 * 1024 * 1024);
export const DEFAULT_MAX_BACKUPS = 5;
export const DEFAULT_RESTART_DELAY_MS = 400;

export const ALLOWED_PREFIXES = [
    'cloud-server/',
    'desktop/',
    'src/',
    'shared/',
    'scripts/',
    'extensions/'
];

export const ALLOWED_EXACT_FILES = new Set([
    'package.json',
    'package-lock.json',
    '.release-meta.json'
]);

const RELEASE_META_REL_PATHS = Object.freeze(['.release-meta.json', 'shared/.release-meta.json']);
const RELEASE_META_REL_SET = new Set(RELEASE_META_REL_PATHS);

export const DEFAULT_UPDATER_PRODUCT_ID = 'platform-studio';

const UPDATER_PRODUCT_ALIASES = Object.freeze({
    admin: 'platform-studio',
    studio: 'platform-studio',
    unified: 'platform-studio',
    client: 'operator-client'
});

const PRODUCT_TO_LEGACY_EDITION = Object.freeze({
    'platform-studio': 'admin',
    'operator-client': 'client'
});

export function normalizeReleaseProductId(raw) {
    const clean = String(raw || '').trim().toLowerCase();
    if (!clean) return '';
    return UPDATER_PRODUCT_ALIASES[clean] || clean;
}

const FORBIDDEN_PREFIXES = [
    'cloud-server/data/'
];

const FORBIDDEN_EXACT_PATHS = new Set([
    'cloud-server/data',
    '.env',
    '.git'
]);

const DESKTOP_SYNTAX_CHECK_FILES = [
    'desktop/server.mjs',
    'desktop/netd-bridge.mjs',
    'desktop/proxy-relay.mjs',
    'desktop/browser-branding.mjs'
];

const SAFE_BACKUP_NAME_RE = /^backup-[A-Za-z0-9._-]+\.tar\.gz$/;
const SAFE_ASSET_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;

function createHttpError(message, status = 400, code = 'UPDATER_ERROR', extra = {}) {
    return Object.assign(new Error(message), { status, code, ...extra });
}

function sha256Hex(buffer) {
    return crypto.createHash('sha256').update(buffer).digest('hex');
}

function formatTimestamp(date = new Date()) {
    return date.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function sanitizeVersionTag(version) {
    const clean = String(version || '0.0.0').trim().replace(/[^A-Za-z0-9._-]+/g, '_');
    return clean || '0.0.0';
}

function normalizeTarEntryPath(rawPath) {
    if (typeof rawPath !== 'string') return { raw: '', normalized: '', isDir: false };
    const trimmed = rawPath.replace(/\r$/, '');
    const isDir = trimmed.endsWith('/');
    let p = trimmed;
    while (p.startsWith('./')) {
        p = p.slice(2);
    }
    const normalized = p.replace(/\/+$/, '');
    return { raw: trimmed, normalized, isDir };
}

function isProtectedPath(relPath) {
    const clean = String(relPath || '').replace(/^\/+/, '').replace(/\/+$/, '');
    if (!clean) return false;
    if (FORBIDDEN_EXACT_PATHS.has(clean)) return true;
    const lower = clean.toLowerCase();
    const base = path.posix.basename(lower);
    if (base === '.env' || base.startsWith('.env.')) {
        if (base !== '.env.example') return true;
    }
    if (clean === '.git' || clean.startsWith('.git/')) return true;
    for (const prefix of FORBIDDEN_PREFIXES) {
        if (clean === prefix.slice(0, -1) || clean.startsWith(prefix)) {
            return true;
        }
    }
    return false;
}

export function isAllowedRelativePath(relPath, { isDir = false } = {}) {
    const clean = String(relPath || '').replace(/\/+$/, '');
    if (!clean || clean === '.') return isDir;
    if (isProtectedPath(clean)) return false;
    if (ALLOWED_EXACT_FILES.has(clean)) return !isDir;
    for (const prefix of ALLOWED_PREFIXES) {
        const dirName = prefix.slice(0, -1);
        if (clean === dirName) return isDir;
        if (clean.startsWith(prefix)) return true;
    }
    return false;
}

function validateRawEntryPath(rawEntry, { isDir = false } = {}) {
    if (!rawEntry || typeof rawEntry !== 'string') {
        throw createHttpError('归档包含空路径条目', 400, 'INVALID_ARCHIVE_ENTRY');
    }
    if (rawEntry.includes('\0') || rawEntry.includes('\\')) {
        throw createHttpError(`归档包含非法路径字符: ${rawEntry}`, 400, 'INVALID_ARCHIVE_PATH');
    }
    if (rawEntry.startsWith('/') || /^[A-Za-z]:/.test(rawEntry)) {
        throw createHttpError(`拒绝绝对路径条目: ${rawEntry}`, 400, 'ABSOLUTE_PATH_FORBIDDEN');
    }
    const segments = rawEntry.split('/');
    if (segments.some((seg) => seg === '..')) {
        throw createHttpError(`拒绝路径穿越条目: ${rawEntry}`, 400, 'PATH_TRAVERSAL_FORBIDDEN');
    }

    const { normalized, isDir: slashDir } = normalizeTarEntryPath(rawEntry);
    const entryIsDir = isDir || slashDir;
    if (!normalized || normalized === '.') {
        return { normalized: '', isDir: true };
    }

    if (isProtectedPath(normalized)) {
        throw createHttpError(`禁止覆盖受保护路径: ${normalized}`, 400, 'PROTECTED_PATH_FORBIDDEN');
    }
    if (!isAllowedRelativePath(normalized, { isDir: entryIsDir })) {
        throw createHttpError(`路径不在更新白名单中: ${normalized}`, 400, 'PATH_NOT_ALLOWLISTED');
    }
    return { normalized, isDir: entryIsDir };
}

function parseTarVerboseLineType(line) {
    if (!line) return null;
    const ch = line[0];
    if (ch === '-' || ch === 'd' || ch === 'l' || ch === 'h' || ch === 'c' || ch === 'b' || ch === 'p' || ch === 's' || ch === 'D') {
        return ch;
    }
    return '?';
}

function walkFilesRecursive(rootDir, relBase = '') {
    const results = [];
    if (!fs.existsSync(rootDir)) return results;
    const entries = fs.readdirSync(rootDir, { withFileTypes: true });
    for (const ent of entries) {
        const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
        const full = path.join(rootDir, ent.name);
        const lstat = fs.lstatSync(full);
        if (lstat.isSymbolicLink()) {
            throw createHttpError(`检测到非法符号链接: ${rel}`, 400, 'SYMLINK_FORBIDDEN');
        }
        if (lstat.isDirectory()) {
            results.push(...walkFilesRecursive(full, rel));
        } else if (lstat.isFile()) {
            results.push({ rel, full, stat: lstat });
        } else {
            throw createHttpError(`检测到非常规文件类型: ${rel}`, 400, 'SPECIAL_FILE_FORBIDDEN');
        }
    }
    return results;
}

function readPackageVersion(appRoot) {
    const candidates = [
        path.join(appRoot, 'desktop', 'package.json'),
        path.join(appRoot, 'package.json')
    ];
    for (const pkgPath of candidates) {
        try {
            if (fs.existsSync(pkgPath)) {
                const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
                if (parsed && typeof parsed.version === 'string' && parsed.version.trim()) {
                    return parsed.version.trim();
                }
            }
        } catch {
            // Fall through to next candidate
        }
    }
    return '0.0.0';
}

function readGitInfo(appRoot) {
    const gitDir = path.join(appRoot, '.git');
    if (!fs.existsSync(gitDir)) {
        return { isGitRepo: false, commit: null, shortCommit: null, branch: null };
    }
    try {
        const commit = execFileSync('git', ['rev-parse', 'HEAD'], {
            cwd: appRoot,
            encoding: 'utf8',
            timeout: 5000,
            stdio: ['ignore', 'pipe', 'ignore']
        }).trim();
        const branch = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
            cwd: appRoot,
            encoding: 'utf8',
            timeout: 5000,
            stdio: ['ignore', 'pipe', 'ignore']
        }).trim();
        return {
            isGitRepo: true,
            commit: commit || null,
            shortCommit: commit ? commit.slice(0, 12) : null,
            branch: branch || null
        };
    } catch {
        return { isGitRepo: true, commit: null, shortCommit: null, branch: null };
    }
}

function writeJsonAtomic(filePath, data, mode = 0o644) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, { encoding: 'utf8', mode });
    fs.renameSync(tmpPath, filePath);
}

function atomicWriteFileFromSource(srcPath, destPath) {
    const srcStat = fs.statSync(srcPath);
    const parentDir = path.dirname(destPath);
    fs.mkdirSync(parentDir, { recursive: true });
    try {
        // Ensure code directories remain traversable by sibling unprivileged users (e.g. camoufox-browser)
        // even when gateway runs under restrictive systemd UMask=0077.
        fs.chmodSync(parentDir, 0o755);
    } catch {
        // Ignore on restricted filesystems
    }
    const tmpPath = `${destPath}.cfx-tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
    try {
        fs.copyFileSync(srcPath, tmpPath);
        try {
            // Preserve executable bit if set, and always guarantee world-readable (0644 / 0755)
            // for allowlisted code files (cloud-server/data/ is never written through this helper).
            const isExec = Boolean(srcStat.mode & 0o111);
            fs.chmodSync(tmpPath, isExec ? 0o755 : 0o644);
        } catch {
            // Ignore chmod errors on restricted filesystems
        }
        fs.renameSync(tmpPath, destPath);
    } catch (err) {
        try { fs.rmSync(tmpPath, { force: true }); } catch {}
        throw err;
    }
}

function filesAreIdentical(fileA, fileB) {
    try {
        const statA = fs.statSync(fileA);
        const statB = fs.statSync(fileB);
        if (statA.size !== statB.size) return false;
        const bufA = fs.readFileSync(fileA);
        const bufB = fs.readFileSync(fileB);
        return bufA.equals(bufB);
    } catch {
        return false;
    }
}

export function createCloudUpdater(options = {}) {
    const appRoot = path.resolve(options.appRoot || DEFAULT_APP_ROOT);
    const dataDir = path.resolve(options.dataDir || path.join(appRoot, 'cloud-server', 'data'));
    const backupDir = path.resolve(options.backupDir || path.join(dataDir, 'backups'));
    const releasesDir = path.resolve(options.releasesDir || path.join(dataDir, 'releases'));
    const releaseMetaPath = path.resolve(options.releaseMetaPath || path.join(appRoot, '.release-meta.json'));
    const expectedProduct = normalizeReleaseProductId(
        options.productId || options.product || process.env.CLOUD_PRODUCT_ID || DEFAULT_UPDATER_PRODUCT_ID
    ) || DEFAULT_UPDATER_PRODUCT_ID;
    const maxArchiveBytes = Number(options.maxArchiveBytes) > 0 ? Number(options.maxArchiveBytes) : DEFAULT_MAX_ARCHIVE_BYTES;
    const maxClientAssetBytes = Number(options.maxClientAssetBytes) > 0 ? Number(options.maxClientAssetBytes) : DEFAULT_MAX_CLIENT_ASSET_BYTES;
    const maxBackups = Number(options.maxBackups) > 0 ? Number(options.maxBackups) : DEFAULT_MAX_BACKUPS;
    const restartDelayMs = typeof options.restartDelayMs === 'number' && options.restartDelayMs >= 0
        ? options.restartDelayMs
        : DEFAULT_RESTART_DELAY_MS;
    const gitRemote = String(options.gitRemote || 'origin').trim() || 'origin';
    const gitBranch = String(options.gitBranch || 'main').trim() || 'main';
    const systemdServices = Array.isArray(options.systemdServices) && options.systemdServices.length > 0
        ? options.systemdServices
        : ['camoufox-studio-backend', 'camoufox-cloud-gateway'];
    const getActiveStreamCountFn = typeof options.getActiveStreamCount === 'function'
        ? options.getActiveStreamCount
        : () => 0;
    const restartHook = typeof options.restartHook === 'function' ? options.restartHook : null;
    const onAudit = typeof options.onAudit === 'function' ? options.onAudit : null;

    let pendingRestart = null;
    let restartTimer = null;
    let restartInFlight = false;
    let applyLock = false;

    function emitAudit(event, detail) {
        if (!onAudit) return;
        try {
            onAudit(event, detail);
        } catch {
            // Never let audit callback crash updater
        }
    }

    function readReleaseMeta() {
        const candidates = [releaseMetaPath, path.join(appRoot, 'shared', '.release-meta.json')];
        for (const cand of candidates) {
            try {
                if (!fs.existsSync(cand)) continue;
                const parsed = JSON.parse(fs.readFileSync(cand, 'utf8'));
                if (parsed && typeof parsed === 'object') return parsed;
            } catch {
                // Fall through to next candidate
            }
        }
        return null;
    }

    function getActiveStreamCountSafe() {
        try {
            const count = Number(getActiveStreamCountFn());
            return Number.isFinite(count) && count > 0 ? count : 0;
        } catch {
            return 0;
        }
    }

    function listBackups() {
        if (!fs.existsSync(backupDir)) return [];
        const entries = fs.readdirSync(backupDir, { withFileTypes: true });
        const items = [];
        for (const ent of entries) {
            if (!ent.isFile() || !SAFE_BACKUP_NAME_RE.test(ent.name)) continue;
            const fullPath = path.join(backupDir, ent.name);
            try {
                const st = fs.statSync(fullPath);
                items.push({
                    name: ent.name,
                    size: st.size,
                    createdAt: st.mtime.toISOString(),
                    mtimeMs: st.mtimeMs
                });
            } catch {
                // Skip unreadable entries
            }
        }
        items.sort((a, b) => b.mtimeMs - a.mtimeMs || b.name.localeCompare(a.name));
        return items.map(({ name, size, createdAt }) => ({ name, size, createdAt }));
    }

    function pruneOldBackups() {
        const backups = listBackups();
        if (backups.length <= maxBackups) return;
        for (const old of backups.slice(maxBackups)) {
            try {
                fs.rmSync(path.join(backupDir, old.name), { force: true });
            } catch {
                // Best-effort cleanup
            }
        }
    }

    function getStatus() {
        const version = readPackageVersion(appRoot);
        const git = readGitInfo(appRoot);
        const releaseMeta = readReleaseMeta();
        const activeStreams = getActiveStreamCountSafe();
        const backups = listBackups();
        return {
            product: expectedProduct,
            version,
            git,
            release: releaseMeta,
            uptimeSec: Math.floor(process.uptime()),
            activeStreams,
            pendingRestart: pendingRestart ? { ...pendingRestart } : null,
            restarting: restartInFlight,
            backups,
            clientRelease: getLatestClientRelease()
        };
    }

    async function inspectTarballArchive(tarPath) {
        let tzfOut;
        let tvzfOut;
        try {
            const tzf = await execFileAsync('tar', ['-tzf', tarPath], {
                maxBuffer: 32 * 1024 * 1024,
                timeout: 60_000
            });
            tzfOut = tzf.stdout;
            const tvzf = await execFileAsync('tar', ['-tvzf', tarPath], {
                maxBuffer: 32 * 1024 * 1024,
                timeout: 60_000
            });
            tvzfOut = tvzf.stdout;
        } catch (err) {
            throw createHttpError(
                `无法解析 tar.gz 归档: ${err?.stderr?.trim() || err?.message || err}`,
                400,
                'INVALID_TARBALL'
            );
        }

        const rawNames = tzfOut.split('\n').filter((line) => line.length > 0);
        const verboseLines = tvzfOut.split('\n').filter((line) => line.length > 0);
        if (rawNames.length === 0) {
            throw createHttpError('更新归档为空', 400, 'EMPTY_ARCHIVE');
        }
        if (verboseLines.length !== rawNames.length) {
            throw createHttpError('归档元数据校验不一致', 400, 'ARCHIVE_METADATA_MISMATCH');
        }

        const validatedEntries = [];
        let fileCount = 0;

        for (let i = 0; i < rawNames.length; i++) {
            const rawName = rawNames[i];
            const verboseLine = verboseLines[i];
            const entryType = parseTarVerboseLineType(verboseLine);

            if (entryType === 'l') {
                throw createHttpError(`拒绝符号链接条目: ${rawName}`, 400, 'SYMLINK_FORBIDDEN');
            }
            if (entryType === 'h') {
                throw createHttpError(`拒绝硬链接条目: ${rawName}`, 400, 'HARDLINK_FORBIDDEN');
            }
            if (entryType !== '-' && entryType !== 'd') {
                throw createHttpError(`拒绝特殊文件类型 (${entryType}): ${rawName}`, 400, 'SPECIAL_FILE_FORBIDDEN');
            }

            const isDir = entryType === 'd';
            const checked = validateRawEntryPath(rawName, { isDir });
            if (checked.normalized) {
                validatedEntries.push({
                    rawName,
                    relPath: checked.normalized,
                    isDir: checked.isDir
                });
                if (!checked.isDir) fileCount += 1;
            }
        }

        if (fileCount === 0) {
            throw createHttpError('更新归档不包含任何可更新文件', 400, 'EMPTY_ARCHIVE');
        }

        return validatedEntries;
    }

    async function extractTarballToStaging(tarPath, stagingDir) {
        fs.mkdirSync(stagingDir, { recursive: true });
        try {
            await execFileAsync('tar', ['-xzf', tarPath, '-C', stagingDir], {
                maxBuffer: 16 * 1024 * 1024,
                timeout: 120_000
            });
        } catch (err) {
            throw createHttpError(
                `解压更新归档失败: ${err?.stderr?.trim() || err?.message || err}`,
                400,
                'EXTRACT_FAILED'
            );
        }

        const stagedFiles = walkFilesRecursive(stagingDir);
        if (stagedFiles.length === 0) {
            throw createHttpError('解压后未找到任何文件', 400, 'EMPTY_ARCHIVE');
        }
        for (const item of stagedFiles) {
            validateRawEntryPath(item.rel, { isDir: false });
        }
        return stagedFiles;
    }

    async function runSyntaxPreflight(stagingDir, stagedFiles) {
        const filesToCheck = [];
        const seen = new Set();

        for (const item of stagedFiles) {
            const rel = item.rel;
            if (rel.startsWith('cloud-server/') && (rel.endsWith('.mjs') || rel.endsWith('.js'))) {
                if (!seen.has(rel)) {
                    seen.add(rel);
                    filesToCheck.push(item);
                }
            }
        }

        for (const desktopRel of DESKTOP_SYNTAX_CHECK_FILES) {
            const full = path.join(stagingDir, desktopRel);
            if (fs.existsSync(full) && !seen.has(desktopRel)) {
                seen.add(desktopRel);
                filesToCheck.push({ rel: desktopRel, full });
            }
        }

        const checked = [];
        for (const target of filesToCheck) {
            try {
                await execFileAsync(process.execPath, ['--check', target.full], {
                    timeout: 30_000,
                    maxBuffer: 4 * 1024 * 1024
                });
                checked.push(target.rel);
            } catch (err) {
                const detail = String(err?.stderr || err?.message || '').trim();
                throw createHttpError(
                    `语法预检失败 (${target.rel}): ${detail}`,
                    422,
                    'SYNTAX_CHECK_FAILED',
                    { failedFile: target.rel, syntaxError: detail }
                );
            }
        }
        return checked;
    }

    function collectLiveAllowlistedPaths() {
        const rels = [];

        function walkLiveDir(dirRel) {
            const absDir = path.join(appRoot, dirRel);
            if (!fs.existsSync(absDir)) return;
            const entries = fs.readdirSync(absDir, { withFileTypes: true });
            for (const ent of entries) {
                const childRel = `${dirRel}/${ent.name}`;
                if (isProtectedPath(childRel)) continue;
                if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === '__pycache__' || ent.name === 'dist' || ent.name === 'target') {
                    continue;
                }
                const absChild = path.join(absDir, ent.name);
                let lstat;
                try {
                    lstat = fs.lstatSync(absChild);
                } catch {
                    continue;
                }
                if (lstat.isSymbolicLink()) continue;
                if (lstat.isDirectory()) {
                    walkLiveDir(childRel);
                } else if (lstat.isFile()) {
                    rels.push(childRel);
                }
            }
        }

        for (const exact of ALLOWED_EXACT_FILES) {
            const abs = path.join(appRoot, exact);
            try {
                if (fs.existsSync(abs) && fs.lstatSync(abs).isFile()) {
                    rels.push(exact);
                }
            } catch {
                // Skip
            }
        }

        for (const prefix of ALLOWED_PREFIXES) {
            const dirName = prefix.slice(0, -1);
            walkLiveDir(dirName);
        }

        return rels;
    }

    async function createBackupSnapshot(versionTag = readPackageVersion(appRoot)) {
        fs.mkdirSync(backupDir, { recursive: true });
        const relPaths = collectLiveAllowlistedPaths();
        if (relPaths.length === 0) {
            return null;
        }
        const stamp = formatTimestamp();
        const suffix = crypto.randomBytes(2).toString('hex');
        const backupName = `backup-${stamp}-${sanitizeVersionTag(versionTag)}-${suffix}.tar.gz`;
        const backupPath = path.join(backupDir, backupName);
        const listFile = path.join(os.tmpdir(), `cfx-backup-list-${process.pid}-${Date.now()}-${suffix}.txt`);
        try {
            fs.writeFileSync(listFile, `${relPaths.join('\n')}\n`, 'utf8');
            await execFileAsync(
                'tar',
                ['-czf', backupPath, '-C', appRoot, '-T', listFile],
                {
                    env: { ...process.env, COPYFILE_DISABLE: '1' },
                    timeout: 120_000,
                    maxBuffer: 16 * 1024 * 1024
                }
            );
        } finally {
            try { fs.rmSync(listFile, { force: true }); } catch {}
        }
        pruneOldBackups();
        return backupName;
    }

    function classifyStagedChanges(stagedFiles) {
        const changedFiles = [];
        let hasNonStaticChange = false;
        let hasCodeChange = false;

        for (const item of stagedFiles) {
            if (RELEASE_META_REL_SET.has(item.rel)) continue;
            const destPath = path.join(appRoot, item.rel);
            const changed = !filesAreIdentical(item.full, destPath);
            if (!changed) continue;
            changedFiles.push(item.rel);
            const isPublicStatic = item.rel.startsWith('cloud-server/public/') || item.rel.startsWith('cloud-server/public-app/');
            if (!isPublicStatic) {
                hasNonStaticChange = true;
            }
            if (item.rel.endsWith('.mjs') || item.rel.endsWith('.js') || item.rel.endsWith('.cjs') || item.rel.endsWith('.json')) {
                if (!isPublicStatic) {
                    hasCodeChange = true;
                }
            }
        }

        // If all non-metadata staged files are under cloud-server/public/ or public-app/ (or only those changed), treat as static-only.
        const payloadFiles = stagedFiles.filter((item) => !RELEASE_META_REL_SET.has(item.rel));
        const allStagedStatic = payloadFiles.length > 0 && payloadFiles.every(
            (item) => item.rel.startsWith('cloud-server/public/') || item.rel.startsWith('cloud-server/public-app/')
        );
        const staticOnly = changedFiles.length > 0
            ? !hasNonStaticChange
            : allStagedStatic;

        return {
            changedFiles,
            staticOnly,
            hasCodeChange
        };
    }

    function swapStagedFilesIntoLive(stagedFiles) {
        const appliedFiles = [];
        for (const item of stagedFiles) {
            if (isProtectedPath(item.rel)) {
                continue;
            }
            const destPath = path.resolve(appRoot, item.rel);
            if (!destPath.startsWith(appRoot + path.sep)) {
                throw createHttpError(`目标路径越界: ${item.rel}`, 400, 'PATH_TRAVERSAL_FORBIDDEN');
            }
            atomicWriteFileFromSource(item.full, destPath);
            appliedFiles.push(item.rel);
        }
        return appliedFiles;
    }

    async function executeDefaultRestart(reasonInfo) {
        // Prefer systemd restart on Linux hosts when systemctl is present and services exist;
        // try direct systemctl first, then non-interactive sudo -n systemctl (for unprivileged camoufox-gw with scoped sudoers),
        // otherwise exit cleanly with code 0 so systemd Restart=always brings it back up.
        if (process.platform === 'linux') {
            try {
                await execFileAsync('systemctl', ['restart', ...systemdServices], {
                    timeout: 30_000,
                    maxBuffer: 4 * 1024 * 1024
                });
                return { method: 'systemctl', services: systemdServices, reason: reasonInfo };
            } catch {
                try {
                    await execFileAsync('sudo', ['-n', '/bin/systemctl', 'restart', ...systemdServices], {
                        timeout: 30_000,
                        maxBuffer: 4 * 1024 * 1024
                    });
                    return { method: 'sudo-systemctl', services: systemdServices, reason: reasonInfo };
                } catch {
                    // Fall back to clean exit(0) for systemd Restart=always
                }
            }
        }
        process.exit(0);
    }

    function triggerRestart(reasonInfo = {}) {
        if (restartInFlight) {
            return { scheduled: false, alreadyRestarting: true };
        }
        restartInFlight = true;
        const payload = {
            ...(pendingRestart || {}),
            ...reasonInfo,
            triggeredAt: new Date().toISOString()
        };
        pendingRestart = null;

        emitAudit('updater.restart_scheduled', payload);

        const runRestart = async () => {
            restartTimer = null;
            try {
                if (restartHook) {
                    await restartHook(payload);
                } else {
                    await executeDefaultRestart(payload);
                }
            } finally {
                // If restartHook is a test stub that doesn't terminate the process, release flag
                if (restartHook) {
                    restartInFlight = false;
                }
            }
        };

        if (restartDelayMs === 0) {
            restartTimer = setTimeout(() => { void runRestart(); }, 0);
        } else {
            restartTimer = setTimeout(() => { void runRestart(); }, restartDelayMs);
        }
        restartTimer.unref?.();
        return { scheduled: true, delayMs: restartDelayMs, payload };
    }

    function notifyStreamCountChanged(count) {
        const numericCount = Number(count);
        const normalizedCount = Number.isFinite(numericCount) && numericCount > 0 ? numericCount : 0;
        if (pendingRestart && normalizedCount === 0 && !restartInFlight) {
            const info = { ...pendingRestart, trigger: 'streams-drained' };
            return triggerRestart(info);
        }
        return { scheduled: false, activeStreams: normalizedCount, pending: Boolean(pendingRestart) };
    }

    function readStagedReleaseMeta(stagingDir) {
        const stagedMetaPath = RELEASE_META_REL_PATHS
            .map((rel) => path.join(stagingDir, rel))
            .find((p) => fs.existsSync(p));
        if (!stagedMetaPath) return null;
        try {
            const parsed = JSON.parse(fs.readFileSync(stagedMetaPath, 'utf8'));
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                throw new Error('not a JSON object');
            }
            return parsed;
        } catch (err) {
            throw createHttpError(
                `发布包内 .release-meta.json 格式无效: ${err?.message || err}`,
                400,
                'INVALID_RELEASE_META'
            );
        }
    }

    function assertReleaseProductMatches({ headerProduct = '', stagedMeta = null, mode = 'upload' } = {}) {
        const normHeader = normalizeReleaseProductId(headerProduct);
        const normMeta = normalizeReleaseProductId(stagedMeta?.product || '');

        if (normHeader && normHeader !== expectedProduct) {
            throw createHttpError(
                `跨产品发版拦截: 当前宿主为 ${expectedProduct}，请求头 X-Release-Product 为 ${normHeader}`,
                409,
                'release_product_mismatch',
                { expectedProduct, actualProduct: normHeader, source: 'header' }
            );
        }
        if (normHeader && normMeta && normHeader !== normMeta) {
            throw createHttpError(
                `发版产品元数据冲突: 请求头为 ${normHeader}，归档 .release-meta.json 为 ${normMeta}`,
                409,
                'release_product_mismatch',
                { expectedProduct, headerProduct: normHeader, archiveProduct: normMeta, source: 'header-meta-conflict' }
            );
        }
        if (normMeta && normMeta !== expectedProduct) {
            throw createHttpError(
                `跨产品发版拦截: 当前宿主为 ${expectedProduct}，归档 .release-meta.json 声明产品为 ${normMeta}`,
                409,
                'release_product_mismatch',
                { expectedProduct, actualProduct: normMeta, source: 'release-meta' }
            );
        }
        // Legacy untagged archives (no X-Release-Product header and no .release-meta.json product)
        // are ONLY permitted on the default platform-studio host (or rollback snapshots on the same host).
        if (!normHeader && !normMeta && expectedProduct !== DEFAULT_UPDATER_PRODUCT_ID && mode !== 'rollback') {
            throw createHttpError(
                `非默认产品宿主 (${expectedProduct}) 拒绝无产品标识的历史发版包`,
                409,
                'release_product_mismatch',
                { expectedProduct, actualProduct: null, source: 'missing-product-meta' }
            );
        }
    }

    async function applyValidatedTarballPath(tarPath, {
        computedSha256,
        deferWhenBusy = true,
        force = false,
        actor = 'admin',
        mode = 'upload',
        skipBackup = false,
        sourceBackupName = null,
        product = ''
    } = {}) {
        const stagingRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-updater-stage-'));
        const stagingDir = path.join(stagingRoot, 'extracted');
        try {
            // 1. Pre-scan tar entries (paths + types) BEFORE extraction
            await inspectTarballArchive(tarPath);

            // 2. Extract into isolated staging dir and re-verify staged filesystem tree
            const stagedFiles = await extractTarballToStaging(tarPath, stagingDir);

            // 2.5 Cross-product misflash guard (checks X-Release-Product header + .release-meta.json)
            const stagedMeta = readStagedReleaseMeta(stagingDir);
            assertReleaseProductMatches({ headerProduct: product, stagedMeta, mode });

            // 3. Preflight syntax validation on staged JS/MJS files
            const syntaxChecked = await runSyntaxPreflight(stagingDir, stagedFiles);

            // 4. Classify whether changes are static-only or code updates
            const { changedFiles, staticOnly } = classifyStagedChanges(stagedFiles);

            // 5. Create backup snapshot of live files before swapping
            const previousVersion = readPackageVersion(appRoot);
            const backupFile = skipBackup ? null : await createBackupSnapshot(previousVersion);

            // 6. Atomically swap staged files into live appRoot
            const appliedFiles = swapStagedFilesIntoLive(stagedFiles);

            // 7. Write .release-meta.json (preserving archive product metadata when provided)
            const newVersion = (stagedMeta?.version && typeof stagedMeta.version === 'string' && stagedMeta.version.trim())
                ? stagedMeta.version.trim()
                : readPackageVersion(appRoot);
            const releaseId = `rel-${formatTimestamp()}-${crypto.randomBytes(3).toString('hex')}`;
            const appliedAt = new Date().toISOString();
            const meta = {
                ...(stagedMeta || {}),
                schema: stagedMeta?.schema || 1,
                product: expectedProduct,
                releaseId,
                version: newVersion,
                previousVersion,
                sha256: computedSha256,
                mode,
                appliedAt,
                appliedBy: String(actor || 'admin'),
                backupFile,
                restoredFrom: sourceBackupName || null,
                staticOnly,
                fileCount: appliedFiles.length,
                changedFileCount: changedFiles.length
            };
            writeJsonAtomic(releaseMetaPath, meta);

            emitAudit('updater.applied', meta);

            // 8. Hot-reload vs graceful deferred restart vs immediate restart
            if (staticOnly) {
                return {
                    ok: true,
                    product: expectedProduct,
                    hotReloaded: true,
                    restartRequired: false,
                    deferred: false,
                    mode: 'static-live',
                    releaseId,
                    version: newVersion,
                    previousVersion,
                    sha256: computedSha256,
                    backupFile,
                    fileCount: appliedFiles.length,
                    changedFiles,
                    syntaxChecked
                };
            }

            const activeStreams = getActiveStreamCountSafe();
            if (!force && deferWhenBusy !== false && activeStreams > 0) {
                pendingRestart = {
                    product: expectedProduct,
                    releaseId,
                    version: newVersion,
                    requestedAt: appliedAt,
                    requestedBy: String(actor || 'admin'),
                    activeStreamsAtApply: activeStreams
                };
                emitAudit('updater.restart_deferred', pendingRestart);
                return {
                    ok: true,
                    product: expectedProduct,
                    hotReloaded: false,
                    restartRequired: true,
                    deferred: true,
                    mode: 'deferred-restart',
                    activeStreams,
                    pendingRestart: { ...pendingRestart },
                    releaseId,
                    version: newVersion,
                    previousVersion,
                    sha256: computedSha256,
                    backupFile,
                    fileCount: appliedFiles.length,
                    changedFiles,
                    syntaxChecked
                };
            }

            const restartResult = triggerRestart({
                product: expectedProduct,
                releaseId,
                version: newVersion,
                requestedAt: appliedAt,
                requestedBy: String(actor || 'admin'),
                trigger: force ? 'forced' : 'immediate'
            });

            return {
                ok: true,
                product: expectedProduct,
                hotReloaded: false,
                restartRequired: true,
                deferred: false,
                restarting: restartResult.scheduled || restartResult.alreadyRestarting,
                mode: force ? 'forced-restart' : 'rolling-restart',
                releaseId,
                version: newVersion,
                previousVersion,
                sha256: computedSha256,
                backupFile,
                fileCount: appliedFiles.length,
                changedFiles,
                syntaxChecked
            };
        } finally {
            try { fs.rmSync(stagingRoot, { recursive: true, force: true }); } catch {}
        }
    }

    async function applyTarballBuffer(tarGzBuffer, {
        sha256 = '',
        mode = 'upload',
        deferWhenBusy = true,
        force = false,
        actor = 'admin',
        product = ''
    } = {}) {
        if (applyLock) {
            throw createHttpError('已有更新任务正在进行中，请稍后重试', 409, 'UPDATE_IN_PROGRESS');
        }
        if (product) {
            assertReleaseProductMatches({ headerProduct: product, stagedMeta: null, mode });
        }
        const buf = Buffer.isBuffer(tarGzBuffer) ? tarGzBuffer : Buffer.from(tarGzBuffer || '');
        if (buf.length === 0) {
            throw createHttpError('上传的更新包为空', 400, 'EMPTY_ARCHIVE');
        }
        if (buf.length > maxArchiveBytes) {
            throw createHttpError(
                `更新包超过最大限制 (${Math.round(maxArchiveBytes / (1024 * 1024))} MB)`,
                413,
                'ARCHIVE_TOO_LARGE'
            );
        }

        const computedSha256 = sha256Hex(buf);
        const expectedSha = String(sha256 || '').trim().toLowerCase();
        if (expectedSha) {
            if (!/^[a-f0-9]{64}$/.test(expectedSha)) {
                throw createHttpError('无效的 SHA-256 校验值格式', 400, 'INVALID_SHA256');
            }
            const a = Buffer.from(computedSha256, 'hex');
            const b = Buffer.from(expectedSha, 'hex');
            if (!crypto.timingSafeEqual(a, b)) {
                throw createHttpError('更新包 SHA-256 校验不匹配', 400, 'SHA256_MISMATCH', {
                    expected: expectedSha,
                    actual: computedSha256
                });
            }
        }

        applyLock = true;
        const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-updater-pkg-'));
        const tarPath = path.join(workDir, 'release.tar.gz');
        try {
            fs.writeFileSync(tarPath, buf);
            return await applyValidatedTarballPath(tarPath, {
                computedSha256,
                deferWhenBusy,
                force,
                actor,
                mode,
                product
            });
        } finally {
            applyLock = false;
            try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {}
        }
    }

    async function checkUpstream({ remote = gitRemote, branch = gitBranch } = {}) {
        const git = readGitInfo(appRoot);
        if (!git.isGitRepo) {
            return {
                ok: true,
                isGitRepo: false,
                upToDate: true,
                behindCount: 0,
                commits: [],
                message: '当前部署目录不是 Git 仓库，请使用发版包上传更新'
            };
        }
        const safeRemote = /^[A-Za-z0-9._-]+$/.test(remote) ? remote : 'origin';
        const safeBranch = /^[A-Za-z0-9._/-]+$/.test(branch) ? branch : 'main';
        const refSpec = `${safeRemote}/${safeBranch}`;

        try {
            await execFileAsync('git', ['fetch', safeRemote, safeBranch], {
                cwd: appRoot,
                timeout: 60_000,
                maxBuffer: 8 * 1024 * 1024
            });
        } catch (err) {
            throw createHttpError(
                `Git fetch 失败: ${err?.stderr?.trim() || err?.message || err}`,
                502,
                'GIT_FETCH_FAILED'
            );
        }

        const revRange = `HEAD..${refSpec}`;
        let logOut = '';
        try {
            const res = await execFileAsync('git', ['log', '--oneline', '--max-count=50', revRange], {
                cwd: appRoot,
                timeout: 15_000,
                maxBuffer: 4 * 1024 * 1024
            });
            logOut = res.stdout.trim();
        } catch (err) {
            throw createHttpError(
                `无法比较上游分支 ${refSpec}: ${err?.stderr?.trim() || err?.message || err}`,
                400,
                'GIT_COMPARE_FAILED'
            );
        }

        const commits = logOut
            ? logOut.split('\n').map((line) => {
                const idx = line.indexOf(' ');
                return idx > 0
                    ? { sha: line.slice(0, idx), subject: line.slice(idx + 1).trim() }
                    : { sha: line.trim(), subject: '' };
            })
            : [];

        let upstreamCommit = null;
        try {
            const r = await execFileAsync('git', ['rev-parse', refSpec], { cwd: appRoot, timeout: 10_000 });
            upstreamCommit = r.stdout.trim() || null;
        } catch {
            // Ignore
        }

        return {
            ok: true,
            isGitRepo: true,
            remote: safeRemote,
            branch: safeBranch,
            currentCommit: git.commit,
            upstreamCommit,
            behindCount: commits.length,
            upToDate: commits.length === 0,
            commits
        };
    }

    async function applyGitPull({
        remote = gitRemote,
        branch = gitBranch,
        deferWhenBusy = true,
        force = false,
        actor = 'admin'
    } = {}) {
        if (applyLock) {
            throw createHttpError('已有更新任务正在进行中，请稍后重试', 409, 'UPDATE_IN_PROGRESS');
        }
        const upstream = await checkUpstream({ remote, branch });
        if (!upstream.isGitRepo) {
            throw createHttpError('当前部署目录不是 Git 仓库', 400, 'NOT_A_GIT_REPO');
        }
        if (upstream.upToDate && !force) {
            return {
                ok: true,
                upToDate: true,
                hotReloaded: false,
                restartRequired: false,
                message: '当前已是最新版本',
                currentCommit: upstream.currentCommit
            };
        }

        const refSpec = `${upstream.remote}/${upstream.branch}`;
        applyLock = true;
        const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-updater-git-'));
        const tarPath = path.join(workDir, 'git-archive.tar.gz');
        try {
            // Export only allowlisted paths from target git ref into a tar.gz and run the exact same pipeline
            const archiveTargets = [];
            const treeList = await execFileAsync('git', ['ls-tree', '--name-only', refSpec], {
                cwd: appRoot,
                timeout: 15_000
            });
            const topNames = new Set(treeList.stdout.split('\n').map((s) => s.trim()).filter(Boolean));
            for (const exact of ALLOWED_EXACT_FILES) {
                if (topNames.has(exact)) archiveTargets.push(exact);
            }
            for (const prefix of ALLOWED_PREFIXES) {
                const dirName = prefix.slice(0, -1);
                if (topNames.has(dirName)) archiveTargets.push(dirName);
            }
            if (archiveTargets.length === 0) {
                throw createHttpError('上游分支不包含任何可更新白名单路径', 400, 'EMPTY_ARCHIVE');
            }

            await execFileAsync(
                'git',
                ['archive', '--format=tar.gz', '-o', tarPath, refSpec, '--', ...archiveTargets],
                { cwd: appRoot, timeout: 120_000, maxBuffer: 16 * 1024 * 1024 }
            );
            const buf = fs.readFileSync(tarPath);
            const computedSha256 = sha256Hex(buf);
            const result = await applyValidatedTarballPath(tarPath, {
                computedSha256,
                deferWhenBusy,
                force,
                actor,
                mode: 'git-pull'
            });

            // Fast-forward local git ref if clean so subsequent checkUpstream reflects new HEAD
            try {
                await execFileAsync('git', ['merge', '--ff-only', refSpec], {
                    cwd: appRoot,
                    timeout: 30_000
                });
            } catch {
                // Non-fatal: working tree already has the validated files applied
            }

            return {
                ...result,
                upstreamCommit: upstream.upstreamCommit,
                commitsApplied: upstream.commits
            };
        } finally {
            applyLock = false;
            try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {}
        }
    }

    async function rollback({ backupName = '', force = true, deferWhenBusy = false, actor = 'admin' } = {}) {
        if (applyLock) {
            throw createHttpError('已有更新任务正在进行中，请稍后重试', 409, 'UPDATE_IN_PROGRESS');
        }
        const backups = listBackups();
        if (backups.length === 0) {
            throw createHttpError('没有可用的回滚备份快照', 404, 'NO_BACKUPS');
        }

        let targetName = String(backupName || '').trim();
        if (!targetName) {
            targetName = backups[0].name;
        }
        if (!SAFE_BACKUP_NAME_RE.test(targetName)) {
            throw createHttpError('无效的备份文件名', 400, 'INVALID_BACKUP_NAME');
        }
        const resolvedBackup = path.resolve(backupDir, targetName);
        if (!resolvedBackup.startsWith(backupDir + path.sep) || !fs.existsSync(resolvedBackup)) {
            throw createHttpError(`未找到指定备份快照: ${targetName}`, 404, 'BACKUP_NOT_FOUND');
        }

        applyLock = true;
        try {
            const buf = fs.readFileSync(resolvedBackup);
            const computedSha256 = sha256Hex(buf);
            const result = await applyValidatedTarballPath(resolvedBackup, {
                computedSha256,
                deferWhenBusy,
                force,
                actor,
                mode: 'rollback',
                skipBackup: true,
                sourceBackupName: targetName
            });
            return {
                ...result,
                rolledBackTo: targetName
            };
        } finally {
            applyLock = false;
        }
    }

    function normalizeEdition(rawEdition, filename = '') {
        const clean = String(rawEdition || '').trim().toLowerCase();
        if (clean === 'admin' || clean === 'studio') return 'admin';
        if (clean === 'client' || clean === 'cloud' || clean === 'subaccount') return 'client';
        if (!clean && filename) {
            const lower = String(filename).toLowerCase();
            if (lower.includes('studio') || lower.includes('admin')) return 'admin';
            if (lower.includes('cloud') || lower.includes('client')) return 'client';
        }
        return '';
    }

    function inferAssetKind(filename, rawKind = '') {
        const cleanKind = String(rawKind || '').trim().toLowerCase();
        if (cleanKind === 'app-patch' || cleanKind === 'dmg' || cleanKind === 'installer') return cleanKind;
        const lower = String(filename || '').toLowerCase();
        if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) return 'app-patch';
        if (lower.endsWith('.dmg')) return 'dmg';
        return 'installer';
    }

    function getLatestClientRelease({ edition = '', product = '' } = {}) {
        const latestPath = path.join(releasesDir, 'latest.json');
        let parsed = null;
        try {
            if (!fs.existsSync(latestPath)) return null;
            parsed = JSON.parse(fs.readFileSync(latestPath, 'utf8'));
            if (!parsed || typeof parsed !== 'object') return null;
        } catch {
            return null;
        }
        const prod = normalizeReleaseProductId(product);
        if (prod) {
            if (parsed.products && typeof parsed.products === 'object' && parsed.products[prod]) {
                return parsed.products[prod];
            }
            const mappedEd = PRODUCT_TO_LEGACY_EDITION[prod] || '';
            if (mappedEd && parsed.editions && typeof parsed.editions === 'object' && parsed.editions[mappedEd]) {
                return { product: prod, ...parsed.editions[mappedEd] };
            }
            const hasExplicitMaps = Boolean(
                (parsed.products && typeof parsed.products === 'object' && Object.keys(parsed.products).length > 0)
                || (parsed.editions && typeof parsed.editions === 'object' && Object.keys(parsed.editions).length > 0)
            );
            if (!hasExplicitMaps && prod === DEFAULT_UPDATER_PRODUCT_ID) {
                const { assets: _omitAssets, ...legacyView } = parsed;
                return { product: prod, ...legacyView };
            }
            return null;
        }
        const ed = normalizeEdition(edition);
        if (ed) {
            if (parsed.editions && typeof parsed.editions === 'object' && parsed.editions[ed]) {
                return parsed.editions[ed];
            }
            const hasExplicitEditionsMap = Boolean(
                parsed.editions
                && typeof parsed.editions === 'object'
                && Object.keys(parsed.editions).length > 0
            );
            // Legacy manifest without editions map: fall back only if no editions map exists
            // and top-level manifest is not explicitly tagged for another edition
            if (!hasExplicitEditionsMap && (!parsed.edition || normalizeEdition(parsed.edition) === ed)) {
                const { assets: _omitAssets, ...legacyView } = parsed;
                return legacyView;
            }
            return null;
        }
        return parsed;
    }

    function commitClientReleaseAsset({
        version,
        edition = '',
        product = '',
        platform = 'universal',
        filename,
        kind = '',
        tmpPath,
        size,
        digest,
        notes = '',
        actor = 'admin'
    }) {
        const cleanVersion = String(version || '').trim();
        if (!cleanVersion || !/^[A-Za-z0-9._-]{1,64}$/.test(cleanVersion)) {
            throw createHttpError('无效的客户端版本号', 400, 'INVALID_VERSION');
        }
        const cleanPlatform = String(platform || 'universal').trim().toLowerCase();
        if (!/^[a-z0-9._-]{1,48}$/.test(cleanPlatform)) {
            throw createHttpError('无效的平台标识', 400, 'INVALID_PLATFORM');
        }
        const cleanFilename = String(filename || '').trim();
        if (!SAFE_ASSET_NAME_RE.test(cleanFilename) || cleanFilename === 'latest.json' || cleanFilename.includes('..')) {
            throw createHttpError('无效的发布文件名', 400, 'INVALID_FILENAME');
        }
        if (!Number.isFinite(size) || size <= 0) {
            throw createHttpError('客户端发布文件为空', 400, 'EMPTY_ASSET');
        }
        if (size > maxClientAssetBytes) {
            throw createHttpError('客户端发布文件超过最大限制', 413, 'ASSET_TOO_LARGE');
        }

        fs.mkdirSync(releasesDir, { recursive: true });
        const destPath = path.resolve(releasesDir, cleanFilename);
        if (!destPath.startsWith(releasesDir + path.sep)) {
            throw createHttpError('非法发布文件路径', 400, 'INVALID_FILENAME');
        }

        fs.renameSync(tmpPath, destPath);

        const cleanProduct = normalizeReleaseProductId(product);
        const derivedEdition = edition || (cleanProduct ? (PRODUCT_TO_LEGACY_EDITION[cleanProduct] || '') : '');
        const cleanEdition = normalizeEdition(derivedEdition, cleanFilename);
        const effectiveProduct = cleanProduct || (cleanEdition === 'admin' ? 'platform-studio' : (cleanEdition === 'client' ? 'operator-client' : ''));
        const assetKind = inferAssetKind(cleanFilename, kind);
        const now = new Date().toISOString();
        const existing = getLatestClientRelease();
        const topPlatforms = {
            ...(existing && existing.version === cleanVersion && existing.platforms && typeof existing.platforms === 'object'
                ? existing.platforms
                : {})
        };

        const assetRecord = {
            filename: cleanFilename,
            edition: cleanEdition || null,
            ...(effectiveProduct ? { product: effectiveProduct } : {}),
            platform: cleanPlatform,
            kind: assetKind,
            size,
            sha256: digest,
            uploadedAt: now,
            uploadedBy: String(actor || 'admin'),
            downloadPath: `/api/releases/download/${encodeURIComponent(cleanFilename)}`
        };
        topPlatforms[cleanPlatform] = assetRecord;

        const existingEditions = (existing && existing.editions && typeof existing.editions === 'object')
            ? { ...existing.editions }
            : {};
        const existingProducts = (existing && existing.products && typeof existing.products === 'object')
            ? { ...existing.products }
            : {};

        const existingAssets = (existing && existing.assets && typeof existing.assets === 'object' && !Array.isArray(existing.assets))
            ? { ...existing.assets }
            : {};
        if (existing && existing.editions && typeof existing.editions === 'object') {
            for (const [edKey, ed] of Object.entries(existing.editions)) {
                if (ed && ed.platforms && typeof ed.platforms === 'object') {
                    const fbEd = normalizeEdition(ed.edition || edKey);
                    for (const item of Object.values(ed.platforms)) {
                        if (item && typeof item === 'object' && typeof item.filename === 'string' && item.filename) {
                            existingAssets[item.filename] = {
                                edition: normalizeEdition(item.edition || fbEd, item.filename) || null,
                                sha256: typeof item.sha256 === 'string' ? item.sha256.trim().toLowerCase() : '',
                                size: Number.isFinite(Number(item.size)) ? Number(item.size) : null,
                                version: ed.version || existing.version || null
                            };
                        }
                    }
                }
            }
        }
        if (existing && existing.platforms && typeof existing.platforms === 'object') {
            const topEd = normalizeEdition(existing.edition || '');
            for (const item of Object.values(existing.platforms)) {
                if (item && typeof item === 'object' && typeof item.filename === 'string' && item.filename && !existingAssets[item.filename]) {
                    existingAssets[item.filename] = {
                        edition: normalizeEdition(item.edition || topEd, item.filename) || null,
                        sha256: typeof item.sha256 === 'string' ? item.sha256.trim().toLowerCase() : '',
                        size: Number.isFinite(Number(item.size)) ? Number(item.size) : null,
                        version: existing.version || null
                    };
                }
            }
        }
        existingAssets[cleanFilename] = {
            edition: cleanEdition || null,
            sha256: digest,
            size,
            version: cleanVersion
        };

        if (cleanEdition) {
            const prevEd = existingEditions[cleanEdition];
            const edPlatforms = {
                ...(prevEd && prevEd.version === cleanVersion && prevEd.platforms && typeof prevEd.platforms === 'object'
                    ? prevEd.platforms
                    : {})
            };
            edPlatforms[cleanPlatform] = assetRecord;
            existingEditions[cleanEdition] = {
                edition: cleanEdition,
                ...(effectiveProduct ? { product: effectiveProduct } : {}),
                version: cleanVersion,
                notes: String(notes || '').slice(0, 8000),
                publishedAt: now,
                publishedBy: String(actor || 'admin'),
                platforms: edPlatforms
            };
        }

        if (effectiveProduct) {
            const prevProd = existingProducts[effectiveProduct];
            const prodPlatforms = {
                ...(prevProd && prevProd.version === cleanVersion && prevProd.platforms && typeof prevProd.platforms === 'object'
                    ? prevProd.platforms
                    : {})
            };
            prodPlatforms[cleanPlatform] = assetRecord;
            existingProducts[effectiveProduct] = {
                product: effectiveProduct,
                edition: cleanEdition || null,
                version: cleanVersion,
                notes: String(notes || '').slice(0, 8000),
                publishedAt: now,
                publishedBy: String(actor || 'admin'),
                platforms: prodPlatforms
            };
        }

        // Keep SHA-256 & size synchronized on every platform slot pointing to the same universal asset filename
        for (const [platKey, item] of Object.entries(topPlatforms)) {
            if (item && typeof item === 'object' && item.filename === cleanFilename) {
                topPlatforms[platKey] = { ...item, sha256: digest, size };
            }
        }
        for (const [edKey, edObj] of Object.entries(existingEditions)) {
            if (!edObj || !edObj.platforms || typeof edObj.platforms !== 'object') continue;
            const syncedPlats = { ...edObj.platforms };
            let touched = false;
            for (const [platKey, item] of Object.entries(syncedPlats)) {
                if (item && typeof item === 'object' && item.filename === cleanFilename) {
                    syncedPlats[platKey] = { ...item, sha256: digest, size };
                    touched = true;
                }
            }
            if (touched) {
                existingEditions[edKey] = { ...edObj, platforms: syncedPlats };
            }
        }
        for (const [prodKey, prodObj] of Object.entries(existingProducts)) {
            if (!prodObj || !prodObj.platforms || typeof prodObj.platforms !== 'object') continue;
            const syncedPlats = { ...prodObj.platforms };
            let touched = false;
            for (const [platKey, item] of Object.entries(syncedPlats)) {
                if (item && typeof item === 'object' && item.filename === cleanFilename) {
                    syncedPlats[platKey] = { ...item, sha256: digest, size };
                    touched = true;
                }
            }
            if (touched) {
                existingProducts[prodKey] = { ...prodObj, platforms: syncedPlats };
            }
        }
        existingAssets[cleanFilename] = {
            edition: cleanEdition || existingAssets[cleanFilename]?.edition || null,
            ...(effectiveProduct ? { product: effectiveProduct } : {}),
            sha256: digest,
            size,
            version: cleanVersion
        };

        const manifest = {
            version: cleanVersion,
            notes: String(notes || '').slice(0, 8000),
            publishedAt: now,
            publishedBy: String(actor || 'admin'),
            platforms: topPlatforms,
            editions: existingEditions,
            products: existingProducts,
            assets: existingAssets
        };
        writeJsonAtomic(path.join(releasesDir, 'latest.json'), manifest);
        emitAudit('updater.client_release_published', {
            version: cleanVersion,
            edition: cleanEdition || null,
            platform: cleanPlatform,
            kind: assetKind,
            filename: cleanFilename,
            size,
            sha256: digest
        });

        return {
            ok: true,
            release: manifest,
            editionRelease: cleanEdition ? existingEditions[cleanEdition] : null,
            asset: assetRecord
        };
    }

    function publishClientRelease({
        version,
        edition = '',
        product = '',
        platform = 'universal',
        filename,
        kind = '',
        buffer,
        notes = '',
        actor = 'admin'
    } = {}) {
        const cleanFilename = String(filename || '').trim();
        if (!SAFE_ASSET_NAME_RE.test(cleanFilename) || cleanFilename === 'latest.json' || cleanFilename.includes('..')) {
            throw createHttpError('无效的发布文件名', 400, 'INVALID_FILENAME');
        }
        const dataBuf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || '');
        if (dataBuf.length === 0) {
            throw createHttpError('客户端发布文件为空', 400, 'EMPTY_ASSET');
        }
        if (dataBuf.length > maxClientAssetBytes) {
            throw createHttpError('客户端发布文件超过最大限制', 413, 'ASSET_TOO_LARGE');
        }

        fs.mkdirSync(releasesDir, { recursive: true });
        const destPath = path.resolve(releasesDir, cleanFilename);
        if (!destPath.startsWith(releasesDir + path.sep)) {
            throw createHttpError('非法发布文件路径', 400, 'INVALID_FILENAME');
        }

        const tmpPath = `${destPath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
        fs.writeFileSync(tmpPath, dataBuf);
        try {
            return commitClientReleaseAsset({
                version,
                edition,
                product,
                platform,
                filename: cleanFilename,
                kind,
                tmpPath,
                size: dataBuf.length,
                digest: sha256Hex(dataBuf),
                notes,
                actor
            });
        } catch (err) {
            try { fs.rmSync(tmpPath, { force: true }); } catch {}
            throw err;
        }
    }

    function publishClientReleaseFromFile({
        version,
        edition = '',
        product = '',
        platform = 'universal',
        filename,
        kind = '',
        filePath,
        size,
        sha256,
        notes = '',
        actor = 'admin'
    } = {}) {
        const cleanFilename = String(filename || '').trim();
        if (!SAFE_ASSET_NAME_RE.test(cleanFilename) || cleanFilename === 'latest.json' || cleanFilename.includes('..')) {
            throw createHttpError('无效的发布文件名', 400, 'INVALID_FILENAME');
        }
        if (!filePath || !fs.existsSync(filePath)) {
            throw createHttpError('上传临时文件不存在', 400, 'EMPTY_ASSET');
        }
        fs.mkdirSync(releasesDir, { recursive: true });
        const destPath = path.resolve(releasesDir, cleanFilename);
        if (!destPath.startsWith(releasesDir + path.sep)) {
            throw createHttpError('非法发布文件路径', 400, 'INVALID_FILENAME');
        }
        // Ensure temp file is on the same filesystem before atomic rename
        let stagedTmp = filePath;
        const localTmp = `${destPath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
        try {
            fs.renameSync(filePath, localTmp);
            stagedTmp = localTmp;
        } catch {
            fs.copyFileSync(filePath, localTmp);
            try { fs.rmSync(filePath, { force: true }); } catch {}
            stagedTmp = localTmp;
        }
        try {
            return commitClientReleaseAsset({
                version,
                edition,
                product,
                platform,
                filename: cleanFilename,
                kind,
                tmpPath: stagedTmp,
                size,
                digest: sha256,
                notes,
                actor
            });
        } catch (err) {
            try { fs.rmSync(stagedTmp, { force: true }); } catch {}
            throw err;
        }
    }

    function findAssetMetadataInManifest(filename, size) {
        const manifest = getLatestClientRelease();
        if (!manifest || typeof manifest !== 'object') return { sha256: '', edition: '', product: '', version: '' };
        const candidates = [];
        if (manifest.products && typeof manifest.products === 'object') {
            for (const [prodKey, prod] of Object.entries(manifest.products)) {
                if (prod && prod.platforms && typeof prod.platforms === 'object') {
                    for (const item of Object.values(prod.platforms)) {
                        if (item && typeof item === 'object') {
                            candidates.push({
                                item,
                                fallbackEdition: normalizeEdition(prod.edition || ''),
                                fallbackProduct: normalizeReleaseProductId(prod.product || prodKey) || prodKey,
                                version: prod.version || item.version || ''
                            });
                        }
                    }
                }
            }
        }
        if (manifest.editions && typeof manifest.editions === 'object') {
            for (const [edKey, ed] of Object.entries(manifest.editions)) {
                if (ed && ed.platforms && typeof ed.platforms === 'object') {
                    for (const item of Object.values(ed.platforms)) {
                        if (item && typeof item === 'object') {
                            candidates.push({
                                item,
                                fallbackEdition: normalizeEdition(ed.edition || edKey),
                                fallbackProduct: normalizeReleaseProductId(ed.product || ''),
                                version: ed.version || item.version || ''
                            });
                        }
                    }
                }
            }
        }
        if (manifest.platforms && typeof manifest.platforms === 'object') {
            const topEdition = normalizeEdition(manifest.edition || '');
            const topProduct = normalizeReleaseProductId(manifest.product || '');
            for (const item of Object.values(manifest.platforms)) {
                if (item && typeof item === 'object') {
                    candidates.push({
                        item,
                        fallbackEdition: topEdition,
                        fallbackProduct: topProduct,
                        version: item.version || manifest.version || ''
                    });
                }
            }
        }
        for (const { item, fallbackEdition, fallbackProduct, version } of candidates) {
            if (
                item.filename === filename
                && (!Number.isFinite(Number(item.size)) || Number(item.size) === size)
            ) {
                const sha256 = typeof item.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(item.sha256.trim())
                    ? item.sha256.trim().toLowerCase()
                    : '';
                const edition = normalizeEdition(item.edition || fallbackEdition, filename);
                const product = normalizeReleaseProductId(item.product || fallbackProduct) || '';
                return { sha256, edition, product, version: String(version || '').trim() };
            }
        }
        const hist = manifest.assets && typeof manifest.assets === 'object' ? manifest.assets[filename] : null;
        if (hist && typeof hist === 'object' && (!Number.isFinite(Number(hist.size)) || Number(hist.size) === size)) {
            const sha256 = typeof hist.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(hist.sha256.trim())
                ? hist.sha256.trim().toLowerCase()
                : '';
            const edition = normalizeEdition(hist.edition || '', filename);
            const product = normalizeReleaseProductId(hist.product || '') || '';
            return { sha256, edition, product, version: String(hist.version || manifest.version || '').trim() };
        }
        return { sha256: '', edition: normalizeEdition('', filename), product: '', version: '' };
    }

    function resolveReleaseAsset(filename) {
        const raw = String(filename || '').trim();
        if (!raw || raw === 'latest.json' || raw.includes('/') || raw.includes('\\') || raw.includes('..') || !SAFE_ASSET_NAME_RE.test(raw)) {
            return null;
        }
        const resolved = path.resolve(releasesDir, raw);
        if (!resolved.startsWith(releasesDir + path.sep)) {
            return null;
        }
        try {
            const st = fs.lstatSync(resolved);
            if (!st.isFile() || st.isSymbolicLink()) return null;
            const meta = findAssetMetadataInManifest(raw, st.size);
            const etag = meta.sha256
                ? `"${meta.sha256}"`
                : `"${st.size}-${Math.trunc(st.mtimeMs)}"`;
            return {
                filename: raw,
                edition: meta.edition || null,
                product: meta.product || null,
                version: meta.version || '',
                filePath: resolved,
                size: st.size,
                mtime: st.mtime,
                etag
            };
        } catch {
            return null;
        }
    }

    function cancelPendingRestart() {
        const hadPending = Boolean(pendingRestart);
        pendingRestart = null;
        if (restartTimer) {
            clearTimeout(restartTimer);
            restartTimer = null;
            restartInFlight = false;
        }
        return { ok: true, cancelled: hadPending };
    }

    return {
        getStatus,
        applyTarballBuffer,
        checkUpstream,
        applyGitPull,
        rollback,
        triggerRestart,
        notifyStreamCountChanged,
        cancelPendingRestart,
        getLatestClientRelease,
        publishClientRelease,
        publishClientReleaseFromFile,
        resolveReleaseAsset,
        listBackups,
        isAllowedRelativePath
    };
}
