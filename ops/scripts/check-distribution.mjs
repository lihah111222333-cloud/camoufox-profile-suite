import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = fs.realpathSync.native(process.cwd());
const gitEnv = { ...process.env, GIT_NO_REPLACE_OBJECTS: '1' };
const openApiPath = 'docs/openapi-default.json';
export const BLOCKED_RELEASE_TAG = 'v1.0.0';
const blockedReleaseTag = BLOCKED_RELEASE_TAG;
export const CORE_RELEASE_TAG_RE = /^core-v(\d+\.\d+\.\d{2,})$/;
export const PRODUCT_RELEASE_TAG_RE = /^([a-z0-9-]+)-v(\d+\.\d+\.\d+)$/;
const captureMetadata = ['traffic.ndjson', 'attribution-index.json'];
const requiredDesktopRuntimeModules = [
    'fingerprint/desktop/telemetry.mjs',
    'fingerprint/desktop/log-collector.mjs',
    'fingerprint/desktop/browser-telemetry.mjs',
    'fingerprint/desktop/browser-popup.mjs',
    'fingerprint/desktop/netd-bridge.mjs',
    'fingerprint/desktop/camera-fingerprint.mjs'
];
const privateNames = new Set([
    'email.txt', 'gmlogin.txt', 'results.json', 'summary.json', 'profiles.json',
    'profile.json', 'storage-state.json', ...captureMetadata,
    'camoufox-audit-report.json', 'sslkeylog.txt', '_shared_sslkeylog.txt', 'pre-tls-wire.log'
]);

function git(args, { showOutput = false, allowMissing = false } = {}) {
    const result = spawnSync('git', args, {
        cwd: root,
        env: gitEnv,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        stdio: showOutput ? 'inherit' : 'pipe'
    });
    if (allowMissing && result.status === 1) return '';
    if (result.status !== 0) throw new Error(`Git ${args[0]} failed.`);
    return result.stdout;
}

async function storagePaths() {
    const { loadApplicationEnvironment } = await import('../../fingerprint/src/utils/private-env.js');
    const { getDefaultProfilesDirectory, getStateDirectory } = await import('../../fingerprint/src/utils/state-paths.js');
    const env = loadApplicationEnvironment({ env: { ...process.env }, readOnly: true });
    const storageDir = getDefaultProfilesDirectory(env);
    const roots = new Set();
    const configuredPaths = [getStateDirectory(), storageDir, env.CAMOUFOX_PROFILES_DIR];
    for (const configured of configuredPaths.filter(Boolean)) {
        const absolute = path.resolve(configured);
        roots.add(absolute);
        roots.add(canonicalPath(absolute));
    }
    const relativeRoots = [...roots].map((directory) => path.relative(root, directory));
    if (relativeRoots.includes('')) {
        throw new Error('Move application state and Camoufox profiles out of the repository root before distributing files.');
    }
    return relativeRoots
        .filter((directory) => directory !== '..' && !directory.startsWith(`..${path.sep}`) && !path.isAbsolute(directory))
        .map((directory) => directory.split(path.sep).join('/'));
}

function canonicalPath(absolute) {
    try {
        // The native implementation returns the actual spelling on case-insensitive volumes.
        return fs.realpathSync.native(absolute);
    } catch (error) {
        if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR') throw error;
        const parent = path.dirname(absolute);
        if (parent === absolute) return absolute;
        return path.join(canonicalPath(parent), path.basename(absolute));
    }
}

function insideStorage(file, stores) {
    if (stores.length === 0) return false;
    const belongsTo = (candidate) => stores.some((directory) =>
        candidate === directory || candidate.startsWith(`${directory}/`));
    if (belongsTo(file)) return true;
    const actual = path.relative(root, canonicalPath(path.resolve(root, file))).split(path.sep).join('/');
    return belongsTo(actual);
}

function isPrivatePath(file) {
    if (file === '.env.example') return false;

    const name = path.posix.basename(file).toLowerCase();
    return privateNames.has(name)
        || /(?:^|\/)(?:logs|data|profiles|\.gpm|gpm-data|\.native|(?:results|summary)\.json\.lock|traffic\/(?:payloads|\.private))\//i.test(file)
        || /(?:^|\/)payloads\/(?:\.pending-)?(?:req|res|ws)-[1-9]\d*-[a-f\d]{12}\.(?:json|txt|bin)(?:\.tmp)?$/i.test(file)
        || /(?:^|\/)config\/proxies\.txt$/i.test(file)
        || /\.(?:env|emv)(?:\.|$)|\.(?:har|log|tgz)$|\.moz_log/.test(name);
}

function hasCaptureMetadata(file) {
    const parts = file.split('/');
    return parts.slice(0, -1).some((part, index) => {
        if (!/^(?:payloads|\.private)$/i.test(part)) return false;
        const captureRoot = path.join(root, ...parts.slice(0, index));
        return captureMetadata.some((marker) => fs.existsSync(path.join(captureRoot, marker)));
    });
}

function hasRegistryCredentials(contents) {
    for (const line of contents.split(/[\r\n]+/)) {
        const match = /^([^#;][^=]*?)\s*=\s*(.*)$/.exec(line.trim());
        if (!match) continue;

        let key = match[1];
        if (/^".*"$/.test(key)) {
            try {
                key = JSON.parse(key);
            } catch {
                return true;
            }
        }
        key = key.replace(/^'(.*)'$/, '$1').trim();
        const value = match[2].trim();
        if (!value || /^(?:\$\{[A-Z_]\w*\??\}|(['"])\$\{[A-Z_]\w*\??\}\1)(?:\s+[;#].*)?$/i.test(value)) continue;
        const setting = key.slice(key.lastIndexOf(':') + 1);
        if (setting.includes('${') || /^(?:_authToken|_auth|_password|username|cert|key)(?:\[\])?$/i.test(setting)) return true;
        if (/^(?:[^:]+:)?(?:registry|proxy|https-proxy)$/i.test(key) && /:\/\/[^/\s]*@/.test(value)) return true;
    }
    return false;
}

function sensitiveCommitFile(file) {
    return new Error(`Sensitive file would be included in the commit: ${JSON.stringify(file)}`);
}

function checkOpenApiExamples(contents) {
    const message = `Use synthetic identifiers and credential placeholders in ${openApiPath}.`;
    let safe;
    try {
        const specification = JSON.parse(contents);
        const responseExample = (route) => specification.paths[route].post.responses['200'].content['application/json'].example;
        const requestExample = (route) => specification.paths[route].post.requestBody.content['application/json'].example;
        const profile = responseExample('/api/profile/detail');
        const browser = responseExample('/api/browser/openBrowser');
        const proxies = [
            profile.proxy,
            requestExample('/api/profile/advancedCreateProfile').proxy,
            requestExample('/api/profile/updateProfileBaseProxy'),
            requestExample('/api/proxy/proxyDetect'),
            requestExample('/api/proxy/createBaseProxy')
        ];
        const cookies = JSON.parse(profile.cookie);
        const schemas = specification.components.schemas;
        const token = schemas.login_with_token.properties.token.example;
        const profilePasswords = ['local_storage_import', 'cookies_import', 'cookie_robot_start', 'browser_profile_start']
            .map((name) => schemas[name]?.properties?.browserProfilePassword?.example);
        const identifierPattern = /\b(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})\b/gi;
        const fixedIds = JSON.stringify(specification).match(identifierPattern) ?? [];
        safe = fixedIds.every((identifier) => /^0+(?:[-:]0+)*$/.test(identifier)) &&
            profile.fingerprint.computerName === 'REPLACE_WITH_COMPUTER_NAME' &&
            profile.fingerprint.macAddr === '00:00:00:00:00:00' &&
            profile.fingerprint.modelName === 'REPLACE_WITH_MODEL_NAME' &&
            profile.sk === 'REPLACE_WITH_SECRET_KEY' && token === 'REPLACE_WITH_API_TOKEN' &&
            profilePasswords.every((value) => value === undefined || value === 'REPLACE_WITH_BROWSER_PROFILE_PASSWORD') &&
            cookies.every((cookie) => cookie.domain === 'example.invalid' && cookie.value === 'REPLACE_WITH_COOKIE_VALUE') &&
            proxies.every((proxy) => proxy.host === '192.0.2.10' &&
                proxy.proxyUsername === 'REPLACE_WITH_PROXY_USERNAME' && proxy.proxyPassword === 'REPLACE_WITH_PROXY_PASSWORD') &&
            browser.ws === 'ws://example.invalid:9222/devtools/browser/00000000-0000-0000-0000-000000000000' &&
            browser.port === 9222 && browser.pid === 0 && browser.seq === 0;
    } catch {
        throw new Error(message);
    }
    if (!safe) throw new Error(message);
}

function checkFileContents(file, readContents, sensitiveFileError) {
    const registryConfig = path.posix.basename(file).toLowerCase() === '.npmrc';
    if (file !== openApiPath && !registryConfig) return;
    const contents = readContents();
    if (contents === undefined) return;
    if (file === openApiPath) checkOpenApiExamples(contents);
    else if (hasRegistryCredentials(contents)) throw sensitiveFileError(file);
}

function checkGitFiles(stores, staged) {
    const args = ['ls-files', '-z', '--cached'];
    if (!staged) args.push('--others', '--exclude-standard');
    for (const file of git(args).split('\0').filter(Boolean)) {
        if (insideStorage(file, stores)) {
            if (staged) throw sensitiveCommitFile(file);
            continue;
        }
        if (isPrivatePath(file) || hasCaptureMetadata(file)) throw sensitiveCommitFile(file);
        checkFileContents(file, () => {
            if (staged) return git(['cat-file', 'blob', `:${file}`]);
            const stat = fs.lstatSync(file, { throwIfNoEntry: false });
            if (stat && !stat.isFile()) throw sensitiveCommitFile(file);
            return stat ? fs.readFileSync(file, 'utf8') : undefined;
        }, sensitiveCommitFile);
    }
}

function resolveCommit(ref) {
    return git(['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`]).trim();
}

function checkSourceTree(stores, commit) {
    const files = git(['ls-tree', '-rz', '--name-only', '--full-tree', commit]).split('\0').filter(Boolean);
    const sensitiveSourceFile = (file) => new Error(`Sensitive file in the source archive: ${JSON.stringify(file)}`);
    // Git archives are built from the selected commit tree. Check the tree's exact
    // paths and blobs even when the worktree or index has newer changes.
    for (const file of files) {
        if (isPrivatePath(file) || insideStorage(file, stores)) throw sensitiveSourceFile(file);
        checkFileContents(file, () => git(['cat-file', 'blob', `${commit}:${file}`]), sensitiveSourceFile);
    }
}

export function parseReleaseTag(tag) {
    const text = String(tag || '').trim();
    if (!text) {
        return { kind: 'empty', tag: '' };
    }
    if (text === blockedReleaseTag) {
        return { kind: 'blocked', tag: text };
    }
    if (text.startsWith('core-v')) {
        const coreMatch = CORE_RELEASE_TAG_RE.exec(text);
        if (!coreMatch) {
            return { kind: 'invalid-core', tag: text };
        }
        return { kind: 'core', tag: text, version: coreMatch[1] };
    }
    const productMatch = PRODUCT_RELEASE_TAG_RE.exec(text);
    if (productMatch) {
        return {
            kind: 'product',
            tag: text,
            productId: productMatch[1],
            version: productMatch[2]
        };
    }
    return { kind: 'legacy', tag: text };
}

export function validateReleaseTagMetadata(tag, { readFile }) {
    const parsed = parseReleaseTag(tag);
    if (parsed.kind === 'blocked') {
        throw new Error(`${blockedReleaseTag} retains historical OpenAPI example data. Choose a new version and tag. See GITHUB_SETUP.md.`);
    }
    if (parsed.kind === 'empty') {
        throw new Error('Provide an existing local release tag.');
    }
    if (parsed.kind === 'invalid-core') {
        throw new Error(`Invalid core release tag "${parsed.tag}" (expected core-vMAJOR.MINOR.PP, e.g. core-v1.0.192).`);
    }

    if (parsed.kind === 'core') {
        const rawVersion = readFile('VERSION');
        const expectedVersion = typeof rawVersion === 'string' ? rawVersion.trim() : '';
        if (!expectedVersion || !/^\d+\.\d+\.\d{2,}$/.test(expectedVersion)) {
            throw new Error('The release commit must contain a valid VERSION file for a core-v* tag.');
        }
        const expectedTag = `core-v${expectedVersion}`;
        if (parsed.tag !== expectedTag) {
            throw new Error(`Core release tag must be ${expectedTag} (got ${parsed.tag}).`);
        }
        return { kind: 'core', tag: parsed.tag, version: expectedVersion };
    }

    if (parsed.kind === 'product') {
        const manifestRel = `products/${parsed.productId}/product.manifest.json`;
        const rawManifest = readFile(manifestRel);
        if (typeof rawManifest !== 'string' || !rawManifest.trim()) {
            throw new Error(`Missing product manifest ${manifestRel} for release tag ${parsed.tag}.`);
        }
        let manifest;
        try {
            manifest = JSON.parse(rawManifest);
        } catch {
            throw new Error(`Invalid JSON in product manifest ${manifestRel} for release tag ${parsed.tag}.`);
        }
        if (manifest?.id && manifest.id !== parsed.productId) {
            throw new Error(`Product manifest ${manifestRel} declares id "${manifest.id}", expected "${parsed.productId}".`);
        }
        const expectedVersion = typeof manifest?.version === 'string' ? manifest.version.trim() : '';
        if (!expectedVersion || !/^\d+\.\d+\.\d+$/.test(expectedVersion)) {
            throw new Error(`Product manifest ${manifestRel} must contain a valid semver version.`);
        }
        const expectedTag = `${parsed.productId}-v${expectedVersion}`;
        if (parsed.tag !== expectedTag) {
            throw new Error(`Product release tag must be ${expectedTag} (got ${parsed.tag}).`);
        }
        return { kind: 'product', tag: parsed.tag, productId: parsed.productId, version: expectedVersion };
    }

    // Legacy `v${rootPkg.version}` format
    let version;
    try {
        const rawPkg = readFile('package.json');
        if (typeof rawPkg !== 'string') throw new Error('missing');
        ({ version } = JSON.parse(rawPkg));
    } catch {
        throw new Error('The release commit must contain a valid package.json.');
    }
    const expectedTag = `v${version}`;
    if (parsed.tag !== expectedTag) {
        throw new Error(`Release tag must be ${expectedTag}.`);
    }
    return { kind: 'legacy', tag: parsed.tag, version };
}

export async function checkReleaseTag(tag, expectedCommit) {
    if (tag === blockedReleaseTag) {
        throw new Error(`${blockedReleaseTag} retains historical OpenAPI example data. Choose a new version and tag. See GITHUB_SETUP.md.`);
    }
    if (!tag) throw new Error('Provide an existing local release tag.');

    const tagObject = git(['show-ref', '--verify', '--hash', '--', `refs/tags/${tag}`]).trim();
    const commit = resolveCommit(tagObject);
    if (expectedCommit !== undefined && commit !== resolveCommit(expectedCommit)) {
        throw new Error('The release tag does not point to the expected commit.');
    }

    const readCommitFile = (relPath) => {
        try {
            return git(['cat-file', 'blob', `${commit}:${relPath}`]);
        } catch {
            return null;
        }
    };
    validateReleaseTagMetadata(tag, { readFile: readCommitFile });

    checkSourceTree(await storagePaths(), commit);
    console.log(tagObject);
}

function checkInitialPushHistory(stores, ref) {
    if (git(['rev-parse', '--is-shallow-repository']).trim() === 'true') {
        throw new Error('Inspect the full branch history before its first push to a new remote.');
    }
    const commit = git(
        ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref ?? 'HEAD'}^{commit}`],
        { allowMissing: ref === undefined }
    ).trim();
    if (!commit) return;

    // A first push sends every reachable parent. Check each distinct tree and
    // only read a known sensitive file's contents once per path type and blob.
    const trees = new Set(git(['rev-list', '--no-commit-header', '--format=%T', commit, '--']).trim().split('\n'));
    const checkedPaths = new Set();
    const checkedContents = new Set();
    const sensitiveHistoryFile = (file) =>
        new Error(`Sensitive file in the first-push history: ${JSON.stringify(file)}. See GITHUB_SETUP.md.`);
    for (const tree of trees) {
        const entries = git(['ls-tree', '-rz', '--full-tree', tree]).split('\0').filter(Boolean);
        for (const entry of entries) {
            const separator = entry.indexOf('\t');
            const file = entry.slice(separator + 1);
            if (!checkedPaths.has(file)) {
                if (isPrivatePath(file) || insideStorage(file, stores)) throw sensitiveHistoryFile(file);
                checkedPaths.add(file);
            }
            try {
                checkFileContents(file, () => {
                    const [, , objectId] = entry.slice(0, separator).split(' ');
                    const key = `${path.posix.basename(file).toLowerCase()}:${objectId}`;
                    if (checkedContents.has(key)) return undefined;
                    checkedContents.add(key);
                    return git(['cat-file', 'blob', objectId]);
                }, sensitiveHistoryFile);
            } catch (error) {
                if (file !== openApiPath) throw error;
                throw new Error('The branch retains earlier OpenAPI examples. See GITHUB_SETUP.md before its first push to a new remote.');
            }
        }
    }
}

function packageManifest() {
    return JSON.parse(fs.readFileSync('package.json', 'utf8'));
}

function allowedFiles({ files }) {
    const result = new Set(['package.json']);
    for (const entry of files) {
        const file = typeof entry === 'string' ? entry.replace(/^\//, '') : '';
        if (!/^[\w.-]+(?:\/[\w.-]+)*$/.test(file) || !entry.includes('/') ||
            file.split('/').some((part) => part === '.' || part === '..') || result.has(file)) {
            throw new Error(`Expected an exact package path: ${JSON.stringify(entry)}`);
        }
        result.add(file);
    }
    return result;
}

function checkDesktopRuntimeModules() {
    const desktopDir = path.join(root, 'fingerprint', 'desktop');
    if (!fs.existsSync(desktopDir)) return;
    for (const rel of requiredDesktopRuntimeModules) {
        const abs = path.join(root, rel);
        const stat = fs.lstatSync(abs, { throwIfNoEntry: false });
        if (!stat?.isFile()) {
            throw new Error(`Missing required desktop runtime module for distribution: ${JSON.stringify(rel)}`);
        }
    }
}

function checkPackage(stores) {
    const publicFiles = allowedFiles(packageManifest());
    // npm can include top-level README, license and copying files automatically.
    for (const file of fs.readdirSync(root)) {
        if (/^(?:readme|licen[cs]e|copying)(?:\..*[^~$])?$/i.test(file) && !publicFiles.has(file)) {
            throw new Error(`Review the additional file that npm would include: ${JSON.stringify(file)}`);
        }
    }
    for (const file of publicFiles) {
        const stat = fs.lstatSync(file, { throwIfNoEntry: false });
        if (isPrivatePath(file) || insideStorage(file, stores) ||
            !stat?.isFile() || fs.realpathSync.native(file) !== path.join(root, file)) {
            throw new Error(`Expected an allowed public file for packaging: ${JSON.stringify(file)}`);
        }
        if (file === openApiPath) checkOpenApiExamples(fs.readFileSync(file, 'utf8'));
    }
    checkDesktopRuntimeModules();
}

function checkPackReport() {
    // npm pack --json lists entries read from the generated tar, including implicit files.
    const reports = JSON.parse(fs.readFileSync(0, 'utf8'));
    const report = Array.isArray(reports) && reports.length === 1 ? reports[0] : null;
    const manifest = packageManifest();
    const filename = `${manifest.name.replace(/^@/, '').replace('/', '-')}-${manifest.version}.tgz`;
    if (report?.name !== manifest.name || report.version !== manifest.version ||
        report.filename !== filename || !/^[a-z\d_.+-]+\.tgz$/i.test(filename) || !Array.isArray(report.files)) {
        throw new Error('Expected one npm archive for the current package and version.');
    }
    const remaining = allowedFiles(manifest);
    for (const entry of report.files) {
        if (!remaining.delete(entry?.path)) {
            throw new Error(`Unexpected npm archive member: ${JSON.stringify(entry?.path)}`);
        }
    }
    if (remaining.size !== 0) {
        throw new Error(`Missing npm archive member: ${JSON.stringify(remaining.values().next().value)}`);
    }
    const stat = fs.lstatSync(filename, { throwIfNoEntry: false });
    if (!stat?.isFile()) throw new Error('Expected the generated npm archive in the package root.');
    const digest = createHash('sha512').update(fs.readFileSync(filename)).digest('base64');
    if (report.integrity !== `sha512-${digest}`) throw new Error('npm archive does not match its pack report.');
    console.log(filename);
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
    try {
        switch (process.argv[2]) {
            case 'stage': {
                const stores = await storagePaths();
                checkGitFiles(stores, true);
                checkGitFiles(stores, false);
                git(['add', '--', '.', ...stores.map((directory) => `:(top,literal,exclude)${directory}`)], { showOutput: true });
                checkGitFiles(stores, true);
                break;
            }
            case 'index':
                checkGitFiles(await storagePaths(), true);
                break;
            case 'source':
                checkSourceTree(await storagePaths(), resolveCommit(process.argv[3] ?? 'HEAD'));
                break;
            case 'history':
                checkInitialPushHistory(await storagePaths(), process.argv[3]);
                break;
            case 'pack':
                checkPackage(await storagePaths());
                break;
            case 'archive':
                checkPackReport();
                break;
            case 'tag':
                await checkReleaseTag(process.argv[3], process.argv[4]);
                break;
            default:
                throw new Error('Use stage, index, source, history, pack, archive or tag to check files before distribution.');
        }
    } catch (error) {
        console.error(error.message);
        process.exitCode = 1;
    }
}
