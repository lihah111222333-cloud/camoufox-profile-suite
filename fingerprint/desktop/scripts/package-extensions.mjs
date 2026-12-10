#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const _twoUp = path.resolve(__dirname, '..', '..');
const _threeUp = path.resolve(__dirname, '..', '..', '..');
const REPO_ROOT = (!fs.existsSync(path.join(_twoUp, 'package.json')) && fs.existsSync(path.join(_threeUp, 'package.json')))
    ? _threeUp
    : _twoUp;

function resolveExtensionsRoot(repoRoot = REPO_ROOT) {
    const candidates = [
        path.join(repoRoot, 'desktop', 'vendor', 'extensions'),
        path.join(repoRoot, 'fingerprint', 'desktop', 'vendor', 'extensions')
    ];
    for (const c of candidates) {
        if (fs.existsSync(c)) return c;
    }
    return candidates[0];
}

export function listBundledExtensionIds({ repoRoot = REPO_ROOT } = {}) {
    const root = resolveExtensionsRoot(repoRoot);
    if (!fs.existsSync(root)) return [];
    const ids = [];
    for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        if (entry.name.startsWith('.')) continue;
        if (fs.existsSync(path.join(root, entry.name, 'manifest.json'))) {
            ids.push(entry.name);
        }
    }
    return ids.sort();
}

export function packageExtension(extId, {
    repoRoot = REPO_ROOT,
    quiet = false
} = {}) {
    const safeId = String(extId || '').trim();
    if (!safeId) throw new Error('Extension id is required.');
    const extRoot = resolveExtensionsRoot(repoRoot);
    const extDir = path.join(extRoot, safeId);
    const outXpi = path.join(extRoot, `${safeId}.xpi`);

    if (!fs.existsSync(extDir)) {
        throw new Error(`Extension source directory not found: ${extDir}`);
    }

    // 1. Validate manifest.json and syntax-check all top-level JS/MJS files
    const manifestPath = path.join(extDir, 'manifest.json');
    JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    for (const entry of fs.readdirSync(extDir, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        const fullPath = path.join(extDir, entry.name);
        if (entry.name.endsWith('.json')) {
            JSON.parse(fs.readFileSync(fullPath, 'utf8'));
        } else if (/\.(?:m?js|cjs)$/i.test(entry.name)) {
            execFileSync(process.execPath, ['--check', fullPath], { stdio: 'inherit' });
        }
    }

    // 2. Package into zip (.xpi)
    if (fs.existsSync(outXpi)) {
        fs.rmSync(outXpi, { force: true });
    }
    fs.mkdirSync(path.dirname(outXpi), { recursive: true });

    // Use /usr/bin/zip on mac / linux
    execFileSync('/usr/bin/zip', ['-q', '-r', '-9', outXpi, '.'], {
        cwd: extDir,
        stdio: 'inherit'
    });

    const stat = fs.statSync(outXpi);
    if (!quiet) {
        console.log(`[package-extensions] Packaged: ${outXpi} (${stat.size} bytes)`);
    }

    return outXpi;
}

export function packageGoogleQrSmsHelper({
    repoRoot = REPO_ROOT,
    quiet = false
} = {}) {
    return packageExtension('google-qr-sms-helper', { repoRoot, quiet });
}

export function packageAllExtensions({
    repoRoot = REPO_ROOT,
    quiet = false
} = {}) {
    const ids = listBundledExtensionIds({ repoRoot });
    return ids.map((id) => ({
        id,
        xpi: packageExtension(id, { repoRoot, quiet })
    }));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    packageAllExtensions();
}
