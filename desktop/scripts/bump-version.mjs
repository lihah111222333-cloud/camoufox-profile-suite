#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Synchronizes and bumps the Camoufox Studio desktop release version across:
//   - desktop/package.json
//   - desktop/src-tauri/tauri.conf.json
//   - desktop/src-tauri/Cargo.toml
//
// Usage:
//   node desktop/scripts/bump-version.mjs [patch|minor|major|X.Y.Z] [--dry-run] [--quiet]
//   CAMOUFOX_SKIP_VERSION_BUMP=1  -> skip automatic bump
//   CAMOUFOX_RELEASE_BUMP=minor   -> override bump kind (default: patch)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, '..');

const PKG_JSON_PATH = path.join(desktopDir, 'package.json');
const TAURI_CONF_PATH = path.join(desktopDir, 'src-tauri', 'tauri.conf.json');
const CARGO_TOML_PATH = path.join(desktopDir, 'src-tauri', 'Cargo.toml');

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)$/;

export function parseSemver(version) {
    const m = SEMVER_RE.exec(String(version || '').trim());
    if (!m) {
        throw new Error(`Invalid semantic version "${version}" (expected MAJOR.MINOR.PATCH)`);
    }
    return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]) };
}

export function computeNextVersion(currentVersion, bump = 'patch') {
    const mode = String(bump || 'patch').trim();
    if (SEMVER_RE.test(mode)) {
        return mode;
    }
    const { major, minor, patch } = parseSemver(currentVersion);
    if (mode === 'major') return `${major + 1}.0.0`;
    if (mode === 'minor') return `${major}.${minor + 1}.0`;
    if (mode === 'patch') return `${major}.${minor}.${patch + 1}`;
    throw new Error(`Unsupported version bump target "${bump}". Use patch, minor, major, or X.Y.Z.`);
}

export function readCurrentDesktopVersion(baseDesktopDir = desktopDir) {
    const pkg = JSON.parse(fs.readFileSync(path.join(baseDesktopDir, 'package.json'), 'utf8'));
    if (!SEMVER_RE.test(String(pkg.version || ''))) {
        throw new Error(`desktop/package.json has invalid version "${pkg.version}"`);
    }
    return pkg.version;
}

export function writeDesktopVersion(nextVersion, { baseDesktopDir = desktopDir, dryRun = false } = {}) {
    parseSemver(nextVersion);
    const pkgPath = path.join(baseDesktopDir, 'package.json');
    const tauriPath = path.join(baseDesktopDir, 'src-tauri', 'tauri.conf.json');
    const cargoPath = path.join(baseDesktopDir, 'src-tauri', 'Cargo.toml');

    const pkgRaw = fs.readFileSync(pkgPath, 'utf8');
    const pkgNext = pkgRaw.replace(/("version"\s*:\s*")\d+\.\d+\.\d+(")/, `$1${nextVersion}$2`);
    if (pkgNext === pkgRaw && JSON.parse(pkgRaw).version !== nextVersion) {
        throw new Error(`Could not update version in ${pkgPath}`);
    }

    const tauriRaw = fs.readFileSync(tauriPath, 'utf8');
    const tauriNext = tauriRaw.replace(/("version"\s*:\s*")\d+\.\d+\.\d+(")/, `$1${nextVersion}$2`);
    if (tauriNext === tauriRaw && JSON.parse(tauriRaw).version !== nextVersion) {
        throw new Error(`Could not update version in ${tauriPath}`);
    }

    const cargoRaw = fs.readFileSync(cargoPath, 'utf8');
    // Only replace the [package] version line, never dependency versions
    const cargoNext = cargoRaw.replace(
        /(\[package\][\s\S]*?\nversion\s*=\s*")\d+\.\d+\.\d+(")/,
        `$1${nextVersion}$2`
    );
    if (cargoNext === cargoRaw && !/\[package\][\s\S]*?\nversion\s*=\s*"/.test(cargoRaw)) {
        throw new Error(`Could not locate [package] version in ${cargoPath}`);
    }

    if (!dryRun) {
        fs.writeFileSync(pkgPath, pkgNext, 'utf8');
        fs.writeFileSync(tauriPath, tauriNext, 'utf8');
        fs.writeFileSync(cargoPath, cargoNext, 'utf8');
    }

    return { pkgPath, tauriPath, cargoPath };
}

export function bumpDesktopVersion({
    bump = process.env.CAMOUFOX_RELEASE_BUMP || 'patch',
    dryRun = false,
    quiet = false,
    baseDesktopDir = desktopDir
} = {}) {
    const previous = readCurrentDesktopVersion(baseDesktopDir);
    if (['1', 'true'].includes(String(process.env.CAMOUFOX_SKIP_VERSION_BUMP || '').toLowerCase())) {
        if (!quiet) {
            console.log(`[bump-version] Skipped via CAMOUFOX_SKIP_VERSION_BUMP (keeping ${previous}).`);
        }
        return { skipped: true, previous, next: previous };
    }

    const next = computeNextVersion(previous, bump);
    writeDesktopVersion(next, { baseDesktopDir, dryRun });
    if (!quiet) {
        const tag = dryRun ? ' (dry-run)' : '';
        console.log(`[bump-version] Camoufox Studio version: ${previous} -> ${next}${tag}`);
    }
    return { skipped: false, previous, next };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
    const rawArgs = process.argv.slice(2);
    const dryRun = rawArgs.includes('--dry-run');
    const quiet = rawArgs.includes('--quiet');
    const positional = rawArgs.find((a) => !a.startsWith('--'));
    try {
        bumpDesktopVersion({
            bump: positional || process.env.CAMOUFOX_RELEASE_BUMP || 'patch',
            dryRun,
            quiet
        });
    } catch (err) {
        console.error(`[bump-version] ${err?.message || err}`);
        process.exit(1);
    }
}
