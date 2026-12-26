#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// L4 Product Security Gate (G1 Compile/Policy Interlock, G2 Frontend Byte Scan,
// G3 Archive & Allowlist Audit, G4 Isolated Cold-Start & Disabled Route Probe)
// plus 4-case negative mutation self-test (`--self-test`).
//
// Usage:
//   node ops/scripts/product-security-gate.mjs --product <id> [--frontend-dir <dir>] [--artifact <tarball-or-dir>] [--probe] [--json]
//   node ops/scripts/product-security-gate.mjs --self-test [--json]

import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    loadProductManifest,
    readCoreVersion,
    resolveProductId,
    validateProductManifest
} from './product-manifest.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');
export const REPO_ROOT = (
    !fs.existsSync(path.join(_oneUp, 'package.json'))
    && fs.existsSync(path.join(_twoUp, 'package.json'))
) ? _twoUp : _oneUp;

export const DEFAULT_G4_PROBE_TIMEOUT_MS = 10_000;
const DEV_SERVER_MARKERS = Object.freeze(['/@vite/client', '/@react-refresh']);
const NPM_PACKAGE_NAME_RE = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;

export function isNpmSdkProduct(manifest) {
    return Boolean(Array.isArray(manifest?.targets) && manifest.targets.includes('npm-sdk'));
}

// ---------------------------------------------------------------------------
// Glob matching helpers (zero external deps)
// ---------------------------------------------------------------------------

export function globToRegExp(rawPattern) {
    const pattern = String(rawPattern || '').trim().replace(/\\/g, '/').replace(/^\/+/, '');
    let out = '^';
    let i = 0;
    while (i < pattern.length) {
        const ch = pattern[i];
        if (ch === '*') {
            if (pattern[i + 1] === '*') {
                if (pattern[i + 2] === '/') {
                    out += '(?:.+/)?';
                    i += 3;
                    continue;
                }
                out += '.*';
                i += 2;
                continue;
            }
            out += '[^/]*';
            i += 1;
            continue;
        }
        if (ch === '?') {
            out += '[^/]';
            i += 1;
            continue;
        }
        if (/[.+^${}()|[\]\\]/.test(ch)) {
            out += `\\${ch}`;
        } else {
            out += ch;
        }
        i += 1;
    }
    out += '$';
    return new RegExp(out);
}

export function matchGlob(relPath, pattern) {
    const norm = String(relPath || '').trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
    if (!norm) return false;
    return globToRegExp(pattern).test(norm);
}

export function matchesForbiddenArchiveGlob(relPath, globs = []) {
    const norm = String(relPath || '').trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
    if (!norm) return null;
    const candidates = [norm];
    const strippedPkg = norm.startsWith('package/') ? norm.slice('package/'.length) : null;
    if (strippedPkg) {
        candidates.push(strippedPkg);
    }
    for (const base of [norm, ...(strippedPkg ? [strippedPkg] : [])]) {
        // Tarballs flatten ops/cloud-server/* -> cloud-server/* and fingerprint/{desktop,src,shared}/* -> {desktop,src,shared}/*
        if (base.startsWith('desktop/') || base.startsWith('src/') || base.startsWith('shared/')) {
            candidates.push(`fingerprint/${base}`);
        }
        if (base.startsWith('cloud-server/')) {
            candidates.push(`ops/${base}`);
        }
    }
    for (const pattern of globs) {
        for (const cand of candidates) {
            if (matchGlob(cand, pattern)) {
                return pattern;
            }
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// G1: Compile-Time Policy & Manifest Interlock
// ---------------------------------------------------------------------------

export function runG1ManifestInterlock({
    product = null,
    manifest = null,
    manifestPath = null,
    repoRoot = REPO_ROOT
} = {}) {
    const violations = [];
    let resolvedManifest = manifest;
    let resolvedProductId = product ? String(product).trim() : (manifest?.id || null);

    try {
        if (!resolvedManifest) {
            if (manifestPath) {
                resolvedManifest = JSON.parse(fs.readFileSync(path.resolve(manifestPath), 'utf8'));
                resolvedProductId = resolvedManifest?.id || resolvedProductId;
            } else {
                resolvedManifest = loadProductManifest(product, { repoRoot });
                resolvedProductId = resolvedManifest?.id || resolvedProductId;
            }
        }
    } catch (err) {
        return {
            layer: 'L4',
            gateId: 'g1_manifest_interlock',
            passed: false,
            actual: 'manifest_load_error',
            threshold: '0 policy violations',
            culprit: {
                product: resolvedProductId,
                violations: [err?.message || String(err)],
                summary: err?.message || String(err)
            }
        };
    }

    const coreVersion = readCoreVersion(repoRoot);
    const schemaCheck = validateProductManifest(resolvedManifest, {
        repoRoot,
        coreVersion,
        expectedId: resolvedProductId || undefined
    });
    if (!schemaCheck.ok) {
        for (const errMsg of schemaCheck.errors) {
            violations.push(`schema: ${errMsg}`);
        }
    }

    const isSdk = isNpmSdkProduct(resolvedManifest);

    // Strict G1 npm-sdk interlock (zero desktop/cloud runtime, single project extension, valid npm package name)
    if (isSdk) {
        const pkgName = String(resolvedManifest?.npmPackageName || '').trim();
        if (!pkgName || !NPM_PACKAGE_NAME_RE.test(pkgName)) {
            violations.push(`npm-sdk interlock violation: invalid or missing npmPackageName (${JSON.stringify(resolvedManifest?.npmPackageName)})`);
        }
        if (resolvedManifest.desktop !== null) {
            violations.push('npm-sdk interlock violation: desktop must be null');
        }
        if (resolvedManifest.cloud !== null) {
            violations.push('npm-sdk interlock violation: cloud must be null');
        }
        if (resolvedManifest.frontend !== null) {
            violations.push('npm-sdk interlock violation: frontend must be null');
        }
        const exts = Array.isArray(resolvedManifest.extensions) ? resolvedManifest.extensions : [];
        if (exts.length !== 1) {
            violations.push(`npm-sdk interlock violation: extensions must contain exactly 1 project extension (found ${exts.length})`);
        }
        if (resolvedManifest.executionPolicy !== 'cloud_only') {
            violations.push(`npm-sdk interlock violation: executionPolicy must be "cloud_only" (got ${JSON.stringify(resolvedManifest.executionPolicy)})`);
        }
        const features = resolvedManifest.features || {};
        if (features.localProfiles !== false) {
            violations.push('npm-sdk interlock violation: features.localProfiles must be false');
        }
        if (features.adminConsole !== false) {
            violations.push('npm-sdk interlock violation: features.adminConsole must be false');
        }
        if (features.rawSecretReveal !== false) {
            violations.push('npm-sdk interlock violation: features.rawSecretReveal must be false');
        }
        if (features.farmAutomation !== false) {
            violations.push('npm-sdk interlock violation: features.farmAutomation must be false');
        }
    } else if (resolvedManifest?.executionPolicy === 'cloud_only') {
        // Strict G1 cloud_only interlock (cloud-bundle)
        const cloud = resolvedManifest.cloud || {};
        const features = resolvedManifest.features || {};
        if (cloud.mountAdminRoutes !== false) {
            violations.push('cloud_only interlock violation: cloud.mountAdminRoutes must be false');
        }
        if (cloud.mountLocalSyncRoutes !== false) {
            violations.push('cloud_only interlock violation: cloud.mountLocalSyncRoutes must be false');
        }
        if (cloud.allowRawSecretReveal !== false) {
            violations.push('cloud_only interlock violation: cloud.allowRawSecretReveal must be false');
        }
        if (resolvedManifest.desktop !== null && resolvedManifest.desktop?.thinShell !== true) {
            violations.push('cloud_only interlock violation: desktop must be null (or thinShell: true)');
        }
        if (features.localProfiles !== false) {
            violations.push('cloud_only interlock violation: features.localProfiles must be false');
        }
        if (features.adminConsole !== false) {
            violations.push('cloud_only interlock violation: features.adminConsole must be false');
        }
        if (features.rawSecretReveal !== false) {
            violations.push('cloud_only interlock violation: features.rawSecretReveal must be false');
        }
    }

    // Strict G1 desktop mutual-exclusion Cargo feature interlock
    if (resolvedManifest?.desktop !== null && resolvedManifest?.desktop !== undefined) {
        const cargoFeatures = Array.isArray(resolvedManifest.desktop.cargoFeatures)
            ? resolvedManifest.desktop.cargoFeatures
            : [];
        const productFeatures = cargoFeatures.filter((f) => /^product-[a-z0-9-]+$/.test(String(f)));
        if (productFeatures.length !== 1) {
            violations.push(
                `desktop interlock violation: desktop.cargoFeatures must contain exactly 1 product-* feature (found ${productFeatures.length}: [${productFeatures.join(', ')}])`
            );
        }
    }

    const passed = violations.length === 0;
    return {
        layer: 'L4',
        gateId: 'g1_manifest_interlock',
        passed,
        actual: violations.length,
        threshold: '0 violations',
        culprit: {
            product: resolvedManifest?.id || resolvedProductId,
            executionPolicy: resolvedManifest?.executionPolicy || null,
            violations,
            summary: passed
                ? `${resolvedManifest?.id}: manifest & compile-time policy interlock OK`
                : violations.slice(0, 4).join('; ')
        }
    };
}

// ---------------------------------------------------------------------------
// G2: Frontend Output Byte Scan
// ---------------------------------------------------------------------------

function walkDirWithSymlinks(rootDir, currentDir = rootDir, acc = []) {
    if (!fs.existsSync(currentDir)) return acc;
    for (const ent of fs.readdirSync(currentDir, { withFileTypes: true })) {
        const full = path.join(currentDir, ent.name);
        const rel = path.relative(rootDir, full).replace(/\\/g, '/');
        const lstat = fs.lstatSync(full);
        if (lstat.isSymbolicLink()) {
            acc.push({ rel, full, type: 'symlink' });
        } else if (lstat.isDirectory()) {
            walkDirWithSymlinks(rootDir, full, acc);
        } else if (lstat.isFile()) {
            acc.push({ rel, full, type: 'file' });
        } else {
            acc.push({ rel, full, type: 'other' });
        }
    }
    return acc;
}

export function runG2FrontendScan({
    manifest,
    frontendDir = null,
    extractedArtifactDir = null,
    repoRoot = REPO_ROOT
} = {}) {
    if (!manifest) {
        throw new Error('runG2FrontendScan requires a loaded product manifest');
    }

    if (manifest.frontend === null && !frontendDir) {
        return {
            layer: 'L4',
            gateId: 'g2_frontend_scan',
            passed: true,
            skipped: true,
            actual: 'skipped (frontend=null)',
            threshold: '0 markers / 0 maps / 0 symlinks',
            culprit: {
                product: manifest.id,
                summary: `${manifest.id}: headless product (frontend=null), G2 skipped`
            }
        };
    }

    let targetDir = null;
    if (frontendDir) {
        targetDir = path.resolve(frontendDir);
    } else if (extractedArtifactDir && fs.existsSync(path.join(extractedArtifactDir, 'cloud-server', 'public-app'))) {
        targetDir = path.join(extractedArtifactDir, 'cloud-server', 'public-app');
    } else if (manifest.frontend?.outDir) {
        const candidate = path.resolve(repoRoot, 'fingerprint', 'desktop', manifest.frontend.outDir);
        if (fs.existsSync(candidate)) {
            targetDir = candidate;
        } else if (manifest.id === 'platform-studio' && fs.existsSync(path.resolve(repoRoot, 'fingerprint', 'desktop', 'dist'))) {
            targetDir = path.resolve(repoRoot, 'fingerprint', 'desktop', 'dist');
        } else {
            targetDir = candidate;
        }
    }

    if (!targetDir || !fs.existsSync(targetDir)) {
        return {
            layer: 'L4',
            gateId: 'g2_frontend_scan',
            passed: false,
            actual: 'missing_frontend_dir',
            threshold: '0 markers / 0 maps / 0 symlinks',
            culprit: {
                product: manifest.id,
                frontendDir: targetDir,
                violations: [`Frontend output directory not found: ${targetDir}`],
                summary: `Frontend output directory not found: ${targetDir}`
            }
        };
    }

    const entries = walkDirWithSymlinks(targetDir);
    const forbiddenMarkers = Array.isArray(manifest.securityGate?.forbiddenFrontendMarkers)
        ? manifest.securityGate.forbiddenFrontendMarkers.filter((m) => typeof m === 'string' && m.length > 0)
        : [];

    const violations = [];
    let scannedFiles = 0;

    if (entries.filter((e) => e.type === 'file').length === 0) {
        violations.push(`Frontend output directory is empty: ${targetDir}`);
    }

    for (const item of entries) {
        if (item.type === 'symlink') {
            violations.push(`symlink forbidden in frontend output: ${item.rel}`);
            continue;
        }
        if (item.type !== 'file') {
            violations.push(`non-regular file forbidden in frontend output: ${item.rel}`);
            continue;
        }
        scannedFiles += 1;
        if (item.rel.toLowerCase().endsWith('.map')) {
            violations.push(`sourcemap forbidden in frontend output: ${item.rel}`);
        }
        const buf = fs.readFileSync(item.full);
        const text = buf.toString('utf8');
        for (const devMarker of DEV_SERVER_MARKERS) {
            if (text.includes(devMarker)) {
                violations.push(`dev-server marker "${devMarker}" found in ${item.rel}`);
            }
        }
        for (const marker of forbiddenMarkers) {
            if (text.includes(marker) || buf.includes(Buffer.from(marker, 'utf8'))) {
                violations.push(`forbidden marker "${marker}" found in ${item.rel}`);
            }
        }
    }

    const passed = violations.length === 0;
    return {
        layer: 'L4',
        gateId: 'g2_frontend_scan',
        passed,
        actual: violations.length,
        threshold: '0 violations',
        culprit: {
            product: manifest.id,
            frontendDir: targetDir,
            scannedFiles,
            markerCount: forbiddenMarkers.length,
            violations,
            summary: passed
                ? `${manifest.id}: ${scannedFiles} frontend file(s) clean (0 symlinks, 0 .map, 0 forbidden markers)`
                : violations.slice(0, 5).join('; ')
        }
    };
}

// ---------------------------------------------------------------------------
// G3: Archive & Directory Allowlist + Syntax Audit
// ---------------------------------------------------------------------------

function isTarballPath(artifactPath) {
    const lower = String(artifactPath || '').toLowerCase();
    return lower.endsWith('.tar.gz') || lower.endsWith('.tgz');
}

function inspectTarArchiveEntries(tarPath) {
    const tzf = execFileSync('tar', ['-tzf', tarPath], {
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe']
    });
    const tvzf = execFileSync('tar', ['-tvzf', tarPath], {
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe']
    });
    const rawNames = tzf.split('\n').filter((l) => l.length > 0);
    const verboseLines = tvzf.split('\n').filter((l) => l.length > 0);
    const entries = [];
    for (let i = 0; i < rawNames.length; i += 1) {
        const raw = rawNames[i].replace(/^\.\//, '');
        const vLine = verboseLines[i] || '';
        const typeChar = vLine ? vLine[0] : '?';
        entries.push({ rel: raw, typeChar });
    }
    return entries;
}

export function runG3ArchiveAudit({
    manifest,
    artifactPath,
    extractedDir = null
} = {}) {
    if (!manifest) {
        throw new Error('runG3ArchiveAudit requires a loaded product manifest');
    }
    if (!artifactPath) {
        return {
            layer: 'L4',
            gateId: 'g3_archive_audit',
            passed: true,
            skipped: true,
            actual: 'skipped (no --artifact)',
            threshold: '0 violations',
            culprit: {
                product: manifest.id,
                summary: `${manifest.id}: no artifact specified, G3 skipped`
            }
        };
    }

    const resolvedArtifact = path.resolve(artifactPath);
    if (!fs.existsSync(resolvedArtifact)) {
        return {
            layer: 'L4',
            gateId: 'g3_archive_audit',
            passed: false,
            actual: 'missing_artifact',
            threshold: '0 violations',
            culprit: {
                product: manifest.id,
                artifactPath: resolvedArtifact,
                violations: [`Artifact not found: ${resolvedArtifact}`],
                summary: `Artifact not found: ${resolvedArtifact}`
            }
        };
    }

    const isSdk = isNpmSdkProduct(manifest);
    const forbiddenGlobs = Array.isArray(manifest.securityGate?.forbiddenArchiveGlobs)
        ? manifest.securityGate.forbiddenArchiveGlobs
        : [];
    const forbiddenSdkMarkers = Array.from(new Set([
        ...(Array.isArray(manifest.securityGate?.forbiddenSdkMarkers) ? manifest.securityGate.forbiddenSdkMarkers : []),
        ...(isSdk && Array.isArray(manifest.securityGate?.forbiddenFrontendMarkers) ? manifest.securityGate.forbiddenFrontendMarkers : [])
    ])).filter((m) => typeof m === 'string' && m.length > 0);
    const violations = [];
    let ownTmpDir = null;
    let inspectRoot = null;
    let fileCount = 0;
    let syntaxCheckedCount = 0;
    let releaseMeta = null;
    let sdkMeta = null;

    try {
        const st = fs.lstatSync(resolvedArtifact);
        if (st.isFile() && isTarballPath(resolvedArtifact)) {
            const tarEntries = inspectTarArchiveEntries(resolvedArtifact);
            if (tarEntries.length === 0) {
                violations.push('Archive is empty');
            }
            for (const ent of tarEntries) {
                if (ent.rel.startsWith('/') || ent.rel.split('/').includes('..')) {
                    violations.push(`unsafe archive path: ${ent.rel}`);
                    continue;
                }
                if (ent.typeChar === 'l') {
                    violations.push(`symlink forbidden in archive: ${ent.rel}`);
                    continue;
                }
                if (ent.typeChar === 'h') {
                    violations.push(`hardlink forbidden in archive: ${ent.rel}`);
                    continue;
                }
                if (ent.typeChar !== '-' && ent.typeChar !== 'd') {
                    violations.push(`special file type (${ent.typeChar}) forbidden in archive: ${ent.rel}`);
                    continue;
                }
                if (ent.typeChar === '-') {
                    fileCount += 1;
                    const hitGlob = matchesForbiddenArchiveGlob(ent.rel, forbiddenGlobs);
                    if (hitGlob) {
                        violations.push(`forbidden archive glob "${hitGlob}" matched: ${ent.rel}`);
                    }
                }
            }

            if (extractedDir) {
                inspectRoot = path.resolve(extractedDir);
                fs.mkdirSync(inspectRoot, { recursive: true });
            } else {
                ownTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-g3-extract-'));
                inspectRoot = ownTmpDir;
            }
            if (violations.filter((v) => v.includes('symlink') || v.includes('hardlink') || v.includes('unsafe')).length === 0) {
                execFileSync('tar', ['-xzf', resolvedArtifact, '-C', inspectRoot], {
                    stdio: ['ignore', 'pipe', 'pipe'],
                    maxBuffer: 16 * 1024 * 1024
                });
            }
        } else if (st.isDirectory()) {
            inspectRoot = resolvedArtifact;
            const walked = walkDirWithSymlinks(inspectRoot);
            for (const item of walked) {
                if (item.type === 'symlink') {
                    violations.push(`symlink forbidden in artifact directory: ${item.rel}`);
                    continue;
                }
                if (item.type !== 'file') continue;
                fileCount += 1;
                const hitGlob = matchesForbiddenArchiveGlob(item.rel, forbiddenGlobs);
                if (hitGlob) {
                    violations.push(`forbidden archive glob "${hitGlob}" matched: ${item.rel}`);
                }
            }
        } else {
            violations.push(`Unsupported artifact type (expected .tar.gz/.tgz or directory): ${resolvedArtifact}`);
        }

        // Verify .release-meta.json (root preferred, shared/.release-meta.json compat fallback) / .sdk-meta.json, SDK byte markers, & Node syntax
        if (inspectRoot && fs.existsSync(inspectRoot)) {
            const metaPath = [
                path.join(inspectRoot, '.release-meta.json'),
                path.join(inspectRoot, 'shared', '.release-meta.json')
            ].find((p) => fs.existsSync(p));
            if (metaPath) {
                try {
                    releaseMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
                    if (releaseMeta?.product !== manifest.id) {
                        violations.push(
                            `.release-meta.json product mismatch: expected "${manifest.id}", got "${String(releaseMeta?.product)}"`
                        );
                    }
                } catch (err) {
                    violations.push(`invalid .release-meta.json: ${err?.message || err}`);
                }
            }

            if (isSdk) {
                const sdkMetaCandidates = [
                    path.join(inspectRoot, 'package', '.sdk-meta.json'),
                    path.join(inspectRoot, '.sdk-meta.json')
                ];
                const sdkMetaPath = sdkMetaCandidates.find((p) => fs.existsSync(p));
                if (!sdkMetaPath) {
                    violations.push('missing package/.sdk-meta.json in npm-sdk archive');
                } else {
                    try {
                        sdkMeta = JSON.parse(fs.readFileSync(sdkMetaPath, 'utf8'));
                        if (sdkMeta?.product !== manifest.id) {
                            violations.push(
                                `.sdk-meta.json product mismatch: expected "${manifest.id}", got "${String(sdkMeta?.product)}"`
                            );
                        }
                        if (manifest.npmPackageName && sdkMeta?.npmPackageName && sdkMeta.npmPackageName !== manifest.npmPackageName) {
                            violations.push(
                                `.sdk-meta.json npmPackageName mismatch: expected "${manifest.npmPackageName}", got "${String(sdkMeta.npmPackageName)}"`
                            );
                        }
                    } catch (err) {
                        violations.push(`invalid .sdk-meta.json: ${err?.message || err}`);
                    }
                }

                const pkgJsonPath = [
                    path.join(inspectRoot, 'package', 'package.json'),
                    path.join(inspectRoot, 'package.json')
                ].find((p) => fs.existsSync(p));
                if (!pkgJsonPath) {
                    violations.push('missing package/package.json in npm-sdk archive');
                } else {
                    try {
                        const sdkPkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
                        if (sdkPkg.type !== 'module') {
                            violations.push(`npm-sdk package.json must set "type": "module" (got ${JSON.stringify(sdkPkg.type)})`);
                        }
                        if (manifest.npmPackageName && sdkPkg.name !== manifest.npmPackageName) {
                            violations.push(`npm-sdk package.json name mismatch: expected "${manifest.npmPackageName}", got "${String(sdkPkg.name)}"`);
                        }
                        const depKeys = Object.keys(sdkPkg.dependencies || {});
                        if (depKeys.length > 0) {
                            violations.push(`npm-sdk package.json must have 0 external dependencies (found: ${depKeys.join(', ')})`);
                        }
                    } catch (err) {
                        violations.push(`invalid package.json in npm-sdk archive: ${err?.message || err}`);
                    }
                }
            }

            const extractedWalk = walkDirWithSymlinks(inspectRoot);
            for (const item of extractedWalk) {
                if (item.type !== 'file') continue;

                // Full-file byte scan for npm-sdk archives (zero cross-project leaks / zero dev markers / zero sourcemaps)
                if (isSdk || forbiddenSdkMarkers.length > 0) {
                    if (isSdk && item.rel.toLowerCase().endsWith('.map')) {
                        violations.push(`sourcemap forbidden in npm-sdk archive: ${item.rel}`);
                    }
                    const buf = fs.readFileSync(item.full);
                    const text = buf.toString('utf8');
                    if (isSdk) {
                        for (const devMarker of DEV_SERVER_MARKERS) {
                            if (text.includes(devMarker)) {
                                violations.push(`dev-server marker "${devMarker}" found in ${item.rel}`);
                            }
                        }
                    }
                    for (const marker of forbiddenSdkMarkers) {
                        if (text.includes(marker) || buf.includes(Buffer.from(marker, 'utf8'))) {
                            violations.push(`forbidden SDK marker "${marker}" found in ${item.rel}`);
                        }
                    }
                }

                if (!/\.(?:mjs|js)$/i.test(item.rel)) continue;
                // Skip browser-only static bundles / vendored noVNC
                if (
                    item.rel.startsWith('cloud-server/public/novnc/')
                    || item.rel.startsWith('cloud-server/public-app/')
                    || item.rel.startsWith('desktop/dist/')
                    || item.rel.startsWith('desktop/dist-profiles/')
                ) {
                    continue;
                }
                const chk = spawnSync(process.execPath, ['--check', item.full], {
                    encoding: 'utf8',
                    timeout: 20_000
                });
                syntaxCheckedCount += 1;
                if (chk.status !== 0) {
                    const msg = String(chk.stderr || chk.stdout || 'syntax error').trim().split('\n')[0];
                    violations.push(`syntax check failed for ${item.rel}: ${msg}`);
                }
            }
        }
    } catch (err) {
        violations.push(`archive audit error: ${err?.message || err}`);
    } finally {
        if (ownTmpDir) {
            fs.rmSync(ownTmpDir, { recursive: true, force: true });
        }
    }

    const passed = violations.length === 0;
    return {
        layer: 'L4',
        gateId: 'g3_archive_audit',
        passed,
        actual: violations.length,
        threshold: '0 violations',
        culprit: {
            product: manifest.id,
            artifactPath: resolvedArtifact,
            fileCount,
            syntaxCheckedCount,
            releaseMetaProduct: releaseMeta?.product || sdkMeta?.product || null,
            sdkMetaProduct: sdkMeta?.product || null,
            violations,
            summary: passed
                ? `${manifest.id}: ${fileCount} archive file(s) audited, ${syntaxCheckedCount} JS/MJS syntax-checked, 0 violations`
                : violations.slice(0, 5).join('; ')
        }
    };
}

// ---------------------------------------------------------------------------
// G4: Isolated Cold-Start & Disabled Route Probe
// ---------------------------------------------------------------------------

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

function httpProbe(port, reqPath, { method = 'GET', timeoutMs = 1500 } = {}) {
    return new Promise((resolve) => {
        const body = method === 'POST' ? '{}' : null;
        const headers = body
            ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }
            : {};
        const req = http.request(
            { host: '127.0.0.1', port, path: reqPath, method, headers, timeout: timeoutMs },
            (res) => {
                let raw = '';
                res.setEncoding('utf8');
                res.on('data', (chunk) => { raw += chunk; });
                res.on('end', () => {
                    let json = null;
                    try { json = raw ? JSON.parse(raw) : null; } catch { /* ignore */ }
                    resolve({ status: res.statusCode || 0, json, raw });
                });
            }
        );
        req.on('error', (err) => resolve({ status: 0, error: err.message }));
        req.on('timeout', () => {
            req.destroy();
            resolve({ status: 0, error: 'timeout' });
        });
        if (body) req.write(body);
        req.end();
    });
}

function resolveCloudEntryInsideProbeDir(probeDir, manifest) {
    const metaPath = [
        path.join(probeDir, '.release-meta.json'),
        path.join(probeDir, 'shared', '.release-meta.json')
    ].find((p) => fs.existsSync(p));
    const candidates = [];
    if (metaPath) {
        try {
            const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
            if (meta?.cloudEntry) candidates.push(path.join(probeDir, meta.cloudEntry));
        } catch {
            // ignore
        }
    }
    const rawEntry = manifest.packaging?.cloudEntry || '';
    if (rawEntry) {
        if (rawEntry.startsWith('ops/cloud-server/')) {
            candidates.push(path.join(probeDir, rawEntry.slice('ops/'.length)));
        }
        candidates.push(path.join(probeDir, rawEntry));
    }
    for (const cand of candidates) {
        if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
            return cand;
        }
    }
    return candidates[0] || null;
}

function copyTreeRegularFiles(srcDir, dstDir) {
    fs.mkdirSync(dstDir, { recursive: true });
    for (const ent of fs.readdirSync(srcDir, { withFileTypes: true })) {
        const srcFull = path.join(srcDir, ent.name);
        const dstFull = path.join(dstDir, ent.name);
        const lstat = fs.lstatSync(srcFull);
        if (lstat.isSymbolicLink()) continue;
        if (lstat.isDirectory()) {
            if (ent.name === 'node_modules') continue;
            copyTreeRegularFiles(srcFull, dstFull);
        } else if (lstat.isFile()) {
            fs.copyFileSync(srcFull, dstFull);
        }
    }
}

export async function runG4SdkImportProbe({
    manifest,
    artifactPath = null,
    extractedDir = null,
    timeoutMs = DEFAULT_G4_PROBE_TIMEOUT_MS
} = {}) {
    if (!manifest) {
        throw new Error('runG4SdkImportProbe requires a loaded product manifest');
    }
    if (!artifactPath && !extractedDir) {
        return {
            layer: 'L4',
            gateId: 'g4_cold_start_probe',
            passed: true,
            skipped: true,
            actual: 'skipped (no --artifact)',
            threshold: 'isolated import() succeeds with 0 node_modules & all expectedExports present',
            culprit: {
                product: manifest.id,
                summary: `${manifest.id}: no SDK artifact specified, G4 probe skipped`
            }
        };
    }

    const probeRoot = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-g4-sdk-probe-${manifest.id}-`));
    const violations = [];

    try {
        if (artifactPath) {
            const resolved = path.resolve(artifactPath);
            if (!fs.existsSync(resolved)) {
                throw new Error(`SDK artifact not found for G4 probe: ${resolved}`);
            }
            if (fs.statSync(resolved).isFile() && isTarballPath(resolved)) {
                execFileSync('tar', ['-xzf', resolved, '-C', probeRoot], {
                    stdio: ['ignore', 'pipe', 'pipe'],
                    maxBuffer: 16 * 1024 * 1024
                });
            } else if (fs.statSync(resolved).isDirectory()) {
                copyTreeRegularFiles(resolved, probeRoot);
            } else {
                throw new Error(`Unsupported SDK artifact for G4 probe: ${resolved}`);
            }
        } else if (extractedDir && fs.existsSync(extractedDir)) {
            copyTreeRegularFiles(path.resolve(extractedDir), probeRoot);
        }

        // Verify zero node_modules in isolated probe sandbox
        if (
            fs.existsSync(path.join(probeRoot, 'node_modules'))
            || fs.existsSync(path.join(probeRoot, 'package', 'node_modules'))
        ) {
            violations.push('SDK archive must not bundle node_modules');
        }

        const entryCandidates = [
            path.join(probeRoot, 'package', 'index.mjs'),
            path.join(probeRoot, 'index.mjs')
        ];
        const entryAbs = entryCandidates.find((p) => fs.existsSync(p) && fs.statSync(p).isFile());
        if (!entryAbs) {
            violations.push('SDK entry package/index.mjs not found inside isolated probe directory');
        }

        const expectedExports = Array.isArray(manifest.securityGate?.expectedExports)
            ? manifest.securityGate.expectedExports.filter((k) => typeof k === 'string' && k.length > 0)
            : [];

        let probeResult = null;
        if (entryAbs && violations.length === 0) {
            const probeCode = `
import { pathToFileURL } from 'node:url';
const entryAbs = process.env.CFX_PROBE_ENTRY;
const expected = JSON.parse(process.env.CFX_PROBE_EXPECTED_EXPORTS || '[]');
const mod = await import(pathToFileURL(entryAbs).href);
const keys = Object.keys(mod).sort();
const missing = expected.filter((k) => !(k in mod) || mod[k] === undefined);
const exportTypes = {};
for (const k of expected) {
    if (k in mod) exportTypes[k] = typeof mod[k];
}
const smoke = [];
for (const k of keys) {
    if (typeof mod[k] === 'function' && /^create[A-Z].*(?:Sdk|Client)$/.test(k)) {
        const inst = mod[k]({
            baseUrl: 'https://probe.camoufox.invalid',
            s2sToken: 'probe-s2s-token',
            tenantId: 'probe-tenant',
            webhookSecret: 'probe-secret',
            fetchImpl: async () => ({
                ok: true,
                status: 200,
                headers: new Map([['content-type', 'application/json']]),
                text: async () => JSON.stringify({ ok: true }),
                json: async () => ({ ok: true })
            })
        });
        if (!inst || typeof inst !== 'object') {
            throw new Error(\`\${k}() did not return an SDK object\`);
        }
        smoke.push({ factory: k, methods: Object.keys(inst).sort() });
    }
}
console.log(JSON.stringify({ ok: missing.length === 0, keys, missing, exportTypes, smoke }));
process.exit(missing.length === 0 ? 0 : 2);
`;
            const t0 = Date.now();
            const child = spawnSync(
                process.execPath,
                ['--input-type=module', '-e', probeCode],
                {
                    cwd: probeRoot,
                    encoding: 'utf8',
                    timeout: timeoutMs,
                    env: {
                        PATH: process.env.PATH || '',
                        HOME: probeRoot,
                        NODE_ENV: 'production',
                        CFX_PROBE_ENTRY: entryAbs,
                        CFX_PROBE_EXPECTED_EXPORTS: JSON.stringify(expectedExports)
                    }
                }
            );
            const probeMs = Date.now() - t0;
            const stdoutText = String(child.stdout || '').trim();
            const stderrText = String(child.stderr || '').trim();

            if (stdoutText) {
                try {
                    const lastLine = stdoutText.split(/\r?\n/).pop();
                    probeResult = JSON.parse(lastLine);
                } catch {
                    probeResult = null;
                }
            }

            if (child.error) {
                violations.push(`isolated import() spawn error: ${child.error.message}`);
            } else if (child.status !== 0) {
                if (probeResult && Array.isArray(probeResult.missing) && probeResult.missing.length > 0) {
                    violations.push(`missing expectedExports: ${probeResult.missing.join(', ')}`);
                } else {
                    const errHead = stderrText.split(/\r?\n/).slice(0, 6).join(' | ');
                    violations.push(`isolated import() exited with status ${child.status}${errHead ? `: ${errHead}` : ''}`);
                }
            } else if (!probeResult || !probeResult.ok) {
                violations.push('isolated import() did not return valid probe report');
            } else if (probeResult.keys.length === 0) {
                violations.push('SDK entry exported 0 symbols');
            }

            const passed = violations.length === 0;
            return {
                layer: 'L4',
                gateId: 'g4_cold_start_probe',
                passed,
                actual: passed
                    ? `import() OK in ${probeMs}ms (${probeResult.keys.length} exports, ${expectedExports.length} verified, 0 node_modules)`
                    : `${violations.length} violation(s)`,
                threshold: 'isolated import() succeeds with 0 node_modules & all expectedExports present',
                culprit: {
                    product: manifest.id,
                    probeMs,
                    entry: path.relative(probeRoot, entryAbs).replace(/\\/g, '/'),
                    exportedKeys: probeResult?.keys || [],
                    missingExports: probeResult?.missing || [],
                    factorySmoke: probeResult?.smoke || [],
                    violations,
                    summary: passed
                        ? `${manifest.id}: isolated import() OK in ${probeMs}ms (0 node_modules, ${expectedExports.length}/${expectedExports.length} expectedExports verified)`
                        : violations.slice(0, 5).join('; ')
                }
            };
        }
    } catch (err) {
        violations.push(err?.message || String(err));
    } finally {
        fs.rmSync(probeRoot, { recursive: true, force: true });
    }

    return {
        layer: 'L4',
        gateId: 'g4_cold_start_probe',
        passed: false,
        actual: `${violations.length} violation(s)`,
        threshold: 'isolated import() succeeds with 0 node_modules & all expectedExports present',
        culprit: {
            product: manifest.id,
            violations,
            summary: violations.slice(0, 5).join('; ')
        }
    };
}

export async function runG4ColdStartProbe({
    manifest,
    artifactPath = null,
    extractedDir = null,
    repoRoot = REPO_ROOT,
    timeoutMs = DEFAULT_G4_PROBE_TIMEOUT_MS
} = {}) {
    if (!manifest) {
        throw new Error('runG4ColdStartProbe requires a loaded product manifest');
    }
    if (isNpmSdkProduct(manifest)) {
        return runG4SdkImportProbe({
            manifest,
            artifactPath,
            extractedDir,
            timeoutMs
        });
    }
    if (!manifest.packaging?.cloudEntry) {
        return {
            layer: 'L4',
            gateId: 'g4_cold_start_probe',
            passed: true,
            skipped: true,
            actual: 'skipped (no cloudEntry)',
            threshold: 'health=200 & disabledRoutes in {403,404}',
            culprit: {
                product: manifest.id,
                summary: `${manifest.id}: no packaging.cloudEntry, G4 skipped`
            }
        };
    }

    const probeRoot = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-g4-probe-${manifest.id}-`));
    const probeDir = path.join(probeRoot, 'app');
    const tmpDataDir = path.join(probeRoot, 'data');
    fs.mkdirSync(probeDir, { recursive: true });
    fs.mkdirSync(tmpDataDir, { recursive: true });

    let child = null;
    let exited = false;
    let exitCode = null;
    let exitSignal = null;
    let stderrBuf = '';
    let stdoutBuf = '';
    const violations = [];

    try {
        let effectiveAppDir = probeDir;
        if (extractedDir && fs.existsSync(extractedDir)) {
            effectiveAppDir = path.resolve(extractedDir);
        } else if (artifactPath) {
            const resolved = path.resolve(artifactPath);
            if (!fs.existsSync(resolved)) {
                throw new Error(`Artifact not found for G4 probe: ${resolved}`);
            }
            if (fs.statSync(resolved).isFile() && isTarballPath(resolved)) {
                execFileSync('tar', ['-xzf', resolved, '-C', probeDir], {
                    stdio: ['ignore', 'pipe', 'pipe'],
                    maxBuffer: 16 * 1024 * 1024
                });
            } else {
                effectiveAppDir = resolved;
            }
        } else {
            effectiveAppDir = repoRoot;
        }

        // In extracted isolated probe dirs without node_modules, link repoRoot/node_modules ephemerally
        // so Node ESM resolves third-party deps (e.g. ws) while 100% of app code stays isolated inside probeDir.
        let linkedNodeModules = false;
        const probeNodeModules = path.join(effectiveAppDir, 'node_modules');
        const repoNodeModules = path.join(repoRoot, 'node_modules');
        if (effectiveAppDir !== repoRoot && !fs.existsSync(probeNodeModules) && fs.existsSync(repoNodeModules)) {
            fs.symlinkSync(repoNodeModules, probeNodeModules);
            linkedNodeModules = true;
        }

        try {
            const entryAbs = resolveCloudEntryInsideProbeDir(effectiveAppDir, manifest);
            if (!entryAbs || !fs.existsSync(entryAbs)) {
                throw new Error(`Cloud entry not found inside probe root (${effectiveAppDir}): ${manifest.packaging.cloudEntry}`);
            }

            const port = await getFreePort();
            const cliArgs = [
                entryAbs,
                '--host', '127.0.0.1',
                '--port', String(port),
                '--data-dir', tmpDataDir,
                '--no-tls'
            ];
            const webDistCand = path.join(effectiveAppDir, 'cloud-server', 'public-app');
            if (fs.existsSync(webDistCand)) {
                cliArgs.push('--web-dist', webDistCand);
            }
            const extDirCand = path.join(effectiveAppDir, 'extensions');
            if (fs.existsSync(extDirCand)) {
                cliArgs.push('--plugin-dir', extDirCand);
            }

            const env = {
                ...process.env,
                CLOUD_PRODUCT_ID: manifest.id,
                CLOUD_MODE: manifest.cloud?.mode || (manifest.executionPolicy === 'cloud_only' ? 'public_baas' : 'internal_knock'),
                CLOUD_EXECUTION_POLICY: manifest.executionPolicy,
                CLOUD_ALLOW_RAW_SECRET_REVEAL: manifest.cloud?.allowRawSecretReveal ? '1' : '0',
                ...(fs.existsSync(webDistCand) ? { CLOUD_WEB_DIST_DIR: webDistCand } : {})
            };

            const t0 = Date.now();
            child = spawn(process.execPath, cliArgs, {
                cwd: effectiveAppDir,
                stdio: ['ignore', 'pipe', 'pipe'],
                env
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

            let health = null;
            let bootMs = null;
            while (Date.now() - t0 < timeoutMs) {
                if (exited) break;
                const res = await httpProbe(port, '/api/health', { method: 'GET', timeoutMs: 500 });
                if (res.status === 200 && res.json && res.json.ok === true) {
                    health = res.json;
                    bootMs = Date.now() - t0;
                    break;
                }
                await new Promise((r) => setTimeout(r, 120));
            }

            if (!health) {
                const errHead = stderrBuf.trim().split(/\r?\n/).slice(0, 6).join(' | ');
                violations.push(
                    `cold start failed (${exited ? `exit=${exitCode ?? exitSignal}` : `timeout ${timeoutMs}ms`})${errHead ? `: ${errHead}` : ''}`
                );
            } else {
                if (health.product !== manifest.id) {
                    violations.push(`/api/health product mismatch: expected "${manifest.id}", got "${String(health.product)}"`);
                }
                if (health.executionPolicy !== manifest.executionPolicy) {
                    violations.push(
                        `/api/health executionPolicy mismatch: expected "${manifest.executionPolicy}", got "${String(health.executionPolicy)}"`
                    );
                }

                const probeResults = [];
                const disabledProbes = Array.isArray(manifest.securityGate?.disabledRouteProbes)
                    ? manifest.securityGate.disabledRouteProbes
                    : [];
                for (const route of disabledProbes) {
                    const method = /(?:\/upload|\/pull|\/push|\/reveal|\/local\/)/i.test(route) ? 'POST' : 'GET';
                    const resp = await httpProbe(port, route, { method, timeoutMs: 2000 });
                    probeResults.push({ route, method, status: resp.status });
                    if (resp.status !== 403 && resp.status !== 404) {
                        violations.push(`disabled route ${method} ${route} returned HTTP ${resp.status} (expected 403 or 404)`);
                    }
                }

                const passed = violations.length === 0;
                return {
                    layer: 'L4',
                    gateId: 'g4_cold_start_probe',
                    passed,
                    actual: passed ? `HTTP 200 in ${bootMs}ms (${probeResults.length} disabled routes blocked)` : `${violations.length} violation(s)`,
                    threshold: 'health=200 & disabledRoutes in {403,404}',
                    culprit: {
                        product: manifest.id,
                        port,
                        bootMs,
                        health: {
                            ok: health.ok,
                            product: health.product,
                            executionPolicy: health.executionPolicy,
                            mode: health.mode || null,
                            version: health.version || null
                        },
                        probeResults,
                        violations,
                        summary: passed
                            ? `${manifest.id}: booted in ${bootMs}ms, /api/health verified, ${probeResults.length}/${probeResults.length} disabled routes returned 403/404`
                            : violations.slice(0, 5).join('; ')
                    }
                };
            }
        } finally {
            if (child && !exited) {
                try { child.kill('SIGTERM'); } catch { /* ignore */ }
                const deadline = Date.now() + 2000;
                while (!exited && Date.now() < deadline) {
                    await new Promise((r) => setTimeout(r, 50));
                }
                if (!exited) {
                    try { child.kill('SIGKILL'); } catch { /* ignore */ }
                }
            }
            if (linkedNodeModules) {
                try { fs.unlinkSync(probeNodeModules); } catch { /* ignore */ }
            }
        }
    } catch (err) {
        violations.push(err?.message || String(err));
    } finally {
        fs.rmSync(probeRoot, { recursive: true, force: true });
    }

    return {
        layer: 'L4',
        gateId: 'g4_cold_start_probe',
        passed: false,
        actual: `${violations.length} violation(s)`,
        threshold: 'health=200 & disabledRoutes in {403,404}',
        culprit: {
            product: manifest.id,
            exitCode,
            exitSignal,
            stderrHead: stderrBuf.trim().split(/\r?\n/).slice(0, 6).join(' | ') || null,
            violations,
            summary: violations.slice(0, 5).join('; ')
        }
    };
}

// ---------------------------------------------------------------------------
// Unified L4 Gate Orchestrator
// ---------------------------------------------------------------------------

export async function runProductSecurityGate({
    product,
    manifest = null,
    manifestPath = null,
    frontendDir = null,
    artifactPath = null,
    probe = false,
    repoRoot = REPO_ROOT,
    timeoutMs = DEFAULT_G4_PROBE_TIMEOUT_MS
} = {}) {
    let loadedManifest = manifest;
    let canonicalId = product ? String(product).trim() : (manifest?.id || null);

    if (!loadedManifest) {
        if (manifestPath) {
            loadedManifest = JSON.parse(fs.readFileSync(path.resolve(manifestPath), 'utf8'));
            canonicalId = loadedManifest?.id || canonicalId;
        } else {
            canonicalId = resolveProductId(product, { repoRoot });
            loadedManifest = loadProductManifest(canonicalId, { repoRoot });
        }
    }

    const gates = [];
    const g1 = runG1ManifestInterlock({
        product: canonicalId,
        manifest: loadedManifest,
        repoRoot
    });
    gates.push(g1);

    // Extract tarball once if provided, so G2 (when scanning embedded public-app), G3, and G4 share a clean inspection
    let sharedExtractDir = null;
    try {
        if (artifactPath && fs.existsSync(path.resolve(artifactPath))) {
            const resolved = path.resolve(artifactPath);
            if (fs.statSync(resolved).isFile() && isTarballPath(resolved)) {
                sharedExtractDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-l4-extract-'));
            }
        }

        const g3 = runG3ArchiveAudit({
            manifest: loadedManifest,
            artifactPath,
            extractedDir: sharedExtractDir
        });
        const g2 = runG2FrontendScan({
            manifest: loadedManifest,
            frontendDir,
            extractedArtifactDir: sharedExtractDir || (artifactPath && fs.existsSync(artifactPath) && fs.statSync(artifactPath).isDirectory() ? path.resolve(artifactPath) : null),
            repoRoot
        });

        gates.push(g2, g3);

        if (probe) {
            const g4 = await runG4ColdStartProbe({
                manifest: loadedManifest,
                artifactPath,
                extractedDir: sharedExtractDir,
                repoRoot,
                timeoutMs
            });
            gates.push(g4);
        }
    } finally {
        if (sharedExtractDir) {
            fs.rmSync(sharedExtractDir, { recursive: true, force: true });
        }
    }

    const passedCount = gates.filter((g) => g.passed).length;
    return {
        layer: 'L4',
        product: loadedManifest?.id || canonicalId,
        generatedAt: new Date().toISOString(),
        passed: gates.every((g) => g.passed),
        passedCount,
        failedCount: gates.length - passedCount,
        totalCount: gates.length,
        gates
    };
}

// ---------------------------------------------------------------------------
// 4 Mandatory Negative Mutation Self-Tests (`--self-test`)
// ---------------------------------------------------------------------------

function createTarGzFromFiles(baseDir, relFiles, outTarPath) {
    const listFile = `${outTarPath}.list.txt`;
    fs.writeFileSync(listFile, `${relFiles.join('\n')}\n`, 'utf8');
    try {
        execFileSync('tar', ['-czf', outTarPath, '-C', baseDir, '-T', listFile], {
            env: { ...process.env, COPYFILE_DISABLE: '1' },
            stdio: ['ignore', 'pipe', 'pipe']
        });
    } finally {
        try { fs.rmSync(listFile, { force: true }); } catch { /* ignore */ }
    }
}

export async function runProductSecurityGateSelfTest({ repoRoot = REPO_ROOT, includeSdk = false } = {}) {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-l4-selftest-'));
    try {
        const promoManifest = loadProductManifest('promo-cloud', { repoRoot });
        const operatorManifest = loadProductManifest('operator-client', { repoRoot });
        const cases = [];

        // Mutation 1: Inject __TAURI__ and /api/admin/users into simulated promo-cloud frontend -> G2 MUST FAIL
        const badFrontendDir = path.join(tmpRoot, 'bad-promo-frontend');
        fs.mkdirSync(path.join(badFrontendDir, 'assets'), { recursive: true });
        fs.writeFileSync(path.join(badFrontendDir, 'index.html'), '<!doctype html><html><body>ok</body></html>\n', 'utf8');
        fs.writeFileSync(
            path.join(badFrontendDir, 'assets', 'main.js'),
            'const leak = window.__TAURI__; fetch("/api/admin/users");\n',
            'utf8'
        );
        const g2Bad = runG2FrontendScan({ manifest: promoManifest, frontendDir: badFrontendDir, repoRoot });
        const c1Hit = Boolean(
            !g2Bad.passed
            && g2Bad.gateId === 'g2_frontend_scan'
            && (g2Bad.culprit?.violations || []).some((v) => v.includes('__TAURI__'))
            && (g2Bad.culprit?.violations || []).some((v) => v.includes('/api/admin/users'))
        );
        cases.push({
            id: 1,
            name: 'l4_g2_forbidden_frontend_markers',
            expectedGateId: 'g2_frontend_scan',
            detected: c1Hit,
            gatePassed: g2Bad.passed,
            actual: g2Bad.actual,
            culprit: g2Bad.culprit?.summary || null,
            rawGate: g2Bad
        });

        // Mutation 2: Inject desktop/local-server.mjs and farm/core/runner.js into simulated promo-cloud archive -> G3 MUST FAIL
        const badArchiveStage1 = path.join(tmpRoot, 'bad-promo-stage');
        fs.mkdirSync(path.join(badArchiveStage1, 'fingerprint', 'desktop'), { recursive: true });
        fs.mkdirSync(path.join(badArchiveStage1, 'farm', 'core'), { recursive: true });
        fs.writeFileSync(path.join(badArchiveStage1, 'fingerprint', 'desktop', 'local-server.mjs'), 'export const leaked = true;\n', 'utf8');
        fs.writeFileSync(path.join(badArchiveStage1, 'farm', 'core', 'runner.js'), 'export const farm = true;\n', 'utf8');
        const badTar1 = path.join(tmpRoot, 'bad-promo.tar.gz');
        createTarGzFromFiles(badArchiveStage1, ['fingerprint/desktop/local-server.mjs', 'farm/core/runner.js'], badTar1);
        const g3BadCode = runG3ArchiveAudit({ manifest: promoManifest, artifactPath: badTar1 });
        const c2Hit = Boolean(
            !g3BadCode.passed
            && g3BadCode.gateId === 'g3_archive_audit'
            && (g3BadCode.culprit?.violations || []).some((v) => v.includes('local-server.mjs'))
            && (g3BadCode.culprit?.violations || []).some((v) => v.includes('farm/core/runner.js'))
        );
        cases.push({
            id: 2,
            name: 'l4_g3_forbidden_archive_code',
            expectedGateId: 'g3_archive_audit',
            detected: c2Hit,
            gatePassed: g3BadCode.passed,
            actual: g3BadCode.actual,
            culprit: g3BadCode.culprit?.summary || null,
            rawGate: g3BadCode
        });

        // Mutation 3: Violate cloud_only interlock (mountAdminRoutes=true) -> G1 MUST FAIL
        const badManifest = structuredClone(promoManifest);
        badManifest.cloud.mountAdminRoutes = true;
        badManifest.features.adminConsole = true;
        const g1Bad = runG1ManifestInterlock({ product: 'promo-cloud', manifest: badManifest, repoRoot });
        const c3Hit = Boolean(
            !g1Bad.passed
            && g1Bad.gateId === 'g1_manifest_interlock'
            && (g1Bad.culprit?.violations || []).some((v) => v.includes('mountAdminRoutes'))
        );
        cases.push({
            id: 3,
            name: 'l4_g1_cloud_only_interlock_breach',
            expectedGateId: 'g1_manifest_interlock',
            detected: c3Hit,
            gatePassed: g1Bad.passed,
            actual: g1Bad.actual,
            culprit: g1Bad.culprit?.summary || null,
            rawGate: g1Bad
        });

        // Mutation 4: Inject .env and camera/inject/sources.json into simulated operator-client archive -> G3 MUST FAIL
        const badArchiveStage2 = path.join(tmpRoot, 'bad-operator-stage');
        fs.mkdirSync(path.join(badArchiveStage2, 'camera', 'inject'), { recursive: true });
        fs.writeFileSync(path.join(badArchiveStage2, '.env'), 'SECRET=leak\n', 'utf8');
        fs.writeFileSync(path.join(badArchiveStage2, 'camera', 'inject', 'sources.json'), '{"profiles":{}}\n', 'utf8');
        const badTar2 = path.join(tmpRoot, 'bad-operator.tar.gz');
        createTarGzFromFiles(badArchiveStage2, ['.env', 'camera/inject/sources.json'], badTar2);
        const g3BadSecrets = runG3ArchiveAudit({ manifest: operatorManifest, artifactPath: badTar2 });
        const c4Hit = Boolean(
            !g3BadSecrets.passed
            && g3BadSecrets.gateId === 'g3_archive_audit'
            && (g3BadSecrets.culprit?.violations || []).some((v) => v.includes('.env'))
            && (g3BadSecrets.culprit?.violations || []).some((v) => v.includes('sources.json'))
        );
        cases.push({
            id: 4,
            name: 'l4_g3_forbidden_secret_files',
            expectedGateId: 'g3_archive_audit',
            detected: c4Hit,
            gatePassed: g3BadSecrets.passed,
            actual: g3BadSecrets.actual,
            culprit: g3BadSecrets.culprit?.summary || null,
            rawGate: g3BadSecrets
        });

        if (includeSdk && fs.existsSync(path.join(repoRoot, 'products', 'sdk-promo', 'product.manifest.json'))) {
            // Mutation 5: Inject pool-platform cross-project leak into simulated sdk-promo tarball -> G3 MUST FAIL
            const sdkPromoManifest = loadProductManifest('sdk-promo', { repoRoot });
            const badSdkStage = path.join(tmpRoot, 'bad-sdk-promo-stage');
            fs.mkdirSync(path.join(badSdkStage, 'package'), { recursive: true });
            fs.writeFileSync(
                path.join(badSdkStage, 'package', 'package.json'),
                JSON.stringify({ name: sdkPromoManifest.npmPackageName, version: sdkPromoManifest.version, type: 'module', dependencies: {} }, null, 2),
                'utf8'
            );
            fs.writeFileSync(
                path.join(badSdkStage, 'package', '.sdk-meta.json'),
                JSON.stringify({ schema: 1, product: 'sdk-promo', npmPackageName: sdkPromoManifest.npmPackageName, version: sdkPromoManifest.version }, null, 2),
                'utf8'
            );
            fs.writeFileSync(
                path.join(badSdkStage, 'package', 'index.mjs'),
                'export function openOAuthOnboarding() { return "pool-platform"; }\n',
                'utf8'
            );
            const badSdkTar = path.join(tmpRoot, 'bad-sdk-promo.tgz');
            createTarGzFromFiles(
                badSdkStage,
                ['package/package.json', 'package/.sdk-meta.json', 'package/index.mjs'],
                badSdkTar
            );
            const g3BadSdk = runG3ArchiveAudit({ manifest: sdkPromoManifest, artifactPath: badSdkTar });
            const c5Hit = Boolean(
                !g3BadSdk.passed
                && g3BadSdk.gateId === 'g3_archive_audit'
                && (g3BadSdk.culprit?.violations || []).some((v) => v.includes('openOAuthOnboarding') || v.includes('pool-platform'))
            );
            cases.push({
                id: 5,
                name: 'l4_g3_sdk_cross_project_leak',
                expectedGateId: 'g3_archive_audit',
                detected: c5Hit,
                gatePassed: g3BadSdk.passed,
                actual: g3BadSdk.actual,
                culprit: g3BadSdk.culprit?.summary || null,
                rawGate: g3BadSdk
            });
        }

        const detectedCount = cases.filter((c) => c.detected).length;
        return {
            mode: 'product-security-self-test',
            layer: 'L4',
            passed: detectedCount === cases.length,
            detectedCount,
            totalCount: cases.length,
            cases
        };
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
}

// ---------------------------------------------------------------------------
// Formatting & CLI
// ---------------------------------------------------------------------------

export function formatProductGateReport(report) {
    const lines = [
        `=== Product Security Gate (L4) — ${report.product} ===`,
        `Overall: ${report.passed ? 'PASS' : 'FAIL'} (${report.passedCount}/${report.totalCount} passed)`
    ];
    for (const g of report.gates || []) {
        const tag = g.skipped ? 'SKIP' : (g.passed ? 'PASS' : 'FAIL');
        lines.push(`  [${tag}] ${g.gateId}: ${g.culprit?.summary || g.actual}`);
    }
    return lines.join('\n');
}

export function formatProductSelfTestReport(res) {
    const lines = [
        `=== Product Security Gate Self-Test (${res.totalCount} Negative Mutations) ===`,
        `Result: ${res.passed ? 'PASS' : 'FAIL'} (${res.detectedCount}/${res.totalCount} bad mutations blocked)`
    ];
    for (const c of res.cases || []) {
        lines.push(`  #${c.id} [${c.detected ? 'CAUGHT' : 'MISSED'}] ${c.name} (${c.expectedGateId}): ${c.culprit || ''}`);
    }
    return lines.join('\n');
}

export function parseCliArgs(argv = process.argv.slice(2)) {
    const opts = {
        product: '',
        manifestPath: null,
        frontendDir: null,
        artifactPath: null,
        probe: false,
        selfTest: false,
        json: false,
        timeoutMs: DEFAULT_G4_PROBE_TIMEOUT_MS,
        help: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === '--product' && argv[i + 1]) opts.product = argv[++i];
        else if (a.startsWith('--product=')) opts.product = a.slice('--product='.length);
        else if (a === '--manifest' && argv[i + 1]) opts.manifestPath = argv[++i];
        else if (a.startsWith('--manifest=')) opts.manifestPath = a.slice('--manifest='.length);
        else if (a === '--frontend-dir' && argv[i + 1]) opts.frontendDir = argv[++i];
        else if (a.startsWith('--frontend-dir=')) opts.frontendDir = a.slice('--frontend-dir='.length);
        else if (a === '--artifact' && argv[i + 1]) opts.artifactPath = argv[++i];
        else if (a.startsWith('--artifact=')) opts.artifactPath = a.slice('--artifact='.length);
        else if (a === '--probe') opts.probe = true;
        else if (a === '--self-test') opts.selfTest = true;
        else if (a === '--json') opts.json = true;
        else if (a === '--timeout-ms' && argv[i + 1]) opts.timeoutMs = Number(argv[++i]) || DEFAULT_G4_PROBE_TIMEOUT_MS;
        else if (a === '--help' || a === '-h') opts.help = true;
    }
    return opts;
}

const isMain = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === __filename;
    }
})();

if (isMain) {
    (async () => {
        const opts = parseCliArgs(process.argv.slice(2));
        if (opts.help) {
            console.log(`Usage:
  node ops/scripts/product-security-gate.mjs --product <id> [--frontend-dir <dir>] [--artifact <tarball-or-dir>] [--probe] [--json]
  node ops/scripts/product-security-gate.mjs --self-test [--json]
`);
            process.exit(0);
        }
        if (opts.selfTest) {
            const res = await runProductSecurityGateSelfTest({ repoRoot: REPO_ROOT, includeSdk: true });
            if (opts.json) console.log(JSON.stringify(res, null, 2));
            else console.log(formatProductSelfTestReport(res));
            process.exit(res.passed ? 0 : 1);
        }
        if (!opts.product && !opts.manifestPath) {
            console.error('[product-security-gate] Missing --product <id> (or --self-test).');
            process.exit(1);
        }
        const report = await runProductSecurityGate({
            product: opts.product,
            manifestPath: opts.manifestPath,
            frontendDir: opts.frontendDir,
            artifactPath: opts.artifactPath,
            probe: opts.probe,
            repoRoot: REPO_ROOT,
            timeoutMs: opts.timeoutMs
        });
        if (opts.json) console.log(JSON.stringify(report, null, 2));
        else console.log(formatProductGateReport(report));
        process.exit(report.passed ? 0 : 1);
    })().catch((err) => {
        console.error(`[product-security-gate] ERROR: ${err?.message || err}`);
        process.exit(1);
    });
}
