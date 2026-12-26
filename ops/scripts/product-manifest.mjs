#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified loader and schema validator for products/registry.json and products/<id>/product.manifest.json.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const _oneUp = path.resolve(__dirname, '..');
const _twoUp = path.resolve(__dirname, '..', '..');

export const DEFAULT_REPO_ROOT = (
    !fs.existsSync(path.join(_oneUp, 'package.json'))
    && fs.existsSync(path.join(_twoUp, 'package.json'))
)
    ? _twoUp
    : _oneUp;

export const VALID_TARGETS = Object.freeze([
    'cloud-bundle',
    'npm-sdk',
    'macos-dmg',
    'windows-nsis'
]);

export const VALID_EXECUTION_POLICIES = Object.freeze([
    'cloud_only',
    'local_sync',
    'hybrid',
    'headless_worker'
]);

export const VALID_NETWORK_ACCESS = Object.freeze([
    'public_domain_https',
    'internal_knock',
    'internal_sdk'
]);

export const VALID_CLOUD_MODES = Object.freeze([
    'public_baas',
    'internal_knock'
]);

export const VALID_CLIPBOARD_MODES = Object.freeze([
    'both',
    'to_remote_only',
    'disabled'
]);

export const VALID_FRONTEND_MODES = Object.freeze([
    'web-only',
    'tauri-desktop'
]);

const PRODUCT_ID_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const CORE_VERSION_RE = /^\d+\.\d+\.\d{2,}$/;
const REVERSE_DNS_RE = /^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$/;
const NPM_PACKAGE_NAME_RE = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;

const VALID_TARGET_SET = new Set(VALID_TARGETS);
const VALID_EXECUTION_POLICY_SET = new Set(VALID_EXECUTION_POLICIES);
const VALID_NETWORK_ACCESS_SET = new Set(VALID_NETWORK_ACCESS);
const VALID_CLOUD_MODE_SET = new Set(VALID_CLOUD_MODES);
const VALID_CLIPBOARD_MODE_SET = new Set(VALID_CLIPBOARD_MODES);
const VALID_FRONTEND_MODE_SET = new Set(VALID_FRONTEND_MODES);

function isPlainObject(value) {
    return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function isNonEmptyString(value) {
    return typeof value === 'string' && value.trim().length > 0;
}

function isStringArray(value) {
    return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function isNonEmptyStringArray(value) {
    return Array.isArray(value) && value.length > 0 && value.every((item) => isNonEmptyString(item));
}

function parseVersionTuple(version) {
    const clean = String(version || '').trim().split('-')[0];
    const parts = clean.split('.');
    if (parts.length !== 3) return null;
    const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : NaN));
    if (nums.some((n) => !Number.isInteger(n) || n < 0)) return null;
    return nums;
}

export function compareVersions(a, b) {
    const ta = parseVersionTuple(a);
    const tb = parseVersionTuple(b);
    if (!ta || !tb) {
        throw new Error(`Invalid version tuple comparison: "${a}" vs "${b}"`);
    }
    for (let i = 0; i < 3; i += 1) {
        if (ta[i] !== tb[i]) return ta[i] - tb[i];
    }
    return 0;
}

export function readCoreVersion(repoRoot = DEFAULT_REPO_ROOT) {
    const versionFile = path.join(repoRoot, 'VERSION');
    if (!fs.existsSync(versionFile)) return null;
    const raw = fs.readFileSync(versionFile, 'utf8').trim();
    return raw || null;
}

function readJsonFileStrict(filePath, label) {
    if (!fs.existsSync(filePath)) {
        const err = new Error(`${label} not found: ${filePath}`);
        err.code = 'MANIFEST_NOT_FOUND';
        throw err;
    }
    let text;
    try {
        text = fs.readFileSync(filePath, 'utf8');
    } catch (cause) {
        const err = new Error(`Failed to read ${label} (${filePath}): ${cause.message}`);
        err.code = 'MANIFEST_READ_ERROR';
        throw err;
    }
    try {
        return JSON.parse(text);
    } catch (cause) {
        const err = new Error(`Invalid JSON in ${label} (${filePath}): ${cause.message}`);
        err.code = 'MANIFEST_INVALID_JSON';
        throw err;
    }
}

function resolveSafeRepoPath(repoRoot, relPath, label) {
    if (!isNonEmptyString(relPath)) {
        throw new Error(`${label} must be a non-empty relative path`);
    }
    const clean = String(relPath).replace(/\\/g, '/').trim();
    if (clean.startsWith('/') || /^[A-Za-z]:/.test(clean) || clean.split('/').includes('..')) {
        throw new Error(`${label} must stay inside repository root: ${relPath}`);
    }
    const resolvedRoot = path.resolve(repoRoot);
    const resolvedTarget = path.resolve(resolvedRoot, clean);
    if (resolvedTarget !== resolvedRoot && !resolvedTarget.startsWith(resolvedRoot + path.sep)) {
        throw new Error(`${label} escapes repository root: ${relPath}`);
    }
    return resolvedTarget;
}

export function loadProductRegistry({ repoRoot = DEFAULT_REPO_ROOT } = {}) {
    const registryPath = path.join(repoRoot, 'products', 'registry.json');
    const raw = readJsonFileStrict(registryPath, 'products/registry.json');

    if (!isPlainObject(raw)) {
        throw new Error('products/registry.json must be a JSON object');
    }
    if (raw.schema !== 1) {
        throw new Error(`products/registry.json unsupported schema: ${String(raw.schema)} (expected 1)`);
    }
    if (!isPlainObject(raw.products) || Object.keys(raw.products).length === 0) {
        throw new Error('products/registry.json must define a non-empty "products" object');
    }
    if (!isNonEmptyString(raw.defaultProduct) || !Object.prototype.hasOwnProperty.call(raw.products, raw.defaultProduct)) {
        throw new Error(`products/registry.json defaultProduct "${String(raw.defaultProduct)}" is not registered in products`);
    }

    const products = {};
    for (const [key, entry] of Object.entries(raw.products)) {
        if (!PRODUCT_ID_RE.test(key)) {
            throw new Error(`products/registry.json contains invalid product id: "${key}"`);
        }
        if (!isPlainObject(entry)) {
            throw new Error(`products/registry.json entry "${key}" must be an object`);
        }
        if (entry.id !== undefined && entry.id !== key) {
            throw new Error(`products/registry.json entry "${key}" has mismatched id "${entry.id}"`);
        }
        const manifestRel = isNonEmptyString(entry.manifest)
            ? entry.manifest.trim()
            : `products/${key}/product.manifest.json`;
        resolveSafeRepoPath(repoRoot, manifestRel, `registry.products.${key}.manifest`);
        products[key] = {
            ...entry,
            id: key,
            manifest: manifestRel
        };
    }

    const aliases = {};
    if (raw.aliases !== undefined) {
        if (!isPlainObject(raw.aliases)) {
            throw new Error('products/registry.json "aliases" must be an object');
        }
        for (const [aliasRaw, targetRaw] of Object.entries(raw.aliases)) {
            const alias = String(aliasRaw).trim().toLowerCase();
            const target = String(targetRaw || '').trim().toLowerCase();
            if (!PRODUCT_ID_RE.test(alias)) {
                throw new Error(`products/registry.json contains invalid alias key: "${aliasRaw}"`);
            }
            if (Object.prototype.hasOwnProperty.call(products, alias)) {
                throw new Error(`products/registry.json alias "${alias}" collides with canonical product id`);
            }
            if (!Object.prototype.hasOwnProperty.call(products, target)) {
                throw new Error(`products/registry.json alias "${alias}" targets unknown product "${targetRaw}"`);
            }
            aliases[alias] = target;
        }
    }

    return {
        schema: raw.schema,
        defaultProduct: raw.defaultProduct,
        aliases,
        products,
        registryPath
    };
}

export function resolveProductId(rawId, { repoRoot = DEFAULT_REPO_ROOT, registry = null } = {}) {
    const reg = registry || loadProductRegistry({ repoRoot });
    if (rawId === undefined || rawId === null || String(rawId).trim() === '') {
        return reg.defaultProduct;
    }
    const normalized = String(rawId).trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(reg.products, normalized)) {
        return normalized;
    }
    if (Object.prototype.hasOwnProperty.call(reg.aliases, normalized)) {
        return reg.aliases[normalized];
    }
    const validIds = Object.keys(reg.products).sort().join(', ');
    const validAliases = Object.keys(reg.aliases).sort().join(', ');
    const err = new Error(
        `Unknown product id "${rawId}". Valid products: [${validIds}]`
        + (validAliases ? `; aliases: [${validAliases}]` : '')
    );
    err.code = 'UNKNOWN_PRODUCT_ID';
    throw err;
}

export function getProductManifestPath(id, { repoRoot = DEFAULT_REPO_ROOT, registry = null } = {}) {
    const reg = registry || loadProductRegistry({ repoRoot });
    const canonicalId = resolveProductId(id, { repoRoot, registry: reg });
    const entry = reg.products[canonicalId];
    return resolveSafeRepoPath(
        repoRoot,
        entry.manifest || `products/${canonicalId}/product.manifest.json`,
        `products.${canonicalId}.manifest`
    );
}

export function validateProductManifest(manifest, { expectedId = null, coreVersion = null } = {}) {
    const errors = [];
    const warnings = [];

    if (!isPlainObject(manifest)) {
        return { ok: false, errors: ['manifest must be a JSON object'], warnings };
    }

    if (manifest.schema !== 1) {
        errors.push(`schema must be 1 (got ${JSON.stringify(manifest.schema)})`);
    }

    if (!isNonEmptyString(manifest.id) || !PRODUCT_ID_RE.test(manifest.id)) {
        errors.push(`id must be a kebab-case identifier (got ${JSON.stringify(manifest.id)})`);
    } else if (expectedId && manifest.id !== expectedId) {
        errors.push(`id "${manifest.id}" does not match expected product id "${expectedId}"`);
    }

    if (!isNonEmptyString(manifest.displayName)) {
        errors.push('displayName must be a non-empty string');
    }

    if (!isNonEmptyString(manifest.version) || !SEMVER_RE.test(manifest.version)) {
        errors.push(`version must be a valid SemVer X.Y.Z string (got ${JSON.stringify(manifest.version)})`);
    }

    if (!isNonEmptyString(manifest.minCoreVersion) || !CORE_VERSION_RE.test(manifest.minCoreVersion)) {
        errors.push(`minCoreVersion must match MAJOR.MINOR.PP (got ${JSON.stringify(manifest.minCoreVersion)})`);
    } else if (coreVersion && CORE_VERSION_RE.test(coreVersion)) {
        if (compareVersions(coreVersion, manifest.minCoreVersion) < 0) {
            errors.push(`minCoreVersion (${manifest.minCoreVersion}) exceeds repository core VERSION (${coreVersion})`);
        }
    }

    const targets = manifest.targets;
    if (!Array.isArray(targets) || targets.length === 0) {
        errors.push('targets must be a non-empty array');
    } else {
        const seenTargets = new Set();
        for (const t of targets) {
            if (!VALID_TARGET_SET.has(t)) {
                errors.push(`unsupported target: ${JSON.stringify(t)}`);
            } else if (seenTargets.has(t)) {
                errors.push(`duplicate target: "${t}"`);
            } else {
                seenTargets.add(t);
            }
        }
    }

    if (!VALID_EXECUTION_POLICY_SET.has(manifest.executionPolicy)) {
        errors.push(
            `executionPolicy must be one of [${VALID_EXECUTION_POLICIES.join(', ')}] (got ${JSON.stringify(manifest.executionPolicy)})`
        );
    }

    if (!VALID_NETWORK_ACCESS_SET.has(manifest.networkAccess)) {
        errors.push(
            `networkAccess must be one of [${VALID_NETWORK_ACCESS.join(', ')}] (got ${JSON.stringify(manifest.networkAccess)})`
        );
    }

    if (!Array.isArray(manifest.extensions)) {
        errors.push('extensions must be an array');
    } else {
        const seenExt = new Set();
        for (const ext of manifest.extensions) {
            if (!isNonEmptyString(ext) || !PRODUCT_ID_RE.test(ext)) {
                errors.push(`invalid extension id: ${JSON.stringify(ext)}`);
            } else if (seenExt.has(ext)) {
                errors.push(`duplicate extension id: "${ext}"`);
            } else {
                seenExt.add(ext);
            }
        }
    }

    if (!isPlainObject(manifest.features)) {
        errors.push('features must be a plain object of booleans');
    } else {
        for (const [k, v] of Object.entries(manifest.features)) {
            if (typeof v !== 'boolean') {
                errors.push(`features.${k} must be a boolean (got ${typeof v})`);
            }
        }
    }

    const targetSet = new Set(Array.isArray(targets) ? targets : []);
    const hasCloudTarget = targetSet.has('cloud-bundle');
    const hasDesktopTarget = targetSet.has('macos-dmg') || targetSet.has('windows-nsis');
    const hasSdkTarget = targetSet.has('npm-sdk');
    const isPureSdk = hasSdkTarget && !hasCloudTarget && !hasDesktopTarget;

    if (hasSdkTarget) {
        if (!isNonEmptyString(manifest.npmPackageName) || !NPM_PACKAGE_NAME_RE.test(manifest.npmPackageName.trim())) {
            errors.push(`npmPackageName must be a valid npm package name when targets includes "npm-sdk" (got ${JSON.stringify(manifest.npmPackageName)})`);
        }
    } else if (manifest.npmPackageName !== undefined && manifest.npmPackageName !== null) {
        if (!isNonEmptyString(manifest.npmPackageName) || !NPM_PACKAGE_NAME_RE.test(manifest.npmPackageName.trim())) {
            errors.push(`npmPackageName must be a valid npm package name (got ${JSON.stringify(manifest.npmPackageName)})`);
        }
    }

    // Validate cloud block
    if (manifest.cloud !== null && manifest.cloud !== undefined) {
        if (!isPlainObject(manifest.cloud)) {
            errors.push('cloud must be an object or null');
        } else {
            const c = manifest.cloud;
            if (!isNonEmptyString(c.productEnvId)) {
                errors.push('cloud.productEnvId must be a non-empty string');
            } else if (isNonEmptyString(manifest.id) && c.productEnvId !== manifest.id) {
                errors.push(`cloud.productEnvId "${c.productEnvId}" must match manifest.id "${manifest.id}"`);
            }
            if (c.mode !== undefined && !VALID_CLOUD_MODE_SET.has(c.mode)) {
                errors.push(`cloud.mode must be one of [${VALID_CLOUD_MODES.join(', ')}]`);
            }
            for (const boolKey of [
                'enableS2sEmbedApi',
                'allowKnockFreePublicAccess',
                'mountAdminRoutes',
                'mountLocalSyncRoutes',
                'allowRawSecretReveal'
            ]) {
                if (typeof c[boolKey] !== 'boolean') {
                    errors.push(`cloud.${boolKey} must be a boolean`);
                }
            }
            if (c.forceWatermark !== undefined && typeof c.forceWatermark !== 'boolean') {
                errors.push('cloud.forceWatermark must be a boolean when provided');
            }
            if (!isStringArray(c.allowedFrameAncestors)) {
                errors.push('cloud.allowedFrameAncestors must be an array of strings');
            }
            if (c.defaultClipboardMode !== undefined && !VALID_CLIPBOARD_MODE_SET.has(c.defaultClipboardMode)) {
                errors.push(`cloud.defaultClipboardMode must be one of [${VALID_CLIPBOARD_MODES.join(', ')}] when provided`);
            }
        }
    } else if (hasCloudTarget) {
        errors.push('cloud configuration is required when targets includes "cloud-bundle"');
    }

    // Validate desktop block
    if (manifest.desktop !== null && manifest.desktop !== undefined) {
        if (!isPlainObject(manifest.desktop)) {
            errors.push('desktop must be an object or null');
        } else {
            const d = manifest.desktop;
            if (!isNonEmptyString(d.productName)) {
                errors.push('desktop.productName must be a non-empty string');
            }
            if (!isNonEmptyString(d.identifier) || !REVERSE_DNS_RE.test(d.identifier)) {
                errors.push(`desktop.identifier must be a valid reverse-DNS id (got ${JSON.stringify(d.identifier)})`);
            }
            if (!isNonEmptyString(d.tauriOverlay)) {
                errors.push('desktop.tauriOverlay must be a non-empty relative path');
            }
            if (d.tauriWindowsOverlay !== undefined && d.tauriWindowsOverlay !== null && !isNonEmptyString(d.tauriWindowsOverlay)) {
                errors.push('desktop.tauriWindowsOverlay must be a non-empty string or null');
            }
            if (!isNonEmptyStringArray(d.cargoFeatures)) {
                errors.push('desktop.cargoFeatures must be a non-empty array of feature strings');
            }
        }
    } else if (hasDesktopTarget) {
        errors.push('desktop configuration is required when targets includes "macos-dmg" or "windows-nsis"');
    }

    // Validate frontend block
    if (manifest.frontend !== null && manifest.frontend !== undefined) {
        if (!isPlainObject(manifest.frontend)) {
            errors.push('frontend must be an object or null');
        } else {
            const f = manifest.frontend;
            if (!VALID_FRONTEND_MODE_SET.has(f.mode)) {
                errors.push(`frontend.mode must be one of [${VALID_FRONTEND_MODES.join(', ')}]`);
            }
            if (!isNonEmptyString(f.entry)) {
                errors.push('frontend.entry must be a non-empty string');
            }
            if (!isNonEmptyString(f.outDir)) {
                errors.push('frontend.outDir must be a non-empty string');
            }
            if (f.mode === 'web-only' && !isNonEmptyString(f.tauriAliasShim)) {
                errors.push('frontend.tauriAliasShim is required when frontend.mode is "web-only"');
            }
            if (!isStringArray(f.i18nPacks)) {
                errors.push('frontend.i18nPacks must be an array of strings');
            }
            if (!isStringArray(f.forbiddenImportPatterns)) {
                errors.push('frontend.forbiddenImportPatterns must be an array of strings');
            }
        }
    } else if (hasDesktopTarget) {
        errors.push('frontend configuration is required for desktop targets');
    }

    // Validate packaging block
    if (!isPlainObject(manifest.packaging)) {
        errors.push('packaging must be a plain object');
    } else {
        const p = manifest.packaging;
        if (!isNonEmptyStringArray(p.include)) {
            errors.push('packaging.include must be a non-empty array of glob patterns');
        }
        if (!isStringArray(p.exclude)) {
            errors.push('packaging.exclude must be an array of glob patterns');
        }
        if (hasCloudTarget && !isNonEmptyString(p.cloudEntry)) {
            errors.push('packaging.cloudEntry is required when targets includes "cloud-bundle"');
        }
        if (hasSdkTarget && !isNonEmptyString(p.sdkEntry) && !isNonEmptyString(p.runtimeEntry)) {
            errors.push('packaging.sdkEntry (or runtimeEntry) is required when targets includes "npm-sdk"');
        }
        if (p.sdkEntry !== undefined && p.sdkEntry !== null && !isNonEmptyString(p.sdkEntry)) {
            errors.push('packaging.sdkEntry must be a non-empty relative path when provided');
        }
        if (hasDesktopTarget && !isNonEmptyString(p.desktopEntry)) {
            errors.push('packaging.desktopEntry is required when targets includes desktop targets');
        }
    }

    // Validate securityGate block
    if (!isPlainObject(manifest.securityGate)) {
        errors.push('securityGate must be a plain object');
    } else {
        const sg = manifest.securityGate;
        if (!isStringArray(sg.forbiddenFrontendMarkers)) {
            errors.push('securityGate.forbiddenFrontendMarkers must be an array of strings');
        }
        if (!isStringArray(sg.forbiddenArchiveGlobs)) {
            errors.push('securityGate.forbiddenArchiveGlobs must be an array of strings');
        }
        if (sg.forbiddenSdkMarkers !== undefined && !isStringArray(sg.forbiddenSdkMarkers)) {
            errors.push('securityGate.forbiddenSdkMarkers must be an array of strings when provided');
        }
        if (sg.expectedExports !== undefined && !isStringArray(sg.expectedExports)) {
            errors.push('securityGate.expectedExports must be an array of strings when provided');
        }
        if (sg.disabledRouteProbes !== undefined && !isStringArray(sg.disabledRouteProbes)) {
            errors.push('securityGate.disabledRouteProbes must be an array of strings when provided');
        }
    }

    // Cross-field security invariants
    const feats = isPlainObject(manifest.features) ? manifest.features : {};

    if (isPureSdk) {
        if (manifest.cloud !== null && manifest.cloud !== undefined) {
            errors.push('npm-sdk products must set cloud = null');
        }
        if (manifest.desktop !== null && manifest.desktop !== undefined) {
            errors.push('npm-sdk products must set desktop = null');
        }
        if (manifest.frontend !== null && manifest.frontend !== undefined) {
            errors.push('npm-sdk products must set frontend = null');
        }
    }

    if (manifest.executionPolicy === 'cloud_only') {
        if (manifest.desktop !== null && manifest.desktop !== undefined) {
            errors.push('cloud_only products must set desktop = null');
        }
        if (hasDesktopTarget) {
            errors.push('cloud_only products cannot include desktop targets');
        }
        for (const forbiddenFeat of [
            'localProfiles',
            'cloudSyncProfiles',
            'adminConsole',
            'accountVaultAdmin',
            'farmAutomation',
            'rawSecretReveal',
            'localCamoufoxEngine',
            'netdSidecar'
        ]) {
            if (feats[forbiddenFeat] === true) {
                errors.push(`cloud_only products cannot enable features.${forbiddenFeat}`);
            }
        }
        if (!isPureSdk) {
            if (!isPlainObject(manifest.cloud)) {
                errors.push('cloud_only products must define a cloud configuration block');
            } else {
                if (manifest.cloud.mountAdminRoutes !== false) {
                    errors.push('cloud_only products must set cloud.mountAdminRoutes = false');
                }
                if (manifest.cloud.mountLocalSyncRoutes !== false) {
                    errors.push('cloud_only products must set cloud.mountLocalSyncRoutes = false');
                }
                if (manifest.cloud.allowRawSecretReveal !== false) {
                    errors.push('cloud_only products must set cloud.allowRawSecretReveal = false');
                }
            }
            if (isPlainObject(manifest.frontend) && manifest.frontend.mode !== 'web-only') {
                errors.push('cloud_only products with frontend must use frontend.mode = "web-only"');
            }
        }
    }

    if (manifest.networkAccess === 'public_domain_https' && !isPureSdk) {
        if (!isPlainObject(manifest.cloud)) {
            errors.push('public_domain_https products must define a cloud configuration block');
        } else {
            if (manifest.cloud.allowKnockFreePublicAccess !== true) {
                errors.push('public_domain_https products must set cloud.allowKnockFreePublicAccess = true');
            }
            if (manifest.cloud.mountAdminRoutes !== false) {
                errors.push('public_domain_https products cannot mount admin routes');
            }
            if (manifest.cloud.mountLocalSyncRoutes !== false) {
                errors.push('public_domain_https products cannot mount local sync routes');
            }
            if (manifest.cloud.allowRawSecretReveal !== false) {
                errors.push('public_domain_https products cannot allow raw secret reveal');
            }
        }
    }

    if (manifest.executionPolicy === 'headless_worker') {
        if (manifest.cloud !== null && manifest.cloud !== undefined) {
            errors.push('headless_worker products must set cloud = null');
        }
        if (manifest.desktop !== null && manifest.desktop !== undefined) {
            errors.push('headless_worker products must set desktop = null');
        }
        if (manifest.frontend !== null && manifest.frontend !== undefined) {
            errors.push('headless_worker products must set frontend = null');
        }
    }

    if (manifest.id === 'operator-client' || manifest.desktop?.edition === 'client') {
        for (const forbiddenFeat of ['adminConsole', 'accountVaultAdmin', 'farmAutomation']) {
            if (feats[forbiddenFeat] === true) {
                errors.push(`restricted client product "${manifest.id}" cannot enable features.${forbiddenFeat}`);
            }
        }
    }

    if (hasDesktopTarget && isPlainObject(manifest.frontend) && manifest.frontend.mode !== 'tauri-desktop') {
        errors.push('desktop targets require frontend.mode = "tauri-desktop"');
    }

    return {
        ok: errors.length === 0,
        errors,
        warnings
    };
}

export function loadProductManifest(id, { repoRoot = DEFAULT_REPO_ROOT, registry = null, validate = true } = {}) {
    const reg = registry || loadProductRegistry({ repoRoot });
    const canonicalId = resolveProductId(id, { repoRoot, registry: reg });
    const manifestPath = getProductManifestPath(canonicalId, { repoRoot, registry: reg });
    const manifest = readJsonFileStrict(manifestPath, `products/${canonicalId}/product.manifest.json`);

    if (validate) {
        const coreVersion = readCoreVersion(repoRoot);
        const result = validateProductManifest(manifest, { expectedId: canonicalId, coreVersion });
        if (!result.ok) {
            const err = new Error(
                `Invalid product manifest for "${canonicalId}" (${manifestPath}):\n  - ${result.errors.join('\n  - ')}`
            );
            err.code = 'INVALID_PRODUCT_MANIFEST';
            err.errors = result.errors;
            throw err;
        }
    }

    return manifest;
}

export function validateAllProducts({ repoRoot = DEFAULT_REPO_ROOT } = {}) {
    const errors = [];
    const warnings = [];
    const coreVersion = readCoreVersion(repoRoot);
    let registry;

    try {
        registry = loadProductRegistry({ repoRoot });
    } catch (err) {
        return {
            ok: false,
            coreVersion,
            registry: null,
            products: {},
            errors: [err.message],
            warnings
        };
    }

    const products = {};
    const desktopIdentifiers = new Map();
    const frontendOutDirs = new Map();
    const npmPackageNames = new Map();

    // Check every registered product
    for (const [id, entry] of Object.entries(registry.products)) {
        let manifest;
        try {
            const manifestPath = getProductManifestPath(id, { repoRoot, registry });
            manifest = readJsonFileStrict(manifestPath, `products/${id}/product.manifest.json`);
        } catch (err) {
            errors.push(`${id}: ${err.message}`);
            continue;
        }

        const res = validateProductManifest(manifest, { expectedId: id, coreVersion });
        for (const msg of res.errors) {
            errors.push(`${id}: ${msg}`);
        }
        for (const msg of res.warnings) {
            warnings.push(`${id}: ${msg}`);
        }

        // Cross-check summary metadata declared in registry.json
        if (entry.displayName !== undefined && entry.displayName !== manifest.displayName) {
            errors.push(`${id}: registry.json displayName ("${entry.displayName}") != manifest displayName ("${manifest.displayName}")`);
        }
        if (entry.executionPolicy !== undefined && entry.executionPolicy !== manifest.executionPolicy) {
            errors.push(`${id}: registry.json executionPolicy ("${entry.executionPolicy}") != manifest ("${manifest.executionPolicy}")`);
        }
        if (entry.networkAccess !== undefined && entry.networkAccess !== manifest.networkAccess) {
            errors.push(`${id}: registry.json networkAccess ("${entry.networkAccess}") != manifest ("${manifest.networkAccess}")`);
        }
        if (Array.isArray(entry.targets) && Array.isArray(manifest.targets)) {
            const a = [...entry.targets].sort().join(',');
            const b = [...manifest.targets].sort().join(',');
            if (a !== b) {
                errors.push(`${id}: registry.json targets [${entry.targets.join(', ')}] != manifest targets [${manifest.targets.join(', ')}]`);
            }
        }

        if (manifest.desktop?.identifier) {
            const existing = desktopIdentifiers.get(manifest.desktop.identifier);
            if (existing) {
                errors.push(`${id}: duplicate desktop.identifier "${manifest.desktop.identifier}" (already used by "${existing}")`);
            } else {
                desktopIdentifiers.set(manifest.desktop.identifier, id);
            }
        }

        if (manifest.frontend?.outDir) {
            const normalizedOutDir = manifest.frontend.outDir.replace(/\\/g, '/').replace(/\/+$/, '');
            const existing = frontendOutDirs.get(normalizedOutDir);
            if (existing) {
                errors.push(`${id}: duplicate frontend.outDir "${normalizedOutDir}" (already used by "${existing}")`);
            } else {
                frontendOutDirs.set(normalizedOutDir, id);
            }
        }

        if (manifest.npmPackageName) {
            const pkgName = String(manifest.npmPackageName).trim().toLowerCase();
            const existing = npmPackageNames.get(pkgName);
            if (existing) {
                errors.push(`${id}: duplicate npmPackageName "${manifest.npmPackageName}" (already used by "${existing}")`);
            } else {
                npmPackageNames.set(pkgName, id);
            }
        }

        products[id] = manifest;
    }

    // Detect unregistered orphan product manifests on disk
    const productsDir = path.join(repoRoot, 'products');
    if (fs.existsSync(productsDir)) {
        for (const ent of fs.readdirSync(productsDir, { withFileTypes: true })) {
            if (!ent.isDirectory()) continue;
            const candidateManifest = path.join(productsDir, ent.name, 'product.manifest.json');
            if (fs.existsSync(candidateManifest) && !Object.prototype.hasOwnProperty.call(registry.products, ent.name)) {
                errors.push(`unregistered product directory "products/${ent.name}/product.manifest.json" is missing from products/registry.json`);
            }
        }
    }

    return {
        ok: errors.length === 0,
        coreVersion,
        registry,
        products,
        errors,
        warnings
    };
}

function parseCliArgs(argv) {
    const opts = {
        repoRoot: DEFAULT_REPO_ROOT,
        product: '',
        json: false,
        help: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') opts.help = true;
        else if (arg === '--json') opts.json = true;
        else if (arg === '--product' && argv[i + 1]) opts.product = argv[++i];
        else if (arg.startsWith('--product=')) opts.product = arg.slice('--product='.length);
        else if (arg === '--repo-root' && argv[i + 1]) opts.repoRoot = path.resolve(argv[++i]);
        else if (arg.startsWith('--repo-root=')) opts.repoRoot = path.resolve(arg.slice('--repo-root='.length));
    }
    return opts;
}

const isMain = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === path.resolve(__filename);
    }
})();

if (isMain) {
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.help) {
        console.log(`Usage: node ops/scripts/product-manifest.mjs [--product <id>] [--repo-root <dir>] [--json]`);
        process.exit(0);
    }
    try {
        if (opts.product) {
            const resolved = resolveProductId(opts.product, { repoRoot: opts.repoRoot });
            const manifest = loadProductManifest(resolved, { repoRoot: opts.repoRoot, validate: true });
            if (opts.json) {
                console.log(JSON.stringify({ ok: true, id: resolved, manifest }, null, 2));
            } else {
                console.log(`[product-manifest] OK: ${resolved} v${manifest.version} (policy=${manifest.executionPolicy}, targets=${manifest.targets.join(',')})`);
            }
            process.exit(0);
        }

        const result = validateAllProducts({ repoRoot: opts.repoRoot });
        if (opts.json) {
            console.log(JSON.stringify({
                ok: result.ok,
                coreVersion: result.coreVersion,
                productIds: Object.keys(result.products).sort(),
                aliases: result.registry?.aliases || {},
                errors: result.errors,
                warnings: result.warnings
            }, null, 2));
        } else if (result.ok) {
            const ids = Object.keys(result.products).sort();
            console.log(`[product-manifest] OK: validated ${ids.length} product(s) [${ids.join(', ')}] (core=${result.coreVersion || 'n/a'})`);
        } else {
            console.error(`[product-manifest] FAILED (${result.errors.length} error(s)):`);
            for (const err of result.errors) {
                console.error(`  - ${err}`);
            }
        }
        process.exit(result.ok ? 0 : 1);
    } catch (err) {
        if (opts.json) {
            console.log(JSON.stringify({ ok: false, errors: [err.message] }, null, 2));
        } else {
            console.error(`[product-manifest] ERROR: ${err.message}`);
        }
        process.exit(1);
    }
}
