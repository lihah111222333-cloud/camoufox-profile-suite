#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Source-level architectural dependency direction guard:
//   Rule 1 (core-no-biz-ref):
//     fingerprint/src/**, fingerprint/shared/**, ops/cloud-server/**
//     MUST NOT reference farm/**, biz/**, extensions/**, products/**
//     via static import/export, dynamic import(), require(), new URL(..., import.meta.url),
//     or path.resolve()/path.join().
//   Rule 2 (ext-no-cross-ext-ref):
//     extensions/<A>/** MUST NOT reference extensions/<B>/** (A !== B).
//   Rule 3 (shared-no-biz-file):
//     fingerprint/shared/** MUST NOT add business-specific modules (e.g. antigravity-eligibility.mjs).
//
// Modes:
//   Default: enforces zero NEW violations against --baseline (default ops/scripts/dep-boundary-baseline.json).
//   --strict: zero-tolerance mode (ignores baseline; used for Phase 1 acceptance).
//   --write-baseline: writes current violations to the baseline JSON file.
//   --json: outputs machine-readable JSON report.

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

export const DEFAULT_BASELINE_REL_PATH = 'ops/scripts/dep-boundary-baseline.json';

export const RULES = Object.freeze({
    CORE_NO_BIZ_REF: 'core-no-biz-ref',
    EXT_NO_CROSS_EXT_REF: 'ext-no-cross-ext-ref',
    SHARED_NO_BIZ_FILE: 'shared-no-biz-file'
});

const CORE_SCAN_ROOTS = Object.freeze([
    'fingerprint/src',
    'fingerprint/shared',
    'ops/cloud-server'
]);

const FORBIDDEN_CORE_TARGETS = Object.freeze([
    'farm',
    'biz',
    'extensions',
    'products'
]);

const CODE_FILE_EXTS = new Set([
    '.js',
    '.mjs',
    '.cjs',
    '.ts',
    '.tsx',
    '.mts',
    '.cts'
]);

const SKIP_DIR_NAMES = new Set([
    'node_modules',
    '.git',
    'dist',
    'dist-profiles',
    'target',
    'data',
    'novnc',
    '__pycache__'
]);

const SHARED_BIZ_FILENAME_PATTERNS = Object.freeze([
    /(?:^|\/|[-_.])antigravity(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])gmail(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])google(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])gemini(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])promo(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])taizi(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])youtube(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])sekiro(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])phone-edge(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])signup(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])uplevel(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])farm(?:[-_.]|$)/i,
    /(?:^|\/|[-_.])cockpit(?:[-_.]|$)/i
]);

const REGEX_PRECEDING_KEYWORDS = new Set([
    'return',
    'case',
    'throw',
    'in',
    'of',
    'typeof',
    'void',
    'delete',
    'await',
    'yield',
    'else',
    'do'
]);

const REGEX_PRECEDING_CHARS = new Set([
    '=', '(', ',', ':', '[', '!', '&', '|', '?', '{', '}', ';', '~', '+', '-', '*', '%', '^', '<', '>'
]);

const DIRNAME_ARG_RE = /^(?:__[a-zA-Z0-9_]*dir[a-zA-Z0-9_]*|HERE|DIR|CURRENT_DIR|SCRIPT_DIR|dirname|path\.dirname\(|fileURLToPath\()/i;
const REPO_ROOT_ARG_RE = /^(?:[A-Za-z0-9_]*REPO_ROOT|repoRoot|workspaceRoot|WORKSPACE_ROOT|projectRoot|PROJECT_ROOT|process\.cwd\(\))$/i;

function toPosixPath(p) {
    return String(p || '').replace(/\\/g, '/');
}

export function makeViolationKey(v) {
    return `${v.rule}|${toPosixPath(v.file)}|${toPosixPath(v.target)}`;
}

function walkCodeFiles(repoRoot, relDir) {
    const absDir = path.join(repoRoot, relDir);
    if (!fs.existsSync(absDir)) return [];
    const results = [];

    const visit = (curAbs, curRel) => {
        let entries;
        try {
            entries = fs.readdirSync(curAbs, { withFileTypes: true });
        } catch {
            return;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const ent of entries) {
            if (ent.name === '.DS_Store' || ent.name.startsWith('._')) continue;
            const childAbs = path.join(curAbs, ent.name);
            const childRel = `${curRel}/${ent.name}`;
            let lstat;
            try {
                lstat = fs.lstatSync(childAbs);
            } catch {
                continue;
            }
            if (lstat.isSymbolicLink()) continue;
            if (lstat.isDirectory()) {
                if (SKIP_DIR_NAMES.has(ent.name)) continue;
                visit(childAbs, childRel);
            } else if (lstat.isFile()) {
                const ext = path.extname(ent.name).toLowerCase();
                if (CODE_FILE_EXTS.has(ext)) {
                    results.push({ absPath: childAbs, relPath: toPosixPath(childRel) });
                }
            }
        }
    };

    visit(absDir, toPosixPath(relDir));
    return results;
}

function canStartRegexLiteral(source, slashIndex) {
    let j = slashIndex - 1;
    while (j >= 0 && /\s/.test(source[j])) j -= 1;
    if (j < 0) return true;
    const ch = source[j];
    if (REGEX_PRECEDING_CHARS.has(ch)) return true;
    if (/[A-Za-z0-9_$]/.test(ch)) {
        let start = j;
        while (start > 0 && /[A-Za-z0-9_$]/.test(source[start - 1])) start -= 1;
        const word = source.slice(start, j + 1);
        return REGEX_PRECEDING_KEYWORDS.has(word);
    }
    return false;
}

/**
 * Strip JS/TS comments while preserving exact character positions and newlines
 * so line numbers remain identical to the raw source file.
 */
export function stripCommentsPreserveLines(source) {
    const out = [];
    const n = source.length;
    let i = 0;

    while (i < n) {
        const ch = source[i];
        const next = source[i + 1];

        // Single-line comment
        if (ch === '/' && next === '/') {
            while (i < n && source[i] !== '\n') {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        // Block comment
        if (ch === '/' && next === '*') {
            out.push(' ', ' ');
            i += 2;
            while (i < n && !(source[i] === '*' && source[i + 1] === '/')) {
                out.push(source[i] === '\n' ? '\n' : ' ');
                i += 1;
            }
            if (i < n) {
                out.push(' ', ' ');
                i += 2;
            }
            continue;
        }

        // Single or double quoted string literal
        if (ch === "'" || ch === '"') {
            const quote = ch;
            out.push(ch);
            i += 1;
            while (i < n) {
                const c = source[i];
                out.push(c);
                i += 1;
                if (c === '\\' && i < n) {
                    out.push(source[i]);
                    i += 1;
                    continue;
                }
                if (c === quote || c === '\n') break;
            }
            continue;
        }

        // Template literal (tracks ${...} brace nesting while preserving characters)
        if (ch === '`') {
            out.push(ch);
            i += 1;
            const braceStack = [];
            while (i < n) {
                const c = source[i];
                if (braceStack.length === 0) {
                    if (c === '\\' && i + 1 < n) {
                        out.push(c, source[i + 1]);
                        i += 2;
                        continue;
                    }
                    if (c === '$' && source[i + 1] === '{') {
                        out.push('$', '{');
                        i += 2;
                        braceStack.push(1);
                        continue;
                    }
                    out.push(c);
                    i += 1;
                    if (c === '`') break;
                } else {
                    if (c === "'" || c === '"') {
                        const q = c;
                        out.push(c);
                        i += 1;
                        while (i < n) {
                            const sc = source[i];
                            out.push(sc);
                            i += 1;
                            if (sc === '\\' && i < n) {
                                out.push(source[i]);
                                i += 1;
                                continue;
                            }
                            if (sc === q || sc === '\n') break;
                        }
                        continue;
                    }
                    if (c === '{') {
                        braceStack[braceStack.length - 1] += 1;
                    } else if (c === '}') {
                        braceStack[braceStack.length - 1] -= 1;
                        if (braceStack[braceStack.length - 1] === 0) {
                            braceStack.pop();
                        }
                    }
                    out.push(c);
                    i += 1;
                }
            }
            continue;
        }

        // Regex literal on a single line (avoids misinterpreting quotes or // inside regexes;
        // exclude `</tag>` closing JSX/TSX tags)
        if (ch === '/' && next !== '/' && next !== '*' && source[i - 1] !== '<' && canStartRegexLiteral(source, i)) {
            let k = i + 1;
            let inCharClass = false;
            let closed = false;
            while (k < n && source[k] !== '\n') {
                const rc = source[k];
                if (rc === '\\') {
                    k += 2;
                    continue;
                }
                if (rc === '[') inCharClass = true;
                else if (rc === ']') inCharClass = false;
                else if (rc === '/' && !inCharClass) {
                    closed = true;
                    k += 1;
                    while (k < n && /[a-z]/i.test(source[k])) k += 1;
                    break;
                }
                k += 1;
            }
            if (closed) {
                for (let p = i; p < k; p += 1) out.push(source[p]);
                i = k;
                continue;
            }
        }

        out.push(ch);
        i += 1;
    }

    return out.join('');
}

function buildLineStarts(source) {
    const starts = [0];
    for (let i = 0; i < source.length; i += 1) {
        if (source[i] === '\n') starts.push(i + 1);
    }
    return starts;
}

function lineNumberAt(lineStarts, offset) {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (lineStarts[mid] <= offset) lo = mid + 1;
        else hi = mid - 1;
    }
    return Math.max(1, hi + 1);
}

function parseSimpleStringLiteral(expr) {
    const trimmed = String(expr || '').trim();
    if (trimmed.length < 2) return null;
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === "'" && last === "'") || (first === '"' && last === '"')) {
        const inner = trimmed.slice(1, -1);
        // Reject compound expressions like 'a' + 'b'
        let i = 0;
        while (i < inner.length) {
            if (inner[i] === '\\') {
                i += 2;
                continue;
            }
            if (inner[i] === first) return null;
            i += 1;
        }
        return inner;
    }
    if (first === '`' && last === '`') {
        const inner = trimmed.slice(1, -1);
        if (inner.includes('${') || inner.includes('`')) return null;
        return inner;
    }
    return null;
}

function extractBalancedCallArgs(source, openParenIdx) {
    const args = [];
    let i = openParenIdx + 1;
    let argStart = i;
    let parenDepth = 1;
    let bracketDepth = 0;
    let braceDepth = 0;
    const n = source.length;

    while (i < n && parenDepth > 0) {
        const ch = source[i];
        if (ch === "'" || ch === '"' || ch === '`') {
            const q = ch;
            i += 1;
            while (i < n) {
                if (source[i] === '\\') {
                    i += 2;
                    continue;
                }
                if (source[i] === q) {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if (ch === '(') parenDepth += 1;
        else if (ch === ')') {
            parenDepth -= 1;
            if (parenDepth === 0) {
                const slice = source.slice(argStart, i).trim();
                if (slice) args.push(slice);
                break;
            }
        } else if (ch === '[') bracketDepth += 1;
        else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
        else if (ch === '{') braceDepth += 1;
        else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
        else if (ch === ',' && parenDepth === 1 && bracketDepth === 0 && braceDepth === 0) {
            args.push(source.slice(argStart, i).trim());
            argStart = i + 1;
        }
        i += 1;
    }

    return parenDepth === 0 ? args : null;
}

function resolveSpecifierToRepoPath(rawSpec, sourceDir, { fromRepoRoot = false } = {}) {
    const cleaned = toPosixPath(rawSpec).split(/[?#]/)[0].trim();
    if (!cleaned) return null;
    if (/^(?:node:|https?:|data:|file:|mailto:)/i.test(cleaned)) return null;

    if (fromRepoRoot) {
        const stripped = cleaned.replace(/^\/+/, '');
        const norm = path.posix.normalize(stripped);
        if (!norm || norm === '.' || norm.startsWith('..')) return null;
        return norm;
    }

    if (cleaned.startsWith('./') || cleaned.startsWith('../') || cleaned === '.' || cleaned === '..') {
        const norm = path.posix.normalize(path.posix.join(sourceDir, cleaned));
        if (!norm || norm === '.' || norm.startsWith('..')) return null;
        return norm;
    }

    // Bare repo-root-relative specifier such as "extensions/foo/bar.mjs" or "farm/core/y.mjs"
    if (/^(?:farm|biz|extensions|products)(?:\/|$)/.test(cleaned)) {
        const norm = path.posix.normalize(cleaned);
        if (!norm || norm.startsWith('..')) return null;
        return norm;
    }

    return null;
}

function collectConsecutiveLiterals(rawArgs, startIndex) {
    const out = [];
    for (let i = startIndex; i < rawArgs.length; i += 1) {
        const lit = parseSimpleStringLiteral(rawArgs[i]);
        if (lit === null) break;
        out.push(lit);
    }
    return out;
}

export function extractFileReferences(rawSource, sourceRelFile) {
    const clean = stripCommentsPreserveLines(rawSource);
    const lineStarts = buildLineStarts(rawSource);
    const sourceDir = path.posix.dirname(toPosixPath(sourceRelFile));
    const refs = [];

    const addRef = (kind, rawSpec, index, { fromRepoRoot = false } = {}) => {
        const resolved = resolveSpecifierToRepoPath(rawSpec, sourceDir, { fromRepoRoot });
        if (!resolved) return;
        refs.push({
            kind,
            rawSpec,
            target: resolved,
            line: lineNumberAt(lineStarts, index)
        });
    };

    // 1a. Static import ... from '...'
    const staticImportFromRe = /(?:^|[;\n])\s*import\s+(?:type\s+)?(?:[*A-Za-z0-9_$\s,{}]+?)\s+from\s+(['"])([^'"\n]+)\1/g;
    let m;
    while ((m = staticImportFromRe.exec(clean)) !== null) {
        addRef('static-import', m[2], m.index);
    }

    // 1b. Static export ... from '...'
    const staticExportFromRe = /(?:^|[;\n])\s*export\s+(?:type\s+)?(?:\*(?:\s+as\s+[A-Za-z0-9_$]+)?|\{[^}]*\})\s+from\s+(['"])([^'"\n]+)\1/g;
    while ((m = staticExportFromRe.exec(clean)) !== null) {
        addRef('static-export', m[2], m.index);
    }

    // 2. Side-effect static import '...'
    const sideEffectImportRe = /(?:^|[;\n])\s*import\s+(['"])([^'"\n]+)\1/g;
    while ((m = sideEffectImportRe.exec(clean)) !== null) {
        addRef('static-import', m[2], m.index);
    }

    // 3. Dynamic import('...') / require('...') / require.resolve('...')
    const dynamicCallRe = /\b(import|require(?:\.resolve)?)\s*\(\s*(['"`])([^'"`\n]+)\2\s*\)/g;
    while ((m = dynamicCallRe.exec(clean)) !== null) {
        const spec = m[3];
        if (m[2] === '`' && spec.includes('${')) continue;
        addRef(m[1] === 'import' ? 'dynamic-import' : 'require', spec, m.index);
    }

    // 4. new URL('...', import.meta.url)
    const newUrlRe = /\bnew\s+URL\s*\(\s*(['"`])([^'"`\n]+)\1\s*,\s*import\.meta\.url\s*\)/g;
    while ((m = newUrlRe.exec(clean)) !== null) {
        const spec = m[2];
        if (m[1] === '`' && spec.includes('${')) continue;
        addRef('import-meta-url', spec, m.index);
    }

    // 5. path.resolve(...) and path.join(...)
    const pathCallRe = /\bpath\.(?:posix\.)?(resolve|join)\s*\(/g;
    while ((m = pathCallRe.exec(clean)) !== null) {
        const method = m[1];
        const openParenIdx = m.index + m[0].length - 1;
        const args = extractBalancedCallArgs(clean, openParenIdx);
        if (!args || args.length === 0) continue;

        const firstTrimmed = args[0].trim();
        const firstLit = parseSimpleStringLiteral(firstTrimmed);

        if (firstLit === null && args.length >= 2) {
            if (DIRNAME_ARG_RE.test(firstTrimmed)) {
                const segs = collectConsecutiveLiterals(args, 1);
                if (segs.length > 0) {
                    const joined = segs.map((s) => toPosixPath(s)).join('/');
                    const relSpec = (joined.startsWith('./') || joined.startsWith('../')) ? joined : `./${joined}`;
                    addRef(`path.${method}`, relSpec, m.index);
                }
            } else if (REPO_ROOT_ARG_RE.test(firstTrimmed)) {
                const segs = collectConsecutiveLiterals(args, 1);
                if (segs.length > 0) {
                    const joined = segs.map((s) => toPosixPath(s)).join('/');
                    addRef(`path.${method}`, joined, m.index, { fromRepoRoot: true });
                }
            } else {
                // Unknown base variable: still catch explicit relative traversals (../) inside args
                for (let idx = 1; idx < args.length; idx += 1) {
                    const lit = parseSimpleStringLiteral(args[idx]);
                    if (lit && (lit.startsWith('../') || lit.startsWith('./'))) {
                        addRef(`path.${method}`, lit, m.index);
                    }
                }
            }
        } else if (firstLit !== null) {
            const segs = collectConsecutiveLiterals(args, 0);
            if (segs.length > 0) {
                const joined = segs.map((s) => toPosixPath(s)).join('/');
                if (joined.startsWith('./') || joined.startsWith('../')) {
                    addRef(`path.${method}`, joined, m.index);
                } else if (/^(?:farm|biz|extensions|products)(?:\/|$)/.test(joined)) {
                    addRef(`path.${method}`, joined, m.index, { fromRepoRoot: true });
                }
            }
        }
    }

    return refs;
}

function getTopSegment(posixPath) {
    const clean = toPosixPath(posixPath).replace(/^\/+/, '');
    const slash = clean.indexOf('/');
    return slash === -1 ? clean : clean.slice(0, slash);
}

function getExtensionName(posixPath) {
    const clean = toPosixPath(posixPath).replace(/^\/+/, '');
    if (!clean.startsWith('extensions/')) return null;
    const rest = clean.slice('extensions/'.length);
    const slash = rest.indexOf('/');
    const name = slash === -1 ? rest : rest.slice(0, slash);
    return name || null;
}

function isBusinessSpecificSharedFile(relPath) {
    if (!relPath.startsWith('fingerprint/shared/')) return false;
    const subPath = relPath.slice('fingerprint/shared/'.length);
    return SHARED_BIZ_FILENAME_PATTERNS.some((re) => re.test(subPath));
}

export function scanDepBoundaries({ repoRoot = DEFAULT_REPO_ROOT } = {}) {
    const resolvedRoot = path.resolve(repoRoot);
    const violationMap = new Map();
    let scannedFiles = 0;

    const recordViolation = (v) => {
        const key = makeViolationKey(v);
        const existing = violationMap.get(key);
        if (existing) {
            existing.occurrences += 1;
            return;
        }
        violationMap.set(key, {
            key,
            rule: v.rule,
            file: toPosixPath(v.file),
            target: toPosixPath(v.target),
            kind: v.kind,
            line: v.line,
            rawSpec: v.rawSpec,
            message: v.message,
            occurrences: 1
        });
    };

    // Rule 1 & Rule 3: Scan fingerprint/src/**, fingerprint/shared/**, ops/cloud-server/**
    const forbiddenCoreSet = new Set(FORBIDDEN_CORE_TARGETS);
    for (const rootRel of CORE_SCAN_ROOTS) {
        const files = walkCodeFiles(resolvedRoot, rootRel);
        for (const { absPath, relPath } of files) {
            scannedFiles += 1;

            // Rule 3: Business-specific files inside fingerprint/shared/**
            if (isBusinessSpecificSharedFile(relPath)) {
                recordViolation({
                    rule: RULES.SHARED_NO_BIZ_FILE,
                    file: relPath,
                    target: relPath,
                    kind: 'shared-file',
                    line: 1,
                    rawSpec: relPath,
                    message: `Business-specific file "${relPath}" is forbidden inside fingerprint/shared/**; move to extensions/<biz>/`
                });
            }

            // Rule 1: Forbidden references to farm/**, biz/**, extensions/**, products/**
            let rawSource;
            try {
                rawSource = fs.readFileSync(absPath, 'utf8');
            } catch {
                continue;
            }
            const refs = extractFileReferences(rawSource, relPath);
            for (const ref of refs) {
                const top = getTopSegment(ref.target);
                if (forbiddenCoreSet.has(top)) {
                    recordViolation({
                        rule: RULES.CORE_NO_BIZ_REF,
                        file: relPath,
                        target: ref.target,
                        kind: ref.kind,
                        line: ref.line,
                        rawSpec: ref.rawSpec,
                        message: `Core/cloud layer "${relPath}:${ref.line}" must not reference "${ref.target}" (${ref.kind})`
                    });
                }
            }
        }
    }

    // Rule 2: Scan extensions/<A>/** -> forbid referencing extensions/<B>/** (A !== B)
    const extFiles = walkCodeFiles(resolvedRoot, 'extensions');
    for (const { absPath, relPath } of extFiles) {
        scannedFiles += 1;
        const sourceExt = getExtensionName(relPath);
        if (!sourceExt) continue;
        let rawSource;
        try {
            rawSource = fs.readFileSync(absPath, 'utf8');
        } catch {
            continue;
        }
        const refs = extractFileReferences(rawSource, relPath);
        for (const ref of refs) {
            const targetExt = getExtensionName(ref.target);
            if (targetExt && targetExt !== sourceExt) {
                recordViolation({
                    rule: RULES.EXT_NO_CROSS_EXT_REF,
                    file: relPath,
                    target: ref.target,
                    kind: ref.kind,
                    line: ref.line,
                    rawSpec: ref.rawSpec,
                    message: `Extension "${sourceExt}" (${relPath}:${ref.line}) must not reference sibling extension "${targetExt}" (${ref.target})`
                });
            }
        }
    }

    const violations = [...violationMap.values()].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    return {
        repoRoot: resolvedRoot,
        scannedFiles,
        violations
    };
}

export function loadBaseline(baselinePath) {
    if (!baselinePath || !fs.existsSync(baselinePath)) {
        return { exists: false, entries: [], keys: new Set(), reasonsByKey: new Map() };
    }
    const raw = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
    if (!raw || typeof raw !== 'object' || raw.schema !== 1 || !Array.isArray(raw.entries)) {
        throw new Error(`Invalid dependency boundary baseline format: ${baselinePath}`);
    }
    const keys = new Set();
    const reasonsByKey = new Map();
    for (const entry of raw.entries) {
        if (!entry || typeof entry !== 'object') continue;
        const key = typeof entry.key === 'string' && entry.key.trim()
            ? entry.key.trim()
            : (entry.rule && entry.file && entry.target ? makeViolationKey(entry) : '');
        if (!key) continue;
        keys.add(key);
        if (typeof entry.reason === 'string' && entry.reason.trim()) {
            reasonsByKey.set(key, entry.reason.trim());
        }
    }
    return { exists: true, entries: raw.entries, keys, reasonsByKey };
}

export function writeBaselineFile(baselinePath, violations) {
    let existingReasons = new Map();
    if (fs.existsSync(baselinePath)) {
        try {
            existingReasons = loadBaseline(baselinePath).reasonsByKey;
        } catch {
            existingReasons = new Map();
        }
    }
    const sorted = [...violations].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    const doc = {
        schema: 1,
        description: 'Recorded architectural dependency debt baseline. Any new violation not listed here fails dep-boundary-guard. Use --strict to enforce zero debt.',
        entries: sorted.map((v) => ({
            key: v.key,
            rule: v.rule,
            file: v.file,
            target: v.target,
            reason: existingReasons.get(v.key) || v.message || 'Existing architectural debt recorded in baseline'
        }))
    };
    fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
    fs.writeFileSync(baselinePath, `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
    return doc;
}

export function evaluateDepBoundaries({
    repoRoot = DEFAULT_REPO_ROOT,
    baselinePath = null,
    strict = false
} = {}) {
    const resolvedRoot = path.resolve(repoRoot);
    const scan = scanDepBoundaries({ repoRoot: resolvedRoot });

    const effectiveBaselinePath = strict
        ? null
        : (baselinePath ? path.resolve(baselinePath) : path.join(resolvedRoot, DEFAULT_BASELINE_REL_PATH));

    const baseline = effectiveBaselinePath && fs.existsSync(effectiveBaselinePath)
        ? loadBaseline(effectiveBaselinePath)
        : { exists: false, entries: [], keys: new Set(), reasonsByKey: new Map() };

    const newViolations = [];
    const baselinedViolations = [];
    const seenKeys = new Set();

    for (const v of scan.violations) {
        seenKeys.add(v.key);
        if (!strict && baseline.keys.has(v.key)) {
            baselinedViolations.push(v);
        } else {
            newViolations.push(v);
        }
    }

    const staleBaselineKeys = strict
        ? []
        : [...baseline.keys].filter((k) => !seenKeys.has(k)).sort();

    return {
        ok: newViolations.length === 0,
        strict: Boolean(strict),
        repoRoot: resolvedRoot,
        baselinePath: effectiveBaselinePath,
        baselineLoaded: baseline.exists,
        scannedFiles: scan.scannedFiles,
        totalViolations: scan.violations.length,
        violations: scan.violations,
        newViolations,
        baselinedViolations,
        staleBaselineKeys
    };
}

export function parseArgs(argv = process.argv.slice(2)) {
    const opts = {
        repoRoot: DEFAULT_REPO_ROOT,
        baseline: '',
        strict: false,
        writeBaseline: false,
        json: false,
        help: false
    };
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') opts.help = true;
        else if (arg === '--strict' || arg === '--no-baseline') opts.strict = true;
        else if (arg === '--write-baseline') opts.writeBaseline = true;
        else if (arg === '--json') opts.json = true;
        else if (arg === '--baseline' && argv[i + 1]) opts.baseline = argv[++i];
        else if (arg.startsWith('--baseline=')) opts.baseline = arg.slice('--baseline='.length);
        else if (arg === '--repo-root' && argv[i + 1]) opts.repoRoot = path.resolve(argv[++i]);
        else if (arg.startsWith('--repo-root=')) opts.repoRoot = path.resolve(arg.slice('--repo-root='.length));
    }
    return opts;
}

function printHelp() {
    console.log(`Usage:
  node ops/scripts/dep-boundary-guard.mjs [options]

Options:
  --baseline <path>   Baseline JSON path (default: ops/scripts/dep-boundary-baseline.json)
  --strict            Zero-tolerance mode (ignore baseline; fail on any violation)
  --write-baseline    Write current detected violations to baseline file and exit 0
  --repo-root <dir>   Override repository root to scan
  --json              Emit machine-readable JSON output
  --help              Show this help message
`);
}

const isMain = Boolean(process.argv[1]) && (() => {
    try {
        return fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(__filename);
    } catch {
        return path.resolve(process.argv[1]) === path.resolve(__filename);
    }
})();

if (isMain) {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) {
        printHelp();
        process.exit(0);
    }

    const baselinePath = opts.baseline
        ? path.resolve(opts.baseline)
        : path.join(opts.repoRoot, DEFAULT_BASELINE_REL_PATH);

    try {
        if (opts.writeBaseline) {
            const scan = scanDepBoundaries({ repoRoot: opts.repoRoot });
            const doc = writeBaselineFile(baselinePath, scan.violations);
            if (opts.json) {
                console.log(JSON.stringify({
                    ok: true,
                    action: 'write-baseline',
                    baselinePath,
                    scannedFiles: scan.scannedFiles,
                    entriesWritten: doc.entries.length,
                    entries: doc.entries
                }, null, 2));
            } else {
                console.log(
                    `[dep-boundary-guard] Wrote ${doc.entries.length} baseline entry(ies) to ${baselinePath} (scanned ${scan.scannedFiles} file(s))`
                );
            }
            process.exit(0);
        }

        const report = evaluateDepBoundaries({
            repoRoot: opts.repoRoot,
            baselinePath: opts.strict ? null : baselinePath,
            strict: opts.strict
        });

        if (opts.json) {
            console.log(JSON.stringify(report, null, 2));
        } else if (report.ok) {
            console.log(
                `[dep-boundary-guard] OK (mode=${report.strict ? 'strict' : 'baseline'}, scanned=${report.scannedFiles}, new=0, baselined=${report.baselinedViolations.length}, stale=${report.staleBaselineKeys.length})`
            );
            if (report.staleBaselineKeys.length > 0) {
                console.log('[dep-boundary-guard] Stale baseline entries that can be pruned:');
                for (const key of report.staleBaselineKeys) {
                    console.log(`  - ${key}`);
                }
            }
        } else {
            console.error(
                `[dep-boundary-guard] FAILED (mode=${report.strict ? 'strict' : 'baseline'}, scanned=${report.scannedFiles}, blocking=${report.newViolations.length}, baselined=${report.baselinedViolations.length}):`
            );
            for (const v of report.newViolations) {
                console.error(`  - [${v.rule}] ${v.file}:${v.line} -> ${v.target} (${v.kind})`);
            }
        }
        process.exit(report.ok ? 0 : 1);
    } catch (err) {
        if (opts.json) {
            console.log(JSON.stringify({ ok: false, error: err.message }, null, 2));
        } else {
            console.error(`[dep-boundary-guard] ERROR: ${err.message}`);
        }
        process.exit(1);
    }
}
