// SPDX-License-Identifier: AGPL-3.0-or-later
// Virtual-camera telemetry storage, strict privacy whitelist sanitization,
// SQLite aggregation, and automatic retention/size pruning.
//
// Hard invariants:
//   - Zero image/frame/base64 payloads, zero file paths, zero URLs, zero PII.
//   - Only numeric values, short enum/error-code strings (<=64 chars), and a
//     salted 12-hex-char `profile_hash` (salt stored at 0600).
//   - Non-blocking, non-throwing recording so camera/gUM paths are never blocked.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const DEFAULT_MAX_DB_BYTES = 50 * 1024 * 1024; // 50 MB
export const DEFAULT_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const MAX_SHORT_STRING_LEN = 64;
export const MAX_FAIL_CODES = 16;

const APP_SUPPORT_DIR_NAME = 'dev.camoufox.studio';
const SALT_FILENAME = 'camera-telemetry.salt';
const DB_FILENAME = 'camera-telemetry.sqlite';

const COMMON_KEYS = Object.freeze(['ts_ms', 'event', 'profile_hash', 'dropped_keys']);

export const ALLOWED_KEYS = Object.freeze({
    common: COMMON_KEYS,
    camera_source_set: Object.freeze(['mode', 'ok', 'err_code']),
    camera_launch_inject: Object.freeze(['mode', 'injected', 'armed_ms']),
    camera_first_frame: Object.freeze(['latency_ms', 'mode']),
    camera_selfcheck: Object.freeze(['mode', 'ok', 'duration_ms', 'fail_count', 'fail_codes']),
    camera_gesture: Object.freeze(['action', 'channel', 'status', 'api_ok', 'kernel_applied', 'latency_ms', 'fail_code']),
    camera_identity_job: Object.freeze([
        'kind',
        'phase',
        'elapsed_ms',
        'face_px',
        'face_cnt',
        'action_cnt',
        'restore_used',
        'ok',
        'err_code'
    ]),
    camera_pack_fetch: Object.freeze(['bytes', 'ms', 'ok', 'err_code']),
    camera_gum_error: Object.freeze(['err_name', 'phase']),
    camera_geometry_gate: Object.freeze(['backgroundDiff', 'edgeShiftPx', 'faceP95', 'ok']),
    camera_pacing_switch: Object.freeze(['pacing', 'reason']),
    camera_telemetry_prune: Object.freeze(['removed'])
});

export const EVENT_NAMES = Object.freeze(
    Object.keys(ALLOWED_KEYS).filter((k) => k !== 'common')
);

const EVENT_SET = new Set(EVENT_NAMES);
const COMMON_SET = new Set(COMMON_KEYS);
const PROFILE_HASH_RE = /^[0-9a-f]{12}$/;

const FORBIDDEN_VALUE_PATTERNS = [
    /data:image\//i,
    /https?:\/\//i,
    /file:\/\//i,
    /[^\s@]+@[^\s@]+\.[^\s@]+/,
    /(?<![0-9])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])/,
    /(?<![0-9a-f])(?:(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4})(?![0-9a-f])/i,
    /(?:^|[^A-Za-z0-9.])\/(?:Users|home|tmp|var|etc|opt|Volumes|Applications|private)\//,
    /[A-Za-z]:\\[^\s]+/,
    /(?:[A-Za-z0-9+/]{48,}={0,2})/
];

const WINDOW_MAP_MS = Object.freeze({
    '24h': 24 * 60 * 60 * 1000,
    '7d': 7 * 24 * 60 * 60 * 1000,
    '30d': 30 * 24 * 60 * 60 * 1000
});

const MODE_ENUM = new Set(['off', 'image', 'frames', 'pack', 'kernel', 'live', 'unknown']);
const KIND_ENUM = new Set(['portrait', 'document']);
const PHASE_ENUM = new Set(['extracting', 'generating', 'done', 'failed', 'startup', 'periodic', 'runtime', 'unknown']);
const CHANNEL_ENUM = new Set(['kernel', 'frames', 'page', 'none']);
const ACTION_ENUM = new Set(['left', 'right', 'turn', 'up', 'down', 'nod', 'shake', 'mouth', 'blink', 'reset']);
const GESTURE_FAIL_ENUM = new Set(['api_rejected', 'kernel_not_applied', 'timeout']);
const PACING_ENUM = new Set(['raf', 'timeout']);
const PACING_REASON_ENUM = new Set(['blur', 'focus', 'hidden', 'visible', 'watchdog_stall', 'raf_recovered', 'init', 'unknown']);

const NUMERIC_FIELDS = new Set([
    'armed_ms',
    'latency_ms',
    'duration_ms',
    'fail_count',
    'status',
    'elapsed_ms',
    'face_px',
    'face_cnt',
    'action_cnt',
    'bytes',
    'ms',
    'removed',
    'backgroundDiff',
    'edgeShiftPx',
    'faceP95'
]);

const BOOLEAN_FIELDS = new Set(['ok', 'injected', 'api_ok', 'kernel_applied']);

export function resolveDefaultTelemetryDir(env = process.env) {
    const override = String(env.CAMOUFOX_CAMERA_TELEMETRY_DIR || '').trim();
    if (override && path.isAbsolute(override)) {
        return path.resolve(override);
    }
    const home = os.homedir();
    if (process.platform === 'darwin') {
        return path.join(home, 'Library', 'Application Support', APP_SUPPORT_DIR_NAME);
    }
    if (process.platform === 'win32') {
        const base = env.LOCALAPPDATA && path.isAbsolute(env.LOCALAPPDATA)
            ? env.LOCALAPPDATA
            : path.join(home, 'AppData', 'Local');
        return path.join(base, APP_SUPPORT_DIR_NAME);
    }
    const xdg = env.XDG_STATE_HOME && path.isAbsolute(env.XDG_STATE_HOME)
        ? env.XDG_STATE_HOME
        : path.join(home, '.local', 'state');
    return path.join(xdg, APP_SUPPORT_DIR_NAME);
}

function containsSensitiveLiteral(str) {
    for (const re of FORBIDDEN_VALUE_PATTERNS) {
        if (re.test(str)) return true;
    }
    return false;
}

export function normalizeShortString(value, maxLen = MAX_SHORT_STRING_LEN) {
    if (value === null || value === undefined) return null;
    const raw = String(value).replace(/[\r\n\t]+/g, ' ').trim();
    if (!raw) return null;
    if (containsSensitiveLiteral(raw)) return 'redacted';
    return raw.length <= maxLen ? raw : raw.slice(0, maxLen);
}

export function normalizeErrCode(value) {
    if (value === null || value === undefined) return null;
    if (typeof value === 'object') {
        if (typeof value.code === 'string' && value.code.trim()) {
            return normalizeErrCode(value.code);
        }
        if (typeof value.name === 'string' && value.name.trim() && value.name !== 'Error') {
            return normalizeErrCode(value.name);
        }
        if (typeof value.message === 'string' && value.message.trim()) {
            return normalizeErrCode(value.message);
        }
        return 'unknown_error';
    }
    const raw = String(value).replace(/[\r\n\t]+/g, ' ').trim();
    if (!raw) return null;
    // Strip everything after first colon/paren if it looks like an error header
    const head = raw.split(/[:(（]/)[0].trim();
    const candidate = head || raw;
    if (containsSensitiveLiteral(candidate)) {
        // Only preserve a leading code token if it is clearly whitespace-delimited before the sensitive literal;
        // never slice a single unbroken sensitive string (e.g. tok_<base64> or underscore-joined IPs).
        const firstWord = candidate.match(/^([A-Za-z0-9_.-]{2,48})\s+/);
        if (firstWord && !containsSensitiveLiteral(firstWord[1])) {
            return firstWord[1];
        }
        return 'redacted_error';
    }
    // Prefer compact code-like tokens when raw contains spaces/URLs/paths
    if (containsSensitiveLiteral(raw)) {
        const token = candidate.replace(/[^A-Za-z0-9_.-]+/g, '_').replace(/^_+|_+$/g, '');
        if (token && !containsSensitiveLiteral(token)) {
            return token.slice(0, MAX_SHORT_STRING_LEN);
        }
        return 'redacted_error';
    }
    const compact = candidate
        .replace(/[^A-Za-z0-9_.\-\u4e00-\u9fa5]+/g, '_')
        .replace(/^_+|_+$/g, '');
    if (!compact) return 'unknown_error';
    if (containsSensitiveLiteral(compact)) return 'redacted_error';
    return compact.slice(0, MAX_SHORT_STRING_LEN);
}

function sanitizeFiniteNumber(value, { integer = false, min = 0 } = {}) {
    if (value === null || value === undefined || value === '') return null;
    if (typeof value === 'boolean') return null;
    const n = Number(value);
    if (!Number.isFinite(n)) return null;
    if (min !== null && n < min) return min;
    return integer ? Math.round(n) : Math.round(n * 100) / 100;
}

function sanitizeFieldValue(key, value) {
    if (value === undefined) return undefined;
    if (value === null) return null;

    if (BOOLEAN_FIELDS.has(key)) {
        return Boolean(value);
    }

    if (NUMERIC_FIELDS.has(key)) {
        const isInt = key === 'fail_count'
            || key === 'status'
            || key === 'face_px'
            || key === 'face_cnt'
            || key === 'action_cnt'
            || key === 'bytes'
            || key === 'removed';
        return sanitizeFiniteNumber(value, { integer: isInt, min: 0 });
    }

    if (key === 'fail_codes') {
        if (!Array.isArray(value)) return [];
        const out = [];
        for (const item of value) {
            const code = normalizeErrCode(item);
            if (code && !out.includes(code)) {
                out.push(code);
                if (out.length >= MAX_FAIL_CODES) break;
            }
        }
        return out;
    }

    if (key === 'mode') {
        const low = String(value).trim().toLowerCase();
        return MODE_ENUM.has(low) ? low : 'unknown';
    }

    if (key === 'kind') {
        const low = String(value).trim().toLowerCase();
        return KIND_ENUM.has(low) ? low : null;
    }

    if (key === 'phase') {
        const low = String(value).trim().toLowerCase();
        return PHASE_ENUM.has(low) ? low : 'unknown';
    }

    if (key === 'channel') {
        const low = String(value).trim().toLowerCase();
        return CHANNEL_ENUM.has(low) ? low : 'none';
    }

    if (key === 'action') {
        const low = String(value).trim().toLowerCase();
        return ACTION_ENUM.has(low) ? low : normalizeShortString(low, 32);
    }

    if (key === 'restore_used') {
        if (typeof value === 'boolean') return value;
        return normalizeShortString(String(value).toLowerCase(), 32);
    }

    if (key === 'err_code' || key === 'err_name') {
        return normalizeErrCode(value);
    }

    if (key === 'fail_code') {
        const low = String(value).trim().toLowerCase();
        if (GESTURE_FAIL_ENUM.has(low)) return low;
        return normalizeErrCode(low);
    }

    if (key === 'pacing') {
        const low = String(value).trim().toLowerCase();
        return PACING_ENUM.has(low) ? low : null;
    }

    if (key === 'reason') {
        const low = String(value).trim().toLowerCase();
        return PACING_REASON_ENUM.has(low) ? low : normalizeErrCode(low);
    }

    return normalizeShortString(value, MAX_SHORT_STRING_LEN);
}

/**
 * Strictly sanitize a raw telemetry event against ALLOWED_KEYS.
 * Any key not in ALLOWED_KEYS.common or ALLOWED_KEYS[event] is dropped and counted in `dropped_keys`.
 */
export function sanitize(rawEvent) {
    const now = Date.now();
    if (!rawEvent || typeof rawEvent !== 'object' || Array.isArray(rawEvent)) {
        return {
            ts_ms: now,
            event: 'unknown',
            profile_hash: null,
            dropped_keys: 0
        };
    }

    const rawName = typeof rawEvent.event === 'string' ? rawEvent.event.trim() : '';
    const eventName = EVENT_SET.has(rawName) ? rawName : 'unknown';
    const allowedList = eventName !== 'unknown' ? ALLOWED_KEYS[eventName] : [];
    const allowedSet = new Set(allowedList);

    const tsNum = Number(rawEvent.ts_ms);
    const tsMs = Number.isFinite(tsNum) && tsNum > 0 ? Math.round(tsNum) : now;

    const rawHash = typeof rawEvent.profile_hash === 'string' ? rawEvent.profile_hash.trim().toLowerCase() : '';
    const profileHash = PROFILE_HASH_RE.test(rawHash) ? rawHash : null;

    let droppedKeys = 0;
    const out = {
        ts_ms: tsMs,
        event: eventName,
        profile_hash: profileHash
    };

    for (const [k, v] of Object.entries(rawEvent)) {
        if (COMMON_SET.has(k)) {
            if (k === 'dropped_keys' && Number.isInteger(v) && v > 0) {
                droppedKeys += v;
            }
            continue;
        }
        if (!allowedSet.has(k)) {
            droppedKeys += 1;
            continue;
        }
        const cleaned = sanitizeFieldValue(k, v);
        if (cleaned !== undefined) {
            out[k] = cleaned;
        }
    }

    // Ensure minimal schema defaults for explicit nullable fields where appropriate
    if (eventName === 'camera_selfcheck') {
        if (!Array.isArray(out.fail_codes)) out.fail_codes = [];
        if (out.fail_count === undefined || out.fail_count === null) {
            out.fail_count = out.fail_codes.length;
        }
    }
    if (eventName === 'camera_gesture') {
        if (typeof out.api_ok !== 'boolean') {
            out.api_ok = typeof out.status === 'number' ? (out.status >= 200 && out.status < 300) : false;
        }
        if (typeof out.kernel_applied !== 'boolean') {
            out.kernel_applied = false;
        }
        if (!out.kernel_applied) {
            out.latency_ms = null;
        } else if (!('latency_ms' in out)) {
            out.latency_ms = null;
        }
        if (!('fail_code' in out)) {
            out.fail_code = out.api_ok
                ? (out.kernel_applied ? null : 'kernel_not_applied')
                : 'api_rejected';
        }
    }

    out.dropped_keys = droppedKeys;
    return out;
}

function loadOrCreateSalt(saltPath) {
    const dir = path.dirname(saltPath);
    fs.mkdirSync(dir, { recursive: true });
    if (fs.existsSync(saltPath)) {
        try {
            const st = fs.statSync(saltPath);
            if ((st.mode & 0o777) !== 0o600) {
                try { fs.chmodSync(saltPath, 0o600); } catch { /* ignore on non-posix */ }
            }
        } catch { /* ignore */ }
        const existing = fs.readFileSync(saltPath, 'utf8').trim();
        if (existing.length >= 16) return existing;
    }
    const fresh = crypto.randomBytes(32).toString('hex');
    const tmp = `${saltPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, `${fresh}\n`, { mode: 0o600 });
    try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
    fs.renameSync(tmp, saltPath);
    try { fs.chmodSync(saltPath, 0o600); } catch { /* ignore */ }
    return fresh;
}

export function percentile(values, p) {
    const nums = values
        .filter((v) => typeof v === 'number' && Number.isFinite(v))
        .sort((a, b) => a - b);
    if (nums.length === 0) return null;
    const rank = Math.min(nums.length - 1, Math.max(0, Math.ceil((p / 100) * nums.length) - 1));
    return Math.round(nums[rank] * 100) / 100;
}

function getDbFileBytes(dbPath) {
    let total = 0;
    for (const suffix of ['', '-wal', '-shm']) {
        try {
            const st = fs.statSync(`${dbPath}${suffix}`);
            total += st.size;
        } catch { /* ignore missing sidecar */ }
    }
    return total;
}

function deriveIndexedColumns(sanitized) {
    const ev = sanitized.event;
    const mode = typeof sanitized.mode === 'string' ? sanitized.mode : null;

    let ok = null;
    if (typeof sanitized.ok === 'boolean') {
        ok = sanitized.ok ? 1 : 0;
    } else if (ev === 'camera_launch_inject' && typeof sanitized.injected === 'boolean') {
        ok = sanitized.injected ? 1 : 0;
    } else if (ev === 'camera_gesture') {
        ok = sanitized.api_ok === true && sanitized.kernel_applied === true ? 1 : 0;
    } else if (ev === 'camera_gum_error') {
        ok = 0;
    } else if (ev === 'camera_first_frame' || ev === 'camera_telemetry_prune') {
        ok = 1;
    }

    let durationMs = null;
    for (const k of ['latency_ms', 'duration_ms', 'elapsed_ms', 'armed_ms', 'ms']) {
        if (typeof sanitized[k] === 'number' && Number.isFinite(sanitized[k])) {
            durationMs = sanitized[k];
            break;
        }
    }

    let code = null;
    if (typeof sanitized.fail_code === 'string' && sanitized.fail_code) {
        code = sanitized.fail_code;
    } else if (typeof sanitized.err_code === 'string' && sanitized.err_code) {
        code = sanitized.err_code;
    } else if (typeof sanitized.err_name === 'string' && sanitized.err_name) {
        code = sanitized.err_name;
    } else if (Array.isArray(sanitized.fail_codes) && sanitized.fail_codes.length > 0) {
        code = sanitized.fail_codes[0];
    }

    return { mode, ok, durationMs, code };
}

function extractPayloadMetrics(sanitized) {
    const metrics = {};
    for (const [k, v] of Object.entries(sanitized)) {
        if (COMMON_SET.has(k)) continue;
        metrics[k] = v;
    }
    return metrics;
}

export function createCameraTelemetry(options = {}) {
    const dataDir = options.dataDir
        ? path.resolve(options.dataDir)
        : resolveDefaultTelemetryDir();
    const saltPath = options.saltPath
        ? path.resolve(options.saltPath)
        : path.join(dataDir, SALT_FILENAME);
    const dbPath = options.dbPath
        ? path.resolve(options.dbPath)
        : path.join(dataDir, DB_FILENAME);
    const maxDbBytes = Number.isFinite(Number(options.maxDbBytes)) && Number(options.maxDbBytes) > 0
        ? Math.floor(Number(options.maxDbBytes))
        : DEFAULT_MAX_DB_BYTES;
    const maxAgeMs = Number.isFinite(Number(options.maxAgeMs)) && Number(options.maxAgeMs) > 0
        ? Math.floor(Number(options.maxAgeMs))
        : DEFAULT_MAX_AGE_MS;
    const pruneEveryWrites = Number.isInteger(options.pruneEveryWrites) && options.pruneEveryWrites > 0
        ? options.pruneEveryWrites
        : 100;
    const onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;

    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    const salt = loadOrCreateSalt(saltPath);
    const db = new DatabaseSync(dbPath);
    db.exec(`
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA auto_vacuum = INCREMENTAL;
        CREATE TABLE IF NOT EXISTS camera_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms INTEGER NOT NULL,
            event TEXT NOT NULL,
            profile_hash TEXT,
            mode TEXT,
            ok INTEGER,
            duration_ms REAL,
            code TEXT,
            dropped_keys INTEGER NOT NULL DEFAULT 0,
            metrics_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_camera_events_event_ts ON camera_events (event, ts_ms);
        CREATE INDEX IF NOT EXISTS idx_camera_events_profile_ts ON camera_events (profile_hash, ts_ms);
        CREATE INDEX IF NOT EXISTS idx_camera_events_ts ON camera_events (ts_ms);
    `);

    const insertStmt = db.prepare(`
        INSERT INTO camera_events (ts_ms, event, profile_hash, mode, ok, duration_ms, code, dropped_keys, metrics_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    let writeCounter = 0;
    let closed = false;

    const hashProfile = (profileKey) => {
        if (profileKey === null || profileKey === undefined) return null;
        const clean = String(profileKey).trim();
        if (!clean) return null;
        return crypto
            .createHmac('sha256', salt)
            .update(clean)
            .digest('hex')
            .slice(0, 12);
    };

    const insertSanitized = (sanitized) => {
        const { mode, ok, durationMs, code } = deriveIndexedColumns(sanitized);
        const metricsJson = JSON.stringify(extractPayloadMetrics(sanitized));
        insertStmt.run(
            sanitized.ts_ms,
            sanitized.event,
            sanitized.profile_hash,
            mode,
            ok,
            durationMs,
            code,
            sanitized.dropped_keys,
            metricsJson
        );
    };

    const prune = (opts = {}) => {
        if (closed) return { removed: 0, remaining: 0, sizeBytes: 0, pruneEvent: null };
        const nowMs = Number.isFinite(Number(opts.nowMs)) ? Math.round(Number(opts.nowMs)) : Date.now();
        const effMaxAgeMs = Number.isFinite(Number(opts.maxAgeMs)) && Number(opts.maxAgeMs) > 0
            ? Math.floor(Number(opts.maxAgeMs))
            : maxAgeMs;
        const effMaxDbBytes = Number.isFinite(Number(opts.maxDbBytes)) && Number(opts.maxDbBytes) > 0
            ? Math.floor(Number(opts.maxDbBytes))
            : maxDbBytes;

        let removed = 0;

        // 1. Time-based retention (older than 30 days by default)
        const cutoffMs = nowMs - effMaxAgeMs;
        const ageRes = db.prepare('DELETE FROM camera_events WHERE ts_ms < ?').run(cutoffMs);
        removed += Number(ageRes?.changes || 0);

        // 2. Size-based cap (50 MB by default)
        let sizeBytes = getDbFileBytes(dbPath);
        if (sizeBytes > effMaxDbBytes) {
            try { db.exec('PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum;'); } catch { /* ignore */ }
            sizeBytes = getDbFileBytes(dbPath);
        }
        let guard = 0;
        while (sizeBytes > effMaxDbBytes && guard < 20) {
            guard += 1;
            const totalRow = db.prepare('SELECT COUNT(*) AS cnt FROM camera_events').get();
            const totalCnt = Number(totalRow?.cnt || 0);
            if (totalCnt <= 1) break;
            const batch = Math.max(10, Math.ceil(totalCnt * 0.2));
            const delRes = db.prepare(`
                DELETE FROM camera_events
                WHERE id IN (
                    SELECT id FROM camera_events ORDER BY ts_ms ASC, id ASC LIMIT ?
                )
            `).run(batch);
            const delta = Number(delRes?.changes || 0);
            if (delta <= 0) break;
            removed += delta;
            try {
                db.exec('PRAGMA wal_checkpoint(TRUNCATE); VACUUM;');
            } catch { /* ignore */ }
            sizeBytes = getDbFileBytes(dbPath);
        }

        let pruneEvent = null;
        if (removed > 0) {
            if (sizeBytes > effMaxDbBytes * 0.8) {
                try { db.exec('PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum;'); } catch { /* ignore */ }
            }
            pruneEvent = sanitize({
                ts_ms: nowMs,
                event: 'camera_telemetry_prune',
                profile_hash: null,
                removed
            });
            insertSanitized(pruneEvent);
        }

        const remRow = db.prepare('SELECT COUNT(*) AS cnt FROM camera_events').get();
        const remaining = Number(remRow?.cnt || 0);
        return {
            removed,
            remaining,
            sizeBytes: getDbFileBytes(dbPath),
            pruneEvent
        };
    };

    const record = (eventOrObj, fields = {}, meta = {}) => {
        if (closed) return null;
        try {
            let raw;
            let opts;
            if (typeof eventOrObj === 'string') {
                raw = {
                    ...(fields && typeof fields === 'object' ? fields : {}),
                    event: eventOrObj
                };
                opts = meta || {};
            } else if (eventOrObj && typeof eventOrObj === 'object') {
                raw = { ...eventOrObj };
                opts = fields || {};
            } else {
                return null;
            }

            if (opts.tsMs !== undefined && raw.ts_ms === undefined) {
                raw.ts_ms = opts.tsMs;
            }
            if (opts.profileKey && !raw.profile_hash) {
                raw.profile_hash = hashProfile(opts.profileKey);
            }

            const sanitized = sanitize(raw);
            if (sanitized.event === 'unknown') {
                return sanitized;
            }

            insertSanitized(sanitized);
            writeCounter += 1;

            if (onEvent) {
                try {
                    onEvent({ category: 'camera', ...sanitized });
                } catch { /* ignore cloud forwarder errors */ }
            }

            if (writeCounter >= pruneEveryWrites) {
                writeCounter = 0;
                try {
                    prune();
                } catch { /* ignore prune errors */ }
            }

            return sanitized;
        } catch {
            return null;
        }
    };

    const query = (opts = {}) => {
        if (closed) {
            return { ok: false, error: 'telemetry_closed' };
        }
        const rawWin = String(opts.window || '24h').trim().toLowerCase();
        const windowKey = WINDOW_MAP_MS[rawWin] ? rawWin : '24h';
        const windowMs = WINDOW_MAP_MS[windowKey];
        const untilMs = Number.isFinite(Number(opts.nowMs)) ? Math.round(Number(opts.nowMs)) : Date.now();
        const sinceMs = untilMs - windowMs;
        const recentLimit = Math.max(1, Math.min(200, Number(opts.recentLimit) || 20));

        let profileHash = null;
        if (typeof opts.profileHash === 'string' && PROFILE_HASH_RE.test(opts.profileHash.trim().toLowerCase())) {
            profileHash = opts.profileHash.trim().toLowerCase();
        } else if (opts.profileKey) {
            profileHash = hashProfile(opts.profileKey);
        }

        const rows = profileHash
            ? db.prepare(`
                SELECT id, ts_ms, event, profile_hash, mode, ok, duration_ms, code, dropped_keys, metrics_json
                FROM camera_events
                WHERE ts_ms >= ? AND ts_ms <= ? AND profile_hash = ?
                ORDER BY ts_ms ASC, id ASC
            `).all(sinceMs, untilMs, profileHash)
            : db.prepare(`
                SELECT id, ts_ms, event, profile_hash, mode, ok, duration_ms, code, dropped_keys, metrics_json
                FROM camera_events
                WHERE ts_ms >= ? AND ts_ms <= ?
                ORDER BY ts_ms ASC, id ASC
            `).all(sinceMs, untilMs);

        const countsByEvent = {};
        for (const name of EVENT_NAMES) {
            countsByEvent[name] = { total: 0, ok: 0, fail: 0 };
        }

        const injectArmed = [];
        const firstFrameLat = [];
        const selfcheckDur = [];
        const gestureLat = [];
        let gestureApiOk = 0;
        let gestureApiFail = 0;
        let gestureApplied = 0;
        let gestureNotApplied = 0;
        const gestureByAction = {};
        const gestureByChannel = {};
        const gestureByFailCode = {};
        const identityElapsed = [];
        const identityByPhase = {};
        const identityByKind = {};
        const packMs = [];
        let packBytesSum = 0;
        let packBytesCount = 0;
        const gumByErrName = {};
        let pruneRemovedTotal = 0;
        let latestGeometryGate = null;

        const modeCounts = new Map();
        const errorCounts = new Map();

        const addErr = (event, code) => {
            if (!code) return;
            const key = `${event}\0${code}`;
            errorCounts.set(key, (errorCounts.get(key) || 0) + 1);
        };

        const parsedRows = [];
        for (const row of rows) {
            let metrics = {};
            try {
                metrics = JSON.parse(row.metrics_json || '{}');
            } catch {
                metrics = {};
            }
            const ev = row.event;
            if (!countsByEvent[ev]) {
                countsByEvent[ev] = { total: 0, ok: 0, fail: 0 };
            }
            countsByEvent[ev].total += 1;
            if (row.ok === 1) countsByEvent[ev].ok += 1;
            else if (row.ok === 0) countsByEvent[ev].fail += 1;

            if (row.mode && row.mode !== 'unknown') {
                if (ev === 'camera_source_set' || ev === 'camera_launch_inject' || ev === 'camera_first_frame' || ev === 'camera_selfcheck') {
                    modeCounts.set(row.mode, (modeCounts.get(row.mode) || 0) + 1);
                }
            }

            if (ev === 'camera_launch_inject') {
                if (typeof metrics.armed_ms === 'number') injectArmed.push(metrics.armed_ms);
            } else if (ev === 'camera_first_frame') {
                if (typeof metrics.latency_ms === 'number') firstFrameLat.push(metrics.latency_ms);
            } else if (ev === 'camera_selfcheck') {
                if (typeof metrics.duration_ms === 'number') selfcheckDur.push(metrics.duration_ms);
                if (row.ok === 0) {
                    const codes = Array.isArray(metrics.fail_codes) && metrics.fail_codes.length > 0
                        ? metrics.fail_codes
                        : (row.code ? [row.code] : ['selfcheck_failed']);
                    for (const fc of codes) addErr(ev, fc);
                }
            } else if (ev === 'camera_gesture') {
                const apiOk = typeof metrics.api_ok === 'boolean'
                    ? metrics.api_ok
                    : (typeof metrics.status === 'number' && metrics.status >= 200 && metrics.status < 300);
                const applied = metrics.kernel_applied === true;
                if (apiOk) gestureApiOk += 1;
                else gestureApiFail += 1;
                if (applied) gestureApplied += 1;
                else gestureNotApplied += 1;

                if (applied && typeof metrics.latency_ms === 'number' && Number.isFinite(metrics.latency_ms)) {
                    gestureLat.push(metrics.latency_ms);
                }
                const act = metrics.action || 'unknown';
                if (!gestureByAction[act]) {
                    gestureByAction[act] = { count: 0, ok: 0, fail: 0, api_ok: 0, kernel_applied: 0 };
                }
                gestureByAction[act].count += 1;
                if (apiOk) gestureByAction[act].api_ok += 1;
                if (applied) {
                    gestureByAction[act].kernel_applied += 1;
                    gestureByAction[act].ok += 1;
                } else {
                    gestureByAction[act].fail += 1;
                }

                const ch = metrics.channel || 'none';
                gestureByChannel[ch] = (gestureByChannel[ch] || 0) + 1;
                const failCode = metrics.fail_code || (!apiOk ? 'api_rejected' : (!applied ? 'kernel_not_applied' : null));
                if (failCode) {
                    gestureByFailCode[failCode] = (gestureByFailCode[failCode] || 0) + 1;
                    addErr(ev, failCode);
                }
            } else if (ev === 'camera_identity_job') {
                const phase = metrics.phase || 'unknown';
                identityByPhase[phase] = (identityByPhase[phase] || 0) + 1;
                if (metrics.kind) {
                    identityByKind[metrics.kind] = (identityByKind[metrics.kind] || 0) + 1;
                }
                if ((phase === 'done' || phase === 'failed') && typeof metrics.elapsed_ms === 'number') {
                    identityElapsed.push(metrics.elapsed_ms);
                }
                if (row.ok === 0) {
                    addErr(ev, metrics.err_code || 'identity_failed');
                }
            } else if (ev === 'camera_pack_fetch') {
                if (typeof metrics.ms === 'number') packMs.push(metrics.ms);
                if (typeof metrics.bytes === 'number') {
                    packBytesSum += metrics.bytes;
                    packBytesCount += 1;
                }
                if (row.ok === 0) addErr(ev, metrics.err_code || 'pack_fetch_failed');
            } else if (ev === 'camera_source_set') {
                if (row.ok === 0) addErr(ev, metrics.err_code || 'source_set_failed');
            } else if (ev === 'camera_gum_error') {
                const en = metrics.err_name || 'gum_error';
                gumByErrName[en] = (gumByErrName[en] || 0) + 1;
                addErr(ev, en);
            } else if (ev === 'camera_geometry_gate') {
                latestGeometryGate = {
                    ts_ms: row.ts_ms,
                    profile_hash: row.profile_hash,
                    backgroundDiff: typeof metrics.backgroundDiff === 'number' ? metrics.backgroundDiff : null,
                    edgeShiftPx: typeof metrics.edgeShiftPx === 'number' ? metrics.edgeShiftPx : null,
                    faceP95: typeof metrics.faceP95 === 'number' ? metrics.faceP95 : null,
                    ok: row.ok === 1
                };
                if (row.ok === 0) addErr(ev, 'geometry_gate_failed');
            } else if (ev === 'camera_telemetry_prune') {
                pruneRemovedTotal += Number(metrics.removed || 0);
            }

            parsedRows.push({
                id: row.id,
                ts_ms: row.ts_ms,
                event: ev,
                profile_hash: row.profile_hash,
                dropped_keys: row.dropped_keys,
                ...metrics
            });
        }

        const rate = (okCnt, totalCnt) => (totalCnt > 0 ? Math.round((okCnt / totalCnt) * 10000) / 10000 : null);

        const injectC = countsByEvent.camera_launch_inject;
        const selfcheckC = countsByEvent.camera_selfcheck;
        const gestureC = countsByEvent.camera_gesture;
        const identityC = countsByEvent.camera_identity_job;
        const packC = countsByEvent.camera_pack_fetch;
        const geomC = countsByEvent.camera_geometry_gate || { total: 0, ok: 0, fail: 0 };

        const modeDistribution = [...modeCounts.entries()]
            .map(([mode, count]) => ({ mode, count }))
            .sort((a, b) => b.count - a.count);

        const actionDistribution = Object.entries(gestureByAction)
            .map(([action, v]) => ({ action, ...v }))
            .sort((a, b) => b.count - a.count);

        const topErrors = [...errorCounts.entries()]
            .map(([key, count]) => {
                const sep = key.indexOf('\0');
                return {
                    event: key.slice(0, sep),
                    code: key.slice(sep + 1),
                    count
                };
            })
            .sort((a, b) => b.count - a.count)
            .slice(0, 5);

        const totalRow = db.prepare('SELECT COUNT(*) AS cnt FROM camera_events').get();
        const recent = parsedRows.slice(-recentLimit).reverse();

        return {
            ok: true,
            window: windowKey,
            windowMs,
            sinceMs,
            untilMs,
            scope: profileHash ? 'profile' : 'all',
            profile_hash: profileHash,
            totalEvents: rows.length,
            kpis: {
                injectSuccessRate: rate(injectC.ok, injectC.total),
                injectTotal: injectC.total,
                selfcheckPassRate: rate(selfcheckC.ok, selfcheckC.total),
                selfcheckTotal: selfcheckC.total,
                identityGenP95Ms: percentile(identityElapsed, 95),
                identityGenP50Ms: percentile(identityElapsed, 50),
                identityTotal: identityElapsed.length,
                gestureApiSuccessRate: rate(gestureApiOk, gestureC.total),
                gestureAppliedRate: rate(gestureApplied, gestureC.total),
                gestureApiOkCount: gestureApiOk,
                gestureAppliedCount: gestureApplied,
                gestureTotal: gestureC.total,
                gestureLatencyP50Ms: percentile(gestureLat, 50),
                gestureLatencyP95Ms: percentile(gestureLat, 95),
                firstFrameP50Ms: percentile(firstFrameLat, 50),
                firstFrameP95Ms: percentile(firstFrameLat, 95),
                geometryGatePassRate: rate(geomC.ok, geomC.total),
                geometryGateTotal: geomC.total
            },
            countsByEvent,
            byEvent: {
                camera_source_set: { ...countsByEvent.camera_source_set },
                camera_launch_inject: {
                    ...injectC,
                    armed_p50_ms: percentile(injectArmed, 50),
                    armed_p95_ms: percentile(injectArmed, 95)
                },
                camera_first_frame: {
                    total: countsByEvent.camera_first_frame.total,
                    latency_p50_ms: percentile(firstFrameLat, 50),
                    latency_p95_ms: percentile(firstFrameLat, 95)
                },
                camera_selfcheck: {
                    ...selfcheckC,
                    duration_p50_ms: percentile(selfcheckDur, 50),
                    duration_p95_ms: percentile(selfcheckDur, 95)
                },
                camera_gesture: {
                    total: gestureC.total,
                    api_ok: gestureApiOk,
                    api_fail: gestureApiFail,
                    kernel_applied: gestureApplied,
                    kernel_not_applied: gestureNotApplied,
                    api_success_rate: rate(gestureApiOk, gestureC.total),
                    applied_rate: rate(gestureApplied, gestureC.total),
                    latency_p50_ms: percentile(gestureLat, 50),
                    latency_p95_ms: percentile(gestureLat, 95),
                    latency_samples: gestureLat.length,
                    byAction: gestureByAction,
                    byChannel: gestureByChannel,
                    byFailCode: gestureByFailCode
                },
                camera_identity_job: {
                    ...identityC,
                    elapsed_p50_ms: percentile(identityElapsed, 50),
                    elapsed_p95_ms: percentile(identityElapsed, 95),
                    byPhase: identityByPhase,
                    byKind: identityByKind
                },
                camera_pack_fetch: {
                    ...packC,
                    ms_p50: percentile(packMs, 50),
                    ms_p95: percentile(packMs, 95),
                    avg_bytes: packBytesCount > 0 ? Math.round(packBytesSum / packBytesCount) : null
                },
                camera_gum_error: {
                    total: countsByEvent.camera_gum_error.total,
                    byErrName: gumByErrName
                },
                camera_geometry_gate: {
                    ...geomC,
                    latest: latestGeometryGate
                },
                camera_telemetry_prune: {
                    total: countsByEvent.camera_telemetry_prune.total,
                    total_removed: pruneRemovedTotal
                }
            },
            modeDistribution,
            actionDistribution,
            topErrors,
            latestGeometryGate,
            recent,
            db: {
                sizeBytes: getDbFileBytes(dbPath),
                rowCount: Number(totalRow?.cnt || 0),
                maxDbBytes,
                maxAgeDays: Math.round(maxAgeMs / (24 * 60 * 60 * 1000))
            }
        };
    };

    const close = () => {
        if (closed) return;
        closed = true;
        try { db.close(); } catch { /* ignore */ }
    };

    // Run lightweight startup retention check without throwing
    try {
        prune();
    } catch { /* ignore */ }

    return {
        record,
        query,
        prune,
        hashProfile,
        getDbPath: () => dbPath,
        getSaltPath: () => saltPath,
        close
    };
}
