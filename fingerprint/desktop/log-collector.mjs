// SPDX-License-Identifier: AGPL-3.0-or-later
// Internal unredacted desktop runtime log collector.
// Captures:
//   1. In-process console (and optional stdout/stderr) output into a bounded ring buffer.
//   2. Incremental log file tailing ({ inode, offset }) across stateDir/logs,
//      ~/Library/Logs/Camoufox Studio, ~/Library/Logs/Camoufox Cloud, and netd-runtime.
// Batches lines into structured packets and flushes periodically or on demand.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';

const LOG_EXTENSIONS = new Set(['.log', '.err', '.out', '.txt']);
const DEFAULT_FLUSH_INTERVAL_MS = 15_000;
const DEFAULT_MAX_CONSOLE_LINES = 500;
const DEFAULT_MAX_BYTES_PER_FILE_PER_TICK = 64 * 1024;
const DEFAULT_MAX_FILES = 20;
const DEFAULT_MAX_DEPTH = 2;
const MAX_LINE_CHARS = 8192;

function safeUid() {
    try {
        if (typeof process.getuid === 'function') {
            return process.getuid();
        }
    } catch {
        // ignore on Windows
    }
    return 0;
}

function isLogFilename(name) {
    if (!name || name.startsWith('.')) return false;
    const ext = path.extname(name).toLowerCase();
    return LOG_EXTENSIONS.has(ext);
}

function looksBinary(buf) {
    const checkLen = Math.min(buf.length, 512);
    for (let i = 0; i < checkLen; i += 1) {
        if (buf[i] === 0) return true;
    }
    return false;
}

function classifyLogSource(filePath) {
    const norm = String(filePath || '').replace(/\\/g, '/').toLowerCase();
    if (norm.includes('netd')) return 'netd';
    if (norm.includes('bridge-errors')) return 'bridge';
    if (norm.includes('camoufox studio') || norm.includes('camoufox cloud')) return 'app-log';
    return 'file';
}

function discoverLogFiles(watchDirs, watchFiles, { maxDepth = DEFAULT_MAX_DEPTH, maxFiles = DEFAULT_MAX_FILES } = {}) {
    const discovered = [];
    const seen = new Set();

    function tryAddFile(filePath) {
        if (discovered.length >= maxFiles) return;
        const abs = path.resolve(filePath);
        if (seen.has(abs)) return;
        try {
            const st = fs.lstatSync(abs);
            if (!st.isFile()) return;
            if (!isLogFilename(path.basename(abs))) return;
            seen.add(abs);
            discovered.push({ path: abs, stat: st });
        } catch {
            // unreadable or vanished
        }
    }

    for (const f of watchFiles) {
        if (discovered.length >= maxFiles) break;
        if (f) tryAddFile(f);
    }

    function walkDir(dirPath, depth) {
        if (discovered.length >= maxFiles || depth > maxDepth) return;
        let entries;
        try {
            entries = fs.readdirSync(dirPath, { withFileTypes: true });
        } catch {
            return;
        }
        // Sort deterministically by name so file ordering is predictable
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const ent of entries) {
            if (discovered.length >= maxFiles) break;
            if (ent.name.startsWith('.') || ent.name === 'node_modules') continue;
            const full = path.join(dirPath, ent.name);
            if (ent.isSymbolicLink()) continue;
            if (ent.isDirectory()) {
                if (depth < maxDepth) {
                    walkDir(full, depth + 1);
                }
            } else if (ent.isFile()) {
                tryAddFile(full);
            }
        }
    }

    for (const dir of watchDirs) {
        if (discovered.length >= maxFiles) break;
        if (!dir) continue;
        try {
            const st = fs.lstatSync(dir);
            if (st.isDirectory()) {
                walkDir(path.resolve(dir), 0);
            } else if (st.isFile()) {
                tryAddFile(dir);
            }
        } catch {
            // directory does not exist yet
        }
    }

    return discovered;
}

export function buildDefaultLogWatchDirs({ stateDir = null, edition = 'admin', platform = process.platform } = {}) {
    const dirs = [];
    if (stateDir) {
        dirs.push(path.join(path.resolve(String(stateDir)), 'logs'));
    }
    const home = os.homedir();
    if (platform === 'darwin') {
        if (edition === 'client') {
            dirs.push(path.join(home, 'Library', 'Logs', 'Camoufox Cloud'));
        } else {
            dirs.push(path.join(home, 'Library', 'Logs', 'Camoufox Studio'));
        }
        const uid = safeUid();
        dirs.push(`/private/tmp/camoufox-netd-${uid}/netd-runtime`);
    } else {
        const uid = safeUid();
        dirs.push(path.join(os.tmpdir(), `camoufox-netd-${uid}`, 'netd-runtime'));
    }
    return [...new Set(dirs)];
}

export function createDesktopLogCollector({
    stateDir = null,
    edition = 'admin',
    watchDirs = null,
    watchFiles = [],
    includeDefaultPaths = true,
    captureConsole = true,
    captureStdio = false,
    flushIntervalMs = DEFAULT_FLUSH_INTERVAL_MS,
    maxConsoleLines = DEFAULT_MAX_CONSOLE_LINES,
    maxBytesPerFilePerTick = DEFAULT_MAX_BYTES_PER_FILE_PER_TICK,
    maxFiles = DEFAULT_MAX_FILES,
    maxDepth = DEFAULT_MAX_DEPTH,
    persistCursors = true,
    onLogBatch = null
} = {}) {
    const cleanEdition = edition === 'client' ? 'client' : 'admin';
    const cursorFilePath = (persistCursors && stateDir)
        ? path.join(path.resolve(String(stateDir)), `telemetry-log-cursors-${cleanEdition}.json`)
        : null;
    const resolvedDirs = [];
    if (includeDefaultPaths) {
        resolvedDirs.push(...buildDefaultLogWatchDirs({ stateDir, edition }));
    }
    if (Array.isArray(watchDirs)) {
        for (const d of watchDirs) {
            if (d) resolvedDirs.push(path.resolve(String(d)));
        }
    }
    const uniqueDirs = [...new Set(resolvedDirs)];
    const uniqueFiles = [...new Set((Array.isArray(watchFiles) ? watchFiles : []).filter(Boolean).map((f) => path.resolve(String(f))))];

    const lineCap = Math.max(10, Number(maxConsoleLines) || DEFAULT_MAX_CONSOLE_LINES);
    const tickByteCap = Math.max(1024, Number(maxBytesPerFilePerTick) || DEFAULT_MAX_BYTES_PER_FILE_PER_TICK);
    const fileCap = Math.max(1, Math.min(100, Number(maxFiles) || DEFAULT_MAX_FILES));
    const depthCap = Math.max(0, Math.min(4, Number.isFinite(Number(maxDepth)) ? Number(maxDepth) : DEFAULT_MAX_DEPTH));
    const intervalMs = Math.max(250, Number(flushIntervalMs) || DEFAULT_FLUSH_INTERVAL_MS);

    // Bounded ring buffer for in-process console/stdio lines
    const consoleBuffer = [];
    let consoleStartedAt = null;
    let consoleEndedAt = null;

    // File cursor state: filePath -> { inode, offset, remainder }
    const fileCursors = new Map();

    function loadPersistedCursors() {
        if (!cursorFilePath) return;
        try {
            if (!fs.existsSync(cursorFilePath)) return;
            const parsed = JSON.parse(fs.readFileSync(cursorFilePath, 'utf8'));
            const entries = parsed?.cursors && typeof parsed.cursors === 'object' ? parsed.cursors : {};
            let count = 0;
            for (const [p, cur] of Object.entries(entries)) {
                if (count >= 200) break;
                const inode = Number(cur?.inode);
                const offset = Number(cur?.offset);
                if (!p || !Number.isFinite(inode) || !Number.isFinite(offset) || offset < 0) continue;
                fileCursors.set(p, { inode, offset, remainder: '' });
                count += 1;
            }
        } catch {
            // ignore corrupted cursor file
        }
    }

    function savePersistedCursors() {
        if (!cursorFilePath) return;
        try {
            fs.mkdirSync(path.dirname(cursorFilePath), { recursive: true, mode: 0o700 });
            const out = {};
            let count = 0;
            for (const [p, cur] of fileCursors) {
                if (count >= 200) break;
                out[p] = { inode: cur.inode, offset: cur.offset };
                count += 1;
            }
            const tmpPath = `${cursorFilePath}.${process.pid}.${Date.now()}.tmp`;
            fs.writeFileSync(tmpPath, JSON.stringify({ version: 1, updatedAt: new Date().toISOString(), cursors: out }), { mode: 0o600 });
            fs.renameSync(tmpPath, cursorFilePath);
        } catch {
            // never disrupt collector on cursor write error
        }
    }

    loadPersistedCursors();

    // Re-entrancy & lifecycle guards
    let inCapture = false;
    let disposed = false;
    let flushTimer = null;

    // Saved original methods for clean restore on dispose()
    const origConsole = {};
    let origStdoutWrite = null;
    let origStderrWrite = null;
    let stdoutPartial = '';
    let stderrPartial = '';

    function pushConsoleLine(levelTag, text) {
        if (disposed || !text) return;
        const ts = new Date().toISOString();
        const clipped = text.length > MAX_LINE_CHARS ? `${text.slice(0, MAX_LINE_CHARS)}...[+${text.length - MAX_LINE_CHARS} chars]` : text;
        const line = `[${ts}] [${levelTag}] ${clipped}`;
        if (consoleBuffer.length === 0) {
            consoleStartedAt = ts;
        }
        consoleEndedAt = ts;
        if (consoleBuffer.length >= lineCap) {
            consoleBuffer.shift();
        }
        consoleBuffer.push(line);
    }

    function installConsoleCapture() {
        if (!captureConsole) return;
        const levels = [
            ['log', 'INFO'],
            ['info', 'INFO'],
            ['warn', 'WARN'],
            ['error', 'ERROR']
        ];
        for (const [method, tag] of levels) {
            const orig = console[method];
            if (typeof orig !== 'function') continue;
            origConsole[method] = orig;
            console[method] = function wrappedConsole(...args) {
                if (!inCapture && !disposed) {
                    inCapture = true;
                    try {
                        const formatted = util.format(...args);
                        for (const rawLine of formatted.split(/\r?\n/)) {
                            if (rawLine.length > 0) {
                                pushConsoleLine(tag, rawLine);
                            }
                        }
                    } catch {
                        // never disrupt caller console output
                    } finally {
                        inCapture = false;
                    }
                }
                return orig.apply(this, args);
            };
        }
    }

    function installStdioCapture() {
        if (!captureStdio) return;

        if (typeof process.stdout?.write === 'function') {
            origStdoutWrite = process.stdout.write;
            process.stdout.write = function wrappedStdoutWrite(chunk, encoding, cb) {
                if (!inCapture && !disposed) {
                    inCapture = true;
                    try {
                        const str = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk ?? '');
                        stdoutPartial += str;
                        const parts = stdoutPartial.split(/\r?\n/);
                        stdoutPartial = parts.pop() || '';
                        for (const line of parts) {
                            if (line.length > 0) pushConsoleLine('STDOUT', line);
                        }
                        if (stdoutPartial.length > MAX_LINE_CHARS) {
                            pushConsoleLine('STDOUT', stdoutPartial);
                            stdoutPartial = '';
                        }
                    } catch {
                        // ignore
                    } finally {
                        inCapture = false;
                    }
                }
                return origStdoutWrite.call(this, chunk, encoding, cb);
            };
        }

        if (typeof process.stderr?.write === 'function') {
            origStderrWrite = process.stderr.write;
            process.stderr.write = function wrappedStderrWrite(chunk, encoding, cb) {
                if (!inCapture && !disposed) {
                    inCapture = true;
                    try {
                        const str = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk ?? '');
                        stderrPartial += str;
                        const parts = stderrPartial.split(/\r?\n/);
                        stderrPartial = parts.pop() || '';
                        for (const line of parts) {
                            if (line.length > 0) pushConsoleLine('STDERR', line);
                        }
                        if (stderrPartial.length > MAX_LINE_CHARS) {
                            pushConsoleLine('STDERR', stderrPartial);
                            stderrPartial = '';
                        }
                    } catch {
                        // ignore
                    } finally {
                        inCapture = false;
                    }
                }
                return origStderrWrite.call(this, chunk, encoding, cb);
            };
        }
    }

    function pollLogFiles({ drainRemainders = false } = {}) {
        const batches = [];
        const files = discoverLogFiles(uniqueDirs, uniqueFiles, { maxDepth: depthCap, maxFiles: fileCap });
        const activePaths = new Set();
        let cursorsDirty = false;

        for (const { path: filePath, stat } of files) {
            activePaths.add(filePath);
            const inode = Number(stat.ino || 0);
            const size = Number(stat.size || 0);
            let cursor = fileCursors.get(filePath);

            if (!cursor) {
                // First time seeing this file: read from start if <= tickByteCap, else tail last tickByteCap bytes
                const initialOffset = size > tickByteCap ? size - tickByteCap : 0;
                cursor = { inode, offset: initialOffset, remainder: '' };
                fileCursors.set(filePath, cursor);
                cursorsDirty = true;
            } else if (cursor.inode !== inode || size < cursor.offset) {
                // Log rotation or truncation detected -> start cleanly from offset 0
                cursor.inode = inode;
                cursor.offset = 0;
                cursor.remainder = '';
                cursorsDirty = true;
            }

            let chunkText = '';
            if (size > cursor.offset) {
                const toRead = Math.min(size - cursor.offset, tickByteCap);
                let fd = -1;
                try {
                    fd = fs.openSync(filePath, 'r');
                    const buf = Buffer.allocUnsafe(toRead);
                    const bytesRead = fs.readSync(fd, buf, 0, toRead, cursor.offset);
                    if (bytesRead > 0) {
                        const slice = buf.subarray(0, bytesRead);
                        cursor.offset += bytesRead;
                        cursorsDirty = true;
                        if (!looksBinary(slice)) {
                            chunkText = slice.toString('utf8');
                        }
                    }
                } catch {
                    // ignore transient file race
                } finally {
                    if (fd >= 0) {
                        try { fs.closeSync(fd); } catch {}
                    }
                }
            }

            const combined = cursor.remainder + chunkText;
            if (!combined) continue;

            const endsWithNewline = combined.endsWith('\n') || combined.endsWith('\r');
            const rawLines = combined.split(/\r?\n/);
            if (endsWithNewline) {
                rawLines.pop();
                cursor.remainder = '';
            } else if (drainRemainders) {
                cursor.remainder = '';
            } else {
                cursor.remainder = rawLines.pop() || '';
                if (cursor.remainder.length > MAX_LINE_CHARS) {
                    rawLines.push(cursor.remainder);
                    cursor.remainder = '';
                }
            }

            const lines = rawLines.filter((l) => l.length > 0);
            if (lines.length === 0) continue;

            const nowIso = new Date().toISOString();
            const mtimeIso = stat.mtime instanceof Date && !Number.isNaN(stat.mtime.getTime())
                ? stat.mtime.toISOString()
                : nowIso;
            batches.push({
                source: classifyLogSource(filePath),
                filename: path.basename(filePath),
                filePath,
                lineCount: lines.length,
                startedAt: mtimeIso,
                endedAt: nowIso,
                content: lines.join('\n')
            });
        }

        // Prune cursors for deleted files
        for (const p of fileCursors.keys()) {
            if (!activePaths.has(p)) {
                fileCursors.delete(p);
                cursorsDirty = true;
            }
        }

        if (cursorsDirty) {
            savePersistedCursors();
        }

        return batches;
    }

    function drainConsoleBatch() {
        if (stdoutPartial) {
            pushConsoleLine('STDOUT', stdoutPartial);
            stdoutPartial = '';
        }
        if (stderrPartial) {
            pushConsoleLine('STDERR', stderrPartial);
            stderrPartial = '';
        }
        if (consoleBuffer.length === 0) return null;
        const lines = consoleBuffer.splice(0, consoleBuffer.length);
        const nowIso = new Date().toISOString();
        const batch = {
            source: 'console',
            filename: edition === 'client' ? 'cloud-client-console.log' : 'studio-console.log',
            lineCount: lines.length,
            startedAt: consoleStartedAt || nowIso,
            endedAt: consoleEndedAt || nowIso,
            content: lines.join('\n')
        };
        consoleStartedAt = null;
        consoleEndedAt = null;
        return batch;
    }

    function flushNow({ drainRemainders = true } = {}) {
        if (disposed) return [];
        const batches = [];
        try {
            const consoleBatch = drainConsoleBatch();
            if (consoleBatch) batches.push(consoleBatch);
        } catch {
            // ignore
        }
        try {
            const fileBatches = pollLogFiles({ drainRemainders });
            if (fileBatches.length > 0) batches.push(...fileBatches);
        } catch {
            // ignore
        }
        if (batches.length > 0 && typeof onLogBatch === 'function') {
            inCapture = true;
            try {
                onLogBatch(batches);
            } catch {
                // never crash caller
            } finally {
                inCapture = false;
            }
        }
        return batches;
    }

    function start() {
        if (disposed || flushTimer) return;
        flushTimer = setInterval(() => {
            try {
                flushNow({ drainRemainders: false });
            } catch {
                // never crash timer loop
            }
        }, intervalMs);
        flushTimer.unref?.();
    }

    function dispose() {
        if (disposed) return;
        disposed = true;
        if (flushTimer) {
            clearInterval(flushTimer);
            flushTimer = null;
        }
        for (const [method, orig] of Object.entries(origConsole)) {
            try {
                console[method] = orig;
            } catch {}
            delete origConsole[method];
        }
        if (origStdoutWrite) {
            try { process.stdout.write = origStdoutWrite; } catch {}
            origStdoutWrite = null;
        }
        if (origStderrWrite) {
            try { process.stderr.write = origStderrWrite; } catch {}
            origStderrWrite = null;
        }
        consoleBuffer.length = 0;
        fileCursors.clear();
    }

    installConsoleCapture();
    installStdioCapture();
    if (flushIntervalMs > 0) {
        start();
    }

    return {
        flushNow,
        pollLogFiles,
        dispose,
        getTrackedFileCount: () => fileCursors.size,
        getBufferedConsoleLines: () => consoleBuffer.length,
        isDisposed: () => disposed
    };
}
