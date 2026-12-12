import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    ALLOWED_KEYS,
    DEFAULT_MAX_AGE_MS,
    DEFAULT_MAX_DB_BYTES,
    EVENT_NAMES,
    createCameraTelemetry,
    normalizeErrCode,
    percentile,
    sanitize
} from '../fingerprint/desktop/camera-telemetry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'cam-telemetry-test-') {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('ALLOWED_KEYS defines exact minimal schemas and sanitize drops image/dataUrl/url/path/profile with dropped_keys >= 3', () => {
    assert.deepEqual(ALLOWED_KEYS.camera_source_set, ['mode', 'ok', 'err_code']);
    assert.deepEqual(ALLOWED_KEYS.camera_launch_inject, ['mode', 'injected', 'armed_ms']);
    assert.deepEqual(ALLOWED_KEYS.camera_first_frame, ['latency_ms', 'mode']);
    assert.deepEqual(ALLOWED_KEYS.camera_selfcheck, ['mode', 'ok', 'duration_ms', 'fail_count', 'fail_codes']);
    assert.deepEqual(ALLOWED_KEYS.camera_gesture, ['action', 'channel', 'status', 'api_ok', 'kernel_applied', 'latency_ms', 'fail_code']);
    assert.deepEqual(ALLOWED_KEYS.camera_identity_job, [
        'kind', 'phase', 'elapsed_ms', 'face_px', 'face_cnt', 'action_cnt', 'restore_used', 'ok', 'err_code'
    ]);
    assert.deepEqual(ALLOWED_KEYS.camera_pack_fetch, ['bytes', 'ms', 'ok', 'err_code']);
    assert.deepEqual(ALLOWED_KEYS.camera_gum_error, ['err_name', 'phase']);
    assert.deepEqual(ALLOWED_KEYS.camera_telemetry_prune, ['removed']);

    const dir = makeTempDir();
    const tel = createCameraTelemetry({ dataDir: dir });
    try {
        // Explicit Acceptance #4 payload
        const dirtyPayload = {
            mode: 'frames',
            ok: true,
            err_code: null,
            image: 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA==',
            dataUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk',
            url: 'http://192.168.3.10:29291/frame.jpg',
            path: '/Users/mima0000/private/passport.jpg',
            profile: 'jlzefspaft815@gmail.com'
        };

        const cleaned = sanitize({ event: 'camera_source_set', ...dirtyPayload });
        assert.equal(cleaned.event, 'camera_source_set');
        assert.equal(cleaned.mode, 'frames');
        assert.equal(cleaned.ok, true);
        assert.equal(cleaned.dropped_keys, 5);
        assert.equal('image' in cleaned, false);
        assert.equal('dataUrl' in cleaned, false);
        assert.equal('url' in cleaned, false);
        assert.equal('path' in cleaned, false);
        assert.equal('profile' in cleaned, false);

        // Exact 3-key acceptance case recorded directly into SQLite
        const recorded = tel.record(
            'camera_source_set',
            {
                mode: 'frames',
                ok: true,
                image: 'data:image/jpeg;base64,/9j/4AAQSkZJRg==',
                url: 'http://192.168.3.10:29291/frame.jpg',
                profile: 'jlzefspaft815@gmail.com'
            },
            { profileKey: 'jlzefspaft815@gmail.com' }
        );
        assert.ok(recorded);
        assert.ok(recorded.dropped_keys >= 3, `expected dropped_keys >= 3, got ${recorded.dropped_keys}`);
        assert.match(recorded.profile_hash, /^[0-9a-f]{12}$/);

        // Inspect raw SQLite row to guarantee none of the forbidden keys or literals exist in DB
        const rawDb = new DatabaseSync(tel.getDbPath(), { readOnly: true });
        try {
            const rows = rawDb.prepare('SELECT * FROM camera_events').all();
            assert.equal(rows.length, 1);
            const row = rows[0];
            assert.equal(row.dropped_keys, 3);
            const parsedMetrics = JSON.parse(row.metrics_json);
            assert.equal('image' in parsedMetrics, false);
            assert.equal('url' in parsedMetrics, false);
            assert.equal('profile' in parsedMetrics, false);
            assert.equal('dataUrl' in parsedMetrics, false);
            assert.equal('path' in parsedMetrics, false);

            const fullRowText = JSON.stringify(row);
            assert.equal(fullRowText.includes('data:image'), false);
            assert.equal(fullRowText.includes('192.168.3.10'), false);
            assert.equal(fullRowText.includes('jlzefspaft815@gmail.com'), false);
        } finally {
            rawDb.close();
        }
    } finally {
        tel.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('salt file is created with 0600 permissions and profile_hash is deterministic salted 12-hex without storing PII', () => {
    const dir = makeTempDir();
    const tel1 = createCameraTelemetry({ dataDir: dir });
    let h1;
    try {
        const saltPath = tel1.getSaltPath();
        assert.equal(path.basename(saltPath), 'camera-telemetry.salt');
        assert.ok(fs.existsSync(saltPath));
        if (process.platform !== 'win32') {
            const mode = fs.statSync(saltPath).mode & 0o777;
            assert.equal(mode, 0o600, `expected 0600 salt permissions, got ${mode.toString(8)}`);
        }
        h1 = tel1.hashProfile('jlzefspaft815@gmail.com');
        assert.match(h1, /^[0-9a-f]{12}$/);
        assert.notEqual(h1, tel1.hashProfile('other-profile-id'));
        assert.equal(tel1.hashProfile(''), null);
        assert.equal(tel1.hashProfile(null), null);
    } finally {
        tel1.close();
    }

    // Re-opening uses the same salt and produces the exact same hash
    const tel2 = createCameraTelemetry({ dataDir: dir });
    try {
        const h2 = tel2.hashProfile('jlzefspaft815@gmail.com');
        assert.equal(h2, h1);
    } finally {
        tel2.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('sanitize enforces latency_ms=null when kernel_applied=false (never fakes 0) and redacts sensitive literals', () => {
    const gUnapplied = sanitize({
        event: 'camera_gesture',
        action: 'left',
        channel: 'kernel',
        status: 200,
        api_ok: true,
        kernel_applied: false,
        latency_ms: 0,
        fail_code: 'timeout'
    });
    assert.equal(gUnapplied.api_ok, true);
    assert.equal(gUnapplied.kernel_applied, false);
    assert.equal(gUnapplied.latency_ms, null);
    assert.equal(gUnapplied.fail_code, 'timeout');

    const gOmitted = sanitize({
        event: 'camera_gesture',
        action: 'right',
        channel: 'kernel',
        status: 200
    });
    assert.equal(gOmitted.api_ok, true);
    assert.equal(gOmitted.kernel_applied, false);
    assert.equal(gOmitted.latency_ms, null);
    assert.equal(gOmitted.fail_code, 'kernel_not_applied');

    const gReal = sanitize({
        event: 'camera_gesture',
        action: 'nod',
        channel: 'kernel',
        status: 200,
        api_ok: true,
        kernel_applied: true,
        latency_ms: 84,
        fail_code: null
    });
    assert.equal(gReal.api_ok, true);
    assert.equal(gReal.kernel_applied, true);
    assert.equal(gReal.latency_ms, 84);
    assert.equal(gReal.fail_code, null);

    assert.equal(normalizeErrCode('https://secret.example.com/foo').includes('secret.example.com'), false);
    assert.equal(normalizeErrCode('email jlzefspaft815@gmail.com failed').includes('jlzefspaft815'), false);
    assert.equal(normalizeErrCode('/Users/mima0000/id.jpg missing').includes('/Users/'), false);
    assert.equal(normalizeErrCode('Connection to 192.168.3.11 closed by remote host.').includes('192.168.3.11'), false);
});

test('camera_gesture api_ok=true with kernel_applied=false lowers gestureAppliedRate and keeps gestureLatencyP50/P95 null', () => {
    const dir = makeTempDir();
    const tel = createCameraTelemetry({ dataDir: dir });
    try {
        const now = Date.now();
        // Record 3 gestures where HTTP API returned 200 (api_ok=true) but kernel never applied them
        tel.record('camera_gesture', {
            action: 'left',
            channel: 'kernel',
            status: 200,
            api_ok: true,
            kernel_applied: false,
            latency_ms: null,
            fail_code: 'timeout'
        }, { profileKey: 'p-bug', tsMs: now - 3000 });
        tel.record('camera_gesture', {
            action: 'right',
            channel: 'kernel',
            status: 200,
            api_ok: true,
            kernel_applied: false,
            latency_ms: 0, // must be forced to null by sanitize
            fail_code: 'kernel_not_applied'
        }, { profileKey: 'p-bug', tsMs: now - 2000 });
        tel.record('camera_gesture', {
            action: 'nod',
            channel: 'kernel',
            status: 200,
            api_ok: true,
            kernel_applied: false,
            latency_ms: null,
            fail_code: 'timeout'
        }, { profileKey: 'p-bug', tsMs: now - 1000 });

        const q1 = tel.query({ window: '24h', nowMs: now });
        assert.equal(q1.kpis.gestureApiSuccessRate, 1);
        assert.equal(q1.kpis.gestureAppliedRate, 0);
        assert.equal(q1.kpis.gestureLatencyP50Ms, null);
        assert.equal(q1.kpis.gestureLatencyP95Ms, null);
        assert.equal(q1.byEvent.camera_gesture.api_ok, 3);
        assert.equal(q1.byEvent.camera_gesture.kernel_applied, 0);
        assert.equal(q1.byEvent.camera_gesture.latency_samples, 0);
        assert.equal(q1.byEvent.camera_gesture.byFailCode.timeout, 2);
        assert.equal(q1.byEvent.camera_gesture.byFailCode.kernel_not_applied, 1);
        assert.equal(q1.recent.every((ev) => ev.latency_ms === null), true);

        // Now add 1 genuinely applied gesture and verify appliedRate rises to 0.25 while latency P50/P95 only count the applied sample
        tel.record('camera_gesture', {
            action: 'blink',
            channel: 'kernel',
            status: 200,
            api_ok: true,
            kernel_applied: true,
            latency_ms: 112,
            fail_code: null
        }, { profileKey: 'p-bug', tsMs: now - 500 });

        const q2 = tel.query({ window: '24h', nowMs: now });
        assert.equal(q2.kpis.gestureApiSuccessRate, 1);
        assert.equal(q2.kpis.gestureAppliedRate, 0.25);
        assert.equal(q2.kpis.gestureLatencyP50Ms, 112);
        assert.equal(q2.kpis.gestureLatencyP95Ms, 112);
        assert.equal(q2.byEvent.camera_gesture.latency_samples, 1);
    } finally {
        tel.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('aggregation computes KPIs, percentiles, mode distribution, Top5 errors, window/profile filtering, and empty-null semantics', () => {
    const dir = makeTempDir();
    const tel = createCameraTelemetry({ dataDir: dir });
    try {
        // Empty query returns null KPIs (never 0) so UI can show "暂无数据"
        const empty = tel.query({ window: '24h' });
        assert.equal(empty.ok, true);
        assert.equal(empty.totalEvents, 0);
        assert.equal(empty.kpis.injectSuccessRate, null);
        assert.equal(empty.kpis.selfcheckPassRate, null);
        assert.equal(empty.kpis.identityGenP95Ms, null);
        assert.equal(empty.kpis.gestureApiSuccessRate, null);
        assert.equal(empty.kpis.gestureAppliedRate, null);
        assert.deepEqual(empty.modeDistribution, []);
        assert.deepEqual(empty.topErrors, []);

        const now = Date.now();
        // Record full lifecycle across 2 profiles
        tel.record('camera_source_set', { mode: 'pack', ok: true, err_code: null }, { profileKey: 'p1', tsMs: now - 5000 });
        tel.record('camera_source_set', { mode: 'image', ok: false, err_code: 'ENOIMAGE' }, { profileKey: 'p2', tsMs: now - 4900 });
        tel.record('camera_launch_inject', { mode: 'pack', injected: true, armed_ms: 420 }, { profileKey: 'p1', tsMs: now - 4500 });
        tel.record('camera_launch_inject', { mode: 'pack', injected: false, armed_ms: 900 }, { profileKey: 'p2', tsMs: now - 4400 });
        tel.record('camera_first_frame', { latency_ms: 1150, mode: 'pack' }, { profileKey: 'p1', tsMs: now - 4000 });
        tel.record('camera_selfcheck', { mode: 'pack', ok: true, duration_ms: 1800, fail_count: 0, fail_codes: [] }, { profileKey: 'p1', tsMs: now - 3500 });
        tel.record('camera_selfcheck', { mode: 'pack', ok: false, duration_ms: 1900, fail_count: 1, fail_codes: ['actorFilesPresent'] }, { profileKey: 'p1', tsMs: now - 3000 });
        tel.record('camera_gum_error', { err_name: 'NotAllowedError', phase: 'startup' }, { profileKey: 'p2', tsMs: now - 2500 });
        tel.record('camera_pack_fetch', { bytes: 524288, ms: 320, ok: true, err_code: null }, { profileKey: 'p1', tsMs: now - 2400 });

        // Identity job phases: extracting -> generating -> done
        tel.record('camera_identity_job', { kind: 'portrait', phase: 'extracting', elapsed_ms: 1200, face_px: 310, face_cnt: 1, action_cnt: null, restore_used: null, ok: true, err_code: null }, { profileKey: 'p1', tsMs: now - 2300 });
        tel.record('camera_identity_job', { kind: 'portrait', phase: 'generating', elapsed_ms: 2100, face_px: 310, face_cnt: 1, action_cnt: null, restore_used: null, ok: true, err_code: null }, { profileKey: 'p1', tsMs: now - 2200 });
        tel.record('camera_identity_job', { kind: 'portrait', phase: 'done', elapsed_ms: 18500, face_px: 310, face_cnt: 1, action_cnt: 8, restore_used: 'codeformer', ok: true, err_code: null }, { profileKey: 'p1', tsMs: now - 2000 });

        // 8 gestures with real latencies (applied) + 1 rejected gesture (api_ok=false)
        const actions = ['left', 'right', 'up', 'down', 'nod', 'shake', 'mouth', 'blink'];
        actions.forEach((act, idx) => {
            tel.record('camera_gesture', {
                action: act,
                channel: 'kernel',
                status: 200,
                api_ok: true,
                kernel_applied: true,
                latency_ms: 40 + idx * 20,
                fail_code: null
            }, { profileKey: 'p1', tsMs: now - 1500 + idx * 50 });
        });
        tel.record('camera_gesture', { action: 'turn', channel: 'none', status: 409, api_ok: false, kernel_applied: false, latency_ms: null, fail_code: 'api_rejected' }, { profileKey: 'p2', tsMs: now - 900 });

        const all = tel.query({ window: '24h', nowMs: now });
        assert.equal(all.kpis.injectSuccessRate, 0.5);
        assert.equal(all.kpis.selfcheckPassRate, 0.5);
        assert.equal(all.kpis.identityGenP95Ms, 18500);
        assert.equal(all.byEvent.camera_gesture.total, 9);
        assert.equal(all.byEvent.camera_gesture.api_ok, 8);
        assert.equal(all.byEvent.camera_gesture.kernel_applied, 8);
        assert.equal(all.byEvent.camera_gesture.latency_samples, 8);
        assert.equal(all.byEvent.camera_gesture.latency_p50_ms, percentile([40, 60, 80, 100, 120, 140, 160, 180], 50));
        assert.equal(all.byEvent.camera_gesture.latency_p95_ms, percentile([40, 60, 80, 100, 120, 140, 160, 180], 95));
        assert.equal(all.byEvent.camera_identity_job.byPhase.extracting, 1);
        assert.equal(all.byEvent.camera_identity_job.byPhase.generating, 1);
        assert.equal(all.byEvent.camera_identity_job.byPhase.done, 1);
        assert.ok(all.modeDistribution.length >= 1);
        assert.ok(all.topErrors.length >= 3);
        assert.ok(all.topErrors.length <= 5);

        // Profile-scoped query isolates p1
        const p1Only = tel.query({ window: '24h', profileKey: 'p1', nowMs: now });
        assert.equal(p1Only.scope, 'profile');
        assert.equal(p1Only.kpis.injectSuccessRate, 1);
        assert.equal(p1Only.byEvent.camera_gesture.total, 8);
        assert.equal(p1Only.kpis.gestureApiSuccessRate, 1);
        assert.equal(p1Only.kpis.gestureAppliedRate, 1);
    } finally {
        tel.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('prune removes 60 old (>30d) rows, emits camera_telemetry_prune{removed}, and enforces maxDbBytes cap', () => {
    assert.equal(DEFAULT_MAX_DB_BYTES, 50 * 1024 * 1024);
    assert.equal(DEFAULT_MAX_AGE_MS, 30 * 24 * 60 * 60 * 1000);

    const dir = makeTempDir();
    const tel = createCameraTelemetry({ dataDir: dir, pruneEveryWrites: 10000 });
    try {
        const now = Date.now();
        const oldBase = now - (35 * 24 * 60 * 60 * 1000); // 35 days ago

        // Insert 60 old records + 5 fresh records
        for (let i = 0; i < 60; i += 1) {
            tel.record('camera_gesture', {
                action: 'left',
                channel: 'kernel',
                status: 200,
                latency_ms: 50 + i
            }, { profileKey: 'p-old', tsMs: oldBase + i * 1000 });
        }
        for (let i = 0; i < 5; i += 1) {
            tel.record('camera_gesture', {
                action: 'right',
                channel: 'kernel',
                status: 200,
                latency_ms: 60 + i
            }, { profileKey: 'p-new', tsMs: now - 5000 + i * 100 });
        }

        const res = tel.prune({ nowMs: now });
        assert.equal(res.removed, 60);
        assert.equal(res.remaining, 6); // 5 fresh + 1 camera_telemetry_prune
        assert.ok(res.pruneEvent);
        assert.equal(res.pruneEvent.event, 'camera_telemetry_prune');
        assert.equal(res.pruneEvent.removed, 60);

        const q = tel.query({ window: '24h', nowMs: now });
        assert.equal(q.byEvent.camera_telemetry_prune.total, 1);
        assert.equal(q.byEvent.camera_telemetry_prune.total_removed, 60);
    } finally {
        tel.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('server.mjs and CameraSource.tsx telemetry contract checks (no /pack param drift)', () => {
    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint/desktop/server.mjs'), 'utf8');
    assert.ok(serverSrc.includes("reqUrl.pathname === '/api/camera/telemetry'"));
    assert.ok(serverSrc.includes('/pack?w=1280&q=90&n=32'), 'must not alter /pack parameters');
    for (const ev of EVENT_NAMES) {
        // camera_pacing_switch is produced from kernel diag.lastPacingSwitch; server.mjs wiring is outside this task's file boundary
        if (ev === 'camera_telemetry_prune' || ev === 'camera_pacing_switch') continue;
        assert.ok(serverSrc.includes(`'${ev}'`), `server.mjs must emit ${ev}`);
    }

    const uiSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint/desktop/src/components/CameraSource.tsx'), 'utf8');
    assert.ok(uiSrc.includes('useState(false)'), 'telemetry accordion must default to collapsed');
    assert.ok(uiSrc.includes('camera-telemetry-section'));
    assert.ok(uiSrc.includes('注入成功率'));
    assert.ok(uiSrc.includes('自检通过率'));
    assert.ok(uiSrc.includes('生成 P95'));
    assert.ok(uiSrc.includes('动作受理率'));
    assert.ok(uiSrc.includes('动作生效率'));
    assert.ok(uiSrc.includes('模式分布'));
    assert.ok(uiSrc.includes('Top5 错误码'));
    assert.ok(uiSrc.includes('暂无数据'));
});

test('camera_pacing_switch whitelist sanitizes pacing/reason and strips sensitive fields', () => {
    assert.deepEqual(ALLOWED_KEYS.camera_pacing_switch, ['pacing', 'reason']);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cam-tel-pacing-'));
    try {
        const tel = createCameraTelemetry({ dataDir: dir });
        const rec = tel.record('camera_pacing_switch', {
            pacing: 'timeout',
            reason: 'watchdog_stall',
            image: 'data:image/jpeg;base64,AAAA',
            url: 'https://example.com/private',
            path: '/Users/alice/secret.png'
        }, { profileKey: 'camoufox-pacing-test' });
        assert.equal(rec.event, 'camera_pacing_switch');
        assert.equal(rec.pacing, 'timeout');
        assert.equal(rec.reason, 'watchdog_stall');
        assert.equal(rec.dropped_keys, 3);
        assert.match(rec.profile_hash, /^[0-9a-f]{12}$/);

        // Invalid pacing enum resolves to null; sensitive reason literal is redacted
        const bad = tel.record('camera_pacing_switch', {
            pacing: 'invalid_mode',
            reason: 'https://secret.example/token'
        }, { profileKey: 'camoufox-pacing-test' });
        assert.equal(bad.pacing, null);
        assert.ok(bad.reason !== 'https://secret.example/token');
        assert.ok(!String(bad.reason || '').includes('secret.example'));
        tel.close();
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('normalizeErrCode blocks underscore-wrapped IPs/IPv6 and MODE_ENUM preserves live mode', () => {
    const underscoredIp = normalizeErrCode('Connection_to_192.168.3.11_closed_by_remote_host.');
    assert.equal(underscoredIp.includes('192.168.3.11'), false, `leaked IPv4: ${underscoredIp}`);
    assert.equal(underscoredIp, 'redacted_error');

    const portIp = normalizeErrCode('upstream_10.0.0.5:8089_timeout');
    assert.equal(portIp.includes('10.0.0.5'), false, `leaked IPv4: ${portIp}`);

    const ipv6Err = normalizeErrCode('dial_2001:0db8:85a3:0000:0000:8a2e:0370:7334_failed');
    assert.equal(ipv6Err.includes('2001:0db8'), false, `leaked IPv6: ${ipv6Err}`);

    const dir = makeTempDir('cam-tel-live-');
    const tel = createCameraTelemetry({ dataDir: dir });
    try {
        const rec1 = tel.record('camera_source_set', { mode: 'live', ok: true, err_code: null }, { profileKey: 'p-live' });
        const rec2 = tel.record('camera_launch_inject', { mode: 'live', injected: true, armed_ms: 120 }, { profileKey: 'p-live' });
        const rec3 = tel.record('camera_selfcheck', { mode: 'live', ok: true, duration_ms: 1500, fail_count: 0, fail_codes: [] }, { profileKey: 'p-live' });
        const rec4 = tel.record('camera_identity_job', {
            kind: 'portrait',
            phase: 'failed',
            elapsed_ms: 2000,
            ok: false,
            err_code: 'Connection_to_192.168.3.11_closed_by_remote_host.'
        }, { profileKey: 'p-live' });

        assert.equal(rec1.mode, 'live');
        assert.equal(rec2.mode, 'live');
        assert.equal(rec3.mode, 'live');
        assert.equal(rec4.err_code, 'redacted_error');

        const rawDb = new DatabaseSync(tel.getDbPath(), { readOnly: true });
        try {
            const rows = rawDb.prepare('SELECT * FROM camera_events').all();
            assert.equal(JSON.stringify(rows).includes('192.168.3.11'), false);
        } finally {
            rawDb.close();
        }
    } finally {
        tel.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
