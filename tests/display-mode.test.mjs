import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { resolveHeadlessMode } from '../fingerprint/src/camoufox/display-mode.js';
import { parseHeadlessMode as parseFarmHeadlessMode, resolveDefaultHeadless } from '../farm/core/env-matrix.js';
import { installPersistentHostGpuCache } from '../fingerprint/src/camoufox/host-gpu-cache.js';
import { buildCoherentBfpGeometry } from '../fingerprint/src/camoufox/launch-profile-builder.js';

test('the host display determines the default only when the caller leaves it open', () => {
    assert.equal(resolveHeadlessMode(undefined, {}, 'darwin'), false);
    assert.equal(resolveHeadlessMode(undefined, {}, 'win32'), false);
    assert.equal(resolveHeadlessMode(undefined, {}, 'linux'), 'virtual');
    assert.equal(resolveHeadlessMode(undefined, { DISPLAY: ':0' }, 'linux'), false);
    assert.equal(resolveHeadlessMode(null, { WAYLAND_DISPLAY: 'wayland-1' }, 'linux'), false);
    assert.equal(resolveHeadlessMode(undefined, { DISPLAY: '  ', CAMOUFOX_NO_XVFB: 'yes' }, 'linux'), true);
    assert.equal(resolveHeadlessMode(false, { CAMOUFOX_NO_XVFB: '1' }, 'linux'), false);
    assert.equal(resolveHeadlessMode(true, { DISPLAY: ':0' }, 'linux'), true);
});

test('an explicit display mode overrides Camoufox environment defaults without truthiness conversion', () => {
    const env = { CAMOUFOX_HEADLESS: 'true', CAMOUFOX_HEADLESS_MODE: ' Virtual ' };
    assert.equal(resolveHeadlessMode(undefined, env, 'linux'), 'virtual');
    assert.equal(resolveHeadlessMode('FALSE', env, 'linux'), false);
    assert.equal(resolveHeadlessMode('virtual-gpu', env, 'linux'), 'virtual-gpu');
    assert.equal(resolveHeadlessMode('yes', env, 'linux'), true);
    assert.equal(resolveHeadlessMode(0, env, 'linux'), false);
    assert.equal(resolveHeadlessMode('1', env, 'linux'), true);
    assert.equal(resolveHeadlessMode('', { CAMOUFOX_HEADLESS: 'virtual' }, 'linux'), 'virtual');
    assert.equal(resolveHeadlessMode(null, { CAMOUFOX_HEADLESS: 'no' }, 'linux'), false);
    assert.throws(() => resolveHeadlessMode('typo', {}, 'linux'), TypeError);
    assert.throws(() => resolveHeadlessMode(undefined, { CAMOUFOX_HEADLESS: 'typo' }, 'linux'), /CAMOUFOX_HEADLESS/);
});

test('virtual displays ignore physical limits but still honor cloud stream bounds', () => {
    const geometry = (headless, cloudMode = false) => buildCoherentBfpGeometry({
        headless, cloudMode, targetOs: 'linux', screen: { width: 1920, height: 1080 },
        maxDisplayWidth: 1280, maxDisplayHeight: 720
    });
    assert.equal(geometry(false).window.outerWidth, 1280);
    for (const mode of [true, 'virtual', 'virtual-gpu']) {
        assert.equal(geometry(mode).window.outerWidth, 1920);
        assert.equal(geometry(mode, true).window.outerWidth, 1280);
    }
});

test('only identical display modes share an in-flight or cached GPU probe', async (t) => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'display-cache-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const probes = [];
    const deps = {
        installedVerStr: () => 'fixture',
        async hostGpu(_exec, mode) {
            probes.push(mode);
            return ['fixture', String(mode)];
        }
    };
    await installPersistentHostGpuCache(root, { utilsDeps: deps });
    const read = (mode) => deps.hostGpu(path.join(root, 'firefox'), mode, {}, {});
    const modes = [true, 'virtual', false, 'virtual-gpu'];
    const expected = modes.map((mode) => ['fixture', String(mode)]);
    assert.deepEqual(await Promise.all([...modes, ...modes].map(read)), [...expected, ...expected]);
    assert.deepEqual(await Promise.all(modes.map(read)), expected);
    assert.deepEqual(probes, modes);
});

test('farm resolveDefaultHeadless shares display-mode parsing including virtual-gpu and whitespace DISPLAY', () => {
    assert.equal(parseFarmHeadlessMode('virtual'), 'virtual');
    assert.equal(parseFarmHeadlessMode('virtual-gpu'), 'virtual-gpu');
    assert.equal(parseFarmHeadlessMode('bogus'), undefined);
    assert.equal(resolveDefaultHeadless('virtual-gpu', { DISPLAY: ':0' }, 'linux'), 'virtual-gpu');
    assert.equal(resolveDefaultHeadless(undefined, { FARM_HEADLESS_MODE: 'virtual-gpu' }, 'linux'), 'virtual-gpu');
    assert.equal(resolveDefaultHeadless(undefined, { FARM_HEADLESS_MODE: 'virtual', CAMOUFOX_HEADLESS_MODE: 'true' }, 'linux'), 'virtual');
    assert.equal(resolveDefaultHeadless(undefined, { FARM_HEADLESS_MODE: 'invalid', CAMOUFOX_HEADLESS_MODE: 'virtual' }, 'darwin'), 'virtual');
    assert.equal(resolveDefaultHeadless(undefined, { DISPLAY: '   ', WAYLAND_DISPLAY: '' }, 'linux'), 'virtual');
    assert.equal(resolveDefaultHeadless(undefined, { DISPLAY: '   ', CAMOUFOX_NO_XVFB: 'yes' }, 'linux'), true);
});

test('farm and ops browser launchers delegate headless mode to resolveDefaultHeadless without hardcoding', () => {
    const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
    const scripts = [
        'farm/core/antigravity-followup.mjs',
        'ops/scripts/antigravity-validate-qr.mjs',
        'ops/scripts/antigravity-validate.mjs',
        'ops/scripts/gmail-upleveling-qr.mjs',
        'ops/scripts/gmail-upleveling.mjs',
        'ops/scripts/uplevel-dpv.mjs',
        'ops/scripts/uplevel-receive.mjs'
    ];
    for (const rel of scripts) {
        const src = fs.readFileSync(path.join(repoRoot, rel), 'utf8');
        assert.equal(/\bheadless\s*:\s*(?:true|false)\b/.test(src), false, `${rel} must not hardcode headless boolean`);
    }
    const batchSms = fs.readFileSync(path.join(repoRoot, 'ops/scripts/batch_sms.mjs'), 'utf8');
    assert.match(batchSms, /parseHeadlessMode\(process\.env\.BATCH_B_HEADLESS\)\s*\?\?\s*resolveDefaultHeadless\(\)/);
    const nightLoop = fs.readFileSync(path.join(repoRoot, 'ops/scripts/night-loop.mjs'), 'utf8');
    assert.equal(nightLoop.includes("BATCH_B_HEADLESS || '1'"), false, 'night-loop must not force B into pure headless true');
});
