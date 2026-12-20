import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { resolveHeadlessMode } from '../fingerprint/src/camoufox/display-mode.js';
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
