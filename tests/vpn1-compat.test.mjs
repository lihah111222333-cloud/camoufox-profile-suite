import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { OFFICIAL_CLOUD_GATEWAY_PINS, assertCurrentCloudHost, probeCloudHealth } from '../fingerprint/desktop/cloud-bridge.mjs';
import { createDesktopAppUpdater, deriveKnockFreeUpdateServerUrl } from '../fingerprint/desktop/app-updater.mjs';

test('Retired cloud gateway has no trust entry, update target or network probe', async () => {
    const host = '156.238.245.223';
    const retired = {code: 'retired_endpoint'};
    const {reportBootCrash} = await import('../fingerprint/desktop/boot-crash-reporter.mjs');
    for (const port of [9443, 9444]) {
        const url = `https://${host}:${port}`;
        assert.equal(OFFICIAL_CLOUD_GATEWAY_PINS[url], undefined);
        assert.throws(() => assertCurrentCloudHost(host), retired);
        assert.throws(() => deriveKnockFreeUpdateServerUrl(url), retired);
        assert.throws(() => deriveKnockFreeUpdateServerUrl('https://custom.example', url), retired);
        await assert.rejects(probeCloudHealth(url), retired);
        const result = await reportBootCrash({crashMessage: 'synthetic', stateDir: '/nonexistent',
            cloudConfigOverride: {serverUrl: url, knockToken: ''}});
        assert.deepEqual(result, {ok: false, error: 'retired_endpoint'});
    }
    assert.doesNotThrow(() => assertCurrentCloudHost('custom.example'));
});

test('Updater: unavailable, forbidden and malformed manifests never start downloads or report success', async t => {
    let status = 503;
    let hits = 0;
    const server = http.createServer((req,res) => {
        hits++;
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, release: { version: '1.1.63', platforms: { universal:
            { platform: 'macos-arm64', filename: 'a.tar.gz', downloadPath: '/api/releases/download/a.tar.gz' }
        } } }));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    const updater = createDesktopAppUpdater({ currentVersion: '1.1.60', requireAuth: true,
        getCloudConfig: () => ({serverUrl: 'http://127.0.0.1:' + server.address().port}),
        getAuthCredentials: () => ({cookie: 'cfx_cloud_token=test'}) });
    await assert.rejects(updater.installUpdate(), {code: 'update_unreachable'});
    status = 403;
    await assert.rejects(updater.installUpdate(), {status: 403});
    status = 200;
    await assert.rejects(updater.installUpdate(), /SHA-256/);
    assert.equal(hits, 3);
});

test('Updater: staged app suite ships desktop/package.json so the upgrader can read the installed version', async () => {
    const fs = await import('node:fs');
    const src = fs.readFileSync('fingerprint/desktop/scripts/stage-resources.mjs', 'utf8');
    assert.match(
        src,
        /copyFileSync\(path\.join\(desktopDir, 'package\.json'\), path\.join\(stageRoot, 'desktop', 'package\.json'\)\)/
    );
});

test('Retired server cannot be selected by a build or release preset', async () => {
    const {parseArgs: build} = await import('../fingerprint/desktop/scripts/build-windows.mjs');
    const {parseArgs: publish} = await import('../ops/scripts/publish-app-release.mjs');
    for (const option of ['--tag', '--target']) {
        assert.throws(() => build([option, 'vpn1']), /Retired|Unknown --target/);
        assert.throws(() => publish([option, 'vpn1']), /Retired/);
    }
});
