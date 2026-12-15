import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { selectVpn1Token as selectToken } from '../fingerprint/desktop/cloud-bridge.mjs';
import { createDesktopAppUpdater } from '../fingerprint/desktop/app-updater.mjs';

test('VPN1: discard retired configuration, keep current custom settings and reject other hosts', () => {
    function make(ports, host = '156.238.245.223') {
        return { knockToken: Buffer.from(JSON.stringify({ host, url: 'https://' + host + ':9443', ports, secret: 'test' })).toString('base64url') };
    }
    const retired = make([43545,53182,49151]);
    const current = make([45111,45112,45113]);
    const other = make([45211,45212,45213], 'example.org');
    assert.equal(selectToken(retired, current), current.knockToken);
    assert.equal(selectToken(current, retired), current.knockToken);
    assert.equal(selectToken(retired, other), '');
    assert.equal(selectToken({}, undefined), '');
});

test('VPN1: unavailable, forbidden and malformed manifests never start downloads or report success', async t => {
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

test('VPN1 migration requires matching bundle, server, retired ports and TLS pin', async t => {
    const fs = await import('node:fs');
    const dir = fs.mkdtempSync(process.env.TMPDIR + '/vpn1-migration-');
    t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
    fs.copyFileSync('fingerprint/desktop/cloud-bridge.mjs', dir + '/cloud-bridge.mjs');
    const serverUrl = 'https://156.238.245.223:9443';
    const token = ports => Buffer.from(JSON.stringify({host:'156.238.245.223', url:serverUrl, ports, secret:'test'})).toString('base64url');
    const bundled = {serverUrl, tlsFingerprintSha256:'ab'.repeat(32), knockToken:token([33001,33002,33003])};
    fs.writeFileSync(dir + '/cloud-defaults.json', JSON.stringify(bundled));
    const {normalizeCloudConfig} = await import(dir + '/cloud-bridge.mjs');
    const saved = {...bundled, knockToken:token([43545,53182,49151]), lastKnockedAt:123};
    assert.equal(normalizeCloudConfig(saved).knockToken, bundled.knockToken);
    assert.equal(normalizeCloudConfig(saved).lastKnockedAt, null);
    assert.equal(normalizeCloudConfig({...saved,tlsFingerprintSha256:'cd'.repeat(32)}).knockToken, saved.knockToken);
    assert.equal(normalizeCloudConfig({...saved,serverUrl:'https://other.example'}).knockToken, saved.knockToken);
    assert.equal(normalizeCloudConfig({...saved,knockToken:''}).knockToken, '');
});

test('Upgrade selects Studio, local-capable Cloud or legacy cloud-only state without crossing editions', async () => {
    const {statePath} = await import('../fingerprint/desktop/scripts/vpn1-upgrade.mjs');
    assert.equal(statePath(true, '/state', () => false), '/state/gmail-account-creator/desktop-state.json');
    assert.equal(statePath(false, '/state', () => true), '/state/camoufox-cloud-client/desktop-state.json');
    assert.equal(statePath(false, '/state', () => false), '/state/camoufox-cloud-client/cloud-client-state.json');
});

test('VPN1: staged app suite ships desktop/package.json so the upgrader can read the installed version', async () => {
    const fs = await import('node:fs');
    const src = fs.readFileSync('fingerprint/desktop/scripts/stage-resources.mjs', 'utf8');
    assert.match(
        src,
        /copyFileSync\(path\.join\(desktopDir, 'package\.json'\), path\.join\(stageRoot, 'desktop', 'package\.json'\)\)/
    );
});
