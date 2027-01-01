import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { installIntoApp } from '../camera/kernel/install.mjs';
import { createPopupSession } from '../fingerprint/desktop/browser-popup.mjs';
import { createProfileTelemetryObserver } from '../fingerprint/desktop/browser-telemetry.mjs';

test('native popup records are session-local, bounded, redacted and drained on close', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-popup-events-'));
    const events = [];
    const observer = createProfileTelemetryObserver({
        profileId: 'test', browserSessionId: 'session-one', emitEvent: e => events.push(e), maxRecent: 5
    });
    const first = createPopupSession({ tmpDir, observer, telemetryEnabled: true });
    const disabled = createPopupSession({ tmpDir, observer, telemetryEnabled: false });
    const file = first.env.CAMOUFOX_STUDIO_POPUP_LOG;
    try {
        assert.equal(disabled.env.CAMOUFOX_STUDIO_POPUPS, '1');
        assert.equal(disabled.env.CAMOUFOX_STUDIO_POPUP_LOG, undefined);
        assert.equal(disabled.close(), 'disabled');
        const sample = {
            kind: 'blocked', sourceHost: 'cloud.google.com', targetHost: 'accounts.test',
            url: 'https://accounts.test/path?secret=hidden', message: 'secret', decision: 'secret', id: 1
        };
        fs.appendFileSync(file, '{"kind":"ready"}\n' + JSON.stringify(sample).slice(0, 6));
        assert.equal(first.status(), 'ready');
        assert.equal(events.length, 0);
        fs.appendFileSync(file, JSON.stringify(sample).slice(6) + '\n');
        for (let id = 2; id <= 15; ++id) fs.appendFileSync(file, JSON.stringify({ ...sample, id }) + '\n');
        fs.appendFileSync(file, JSON.stringify({ ...sample, sourceHost: 'secret@example.org' }) + '\n');
        fs.appendFileSync(file, JSON.stringify({ ...sample, kind: 'secret' }) + '\n');
        assert.equal(first.close(), 'ready');
        assert.equal(events.length, 1);
        assert.equal(events[0].context.browserSessionId, 'session-one');
        assert.equal(observer.getPopupCounts().blocked, 15);
        assert.equal(observer.getRecentBuffers().recentPopups.length, 5);
        assert.doesNotMatch(JSON.stringify([events, observer.getRecentBuffers()]), /secret|hidden/);
        assert.equal(fs.existsSync(file), false);
        observer.detach();
        observer.recordNativePopup(sample);
        assert.equal(observer.getPopupCounts().blocked, 15);
    } finally {
        first.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

// Run with an isolated TP5 display and network namespace. All page responses
// come from the local route. The installed browser and its profiles stay intact.
const binary = process.env.CAMOUFOX_POPUP_TEST_BINARY;
test('Studio opens only first-party Cloud popups and delivers native decisions to a private gateway', {
    skip: binary ? false : 'requires the TP5 browser and isolated X display',
    timeout: 90000
}, async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-popup-e2e-'));
    const engine = path.join(root, 'engine');
    const profiles = path.join(root, 'profiles');
    let hooks, session, gateway, telemetry, previous;
    try {
        fs.cpSync(path.dirname(binary), engine, { recursive: true, mode: fs.constants.COPYFILE_FICLONE });
        installIntoApp(engine);
        assert.equal(installIntoApp(engine).changed, 0);
        // Simulate a user explicitly blocking popups on the console. This
        // session-only permission belongs to the temporary browser copy.
        fs.appendFileSync(path.join(engine, 'camoufox.cfg'), `
            Services.obs.addObserver(() => {
                const principal = Services.scriptSecurityManager
                    .createContentPrincipalFromOrigin('https://console.cloud.google.com');
                Services.perms.addFromPrincipal(principal, 'popup', Services.perms.DENY_ACTION,
                    Components.interfaces.nsIPermissionManager.EXPIRE_SESSION, 0);
            }, 'browser-delayed-startup-finished');
        `);
        Object.assign(process.env, {
            NODE_ENV: 'test', CAMOUFOX_DISABLE_AUTO_RESTART: '1', PING0_GATE: 'off',
            CAMOUFOX_BINARY: path.join(engine, path.basename(binary)),
            CAMOUFOX_PROFILES_DIR: profiles, CAMOUFOX_STORAGE_DIR: profiles,
            GMAIL_CREATOR_STATE_DIR: path.join(root, 'state')
        });
        fs.mkdirSync(profiles, { mode: 0o700 });
        fs.mkdirSync(process.env.GMAIL_CREATOR_STATE_DIR, { mode: 0o700 });
        const { createCloudGateway } = await import('../ops/cloud-server/gateway.mjs');
        const { createDesktopTelemetry } = await import('../fingerprint/desktop/telemetry.mjs');
        ({ __serverTestHooks: hooks } = await import('../fingerprint/desktop/server.mjs'));
        gateway = createCloudGateway({
            dbPath: path.join(root, 'test.sqlite'), credentialsFile: path.join(root, 'initial.json'),
            useTls: false, backendRpc: async () => []
        });
        await new Promise(resolve => gateway.server.listen(0, '127.0.0.1', resolve));
        const serverUrl = 'http://127.0.0.1:' + gateway.server.address().port;
        telemetry = createDesktopTelemetry({ getCloudConfig: () => ({ serverUrl }), stateDir: path.join(root, 'tel') });
        previous = hooks.setAdminTelemetryForTests(telemetry);
        const preset = hooks.getStudioUsablePresets().find(p => p.presetId === 'mac-mba13-m1-8c-16g');
        const profile = { id: 'popup-test', name: 'Popup test', persona_id: preset.presetId, overrides: {} };
        await hooks.launchLocalBrowserWindowImpl(profile, preset, null, profiles, {}, '', {
            recordTraffic: false, display: process.env.DISPLAY, cloudMode: false
        });
        session = hooks.activeLocalProcesses.get(profile.id);
        const ctx = session.pwContext;
        const page = await ctx.newPage();
        const cloud = 'https://cloud.google.com';
        const consoleOrigin = 'https://console.cloud.google.com';
        const target = consoleOrigin + '/private-path?code=private-value#private-fragment';
        let html;
        const attempt = dest => `<script>setTimeout(() => {
            const opened = window.open(${JSON.stringify(dest)}, '_blank', 'noopener,noreferrer');
            document.body.dataset.attempted = String(!!opened);
        }, 30)</script>`;
        await ctx.route('**/*', route => {
            const url = new URL(route.request().url());
            let body = html;
            if (url.pathname === '/destination' || url.pathname === '/private-path') body = 'arrived';
            if (url.pathname === '/frame') body = attempt(target);
            if (url.pathname === '/redirect') body = `<script>
                try { top.location = 'https://outside.test/destination'; } catch {}
                parent.postMessage('attempted', '*');
            </script>`;
            return route.fulfill({
                contentType: 'text/html',
                body: '<!doctype html><body>' + body
            });
        });
        const until = async check => {
            for (let i = 0; i < 100 && !check(); ++i) await delay(50);
            assert.ok(check(), 'expected popup event did not arrive');
        };
        const counts = () => session.telemetryObserver.getPopupCounts();
        html = attempt(target);
        // Native progress is delivered independently of Playwright's page list.
        const opened = page.waitForEvent('popup', { timeout: 10000 });
        await page.goto(cloud + '/?token=private-source');
        const child = await opened;
        await child.waitForURL(target, { timeout: 5000 });
        await until(() => counts().recovered === 1);
        assert.equal(await child.locator('body').innerText(), 'arrived');
        await child.close();
        await page.bringToFront();
        const pages = ctx.pages().length;
        for (const [src, dest] of [
            [cloud, 'https://outside.test/destination'],
            [cloud, 'https://console.cloud.google.com.outside.test/destination'],
            [cloud, 'https://console.cloud.google.com:8443/destination'],
            [cloud, 'about:blank'],
            ['https://other.cloud.google.com', target],
            ['https://cloud.google.com:8443', target],
            ['https://outside.test', target],
            [consoleOrigin, cloud + '/destination']
        ]) {
            html = attempt(dest);
            const before = counts().blocked;
            await page.goto(src + '/');
            await until(() => counts().blocked === before + 1);
            assert.equal(await page.locator('body').getAttribute('data-attempted'), 'false');
            assert.equal(counts().requested, 1);
            assert.equal(ctx.pages().length, pages);
        }
        const recent = () => session.telemetryObserver.getRecentBuffers().recentPopups.at(-1);
        assert.equal(recent().decision, 'site_permission');
        html = '<iframe src="https://cloud.google.com/frame"></iframe>';
        await page.goto(cloud + '/framed');
        await until(() => counts().blocked === 10);
        assert.equal(recent().isFrame, true);
        assert.equal(recent().decision, 'frame');
        assert.equal(counts().requested, 1);
        assert.equal(ctx.pages().length, pages);
        // A cross-site frame cannot use the popup fix to redirect its top page.
        for (const [top, frame] of [[cloud, 'https://outside.test'], ['https://outside.test', cloud]]) {
            html = `<script>addEventListener('message', e => document.body.dataset.result = e.data)</script>
                <iframe src="${frame}/redirect"></iframe>`;
            await page.goto(top + '/container');
            await page.waitForFunction(() => document.body.dataset.result === 'attempted', null, { timeout: 3000 });
            assert.equal(page.url(), top + '/container');
        }
        await session.closeAsync({ exitReason: 'explicit_stop' });
        await telemetry.flush();
        const rows = category => gateway.cloudDb.listTelemetryEvents({ category }).events.map(e => e.context);
        const sessions = rows('profile-session');
        const open = sessions.find(e => e.action === 'open');
        const close = sessions.find(e => e.action === 'close');
        assert.ok(open.browserSessionId);
        assert.equal(close.browserSessionId, open.browserSessionId);
        assert.equal(close.popupObserver, 'ready');
        assert.equal(close.popupCounts.recovered, 1);
        assert.equal(close.popupCounts.blocked, 10);
        const popups = rows('browser-popup');
        const blocked = popups.find(e => e.kind === 'blocked' && e.recoveryRequested);
        const recovered = popups.find(e => e.kind === 'recovered');
        assert.equal(blocked.sourceHost, 'cloud.google.com');
        assert.equal(blocked.targetHost, 'console.cloud.google.com');
        assert.equal(blocked.decision, 'first_party');
        assert.ok(popups.some(e => e.decision === 'frame' && !e.recoveryRequested));
        assert.ok(popups.some(e => e.decision === 'site_permission' && !e.recoveryRequested));
        assert.equal(blocked.popupId, recovered.popupId);
        assert.ok(popups.every(e => e.browserSessionId === open.browserSessionId));
        assert.doesNotMatch(JSON.stringify(popups), /private-value|private-source|private-fragment|private-path|\/destination/);
    } finally {
        await session?.closeAsync({ exitReason: 'explicit_stop' });
        hooks?.setAdminTelemetryForTests(previous);
        hooks?.flushPendingStateSync();
        telemetry?.dispose();
        await gateway?.close();
        fs.rmSync(root, { recursive: true, force: true });
    }
});
