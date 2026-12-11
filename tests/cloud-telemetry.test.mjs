import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createCloudDb } from '../ops/cloud-server/auth-db.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';

function makeNoopStreamManager() {
    return {
        getSession: () => null,
        listSessions: () => [],
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async () => { throw new Error('unused'); },
        stopStreamSession: async () => ({ stopped: true }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {}
    };
}

test('cloud telemetry ingests unredacted events without login cookie, enforces admin RBAC, filters, and clears', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-telemetry-gw-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'initial-admin.json');

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: makeNoopStreamManager(),
        backendRpc: async () => []
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;

    try {
        // 1. Ingest single event via { event } WITHOUT any login cookie, containing unredacted sensitive debug data
        const rawMessage = 'netd exited code=137 stderr=/Users/alice/Library/Application Support/Camoufox/netd failed with socks5://proxyuser:SuperSecret#99@198.51.100.7:1080';
        const rawStack = 'Error: netd failed\n    at bootNetd (/Users/alice/project/fingerprint/desktop/netd-bridge.mjs:142:11)\n    at launchBrowser (/Users/alice/project/fingerprint/desktop/server.mjs:880:5)';
        const rawContext = {
            exitCode: 137,
            signal: 'SIGKILL',
            proxyUrl: 'socks5://proxyuser:SuperSecret#99@198.51.100.7:1080',
            execPath: '/private/tmp/camoufox-netd-501/xfrpc-netd',
            netdStderr: 'dyld: Library not loaded: @rpath/libfoo.dylib (100%_raw_stderr)',
            params: { profileId: 'prof-42', token: 'plain-debug-token' }
        };

        const singleRes = await fetch(`${base}/api/telemetry/events`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                event: {
                    ts: '2026-12-08T10:00:00.000Z',
                    level: 'error',
                    category: 'netd-boot',
                    edition: 'admin',
                    appVersion: '1.1.6',
                    machineId: 'mach-alice-01',
                    hostname: 'Alice-MacBook-Pro.local',
                    username: 'alice',
                    platform: 'darwin',
                    arch: 'arm64',
                    osRelease: '24.1.0',
                    message: rawMessage,
                    stack: rawStack,
                    context: rawContext
                }
            })
        });
        assert.equal(singleRes.status, 200);
        const singleBody = await singleRes.json();
        assert.deepEqual(singleBody, { ok: true, inserted: 1 });

        // 2. Ingest batch via { events: [...] } WITHOUT login cookie
        const batchRes = await fetch(`${base}/api/telemetry/events`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                events: [
                    {
                        ts: '2026-12-08T10:05:00.000Z',
                        level: 'fatal',
                        category: 'uncaught',
                        edition: 'client',
                        appVersion: '1.1.6',
                        machineId: 'mach-bob-02',
                        hostname: 'Bob-iMac.local',
                        username: 'bob',
                        platform: 'darwin',
                        arch: 'x64',
                        osRelease: '23.6.0',
                        message: 'TypeError: Cannot read properties of undefined',
                        stack: 'TypeError: boom\n    at cloud-client-server.mjs:99:1',
                        context: { rpcMethod: 'cloud_connect', server: 'https://156.238.245.223:9443' }
                    },
                    {
                        ts: '2026-12-08T10:06:00.000Z',
                        level: 'info',
                        category: 'app-boot',
                        edition: 'client',
                        appVersion: '1.1.6',
                        machineId: 'mach-bob-02',
                        hostname: 'Bob-iMac.local',
                        username: 'bob',
                        platform: 'darwin',
                        arch: 'x64',
                        osRelease: '23.6.0',
                        message: 'Client booted v1.1.6',
                        context: { nodeVersion: 'v22.14.0' }
                    }
                ]
            })
        });
        assert.equal(batchRes.status, 200);
        assert.deepEqual(await batchRes.json(), { ok: true, inserted: 2 });

        // 3. Invalid payload -> 400
        const badRes = await fetch(`${base}/api/telemetry/events`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ events: [] })
        });
        assert.equal(badRes.status, 400);

        // 4. Oversized payload (> 512 KB) -> 413
        const bigMsg = 'X'.repeat(540 * 1024);
        let bigStatus = null;
        try {
            const bigRes = await fetch(`${base}/api/telemetry/events`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ event: { level: 'error', category: 'huge', message: bigMsg } })
            });
            bigStatus = bigRes.status;
        } catch {
            // Connection reset by server on req.destroy() after exceeding maxBytes is also acceptable
            bigStatus = 413;
        }
        assert.equal(bigStatus, 413);

        // 5. Batch > 50 events capped to 50
        const fiftyFive = Array.from({ length: 55 }, (_, i) => ({
            level: 'debug',
            category: 'batch-cap',
            edition: 'admin',
            appVersion: '1.1.6',
            hostname: 'Alice-MacBook-Pro.local',
            message: `batch-item-${i}`
        }));
        const capRes = await fetch(`${base}/api/telemetry/events`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ events: fiftyFive })
        });
        assert.equal(capRes.status, 200);
        assert.deepEqual(await capRes.json(), { ok: true, inserted: 50 });

        // 6. Unauthenticated admin endpoints -> 401
        const unauthGet = await fetch(`${base}/api/admin/telemetry/events`);
        assert.equal(unauthGet.status, 401);
        const unauthDel = await fetch(`${base}/api/admin/telemetry/events`, { method: 'DELETE' });
        assert.equal(unauthDel.status, 401);

        // 7. Login as owner admin & create non-admin member
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const ownerLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(ownerLogin.status, 200);
        const adminCookie = ownerLogin.headers.get('set-cookie').split(';')[0];

        const memberCreate = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ display_name: 'Operator', role: 'member' })
        });
        assert.equal(memberCreate.status, 201);
        const memberData = await memberCreate.json();

        const memberLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(memberData.credentials)
        });
        assert.equal(memberLogin.status, 200);
        const memberCookie = memberLogin.headers.get('set-cookie').split(';')[0];

        // 8. Non-admin gets 403 on GET & DELETE /api/admin/telemetry/events
        const memberGet = await fetch(`${base}/api/admin/telemetry/events`, {
            headers: { Cookie: memberCookie }
        });
        assert.equal(memberGet.status, 403);
        const memberDel = await fetch(`${base}/api/admin/telemetry/events`, {
            method: 'DELETE',
            headers: { Cookie: memberCookie }
        });
        assert.equal(memberDel.status, 403);

        // 9. Admin query returns unredacted event & accurate stats
        const listRes = await fetch(`${base}/api/admin/telemetry/events?limit=100`, {
            headers: { Cookie: adminCookie }
        });
        assert.equal(listRes.status, 200);
        const listBody = await listRes.json();
        assert.equal(listBody.ok, true);
        assert.equal(listBody.stats.total, 53);
        assert.equal(listBody.stats.errors24h, 2); // 1 error + 1 fatal
        assert.equal(listBody.stats.hostsCount, 2); // Alice-MacBook-Pro.local & Bob-iMac.local
        assert.equal(listBody.stats.byCategory['netd-boot'], 1);
        assert.equal(listBody.stats.byCategory['uncaught'], 1);
        assert.equal(listBody.stats.byCategory['app-boot'], 1);
        assert.equal(listBody.stats.byCategory['batch-cap'], 50);
        assert.equal(listBody.stats.byEdition.admin, 51);
        assert.equal(listBody.stats.byEdition.client, 2);

        const netdEvent = listBody.events.find((e) => e.category === 'netd-boot');
        assert.ok(netdEvent);
        assert.equal(netdEvent.message, rawMessage);
        assert.equal(netdEvent.stack, rawStack);
        assert.deepEqual(netdEvent.context, rawContext);
        assert.equal(netdEvent.hostname, 'Alice-MacBook-Pro.local');
        assert.equal(netdEvent.username, 'alice');
        assert.equal(netdEvent.app_version, '1.1.6');
        assert.equal(netdEvent.machine_id, 'mach-alice-01');
        assert.equal(netdEvent.os_release, '24.1.0');
        assert.equal(netdEvent.client_ts, '2026-12-08T10:00:00.000Z');
        assert.ok(netdEvent.ip);

        // 10. Filters: level, edition, category, hostname, q (including % and _ literal match)
        const byLevel = await (await fetch(`${base}/api/admin/telemetry/events?level=fatal`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(byLevel.events.length, 1);
        assert.equal(byLevel.events[0].hostname, 'Bob-iMac.local');

        const byEdition = await (await fetch(`${base}/api/admin/telemetry/events?edition=client`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(byEdition.events.length, 2);

        const byCategory = await (await fetch(`${base}/api/admin/telemetry/events?category=app-boot`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(byCategory.events.length, 1);

        const byHost = await (await fetch(`${base}/api/admin/telemetry/events?hostname=Bob-iMac.local`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(byHost.events.length, 2);

        const byQuery = await (await fetch(`${base}/api/admin/telemetry/events?q=${encodeURIComponent('100%_raw_stderr')}`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(byQuery.events.length, 1);
        assert.equal(byQuery.events[0].category, 'netd-boot');

        // 11. Partial clear with ?beforeIso=
        // Backdate one row directly in SQLite to verify beforeIso boundary cleanly
        gateway.cloudDb.db.prepare('UPDATE telemetry_events SET created_at = ? WHERE id = ?')
            .run('2025-01-01T00:00:00.000Z', netdEvent.id);

        const partialDel = await fetch(`${base}/api/admin/telemetry/events?beforeIso=${encodeURIComponent('2026-01-01T00:00:00.000Z')}`, {
            method: 'DELETE',
            headers: { Cookie: adminCookie }
        });
        assert.equal(partialDel.status, 200);
        assert.deepEqual(await partialDel.json(), { ok: true, deleted: 1 });

        const afterPartial = await (await fetch(`${base}/api/admin/telemetry/events`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(afterPartial.stats.total, 52);

        // 12. Full clear without beforeIso
        const fullDel = await fetch(`${base}/api/admin/telemetry/events`, {
            method: 'DELETE',
            headers: { Cookie: adminCookie }
        });
        assert.equal(fullDel.status, 200);
        assert.deepEqual(await fullDel.json(), { ok: true, deleted: 52 });

        const afterFull = await (await fetch(`${base}/api/admin/telemetry/events`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(afterFull.stats.total, 0);
        assert.equal(afterFull.events.length, 0);

        // 13. Web console HTML exposes telemetry tab UI
        const htmlRes = await fetch(`${base}/`);
        assert.equal(htmlRes.status, 200);
        const html = await htmlRes.text();
        assert.ok(html.includes('tab-telemetry'));
        assert.ok(html.includes('客户端遥测'));
        assert.ok(html.includes('/api/admin/telemetry/events'));
        assert.ok(html.includes('btnCopyTelemetryJson'));
    } finally {
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('cloudDb.insertTelemetryEvents auto-prunes oldest rows when count exceeds 5000', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-telemetry-prune-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const cloudDb = createCloudDb(dbPath);

    try {
        // Insert 5075 events in batches of 50 (last batch 25)
        let seq = 0;
        for (let b = 0; b < 102; b++) {
            const count = b === 101 ? 25 : 50;
            const batch = [];
            for (let i = 0; i < count; i++) {
                seq += 1;
                batch.push({
                    level: seq % 10 === 0 ? 'error' : 'info',
                    category: 'prune-test',
                    edition: 'client',
                    appVersion: '1.1.6',
                    hostname: 'prune-host',
                    message: `msg-${seq}`,
                    context: { seq }
                });
            }
            const res = cloudDb.insertTelemetryEvents(batch, { ip: '127.0.0.1' });
            assert.equal(res.inserted, count);
        }

        const { events, stats } = cloudDb.listTelemetryEvents({ limit: 5 });
        assert.equal(stats.total, 5000);
        // Newest row must be msg-5075
        assert.equal(events[0].message, 'msg-5075');
        assert.equal(events[0].context.seq, 5075);

        // Oldest 75 rows (msg-1 .. msg-75) must have been pruned, msg-76 must still exist
        const oldestPruned = cloudDb.listTelemetryEvents({ q: 'msg-1', limit: 5 });
        assert.equal(oldestPruned.events.some((e) => e.message === 'msg-1'), false);
        const oldestKept = cloudDb.db.prepare("SELECT message FROM telemetry_events WHERE message = 'msg-76'").get();
        assert.equal(oldestKept?.message, 'msg-76');
        const prunedBoundary = cloudDb.db.prepare("SELECT message FROM telemetry_events WHERE message = 'msg-75'").get();
        assert.equal(prunedBoundary, undefined);
    } finally {
        cloudDb.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('cloudDb per-machine fairness prevents one noisy host from evicting remote clients logs and events', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-telemetry-fair-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const cloudDb = createCloudDb(dbPath);

    try {
        // Remote client uploads 4 logs first
        cloudDb.insertTelemetryLogs(
            Array.from({ length: 4 }, (_, i) => ({
                machineId: 'remote-macbook-1',
                hostname: 'macbook-remote',
                edition: 'client',
                source: 'netd',
                filename: `remote-${i}.log`,
                content: `remote log line ${i}`
            })),
            { ip: '203.144.76.180', maxRows: 12, maxPerMachine: 8 }
        );

        // Noisy local dev host floods 20 logs
        cloudDb.insertTelemetryLogs(
            Array.from({ length: 20 }, (_, i) => ({
                machineId: 'noisy-dev-m5',
                hostname: 'M5--64G-2.local',
                edition: 'admin',
                source: 'file',
                filename: `dev-${i}.log`,
                content: `noisy dev log line ${i}`
            })),
            { ip: '223.73.119.248', maxRows: 12, maxPerMachine: 8 }
        );

        const remoteLogs = cloudDb.db.prepare("SELECT COUNT(*) AS c FROM telemetry_logs WHERE machine_id = 'remote-macbook-1'").get();
        const devLogs = cloudDb.db.prepare("SELECT COUNT(*) AS c FROM telemetry_logs WHERE machine_id = 'noisy-dev-m5'").get();
        assert.equal(remoteLogs.c, 4, 'remote client logs must not be evicted by noisy dev host');
        assert.equal(devLogs.c, 8, 'noisy host must be capped at maxPerMachine=8');

        // Same per-machine fairness for telemetry_events
        cloudDb.insertTelemetryEvents(
            Array.from({ length: 4 }, (_, i) => ({
                machineId: 'remote-macbook-1',
                hostname: 'macbook-remote',
                edition: 'client',
                level: 'error',
                category: 'cloud-knock',
                message: `remote-err-${i}`
            })),
            { ip: '203.144.76.180', maxRows: 12, maxPerMachine: 8 }
        );
        cloudDb.insertTelemetryEvents(
            Array.from({ length: 20 }, (_, i) => ({
                machineId: 'noisy-dev-m5',
                hostname: 'M5--64G-2.local',
                edition: 'admin',
                level: 'info',
                category: 'self-audit',
                message: `dev-info-${i}`
            })),
            { ip: '223.73.119.248', maxRows: 12, maxPerMachine: 8 }
        );

        const remoteEvents = cloudDb.db.prepare("SELECT COUNT(*) AS c FROM telemetry_events WHERE machine_id = 'remote-macbook-1'").get();
        const devEvents = cloudDb.db.prepare("SELECT COUNT(*) AS c FROM telemetry_events WHERE machine_id = 'noisy-dev-m5'").get();
        assert.equal(remoteEvents.c, 4, 'remote client error events must survive noisy host flood');
        assert.equal(devEvents.c, 8, 'noisy host events must be capped at maxPerMachine=8');
    } finally {
        cloudDb.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
