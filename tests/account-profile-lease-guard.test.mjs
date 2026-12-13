// SPDX-License-Identifier: AGPL-3.0-or-later
// Unit & integration tests for farm/core/account-profile.mjs lease guard:
// verifies live-PID lease directories are NEVER deleted on recovery, while dead-PID
// stale leases (and ~native-exit-unconfirmed markers) are cleaned up and retried once.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
    clearStaleLease,
    inspectProfileLease,
    openAccountProfile,
    recoverStaleLeaseIfDead
} from '../farm/core/account-profile.mjs';

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function getGuaranteedDeadPid() {
    const child = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' });
    const pid = child.pid;
    await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.once('exit', () => resolve());
    });
    assert.ok(Number.isInteger(pid) && pid > 0);
    return pid;
}

test('lease guard refuses to delete .camoufox-leases~/<id> when a live PID is recorded', async () => {
    const tmp = makeTempDir('lease-guard-live-');
    try {
        const profilesDir = path.join(tmp, 'profiles');
        const profileId = 'acct-synthlive01';
        const profileDir = path.join(profilesDir, profileId);
        const leaseDir = path.join(profilesDir, '.camoufox-leases~', profileId);
        const liveMarker = path.join(leaseDir, `${process.pid}-active.lock`);

        fs.mkdirSync(profileDir, { recursive: true });
        fs.writeFileSync(
            path.join(profileDir, 'profile.json'),
            JSON.stringify({ id: profileId, createdAt: new Date().toISOString() }),
            'utf8'
        );
        fs.mkdirSync(leaseDir, { recursive: true });
        fs.writeFileSync(liveMarker, 'live-owner', 'utf8');

        const info = inspectProfileLease(profileId, { profilesDir });
        assert.equal(info.status, 'active');
        assert.equal(info.pid, process.pid);
        assert.deepEqual(info.activePids, [process.pid]);

        const logs = [];
        const cleared = clearStaleLease(profileId, (m) => logs.push(m), { profilesDir });
        assert.equal(cleared, false);
        assert.equal(fs.existsSync(leaseDir), true);
        assert.equal(fs.existsSync(liveMarker), true);

        assert.throws(
            () => recoverStaleLeaseIfDead(profileId, { profilesDir, log: (m) => logs.push(m) }),
            (err) => err?.code === 'ERR_CAMOUFOX_PROFILE_BUSY' && err?.activePid === process.pid
        );
        assert.equal(fs.existsSync(leaseDir), true);
        assert.equal(fs.existsSync(liveMarker), true);

        // Full openAccountProfile path: mock CamoufoxProfile throws active-owner error;
        // recovery MUST throw ERR_CAMOUFOX_PROFILE_BUSY and NEVER delete live lease or retry.
        let startCalls = 0;
        class MockProfileBusy {
            constructor(id, opts) {
                this.id = id;
                this.opts = opts;
            }
            async start() {
                startCalls += 1;
                throw new Error(`Profile ${this.id} is in use by an active owner (pid=${process.pid})`);
            }
        }
        const mockClient = {
            getProfileMetadataPath: (id, dir) => path.join(dir || profilesDir, id, 'profile.json')
        };

        await assert.rejects(
            () =>
                openAccountProfile({
                    key: 'synthetic-live@example.test',
                    skipProbe: true,
                    options: {
                        profileId,
                        profilesDir,
                        useNetdEncryptedDns: false,
                        _profileModule: {
                            createAndStartProfile: async () => {
                                throw Object.assign(new Error('already exists'), { code: 'EEXIST' });
                            },
                            CamoufoxProfile: MockProfileBusy
                        },
                        _clientModule: mockClient
                    },
                    log: (m) => logs.push(m)
                }),
            (err) => err?.code === 'ERR_CAMOUFOX_PROFILE_BUSY' && err?.activePid === process.pid
        );
        assert.equal(startCalls, 1, 'Must NOT retry start() when live PID holds lease');
        assert.equal(fs.existsSync(leaseDir), true, 'Live lease directory must stay intact');
        assert.equal(fs.existsSync(liveMarker), true, 'Live lease marker file must stay intact');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('lease guard cleans up dead-PID stale lease (and unconfirmed marker) and retries once', async () => {
    const tmp = makeTempDir('lease-guard-dead-');
    try {
        const profilesDir = path.join(tmp, 'profiles');
        const profileId = 'acct-synthdead01';
        const profileDir = path.join(profilesDir, profileId);
        const leaseDir = path.join(profilesDir, '.camoufox-leases~', profileId);
        const deadPid = await getGuaranteedDeadPid();
        const deadMarker = path.join(leaseDir, `${deadPid}-stale.lock`);
        const unconfirmedMarker = path.join(leaseDir, '~native-exit-unconfirmed');

        fs.mkdirSync(profileDir, { recursive: true });
        fs.writeFileSync(
            path.join(profileDir, 'profile.json'),
            JSON.stringify({ id: profileId, createdAt: new Date().toISOString() }),
            'utf8'
        );
        fs.mkdirSync(leaseDir, { recursive: true });
        fs.writeFileSync(deadMarker, 'dead-owner', 'utf8');
        fs.writeFileSync(unconfirmedMarker, 'unconfirmed', 'utf8');

        const info = inspectProfileLease(profileId, { profilesDir });
        assert.equal(info.status, 'unconfirmed');
        assert.equal(info.pid, deadPid);
        assert.deepEqual(info.activePids, []);
        assert.deepEqual(info.deadPids, [deadPid]);

        const logs = [];
        const res = recoverStaleLeaseIfDead(profileId, { profilesDir, log: (m) => logs.push(m) });
        assert.equal(res.recovered, true);
        assert.equal(fs.existsSync(leaseDir), false, 'Dead-PID stale lease dir must be removed');

        // Re-create dead-PID stale lease and test full openAccountProfile retry-once path
        fs.mkdirSync(leaseDir, { recursive: true });
        fs.writeFileSync(deadMarker, 'dead-owner-2', 'utf8');

        let startCalls = 0;
        class MockProfileRecoverable {
            constructor(id, opts) {
                this.profileId = id;
                this.opts = opts;
            }
            async start() {
                startCalls += 1;
                if (startCalls === 1) {
                    throw new Error(`Profile ${this.profileId} is in use by an active owner (pid=${deadPid})`);
                }
                return true;
            }
            async stop() {
                return true;
            }
        }
        const mockClient = {
            getProfileMetadataPath: (id, dir) => path.join(dir || profilesDir, id, 'profile.json')
        };

        const launched = await openAccountProfile({
            key: 'synthetic-dead@example.test',
            skipProbe: true,
            options: {
                profileId,
                profilesDir,
                useNetdEncryptedDns: false,
                _profileModule: {
                    createAndStartProfile: async () => {
                        throw Object.assign(new Error('already exists'), { code: 'EEXIST' });
                    },
                    CamoufoxProfile: MockProfileRecoverable
                },
                _clientModule: mockClient
            },
            log: (m) => logs.push(m)
        });

        assert.equal(startCalls, 2, 'Should fail once, clean stale lease, and retry once');
        assert.equal(launched.reused, true);
        assert.equal(launched.recovered, true);
        assert.equal(fs.existsSync(leaseDir), false, 'Stale lease dir must be deleted before retry');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
