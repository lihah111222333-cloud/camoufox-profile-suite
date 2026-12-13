import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'local-management-')));
const profilesDir = path.join(tmp, 'profiles');
const stateDir = path.join(tmp, 'state');
for (const dir of [profilesDir, stateDir]) fs.mkdirSync(dir, { mode: 0o700 });
Object.assign(process.env, {
    NODE_ENV: 'test', HOME: tmp, CAMOUFOX_UI_DESKTOP: '1', CAMOUFOX_UI_HOST: '127.0.0.1',
    CAMOUFOX_ADMIN_GATE_ENFORCE: '0', CAMOUFOX_DISABLE_AUTO_RESTART: '1', CAMOUFOX_CLOUD_MODE: '0',
    CAMOUFOX_EDITION: 'admin', GMAIL_CREATOR_STATE_DIR: stateDir, CAMOUFOX_STORAGE_DIR: profilesDir,
    CAMOUFOX_PROFILES_DIR: profilesDir, CAMOUFOX_BROWSING_SETTINGS_PG_URL: ''
});
const { __serverTestHooks: H } = await import('../desktop/server.mjs');
const { acquireProfileLease, releaseProfileLease, locateProfile } = await import('../src/camoufox/profile-storage.js');
const rpc = (method, params) => H.handleRpc(method, params, true);
const disk = () => JSON.parse(fs.readFileSync(path.join(stateDir, 'desktop-state.json'), 'utf8'));
const state = H.loadState();
state.projects.push({ id: 'group', origin: 'local', name: '测试组' });

test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

let serial = 0;
function fixture() {
    const state = H.loadState();
    const id = `test-${randomUUID()}`;
    const dir = path.join(profilesDir, id);
    fs.mkdirSync(dir, { mode: 0o700 });
    const meta = path.join(dir, 'profile.json');
    fs.writeFileSync(meta, JSON.stringify({ id, _storageGeneration: randomUUID() }), { mode: 0o600 });
    state.profiles.push({ id, serial_number: ++serial, name: 'old', origin: 'local', shared_with: 0, notes: 'unchanged' });
    state.credentials[id] = [];
    state.cookies[id] = [];
    H.saveState(state, { immediate: true });
    return { id, dir, meta, confirm: { id, confirm_id: id } };
}

export { H, rpc, disk, profilesDir, stateDir, fixture, acquireProfileLease, releaseProfileLease, locateProfile };
