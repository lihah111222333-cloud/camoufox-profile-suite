import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { buildAppHotPatch } from './publish-app-release.mjs';
import { validateAndApplyAppPatch } from '../../fingerprint/desktop/app-updater.mjs';

const out = fs.mkdtempSync(path.join(os.tmpdir(), 'vpn1-release-'));
const dir = path.join(out, 'VPN1-Upgrade');
fs.mkdirSync(path.join(dir, 'scripts'), { recursive: true });
for (const name of ['cloud-bridge.mjs', 'app-updater.mjs', 'scripts/vpn1-upgrade.mjs']) {
    fs.copyFileSync(path.join('fingerprint/desktop', name), path.join(dir, name));
}
const {version} = JSON.parse(fs.readFileSync('fingerprint/desktop/package.json', 'utf8'));
for (const [edition, product] of [['admin', 'Studio'], ['client', 'Cloud']]) {
    const launch = path.join(dir, product + '.command');
    fs.writeFileSync(launch, [
        '#!/bin/bash', 'set -eu', 'cd "$(dirname "$0")"',
        'unset NODE_OPTIONS NODE_PATH',
        'exec "/Applications/Camoufox ' + product + '.app/Contents/Resources/resources/suite/runtime/node/bin/node" "$PWD/scripts/vpn1-upgrade.mjs" ' + edition, ''
    ].join('\n'), { mode: 0o755 });
    execFileSync('bash', ['-n', launch]);
    const patch = buildAppHotPatch(edition, version);
    const suite = fs.mkdtempSync(path.join(patch.tmpRoot, 'check-'));
    fs.mkdirSync(path.join(suite, 'desktop'));
    fs.writeFileSync(path.join(suite, 'desktop/cloud-defaults.json'), '{}');
    validateAndApplyAppPatch(patch.filePath, suite);
    if (fs.readFileSync(path.join(suite, 'desktop/cloud-defaults.json'), 'utf8') !== '{}' ||
        JSON.parse(fs.readFileSync(path.join(suite, 'desktop/package.json'), 'utf8')).version !== version) throw new Error('patch verification failed');
    fs.copyFileSync(patch.filePath, path.join(out, patch.filename));
    fs.rmSync(patch.tmpRoot, { recursive: true, force: true });
    console.log(patch.filename, patch.sha256);
}
execFileSync('zip', ['-qr', 'VPN1-Upgrade.zip', 'VPN1-Upgrade'], { cwd: out });
console.log(out);
