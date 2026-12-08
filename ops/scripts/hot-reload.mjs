#!/usr/bin/env node
// Hot reload for Camoufox Studio.
//
// Equivalent of calling `suite_hot_reload` over the local RPC bridge:
//   1. flush + close every managed browser window (session tabs are persisted),
//   2. restart the backend so edited desktop/*.mjs / extension sources take effect,
//   3. relaunch the very same profiles — the launch path reinstalls the current
//      google-qr-sms-helper.xpi and clears the addon startup caches,
//   4. reload the tabs that were open.
//
// Usage:
//   node scripts/hot-reload.mjs                # every running environment
//   node scripts/hot-reload.mjs --port 5274    # explicit bridge port
//   node scripts/hot-reload.mjs --profiles a,b # only those profile ids
//   node scripts/hot-reload.mjs --keep-backend # only reload windows (no backend restart)
//   node scripts/hot-reload.mjs --dry-run      # report what would be closed/relaunched
import { parseArgs } from 'node:util';

const { values } = parseArgs({
    options: {
        port: { type: 'string', default: process.env.CAMOUFOX_UI_PORT || '5274' },
        host: { type: 'string', default: process.env.CAMOUFOX_UI_HOST || '127.0.0.1' },
        profiles: { type: 'string' },
        'keep-backend': { type: 'boolean', default: false },
        'dry-run': { type: 'boolean', default: false },
        reason: { type: 'string', default: 'cli' },
        json: { type: 'boolean', default: false }
    }
});

const port = String(values.port);
const host = String(values.host);
const url = `http://${host}:${port}/rpc`;
const params = {
    reason: values.reason,
    restartBackend: values['keep-backend'] !== true,
    dryRun: values['dry-run'] === true
};
if (values.profiles) {
    params.profiles = values.profiles.split(',').map((entry) => entry.trim()).filter(Boolean);
}

let response;
try {
    response = await fetch(url, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            Origin: `http://${host}:${port}`
        },
        body: JSON.stringify({ method: 'suite_hot_reload', params })
    });
} catch (err) {
    console.error(`hot-reload: cannot reach the bridge at ${url} (${err?.message || err}).`);
    console.error('Start the UI with `npm run ui` first, or pass --port <port>.');
    process.exit(1);
}

const payload = await response.json().catch(() => ({}));
if (values.json) {
    console.log(JSON.stringify(payload, null, 2));
} else if (payload.ok && payload.result?.ok) {
    const result = payload.result;
    if (result.dryRun) {
        console.log(`hot-reload (dry run): ${result.profiles.length} profile(s) would be closed and relaunched from ${result.extensionXpi || 'the bundled XPI'}.`);
        process.exit(0);
    }
    console.log(
        `hot-reload: closed ${result.stopped ?? 0} window(s), ${result.profiles?.length ?? 0} profile(s) queued, backend restart=${result.restarting ? 'yes' : 'no'} (gen ${result.reexecGeneration}).`
    );
    console.log('The bridge re-execs, then relaunches those profiles with the current extension XPI.');
} else {
    console.error('hot-reload failed:', payload.message || payload.error || JSON.stringify(payload));
}
process.exit(payload.ok ? 0 : 1);
