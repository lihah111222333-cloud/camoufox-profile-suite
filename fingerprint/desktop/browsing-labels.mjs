// SPDX-License-Identifier: AGPL-3.0-or-later
import { createBrowsingSettingsStore } from './browsing-settings-store.mjs';

async function connect(connectionString) {
    const { default: pg } = await import('pg');
    const pool = new pg.Pool({ connectionString, max: 2, connectionTimeoutMillis: 5000,
        query_timeout: 8000, idleTimeoutMillis: 10000, allowExitOnIdle: true });
    // Do not send driver diagnostics or connection details to desktop telemetry.
    pool.on('error', () => console.warn('[browsing] Idle connection lost'));
    return createBrowsingSettingsStore(pool);
}

function failure(status) {
    return Object.assign(new Error('Browsing labels unavailable'), { status });
}

// Single-user desktop only. The caller must also enforce the normal RPC gate.
export function createBrowsingLabels({ env, localDesktop, connectStore = connect }) {
    const url = env.CAMOUFOX_BROWSING_SETTINGS_PG_URL;
    const owner = env.CAMOUFOX_BROWSING_SETTINGS_OWNER;
    // Never pass the optional database configuration on to child processes.
    delete env.CAMOUFOX_BROWSING_SETTINGS_PG_URL;
    delete env.CAMOUFOX_BROWSING_SETTINGS_OWNER;
    const enabled = Boolean(localDesktop && /^postgres(?:ql)?:\/\//.test(url || '') && /^[A-Za-z0-9_-]{1,128}$/.test(owner || ''));
    let pending;
    return {
        enabled,
        async run(params, fromDesktop) {
            if (!enabled || !fromDesktop) throw failure(403);
            const { action, settings, id, version } = params || {};
            const fields = { list: [], create: ['settings'], update: ['id', 'version', 'settings'], remove: ['id', 'version'] };
            if (typeof action !== 'string' || !Object.hasOwn(fields, action) ||
                Object.keys(params).some(k => k !== 'action' && !fields[action].includes(k)) ||
                fields[action].some(k => !Object.hasOwn(params, k))) throw failure(400);
            try {
                pending ??= connectStore(url).catch(error => { pending = undefined; throw error; });
                const store = await pending;
                switch (action) {
                    case 'list': return await store.list(owner);
                    case 'create': return await store.create(owner, settings);
                    case 'update': return await store.update(owner, id, version, settings);
                    case 'remove': return await store.remove(owner, id, version);
                }
            } catch (error) {
                throw failure([400, 409].includes(error?.statusCode) ? error.statusCode : 503);
            }
        },
    };
}
