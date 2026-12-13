// SPDX-License-Identifier: AGPL-3.0-or-later
// Loopback / Unix-socket validated PostgreSQL pool wrapper for Account Vault.

import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

function isLoopbackHost(rawHost) {
    const h = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
    return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

function hasExplicitTls(pgUrlObj, sslOption) {
    if (sslOption && sslOption !== false) return true;
    if (pgUrlObj) {
        const sslmode = String(pgUrlObj.searchParams.get('sslmode') || '').trim().toLowerCase();
        if (['require', 'verify-ca', 'verify-full'].includes(sslmode)) return true;
        const sslParam = String(pgUrlObj.searchParams.get('ssl') || '').trim().toLowerCase();
        if (sslParam === 'true' || sslParam === '1') return true;
    }
    return false;
}

export function createVaultPgPool({
    pgUrl = null,
    pgSocketDir = null,
    pgPort = 5432,
    pgDatabase = null,
    pgUser = null,
    pgPassword = null,
    max = 10,
    ssl = undefined
} = {}) {
    const { Pool } = require('pg');

    let poolConfig;
    if (pgUrl) {
        let parsed;
        try {
            parsed = new URL(pgUrl);
        } catch (err) {
            throw new Error(`Invalid pgUrl: ${err.message}`);
        }
        if (!['postgres:', 'postgresql:'].includes(parsed.protocol)) {
            throw new Error(`Unsupported pgUrl protocol: ${parsed.protocol}`);
        }
        const socketHostParam = parsed.searchParams.get('host');
        if (socketHostParam) {
            if (socketHostParam.startsWith('/')) {
                if (!path.isAbsolute(socketHostParam) || socketHostParam.includes('..')) {
                    throw new Error('pgUrl socket host must be a clean absolute path');
                }
            } else if (!isLoopbackHost(socketHostParam) && !hasExplicitTls(parsed, ssl)) {
                throw new Error(
                    `Refusing non-TLS remote PostgreSQL connection to ${socketHostParam}; use loopback, Unix socket, or explicit TLS`
                );
            }
        } else if (parsed.hostname) {
            if (!isLoopbackHost(parsed.hostname) && !hasExplicitTls(parsed, ssl)) {
                throw new Error(
                    `Refusing non-TLS remote PostgreSQL connection to ${parsed.hostname}; use loopback, Unix socket, or explicit TLS`
                );
            }
        } else if (!pgSocketDir) {
            throw new Error('pgUrl must specify a loopback host, Unix socket ?host=/..., or explicit TLS');
        }
        poolConfig = {
            connectionString: pgUrl,
            max: Math.max(1, Number(max) || 10),
            connectionTimeoutMillis: 5000,
            ...(ssl !== undefined ? { ssl } : {})
        };
    } else if (pgSocketDir) {
        if (typeof pgSocketDir !== 'string' || !path.isAbsolute(pgSocketDir) || pgSocketDir.includes('..')) {
            throw new Error('pgSocketDir must be a clean absolute path');
        }
        if (!pgDatabase) {
            throw new Error('pgDatabase is required with pgSocketDir');
        }
        poolConfig = {
            host: pgSocketDir,
            port: Number(pgPort) || 5432,
            database: pgDatabase,
            ...(pgUser ? { user: pgUser } : {}),
            ...(pgPassword !== null && pgPassword !== undefined ? { password: pgPassword } : {}),
            ssl: false,
            max: Math.max(1, Number(max) || 10),
            connectionTimeoutMillis: 5000
        };
    } else if (pgDatabase) {
        poolConfig = {
            host: '127.0.0.1',
            port: Number(pgPort) || 5432,
            database: pgDatabase,
            ...(pgUser ? { user: pgUser } : {}),
            ...(pgPassword !== null && pgPassword !== undefined ? { password: pgPassword } : {}),
            ssl: ssl || false,
            max: Math.max(1, Number(max) || 10),
            connectionTimeoutMillis: 5000
        };
    } else {
        throw new Error('createVaultPgPool requires pgUrl or pgSocketDir + pgDatabase');
    }

    const pool = new Pool(poolConfig);

    async function query(sql, params = []) {
        return pool.query(sql, params);
    }

    async function withTransaction(fn) {
        const client = await pool.connect();
        try {
            await client.query('BEGIN');
            const result = await fn(client);
            await client.query('COMMIT');
            return result;
        } catch (err) {
            try {
                await client.query('ROLLBACK');
            } catch {
                // ignore rollback failure
            }
            throw err;
        } finally {
            client.release();
        }
    }

    async function close() {
        await pool.end();
    }

    return {
        pool,
        query,
        withTransaction,
        close
    };
}
