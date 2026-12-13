#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Ephemeral PostgreSQL 16 E2E runner for Account Vault on TP5.
//
// Starts an isolated disposable PostgreSQL 16 container bound ONLY to 127.0.0.1:<freePort>
// with a randomized name (`camoufox-vault-e2e-<rand>`) and `--rm`, runs all three
// Account Vault test suites with ACCOUNT_VAULT_TEST_PG_URL set, asserts 0 failures
// and 0 skipped tests, and always tears down the container and temp dir in `finally`.
//
// NEVER touches any existing PostgreSQL container, /opt/camoufox-cloud, or real farm/state.

import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../..');

const TEST_FILES = [
    'tests/account-profile-lease-guard.test.mjs',
    'tests/account-vault-crypto.test.mjs',
    'tests/account-vault-review-regressions.test.mjs',
    'tests/account-vault-e2e-pg.test.mjs'
];

function getFreeLoopbackPort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            const port = typeof addr === 'object' && addr ? addr.port : 0;
            srv.close((err) => {
                if (err) reject(err);
                else resolve(port);
            });
        });
    });
}

function resolvePgImage() {
    const candidates = [
        process.env.CAMOUFOX_E2E_PG_IMAGE,
        'f2f98726820d',
        'postgres:16'
    ].filter(Boolean);

    for (const img of candidates) {
        try {
            execFileSync('docker', ['image', 'inspect', img], { stdio: 'ignore' });
            return img;
        } catch {
            // try next candidate
        }
    }
    throw new Error(
        `No cached PostgreSQL Docker image found (checked: ${candidates.join(', ')}).`
    );
}

async function waitForPostgresReady(pgUrl, containerName, timeoutMs = 45_000) {
    const pgMod = await import('pg');
    const PgClient = pgMod.Client || pgMod.default?.Client;
    const deadline = Date.now() + timeoutMs;
    let lastErr = null;
    while (Date.now() < deadline) {
        try {
            const client = new PgClient({
                connectionString: pgUrl,
                connectionTimeoutMillis: 2000,
                statement_timeout: 3000
            });
            await client.connect();
            try {
                const res = await client.query(
                    "SELECT current_setting('server_encoding') AS enc, 1 AS ok"
                );
                if (res.rows?.[0]?.ok === 1) {
                    return res.rows[0].enc;
                }
            } finally {
                await client.end().catch(() => {});
            }
        } catch (err) {
            lastErr = err;
            // Verify container hasn't exited unexpectedly
            try {
                const running = execFileSync(
                    'docker',
                    ['inspect', '-f', '{{.State.Running}}', containerName],
                    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }
                ).trim();
                if (running !== 'true') {
                    const logs = execFileSync('docker', ['logs', '--tail', '30', containerName], {
                        encoding: 'utf8',
                        stdio: ['ignore', 'pipe', 'pipe']
                    });
                    throw new Error(`Ephemeral PostgreSQL container stopped early:\n${logs}`);
                }
            } catch (inspectErr) {
                if (String(inspectErr?.message || '').includes('stopped early')) {
                    throw inspectErr;
                }
            }
        }
        await new Promise((r) => setTimeout(r, 400));
    }
    throw new Error(
        `Timed out waiting for ephemeral PostgreSQL (${containerName}): ${lastErr?.message || 'unknown error'}`
    );
}

function runNodeTestCaptured(cwd, env, testFiles) {
    return new Promise((resolve, reject) => {
        const args = ['--test', '--test-reporter=spec', ...testFiles];
        const child = spawn(process.execPath, args, {
            cwd,
            env,
            stdio: ['ignore', 'pipe', 'pipe']
        });

        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (chunk) => {
            const text = chunk.toString('utf8');
            stdout += text;
            process.stdout.write(text);
        });
        child.stderr.on('data', (chunk) => {
            const text = chunk.toString('utf8');
            stderr += text;
            process.stderr.write(text);
        });
        child.once('error', reject);
        child.once('exit', (code, signal) => {
            resolve({ code: code ?? 1, signal, stdout, stderr });
        });
    });
}

export function parseNodeTestSummary(output) {
    // Strip ANSI escape codes before parsing node --test summary lines
    const clean = String(output || '').replace(/\x1b\[[0-9;]*m/g, '');
    const readMetric = (name) => {
        const matches = [...clean.matchAll(new RegExp(`^.*\\b${name}\\s+(\\d+)\\s*$`, 'gm'))];
        if (!matches.length) return null;
        return Number(matches[matches.length - 1][1]);
    };
    return {
        tests: readMetric('tests'),
        suites: readMetric('suites'),
        pass: readMetric('pass'),
        fail: readMetric('fail'),
        cancelled: readMetric('cancelled'),
        skipped: readMetric('skipped'),
        todo: readMetric('todo')
    };
}

async function main() {
    // Enforce AGENTS.md: never run Docker/PG/tests directly on local macOS
    if (
        process.platform === 'darwin' &&
        process.env.CAMOUFOX_REMOTE_EXEC !== '1' &&
        process.env.CAMOUFOX_FORCE_LOCAL !== '1'
    ) {
        const passThrough = [];
        for (const arg of process.argv.slice(2)) {
            if (arg.startsWith('--remote-dir=')) {
                passThrough.push(arg);
            }
        }
        const remoteOpsPath = path.join(REPO_ROOT, 'ops', 'scripts', 'remote-ops.mjs');
        execFileSync(
            process.execPath,
            [remoteOpsPath, 'exec', ...passThrough, '--', 'node', 'ops/scripts/vault-ops/run-e2e-pg-tp5.mjs'],
            { cwd: REPO_ROOT, stdio: 'inherit' }
        );
        return;
    }

    const workDir = process.env.CAMOUFOX_REMOTE_DIR && fs.existsSync(path.join(process.env.CAMOUFOX_REMOTE_DIR, 'package.json'))
        ? path.resolve(process.env.CAMOUFOX_REMOTE_DIR)
        : REPO_ROOT;

    const rand = crypto.randomBytes(6).toString('hex');
    const tmpDir = path.join(workDir, `.tmp-e2e-${rand}`);
    const containerName = `camoufox-vault-e2e-${rand}`;
    const pgImage = resolvePgImage();
    const port = await getFreeLoopbackPort();
    const pgUser = 'vault_e2e';
    const pgPass = crypto.randomBytes(16).toString('hex');
    const pgDb = `camoufox_vault_e2e_${rand}`;
    const pgUrl = `postgres://${pgUser}:${pgPass}@127.0.0.1:${port}/${pgDb}`;

    fs.mkdirSync(tmpDir, { recursive: true, mode: 0o700 });
    console.log(`[vault-e2e-pg] Workspace: ${workDir}`);
    console.log(`[vault-e2e-pg] Starting ephemeral PostgreSQL (${pgImage}) as ${containerName} on 127.0.0.1:${port}`);

    let containerStarted = false;
    try {
        execFileSync(
            'docker',
            [
                'run',
                '-d',
                '--rm',
                '--name',
                containerName,
                '-p',
                `127.0.0.1:${port}:5432`,
                '-e',
                `POSTGRES_USER=${pgUser}`,
                '-e',
                `POSTGRES_PASSWORD=${pgPass}`,
                '-e',
                `POSTGRES_DB=${pgDb}`,
                '-e',
                'POSTGRES_INITDB_ARGS=--encoding=UTF8 --locale=C.UTF-8',
                pgImage,
                '-c',
                'fsync=off',
                '-c',
                'synchronous_commit=off',
                '-c',
                'full_page_writes=off'
            ],
            { stdio: ['ignore', 'pipe', 'pipe'] }
        );
        containerStarted = true;

        const enc = await waitForPostgresReady(pgUrl, containerName);
        console.log(`[vault-e2e-pg] PostgreSQL ready (encoding=${enc})`);

        const childEnv = {
            ...process.env,
            CAMOUFOX_REMOTE_EXEC: '1',
            ACCOUNT_VAULT_TEST_PG_URL: pgUrl,
            ACCOUNT_VAULT_REQUIRE_PG: '1',
            TMPDIR: tmpDir
        };

        const result = await runNodeTestCaptured(workDir, childEnv, TEST_FILES);
        const summary = parseNodeTestSummary(`${result.stdout}\n${result.stderr}`);
        console.log('[vault-e2e-pg] Test summary:', JSON.stringify(summary));

        if (result.code !== 0) {
            throw new Error(`node --test exited with code ${result.code}`);
        }
        if (!summary.tests || summary.tests <= 0) {
            throw new Error('Expected > 0 tests executed, got 0 or unparseable summary');
        }
        if ((summary.fail ?? 0) !== 0) {
            throw new Error(`Expected 0 failed tests, got ${summary.fail}`);
        }
        if ((summary.skipped ?? 0) !== 0) {
            throw new Error(`Expected 0 skipped tests, got ${summary.skipped}`);
        }
        if ((summary.cancelled ?? 0) !== 0) {
            throw new Error(`Expected 0 cancelled tests, got ${summary.cancelled}`);
        }
        if (summary.pass !== summary.tests) {
            throw new Error(`Expected all ${summary.tests} tests to pass, got ${summary.pass}`);
        }
        console.log(`[vault-e2e-pg] PASS: ${summary.pass}/${summary.tests} tests passed, 0 skipped, 0 failed.`);
    } finally {
        if (containerStarted) {
            try {
                execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore', timeout: 15_000 });
                console.log(`[vault-e2e-pg] Cleaned up ephemeral container ${containerName}`);
            } catch {
                // ignore cleanup errors if container already removed via --rm
            }
        }
        try {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch {
            // ignore
        }
    }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
    main().catch((err) => {
        console.error(`[vault-e2e-pg] ERROR: ${err?.message || err}`);
        process.exit(1);
    });
}
