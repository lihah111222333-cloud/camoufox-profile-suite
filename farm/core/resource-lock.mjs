// resource-lock.mjs —— 本机文件锁与跨主机 Account Vault PostgreSQL 排他租约锁。
//
// 场景：Mac 与 tp5 上并行跑多个 batch_sms / 验证 / keepalive 任务时，必须保证：
//   - 同一条隧道、同一个实际出口 IP 不被两个运行器同时占用；
//   - 同一台 SMS 设备不会被两个运行器同时用于发码或接码，也不会同时既发又收。
//
// 支持两种后端（CAMOUFOX_LOCK_BACKEND=auto|vault|file，默认 auto）：
//   - vault：通过 Account Vault Server PostgreSQL `vault.resource_leases` 原子获取/续租/释放，
//            实现 Mac ↔ tp5 跨主机排他锁，不依赖 Redis。
//   - file ：本机原子创建（wx）租约文件，锁记录包含 pid/host/expiresAt；
//            持锁进程退出后 TTL 到期，或同机 pid 已不存在时自动回收。

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { resolveLockDir, resolveVaultClientStateDir } from './state-dir.mjs';

const HELD_FILE = new Map();
const HELD_VAULT = new Set();
const VAULT_GROUP_SYM = Symbol('vaultLockGroup');
let exitHookInstalled = false;
let vaultClientModPromise = null;

function getLockDir(opts = {}) {
  if (opts && opts.lockDir) return path.resolve(String(opts.lockDir));
  return resolveLockDir(opts?.env || process.env);
}

function ensureDir(dir) {
  try { fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); } catch { /* ignore */ }
}

function lockPath(dir, key) {
  const h = crypto.createHash('sha1').update(String(key)).digest('hex');
  return path.join(dir, h + '.lock');
}

function readLock(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
}

function pidAlive(pid) {
  if (!pid) return false;
  try { process.kill(pid, 0); return true; } catch (e) { return e && e.code === 'EPERM'; }
}

function stale(rec) {
  if (!rec) return true;
  if (!rec.expiresAt || Date.now() > Number(rec.expiresAt)) return true;
  if (rec.host === os.hostname() && rec.pid && !pidAlive(Number(rec.pid))) return true;
  return false;
}

function readVaultConfigReadOnly(stateDir) {
  if (!stateDir) return null;
  const cfgPath = path.join(path.resolve(String(stateDir)), 'vault-client.json');
  if (!fs.existsSync(cfgPath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function isValidServerUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  try {
    const u = new URL(/^https?:\/\//i.test(s) ? s : `https://${s}`);
    return Boolean(u.hostname);
  } catch {
    return false;
  }
}

export function resolveLockBackend({ backend = null, vaultClient = null, stateDir = null, env = process.env } = {}) {
  const explicit = String(backend || env?.CAMOUFOX_LOCK_BACKEND || 'auto').trim().toLowerCase();
  if (explicit === 'file') return 'file';
  if (vaultClient) return 'vault';
  if (explicit === 'vault') return 'vault';
  const vaultStateDir = stateDir ? path.resolve(String(stateDir)) : resolveVaultClientStateDir(env);
  const cfg = readVaultConfigReadOnly(vaultStateDir);
  if (cfg && String(cfg.mode || '').trim().toLowerCase() === 'server' && isValidServerUrl(cfg.serverUrl)) {
    return 'vault';
  }
  return 'file';
}

async function loadVaultClientModule() {
  if (!vaultClientModPromise) {
    vaultClientModPromise = import('../../fingerprint/src/transport/account-vault-client.mjs');
  }
  return vaultClientModPromise;
}

async function resolveVaultClient(opts = {}) {
  if (opts.vaultClient) return opts.vaultClient;
  const env = opts.env || process.env;
  const vaultStateDir = opts.stateDir ? path.resolve(String(opts.stateDir)) : resolveVaultClientStateDir(env);
  const mod = await loadVaultClientModule();
  const cfg = typeof mod.loadVaultClientConfig === 'function'
    ? mod.loadVaultClientConfig(vaultStateDir)
    : readVaultConfigReadOnly(vaultStateDir);
  const factory = mod.createAccountVaultClient || mod.createVaultClient;
  if (typeof factory !== 'function') {
    throw new Error('account-vault-client module does not export createAccountVaultClient');
  }
  const client = factory({
    stateDir: vaultStateDir,
    ...(cfg?.serverUrl ? { serverUrl: cfg.serverUrl } : {}),
  });
  return client;
}

function installExitHook() {
  if (exitHookInstalled) return;
  exitHookInstalled = true;
  process.on('beforeExit', () => {
    for (const group of [...HELD_VAULT]) {
      const leases = [...group.active.values()];
      group.active.clear();
      if (group.timer) {
        clearInterval(group.timer);
        group.timer = null;
      }
      HELD_VAULT.delete(group);
      if (leases.length > 0 && typeof group.vaultClient?.releaseResourceLeases === 'function') {
        group.vaultClient.releaseResourceLeases({ leases }).catch(() => {});
      }
    }
  });
  process.on('exit', () => {
    for (const [file, h] of HELD_FILE) {
      try {
        const cur = readLock(file);
        if (cur && cur.token === h.token) fs.unlinkSync(file);
      } catch { /* ignore */ }
    }
    for (const group of HELD_VAULT) {
      if (group.timer) {
        clearInterval(group.timer);
        group.timer = null;
      }
    }
  });
}

function makeFileHandle(file, key, token) {
  const handle = {
    key,
    path: file,
    token,
    backend: 'file',
    async release() {
      try {
        const cur = readLock(file);
        if (cur && cur.token === token) fs.unlinkSync(file);
      } catch { /* ignore */ }
      HELD_FILE.delete(file);
      return true;
    }
  };
  HELD_FILE.set(file, handle);
  return handle;
}

function isResourceLeaseConflictError(err) {
  if (!err) return false;
  const status = Number(err.status ?? err.statusCode ?? 0);
  const code = String(err.code || '').trim();
  return status === 409
    || code === 'vault_resource_lease_conflict'
    || code === 'vault_lease_conflict';
}

function stopGroupTimerIfEmpty(group) {
  if (group.active.size === 0) {
    if (group.timer) {
      clearInterval(group.timer);
      group.timer = null;
    }
    HELD_VAULT.delete(group);
  }
}

async function acquireFileResource(key, { ttlMs = 10 * 60 * 1000, waitMs = 0, meta = {}, lockDir = null, env = process.env } = {}) {
  const dir = getLockDir({ lockDir, env });
  ensureDir(dir);
  const started = Date.now();
  const file = lockPath(dir, key);
  const safeTtlMs = Math.max(1000, Number(ttlMs) || 600000);
  const safeWaitMs = Math.max(0, Number(waitMs) || 0);
  while (true) {
    const token = crypto.randomUUID();
    try {
      const fd = fs.openSync(file, 'wx', 0o600);
      try {
        const now = Date.now();
        const rec = JSON.stringify({
          key: String(key),
          token,
          pid: process.pid,
          host: os.hostname(),
          createdAt: now,
          expiresAt: now + safeTtlMs,
          meta
        });
        fs.writeFileSync(fd, rec);
      } finally {
        fs.closeSync(fd);
      }
      installExitHook();
      return makeFileHandle(file, String(key), token);
    } catch (e) {
      if (e.code !== 'EEXIST') return null;
      const cur = readLock(file);
      if (cur && stale(cur)) {
        try { fs.unlinkSync(file); } catch { /* another contender may have removed it */ }
        continue;
      }
      if (Date.now() - started >= safeWaitMs) return null;
      await new Promise((r) => setTimeout(r, 200));
    }
  }
}

async function acquireVaultResources(uniqKeys, opts = {}) {
  const vaultClient = await resolveVaultClient(opts);
  if (!vaultClient || typeof vaultClient.acquireResourceLeases !== 'function') {
    throw Object.assign(new Error('Vault client does not support acquireResourceLeases'), {
      code: 'vault_not_configured'
    });
  }

  const safeTtlMs = Math.max(1000, Number(opts.ttlMs) || 10 * 60 * 1000);
  const ttlSec = Math.min(3600, Math.max(1, Math.ceil(safeTtlMs / 1000)));
  const safeWaitMs = Math.max(0, Number(opts.waitMs) || 0);
  const started = Date.now();

  let acquiredLeases = null;
  while (true) {
    try {
      const resp = await vaultClient.acquireResourceLeases({
        keys: uniqKeys,
        ttlSec,
        holderPid: process.pid,
        holderHostname: os.hostname(),
        holderActor: opts.actor || 'resource-lock',
        meta: opts.meta || {}
      });
      const list = Array.isArray(resp?.leases)
        ? resp.leases
        : (Array.isArray(resp) ? resp : []);
      acquiredLeases = list.map((item, idx) => ({
        resourceKey: String(item?.resourceKey || item?.key || uniqKeys[idx] || ''),
        leaseToken: String(item?.leaseToken || item?.token || ''),
        fencingToken: item?.fencingToken ?? null,
        expiresAt: item?.expiresAt || null,
        holderMachineId: item?.holderMachineId || null
      }));
      break;
    } catch (err) {
      if (isResourceLeaseConflictError(err)) {
        if (Date.now() - started >= safeWaitMs) return null;
        await new Promise((r) => setTimeout(r, 200));
        continue;
      }
      throw err;
    }
  }

  const group = {
    vaultClient,
    ttlSec,
    active: new Map(),
    timer: null,
  };
  for (const lease of acquiredLeases) {
    group.active.set(lease.resourceKey, lease);
  }

  const defaultHbMs = Math.max(250, Math.min(30_000, Math.floor(safeTtlMs / 3)));
  const heartbeatMs = opts.heartbeatMs !== undefined
    ? Math.max(50, Number(opts.heartbeatMs))
    : defaultHbMs;

  if (typeof vaultClient.heartbeatResourceLeases === 'function' && group.active.size > 0) {
    group.timer = setInterval(() => {
      if (group.active.size === 0) {
        stopGroupTimerIfEmpty(group);
        return;
      }
      const snapshot = [...group.active.values()].map((l) => ({
        resourceKey: l.resourceKey,
        leaseToken: l.leaseToken,
        fencingToken: l.fencingToken
      }));
      vaultClient.heartbeatResourceLeases({
        leases: snapshot,
        ttlSec: group.ttlSec
      }).catch(() => {});
    }, heartbeatMs);
    if (typeof group.timer.unref === 'function') {
      group.timer.unref();
    }
  }

  HELD_VAULT.add(group);
  installExitHook();

  return acquiredLeases.map((lease) => {
    const handle = {
      key: lease.resourceKey,
      token: lease.leaseToken,
      leaseToken: lease.leaseToken,
      fencingToken: lease.fencingToken,
      expiresAt: lease.expiresAt,
      backend: 'vault',
      [VAULT_GROUP_SYM]: { group, lease },
      async release() {
        if (!group.active.has(lease.resourceKey)) return true;
        group.active.delete(lease.resourceKey);
        stopGroupTimerIfEmpty(group);
        if (typeof vaultClient.releaseResourceLeases === 'function') {
          try {
            await vaultClient.releaseResourceLeases({
              leases: [{
                resourceKey: lease.resourceKey,
                leaseToken: lease.leaseToken,
                fencingToken: lease.fencingToken
              }]
            });
          } catch { /* best-effort release */ }
        }
        return true;
      }
    };
    return handle;
  });
}

/** 获取一个资源锁。waitMs=0 时立刻返回 null，适合多个候选之间切换。 */
export async function acquireResource(key, opts = {}) {
  const cleanKey = String(key || '').trim();
  if (!cleanKey) return null;
  const backend = resolveLockBackend(opts);
  if (backend === 'vault') {
    const handles = await acquireVaultResources([cleanKey], opts);
    return handles && handles.length > 0 ? handles[0] : null;
  }
  return acquireFileResource(cleanKey, opts);
}

/** 按固定顺序一次性获取多个资源锁，失败时释放已拿到的锁，避免部分占用。 */
export async function acquireResources(keys, opts = {}) {
  const uniq = [...new Set((keys || []).map((k) => String(k)).filter(Boolean))].sort();
  if (uniq.length === 0) return [];
  const backend = resolveLockBackend(opts);
  if (backend === 'vault') {
    return acquireVaultResources(uniq, opts);
  }
  const out = [];
  for (const key of uniq) {
    const h = await acquireFileResource(key, opts);
    if (!h) {
      for (const x of out) { try { await x.release(); } catch { /* ignore */ } }
      return null;
    }
    out.push(h);
  }
  return out;
}

export async function releaseResources(handles) {
  const list = Array.isArray(handles) ? handles : [];
  if (list.length === 0) return;

  const vaultBatches = new Map();
  const others = [];

  for (const h of list) {
    const meta = h && h[VAULT_GROUP_SYM];
    if (meta && meta.group && meta.lease) {
      const { group, lease } = meta;
      if (!group.active.has(lease.resourceKey)) continue;
      group.active.delete(lease.resourceKey);
      stopGroupTimerIfEmpty(group);
      if (!vaultBatches.has(group.vaultClient)) {
        vaultBatches.set(group.vaultClient, []);
      }
      vaultBatches.get(group.vaultClient).push({
        resourceKey: lease.resourceKey,
        leaseToken: lease.leaseToken,
        fencingToken: lease.fencingToken
      });
    } else if (h && typeof h.release === 'function') {
      others.push(h);
    }
  }

  for (const [client, leases] of vaultBatches.entries()) {
    if (leases.length > 0 && typeof client?.releaseResourceLeases === 'function') {
      try {
        await client.releaseResourceLeases({ leases });
      } catch { /* best-effort release */ }
    }
  }

  for (const h of others) {
    try { await h.release(); } catch { /* ignore */ }
  }
}

export const lockKeys = {
  tunnel: (sn) => 'tunnel:' + String(sn),
  exitIp: (ip) => 'exit-ip:' + String(ip),
  smsDevice: (deviceId) => 'sms-device:' + String(deviceId),
};
