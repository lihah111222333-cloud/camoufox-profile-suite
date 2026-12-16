// 建号追踪上报模块（可选，默认关闭）。
//
// 指纹浏览器运行器与 iOS/phone-api 后台不互通：只有运行器同时知道账号、出口隧道/实际出口 IP、
// 扫码设备、短信任务/设备。本模块把这些事件经 phone-edge 上报到 phone-api 的
// /api/v1/frontend/signup-runs*（迁移 096）。
//
// 设计原则：
//   - 默认 no-op：只有 SIGNUP_TRACKING=1 才发网络请求、才不会影响现有批量脚本。
//   - 所有上报错误都只记日志，不抛出，不改脚本主流程。
//   - 事件按顺序串行发送；失败保留在内存队列，flush() 在收尾时尽力发送，最多等 timeoutMs。
//   - 关闭时不创建 HTTP 请求、不写任何文件。
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

function noopTracker() {
  return {
    enabled: false,
    runId: '',
    start() { return ''; },
    stage() {},
    sms() {},
    event() {},
    quota() {},
    finish() {},
    async flush() {},
  };
}

function defaultEdgeBase() {
  return String(process.env.PHONE_EDGE_BASE || '').trim();
}

function validTrackerIP(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  // 仅做形态保护；最终校验由 phone-api 的 net.ParseIP 完成。
  return /^[0-9a-fA-F:.]{2,45}$/.test(s) ? s : '';
}

/**
 * 经指定 SOCKS 代理探测实际出口 IP。仅在追踪开启时调用。
 * 不打印 entry（含 tunnel 口令），也不把口令写入日志。
 */
export async function probeSocksExitIp(entry, timeoutMs = 8000) {
  const proxy = String(entry || '').trim();
  if (!proxy) return '';
  return new Promise((resolve) => {
    let done = false;
    let out = '';
    let err = '';
    const child = spawn('curl', ['-sS', '--max-time', String(Math.max(2, Math.ceil(timeoutMs / 1000))), '-x', proxy, 'https://api.ipify.org'], { stdio: ['ignore', 'pipe', 'pipe'] });
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      resolve('');
    }, timeoutMs + 1500);
    child.stdout.on('data', (b) => { out += String(b); });
    child.stderr.on('data', (b) => { err += String(b); });
    child.on('error', () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve('');
    });
    child.on('close', () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      const ip = validTrackerIP(out);
      if (!ip) console.error('[signup-track] 出口探测失败');
      resolve(ip);
    });
  });
}

export function createSignupTracker(opts = {}) {
  const enabled = process.env.SIGNUP_TRACKING === '1';
  const edgeBase = String(opts.edgeBase || defaultEdgeBase() || '').trim().replace(/\/+$/, '');
  if (!enabled || !edgeBase) return noopTracker();

  const log = typeof opts.log === 'function' ? opts.log : () => {};
  const runId = crypto.randomUUID();
  const initialFlowType = String(opts.flowType || process.env.SIGNUP_FLOW_TYPE || 'qr_outbound_sms').slice(0, 32);
  const spoolPath = String(process.env.SIGNUP_EVENT_SPOOL || '').trim() || fileURLToPath(new URL('../state/verification-events.jsonl', import.meta.url));

  function localEvent(kind, body) {
    try {
      fs.mkdirSync(path.dirname(spoolPath), { recursive: true, mode: 0o700 });
      fs.appendFileSync(spoolPath, JSON.stringify({ ts: new Date().toISOString(), kind, run_id: runId, ...body }) + '\n', { mode: 0o600 });
    } catch { /* 本地审计写失败不改变主流程 */ }
  }
  const queue = [];
  let draining = false;
  let lastWarnAt = 0;
  let lastWarn = '';
  let lastKickTimer = null;

  function warn(msg) {
    const now = Date.now();
    if (msg === lastWarn && now - lastWarnAt < 30000) return;
    lastWarn = msg;
    lastWarnAt = now;
    try { log('[signup-track] ' + msg.slice(0, 240)); } catch { /* ignore */ }
  }

  function runnerID() {
    return String(process.env.SIGNUP_RUNNER_ID || opts.runnerId || os.hostname() || '').slice(0, 64);
  }

  async function send(method, path, body) {
    if (typeof fetch !== 'function') return { ok: false, retry: false, reason: 'fetch_unavailable' };
    let resp;
    try {
      resp = await fetch(edgeBase + path, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(2500),
      });
    } catch (e) {
      return { ok: false, retry: true, reason: 'network:' + String((e && e.message) || e).slice(0, 100) };
    }
    let text = '';
    try { text = await resp.text(); } catch { /* ignore */ }
    if (resp.ok) return { ok: true };
    const detail = text.replace(/\s+/g, ' ').slice(0, 160);
    return { ok: false, retry: resp.status >= 500 || resp.status === 429, status: resp.status, reason: detail };
  }

  function kick() {
    if (draining) return;
    draining = true;
    (async () => {
      while (queue.length) {
        const ev = queue[0];
        const r = await send(ev.method, ev.path, ev.body);
        if (r.ok) {
          queue.shift();
          continue;
        }
        warn('上报失败(' + (r.status || 'net') + '): ' + ev.method + ' ' + ev.path + ' ' + (r.reason || ''));
        if (r.retry) break;
        // 4xx（例如接口尚未部署的 404、记录状态冲突）不重试，避免队列永久堵塞。
        queue.shift();
      }
    })().catch((e) => warn('上报循环异常: ' + String((e && e.message) || e))).finally(() => {
      draining = false;
      if (queue.length && !lastKickTimer) {
        lastKickTimer = setTimeout(() => { lastKickTimer = null; kick(); }, 5000);
        if (lastKickTimer && typeof lastKickTimer.unref === 'function') lastKickTimer.unref();
      }
    });
  }

  function enqueue(method, path, body) {
    queue.push({ method, path, body });
    kick();
  }

  function start(meta = {}) {
    const body = {
      run_id: runId,
      runner_id: runnerID(),
      batch_id: String(meta.batchId || process.env.SIGNUP_BATCH_ID || '').slice(0, 128) || undefined,
      provider: 'gmail',
      flow_type: String(meta.flowType || process.env.SIGNUP_FLOW_TYPE || initialFlowType).slice(0, 32),
      account_email: meta.email || undefined,
      profile_id: meta.profileId || undefined,
      exit_tunnel_sn: meta.exitSn || undefined,
      exit_ip: meta.exitIp || undefined,
      exit_host: meta.exitHost || undefined,
      exit_port: meta.exitPort || undefined,
      exit_ip_source: meta.exitIpSource || (meta.exitIp ? 'runtime_probe' : undefined),
      scan_device_sn: meta.scanSn || undefined,
      scan_client_id: meta.scanClientId || undefined,
    };
    enqueue('POST', '/api/v1/frontend/signup-runs', body);
    return runId;
  }

  function stage(stageName, extra = {}) {
    if (!stageName) return;
    enqueue('POST', '/api/v1/frontend/signup-runs/' + encodeURIComponent(runId) + '/stage', Object.assign({ stage: String(stageName) }, extra || {}));
  }

  function sms(meta = {}) {
    if (!meta || !meta.direction) return;
    const body = {
      direction: meta.direction,
      device_id: meta.deviceId || undefined,
      sms_task_id: meta.taskId || undefined,
      sms_message_id: meta.messageId || undefined,
      phone_number: meta.phoneNumber || undefined,
      task_status: meta.taskStatus || undefined,
      match_method: meta.matchMethod || undefined,
      event_time: meta.eventTime || undefined,
    };
    localEvent('sms', body);
    enqueue('POST', '/api/v1/frontend/signup-runs/' + encodeURIComponent(runId) + '/sms', body);
  }

  function event(meta = {}) {
    const eventType = String(meta.eventType || meta.event_type || '').trim().slice(0, 32);
    if (!eventType) return '';
    const eventId = String(meta.eventId || meta.event_id || crypto.randomUUID()).slice(0, 64);
    const body = {
      event_id: eventId,
      event_type: eventType,
      flow_type: String(meta.flowType || meta.flow_type || initialFlowType).slice(0, 32),
      device_id: meta.deviceId !== undefined ? meta.deviceId : undefined,
      sender_device_id: meta.senderDeviceId !== undefined ? meta.senderDeviceId : undefined,
      sms_task_id: meta.taskId || meta.smsTaskId || undefined,
      sms_message_id: meta.messageId || meta.smsMessageId || undefined,
      target_number: meta.targetNumber || meta.target || undefined,
      scope: meta.scope || undefined,
      reason: meta.reason || undefined,
      exit_ip: meta.exitIp || undefined,
      scan_device_sn: meta.scanSn || meta.scanDeviceSn || undefined,
      evidence_excerpt: meta.evidenceExcerpt || meta.evidence || undefined,
      occurred_at: meta.occurredAt || meta.eventTime || new Date().toISOString(),
    };
    localEvent('event', body);
    enqueue('POST', '/api/v1/frontend/signup-runs/' + encodeURIComponent(runId) + '/events', body);
    return eventId;
  }

  function quota(meta = {}) {
    return event({ ...meta, eventType: 'quota', reason: meta.reason || 'device_quota' });
  }

  function finish(status, details = {}) {
    const st = status === 'succeeded' || status === 'aborted' ? status : 'failed';
    const body = {};
    if (details.errorCode) body.error_code = String(details.errorCode).slice(0, 64);
    if (details.errorMessage) body.error_message = String(details.errorMessage).slice(0, 512);
    if (typeof details.quotaCounted === 'boolean') body.quota_counted = details.quotaCounted;
    enqueue('POST', '/api/v1/frontend/signup-runs/' + encodeURIComponent(runId) + '/finish', Object.assign({ status: st }, body));
  }

  async function flush(timeoutMs = 2500) {
    const deadline = Date.now() + Math.max(0, Number(timeoutMs) || 0);
    while (queue.length && Date.now() < deadline) {
      if (!draining) kick();
      await new Promise((r) => setTimeout(r, 80));
    }
  }

  return { enabled: true, runId, start, stage, sms, event, quota, finish, flush };
}
