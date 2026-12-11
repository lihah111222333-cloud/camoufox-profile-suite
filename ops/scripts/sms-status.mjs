// sms-status.mjs —— 按上游说明正确查询短信任务状态与来件
// 关键：路径 /api/v1/sms/*；任务列表字段是 tasks（不是 items）；按 device_sn 过滤最准。
import { spawn } from 'node:child_process';
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const curl = (a) => new Promise((res) => { const p = spawn('curl', a); let s=''; p.stdout.on('data',d=>s+=d); p.on('exit',()=>res(s)); p.on('error',()=>res('')); });

export async function tasksByDevice(sn, { limit = 20, status = '' } = {}) {
  const q = EDGE + '/api/v1/sms/tasks?device_sn=' + encodeURIComponent(sn) + '&limit=' + limit + (status ? '&status=' + status : '');
  const raw = await curl(['-s', '--max-time', '20', q]);
  try { const j = JSON.parse(raw); return j.tasks || []; } catch { return []; }
}

export async function waitTask(sn, taskId, { timeoutMs = 25000, gapMs = 3000 } = {}) {
  const t0 = Date.now();
  let last = null;
  while (Date.now() - t0 < timeoutMs) {
    const list = await tasksByDevice(sn, { limit: 20 });
    const t = list.find((x) => x.task_id === taskId) || list[0];
    if (t) {
      last = t;
      if (['failed', 'cancelled'].includes(t.status)) return { status: t.status, task: t };
      if (['sent', 'delivered'].includes(t.status)) return { status: t.status, task: t };
    }
    await new Promise((r) => setTimeout(r, gapMs));
  }
  return { status: (last && last.status) || 'timeout', task: last };
}

export async function receivedMessages(deviceIdOrPhone, { limit = 5 } = {}) {
  const q = EDGE + '/api/v1/sms/messages?device_id=' + encodeURIComponent(deviceIdOrPhone) + '&message_type=received&limit=' + limit;
  const raw = await curl(['-s', '--max-time', '20', q]);
  try { const j = JSON.parse(raw); return j.messages || []; } catch { return []; }
}

export async function allocateNumber(country = 'VN', ttlSeconds = 600) {
  const raw = await curl(['-s', '--max-time', '25', '-X', 'POST', EDGE + '/api/v1/sms/pool/allocate', '-H', 'content-type: application/json', '-d', JSON.stringify({ country, ttl_seconds: ttlSeconds })]);
  try { return JSON.parse(raw); } catch { return null; }
}

export async function releaseNumber(lease) {
  if (!lease) return null;
  const raw = await curl(['-s', '--max-time', '20', '-X', 'POST', EDGE + '/api/v1/sms/pool/release', '-H', 'content-type: application/json', '-d', JSON.stringify({ lease_id: lease.lease_id, device_id: lease.device_id, phone: lease.phone, country: lease.country, reason: 'completed' })]);
  try { return JSON.parse(raw); } catch { return null; }
}

export async function poolCountries() {
  const raw = await curl(['-s', '--max-time', '20', EDGE + '/api/v1/sms/pool/countries']);
  try { return (JSON.parse(raw).countries) || []; } catch { return []; }
}
