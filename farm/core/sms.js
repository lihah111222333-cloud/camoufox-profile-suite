/**
 * farm/core/sms.js
 * SMS 验证码适配器，满足 FlowRunner 契约：
 *   sms.acquire({ target, country }) -> { msisdn, orderId?, sim?, country }
 *   sms.waitCode({ lease, timeoutMs }) -> string | null
 *   sms.release(lease, { ok }) -> Promise<void>
 *
 * 支持两种仓库已有后端：
 *   1. edge：复用 fingerprint/src/transport/edge-client.mjs（netd-edge / phone-edge SIM 号码池）
 *   2. sms-verification：复用 src/providers/sms-provider.js（SMS Verification API）
 */

import { COUNTRY_MATRIX } from './env-matrix.js';
import { createEdgeClient, extractVerificationCode } from '../../fingerprint/src/transport/edge-client.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function normalizePhone(raw, country) {
    let s = String(raw || '').replace(/[^\d+]/g, '');
    if (!s) return '';
    if (s.startsWith('+')) return s;
    const prefix = COUNTRY_MATRIX[String(country || '').toUpperCase()]?.callPrefix || '';
    if (prefix && s.startsWith(prefix.slice(1))) return '+' + s;
    if (s.startsWith('0')) s = s.replace(/^0+/, '');
    return prefix ? prefix + s : '+' + s;
}

/** 接入 phone-edge / netd-edge 在线 SIM 号码池 */
export function createEdgeSmsAdapter(opts = {}) {
    const client = opts.client || createEdgeClient({
        baseUrl: opts.baseUrl || process.env.PHONE_EDGE_BASE,
        username: opts.username || process.env.EDGE_USERNAME,
        password: opts.password || process.env.EDGE_PASSWORD,
        shellKey: opts.shellKey || process.env.PHONE_SHELL_KEY
    });
    const usedSims = new Set();

    return {
        kind: 'edge',
        async acquire({ country = 'US' } = {}) {
            const cc = String(country || '').toUpperCase();
            const pickFrom = (rows) => {
                for (const r of rows) {
                    const simRaw = r.sim_phone_number || r.phone_number || r.phone || r.sim;
                    if (!simRaw || r.frozen) continue;
                    const sim = normalizePhone(simRaw, r.country_code || cc);
                    if (!sim || usedSims.has(sim)) continue;
                    if (cc && r.country_code && String(r.country_code).toUpperCase() !== cc) continue;
                    usedSims.add(sim);
                    return {
                        msisdn: sim,
                        sim,
                        country: String(r.country_code || cc).toUpperCase(),
                        deviceId: r.device_id ? String(r.device_id) : null,
                        acquiredAt: Date.now()
                    };
                }
                return null;
            };

            try {
                const payload = await client.request(`/api/v1/sms/sendable-devices?limit=100${cc ? `&country=${cc}` : ''}`);
                const rows = Array.isArray(payload?.devices) ? payload.devices
                    : Array.isArray(payload?.items) ? payload.items
                        : Array.isArray(payload) ? payload : [];
                const hit = pickFrom(rows);
                if (hit) return hit;
            } catch { /* 降级查前端设备列表 */ }

            const list = await client.request('/api/v1/frontend/devices?limit=200');
            const items = Array.isArray(list?.items) ? list.items : Array.isArray(list) ? list : [];
            return pickFrom(items);
        },

        async waitCode({ lease, timeoutMs = 180_000, intervalMs = 4000 } = {}) {
            if (!lease?.msisdn) return null;
            const deadline = Date.now() + timeoutMs;
            const sinceIso = new Date((lease.acquiredAt || Date.now()) - 5000).toISOString();
            while (Date.now() < deadline) {
                try {
                    const res = await client.smsMessages({ phone: lease.msisdn, since: sinceIso, limit: 10 });
                    const items = Array.isArray(res?.items) ? res.items : [];
                    for (const it of items) {
                        const text = String(it.message_text || it.text || it.body || it.content || '');
                        const code = extractVerificationCode(text);
                        if (code) return code;
                    }
                } catch { /* 轮询容错 */ }
                const left = deadline - Date.now();
                if (left <= 0) break;
                await sleep(Math.min(intervalMs, left));
            }
            return null;
        },

        async release(lease) {
            if (lease?.msisdn) usedSims.delete(lease.msisdn);
        }
    };
}

/** 接入仓库已有的 src/providers/sms-provider.js（SMS Verification API） */
export function createProviderSmsAdapter() {
    let mod = null;
    const load = async () => {
        // 真实路径：providers 已迁到 biz/src/，不再走仓库根软链
        if (!mod) mod = await import('../../biz/src/providers/sms-provider.js');
        return mod;
    };

    return {
        kind: 'sms-verification',
        async acquire({ target = 'google', country = 'US' } = {}) {
            const p = await load();
            const order = await p.buyNumber(country, target);
            if (!order?.phone && !order?.number) return null;
            return {
                msisdn: order.phone || order.number,
                orderId: order.orderId || order.id,
                country
            };
        },
        async waitCode({ lease, timeoutMs = 180_000 } = {}) {
            if (!lease?.orderId) return null;
            const p = await load();
            const res = await p.waitForSMS(lease.orderId, Math.ceil(timeoutMs / 1000));
            return typeof res === 'string' ? res : (res?.code || null);
        },
        async release(lease, { ok = false } = {}) {
            if (!lease?.orderId) return;
            const p = await load();
            if (ok) await p.finishOrder(lease.orderId).catch(() => {});
            else await p.cancelOrder(lease.orderId).catch(() => {});
        }
    };
}

/** 根据 CLI/环境变量选择 SMS 适配器；未配置时返回 null */
export function createSmsFromConfig(opts = {}, env = process.env) {
    const mode = String(opts.smsProvider || env.FARM_SMS_PROVIDER || '').trim().toLowerCase();
    if (mode === 'edge' || (!mode && env.EDGE_USERNAME && env.EDGE_PASSWORD)) {
        return createEdgeSmsAdapter(opts);
    }
    if (mode === 'sms-verification' || (!mode && env.SMS_VERIFY_API_KEY)) {
        return createProviderSmsAdapter();
    }
    return null;
}

export default {
    createEdgeSmsAdapter,
    createProviderSmsAdapter,
    createSmsFromConfig
};
