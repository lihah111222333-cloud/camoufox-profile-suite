// SPDX-License-Identifier: AGPL-3.0-or-later
//
// netd-sms.mjs —— 把 netd-edge（phone-edge / deb CLI 同一套 HTTP 接口）接进 farm 的 sms 步骤。
//
// farm 的 flow 契约（farm/core/flow.js handleSms）：
//   const lease = await sms.acquire({ target, country })   // 必须返回 { msisdn }
//   const code  = await sms.waitCode({ lease, timeoutMs })
//   await sms.release(lease)                               // 可选
//
// 号码来源沿用 netd-batch-gmail 已验证的口径：
//   1) /api/v1/sms/sendable-devices  带 SIM、在线、可收发
//   2) /api/v1/frontend/devices      兜底：同国家带 SIM 号的设备
// 收码走 /api/v1/sms/messages?phone=... 轮询 + extractVerificationCode。

import { createEdgeClient, extractVerificationCode } from '../../../fingerprint/src/transport/edge-client.mjs';

const COUNTRY_DIAL = {
    US: '+1', GB: '+44', VN: '+84', ID: '+62', PH: '+63', TH: '+66',
    KH: '+855', MY: '+60', SG: '+65', IN: '+91', AR: '+54', BR: '+55',
    JP: '+81', KR: '+82'
};

function normalizePhone(raw, country) {
    const s = String(raw || '').trim();
    if (!s) return '';
    if (s.startsWith('+')) return s.replace(/[^\d+]/g, '');
    const digits = s.replace(/\D/g, '');
    if (!digits) return '';
    if (digits.startsWith('00')) return '+' + digits.slice(2);
    if (digits.length <= 11) {
        const dial = COUNTRY_DIAL[String(country || '').toUpperCase()] || '';
        if (dial && !digits.startsWith(dial.slice(1))) return dial + digits.replace(/^0+/, '');
    }
    return '+' + digits;
}

/**
 * @param {object} [opts]
 * @param {object} [opts.client]   已登录的 edge client（不传则按环境变量新建）
 * @param {number} [opts.leaseTtlMs] 同一号码的复用窗口（默认 10 分钟）
 */
export function createNetdSmsAdapter(opts = {}) {
    const client = opts.client || createEdgeClient({
        baseUrl: process.env.PHONE_EDGE_BASE || undefined,
        username: process.env.EDGE_USERNAME || '',
        password: process.env.EDGE_PASSWORD || '',
        shellKey: process.env.PHONE_SHELL_KEY || ''
    });
    const leaseTtlMs = Number(opts.leaseTtlMs || 10 * 60 * 1000);
    const used = new Map(); // msisdn -> { deviceNumber, at }

    async function listSendable(country) {
        const cc = String(country || '').toUpperCase();
        const payload = await client.request(
            `/api/v1/sms/sendable-devices?channel=sms&limit=100${cc ? `&country=${encodeURIComponent(cc)}` : ''}`
        );
        const rows = Array.isArray(payload?.devices) ? payload.devices
            : Array.isArray(payload?.items) ? payload.items
                : Array.isArray(payload) ? payload : [];
        return rows.filter((r) => !r.frozen);
    }

    async function listDevicesFallback(country) {
        const list = await client.request('/api/v1/frontend/devices?limit=200');
        const items = Array.isArray(list?.items) ? list.items : Array.isArray(list) ? list : [];
        return items.filter((it) => !it.frozen);
    }

    function toLease(row, country) {
        const raw = row.sim_phone_number || row.phone_number || row.phone || row.sim;
        const msisdn = normalizePhone(raw, row.country_code || country);
        return {
            msisdn,
            deviceNumber: row.device_number || row.device_id || row.sn || null,
            deviceId: row.device_id ? String(row.device_id) : null,
            country: String(row.country_code || country || '').toUpperCase(),
            provider: 'netd-edge',
            acquiredAt: Date.now()
        };
    }

    return {
        name: 'netd-edge',

        async acquire({ country } = {}) {
            const cc = String(country || '').toUpperCase();
            const now = Date.now();
            const candidates = [];
            try {
                candidates.push(...(await listSendable(cc)));
            } catch (err) {
                // 号码服务抖动时退到设备列表，口径与 netd-batch-gmail 一致
                candidates.push(...(await listDevicesFallback(cc)));
            }
            for (const row of candidates) {
                const lease = toLease(row, cc);
                if (!lease.msisdn) continue;
                if (cc && lease.country && lease.country !== cc) continue;
                const prev = used.get(lease.msisdn);
                if (prev && now - prev.at < leaseTtlMs) continue; // 窗口内不重复用同一个号
                used.set(lease.msisdn, { at: now, deviceNumber: lease.deviceNumber });
                return lease;
            }
            const e = new Error(`号码池没有可用的 ${cc || 'ANY'} 号码`);
            e.code = 'SMS_UNAVAILABLE';
            throw e;
        },

        async waitCode({ lease, timeoutMs = 180000, intervalMs = 4000 } = {}) {
            const phone = lease?.msisdn;
            if (!phone) return null;
            const deadline = Date.now() + timeoutMs;
            let lastSeen = '';
            while (Date.now() < deadline) {
                try {
                    const res = await client.smsMessages({ phone, limit: 10 });
                    const items = Array.isArray(res?.items) ? res.items : [];
                    const fresh = items
                        .map((m) => ({ at: m.created_at || m.received_at || '', text: m.content || m.text || m.body || m.message || '' }))
                        .sort((a, b) => String(b.at).localeCompare(String(a.at)));
                    for (const m of fresh) {
                        if (!m.text || m.text === lastSeen) continue;
                        lastSeen = m.text;
                        const code = extractVerificationCode(m.text);
                        if (code) return code;
                    }
                } catch { /* 轮询期抖动继续等 */ }
                await new Promise((r) => setTimeout(r, intervalMs));
            }
            return null;
        },

        async release(lease) {
            // 号码按设备占用，不主动回收；保留记录用于窗口内去重
            if (lease?.msisdn) used.set(lease.msisdn, { at: Date.now(), deviceNumber: lease.deviceNumber || null });
        }
    };
}

export default createNetdSmsAdapter;
