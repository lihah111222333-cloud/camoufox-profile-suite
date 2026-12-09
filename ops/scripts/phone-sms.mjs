#!/usr/bin/env node
// phone-sms.mjs —— 通过 phone-api 发一条国际短信（单条任务口径，按 phone-edge 1.2 使用说明实现）。
//
// 关键口径（来自 dist/netd-edge/out/phone-edge_1.2_使用说明.md 第 4、5 节）：
//   POST /api/v1/sms/tasks 必填：sys_device_uid（设备序列号，或 device_id）+ to_number + message_text
//   service_center 必须显式写 "SMS"，否则默认走 iMessage（短信就发不出去）
//   结果查询：GET /api/v1/sms/tasks?device_id=…  status: pending → sent → delivered/failed
//   候选设备：GET /api/v1/sms/sendable-devices?countries=VN,JP —— 卡的国家决定能发到哪
//   （越南卡发不了欧洲/非洲，发 +32 之前必须先确认设备卡能不能覆盖）
//
// 用法：
//   node ops/scripts/phone-sms.mjs devices --countries VN,JP
//   node ops/scripts/phone-sms.mjs send --device <sys_device_uid> --to +32460252223 --text 'Send this message without editing. (XXXX)'
//   node ops/scripts/phone-sms.mjs status --device <sys_device_uid>
//
// 连接：默认 http://127.0.0.1:18081（phone-edge 1.2 的零鉴权边车）；
//   没有边车时用 PHONE_EDGE_BASE=http://127.0.0.1:18080 + PHONE_EDGE_TOKEN=<bearer>。

const BASE = String(process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18081').replace(/\/+$/, '');
const TOKEN = process.env.PHONE_EDGE_TOKEN || '';

const argv = process.argv.slice(2);
const cmd = argv[0] || 'devices';
const arg = (name, def) => { const i = argv.indexOf('--' + name); return i === -1 ? def : argv[i + 1]; };

async function api(pathname, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (TOKEN) headers.Authorization = 'Bearer ' + TOKEN;
    let res;
    try {
        res = await fetch(BASE + pathname, { ...options, headers });
    } catch (err) {
        // 连不上远比 4xx 常见：本机没有 phone-edge 边车（18081），或 18080 没起
        return {
            status: 0,
            json: null,
            text: '连接 ' + BASE + ' 失败：' + String(err?.cause?.message || err?.message || err).slice(0, 120)
                + '\n  需要：本机 phone-edge 服务（18081 零鉴权 / 18080+token），或先建 SSH 转发'
        };
    }
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch { /* 1.2 的错误体是纯文本 */ }
    return { status: res.status, json, text: text.slice(0, 400) };
}

function fail(msg, extra) { console.error('✗ ' + msg + (extra ? '\n  ' + extra : '')); process.exit(1); }

if (cmd === 'devices') {
    const countries = arg('countries', 'VN');
    const r = await api('/api/v1/sms/sendable-devices?countries=' + encodeURIComponent(countries));
    if (r.status !== 200) fail('查询可发设备失败 ' + r.status, r.text);
    const list = r.json?.devices || r.json?.items || [];
    console.log('可发设备 ' + list.length + ' 台（国家过滤: ' + countries + '）');
    for (const d of list.slice(0, 20)) {
        console.log('  ' + [d.sys_device_uid || d.serial || d.udid, d.country_code || d.country, d.carrier || '', d.phone_number || ''].filter(Boolean).join('  '));
    }
    if (!list.length) console.log('  （没有可发设备：卡不在线 / 国家不匹配 / 被 iMessage 保护排除）');
} else if (cmd === 'send') {
    const device = arg('device') || process.env.PHONE_SYS_DEVICE_UID;
    const to = arg('to');
    const text = arg('text');
    if (!device) fail('缺少 --device（sys_device_uid，设备序列号）');
    if (!to) fail('缺少 --to（目标号码，E.164，如 +32460252223）');
    if (!text) fail('缺少 --text（短信内容）');
    // service_center 必须显式写 SMS，否则默认 iMessage（1.2 说明第 5 节）
    const body = { sys_device_uid: device, to_number: to, message_text: text, service_center: 'SMS' };
    const r = await api('/api/v1/sms/tasks', { method: 'POST', body: JSON.stringify(body) });
    if (r.status !== 200 && r.status !== 201) fail('下发失败 ' + r.status, r.text);
    const id = r.json?.task_id || r.json?.id || '';
    console.log('✓ 已下发  task=' + id + '  status=' + (r.json?.status || '?'));
    if (id) console.log('  查询：node ops/scripts/phone-sms.mjs status --device ' + device);
} else if (cmd === 'status') {
    const device = arg('device') || process.env.PHONE_SYS_DEVICE_UID;
    if (!device) fail('缺少 --device');
    const r = await api('/api/v1/sms/tasks?device_id=' + encodeURIComponent(device) + '&limit=10');
    if (r.status !== 200) fail('查询失败 ' + r.status, r.text);
    const list = r.json?.tasks || r.json?.items || [];
    for (const t of list.slice(0, 10)) {
        console.log('  ' + [t.task_id || t.id, t.status, t.to_number || t.to, t.result_message || ''].filter(Boolean).join('  '));
    }
    if (!list.length) console.log('  （没有任务）');
} else {
    fail('未知命令: ' + cmd + '（可用: devices | send | status）');
}