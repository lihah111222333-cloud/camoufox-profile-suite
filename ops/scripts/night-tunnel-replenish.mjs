#!/usr/bin/env node
// Keep a reserve of online VN tunnels for the overnight 5-slot loop.
import fs from "node:fs";
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const END = Date.parse(process.env.NIGHT_END_AT || '2026-12-17T07:30:00+08:00');
const MIN = Number(process.env.TUNNEL_RESERVE_MIN || 60);
const ADD = Number(process.env.TUNNEL_ADD || 5);
const log = (...a) => console.log(new Date().toISOString(), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function j(url, opt) { const r = await fetch(url, opt); return r.json(); }
async function main() {
  while (Date.now() < END) {
    try {
      const list = await j(EDGE + '/api/v1/frontend/tunnels?limit=400');
      const items = (list.items || []).filter((x) => x.status === 'running' && x.device_online && x.scanner_entry);
      if (items.length < MIN) {
        const cand = await j(EDGE + '/api/v1/frontend/tunnels/device-candidates?limit=80&online=1&exclude_has_tunnel=1');
        const sns = (cand.items || []).filter((x) => x.online && String(x.country_code || '').toUpperCase() === 'VN').slice(0, ADD).map((x) => x.sn);
        if (sns.length) {
          const out = await j(EDGE + '/api/v1/frontend/tunnels/batch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sns }) });
          log('tunnel reserve low=' + items.length + ' created=' + (out.created || 0) + ' sns=' + sns.join(','));
        } else log('tunnel reserve low=' + items.length + ' no VN candidates');
      }
    } catch (e) { log('tunnel replenish error ' + String(e && e.message || e).slice(0, 160)); }
    await sleep(120000);
  }
}
main().catch((e) => { console.error(e); process.exit(1); });
