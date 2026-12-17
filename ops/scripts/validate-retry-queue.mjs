#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const ROOT = process.cwd();
const OUT = process.env.OUT_DIR || '/tmp/validate-retry';
const CONCURRENCY = Math.max(1, Number(process.env.THREADS || 3) || 3);
const MAP = JSON.parse(process.env.EMAIL_DEVICE_MAP || '{}');
const TOKENS = path.join(ROOT, 'farm/state/antigravity-tokens.jsonl');
fs.mkdirSync(OUT, { recursive: true });
function token(email) { let last=null; for (const l of fs.readFileSync(TOKENS,'utf8').split('\n')) { if(!l) continue; try { const r=JSON.parse(l); if(String(r.email||'').toLowerCase()===email.toLowerCase()) last=r; } catch {} } return last; }
function ready(email){ const t=token(email); return Boolean(t && t.eligibility==='ready'); }
function run(email, device, logFile) {
  return new Promise((resolve) => {
    const out=fs.openSync(logFile,'a');
    fs.writeSync(out, '\n=== '+new Date().toISOString()+' '+email+' device='+device+' ===\n');
    const p=spawn(process.execPath, ['ops/scripts/antigravity-validate-qr.mjs'], {cwd:ROOT, env:{...process.env, V_EMAIL:email, ...(device ? {AG_PREFERRED_SIM:device}:{})}, stdio:['ignore',out,out]});
    p.on('close',(code)=> { try{fs.closeSync(out)}catch{} resolve(code ?? -1); });
    p.on('error',()=>{ try{fs.closeSync(out)}catch{} resolve(-1); });
  });
}
const entries=Object.entries(MAP);
const results=new Map();
const save=()=>fs.writeFileSync(path.join(OUT,'summary.json'),JSON.stringify({at:new Date().toISOString(),counts:entries.reduce((a,[e])=>{const s=results.get(e)?.state||'pending';a[s]=(a[s]||0)+1;return a},{}),items:entries.map(([email])=>results.get(email)||{email,state:'pending'})},null,2));
let cursor=0;
async function worker(){
  while(true){ const i=cursor; if(i>=entries.length) return; cursor++; const [email,device]=entries[i];
    if(ready(email)){results.set(email,{email,state:'ready',note:'already'});save();continue;}
    results.set(email,{email,state:'running',device,at:new Date().toISOString()});save();
    console.log('start',email,device);
    const code=await run(email,device,path.join(OUT,email.replace(/[^a-z0-9]+/gi,'_')+'.log'));
    if(ready(email)){results.set(email,{email,state:'ready',device,code,at:new Date().toISOString()});console.log('ready',email,device);}
    else{let txt='';try{txt=fs.readFileSync(path.join(OUT,email.replace(/[^a-z0-9]+/gi,'_')+'.log'),'utf8')}catch{};const reason=/设备配额/.test(txt)?'device-quota':/smc_unreachable|fail_sms_not_sent|no_db_row/.test(txt)?'sms-failed':/页面等待超时/.test(txt)?'page-timeout':/账号出口不可用|不是预期的验证选择页/.test(txt)?'exit-unavailable':'failed';results.set(email,{email,state:'failed',device,code,reason,at:new Date().toISOString()});console.log('failed',email,device,reason);}
    save();
  }
}
await Promise.all(Array.from({length:CONCURRENCY},()=>worker())); save(); console.log('DONE');
