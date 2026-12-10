// mexc 全自动注册：横幅→邮箱→Continue→reCAPTCHA(自动解)→取码→填码→提交
import fs from 'node:fs';
import { createAndStartProfile } from '../../fingerprint/src/camoufox/profile.js';
import { createMailboxPool } from '../core/adapters/mailbox-pool.mjs';
import { createWorkerMailboxReader } from '../core/adapters/mailbox-reader.mjs';
import { createDeepseekVision } from '../core/adapters/deepseek-vision.mjs';
import { resolveDefaultHeadless } from '../core/env-matrix.js';
const T0 = Date.now(); const el = () => ((Date.now()-T0)/1000).toFixed(0)+'s';
const vision = createDeepseekVision({});
const reader = createWorkerMailboxReader({ baseUrl: process.env.MAILBOX_WORKER_URL, secret: process.env.MAILBOX_INGEST_SECRET });
const pool = createMailboxPool({ dbPath: '/tmp/mx-auto2.sqlite', reader, readMailbox: (o) => reader.readMailbox(o) });
const mxProxy = process.env.MX_PROXY ? String(process.env.MX_PROXY).replace(/^socks5h:\/\//i, 'socks5://') : null;
const m = await createAndStartProfile('mx-auto2-' + Date.now(), mxProxy, {
  os: process.env.FARM_OS || 'windows',
  headless: resolveDefaultHeadless(undefined),
  geoip: false,
  locale: ['en-US', 'en'],
  timezoneId: 'America/New_York',
  humanize: true,
  firefox_user_prefs: {
    'network.proxy.socks_remote_dns': true,
    'network.proxy.failover_direct': false,
    'network.trr.mode': 5,
  },
  window: [1440, 900],
});
const p = await m.getPage();
const posts = [];
p.on('response', async (r) => { try { const u=String(r.url()); if (/mexc\.com\/(ucenter|api)/.test(u) && r.request().method()!=='GET') { let b=''; try{b=(await r.text()).slice(0,400);}catch{} const k=u.split('/').pop().split('?')[0]; if (!/collect|all_biz_config|validation/.test(k)) posts.push(k+' -> '+b.replace(/\s+/g,' ')); } } catch {} });
const email = 'mx' + Date.now().toString().slice(-6) + '@mcbql3.cc';
let stage = 'init';
try {
  await p.goto('https://www.mexc.com/register', { waitUntil:'domcontentloaded', timeout:60000 });
  await p.waitForLoadState('networkidle', { timeout:25000 }).catch(()=>{});
  let last=-1, st=0; for (let i=0;i<20;i+=1){ await p.waitForTimeout(800); const n=await p.evaluate(()=>(document.body?.innerText||'').length).catch(()=>-1); if(n>0&&n===last){st++;if(st>=3)break;}else st=0; last=n; }
  const cl = p.locator('button.ant-modal-close[aria-label="Close"]').first();
  if (await cl.count()) { await cl.click({ timeout: 5000 }).catch(()=>{}); await p.waitForTimeout(1800); }
  const since = Date.now() - 5000;
  const box = p.locator('input#mx_sign_account_mixed_input').first();
  // humanize 下 click 会被 span 遮挡拦（"intercepts pointer events"）。
  // 直接用 fill（fill 内部有 clickToFocus 逻辑，会自己找可点位置），失败再退回 force click。
  await box.fill(email, { timeout: 15000 }).catch(async () => {
    await box.click({ timeout: 8000, force: true }).catch(()=>{});
    await box.type(email, { delay: 60 }).catch(()=>{});
  });
  await p.locator('button').filter({ hasText: /^\s*Continue\s*$/ }).first().click({ timeout: 8000 });
  console.log('[' + el() + '] EMAIL=' + email + ' 已点 Continue');
  stage = 'captcha';
  // ---- reCAPTCHA 自动解 ----
  let solved = false;
  for (let round = 0; round < 5 && !solved; round += 1) {
    // 三路同时等：anchor frame / 验证码框 / judge 回执。
    // 不能只等 anchor —— reCAPTCHA 是间歇性的，风险评分低时可能不弹直接过，
    // 只等 anchor 会 15s 后误判成失败（实测踩过一次）。
    let af = null, hasCells = 0;
    for (let i = 0; i < 40; i += 1) {
      await p.waitForTimeout(1000);
      af = p.frames().find(f => /recaptcha\/(enterprise\/)?anchor/.test(f.url()));
      hasCells = await p.evaluate(() => [...document.querySelectorAll('input')].filter(e=>e.getBoundingClientRect().width>2 && e.maxLength===1).length).catch(()=>0);
      if (hasCells >= 6) { solved = true; console.log('[' + el() + '] 已出现验证码框（无挑战或已过）'); break; }
      if (posts.some(x => /judge/.test(x))) { solved = true; console.log('[' + el() + '] judge 回执出现'); break; }
      if (af) break;
    }
    if (solved) break;
    if (!af) { console.log('[' + el() + '] 40s 内既无 anchor 也无验证码框'); break; }
    // 点 anchor（若尚未勾选）
    const checked = await af.locator('.recaptcha-checkbox-checked').count().catch(()=>0);
    if (!checked) {
      let ab = null;
      for (let i = 0; i < 10; i += 1) { const loc = af.locator('#recaptcha-anchor, [role=checkbox]').first(); if (await loc.count().catch(()=>0)>0) { ab = await loc.boundingBox().catch(()=>null); if (ab) break; } await p.waitForTimeout(500); }
      if (!ab) { console.log('[' + el() + '] 读不到 anchor bbox'); break; }
      // 用分段 mouse 轨迹 + down/up（比裸 mouse.click 更接近人，且不受 humanize 的
      // "intercepts pointer events" 拦截影响）。实测 humanize 下的 locator.click 在
      // reCAPTCHA iframe 里会失败或点空，这里保留 mouse 路径。
      const ax = ab.x + ab.width/2, ay = ab.y + ab.height/2;
      await p.mouse.move(ax-38, ay+20, {steps:12}); await p.waitForTimeout(280);
      await p.mouse.move(ax, ay, {steps:8}); await p.waitForTimeout(160);
      await p.mouse.down(); await p.waitForTimeout(95); await p.mouse.up();
      console.log('[' + el() + '] round' + round + ' 点了复选框');
      await p.waitForTimeout(2500);
    }
    // 等图片题
    let bf = null, tiles = 0;
    for (let i = 0; i < 12; i += 1) { await p.waitForTimeout(1000); bf = p.frames().find(f => /recaptcha\/(enterprise\/)?bframe/.test(f.url())); if (bf) { tiles = await bf.evaluate(()=>document.querySelectorAll('td.rc-imageselect-tile').length).catch(()=>0); if (tiles > 0) break; } }
    if (posts.some(x => /judge/.test(x))) { solved = true; console.log('[' + el() + '] judge 直接通过'); break; }
    if (!bf || tiles === 0) { console.log('[' + el() + '] 无图片题，等下一轮'); continue; }
    // 读 prompt + 截图
    // 题目文字：实测在 .rc-imageselect-instructions / -desc-wrapper / -desc-no-canonical，
    // 目标物关键词在 <strong>。早期写 .rc-imageselect-desc（无 -no-canonical 后缀）读不到，
    // 导致视觉模型没有目标物只能瞎猜。三条按优先级兜底。
    const q = await bf.evaluate(() => {
      const pick = (sels) => { for (const s of sels) { const e = document.querySelector(s); const t = (e?.innerText||'').replace(/\s+/g,' ').trim(); if (t) return t; } return ''; };
      const full = pick(['.rc-imageselect-instructions', '.rc-imageselect-desc-wrapper', '.rc-imageselect-desc-no-canonical', '.rc-imageselect-desc']);
      const strong = (document.querySelector('.rc-imageselect-desc-no-canonical strong, .rc-imageselect-desc-wrapper strong, .rc-imageselect-desc strong')?.innerText || '').replace(/\s+/g,' ').trim();
      // 等所有 tile 图片真正加载完（naturalWidth>0），否则截图会是全黑
      const imgs = [...document.querySelectorAll('td.rc-imageselect-tile img, .rc-image-tile-wrapper img')];
      const loaded = imgs.filter(im => im.complete && im.naturalWidth > 0).length;
      return { full, strong, loaded, total: imgs.length, tiles: document.querySelectorAll('td.rc-imageselect-tile').length };
    }).catch(()=>({ full:'', strong:'', loaded:0, total:0, tiles:0 }));
    const promptTxt = q.full;
    const target = q.strong || (promptTxt.match(/with\s+(.+?)(?:\s*$|\s*Click)/i)?.[1] || '').trim();
    console.log('[' + el() + '] 题目=' + JSON.stringify(promptTxt) + ' 目标=' + JSON.stringify(target) + ' 图加载=' + q.loaded + '/' + q.total);
    // 等图片加载完（最多 8 秒）
    for (let w = 0; w < 16; w += 1) {
      const now = await bf.evaluate(() => { const im = [...document.querySelectorAll('td.rc-imageselect-tile img, .rc-image-tile-wrapper img')]; return { l: im.filter(x=>x.complete && x.naturalWidth>0).length, t: im.length }; }).catch(()=>({l:0,t:0}));
      if (now.t > 0 && now.l >= now.t) break;
      await p.waitForTimeout(500);
    }
    // 截图可能空白（换题后图片还在加载）。空白就等一会儿重截，最多 4 次 ——
    // 不能 continue：那会回去重新点复选框，把当前题目状态搞乱。
    // 截图：locator('.rc-imageselect-target') 在换题过渡期会截到空元素（实测 3962B 空白）。
    // 改用「直接截 bframe 的 iframe 元素」—— 拿 iframe 真实位置后整块截，最稳。
    const gridPath = '/tmp/mx-rc-' + round + '.png';
    let gsz = 0;
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const ifrEl = await p.$('iframe[src*="recaptcha"][src*="bframe"]');
      if (ifrEl) {
        await ifrEl.screenshot({ path: gridPath }).catch(()=>{});
      } else {
        await bf.locator('body').screenshot({ path: gridPath }).catch(()=>{});
      }
      try { gsz = (await import('node:fs')).statSync(gridPath).size; } catch { gsz = 0; }
      if (gsz >= 20000) break;
      console.log('[' + el() + '] 截图空白(' + gsz + 'B)，第' + (attempt+1) + '次重截');
      await p.waitForTimeout(2500);
    }
    if (gsz < 20000) { console.log('[' + el() + '] 4 次截图仍空白，跳过本轮'); continue; }
    // 若截的是整块 iframe，需要裁掉上方题目和下方按钮，只留九宫格/十六宫格区域。
    // 实测 bframe 布局：题目区约 0-100px，格子区从 ~100px 开始，每格等宽。这里交给视觉模型看整图也够用。
    console.log('[' + el() + '] 题目=' + JSON.stringify(promptTxt) + ' tiles=' + tiles);
    // 视觉识别
    const imgB64 = fs.readFileSync(gridPath).toString('base64');
    const side = tiles === 16 ? 4 : 3;
    const layout = tiles === 16 ? '4x4 共 16 格' : '3x3 共 9 格';
    const dict = 'crosswalks=人行横道, traffic lights=红绿灯, bicycles=自行车, fire hydrants=消防栓, stairs=台阶, buses=公交车, cars=汽车, motorcycles=摩托车, chimneys=烟囱, tractors=拖拉机, boats=船';
    const ask = '这是 reCAPTCHA 图片验证码，' + layout + '，按行优先编号 0 到 ' + (tiles - 1) + '（0=左上，一行 ' + side + ' 格，下一行继续编号）。\n'
      + '题目原文：' + promptTxt + '\n'
      + '目标物（英文）：' + target + '\n参考译名：' + dict + '\n'
      + '请逐个格子判断是否包含该目标物。只输出 JSON：{"cells":[包含目标物的格子编号],"reason":"简短理由"}。\n'
      + '重要：只选「明确可见、主体部分在格内」的格子。目标物只有一部分边缘进入的格子不要选。'
      + '通常 16 格题是 2-6 个格子，9 格题是 1-4 个格子。无法确认的格子一律不选。';
    const vr = await vision.askJson({ imageBase64: imgB64, prompt: ask, maxTokens: 4000 }).catch((e)=>({ok:false,err:String(e.message).slice(0,80)}));
    const picks = (vr.ok && Array.isArray(vr.data?.cells)) ? vr.data.cells.filter(n => Number.isInteger(n) && n >= 0 && n < tiles) : [];
    console.log('[' + el() + '] 视觉判断 cells=' + JSON.stringify(picks) + ' | ' + String(vr.data?.reason||vr.err||'').slice(0,70));
    // 点格子
    for (const i of picks) {
      const tile = bf.locator('td.rc-imageselect-tile, .rc-imageselect-tile').nth(i);
      const bb = await tile.boundingBox().catch(()=>null);
      if (!bb) continue;
      const tx = bb.x + bb.width/2, ty = bb.y + bb.height/2;
      await p.mouse.move(tx-14, ty+9, {steps:5}); await p.waitForTimeout(100);
      await p.mouse.move(tx, ty, {steps:3}); await p.waitForTimeout(70);
      await p.mouse.move(tx-14, ty+9, {steps:5}); await p.waitForTimeout(100);
      await p.mouse.move(tx, ty, {steps:3}); await p.waitForTimeout(70);
      await p.mouse.click(tx, ty); await p.waitForTimeout(350);
    }
    const sel = await bf.evaluate(() => [...document.querySelectorAll('td.rc-imageselect-tile')].map((t,i)=> t.classList.contains('rc-imageselect-tileselected')?i:null).filter(x=>x!==null)).catch(()=>[]);
    console.log('[' + el() + '] 选中=' + JSON.stringify(sel));
    // 点 verify
    const vb = bf.locator('#recaptcha-verify-button').first();
    const vbb = await vb.boundingBox().catch(()=>null);
    if (vbb) { await p.mouse.move(vbb.x+vbb.width/2-10, vbb.y+vbb.height/2+6, {steps:4}); await p.waitForTimeout(90); await p.mouse.click(vbb.x+vbb.width/2, vbb.y+vbb.height/2); console.log('[' + el() + '] 已点 VERIFY'); }
    await p.waitForTimeout(3500);
    if (posts.some(x => /judge/.test(x))) { solved = true; console.log('[' + el() + '] judge 通过'); }
  }
  console.log('[' + el() + '] reCAPTCHA solved=' + solved);
  if (!solved) throw new Error('CAPTCHA_NOT_SOLVED');
  // ---- 等验证码框 ----
  // judge 通过后 mexc 会自动发码并切页，但实测有时不切（needSecondAuth:true）。
  // 策略：先等 40s，还没出现就补点一次 Continue 再等 30s，中途每 8s 打一次页面状态。
  stage = 'code';
  // 验证码框的判据（实测 maxLength 不一定是 1，按三种方式依次兜底）：
  //   ① id 以 -0..-5 结尾（mexc 实测：6afc99bb-...-0 … -5）
  //   ② maxLength===1 且可见
  //   ③ 所有可见 input 去掉邮箱框，按 DOM 顺序取前 6 个
  const findCells = async () => {
    const pick = async (pred) => {
      const all = await p.$$('input');
      const c = [];
      for (const h of all) { const ok = await h.evaluate(pred).catch(()=>false); if (ok) c.push(h); }
      return c;
    };
    let c = await pick((n) => { const r=n.getBoundingClientRect(); return r.width>2 && r.height>2 && /-\d$/.test(n.id||''); });
    if (c.length >= 6) return c.slice(0,6);
    c = await pick((n) => { const r=n.getBoundingClientRect(); return r.width>2 && r.height>2 && n.maxLength===1; });
    if (c.length >= 6) return c.slice(0,6);
    // ③ 兜底：mexc 的验证码有时是单框（id 空、maxLength=-1、宽 360），有时是 6 格。
    //    排除邮箱框与非文本类后，1 个或多个可见文本 input 都算验证码框。
    c = await pick((n) => {
      const r = n.getBoundingClientRect();
      if (!(r.width > 2 && r.height > 2)) return false;
      if (n.id === 'mx_sign_account_mixed_input') return false;
      if (['hidden', 'checkbox', 'radio', 'submit', 'button', 'password'].includes(n.type)) return false;
      return true;
    });
    return c.length >= 1 ? c.slice(0, 6) : null;
  };
  const state = async () => p.evaluate(() => {
    const b = (document.body.innerText||'').replace(/\s+/g,' ');
    const inputs = [...document.querySelectorAll('input')].map(e => { const r = e.getBoundingClientRect(); return { id: (e.id||'').slice(0,24), type: e.type, ml: e.maxLength, vis: r.width>2&&r.height>2, w: Math.round(r.width) }; });
    return { url: location.href, len: b.length, hasCodeTxt: /verification code|Almost There|mã xác|Resend/i.test(b), body: b.slice(0,120), inputs: inputs.slice(0,12) };
  }).catch(()=>null);
  let cells = null;
  for (let i = 0; i < 40 && !cells; i += 1) {
    await p.waitForTimeout(1000);
    cells = await findCells();
    if (i > 0 && i % 8 === 0) { const s = await state(); console.log('[' + el() + '] 等码中 url=' + String(s?.url).slice(0,55) + ' codeTxt=' + s?.hasCodeTxt + ' inputs=' + JSON.stringify(s?.inputs) + ' | ' + String(s?.body).slice(0,60)); }
  }
  if (!cells) {
    console.log('[' + el() + '] 40s 没等到验证码框，补点一次 Continue');
    const c2 = p.locator('button').filter({ hasText: /Tiếp tục|Continue|Next|Verify/i }).first();
    if (await c2.count()) { await c2.click({ timeout: 6000 }).catch(()=>{}); }
    for (let i = 0; i < 30 && !cells; i += 1) { await p.waitForTimeout(1000); cells = await findCells(); }
  }
  if (!cells) { const s = await state(); console.log('[' + el() + '] 最终状态: ' + JSON.stringify(s)); throw new Error('NO_CODE_CELLS'); }
  console.log('[' + el() + '] 验证码 6 格就位');
  const c = await pool.readCode({ address: email, sinceTs: since, timeoutMs: 90000 });
  if (!c?.code) throw new Error('MAILBOX_EMPTY');
  console.log('[' + el() + '] 取码 ' + c.code);
  await p.waitForTimeout(700);
  await cells[0].focus(); await p.waitForTimeout(220);
  await p.keyboard.type(c.code, { delay: 90 });
  await p.waitForTimeout(500);
  const rb=[]; for (const h of cells) rb.push(await h.inputValue().catch(()=>''));
  let got = rb.join('');
  console.log('[' + el() + '] 框数=' + cells.length + ' 期望=' + c.code);
  if (got !== c.code) {
    if (cells.length > 1) { for (let i=0;i<cells.length;i+=1){ await cells[i].click().catch(()=>{}); await cells[i].fill('').catch(()=>{}); await cells[i].type(c.code[i]||'',{delay:55}).catch(()=>{}); } }
    else { await cells[0].fill('').catch(()=>{}); await cells[0].fill(c.code).catch(()=>{}); }
    const rb2=[]; for (const h of cells) rb2.push(await h.inputValue().catch(()=>'')); got = rb2.join('');
    console.log('[' + el() + '] 重填后=' + JSON.stringify(got));
  }
  console.log('[' + el() + '] 填码回读=' + JSON.stringify(got));
  posts.length = 0;
  const sub = p.locator('button').filter({ hasText: /Tiếp tục|Continue|Next|Verify|Xác nhận|Xác thực/i }).first();
  if (await sub.count()) { await sub.click({ timeout: 8000 }).catch(()=>{}); }
  console.log('[' + el() + '] 已提交，等落点');
  // ---- 等下一步：可能是 Set Password，也可能直接完成 ----
  const password = 'Mx' + Math.random().toString(36).slice(2, 10) + '9A';
  let fin = null;
  for (let i = 0; i < 12; i += 1) {
    await p.waitForTimeout(3000);
    fin = await p.evaluate(() => ({ url: location.href, body: (document.body.innerText||'').replace(/\s+/g,' ').slice(0,260), pwd: [...document.querySelectorAll('input[type=password]')].filter(e=>e.getBoundingClientRect().width>2).length })).catch(()=>null);
    console.log('[' + el() + '] +' + ((i+1)*3) + 's url=' + String(fin?.url).slice(0,55) + ' pwdInputs=' + fin?.pwd);
    if (fin && fin.pwd > 0) break;
  }
  if (fin && fin.pwd > 0) {
    console.log('[' + el() + '] 进入设密码步');
    stage = 'password';
    const pw = p.locator('input[type=password]').first();
    await pw.click({ timeout: 8000 }).catch(()=>{});
    await pw.fill('').catch(()=>{});
    await pw.type(password, { delay: 55 });
    await p.waitForTimeout(800);
    const pvRead = String(await pw.inputValue().catch(()=>''));
    console.log('[' + el() + '] 密码已填 len=' + pvRead.length + ' 值=' + pvRead);
    // 可能有确认密码框
    const allPw = await p.$$('input[type=password]');
    if (allPw.length >= 2) { const pw2 = p.locator('input[type=password]').nth(1); await pw2.click().catch(()=>{}); await pw2.type(password, { delay: 55 }); console.log('[' + el() + '] 已填确认密码'); }
    // Akamai Bot Manager 需要页面停留时间积累 sensor 数据；密码页停 8s 再提交
    console.log('[' + el() + '] 密码页停留 8s 让 sensor 积累');
    await p.waitForTimeout(8000);
    // 密码页按钮实测是 "Confirm"（不是 Continue），必须包含它。
    // ★ 关键发现（2026-12-08 实测）：Akamai 对 register_submit 的 403 是**概率性**的，不是永久封锁。
    //   用户手点的三次记录：403 → 403 → 200，间隔 5-6 秒，第三次成功建号
    //   （body = {"success":true,"data":{"account":"...","token":"WEB..."}}）。
    //   所以这里必须自动重试：每次失败等 5.5s 再点，最多 6 次。
    const btn = p.locator('button').filter({ hasText: /^\s*(Confirm|Tiếp tục|Continue|Next|Complete|Finish|Sign up|Đăng ký|Hoàn tất|Xác nhận)\s*$/i }).first();
    let submitted = false;
    // 重试上限 10：实测同一出口内 403 会连发，但 3-8 次内通常能撞过一次。
    // 出口之间有强弱差别（vn-a02 三次过 / vn-a06 六次全拒），所以外层应换出口再战。
    for (let attempt = 1; attempt <= 10 && !submitted; attempt += 1) {
      const before = posts.length;
      if (await btn.count()) { await btn.click({ timeout: 8000 }).catch(()=>{}); }
      console.log('[' + el() + '] 第' + attempt + '次提交密码');
      // 每次点击后观察 6 秒：出现 200 且 body 含 "account" 即为建号成功
      for (let w = 0; w < 12; w += 1) {
        await p.waitForTimeout(500);
        const news = posts.slice(before);
        const ok = news.find(x => /register_submit/.test(x) && /"success":true/.test(x) && /"account"/.test(x));
        if (ok) { submitted = true; console.log('[' + el() + '] ★ 建号成功: ' + String(ok).slice(0, 140)); break; }
        const denied = news.filter(x => /Access Denied/.test(x)).length;
        if (denied >= 1) break;
      }
      if (!submitted && attempt < 10) { await p.waitForTimeout(5000); }
    }
    if (!submitted) console.log('[' + el() + '] 6 次提交都未建号成功');
    for (let i = 0; i < 10; i += 1) {
      await p.waitForTimeout(3000);
      fin = await p.evaluate(() => ({ url: location.href, body: (document.body.innerText||'').replace(/\s+/g,' ').slice(0,260), pwd: [...document.querySelectorAll('input[type=password]')].filter(e=>e.getBoundingClientRect().width>2).length })).catch(()=>null);
      console.log('[' + el() + '] 密码后 +' + ((i+1)*3) + 's url=' + String(fin?.url).slice(0,55) + ' pwd=' + fin?.pwd + ' | ' + String(fin?.body).slice(0,130));
      if (fin && fin.pwd === 0 && fin.url !== 'https://www.mexc.com/register') break;
      if (fin && /verify|kyc|dashboard|assets/i.test(fin.url)) break;
    }
  }
  const cks = await p.context().cookies();
  const abck = cks.find(c => c.name === '_abck');
  if (abck) { const v = String(abck.value); console.log('[' + el() + '] _abck ' + (v.includes('~-1~') ? '仍被判 BOT' : v.includes('~0~') ? '已通过' : '未知')); }
  console.log('[' + el() + '] 最终 body=' + String(fin?.body).slice(0,200));
  console.log('=== 回执 ==='); for (const x of posts) console.log(x);
  await p.screenshot({ path: '/tmp/mx-auto2-final.png' });
  fs.writeFileSync('/tmp/mx-auto2-result.json', JSON.stringify({ email, code: c.code, url: fin?.url, body: fin?.body, rb: got, posts }, null, 1));
  console.log('RESULT ' + JSON.stringify({ email, code: c.code, url: fin?.url }));
  // 建号成功（posts 里有带 account+memberId 的 register_submit 200 即算）则写账本
  const okPost = posts.find(x => /register_submit/.test(x) && /"account"/.test(x) && /"memberId"/.test(x));
  if (okPost) {
    const m = String(okPost).match(/"memberId":"([^"]+)"/);
    const row = { ts: new Date().toISOString(), target: 'mexc', email, password,
      authMethod: 'password+email_otp', memberId: m ? m[1] : null,
      status: 'registered_pending_kyc', landingUrl: fin?.url,
      note: 'Akamai register_submit 403 概率性，自动重试 3 次内成功；注册后落在 /user/id-auth（KYC 页）' };
    fs.appendFileSync('accounts/mexc.jsonl', JSON.stringify(row) + '\n');
    console.log('账本已写入 accounts/mexc.jsonl（密码同日志）');
  }
} catch (e) { console.log('[' + el() + '] ERROR(' + stage + '): ' + String(e?.message||e).slice(0,140)); }
finally { try { await m?.stop?.(); } catch {} }