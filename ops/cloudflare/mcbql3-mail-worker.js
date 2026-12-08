// mcbql3-mail · Cloudflare Worker
// 收 Email Routing 的 catch-all 邮件 → 解析 MIME → 落 KV → 按「收件地址 + 时间戳」查询验证码
//
// 部署清单
//   1) 代码整段替换（Hello World 模板没有 email() 处理器，一条信都收不到）
//   2) Settings → Bindings → KV namespace，Variable name = MAILKV
//   3) Settings → Variables and Secrets → Secret，Name = INGEST_SECRET
//   4) Email Routing → Catch-all → Action: Send to a Worker → 选本 Worker
//
// 查询接口
//   GET /?secret=<INGEST_SECRET>&to=<address>&since=<ms>&limit=20
//   200 {to, count, items:[{ts,to,from,subject,codes,plain,html,text}]}
//   403 secret 不符
//
// 解析纪律（2026-12-07 实测踩坑后修正）
//   · 只扫「解码后的正文」，绝不扫原始 header —— 否则 from: x@800890.com 这种
//     域名里的 6 位数字会被当成验证码（实测 codes=["800890"]，真码 123321 漏掉）；
//   · multipart 必须递归，每个 part 按自己的 Content-Transfer-Encoding 分别解
//     base64 / quoted-printable，不能只对顶层做一次；
//   · subject 走 RFC2047 解码（=?utf-8?B?...?=），且排序优先级最低。

const TTL_SECONDS = 86400;          // KV 只留 24 小时，够注册用
const RK_BASE = 10000000000000000;  // 16 位倒序时间戳，list 升序 = 从新到旧

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

function b64ToText(b64) {
  const s = String(b64 || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  if (!s) return '';
  const bin = atob(s);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder('utf-8').decode(bytes);
}

function decodeQuotedPrintable(s) {
  return String(s || '')
    .replace(/=\r?\n/g, '')
    .replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

/** RFC2047: =?utf-8?B?xxx?= / =?utf-8?Q?xxx?= */
function decodeRfc2047(s) {
  return String(s || '').replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, cs, enc, data) => {
    try {
      if (/b/i.test(enc)) return b64ToText(data);
      return decodeQuotedPrintable(data.replace(/_/g, ' '));
    } catch (_) {
      return data;
    }
  });
}

function splitHeaders(raw) {
  const s = String(raw || '');
  let idx = s.indexOf('\r\n\r\n');
  let sep = 4;
  if (idx === -1) {
    idx = s.indexOf('\n\n');
    sep = 2;
  }
  if (idx === -1) return { header: s, body: '' };
  return { header: s.slice(0, idx), body: s.slice(idx + sep) };
}

function headerValue(header, name) {
  const target = String(name || '').toLowerCase();
  const out = [];
  let capturing = false;
  for (const line of String(header || '').split(/\r?\n/)) {
    if (/^[ \t]/.test(line)) {
      if (capturing) out.push(line.trim());
      continue;
    }
    const idx = line.indexOf(':');
    if (idx < 1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    if (key === target) {
      capturing = true;
      out.push(line.slice(idx + 1).trim());
    } else if (capturing) {
      break;
    }
  }
  return out.join(' ').trim();
}

function decodePartBody(body, cte) {
  const enc = String(cte || '').toLowerCase();
  if (enc.includes('base64')) {
    try { return b64ToText(body); } catch (_) { return body; }
  }
  if (enc.includes('quoted-printable')) return decodeQuotedPrintable(body);
  return String(body || '');
}

function htmlToText(html) {
  return String(html || '')
    .replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|li|h[1-6]|table)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(Number(d)))
    .replace(/[ \t]+/g, ' ');
}

function walkMime(header, body, out, depth = 0) {
  if (depth > 6) return;
  const ctype = headerValue(header, 'content-type') || 'text/plain';
  const cte = headerValue(header, 'content-transfer-encoding');
  const bm = /boundary="?([^";]+)"?/i.exec(ctype);
  if (/^multipart\//i.test(ctype) && bm) {
    const boundary = bm[1];
    const segs = String(body || '').split('--' + boundary);
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i].replace(/^\r?\n/, '');
      if (!s.trim()) continue;
      if (/^--\s*$/.test(s.trim())) continue;      // 结束边界
      if (!/\r?\n\r?\n|\n\n/.test(s)) continue;   // 边界前的 preamble，没有 header/body 分隔
      const parts = splitHeaders(s);
      walkMime(parts.header, parts.body.replace(/\r?\n$/, ''), out, depth + 1);
    }
    return;
  }
  const text = decodePartBody(body, cte);
  if (/^text\/html/i.test(ctype)) out.html.push(text);
  else if (/^text\/plain/i.test(ctype) || !out.plain.length) out.plain.push(text);
}

/** 整封信 → {header, subject(已解码), plainText, htmlText} */
function extractMail(raw) {
  const { header, body } = splitHeaders(raw);
  const out = { plain: [], html: [] };
  walkMime(header, body, out);
  return {
    header: String(header || ''),
    subject: decodeRfc2047(headerValue(header, 'subject')),
    plainText: out.plain.join('\n'),
    htmlText: out.html.map(htmlToText).join('\n'),
    rawHtml: out.html.join('\n'),
  };
}

/**
 * 提取邮件里的链接。magic-link 型站点（figma 实测：只发「Verify your email address」链接，
 * 根本不发 6 位码）必须靠这个，光提数字永远取不到。
 */
function extractLinks({ rawHtml, plainText }) {
  const out = [];
  const push = (u) => {
    const s = String(u || '').replace(/&amp;/g, '&').trim();
    if (!/^https?:\/\//i.test(s)) return;
    if (!out.includes(s)) out.push(s);
  };
  for (const m of String(rawHtml || '').matchAll(/href\s*=\s*["']([^"']+)["']/gi)) push(m[1]);
  for (const m of String(plainText || '').matchAll(/https?:\/\/[^\s<>"')]+/g)) push(m[0]);
  return out.slice(0, 40);
}

const ADDR_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/g;

/** 从一段已解码文本里取 6 位独立数字；先剔除邮箱地址，避免域名里的数字被误判 */
function codesFromText(text) {
  const cleaned = String(text || '').replace(ADDR_RE, ' ');
  const found = [];
  const re = /(?<![\dA-Za-z])(\d{6})(?![\dA-Za-z])/g;
  let m;
  while ((m = re.exec(cleaned))) {
    if (!found.includes(m[1])) found.push(m[1]);
  }
  return found;
}

const CODE_POS_RE = /(code|passcode|otp|one[- ]?time|verification|verify|security code|验证码|校验码|确认码|动态码|激活码)/i;
// 负向词：紧邻这些词的数字多是订单号/工单号/金额，不是验证码
const CODE_NEG_RE = /\b(order|invoice|ref|reference|ticket|tracking|total|amount|price|phone|zip|postal|no\.|#)\b/i;
const SENT_END = /[.\n。！!?？]/;

/**
 * 候选打分（0-10）。2026-12-07 外部复核：只看「100 字符内有无关键词」太粗，
 * 必须区分「关键词在同一句且位于数字之前」「关键词在数字之后」「跨句」，
 * 并对紧邻负向词（order/invoice/#）扣分。
 */
function scoreCandidate(text, code) {
  const hay = String(text || '');
  let best = 0;
  let idx = -1;
  while ((idx = hay.indexOf(code, idx + 1)) !== -1) {
    const before = hay.slice(Math.max(0, idx - 60), idx);
    const after = hay.slice(idx + code.length, idx + code.length + 60);
    // 同句片段：从 before 里最后一个句末标点之后开始
    let cut = -1;
    for (let i = before.length - 1; i >= 0; i--) {
      if (SENT_END.test(before[i])) { cut = i; break; }
    }
    const sameSentence = before.slice(cut + 1);
    const afterSentence = after.split(SENT_END)[0];

    let s = 0;
    if (CODE_POS_RE.test(sameSentence)) s = 10;        // 关键词在前、同句：最强
    else if (CODE_POS_RE.test(afterSentence)) s = 6;   // 关键词紧随其后
    else if (CODE_POS_RE.test(before + after)) s = 3;  // 附近有但跨句
    if (s > 0 && CODE_NEG_RE.test(sameSentence)) s -= 5; // 紧邻负向词降权
    if (s > best) best = s;
  }
  return Math.max(0, best);
}

/** 布尔版：附近是否带「验证码」类关键词 */
function contextScore(text, code) {
  return scoreCandidate(text, code) > 0 ? 1 : 0;
}

/**
 * 排序：先看「上下文有没有验证码关键词」，再看来源权重（正文 plain 3 > html 2 > 标题 1），
 * 同分按出现顺序。只按来源排序会在「码放标题、正文另有 6 位数字」的邮件上取错。
 */
function rankCodes(mail) {
  return rankCodesDetailed(mail).map((r) => r.code);
}

/** 带来源与打分的候选表，供下游排查「为什么取了这个码」 */
function rankCodesDetailed(mail) {
  const sources = [
    { name: 'plain', text: mail.plainText, weight: 3 },
    { name: 'html', text: mail.htmlText, weight: 2 },
    { name: 'subject', text: mail.subject, weight: 1 },
  ];
  const seen = new Map();
  const rows = [];
  for (const s of sources) {
    for (const c of codesFromText(s.text)) {
      if (!seen.has(c)) {
        const row = { code: c, score: 0, source: s.name, order: rows.length };
        seen.set(c, row);
        rows.push(row);
      }
      const row = seen.get(c);
      row.score = Math.max(row.score, scoreCandidate(s.text, c) * 10 + s.weight);
    }
  }
  rows.sort((a, b) => b.score - a.score || a.order - b.order);
  return rows;
}

export {
  b64ToText, decodeQuotedPrintable, decodeRfc2047,
  splitHeaders, headerValue, htmlToText, extractMail, codesFromText,
  rankCodes, rankCodesDetailed, contextScore, scoreCandidate, extractLinks,
};

export default {
  async email(message, env, ctx) {
    try {
      const to = String(message.to || message.headers.get('x-original-to') || '').toLowerCase();
      const from = String(message.from || '').toLowerCase();
      const raw = await new Response(message.raw).text();
      const mail = extractMail(raw);
      const subject = mail.subject || message.headers.get('subject') || '';
      const codeDetails = rankCodesDetailed(mail);
      const codes = codeDetails.map((r) => r.code);
      const ts = Date.now();

      const links = extractLinks(mail);
      const record = {
        ts,
        to,
        from,
        subject,
        codes,
        codeDetails,
        links,
        plain: mail.plainText.slice(0, 6000),
        html: mail.htmlText.slice(0, 6000),
        text: (mail.plainText + '\n' + mail.htmlText).trim().slice(0, 8000),
      };
      const key = 'mail:' + to + ':' + String(RK_BASE - ts).padStart(16, '0');
      if (env.MAILKV) {
        await env.MAILKV.put(key, JSON.stringify(record), { expirationTtl: TTL_SECONDS });
      }
      // 不 forward：catch-all 交到 Worker 就到此为止，避免同域回环
    } catch (e) {
      console.error('ingest failed', e && e.message);
    }
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    const secret = url.searchParams.get('secret');
    if (!env.INGEST_SECRET || secret !== env.INGEST_SECRET) return new Response('forbidden', { status: 403 });
    if (!env.MAILKV) return json({ error: 'MAILKV binding missing' }, 500);

    const to = String(url.searchParams.get('to') || '').toLowerCase();
    if (!to) return json({ error: 'missing to' }, 400);
    const since = Number(url.searchParams.get('since') || 0);
    const limit = Math.min(Number(url.searchParams.get('limit') || 20) || 20, 100);

    const prefix = 'mail:' + to + ':';
    const listed = await env.MAILKV.list({ prefix, limit: 1000 });
    const keys = listed.keys.map((k) => k.name).slice(0, limit * 4);

    const items = [];
    for (const name of keys) {
      const v = await env.MAILKV.get(name, 'json');
      if (!v) continue;
      if (since && Number(v.ts) < since) continue;
      items.push(v);
      if (items.length >= limit) break;
    }
    return json({ to, count: items.length, items });
  },
};
