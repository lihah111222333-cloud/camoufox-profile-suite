export function isGoogleHost(value) {
  const domain = String(value || '').replace(/^\./, '').toLowerCase();
  return domain === 'google.com' || domain.endsWith('.google.com');
}

export function validEmail(value) {
  return typeof value === 'string' && value.length <= 254 &&
    /^[^\s<>"'\\/@]+@[^\s<>"'\\/@]+\.[^\s<>"'\\/@]+$/.test(value);
}

export function accountHint(raw) {
  try {
    const url = new URL(raw);
    if (url.protocol !== 'https:' || !isGoogleHost(url.hostname)) return '0';
    const hint = url.searchParams.get('authuser') || url.pathname.match(/\/u\/(\d+)(?:\/|$)/)?.[1];
    return hint && (/^\d{1,3}$/.test(hint) || validEmail(hint)) ? hint : '0';
  } catch { return '0'; }
}

export function emailFromAccountHTML(html) {
  const candidates = new Set();
  for (const match of html.matchAll(/"oPEP7c"\s*:\s*("(?:\\.|[^"\\])*")/g)) {
    try {
      const value = JSON.parse(match[1]);
      if (validEmail(value)) candidates.add(value);
    } catch {}
  }
  if (candidates.size !== 1) throw Error('未识别到当前 Google 邮箱，请打开 Google 账号页后重试。');
  return [...candidates][0];
}

// Convert Chrome's expirationDate / sameSite to the CDP-shaped JSON accepted
// by the existing authorization helper. Cookie values are copied verbatim.
export function normalizeCookies(input, now = Date.now() / 1000) {
  const cookies = [];
  const sameSites = { no_restriction: 'None', lax: 'Lax', strict: 'Strict' };
  for (const c of input) {
    if (!c || !isGoogleHost(c.domain) ||
        typeof c.name !== 'string' || typeof c.value !== 'string' ||
        !String(c.path || '/').startsWith('/')) continue;
    const session = c.session === true || c.expirationDate === undefined;
    if (!session && (!Number.isFinite(c.expirationDate) || c.expirationDate <= now)) continue;
    const cookie = {...c,
      name: c.name, value: c.value, domain: c.domain, path: c.path || '/',
      secure: c.secure === true, httpOnly: c.httpOnly === true,
      session, expires: session ? -1 : c.expirationDate
    };
    if (sameSites[c.sameSite]) cookie.sameSite = sameSites[c.sameSite];
    else delete cookie.sameSite;
    cookies.push(cookie);
  }
  return cookies.sort((a, b) => `${a.domain}\n${a.path}\n${a.name}`.localeCompare(`${b.domain}\n${b.path}\n${b.name}`));
}

export function missingLoginCookies(cookies) {
  const names = new Set(cookies.filter(c => c.domain === '.google.com' && c.path === '/').map(c => c.name));
  return ['SID', 'HSID', 'APISID'].filter(name => !names.has(name));
}

export function createSession(email,cookies,version,now=new Date()) {
  if(!validEmail(email)||!cookies.length||cookies.some(c=>!isGoogleHost(c.domain)))throw Error('请核对 Google 账号后重新连接。');
  return {format:'google-cookie-export/v1',source:'google-cookie-exporter',email,exported_at:now.toISOString(),exporter_version:version,cookies,native_clients:["770921216749-kqvhihsqd63dr46o88729vktvhod06f5.apps.googleusercontent.com", "532713016892-ev29m8tv9gejefcvvv1o3coj5bhkc1ar.apps.googleusercontent.com"]};
}

export function exportFile(email, cookies, now = new Date(), diagnostics = {}) {
  if (!validEmail(email)) throw Error('尚未识别邮箱，无法下载。');
  if (!cookies.length) throw Error('没有可导出的 Google Cookie，请先登录。');
  if (cookies.some(c => !isGoogleHost(c.domain))) throw Error('导出范围异常，请刷新后重试。');
  const local = [now.getFullYear(), String(now.getMonth() + 1).padStart(2, '0'), String(now.getDate()).padStart(2, '0')].join('') + '-' +
    [now.getHours(), now.getMinutes(), now.getSeconds()].map(n => String(n).padStart(2, '0')).join('');
  const safeEmail = email.replace(/[^A-Za-z0-9@._+-]/g, '_');
  return {
    filename: `google-cookie_${safeEmail}_${local}.json`,
    text: JSON.stringify({ format: 'google-cookie-export/v1', source: 'google-cookie-exporter',
      email, exported_at: now.toISOString(), ...diagnostics,
      cookie_check: { complete: missingLoginCookies(cookies).length === 0, missing: missingLoginCookies(cookies) }, cookies }, null, 2) + '\n'
  };
}
