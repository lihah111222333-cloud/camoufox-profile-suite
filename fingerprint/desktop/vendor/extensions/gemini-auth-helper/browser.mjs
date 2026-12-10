import { accountHint, emailFromAccountHTML, validEmail, normalizeCookies } from './core.mjs';
import { ext } from './ext-api.mjs';

const origins = ['http://*.google.com/*', 'https://*.google.com/*'];

export async function hasCookieAccess() {
  try {
    const ok = await ext.permissions.contains({ origins });
    if (ok) return true;
  } catch {}
  try {
    const okHttps = await ext.permissions.contains({ origins: ['https://*.google.com/*'] });
    if (okHttps) return true;
  } catch {}
  try {
    const probe = await ext.cookies.getAll({ domain: 'google.com' });
    return Array.isArray(probe);
  } catch {
    return false;
  }
}

export async function requestCookieAccess() {
  try {
    return await ext.permissions.request({ origins });
  } catch {
    return hasCookieAccess();
  }
}

export function isAccountTab(tab) {
  try {
    return new URL(tab?.url).origin === 'https://myaccount.google.com';
  } catch {
    return false;
  }
}

function selectedGoogleEmail() {
  if (location.origin !== 'https://myaccount.google.com') return '';
  return typeof window.WIZ_global_data?.oPEP7c === 'string' ? window.WIZ_global_data.oPEP7c : '';
}

async function readSelectedGoogleEmailFromTab(tabId) {
  if (ext.scripting?.executeScript) {
    try {
      const result = await ext.scripting.executeScript({
        target: { tabId },
        world: 'MAIN',
        func: selectedGoogleEmail
      });
      const email = result?.[0]?.result;
      if (validEmail(email)) return email;
    } catch {}
  }
  if (ext.tabs?.executeScript) {
    try {
      const result = await ext.tabs.executeScript(tabId, {
        code: '(function(){if(location.origin!=="https://myaccount.google.com")return "";var w=window.wrappedJSObject||window;var d=w&&w.WIZ_global_data;return typeof d?.oPEP7c==="string"?d.oPEP7c:"";})()'
      });
      const email = result?.[0];
      if (validEmail(email)) return email;
    } catch {}
  }
  return '';
}

export async function activeTab(windowId) {
  if (Number.isInteger(windowId)) {
    const tabs = await ext.tabs.query({ active: true, windowId });
    if (tabs[0]) return tabs[0];
  }
  const current = (await ext.tabs.query({ active: true, currentWindow: true }))[0];
  if (current && !String(current.url || '').startsWith('moz-extension://')) {
    return current;
  }
  const normalWins = await ext.windows.getAll({ windowTypes: ['normal'], populate: true }).catch(() => []);
  const focused = normalWins.find((w) => w.focused) || normalWins[0];
  if (focused?.tabs?.length) {
    return focused.tabs.find((t) => t.active) || focused.tabs[0];
  }
  return current;
}

async function identify(tab, expectedEmail = '') {
  if (Number.isInteger(tab?.id) && isAccountTab(tab)) {
    try {
      const email = await readSelectedGoogleEmailFromTab(tab.id);
      if (validEmail(email) && (!expectedEmail || email.toLowerCase() === expectedEmail.toLowerCase())) {
        return email;
      }
    } catch {}
  }
  const hint = expectedEmail || accountHint(tab?.url);
  const url = 'https://myaccount.google.com/?authuser=' + encodeURIComponent(hint);
  let response;
  try {
    response = await fetch(url, {
      credentials: 'include',
      cache: 'no-store',
      redirect: 'follow',
      signal: AbortSignal.timeout(12000)
    });
  } catch (error) {
    error.code = 'account_read_unavailable';
    throw error;
  }
  if (!response.ok || new URL(response.url).origin !== 'https://myaccount.google.com') {
    const error = Error('Google 登录需要确认，请打开账号页检查；原来的账号选择已保留。');
    error.code = 'google_login_required';
    throw error;
  }
  const email = emailFromAccountHTML(await response.text());
  if (validEmail(hint) && hint.toLowerCase() !== email.toLowerCase()) {
    const error = Error('Google 当前登录与所选账号不一致，请核对账号后重试。');
    error.code = 'account_mismatch';
    throw error;
  }
  return email;
}

async function readGoogleCookies(storeId) {
  let raw = await ext.cookies.getAll({ domain: 'google.com', storeId });
  if (!raw?.length) {
    try {
      raw = await ext.cookies.getAll({ domain: 'google.com', storeId, firstPartyDomain: null });
    } catch {}
  }
  return normalizeCookies(raw || []);
}

export async function readSnapshot({ windowId, context = null, preferActive = true, expectedEmail = '' } = {}) {
  if (!await hasCookieAccess()) {
    const error = Error('Google 读取权限不完整，请先点击“授权完整读取”。');
    error.code = 'cookie_permission_missing';
    throw error;
  }
  const current = await activeTab(windowId);
  windowId = windowId ?? current?.windowId;
  let tab = preferActive && isAccountTab(current) ? current : null;
  const explicit = !!tab;
  if (!tab && Number.isInteger(context?.accountTabId)) {
    try {
      const candidate = await ext.tabs.get(context.accountTabId);
      if (candidate.windowId === windowId && isAccountTab(candidate)) tab = candidate;
    } catch {}
  }
  const expected = expectedEmail || (!explicit ? context?.email || '' : '');
  if (!tab) tab = { url: context?.accountUrl || current?.url };
  const stores = await ext.cookies.getAllCookieStores();
  const store = stores.find((item) => item.tabIds.includes(current?.id))
    || stores.find((item) => item.id === context?.storeId)
    || stores.find((item) => item.id === 'firefox-default')
    || (stores.length === 1 ? stores[0] : stores[0] || null);
  if (!store) throw Error('无法确认浏览器会话，请在普通窗口打开 Google 账号页。');
  const email = await identify(tab, expected);
  const cookies = await readGoogleCookies(store.id);
  if (!cookies.length) {
    const error = Error('Google 登录 Cookie 已不存在，请在账号页重新登录。');
    error.code = 'google_cookie_missing';
    throw error;
  }
  const metadata = {
    email,
    windowId,
    storeId: store.id,
    capturedAt: Date.now(),
    accountUrl: 'https://myaccount.google.com/?authuser=' + encodeURIComponent(email),
    ...(Number.isInteger(tab.id) && isAccountTab(tab) ? { accountTabId: tab.id } : {})
  };
  return { email, cookies, capturedAt: metadata.capturedAt, context: metadata, completeReadPermission: true };
}

export async function openAccountPage(context = null, windowId) {
  const current = await activeTab(windowId);
  windowId = windowId ?? current?.windowId;
  const tabs = await ext.tabs.query({ windowId, url: 'https://myaccount.google.com/*' });
  const target = tabs.find((tab) => tab.id === context?.accountTabId)
    || (!context?.email ? tabs[0] : tabs.find((tab) => accountHint(tab.url).toLowerCase() === context.email.toLowerCase()));
  if (target) {
    await ext.tabs.update(target.id, { active: true });
    if (Number.isInteger(windowId)) await ext.windows.update(windowId, { focused: true }).catch(() => {});
    return target;
  }
  const targetUrl = 'https://myaccount.google.com/?authuser=' + encodeURIComponent(context?.email || accountHint(current?.url));
  try {
    return await ext.tabs.create({ windowId, url: targetUrl });
  } catch {
    const win = await ext.windows.create({ focused: true, type: 'normal', url: targetUrl });
    return win?.tabs?.[0] || null;
  }
}

export async function readAccountEmail(tab) {
  if (!Number.isInteger(tab?.id) || !isAccountTab(tab)) return '';
  return readSelectedGoogleEmailFromTab(tab.id);
}
