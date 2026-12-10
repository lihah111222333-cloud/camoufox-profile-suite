// Confines iPhone SafariViewController navigator spoofing strictly to the extension's
// /embedded/setup/v2/safarivc authorization tab via tab-scoped sessionStorage.
// Normal Google tabs never trigger this script and remain 100% untouched.
(() => {
  if (window.top !== window || location.origin !== 'https://accounts.google.com') return;

  const STORAGE_KEY = '__gemini_safarivc_ua__';
  let agent = '';

  try {
    if (location.pathname === '/embedded/setup/v2/safarivc') {
      const v = new URLSearchParams(location.search).get('system_version');
      if (v && v.length <= 32 && /^\d+(?:\.\d+){1,3}$/.test(v)) {
        agent =
          'Mozilla/5.0 (iPhone; CPU iPhone OS ' +
          v.replace(/\./g, '_') +
          ' like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1';
        window.sessionStorage.setItem(STORAGE_KEY, agent);
      }
    } else {
      agent = window.sessionStorage.getItem(STORAGE_KEY) || '';
    }
  } catch {
    return;
  }

  if (!agent) return;

  try {
    const win = window.wrappedJSObject;
    if (!win || !win.Navigator || !win.Navigator.prototype || typeof exportFunction !== 'function') return;
    const proto = win.Navigator.prototype;
    const defineGetter = (prop, value) => {
      try {
        const desc = new win.Object();
        desc.get = exportFunction(() => value, win);
        desc.configurable = true;
        desc.enumerable = true;
        win.Object.defineProperty(proto, prop, desc);
      } catch {}
    };
    defineGetter('userAgent', agent);
    defineGetter('platform', 'iPhone');
    defineGetter('maxTouchPoints', 5);
  } catch {}
})();
