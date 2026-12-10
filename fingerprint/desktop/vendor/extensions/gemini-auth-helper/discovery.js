(() => {
  const ext = globalThis.browser || globalThis.chrome;
  const COMPAT_EXTENSION_ID = 'hohgjfmlonbaigapjmkmdchkcjcojepi';
  const origin = location.origin;
  const SHOP_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\.)?(?:aiaiaiaiaiai\.lol|919112\.xyz)$/;
  const SHOP_BARE = /^(?:aiaiaiaiaiai\.lol|919112\.xyz)$/;
  // 页面路径：根 "/"（店铺 store.html 直出）或旧 /customer.html；裸域另放 /sandbox/customer.html
  const onShopPage =
    SHOP_HOST.test(location.hostname) &&
    (location.pathname === '/' ||
      location.pathname === '/customer.html' ||
      (SHOP_BARE.test(location.hostname) && location.pathname === '/sandbox/customer.html'));

  if (window.top !== window) return;
  if (!(location.protocol === 'https:' && !location.port && onShopPage)) {
    return;
  }

  // Firefox does not support Chrome's externally_connectable. Expose a scoped
  // window.chrome.runtime.sendMessage bridge on authorized shop pages only,
  // forwarding calls over the extension's internal runtime messaging channel.
  function installExternalBridge() {
    const win = window.wrappedJSObject;
    if (!win || typeof exportFunction !== 'function') return;

    const toContentValue = (raw) => {
      if (raw === undefined || raw === null) return null;
      try {
        const json = win.JSON.stringify(raw);
        return json === undefined ? null : JSON.parse(json);
      } catch {
        return null;
      }
    };

    const toPageValue = (raw) => {
      if (raw === undefined) return undefined;
      try {
        if (typeof cloneInto === 'function') {
          return cloneInto(raw, win);
        }
      } catch {}
      try {
        return win.JSON.parse(JSON.stringify(raw));
      } catch {
        return undefined;
      }
    };

    let chromeObj = win.chrome;
    if (!chromeObj || typeof chromeObj !== 'object') {
      chromeObj = new win.Object();
      try {
        win.chrome = chromeObj;
      } catch {
        return;
      }
    }

    let runtimeObj = chromeObj.runtime;
    if (!runtimeObj || typeof runtimeObj !== 'object') {
      runtimeObj = new win.Object();
      try {
        chromeObj.runtime = runtimeObj;
      } catch {
        return;
      }
    }

    const setLastError = (msg) => {
      try {
        if (!msg) {
          delete runtimeObj.lastError;
        } else {
          const err = new win.Object();
          err.message = String(msg);
          runtimeObj.lastError = err;
        }
      } catch {}
    };

    const invokeCallback = (cb, value, errMsg) => {
      setLastError(errMsg || null);
      try {
        if (errMsg) {
          cb();
        } else {
          cb(toPageValue(value));
        }
      } finally {
        setLastError(null);
      }
    };

    const sendMessageBridge = function (extensionId, message, optionsOrCb, maybeCb) {
      let callback = null;
      if (typeof optionsOrCb === 'function') {
        callback = optionsOrCb;
      } else if (typeof maybeCb === 'function') {
        callback = maybeCb;
      }

      const targetId = String(extensionId || '');
      const accepted =
        targetId === COMPAT_EXTENSION_ID ||
        (ext?.runtime?.id && targetId === String(ext.runtime.id));

      if (!accepted) {
        const missingErr = 'Could not establish connection. Receiving end does not exist.';
        if (callback) {
          setTimeout(() => invokeCallback(callback, undefined, missingErr), 0);
          return undefined;
        }
        return new win.Promise(
          exportFunction((_resolve, reject) => {
            reject(new win.Error(missingErr));
          }, win)
        );
      }

      const payload = toContentValue(message);
      const promise = ext.runtime.sendMessage({
        type: '__GEMINI_EXTERNAL_BRIDGE__',
        payload
      });

      if (callback) {
        promise.then(
          (res) => {
            if (res && res.ok === false) {
              console.warn('[gemini-auth-helper] bridge response error:', payload?.type, res.error);
            }
            invokeCallback(callback, res, null);
          },
          (err) => {
            console.warn('[gemini-auth-helper] bridge reject:', payload?.type, err?.message || err);
            invokeCallback(callback, undefined, err?.message || 'message_failed');
          }
        );
        return undefined;
      }

      return new win.Promise(
        exportFunction((resolve, reject) => {
          promise.then(
            (res) => resolve(toPageValue(res)),
            (err) => reject(new win.Error(String(err?.message || 'message_failed')))
          );
        }, win)
      );
    };

    runtimeObj.sendMessage = exportFunction(sendMessageBridge, win);
  }

  installExternalBridge();

  const announce = (selected) =>
    window.postMessage(
      {
        type: 'GEMINI_ASSISTANT_AVAILABLE',
        product: 'GEMINI_AUTH',
        id: COMPAT_EXTENSION_ID,
        version: ext.runtime.getManifest().version,
        selected: !!selected
      },
      origin
    );

  window.addEventListener('message', (event) => {
    if (
      event.source === window &&
      event.origin === origin &&
      event.data?.type === 'GEMINI_DISCOVER_ASSISTANT'
    ) {
      announce(false);
    }
  });

  ext.runtime.onMessage.addListener((message, sender) => {
    if (sender.id === ext.runtime.id && message?.type === 'GEMINI_SELECT') {
      announce(true);
      return Promise.resolve({ ok: true });
    }
  });

  window.addEventListener('pageshow', () => announce(false));
  announce(false);
})();
