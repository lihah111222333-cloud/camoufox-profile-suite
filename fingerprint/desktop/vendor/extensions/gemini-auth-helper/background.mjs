import { ConnectionStore, allowedReceiver, validSession } from './shop-connection.mjs';
import { customerPatterns } from './shop-domains.mjs';
import { AuthRelay } from './auth-relay.mjs';
import { selectShopTarget } from './shop-target.mjs';
import { SdkAuthTransport as NativeAuthTransport } from './sdk-auth-transport.mjs';
import { AccountMemory, cleanContext } from './account-memory.mjs';
import { readSnapshot, readAccountEmail } from './browser.mjs';
import { NormalLogin } from './normal-login.mjs';
import { factorCode } from './second-factor.mjs';
import { ext, createSessionStorage } from './ext-api.mjs';

const accounts = new AccountMemory(createSessionStorage());
const pendingContexts = new Map();
const restoring = new Map();
const restoreAttempts = new Map();
const resumeStates = new Map();
const resumeEpoch = new Map();
const connections = new ConnectionStore();
const relay = new AuthRelay();
const normalLogin = new NormalLogin(ext, readAccountEmail);
const transport = new NativeAuthTransport(ext, relay);
const receivers = new Map();
const deliveries = new Map();
const preferredTabs = new Map();
let helperWindow = null;

async function openHelper(windowId) {
  if (ext.sidePanel?.open) {
    await ext.sidePanel.open({ windowId });
    return;
  }
  if (helperWindow !== null) {
    try {
      await ext.windows.update(helperWindow, { focused: true, state: 'normal' });
      return;
    } catch {
      helperWindow = null;
    }
  }
  const win = await ext.windows.create({
    url: ext.runtime.getURL('popup.html'),
    type: 'popup',
    width: 430,
    height: 690
  });
  helperWindow = win.id;
}

const actionApi = ext.browserAction || ext.action;
if (ext.sidePanel?.setPanelBehavior) {
  ext.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
} else if (actionApi?.onClicked) {
  actionApi.onClicked.addListener((tab) => {
    if (ext.sidebarAction?.toggle) {
      try {
        const res = ext.sidebarAction.toggle();
        if (res?.catch) res.catch(() => openHelper(tab?.windowId).catch(() => {}));
        return;
      } catch {}
    }
    openHelper(tab?.windowId).catch(() => {});
  });
}

function receipt(id) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      deliveries.delete(id);
      resolve({ ok: false, error: 'delivery_timeout' });
    }, 20000);
    deliveries.set(id, (result) => {
      clearTimeout(timer);
      deliveries.delete(id);
      resolve(result);
    });
  });
}

async function closeAuthTarget(item, focusOwner = false) {
  if (item.target !== null) {
    await transport.detach(item.target);
    await ext.tabs.remove(item.target).catch(() => {});
  }
  if (focusOwner) {
    try {
      const owner = await ext.tabs.get(item.source);
      if (allowedReceiver({ tab: owner, url: owner.url, frameId: 0 })) {
        await ext.tabs.update(owner.id, { active: true });
        await ext.windows.update(owner.windowId, { focused: true });
      }
    } catch {}
  }
}

relay.onExpire = (item) => {
  closeAuthTarget(item, true).catch(() => {});
};

const diagLog = [];
function recordDiag(entry) {
  try {
    diagLog.push({ ts: new Date().toISOString(), ...entry });
    if (diagLog.length > 30) diagLog.shift();
    ext.storage?.local?.set?.({ __gemini_diag__: diagLog }).catch?.(() => {});
  } catch {}
}

async function createBlankTab(windowId) {
  try {
    return await ext.tabs.create({ active: true, windowId });
  } catch (err) {
    // Camoufox disable-extension-newtab.patch blocks tabs.create when allowAddonNewtab is false;
    // fall back to windows.create so temporary/manual loads still open an auth tab cleanly.
    recordDiag({ stage: 'tabs.create.fallback_window', err: String(err?.message || err), windowId });
    const win = await ext.windows.create({ focused: true, type: 'normal' });
    const tab = win?.tabs?.[0] || (await ext.tabs.query({ windowId: win.id }))[0];
    if (!tab) throw err;
    return tab;
  }
}

async function openAuthTarget(item, sourceWindow) {
  // Firefox rejects explicit url: 'about:blank' in tabs.create ("Illegal URL: about:blank");
  // omitting url opens a blank tab cleanly before attaching webRequest listeners and navigating.
  let tab;
  try {
    tab = await createBlankTab(sourceWindow);
  } catch (err) {
    recordDiag({ stage: 'tabs.create', err: String(err?.message || err), sourceWindow });
    throw err;
  }
  item.window = tab.windowId;
  item.target = tab.id;
  item.closed = false;
  item.detachReason = '';
  item.detachedAt = 0;
  try {
    // Prepare the task-owned SDK authorization tab before navigation.
    await transport.attach(item);
    if (relay.tasks.get(item.binding.taskId) !== item) throw Error('canceled');
    await ext.tabs.update(tab.id, { url: item.binding.url });
    recordDiag({ stage: 'openAuthTarget.ok', tabId: tab.id, windowId: tab.windowId });
  } catch (err) {
    recordDiag({ stage: 'openAuthTarget.catch', err: String(err?.message || err), tabId: tab.id });
    console.error('[gemini-auth-helper] openAuthTarget failed:', err);
    await closeAuthTarget(item);
    item.target = null;
    throw Error('open_failed');
  }
  if (relay.tasks.get(item.binding.taskId) !== item) {
    await closeAuthTarget(item);
    throw Error('canceled');
  }
}

function googleSender(sender) {
  try {
    return (
      sender.id === ext.runtime.id &&
      sender.frameId === 0 &&
      Number.isInteger(sender.tab?.id) &&
      new URL(sender.url).origin === 'https://accounts.google.com'
    );
  } catch {
    return false;
  }
}

function isHelperSender(sender) {
  const baseUrl = String(sender?.url || '').split('#')[0].split('?')[0];
  return sender?.id === ext.runtime.id && baseUrl === ext.runtime.getURL('popup.html');
}

async function connectionTarget(windowId) {
  const tabs = await ext.tabs.query({ url: customerPatterns() });
  const target = selectShopTarget(tabs, windowId, preferredTabs.get(windowId));
  const state = receivers.get(target.id);
  if (state?.ready === false && Date.now() - state.at < 6000) throw Error('page_busy');
  return target;
}

function restoreSession(sender) {
  if (restoring.has(sender.tab.id) || new URL(sender.url).hash.startsWith('#local-auth=')) return;
  const tabId = sender.tab.id;
  const epoch = resumeEpoch.get(tabId) || 0;
  const task = (async () => {
    const context = await accounts.linked(tabId, sender.tab.windowId);
    if (!context || context.shopOrigin !== new URL(sender.url).origin) return;
    if (Date.now() - (restoreAttempts.get(tabId) || 0) < 15000) return;
    restoreAttempts.set(tabId, Date.now());
    resumeStates.set(tabId, 'restoring');
    const snapshot = await readSnapshot({
      windowId: sender.tab.windowId,
      context,
      preferActive: false,
      expectedEmail: context.email
    });
    if ((resumeEpoch.get(tabId) || 0) !== epoch || receivers.get(tabId)?.ready !== true || connections.pending.has(tabId)) {
      return;
    }
    const session = {
      format: 'google-cookie-export/v1',
      source: 'google-cookie-exporter',
      email: snapshot.email,
      cookies: snapshot.cookies,
      native_clients: [
        '770921216749-kqvhihsqd63dr46o88729vktvhod06f5.apps.googleusercontent.com',
        '532713016892-ev29m8tv9gejefcvvv1o3coj5bhkc1ar.apps.googleusercontent.com'
      ]
    };
    const delivery = connections.stage(tabId, session, new URL(sender.url).origin);
    pendingContexts.set(delivery, {
      tabId,
      windowId: sender.tab.windowId,
      context: snapshot.context,
      previousConnectionId: context.connectionId,
      automatic: true
    });
  })()
    .catch((error) => {
      if ((resumeEpoch.get(tabId) || 0) === epoch) {
        resumeStates.set(
          tabId,
          ['google_cookie_missing', 'google_login_required', 'account_mismatch'].includes(error.code)
            ? 'login_required'
            : 'retry'
        );
      }
    })
    .finally(() => restoring.delete(tabId));
  restoring.set(tabId, task);
}

// Shared external message handler used both by Firefox discovery.js bridge
// (__GEMINI_EXTERNAL_BRIDGE__) and by onMessageExternal where available.
async function handleExternalMessage(message, sender) {
  if (!allowedReceiver(sender)) {
    return { ok: false, error: 'not_allowed' };
  }
  if (message?.type === 'GEMINI_PING') {
    return {
      ok: true,
      product: 'GEMINI_AUTH',
      version: ext.runtime.getManifest().version,
      auth_relay: true,
      auth_automation: true,
      reuse_tab: true,
      native_sdk_entry: true,
      native_transport: true,
      manual_browser: true,
      native_sdk_browser: true,
      native_profile_isolation: true,
      multi_phone: true,
      http_error_status: true,
      persistent_panel: true,
      delivery_ack: true,
      session_resume: true,
      password_login: true,
      normal_login: true,
      detach_resume: true
    };
  }
  if (message?.type === 'GEMINI_PAGE_READY') {
    receivers.set(sender.tab.id, { ready: message.ready === true, at: Date.now() });
    return { ok: true };
  }
  if (message?.type === 'GEMINI_SHOW_POPUP') {
    preferredTabs.set(sender.tab.windowId, sender.tab.id);
    try {
      await openHelper(sender.tab.windowId);
      return { ok: true };
    } catch {
      return { ok: false, error: 'open_toolbar' };
    }
  }
  if (message?.type === 'GEMINI_SESSION_FORGET') {
    resumeEpoch.set(sender.tab.id, (resumeEpoch.get(sender.tab.id) || 0) + 1);
    connections.remove(sender.tab.id);
    restoreAttempts.delete(sender.tab.id);
    resumeStates.delete(sender.tab.id);
    try {
      await accounts.unlink(sender.tab.id);
      return { ok: true };
    } catch {
      return { ok: false };
    }
  }
  if (message?.type === 'GEMINI_SESSION_TAKE') {
    const value = connections.take(sender, message.acknowledge === true);
    if (value.delivery_id) {
      const context = pendingContexts.get(value.delivery_id);
      value.restored = context?.automatic === true;
      if (value.restored) value.previous_connection_id = context.previousConnectionId || '';
    } else if (message.resume === true && receivers.get(sender.tab.id)?.ready === true) {
      restoreSession(sender);
    }
    if (message.resume === true && resumeStates.has(sender.tab.id)) {
      value.resume_state = resumeStates.get(sender.tab.id);
    }
    return value;
  }
  if (message?.type === 'GEMINI_SESSION_ACK') {
    const accepted = connections.acknowledge(sender, message.delivery_id, message.email, message.connected === true);
    const context = pendingContexts.get(message.delivery_id);
    pendingContexts.delete(message.delivery_id);
    if (accepted && message.connected === true && context) {
      await accounts
        .link(context.tabId, context.windowId, {
          ...context.context,
          connectionId: message.connection_id,
          shopOrigin: new URL(sender.url).origin
        })
        .catch(() => {});
      restoreAttempts.delete(context.tabId);
      resumeStates.delete(context.tabId);
    }
    if (accepted) {
      deliveries.get(message.delivery_id)?.(
        message.connected === true ? { ok: true, connected: true, email: message.email } : { ok: false, error: 'page_rejected' }
      );
    }
    return { ok: accepted };
  }
  if (['GEMINI_LOGIN_OPEN', 'GEMINI_LOGIN_RESULT', 'GEMINI_LOGIN_FOCUS', 'GEMINI_LOGIN_FINISH'].includes(message?.type)) {
    try {
      if (message.type === 'GEMINI_LOGIN_OPEN') {
        const item = await normalLogin.open(sender, message);
        return { ok: true, login_id: item.id };
      }
      const item = normalLogin.get(sender, message.login_id);
      if (!item) return { ok: false, error: 'not_found' };
      if (message.type === 'GEMINI_LOGIN_RESULT') {
        return { ok: true, ...(await normalLogin.result(item)) };
      }
      if (message.type === 'GEMINI_LOGIN_FOCUS') {
        await normalLogin.focus(item);
      } else {
        await normalLogin.finish(item, message.close !== false);
      }
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error: ['invalid_credentials', 'busy', 'canceled'].includes(error.message) ? error.message : 'open_failed'
      };
    }
  }
  if (message?.type === 'GEMINI_AUTH_OPEN') {
    let authSummary = {};
    try {
      const au = typeof message.authorization_url === 'string' ? new URL(message.authorization_url) : null;
      const ru = typeof message.redirect_uri === 'string' ? new URL(message.redirect_uri) : null;
      authSummary = {
        taskIdLen: typeof message.task_id === 'string' ? message.task_id.length : -1,
        authOrigin: au?.origin || null,
        authPath: au?.pathname || null,
        clientId: au?.searchParams?.get('client_id') || null,
        delegated: au?.searchParams?.get('delegated_client_id') || null,
        hasSysVer: !!au?.searchParams?.get('system_version'),
        redirectScheme: ru?.protocol || null,
        redirectPath: ru?.pathname || null,
        expiresAt: message.expires_at ?? null,
        nowIso: new Date().toISOString(),
        windowId: sender?.tab?.windowId ?? null
      };
    } catch (e) {
      authSummary = { parseErr: String(e?.message || e) };
    }
    recordDiag({ stage: 'GEMINI_AUTH_OPEN.recv', ...authSummary });
    try {
      const item = relay.stage(sender, { ...message, password: '', two_factor: null });
      item.password = '';
      item.twoFactor = null;
      item.automatic = false;
      if (item.callback) return { ok: true, state: 'callback_ready' };
      if (item.target !== null) {
        try {
          const tab = await ext.tabs.get(item.target);
          if (item.stage === 'transport_detached') return { ok: false, error: 'transport_detached' };
          await ext.tabs.update(tab.id, { active: true });
          await ext.windows.update(tab.windowId, { focused: true });
          return { ok: true, state: 'opened' };
        } catch {
          item.target = null;
        }
      }
      if (!item.opening) {
        item.opening = openAuthTarget(item, sender.tab.windowId).finally(() => {
          item.opening = null;
        });
      }
      await item.opening;
      recordDiag({ stage: 'GEMINI_AUTH_OPEN.ok', target: item.target });
      return { ok: true, state: 'opened' };
    } catch (error) {
      recordDiag({ stage: 'GEMINI_AUTH_OPEN.err', err: String(error?.message || error), stack: String(error?.stack || '').slice(0, 300) });
      return {
        ok: false,
        error: [
          'invalid_challenge',
          'invalid_callback',
          'invalid_credentials',
          'not_allowed',
          'busy',
          'debugger_unavailable'
        ].includes(error.message)
          ? error.message
          : 'open_failed'
      };
    }
  }
  if (message?.type === 'GEMINI_AUTH_RESUME') {
    try {
      const item = relay.get(sender, message.task_id);
      if (!item) throw Error('not_found');
      if (item.callback) return { ok: true, state: 'callback_ready' };
      if (!item.resuming) {
        item.resuming = (async () => {
          let tab = null;
          if (item.target !== null) {
            try {
              tab = await ext.tabs.get(item.target);
            } catch {
              item.target = null;
            }
          }
          item.password = '';
          item.twoFactor = null;
          item.automatic = false;
          if (tab) {
            relay.capture(item.target, tab.url);
            if (item.callback) return;
            if (new URL(tab.url).origin !== 'https://accounts.google.com') throw Error('invalid_target');
            relay.purge();
            if (relay.tasks.get(item.binding.taskId) !== item) throw Error('canceled');
            if (!transport.attached.has(item.target)) await transport.attach(item);
            if (relay.tasks.get(item.binding.taskId) !== item) {
              await transport.detach(item.target);
              throw Error('canceled');
            }
            item.stage = 'manual_required';
            item.closed = false;
            item.detachReason = '';
            item.detachedAt = 0;
            await ext.tabs.update(tab.id, { active: true });
            await ext.windows.update(tab.windowId, { focused: true });
          } else {
            await openAuthTarget(item, sender.tab.windowId);
            item.stage = 'manual_required';
          }
        })().finally(() => {
          item.resuming = null;
        });
      }
      await item.resuming;
      return { ok: true, state: item.callback ? 'callback_ready' : 'opened' };
    } catch (error) {
      return {
        ok: false,
        error: ['not_found', 'invalid_target', 'canceled'].includes(error.message)
          ? error.message
          : 'debugger_unavailable'
      };
    }
  }
  if (message?.type === 'GEMINI_AUTH_RESULT') {
    const item = relay.get(sender, message.task_id);
    if (item && item.callback) {
      return {
        ok: true,
        state: 'callback_ready',
        google_status: item.googleStatus || undefined,
        callback: item.callback || undefined,
        detach_reason: item.detachReason || undefined,
        detached_at: item.detachedAt || undefined
      };
    }
    return item
      ? {
          ok: true,
          state: item.closed ? 'window_closed' : item.stage,
          google_status: item.googleStatus || undefined,
          detach_reason: item.detachReason || undefined,
          detached_at: item.detachedAt || undefined
        }
      : { ok: false, error: 'not_found' };
  }
  if (message?.type === 'GEMINI_AUTH_FINISH') {
    const item = relay.get(sender, message.task_id);
    if (item) {
      item.password = '';
      item.twoFactor = null;
      relay.tasks.delete(message.task_id);
      closeAuthTarget(item, true).catch(() => {});
    }
    return { ok: true };
  }
  return { ok: false, error: 'unsupported_request' };
}

ext.runtime.onMessage.addListener((message, sender) => {
  if (sender.id === ext.runtime.id && message?.type === '__GEMINI_EXTERNAL_BRIDGE__') {
    return handleExternalMessage(message.payload, sender);
  }

  const helper = isHelperSender(sender);
  if (helper && message?.type === 'GEMINI_ACCOUNT_READ') {
    return accounts
      .window(message.windowId)
      .then((value) => ({ ok: true, ...value }))
      .catch(() => ({ ok: false }));
  }
  if (helper && message?.type === 'GEMINI_ACCOUNT_REMEMBER') {
    return accounts
      .remember(message.context?.windowId, message.context)
      .then(() => ({ ok: true }))
      .catch(() => ({ ok: false }));
  }

  if (message?.type === 'GEMINI_GOOGLE_CONTEXT') {
    if (googleSender(sender) && normalLogin.forTarget(sender.tab.id)) {
      return normalLogin.context(sender.tab.id, message.challenge).catch(() => ({ ok: false }));
    }
    const item = googleSender(sender) ? relay.forTarget(sender.tab.id) : null;
    if (!item) return Promise.resolve({ ok: false });
    return (async () => {
      let factor = '';
      if (message.challenge === 'totp' && item.automatic && !item.secondFactorSubmitted) {
        try {
          factor = await factorCode(item.twoFactor);
        } catch {
          relay.advance(sender.tab.id, 'manual_required');
        }
      }
      return {
        ok: true,
        email: item.email,
        password: item.automatic && !item.passwordSubmitted ? item.password : '',
        automatic: item.automatic,
        selected: item.selected,
        otherAccountSelected: item.otherAccountSelected,
        emailSubmitted: item.emailSubmitted,
        passwordSubmitted: item.passwordSubmitted,
        hasSecondFactor: !!item.twoFactor,
        secondFactorSubmitted: item.secondFactorSubmitted,
        factor_code: factor
      };
    })();
  }

  if (message?.type === 'GEMINI_GOOGLE_PROGRESS') {
    return Promise.resolve({
      ok:
        googleSender(sender) &&
        (normalLogin.advance(sender.tab.id, message.stage) || relay.advance(sender.tab.id, message.stage))
    });
  }

  if (message?.type === 'GEMINI_GOOGLE_HANDOFF') {
    if (
      sender.id === ext.runtime.id &&
      sender.frameId === 0 &&
      Number.isInteger(sender.tab?.id) &&
      sender.url === message.url
    ) {
      relay.capture(sender.tab.id, message.url);
    }
    return Promise.resolve({ ok: true });
  }

  if (!helper || message?.type !== 'GEMINI_CONNECT') return undefined;
  if (!validSession(message.session)) {
    return Promise.resolve({ ok: false, error: 'invalid_session' });
  }

  return (async () => {
    const tab = await connectionTarget(message.context?.windowId);
    const delivery = connections.stage(tab.id, message.session, new URL(tab.url).origin);
    const confirmed = receipt(delivery);
    pendingContexts.set(delivery, {
      tabId: tab.id,
      windowId: tab.windowId,
      context: cleanContext(message.context, tab.windowId) || {
        email: message.session.email,
        windowId: tab.windowId,
        capturedAt: Date.now()
      },
      automatic: false
    });
    await ext.tabs.sendMessage(tab.id, { type: 'GEMINI_SELECT' }).catch(() => {});
    await ext.tabs.update(tab.id, { active: true });
    await ext.windows.update(tab.windowId, { focused: true });
    setTimeout(() => {
      connections.remove(tab.id, delivery);
      pendingContexts.delete(delivery);
    }, 180000);
    const result = await confirmed;
    if (!result.ok) {
      connections.remove(tab.id, delivery);
      pendingContexts.delete(delivery);
    }
    return result;
  })().catch((error) => ({
    ok: false,
    error: ['page_busy', 'local_not_ready', 'shop_required'].includes(error.message)
      ? error.message
      : 'connection_failed'
  }));
});

if (ext.runtime.onMessageExternal?.addListener) {
  ext.runtime.onMessageExternal.addListener((message, sender) => handleExternalMessage(message, sender));
}

ext.tabs.onUpdated.addListener((tabId, change) => {
  if (change.url) relay.capture(tabId, change.url);
  if (change.status === 'complete' && connections.pending.has(tabId)) {
    ext.tabs.sendMessage(tabId, { type: 'GEMINI_SELECT' }).catch(() => {});
  }
});

ext.tabs.onRemoved.addListener((tabId) => {
  normalLogin.removeTab(tabId);
  connections.remove(tabId);
  accounts.close(tabId).catch(() => {});
  resumeEpoch.set(tabId, (resumeEpoch.get(tabId) || 0) + 1);
  restoreAttempts.delete(tabId);
  for (const [windowId, id] of preferredTabs) {
    if (id === tabId) preferredTabs.delete(windowId);
  }
  for (const [id, value] of pendingContexts) {
    if (value.tabId === tabId) pendingContexts.delete(id);
  }
  receivers.delete(tabId);
  for (const item of relay.tasks.values()) {
    if (item.source === tabId) closeAuthTarget(item).catch(() => {});
  }
  transport.detach(tabId).catch(() => {});
  relay.removeTab(tabId);
});
