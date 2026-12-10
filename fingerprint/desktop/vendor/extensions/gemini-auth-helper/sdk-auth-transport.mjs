import { NativeAuthTransport } from './native-auth-transport.mjs';
import { callbackCandidate } from './auth-relay.mjs';

const STRIPPED_REQUEST_HEADERS = new Set([
  'x-chrome-id-consistency-request',
  'x-chrome-connected',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-ch-ua-full-version',
  'sec-ch-ua-full-version-list',
  'sec-ch-ua-arch',
  'sec-ch-ua-model',
  'sec-ch-ua-bitness',
  'sec-ch-ua-platform-version'
]);

const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

// Match the working GEMINI transport: keep this native SDK authorization out of
// Chrome profile sign-in/sync. All other request headers remain unchanged.
export function nativeHeaders(headers) {
  if (Array.isArray(headers)) {
    return headers.filter((h) => !STRIPPED_REQUEST_HEADERS.has(String(h?.name || '').toLowerCase()));
  }
  return Object.entries(headers || {})
    .filter(([name]) => !STRIPPED_REQUEST_HEADERS.has(name.toLowerCase()))
    .map(([name, value]) => ({ name, value }));
}

export function nativeUserAgent(raw) {
  const u = new URL(raw);
  if (u.pathname !== '/embedded/setup/v2/safarivc') return null;
  const v = u.searchParams.get('system_version');
  if (!v || v.length > 32 || !/^\d+(?:\.\d+){1,3}$/.test(v)) throw Error('invalid_challenge');
  return (
    'Mozilla/5.0 (iPhone; CPU iPhone OS ' +
    v.replaceAll('.', '_') +
    ' like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1'
  );
}

export function responseCallbacks(text, binding) {
  if (typeof text !== 'string' || text.length > 3 * 1024 * 1024) return [];
  const found = new Set();
  let budget = 20000;
  function walk(v, depth) {
    if (depth > 12 || --budget < 0) return;
    if (typeof v === 'string') {
      const c = callbackCandidate(v, binding);
      if (c) {
        found.add(c);
        return;
      }
      if (/^[\[{"]/.test(v.trim())) {
        try {
          walk(JSON.parse(v), depth + 1);
        } catch {}
      }
    } else if (Array.isArray(v)) {
      for (const child of v) walk(child, depth + 1);
    } else if (v && typeof v === 'object') {
      for (const child of Object.values(v)) walk(child, depth + 1);
    }
  }
  const cleaned = text.replace(/^\)\]\}'[^\n]*\n/, '').trim();
  try {
    walk(JSON.parse(cleaned), 0);
  } catch {}
  for (const line of cleaned.split('\n')) {
    if (/^\s*[\[{]/.test(line)) {
      try {
        walk(JSON.parse(line), 0);
      } catch {}
    }
  }
  if (found.size === 0) {
    // Fallback for HTML/JS-embedded native callback URLs (e.g. SafariVCRedirect script/meta refresh).
    const unescaped = cleaned
      .replace(/\\u0026/gi, '&')
      .replace(/\\u003d/gi, '=')
      .replace(/\\u002f/gi, '/')
      .replace(/\\x26/gi, '&')
      .replace(/\\x3d/gi, '=')
      .replace(/\\\//g, '/')
      .replace(/&amp;/gi, '&');
    for (const match of unescaped.matchAll(/com\.google\.sso\.[A-Za-z0-9_-]+:\/authCallback[^\s"'<>\\]+/g)) {
      const c = callbackCandidate(match[0], binding);
      if (c) found.add(c);
    }
  }
  return [...found];
}

function isInspectableContentType(responseHeaders) {
  const ctHeader = (responseHeaders || []).find(
    (h) => String(h?.name || '').toLowerCase() === 'content-type'
  );
  if (!ctHeader || !ctHeader.value) return true;
  const ct = String(ctHeader.value).toLowerCase();
  if (/^(?:image|font|audio|video)\//.test(ct)) return false;
  if (ct.includes('application/octet-stream') || ct.includes('application/wasm')) return false;
  return true;
}

// Firefox/Camoufox native WebRequest replacement for Chromium chrome.debugger (CDP).
// Uses blocking onBeforeSendHeaders (UA + header stripping) and onHeadersReceived +
// filterResponseData (Location capture, HTTP error tracking, and non-mutating stream tee)
// confined strictly to the task-owned authorization tab.
export class SdkAuthTransport extends NativeAuthTransport {
  constructor(api, relay) {
    super(api, relay);
    this.api = api;
    this.tabAgents = new Map();

    if (api.webRequest?.onBeforeSendHeaders) {
      api.webRequest.onBeforeSendHeaders.addListener(
        (details) => this.onBeforeSendHeaders(details),
        { urls: ['https://*.google.com/*', 'http://*.google.com/*'] },
        ['blocking', 'requestHeaders']
      );
    }

    if (api.webRequest?.onHeadersReceived) {
      api.webRequest.onHeadersReceived.addListener(
        (details) => this.onHeadersReceived(details),
        {
          urls: ['https://accounts.google.com/*'],
          types: ['main_frame', 'xmlhttprequest', 'sub_frame', 'other']
        },
        ['blocking', 'responseHeaders']
      );
    }
  }

  clear(tabId) {
    this.attached.delete(tabId);
    this.tabAgents.delete(tabId);
  }

  live(item) {
    return (
      !!item &&
      this.attached.get(item.target) === item &&
      !item.callback &&
      Date.now() < item.binding.expires &&
      this.relay.forTarget(item.target) === item
    );
  }

  async attach(item) {
    const agent = nativeUserAgent(item.binding.url);
    await super.attach(item);
    if (!agent) return;
    item.nativeAttached = true;
    this.tabAgents.set(item.target, agent);
    if (!this.live(item)) {
      await this.detach(item.target);
      throw Error('canceled');
    }
  }

  async detach(tabId) {
    const item = this.attached.get(tabId);
    this.clear(tabId);
    if (item?.nativeAttached) {
      item.nativeAttached = false;
    }
  }

  capture(item, raw) {
    if (this.live(item) && typeof raw === 'string') {
      this.relay.capture(item.target, raw);
    }
  }

  onBeforeSendHeaders(details) {
    const item = this.attached.get(details.tabId);
    if (!item?.nativeAttached || !this.live(item)) return;
    const agent = this.tabAgents.get(details.tabId);
    if (!agent) return;

    const filtered = nativeHeaders(details.requestHeaders || []);
    let replacedUa = false;
    for (const h of filtered) {
      if (String(h.name || '').toLowerCase() === 'user-agent') {
        h.value = agent;
        replacedUa = true;
      }
    }
    if (!replacedUa) {
      filtered.push({ name: 'User-Agent', value: agent });
    }
    return { requestHeaders: filtered };
  }

  onHeadersReceived(details) {
    const item = this.attached.get(details.tabId);
    if (!item?.nativeAttached || !this.live(item)) return;

    let u;
    try {
      u = new URL(details.url);
    } catch {
      return;
    }
    if (u.origin !== 'https://accounts.google.com') return;

    let locationCandidate = null;
    for (const h of details.responseHeaders || []) {
      if (String(h.name || '').toLowerCase() === 'location' && h.value) {
        let resolvedLocation = h.value;
        try {
          resolvedLocation = new URL(h.value, details.url).href;
        } catch {}
        const hit = callbackCandidate(resolvedLocation, item.binding);
        if (hit) locationCandidate = hit;
        this.capture(item, resolvedLocation);
      }
    }

    if (locationCandidate && item.callback === locationCandidate) {
      // Callback already captured; cancel custom-scheme redirect so Firefox does not pop an external app prompt.
      return { cancel: true };
    }

    if (details.type === 'main_frame' && details.statusCode >= 400 && this.live(item)) {
      item.stage = 'google_request_rejected';
      item.googleStatus = details.statusCode;
      return;
    }

    if (
      details.statusCode === 200 &&
      ['main_frame', 'sub_frame', 'xmlhttprequest'].includes(details.type) &&
      isInspectableContentType(details.responseHeaders) &&
      typeof this.api.webRequest?.filterResponseData === 'function'
    ) {
      this.teeResponseBody(details.requestId, item);
    }
  }

  teeResponseBody(requestId, item) {
    let filter;
    try {
      filter = this.api.webRequest.filterResponseData(requestId);
    } catch {
      return;
    }
    const chunks = [];
    let totalBytes = 0;
    let overflowed = false;

    filter.ondata = (event) => {
      try {
        filter.write(event.data);
      } catch {}
      if (!overflowed && this.live(item)) {
        const copy = new Uint8Array(event.data.slice(0));
        totalBytes += copy.byteLength;
        if (totalBytes <= MAX_RESPONSE_BYTES) {
          chunks.push(copy);
        } else {
          overflowed = true;
          chunks.length = 0;
        }
      }
    };

    filter.onstop = () => {
      try {
        filter.close();
      } catch {}
      if (overflowed || !chunks.length || !this.live(item)) return;
      try {
        const merged = new Uint8Array(totalBytes);
        let offset = 0;
        for (const chunk of chunks) {
          merged.set(chunk, offset);
          offset += chunk.byteLength;
        }
        const text = new TextDecoder('utf-8', { fatal: false }).decode(merged);
        for (const c of responseCallbacks(text, item.binding)) {
          this.capture(item, c);
        }
      } catch {}
    };

    filter.onerror = () => {
      chunks.length = 0;
      try {
        filter.disconnect();
      } catch {}
    };
  }
}
