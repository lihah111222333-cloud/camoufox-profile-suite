import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import {
    attachStandardStudioContextHooks,
    getGoogleVerificationSpoofUa,
    GOOGLE_VERIF_IPAD_MINI_UA,
    GOOGLE_VERIF_IPHONE_UA
} from '../../desktop/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const EXT_DIR = path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions', 'google-qr-sms-helper');
const MANIFEST_PATH = path.join(EXT_DIR, 'manifest.json');
const BACKGROUND_PATH = path.join(EXT_DIR, 'background.js');
const CONTENT_PATH = path.join(EXT_DIR, 'content.js');
const UA_SPOOF_PATH = path.join(EXT_DIR, 'ua_spoof.js');
const RULES_PATH = path.join(EXT_DIR, 'qr-ua-rules.js');
const HUD_PATH = path.join(REPO_ROOT, 'desktop', 'browser-hud.py');
const SERVER_PATH = path.join(REPO_ROOT, 'desktop', 'server.mjs');

test('getGoogleVerificationSpoofUa: QR code pages MUST keep Desktop UA (return null)', () => {
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap/qrcode'),
        null,
        '/challenge/iap/qrcode must not spoof UA'
    );
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap/qrcode?idv_xdevice=1'),
        null,
        '/challenge/iap/qrcode with idv_xdevice=1 must not spoof UA'
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/challenge/iap/qrcode?continue=https%3A%2F%2Faccounts.google.com%2Fuplevelingstep%2Fselection%3Fidv_xdevice%3D1'
        ),
        null,
        '/challenge/iap/qrcode with nested continue must not spoof UA'
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute',
            'https://accounts.google.com/challenge/iap/qrcode'
        ),
        null,
        'Subresource with /qrcode referer must keep Desktop UA'
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo',
            { referer: 'https://accounts.google.com/challenge/iap/qrcode' }
        ),
        null,
        'Header object with /qrcode referer for subresource must keep Desktop UA'
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?source-path=%2Fchallenge%2Fiap',
            'https://accounts.google.com/v3/signin/continue'
        ),
        null,
        'Batchexecute from continue without idv_xdevice must keep Desktop UA'
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/signin/continue?plt=AKgnsbsVKBSI...',
            'https://accounts.google.com/uplevelingstep/selection?TL=AAxq8nvJSRNTAUw5sh1tyN8M0FzGVORoJ6-c-AuJ119NNgHn9CgqPcV-ksgDQTjZ'
        ),
        null,
        '/signin/continue with upleveling referer must keep Desktop UA'
    );
});

test('getGoogleVerificationSpoofUa: Navigation transition from /qrcode to SMS downgrade MUST send iPad Mini UA', () => {
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/challenge/iap?idv_xdevice=1',
            'https://accounts.google.com/challenge/iap/qrcode'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/uplevelingstep/selection?idv_xdevice=1',
            'https://accounts.google.com/challenge/iap/qrcode'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
});

test('getGoogleVerificationSpoofUa: SMS downgrade endpoints MUST return iPad Mini UA', () => {
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap?idv_xdevice=1'),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap?other=foo&idv_xdevice%3d1'),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=B4hajb&source-path=%2Fchallenge%2Fiap'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=QDvE4b&source-path=%2Fchallenge%2Fiap'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=w262nb&source-path=%2Fchallenge%2Fiap'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/uplevelingstep/selection?hl=en&idv_xdevice=1'),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/uplevelingstep/selection?hl=en'),
        null
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo',
            'https://accounts.google.com/challenge/iap?idv_xdevice=1'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo?f.sid=-1115193213185497661',
            { referer: 'https://accounts.google.com/' },
            'https://accounts.google.com/v3/signin/challenge/iap?TL=AAxq8n&idv_xdevice=1'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
});

test('getGoogleVerificationSpoofUa: QR scanning simulation & normal sign-in pages', () => {
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/devicephoneverification/begin?tl=ADG-xxx&plt=1'),
        GOOGLE_VERIF_IPHONE_UA
    );
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/signin/v2/identifier'),
        null
    );
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/ServiceLogin'),
        null
    );
});

test('extension manifest & files: zero automatic content_scripts, no ua_spoof.js, toolbar browser_action only', () => {
    assert.equal(fs.existsSync(UA_SPOOF_PATH), false, 'ua_spoof.js must be removed so Navigator.prototype is never tampered');
    const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
    assert.equal(manifest.content_scripts, undefined, 'manifest.json must not register automatic content_scripts');
    assert.ok(manifest.browser_action && manifest.browser_action.default_popup === 'popup.html');
    assert.ok(Array.isArray(manifest.permissions) && manifest.permissions.includes('activeTab'));
    assert.equal(fs.existsSync(path.join(EXT_DIR, 'popup.html')), true);
    assert.equal(fs.existsSync(path.join(EXT_DIR, 'popup.js')), true);
});

test('content.js: read-only on-demand QR extraction with zero DOM, window, prototype, or sessionStorage mutation', () => {
    const contentSource = fs.readFileSync(CONTENT_PATH, 'utf8');
    assert.equal(/wrappedJSObject|exportFunction|defineProperty|sessionStorage|google-qr-sms-helper-panel/.test(contentSource), false);

    let domMutated = false;
    let storageTouched = false;
    const mockAnchor = {
        href: 'https://g.co/verify/abc123XYZ',
        getAttribute: () => 'https://g.co/verify/abc123XYZ'
    };
    const sandbox = {
        document: {
            querySelectorAll: (sel) => (sel === 'a[href]' ? [mockAnchor] : []),
            createElement: () => ({
                width: 0,
                height: 0,
                getContext: () => null
            }),
            body: {
                appendChild: () => { domMutated = true; }
            }
        },
        sessionStorage: {
            getItem: () => { storageTouched = true; return null; },
            setItem: () => { storageTouched = true; }
        },
        window: {},
        Navigator: function Navigator() {}
    };
    const extracted = vm.runInNewContext(contentSource, sandbox);
    assert.equal(extracted, 'https://g.co/verify/abc123XYZ');
    assert.equal(domMutated, false);
    assert.equal(storageTouched, false);
    assert.deepEqual(Object.getOwnPropertyNames(sandbox.window), []);
});

function setupBackgroundEnvironment({
    mockFetch = null,
    activeTabUrl = 'https://accounts.google.com/v3/signin/challenge/iap/qrcode?TL=ADG-1&cid=1',
    qrScanResult = 'https://g.co/verify/testtoken',
    apiMode = 'callback'
} = {}) {
    let beforeSendHeadersListener = null;
    let onMessageListener = null;
    let updatedTab = null;
    // Firefox validates WebExtension arguments against its schema: a trailing callback on a
    // Promise-only API is a hard TypeError ("Incorrect argument types"), never silently ignored.
    const firefoxStrict = (name, expected) =>
        (...args) => {
            if (args.length !== expected) {
                throw new TypeError(`Incorrect argument types for ${name}.`);
            }
        };
    const tabsApi = (mode) => ({
        onRemoved: { addListener: () => {} },
        query: (...args) => {
            if (mode === 'promise') {
                firefoxStrict('tabs.query', 1)(...args);
                return Promise.resolve([{ id: 77, url: activeTabUrl }]);
            }
            const cb = args[args.length - 1];
            if (typeof cb !== 'function') throw new TypeError('chrome.tabs.query requires a callback');
            cb([{ id: 77, url: activeTabUrl }]);
            return undefined;
        },
        executeScript: (...args) => {
            if (mode === 'promise') {
                firefoxStrict('tabs.executeScript', 2)(...args);
                const details = args[1] || {};
                return Promise.resolve([details.file === 'content.js' ? qrScanResult : null]);
            }
            const cb = args[args.length - 1];
            if (typeof cb !== 'function') throw new TypeError('chrome.tabs.executeScript requires a callback');
            const details = args[1] || {};
            cb([details.file === 'content.js' ? qrScanResult : null]);
            return undefined;
        },
        update: (...args) => {
            if (mode === 'promise') {
                firefoxStrict('tabs.update', 2)(...args);
                updatedTab = { tabId: args[0], ...(args[1] || {}) };
                return Promise.resolve({ id: args[0] });
            }
            const cb = args[args.length - 1];
            if (typeof cb !== 'function') throw new TypeError('chrome.tabs.update requires a callback');
            updatedTab = { tabId: args[0], ...(args[1] || {}) };
            cb({ id: args[0] });
            return undefined;
        }
    });
    const backgroundScriptContent = fs.readFileSync(BACKGROUND_PATH, 'utf8');
    const rulesScriptContent = fs.readFileSync(RULES_PATH, 'utf8');
    const firefoxApi = {
        tabs: tabsApi('promise'),
        webRequest: {
            onBeforeSendHeaders: {
                addListener: (cb) => {
                    beforeSendHeadersListener = cb;
                }
            }
        },
        runtime: {
            lastError: null,
            onMessage: {
                addListener: (cb) => {
                    onMessageListener = cb;
                }
            }
        }
    };
    const chromeApi = {
        tabs: tabsApi('callback'),
        webRequest: firefoxApi.webRequest,
        runtime: {
            lastError: null,
            onMessage: firefoxApi.runtime.onMessage
        }
    };
    const sandbox = {
        // Firefox mode exposes `browser`; Chrome mode exposes only `chrome`.
        ...(apiMode === 'promise' ? { browser: firefoxApi } : { chrome: chromeApi }),
        fetch: mockFetch || (async () => ({ url: '', text: async () => '' })),
        URL,
        URLSearchParams,
        Set,
        Object,
        console
    };
    if (apiMode === 'promise') sandbox.chrome = chromeApi;
    // Load order matters: manifest.json lists qr-ua-rules.js before background.js.
    vm.runInNewContext(rulesScriptContent, sandbox);
    vm.runInNewContext(backgroundScriptContent, sandbox);
    return {
        beforeSendHeadersListener,
        onMessageListener,
        getUpdatedTab: () => updatedTab
    };
}

test('background.js: onBeforeSendHeaders webRequest rules & downgradeActiveTab verification', async () => {
    const mockFetch = async (url) => {
        const u = String(url);
        if (u.includes('g.co/verify/')) {
            return {
                url: 'https://accounts.google.com/devicephoneverification/begin?tl=ADG-xyz',
                text: async () => ''
            };
        }
        if (u.includes('devicephoneverification/begin')) {
            return {
                url: u,
                text: async () => '"SNlM0e":"AT_TOKEN_1","Qzxixc":"DSH_1","ADG-xyz"'
            };
        }
        if (u.includes('rpcids=MypxBd')) {
            return { url: u, text: async () => ')]}\'\n[["wrb.fr","MypxBd","[]"]]' };
        }
        if (u.includes('devicephoneverification/consent')) {
            return { url: u, text: async () => 'session=123e4567-e89b-12d3-a456-426614174000' };
        }
        if (u.includes('rpcids=YDtwf')) {
            return { url: u, text: async () => ')]}\'\n[["wrb.fr","YDtwf","[3,null,4]"]]' };
        }
        return { url: u, text: async () => '' };
    };

    const { beforeSendHeadersListener: listener, onMessageListener, getUpdatedTab } = setupBackgroundEnvironment({ mockFetch });
    assert.ok(typeof listener === 'function');
    assert.ok(typeof onMessageListener === 'function');

    assert.equal(
        listener({
            url: 'https://accounts.google.com/challenge/iap/qrcode?idv_xdevice=1',
            tabId: 42,
            requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
        }),
        undefined
    );

    assert.equal(
        listener({
            url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo',
            tabId: 42,
            requestHeaders: [
                { name: 'User-Agent', value: 'Desktop Mac' },
                { name: 'Referer', value: 'https://accounts.google.com/challenge/iap/qrcode' }
            ]
        }),
        undefined
    );

    const resIap = listener({
        url: 'https://accounts.google.com/challenge/iap?idv_xdevice=1',
        tabId: 42,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.equal(
        resIap.requestHeaders.find((h) => h.name.toLowerCase() === 'user-agent').value,
        GOOGLE_VERIF_IPAD_MINI_UA
    );

    assert.equal(
        listener({
            url: 'https://accounts.google.com/v3/signin/continue',
            tabId: 42,
            requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
        }),
        undefined
    );

    // Verify toolbar popup downgradeActiveTab end-to-end flow
    const msgResp = await new Promise((resolve) => {
        onMessageListener({ action: 'downgradeActiveTab' }, {}, resolve);
    });
    assert.equal(msgResp.ok, true);
    assert.equal(msgResp.rid, '123e4567-e89b-12d3-a456-426614174000');
    const nav = getUpdatedTab();
    assert.equal(nav.tabId, 77);
    assert.equal(nav.url, 'https://accounts.google.com/v3/signin/challenge/iap?TL=ADG-1&cid=1&idv_xdevice=1');
});

test('attachStandardStudioContextHooks: zero JS/binding injection and strict opt-in UA spoofing lifecycle', async () => {
    let routeHandler = null;
    let initScriptCalls = 0;
    let exposeFunctionCalls = 0;
    let exposeBindingCalls = 0;
    const frameNavListeners = [];

    const mockPage = {
        mainFrame: () => mockFrame,
        on: (ev, fn) => {
            if (ev === 'framenavigated') frameNavListeners.push(fn);
        }
    };
    let currentFrameUrl = 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1';
    const mockFrame = {
        url: () => currentFrameUrl,
        page: () => mockPage,
        parentFrame: () => null
    };

    const mockContext = {
        pages: () => [mockPage],
        on: () => {},
        addInitScript: async () => { initScriptCalls += 1; },
        exposeFunction: async () => { exposeFunctionCalls += 1; },
        exposeBinding: async () => { exposeBindingCalls += 1; },
        route: async (_pattern, handler) => { routeHandler = handler; }
    };

    const { downgradedPages } = await attachStandardStudioContextHooks(mockContext, {
        profileId: 'test-clean-profile',
        qrHelperEnabled: false
    });

    assert.equal(initScriptCalls, 0, 'Must NEVER call pwContext.addInitScript');
    assert.equal(exposeFunctionCalls, 0, 'Must NEVER call pwContext.exposeFunction');
    assert.equal(exposeBindingCalls, 0, 'Must NEVER call pwContext.exposeBinding');
    assert.ok(typeof routeHandler === 'function');

    // 1. Without qrHelperEnabled and without downgradedPages mark, accounts.google.com keeps native Desktop UA
    let continuedOverrides = null;
    const mockReq = {
        url: () => 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1',
        method: () => 'GET',
        resourceType: () => 'document',
        headers: () => ({ 'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:146.0) Gecko/20100101 Firefox/146.0' }),
        frame: () => mockFrame,
        isNavigationRequest: () => true
    };
    await routeHandler({
        request: () => mockReq,
        continue: async (overrides = {}) => { continuedOverrides = overrides; },
        abort: async () => {}
    });
    assert.equal(continuedOverrides?.headers, undefined, 'Default clean profile must not mutate User-Agent header');

    // 2. Once HUD/RPC marks qrPage in downgradedPages, SMS verification requests receive iPad Mini UA
    downgradedPages.add(mockPage);
    continuedOverrides = null;
    await routeHandler({
        request: () => mockReq,
        continue: async (overrides = {}) => { continuedOverrides = overrides; },
        abort: async () => {}
    });
    assert.equal(continuedOverrides?.headers?.['user-agent'], GOOGLE_VERIF_IPAD_MINI_UA);

    // 3. Navigating to /v3/signin/continue automatically clears downgradedPages so post-challenge login keeps Desktop UA
    currentFrameUrl = 'https://accounts.google.com/v3/signin/continue?TL=done';
    for (const fn of frameNavListeners) fn(mockFrame);
    assert.equal(downgradedPages.has(mockPage), false, 'Navigating to /signin/continue must clear downgradedPages');
});
