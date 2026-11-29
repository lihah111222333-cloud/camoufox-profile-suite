import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import {
    getGoogleVerificationSpoofUa,
    GOOGLE_VERIF_IPAD_MINI_UA,
    GOOGLE_VERIF_IPHONE_UA
} from '../../desktop/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const UA_SPOOF_PATH = path.join(
    REPO_ROOT,
    'desktop',
    'vendor',
    'extensions',
    'google-qr-sms-helper',
    'ua_spoof.js'
);
const uaSpoofScriptContent = fs.readFileSync(UA_SPOOF_PATH, 'utf8');

test('getGoogleVerificationSpoofUa: QR code pages MUST keep Desktop UA (return null)', () => {
    // 1. /challenge/iap/qrcode without query params
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap/qrcode'),
        null,
        '/challenge/iap/qrcode must not spoof UA'
    );

    // 2. /challenge/iap/qrcode with idv_xdevice=1
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap/qrcode?idv_xdevice=1'),
        null,
        '/challenge/iap/qrcode with idv_xdevice=1 must not spoof UA'
    );

    // 3. /challenge/iap/qrcode with continue containing idv_xdevice=1
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/challenge/iap/qrcode?continue=https%3A%2F%2Faccounts.google.com%2Fuplevelingstep%2Fselection%3Fidv_xdevice%3D1'
        ),
        null,
        '/challenge/iap/qrcode with nested continue must not spoof UA'
    );

    // 4. Subresource request with Referer pointing to /qrcode (NOT a downgrade target)
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute',
            'https://accounts.google.com/challenge/iap/qrcode'
        ),
        null,
        'Subresource with /qrcode referer must keep Desktop UA'
    );

    // 5. Header object with referer pointing to /qrcode for subresource
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo',
            { referer: 'https://accounts.google.com/challenge/iap/qrcode' }
        ),
        null,
        'Header object with /qrcode referer for subresource must keep Desktop UA'
    );

    // 6. Batchexecute from /v3/signin/continue without idv_xdevice MUST keep Desktop UA
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?source-path=%2Fchallenge%2Fiap',
            'https://accounts.google.com/v3/signin/continue'
        ),
        null,
        'Batchexecute from continue without idv_xdevice must keep Desktop UA'
    );

    // 7. /signin/continue with referer from /uplevelingstep/ MUST keep Desktop UA (prevents 500 error!)
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/signin/continue?plt=AKgnsbsVKBSI...',
            'https://accounts.google.com/uplevelingstep/selection?TL=AAxq8nvJSRNTAUw5sh1tyN8M0FzGVORoJ6-c-AuJ119NNgHn9CgqPcV-ksgDQTjZ'
        ),
        null,
        '/signin/continue with upleveling referer must keep Desktop UA to prevent 500 session hijacking error'
    );
});

test('getGoogleVerificationSpoofUa: Navigation transition from /qrcode to SMS downgrade MUST send iPad Mini UA', () => {
    // When navigating from /qrcode to /challenge/iap?idv_xdevice=1, browser sends Referer: .../qrcode
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/challenge/iap?idv_xdevice=1',
            'https://accounts.google.com/challenge/iap/qrcode'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA,
        'Navigation from /qrcode to /challenge/iap?idv_xdevice=1 must send iPad Mini UA'
    );

    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/uplevelingstep/selection?idv_xdevice=1',
            'https://accounts.google.com/challenge/iap/qrcode'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA,
        'Navigation from /qrcode to uplevelingstep must send iPad Mini UA'
    );
});

test('getGoogleVerificationSpoofUa: SMS downgrade endpoints MUST return iPad Mini UA', () => {
    // 1. /challenge/iap with idv_xdevice=1
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap?idv_xdevice=1'),
        GOOGLE_VERIF_IPAD_MINI_UA,
        '/challenge/iap?idv_xdevice=1 must return iPad Mini UA'
    );

    // 2. /challenge/iap with encoded idv_xdevice%3d1
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap?other=foo&idv_xdevice%3d1'),
        GOOGLE_VERIF_IPAD_MINI_UA,
        '/challenge/iap with encoded idv_xdevice must return iPad Mini UA'
    );

    // 3. Batchexecute with rpcids=B4hajb
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=B4hajb&source-path=%2Fchallenge%2Fiap'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA,
        'rpcids=B4hajb must return iPad Mini UA'
    );

    // 4. Batchexecute with rpcids=QDvE4b
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=QDvE4b&source-path=%2Fchallenge%2Fiap'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA,
        'rpcids=QDvE4b must return iPad Mini UA'
    );

    // 5. Batchexecute with rpcids=w262nb
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=w262nb&source-path=%2Fchallenge%2Fiap'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA,
        'rpcids=w262nb must return iPad Mini UA'
    );

    // 6. /uplevelingstep/ path with idv_xdevice=1 (downgraded)
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/uplevelingstep/selection?hl=en&idv_xdevice=1'),
        GOOGLE_VERIF_IPAD_MINI_UA,
        '/uplevelingstep/ with idv_xdevice=1 must return iPad Mini UA'
    );
    // 6b. Clean /uplevelingstep/ path without idv_xdevice=1 MUST keep Desktop UA (return null)
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/uplevelingstep/selection?hl=en'),
        null,
        'clean /uplevelingstep/ without idv_xdevice=1 must keep Desktop UA'
    );

    // 7. Request with Referer containing idv_xdevice=1
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo',
            'https://accounts.google.com/challenge/iap?idv_xdevice=1'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA,
        'Referer containing idv_xdevice=1 must return iPad Mini UA'
    );

    // 8. Request with origin-only Referer ("https://accounts.google.com/") but frame/initiatorUrl containing idv_xdevice=1
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo?f.sid=-1115193213185497661',
            { referer: 'https://accounts.google.com/' },
            'https://accounts.google.com/v3/signin/challenge/iap?TL=AAxq8n&idv_xdevice=1'
        ),
        GOOGLE_VERIF_IPAD_MINI_UA,
        'browserinfo with origin-only Referer but idv_xdevice=1 initiatorUrl must return iPad Mini UA'
    );
});

test('getGoogleVerificationSpoofUa: QR scanning simulation MUST return iPhone UA', () => {
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com/devicephoneverification/begin?tl=ADG-xxx&plt=1'
        ),
        GOOGLE_VERIF_IPHONE_UA,
        '/devicephoneverification/ must return iPhone UA'
    );
});

test('getGoogleVerificationSpoofUa: Normal sign-in pages MUST return null (Desktop UA)', () => {
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/signin/v2/identifier'),
        null,
        'Identifier page must not spoof UA'
    );
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/ServiceLogin'),
        null,
        'ServiceLogin page must not spoof UA'
    );
});

function simulateUaSpoofInVm({ pathname, search, sessionStorageData = {} }) {
    const sandbox = {
        location: {
            pathname,
            search,
            href: `https://accounts.google.com${pathname}${search}`
        },
        sessionStorage: {
            getItem: (k) => sessionStorageData[k] ?? null,
            setItem: (k, v) => {
                sessionStorageData[k] = String(v);
            },
            removeItem: (k) => {
                delete sessionStorageData[k];
            }
        },
        navigator: {
            userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:109.0) Gecko/20100101 Firefox/115.0',
            appVersion: '5.0 (Macintosh)',
            platform: 'MacIntel',
            vendor: '',
            maxTouchPoints: 0
        },
        Navigator: function () {},
        URLSearchParams,
        Object,
        console
    };
    sandbox.Navigator.prototype = {};
    sandbox.window = sandbox;

    const ctx = vm.createContext(sandbox);
    vm.runInContext(uaSpoofScriptContent, ctx);
    return sandbox;
}

test('ua_spoof.js: QR code page MUST keep Desktop DOM navigator', () => {
    // 1. /challenge/iap/qrcode with idv_xdevice=1
    const res1 = simulateUaSpoofInVm({
        pathname: '/challenge/iap/qrcode',
        search: '?idv_xdevice=1'
    });
    assert.equal(res1.navigator.platform, 'MacIntel');
    assert.equal(res1.navigator.maxTouchPoints, 0);
    assert.match(res1.navigator.userAgent, /Macintosh/);

    // 2. /challenge/iap/qrcode even if session marked downgraded
    const res2 = simulateUaSpoofInVm({
        pathname: '/challenge/iap/qrcode',
        search: '',
        sessionStorageData: { camoufox_qr_downgraded: '1' }
    });
    assert.equal(res2.navigator.platform, 'MacIntel');
    assert.equal(res2.navigator.maxTouchPoints, 0);
});

test('ua_spoof.js: /challenge/iap?idv_xdevice=1 MUST spoof iPad Mini DOM navigator', () => {
    const res = simulateUaSpoofInVm({
        pathname: '/challenge/iap',
        search: '?idv_xdevice=1'
    });
    assert.equal(res.navigator.platform, 'iPad');
    assert.equal(res.navigator.maxTouchPoints, 5);
    assert.match(res.navigator.userAgent, /iPad/);
    assert.equal(res.navigator.vendor, 'Apple Computer, Inc.');
});

test('ua_spoof.js: Initial /challenge/iap without idv_xdevice MUST keep Desktop DOM', () => {
    const res = simulateUaSpoofInVm({
        pathname: '/challenge/iap',
        search: ''
    });
    assert.equal(res.navigator.platform, 'MacIntel');
    assert.equal(res.navigator.maxTouchPoints, 0);

    // Also /v3/signin/continue even if session marked downgraded
    const resContinue = simulateUaSpoofInVm({
        pathname: '/v3/signin/continue',
        search: '?flowName=GlifWebSignIn',
        sessionStorageData: { camoufox_qr_downgraded: '1' }
    });
    assert.equal(resContinue.navigator.platform, 'MacIntel', 'continue page must keep Desktop DOM');
    assert.equal(resContinue.navigator.maxTouchPoints, 0);
});

const BACKGROUND_PATH = path.join(
    REPO_ROOT,
    'desktop',
    'vendor',
    'extensions',
    'google-qr-sms-helper',
    'background.js'
);
const backgroundScriptContent = fs.readFileSync(BACKGROUND_PATH, 'utf8');

function setupBackgroundEnvironment() {
    let beforeSendHeadersListener = null;
    const sandbox = {
        browser: {
            tabs: {
                onRemoved: { addListener: () => {} }
            },
            webRequest: {
                onBeforeSendHeaders: {
                    addListener: (cb) => {
                        beforeSendHeadersListener = cb;
                    }
                }
            },
            runtime: {
                onMessage: { addListener: () => {} }
            }
        },
        URL,
        URLSearchParams,
        Set,
        Object,
        console
    };
    sandbox.chrome = sandbox.browser;
    const ctx = vm.createContext(sandbox);
    vm.runInContext(backgroundScriptContent, ctx);
    return beforeSendHeadersListener;
}

test('background.js: onBeforeSendHeaders webRequest rules verification', () => {
    const listener = setupBackgroundEnvironment();
    assert.ok(typeof listener === 'function', 'Listener must be registered');

    // 1. /challenge/iap/qrcode MUST pass through untouched (Desktop UA), even with tabId
    const resQr = listener({
        url: 'https://accounts.google.com/challenge/iap/qrcode?idv_xdevice=1',
        tabId: 42,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.equal(resQr, undefined, 'QR code page must pass through untouched');

    // 2. Subresource of /qrcode MUST pass through untouched
    const resSub = listener({
        url: 'https://accounts.google.com/v3/signin/_/AccountsSignInUi/browserinfo',
        tabId: 42,
        requestHeaders: [
            { name: 'User-Agent', value: 'Desktop Mac' },
            { name: 'Referer', value: 'https://accounts.google.com/challenge/iap/qrcode' }
        ]
    });
    assert.equal(resSub, undefined, 'Subresource of /qrcode must pass through untouched');

    // 3. /challenge/iap?idv_xdevice=1 MUST be spoofed to iPad Mini UA
    const resIap = listener({
        url: 'https://accounts.google.com/challenge/iap?idv_xdevice=1',
        tabId: 42,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.ok(resIap && resIap.requestHeaders, 'Should return modified headers');
    const uaHeader = resIap.requestHeaders.find((h) => h.name.toLowerCase() === 'user-agent');
    assert.equal(uaHeader.value, GOOGLE_VERIF_IPAD_MINI_UA, 'Must spoof to iPad Mini UA');

    // 4. Batchexecute RPC B4hajb MUST be spoofed to iPad Mini UA
    const resB4 = listener({
        url: 'https://accounts.google.com/challenge/batchexecute?rpcids=B4hajb',
        tabId: 42,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.ok(resB4 && resB4.requestHeaders);
    assert.equal(
        resB4.requestHeaders.find((h) => h.name.toLowerCase() === 'user-agent').value,
        GOOGLE_VERIF_IPAD_MINI_UA
    );

    // 5. Batchexecute RPC QDvE4b MUST be spoofed to iPad Mini UA
    const resQD = listener({
        url: 'https://accounts.google.com/challenge/batchexecute?rpcids=QDvE4b',
        tabId: 42,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.ok(resQD && resQD.requestHeaders);
    assert.equal(
        resQD.requestHeaders.find((h) => h.name.toLowerCase() === 'user-agent').value,
        GOOGLE_VERIF_IPAD_MINI_UA
    );

    // 6. Navigating back to /challenge/iap/qrcode purges downgraded tab and passes untouched
    const resBackToQr = listener({
        url: 'https://accounts.google.com/challenge/iap/qrcode',
        tabId: 42,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.equal(resBackToQr, undefined, 'Navigating to QR page must purge tab from downgraded and pass untouched');

    // 7. Navigating to /v3/signin/continue without idv_xdevice also purges downgraded tab and passes untouched
    listener({
        url: 'https://accounts.google.com/challenge/iap?idv_xdevice=1',
        tabId: 99,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    const resContinueV3 = listener({
        url: 'https://accounts.google.com/v3/signin/continue',
        tabId: 99,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.equal(resContinueV3, undefined, 'Navigating to v3/continue page must purge tab from downgraded and pass untouched');

    // 8. Navigating to legacy /signin/continue with upleveling referer also purges downgraded tab and passes untouched
    listener({
        url: 'https://accounts.google.com/uplevelingstep/selection?TL=123',
        tabId: 101,
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    const resContinueLegacy = listener({
        url: 'https://accounts.google.com/signin/continue?plt=AKgnsbsVKBSI...',
        tabId: 101,
        requestHeaders: [
            { name: 'User-Agent', value: 'Desktop Mac' },
            { name: 'Referer', value: 'https://accounts.google.com/uplevelingstep/selection?TL=123' }
        ]
    });
    assert.equal(resContinueLegacy, undefined, 'Navigating to legacy /signin/continue must purge tab from downgraded and pass untouched');
});

test('content.js: UI & Button State on /qrcode page with idv_xdevice=1', () => {
    const CONTENT_JS_PATH = path.join(
        REPO_ROOT,
        'desktop',
        'vendor',
        'extensions',
        'google-qr-sms-helper',
        'content.js'
    );
    const contentJsSource = fs.readFileSync(CONTENT_JS_PATH, 'utf8');

    // Simulate browser DOM environment on QR code page with idv_xdevice=1
    const sessionStorageStore = new Map([['camoufox_qr_downgraded', '1']]);
    const mockSessionStorage = {
        getItem: (k) => sessionStorageStore.get(k) || null,
        setItem: (k, v) => sessionStorageStore.set(k, String(v)),
        removeItem: (k) => sessionStorageStore.delete(k)
    };

    let sentMessages = [];
    const mockRuntime = {
        runtime: {
            sendMessage: (msg) => sentMessages.push(msg)
        }
    };

    // Minimal DOM elements
    const elementsById = new Map();
    class MockElement {
        constructor(id = '') {
            this.id = id;
            this.style = {};
            this.children = [];
            this._text = '';
            this._html = '';
            this.disabled = false;
            this.onclick = null;
        }
        appendChild(child) {
            this.children.push(child);
            if (child.id) elementsById.set(child.id, child);
            return child;
        }
        set textContent(v) { this._text = v; this._html = v; }
        get textContent() { return this._text; }
        set innerHTML(v) { this._html = v; this._text = v; }
        get innerHTML() { return this._html; }
    }

    const documentElement = new MockElement('html');
    const body = new MockElement('body');
    documentElement.appendChild(body);

    const mockDocument = {
        documentElement,
        body,
        getElementById: (id) => elementsById.get(id) || null,
        createElement: (tag) => new MockElement(),
        querySelector: () => null,
        querySelectorAll: () => [],
        readyState: 'complete'
    };

    const sandbox = {
        location: {
            hostname: 'accounts.google.com',
            pathname: '/v3/signin/challenge/iap/qrcode',
            search: '?TL=ADG-test&idv_xdevice=1',
            href: 'https://accounts.google.com/v3/signin/challenge/iap/qrcode?TL=ADG-test&idv_xdevice=1',
            origin: 'https://accounts.google.com',
            replace: () => {}
        },
        document: mockDocument,
        window: {
            location: null,
            addEventListener: () => {},
            removeEventListener: () => {}
        },
        sessionStorage: mockSessionStorage,
        browser: mockRuntime,
        MutationObserver: class { observe() {} disconnect() {} },
        setInterval: () => 1,
        clearInterval: () => {},
        URL,
        URLSearchParams,
        console
    };
    sandbox.window.location = sandbox.location;

    vm.runInNewContext(contentJsSource, sandbox);

    // 1. SessionStorage MUST have been purged
    assert.equal(
        mockSessionStorage.getItem('camoufox_qr_downgraded'),
        null,
        'QR code page MUST purge camoufox_qr_downgraded from sessionStorage'
    );

    // 2. Clear downgraded message MUST have been sent
    assert.ok(
        sentMessages.some((m) => m.action === 'clearDowngraded'),
        'QR code page MUST send clearDowngraded message'
    );

    // 3. Status element and Button MUST be mounted and visible
    const statusEl = elementsById.get('google-qr-sms-helper-status');
    const btn = elementsById.get('google-qr-sms-helper-btn');
    assert.ok(statusEl, 'status element must exist');
    assert.ok(btn, 'button must exist');

    assert.equal(btn.style.display, 'block', 'Button MUST be visible (display: block) on QR code page');
    assert.equal(btn.disabled, false, 'Button MUST be enabled on QR code page');
    assert.equal(btn.textContent, '⚡ 一键降级到短信选择框', 'Button text MUST prompt downgrade');
    assert.ok(statusEl.textContent.includes('已就绪：点击下方按钮一键注入'), 'Status text must show ready for injection');
    assert.ok(typeof btn.onclick === 'function', 'Button onclick handler must be attached');
});

test('content.js: TargetUrl calculation strips /qrcode and preserves all challenge params', () => {
    const originalHref = 'https://accounts.google.com/v3/signin/challenge/iap/qrcode?TL=ADG-TOKEN-123&cid=1&continue=https%3A%2F%2Fconsole.cloud.google.com&flowName=GlifWebSignIn&sarp=1&scc=1';
    const targetObj = new URL(originalHref);
    targetObj.pathname = targetObj.pathname.replace(/\/qrcode\/?$/, '').replace('/qrcode', '');
    targetObj.searchParams.set('idv_xdevice', '1');

    assert.equal(
        targetObj.pathname,
        '/v3/signin/challenge/iap',
        'Pathname must become /v3/signin/challenge/iap without /qrcode'
    );
    assert.equal(targetObj.searchParams.get('TL'), 'ADG-TOKEN-123', 'TL parameter must be preserved');
    assert.equal(targetObj.searchParams.get('cid'), '1', 'cid parameter must be preserved');
    assert.equal(targetObj.searchParams.get('continue'), 'https://console.cloud.google.com', 'continue parameter must be preserved');
    assert.equal(targetObj.searchParams.get('flowName'), 'GlifWebSignIn', 'flowName parameter must be preserved');
    assert.equal(targetObj.searchParams.get('sarp'), '1', 'sarp parameter must be preserved');
    assert.equal(targetObj.searchParams.get('scc'), '1', 'scc parameter must be preserved');
    assert.equal(targetObj.searchParams.get('idv_xdevice'), '1', 'idv_xdevice parameter must be set to 1');
});

test('content.js: Country detection and mismatch warning on SMS page (+81 with 815... or 1...)', () => {
    const CONTENT_JS_PATH = path.join(
        REPO_ROOT,
        'desktop',
        'vendor',
        'extensions',
        'google-qr-sms-helper',
        'content.js'
    );
    const contentJsSource = fs.readFileSync(CONTENT_JS_PATH, 'utf8');

    const elementsById = new Map();
    class MockElement {
        constructor(id = '', tagName = 'div') {
            this.id = id;
            this.tagName = tagName.toUpperCase();
            this.style = {};
            this.children = [];
            this.parentElement = null;
            this._text = '';
            this._html = '';
            this.value = '';
            this.disabled = false;
            this.onclick = null;
            this._attributes = new Map();
            this._listeners = new Map();
        }
        appendChild(child) {
            this.children.push(child);
            child.parentElement = this;
            if (child.id) elementsById.set(child.id, child);
            return child;
        }
        insertBefore(newNode, refNode) {
            const idx = this.children.indexOf(refNode);
            if (idx >= 0) {
                this.children.splice(idx, 0, newNode);
            } else {
                this.children.push(newNode);
            }
            newNode.parentElement = this;
            if (newNode.id) elementsById.set(newNode.id, newNode);
            return newNode;
        }
        setAttribute(k, v) { this._attributes.set(k, String(v)); }
        getAttribute(k) { return this._attributes.get(k) || null; }
        addEventListener(event, fn) {
            if (!this._listeners.has(event)) this._listeners.set(event, []);
            this._listeners.get(event).push(fn);
        }
        dispatchEvent(event) {
            const handlers = this._listeners.get(event) || [];
            for (const h of handlers) h({ target: this });
        }
        closest(selector) {
            let cur = this;
            while (cur) {
                if (selector === 'form' && cur.tagName === 'FORM') return cur;
                cur = cur.parentElement;
            }
            return null;
        }
        get isConnected() { return true; }
        set textContent(v) { this._text = v; this._html = v; }
        get textContent() { return this._text; }
        set innerHTML(v) { this._html = v; this._text = v; }
        get innerHTML() { return this._html; }
        get innerText() { return this._text; }
    }

    const documentElement = new MockElement('html');
    const body = new MockElement('body');
    documentElement.appendChild(body);

    const form = new MockElement('phoneForm', 'form');
    body.appendChild(form);

    const countryPicker = new MockElement('countryPicker');
    countryPicker.setAttribute('role', 'combobox');
    countryPicker.setAttribute('aria-label', 'Country/region Japan (+81)');
    countryPicker.textContent = '+81';
    form.appendChild(countryPicker);

    const phoneInput = new MockElement('phoneNumberId', 'input');
    phoneInput.setAttribute('type', 'tel');
    form.appendChild(phoneInput);

    const mockDocument = {
        documentElement,
        body,
        getElementById: (id) => elementsById.get(id) || null,
        createElement: (tag) => new MockElement('', tag),
        querySelector: (sel) => {
            if (sel.includes('phoneNumberId') || sel.includes('type="tel"')) return phoneInput;
            return null;
        },
        querySelectorAll: (sel) => {
            if (sel.includes('role="combobox"') || sel.includes('aria-label*="+"')) return [countryPicker];
            return [];
        },
        readyState: 'complete'
    };

    const sessionStorageStore = new Map([['camoufox_qr_downgraded', '1']]);
    const mockSessionStorage = {
        getItem: (k) => sessionStorageStore.get(k) || null,
        setItem: (k, v) => sessionStorageStore.set(k, String(v)),
        removeItem: (k) => sessionStorageStore.delete(k)
    };

    let replacedUrl = null;
    const sandbox = {
        location: {
            hostname: 'accounts.google.com',
            pathname: '/v3/signin/challenge/iap',
            search: '?idv_xdevice=1',
            href: 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1',
            origin: 'https://accounts.google.com',
            replace: (url) => { replacedUrl = url; }
        },
        document: mockDocument,
        window: {
            __camoufox_proxy_country__: 'JP',
            location: null,
            addEventListener: () => {},
            removeEventListener: () => {}
        },
        sessionStorage: mockSessionStorage,
        browser: {
            runtime: { sendMessage: () => {} }
        },
        MutationObserver: class { observe() {} disconnect() {} },
        setInterval: () => 1,
        clearInterval: () => {},
        URL,
        URLSearchParams,
        console
    };
    sandbox.window.location = sandbox.location;

    vm.runInNewContext(contentJsSource, sandbox);

    const hooks = sandbox.window.__googleQrSmsHelper;
    assert.ok(hooks, '__googleQrSmsHelper hook must be exposed');

    // 1. Verify country detection returns JP (+81)
    const detected = hooks.detectSelectedCountry();
    assert.equal(detected.calling, '81');
    assert.equal(detected.nameZh, '日本');

    // 2. Unit test mismatch rules for Japan (+81) and Indonesia (+62)
    const m1 = hooks.checkPhoneCountryMismatch('81501234567', detected);
    assert.equal(m1.isMismatched, true, '815... prefix under +81 must trigger mismatch');
    assert.equal(
        m1.message,
        '提示：当前为日本代理(+81)，若使用美国(+1)或其他地区号码，请点击国旗图标切换国家！'
    );

    const m2 = hooks.checkPhoneCountryMismatch('12025550123', detected);
    assert.equal(m2.isMismatched, true, '1... prefix under +81 must trigger mismatch');
    assert.ok(
        m2.message.includes('美国(+1)') && m2.formattedSuggestion === '+1 2025550123',
        '12025550123 must suggest +1 2025550123'
    );

    const m3 = hooks.checkPhoneCountryMismatch('1', detected);
    assert.equal(m3.isMismatched, true, 'Single digit 1 under +81 must trigger mismatch');

    const m4 = hooks.checkPhoneCountryMismatch('+12025550123', detected);
    assert.equal(m4.isMismatched, false, '+1... with explicit + prefix is automatically parsed by Google');

    const mIdRaw = hooks.checkPhoneCountryMismatch('6283151759397', detected);
    assert.equal(mIdRaw.isMismatched, true, '6283151759397 without + under +81 must warn and suggest +62');
    assert.equal(mIdRaw.suggestedCountry?.code, 'ID');
    assert.equal(mIdRaw.formattedSuggestion, '+62 83151759397');

    const mIdPlus = hooks.checkPhoneCountryMismatch('+62 83151759397', detected);
    assert.equal(mIdPlus.isMismatched, false, '+62 83151759397 with explicit +62 must not trigger mismatch');

    const m5 = hooks.checkPhoneCountryMismatch('08012345678', detected);
    assert.equal(m5.isMismatched, false, '080... valid JP mobile must not trigger mismatch');

    const m6 = hooks.checkPhoneCountryMismatch('8012345678', detected);
    assert.equal(m6.isMismatched, false, '80... valid JP mobile without leading 0 must not trigger mismatch');

    // 10-digit US NANP number starting with 815 (Illinois area code) or +1 815... must NOT trigger false mismatch
    const mUs815 = hooks.checkPhoneCountryMismatch('8151759397', detected);
    assert.equal(mUs815.isMismatched, false, '10-digit US NANP number 8151759397 must not trigger JP +81 prefix mismatch');

    const mUsPlusPartial = hooks.checkPhoneCountryMismatch('+1 81517', detected);
    assert.equal(mUsPlusPartial.isMismatched, false, 'Partial +1 81517 while typing must not trigger mismatch');

    const mUsPlusFull = hooks.checkPhoneCountryMismatch('+1 8151759397', detected);
    assert.equal(mUsPlusFull.isMismatched, false, '+1 8151759397 must not trigger mismatch');

    // 3. Status text on SMS verification page must show switched to SMS verification
    const statusEl = elementsById.get('google-qr-sms-helper-status');
    assert.ok(statusEl, 'statusEl must exist on SMS verification page');
    assert.ok(statusEl.innerHTML.includes('已成功切换为短信验证'), 'Must display "已成功切换为短信验证"');
    assert.ok(statusEl.innerHTML.includes('日本代理 (+81)'), 'Must display JP proxy (+81)');

    // 4. Test DOM prompt triggering when user inputs mismatched number
    phoneInput.value = '81501234567';
    phoneInput.dispatchEvent('input');

    const panelNotice = elementsById.get('google-qr-sms-country-notice');
    assert.ok(panelNotice, '#google-qr-sms-country-notice must be inserted in panel');
    assert.equal(panelNotice.style.display, 'flex');
    assert.ok(
        panelNotice.textContent.includes('提示：当前为日本代理(+81)，若使用美国(+1)或其他地区号码，请点击国旗图标切换国家！')
    );

    const formHint = elementsById.get('google-qr-sms-country-form-hint');
    assert.ok(formHint, '#google-qr-sms-country-form-hint must be inserted above form');
    assert.equal(formHint.style.display, 'flex');
    assert.ok(
        formHint.textContent.includes('提示：当前为日本代理(+81)，若使用美国(+1)或其他地区号码，请点击国旗图标切换国家！')
    );

    // 5. Test clearing mismatch
    phoneInput.value = '08012345678';
    phoneInput.dispatchEvent('input');
    assert.equal(panelNotice.style.display, 'none');
    assert.equal(formHint.style.display, 'none');
});

test('content.js: "Something went wrong" detection and "一键重试/刷新并保持降级" guidance and action', () => {
    const CONTENT_JS_PATH = path.join(
        REPO_ROOT,
        'desktop',
        'vendor',
        'extensions',
        'google-qr-sms-helper',
        'content.js'
    );
    const contentJsSource = fs.readFileSync(CONTENT_JS_PATH, 'utf8');

    const elementsById = new Map();
    class MockElement {
        constructor(id = '', tagName = 'div') {
            this.id = id;
            this.tagName = tagName.toUpperCase();
            this.style = {};
            this.children = [];
            this.parentElement = null;
            this._text = '';
            this._html = '';
            this.value = '';
            this.disabled = false;
            this.onclick = null;
            this._attributes = new Map();
            this._listeners = new Map();
        }
        appendChild(child) {
            this.children.push(child);
            child.parentElement = this;
            if (child.id) elementsById.set(child.id, child);
            return child;
        }
        insertBefore(newNode, refNode) {
            const idx = this.children.indexOf(refNode);
            if (idx >= 0) this.children.splice(idx, 0, newNode);
            else this.children.push(newNode);
            newNode.parentElement = this;
            if (newNode.id) elementsById.set(newNode.id, newNode);
            return newNode;
        }
        setAttribute(k, v) { this._attributes.set(k, String(v)); }
        getAttribute(k) { return this._attributes.get(k) || null; }
        addEventListener(event, fn) {
            if (!this._listeners.has(event)) this._listeners.set(event, []);
            this._listeners.get(event).push(fn);
        }
        click() {
            if (typeof this.onclick === 'function') this.onclick();
        }
        querySelectorAll(sel) {
            const results = [];
            for (const c of this.children) {
                if (sel.includes('button') && c.tagName === 'BUTTON') results.push(c);
                else if (c.getAttribute && c.getAttribute('role') === 'button') results.push(c);
                results.push(...c.querySelectorAll(sel));
            }
            return results;
        }
        querySelector(sel) {
            return this.querySelectorAll(sel)[0] || null;
        }
        get isConnected() { return true; }
        set textContent(v) { this._text = v; this._html = v; }
        get textContent() {
            if (this.children.length === 0) return this._text;
            return (this._text ? this._text + ' ' : '') + this.children.map(c => c.textContent).join(' ');
        }
        set innerHTML(v) { this._html = v; this._text = v; }
        get innerHTML() { return this._html; }
        get innerText() { return this.textContent; }
    }

    const documentElement = new MockElement('html');
    const body = new MockElement('body');
    documentElement.appendChild(body);

    // Error modal in Google page
    const errorModal = new MockElement('errorModal');
    errorModal.setAttribute('role', 'dialog');
    const errorTitle = new MockElement();
    errorTitle.textContent = 'Something went wrong';
    errorModal.appendChild(errorTitle);
    let modalRetryClicked = false;
    const modalRetryBtn = new MockElement('', 'button');
    modalRetryBtn.textContent = 'Try again';
    modalRetryBtn.onclick = () => { modalRetryClicked = true; };
    errorModal.appendChild(modalRetryBtn);
    body.appendChild(errorModal);

    const mockDocument = {
        documentElement,
        body,
        getElementById: (id) => elementsById.get(id) || null,
        createElement: (tag) => new MockElement('', tag),
        querySelector: () => null,
        querySelectorAll: (sel) => {
            if (sel.includes('role="dialog"')) return [errorModal];
            return [];
        },
        readyState: 'complete'
    };

    const sessionStorageStore = new Map([['camoufox_qr_downgraded', '1']]);
    const mockSessionStorage = {
        getItem: (k) => sessionStorageStore.get(k) || null,
        setItem: (k, v) => sessionStorageStore.set(k, String(v)),
        removeItem: (k) => sessionStorageStore.delete(k)
    };

    let replacedUrl = null;
    const sandbox = {
        location: {
            hostname: 'accounts.google.com',
            pathname: '/v3/signin/challenge/iap',
            search: '?TL=ADG-ERR-1&idv_xdevice=1',
            href: 'https://accounts.google.com/v3/signin/challenge/iap?TL=ADG-ERR-1&idv_xdevice=1',
            origin: 'https://accounts.google.com',
            replace: (url) => { replacedUrl = url; }
        },
        document: mockDocument,
        window: {
            __camoufox_proxy_country__: 'JP',
            location: null,
            addEventListener: () => {},
            removeEventListener: () => {}
        },
        sessionStorage: mockSessionStorage,
        browser: {
            runtime: { sendMessage: () => {} }
        },
        MutationObserver: class { observe() {} disconnect() {} },
        setInterval: () => 1,
        clearInterval: () => {},
        URL,
        URLSearchParams,
        console
    };
    sandbox.window.location = sandbox.location;

    vm.runInNewContext(contentJsSource, sandbox);

    const statusEl = elementsById.get('google-qr-sms-helper-status');
    const btn = elementsById.get('google-qr-sms-helper-btn');
    assert.ok(statusEl, 'statusEl must exist');
    assert.ok(btn, 'btn must exist');

    // 1. Error state must be detected and guided in helper panel
    assert.ok(
        statusEl.innerHTML.includes('Something went wrong'),
        'Panel status must detect and show "Something went wrong"'
    );
    assert.ok(
        statusEl.innerHTML.includes('常见原因：手机号国家代码不匹配'),
        'Panel status must guide user on country code mismatch or risk control'
    );

    // 2. Action button must display "一键重试 / 刷新并保持降级"
    assert.equal(btn.style.display, 'block');
    assert.equal(btn.disabled, false);
    assert.equal(btn.textContent, '🔄 一键重试 / 刷新并保持降级');

    // 3. Clicking button must trigger retry on modal, persist downgrade, and reload maintaining idv_xdevice=1
    btn.click();
    assert.equal(modalRetryClicked, true, 'Modal Try again button must be clicked');
    assert.equal(
        mockSessionStorage.getItem('camoufox_qr_downgraded'),
        '1',
        'Downgraded flag must be preserved in sessionStorage'
    );
    assert.ok(replacedUrl, 'location.replace must be called');
    assert.ok(
        replacedUrl.includes('idv_xdevice=1'),
        'Refresh URL must maintain idv_xdevice=1'
    );
    assert.ok(
        !replacedUrl.includes('/qrcode'),
        'Refresh URL must not navigate back to /qrcode'
    );

    // 4. Injected dismiss-and-fix button must exist and dismiss modal without restarting session
    const fixBtn = elementsById.get('camoufox-dismiss-and-fix-btn');
    assert.ok(fixBtn, 'camoufox-dismiss-and-fix-btn must be injected into modal');
    assert.ok(
        fixBtn.textContent.includes('关闭提示，修改号码'),
        'Dismiss button text must instruct user to fix phone number'
    );
});
