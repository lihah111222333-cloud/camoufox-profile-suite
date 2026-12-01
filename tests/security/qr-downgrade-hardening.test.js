import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import {
    executeGoogleQrDowngradeViaApiRequest,
    getGoogleVerificationSpoofUa,
    GOOGLE_VERIF_IPAD_MINI_UA,
    GOOGLE_VERIF_IPHONE_UA,
    openSessionApiRequestContext,
    resolveSessionProxyOption
} from '../../desktop/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const EXT_DIR = path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions', 'google-qr-sms-helper');
const RULES_PATH = path.join(EXT_DIR, 'qr-ua-rules.js');
const BACKGROUND_PATH = path.join(EXT_DIR, 'background.js');
const CONTENT_PATH = path.join(EXT_DIR, 'content.js');
const MANIFEST_PATH = path.join(EXT_DIR, 'manifest.json');
const HUD_PATH = path.join(REPO_ROOT, 'desktop', 'browser-hud.py');
const SERVER_PATH = path.join(REPO_ROOT, 'desktop', 'server.mjs');

const rules = globalThis.CamoufoxQrUaRules;

function readJsonlSafe(file) {
    return fs.readFileSync(file, 'utf8');
}

function setupExtensionSandbox({
    apiMode = 'promise',
    qrScanResult = 'https://g.co/verify/token',
    activeTabUrl = 'https://accounts.google.com/challenge/iap/qrcode?TL=ADG-1&cid=1'
} = {}) {
    let beforeSendHeadersListener = null;
    let onMessageListener = null;
    let updatedTab = null;
    let updateCalls = 0;
    const activeUrl = activeTabUrl;
    // Firefox validates WebExtension arguments against its schema, so a trailing callback on a
    // Promise-only API raises "Incorrect argument types". The mocks enforce exactly that.
    const arity = (name, expected) => (...args) => {
        if (args.length !== expected) throw new TypeError(`Incorrect argument types for ${name}.`);
    };
    const makeTabs = (mode) => ({
        onRemoved: { addListener: () => {} },
        query: (...args) => {
            if (mode === 'promise') {
                arity('tabs.query', 1)(...args);
                return Promise.resolve([{ id: 91, url: activeUrl }]);
            }
            const cb = args[args.length - 1];
            if (typeof cb !== 'function') throw new TypeError('chrome.tabs.query requires a callback');
            cb([{ id: 91, url: activeUrl }]);
            return undefined;
        },
        executeScript: (...args) => {
            const details = args[1] || {};
            const result = [details.file === 'content.js' ? qrScanResult : null];
            if (mode === 'promise') {
                arity('tabs.executeScript', 2)(...args);
                return Promise.resolve(result);
            }
            const cb = args[args.length - 1];
            if (typeof cb !== 'function') throw new TypeError('chrome.tabs.executeScript requires a callback');
            cb(result);
            return undefined;
        },
        update: (...args) => {
            const record = () => {
                updateCalls += 1;
                updatedTab = { tabId: args[0], ...(args[1] || {}) };
            };
            if (mode === 'promise') {
                arity('tabs.update', 2)(...args);
                record();
                return Promise.resolve({ id: args[0] });
            }
            const cb = args[args.length - 1];
            if (typeof cb !== 'function') throw new TypeError('chrome.tabs.update requires a callback');
            record();
            cb({ id: args[0] });
            return undefined;
        }
    });
    const shared = {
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
    const firefoxApi = { tabs: makeTabs('promise'), ...shared };
    const chromeApi = { tabs: makeTabs('callback'), ...shared };
    const sandbox = {
        // Firefox exposes `browser`; Chrome exposes only `chrome`.
        ...(apiMode === 'promise' ? { browser: firefoxApi } : { chrome: chromeApi }),
        fetch: async (url) => {
            const u = String(url);
            if (u.includes('g.co/verify/')) {
                return { url: 'https://accounts.google.com/devicephoneverification/begin?tl=ADG-xyz', text: async () => '' };
            }
            if (u.includes('devicephoneverification/begin')) {
                return { url: u, text: async () => '"SNlM0e":"AT_1","Qzxixc":"DSH_1","ADG-xyz"' };
            }
            if (u.includes('devicephoneverification/consent')) {
                return { url: u, text: async () => 'session=123e4567-e89b-12d3-a456-426614174000' };
            }
            if (u.includes('rpcids=YDtwf')) {
                return { url: u, text: async () => '[3,null,4]' };
            }
            return { url: u, text: async () => '' };
        },
        URL,
        URLSearchParams,
        Set,
        Object,
        console
    };
    vm.runInNewContext(fs.readFileSync(RULES_PATH, 'utf8'), sandbox);
    vm.runInNewContext(fs.readFileSync(BACKGROUND_PATH, 'utf8'), sandbox);
    return {
        beforeSendHeadersListener,
        onMessageListener,
        getUpdatedTab: () => updatedTab,
        getUpdateCalls: () => updateCalls
    };
}

test('shared rules module is the single source of truth for both layers', () => {
    assert.ok(rules, 'qr-ua-rules.js must publish globalThis.CamoufoxQrUaRules');
    assert.equal(typeof rules.computeGoogleVerificationUa, 'function');
    assert.equal(rules.IPAD_MINI_UA, GOOGLE_VERIF_IPAD_MINI_UA);
    assert.equal(rules.IPHONE_UA, GOOGLE_VERIF_IPHONE_UA);

    const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
    assert.deepEqual(
        manifest.background.scripts,
        ['qr-ua-rules.js', 'background.js'],
        'extension must load the shared rules before background.js'
    );
    // Every background script must resolve inside the packed extension, otherwise Firefox
    // refuses to install the add-on at all (this exact path mismatch shipped once already).
    for (const script of manifest.background.scripts) {
        assert.equal(
            fs.existsSync(path.join(EXT_DIR, script)),
            true,
            `manifest background script missing on disk: ${script}`
        );
    }
    const xpiPath = path.join(EXT_DIR, '..', 'google-qr-sms-helper.xpi');
    if (fs.existsSync(xpiPath)) {
        const listing = execFileSync('/usr/bin/unzip', ['-Z1', xpiPath], { encoding: 'utf8' });
        for (const file of [...manifest.background.scripts, 'popup.html', 'content.js', 'scripts/cloudshell-open.js']) {
            assert.equal(
                listing.split('\n').includes(file),
                true,
                `packed XPI is missing ${file}`
            );
        }
    }

    const serverSource = readJsonlSafe(SERVER_PATH);
    assert.match(
        serverSource,
        /import '\.\/vendor\/extensions\/google-qr-sms-helper\/qr-ua-rules\.js';/,
        'server.mjs must import the same shared rules module'
    );
    assert.equal(
        /function getGoogleVerificationSpoofUa[\s\S]{0,600}cleanSignin/i.test(serverSource),
        false,
        'server.mjs must not keep a duplicated inline predicate'
    );

    // Server delegation must return exactly what the shared module decides.
    const matrix = [
        'https://accounts.google.com/challenge/iap/qrcode',
        'https://accounts.google.com/challenge/iap?idv_xdevice=1',
        'https://accounts.google.com/uplevelingstep/selection?idv_xdevice=1',
        'https://accounts.google.com/uplevelingstep/selection?hl=en',
        'https://accounts.google.com/devicephoneverification/begin?tl=ADG-1',
        'https://accounts.google.com/v3/signin/continue',
        'https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=B4hajb'
    ];
    for (const url of matrix) {
        assert.equal(
            getGoogleVerificationSpoofUa(url),
            rules.computeGoogleVerificationUa(url, {}),
            `delegation mismatch for ${url}`
        );
    }
});

test('downgrade redirect never re-enters the outer /uplevelingstep/selection (302 loop guard)', () => {
    const alreadyIap =
        'https://accounts.google.com/challenge/iap?TL=ADG-1&cid=1&idv_xdevice=1&continue=' +
        encodeURIComponent('https://accounts.google.com/uplevelingstep/selection?idv_xdevice=1');
    const loopTarget = rules.buildDowngradeRedirectUrl(alreadyIap);
    assert.equal(
        loopTarget.includes('/uplevelingstep/'),
        false,
        'already-inside /challenge/iap must not jump back to continue=/uplevelingstep/'
    );
    assert.ok(loopTarget.startsWith('https://accounts.google.com/challenge/iap'));
    assert.ok(loopTarget.includes('idv_xdevice=1'));
    assert.ok(loopTarget.includes('TL=ADG-1'), 'challenge TL token must survive the rewrite');
    assert.equal(loopTarget.includes('tl='), false);

    // Pre-challenge step: following `continue` is still the correct behaviour.
    const preChallenge =
        'https://accounts.google.com/signin/continue?continue=' +
        encodeURIComponent('https://accounts.google.com/uplevelingstep/selection') +
        '&TL=ADG-2';
    const followed = new URL(rules.buildDowngradeRedirectUrl(preChallenge));
    assert.equal(followed.pathname, '/uplevelingstep/selection');
    assert.equal(followed.searchParams.get('idv_xdevice'), '1');
    assert.equal(followed.searchParams.get('authuser'), '0');
    assert.equal(followed.searchParams.get('TL'), 'ADG-2');

    // A tab already inside the downgraded challenge must not be reloaded with extra parameters.
    const alreadyDowngraded = 'https://accounts.google.com/challenge/iap?idv_xdevice=1&plt=AKgn&TL=ADG-9';
    assert.equal(rules.buildDowngradeRedirectUrl(alreadyDowngraded), alreadyDowngraded);

    // QR page keeps the challenge envelope parameters Google validated.
    const qrPage =
        'https://accounts.google.com/v3/signin/challenge/iap/qrcode?TL=ADG-3&flowName=GlifWebSignIn&sarp=1&scc=1';
    const rewritten = new URL(rules.buildDowngradeRedirectUrl(qrPage));
    assert.equal(rewritten.pathname, '/v3/signin/challenge/iap');
    assert.equal(rewritten.searchParams.get('idv_xdevice'), '1');
    assert.equal(rewritten.searchParams.get('cid'), '1');
    assert.equal(rewritten.searchParams.get('flowName'), 'GlifWebSignIn');
    assert.equal(rewritten.searchParams.get('sarp'), '1');
    assert.equal(rewritten.searchParams.get('scc'), '1');
});

test('extension must not reset the downgrade state on /_/bscframe or /generate_204 subresources', () => {
    const backgroundSource = fs.readFileSync(BACKGROUND_PATH, 'utf8');
    assert.equal(
        rules.CLEAN_SIGNIN_PATH_FRAGMENTS.some((frag) => frag.includes('bscframe') || frag.includes('generate_204')),
        false,
        'subresource endpoints must not be part of the downgrade-reset list'
    );
    assert.match(
        backgroundSource,
        /details\.type === "main_frame" && qrRules\.shouldResetDowngradeState\(url\)/,
        'only main_frame navigations may reset the downgraded tab state'
    );

    const { beforeSendHeadersListener: listener } = setupExtensionSandbox();
    const ua = (headers) => headers?.requestHeaders?.find((h) => h.name.toLowerCase() === 'user-agent')?.value;

    // 1. Entering the downgraded challenge marks the tab.
    const downgraded = listener({
        url: 'https://accounts.google.com/challenge/iap?idv_xdevice=1',
        tabId: 7,
        type: 'main_frame',
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.equal(ua(downgraded), GOOGLE_VERIF_IPAD_MINI_UA);

    // 2. The bare challenge URL is only spoofed thanks to the tab mark.
    const bareSpoofed = listener({
        url: 'https://accounts.google.com/challenge/iap',
        tabId: 7,
        type: 'main_frame',
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.equal(ua(bareSpoofed), GOOGLE_VERIF_IPAD_MINI_UA);

    // 3. QR-page subresources load through the same tab and must NOT wipe the mark.
    for (const sub of [
        'https://accounts.google.com/_/bscframe',
        'https://accounts.google.com/generate_204'
    ]) {
        const res = listener({
            url: sub,
            tabId: 7,
            type: 'xmlhttprequest',
            requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
        });
        assert.equal(ua(res), undefined, `${sub} must keep the desktop UA`);
        assert.equal(
            ua(
                listener({
                    url: 'https://accounts.google.com/challenge/iap',
                    tabId: 7,
                    type: 'main_frame',
                    requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
                })
            ),
            GOOGLE_VERIF_IPAD_MINI_UA,
            `${sub} must not reset the downgraded tab state`
        );
    }

    // 4. A real navigation back into the sign-in flow does reset it.
    listener({
        url: 'https://accounts.google.com/v3/signin/continue',
        tabId: 7,
        type: 'main_frame',
        requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
    });
    assert.equal(
        listener({
            url: 'https://accounts.google.com/challenge/iap',
            tabId: 7,
            type: 'main_frame',
            requestHeaders: [{ name: 'User-Agent', value: 'Desktop Mac' }]
        }),
        undefined,
        'sign-in navigation must clear the downgraded tab state'
    );
});

test('extension already carrying the spoofed UA is left untouched (no duplicate header writes)', () => {
    const { beforeSendHeadersListener: listener } = setupExtensionSandbox();
    const res = listener({
        url: 'https://accounts.google.com/challenge/iap?idv_xdevice=1',
        tabId: 3,
        type: 'main_frame',
        requestHeaders: [{ name: 'User-Agent', value: GOOGLE_VERIF_IPAD_MINI_UA }]
    });
    assert.equal(res, undefined, 'identical UA must not be rewritten again');
});

test('popup flow works against Promise-only Firefox browser.* APIs', async () => {
    const { onMessageListener, getUpdatedTab } = setupExtensionSandbox({ apiMode: 'promise' });
    const resp = await new Promise((resolve) => {
        onMessageListener({ action: 'downgradeActiveTab' }, {}, resolve);
    });
    assert.equal(resp.ok, true);
    assert.equal(resp.rid, '123e4567-e89b-12d3-a456-426614174000');
    const nav = getUpdatedTab();
    assert.equal(nav.tabId, 91);
    assert.equal(
        nav.url,
        'https://accounts.google.com/challenge/iap?TL=ADG-1&cid=1&idv_xdevice=1',
        'redirect built by the shared rules module'
    );

    const popupSource = fs.readFileSync(path.join(EXT_DIR, 'popup.js'), 'utf8');
    assert.equal(/runtime\.lastError/.test(popupSource), true, 'popup must still surface Chrome lastError');
    assert.equal(
        /result && typeof result\.then === ['"]function['"]/.test(popupSource),
        true,
        'popup must await Promise-returning APIs'
    );
});

test('content.js falls back to SVG references and text links', () => {
    const contentSource = fs.readFileSync(CONTENT_PATH, 'utf8');
    assert.match(contentSource, /svg image/);
    assert.match(contentSource, /getAttributeNS/);
    assert.match(contentSource, /innerHTML/);

    const svgAnchor = {
        getAttribute: (name) => (name === 'href' ? 'https://g.co/verify/svg-token' : null),
        getAttributeNS: () => null
    };
    const runExtractor = (elements) => {
        const sandbox = {
            document: {
                querySelectorAll: (sel) => (typeof elements === 'function' ? elements(sel) : elements[sel] || []),
                createElement: () => ({ width: 0, height: 0, getContext: () => null }),
                body: { innerText: '' },
                documentElement: { innerHTML: '' }
            },
            window: {},
            Navigator: function Navigator() {}
        };
        return vm.runInNewContext(contentSource, sandbox);
    };

    // SVG <image href> payload (no raster decode available in the sandbox).
    assert.equal(
        runExtractor({ 'svg image': [svgAnchor] }),
        'https://g.co/verify/svg-token'
    );

    // Plain-text fallback from the "can't scan?" link.
    const textSandboxDoc = {
        querySelectorAll: () => [],
        createElement: () => ({ width: 0, height: 0, getContext: () => null }),
        body: { innerText: 'Trouble scanning? Open https://g.co/verify/text-token on this phone.' },
        documentElement: { innerHTML: '' }
    };
    const sandbox = {
        document: textSandboxDoc,
        window: {},
        Navigator: function Navigator() {}
    };
    assert.equal(vm.runInNewContext(contentSource, sandbox), 'https://g.co/verify/text-token');
});

test('server background RPCs use the profile proxy and reuse browser cookies', async () => {
    assert.equal(resolveSessionProxyOption({}), null);
    assert.deepEqual(
        resolveSessionProxyOption({ networkProxy: { host: '127.0.0.1', port: 1080, kind: 'socks5' } }),
        { server: 'socks5://127.0.0.1:1080' }
    );
    assert.deepEqual(
        resolveSessionProxyOption({ relay: { host: '127.0.0.1', port: 8811, kind: 'http' } }),
        { server: 'http://127.0.0.1:8811' }
    );
    assert.deepEqual(
        resolveSessionProxyOption({
            networkProxy: { host: 'proxy.example', port: 8080, kind: 'http', username: 'u', password: 'p' }
        }),
        { server: 'http://proxy.example:8080', username: 'u', password: 'p' }
    );

    let capturedOptions = null;
    const fakeContext = { dispose: async () => {} };
    const apiContext = await openSessionApiRequestContext({
        proxy: { server: 'socks5://127.0.0.1:1080' },
        cookieSource: { cookies: async () => [{ name: 'NID', value: 'v', domain: '.google.com', path: '/', httpOnly: true, secure: true, sameSite: 'None', expires: -1 }] },
        requestFactory: async (options) => {
            capturedOptions = options;
            return fakeContext;
        }
    });
    assert.equal(apiContext, fakeContext);
    // APIRequestContext has NO addCookies(): the jar must travel through `storageState`.
    assert.equal(typeof apiContext.addCookies, 'undefined');
    assert.deepEqual(capturedOptions.proxy, { server: 'socks5://127.0.0.1:1080' });
    assert.equal(capturedOptions.storageState.origins.length, 0);
    assert.equal(capturedOptions.storageState.cookies.length, 1);
    assert.equal(capturedOptions.storageState.cookies[0].name, 'NID');

    // A rejected cookie jar must degrade to a plain context instead of failing the downgrade.
    capturedOptions = null;
    const fallbackContext = { dispose: async () => {} };
    const fallback = await openSessionApiRequestContext({
        proxy: { server: 'http://127.0.0.1:8811' },
        cookieSource: { cookies: async () => [{ name: 'BAD', value: 'x', domain: '', path: '' }] },
        requestFactory: async (options) => {
            capturedOptions = options;
            if (options.storageState) throw new Error('bad cookie');
            return fallbackContext;
        }
    });
    assert.equal(fallback, fallbackContext);
    assert.deepEqual(capturedOptions, { proxy: { server: 'http://127.0.0.1:8811' } });

    // Without a proxy the context is created plain (direct sessions stay functional).
    capturedOptions = null;
    await openSessionApiRequestContext({
        proxy: null,
        cookieSource: { cookies: async () => [] },
        requestFactory: async (options) => {
            capturedOptions = options;
            return { dispose: async () => {} };
        }
    });
    assert.deepEqual(capturedOptions, {});
});

test('downgrade RPC chain runs through the injected proxied request context', async () => {
    const calls = [];
    const fakeApi = {
        get: async (url) => {
            calls.push({ method: 'GET', url });
            if (url.includes('devicephoneverification/begin')) {
                return { url, text: async () => '"SNlM0e":"AT_1","Qzxixc":"DSH_1","ADG-tl"' };
            }
            if (url.includes('devicephoneverification/consent')) {
                return { url, text: async () => 'session=123e4567-e89b-12d3-a456-426614174000' };
            }
            return { url, text: async () => '' };
        },
        post: async (url) => {
            calls.push({ method: 'POST', url });
            if (url.includes('rpcids=YDtwf')) {
                return { url, text: async () => '[3,null,4]' };
            }
            return { url, text: async () => 'ok' };
        }
    };

    const result = await executeGoogleQrDowngradeViaApiRequest(
        fakeApi,
        'https://accounts.google.com/devicephoneverification/begin?tl=ADG-tl'
    );
    assert.equal(result.ok, true);
    assert.equal(result.rid, '123e4567-e89b-12d3-a456-426614174000');
    assert.equal(result.tl, 'ADG-tl');
    assert.equal(calls.filter((c) => c.method === 'POST').length, 2, 'initiate + modacintro RPCs');
    assert.ok(calls.some((c) => c.url.includes('consent')));
    assert.equal(
        calls.some((c) => c.method !== 'GET' && c.method !== 'POST'),
        false
    );

    const missingApi = await executeGoogleQrDowngradeViaApiRequest(null, 'https://g.co/verify/x');
    assert.equal(missingApi.ok, false);
});

test('browser HUD surfaces concrete QR downgrade failures with a longer timeout', () => {
    const hudSource = fs.readFileSync(HUD_PATH, 'utf8');
    assert.equal(/timeout=22/.test(hudSource), false, 'the old 22s ceiling must be gone');
    assert.match(hudSource, /DEFAULT_QR_RPC_TIMEOUT = 45\.0/);
    assert.match(hudSource, /timeout=q_timeout/);
    assert.match(hudSource, /urllib\.error\.HTTPError/);
    assert.equal(
        /label = "⚠ 转换失败"\s*\n\s*self\.performSelectorOnMainThread_withObject_waitUntilDone_\("onFinishQrToSms:"/.test(hudSource),
        false,
        'errors must not collapse into a single generic label'
    );

    const probe = `
import json, re, sys
src = open(sys.argv[1], encoding="utf-8").read()
start = src.index("DEFAULT_QR_RPC_TIMEOUT")
end = src.index("class DraggableHudView")
ns = {"json": json, "os": __import__("os"), "sys": __import__("sys")}
exec(src[start:end], ns)
out = {
    "rpc_failed": ns["qr_failure_label"]({"ok": True, "result": {"ok": False, "code": "rpc_failed", "error": "服务端未返回 [3,null,4] 降级许可"}}),
    "no_qr_page": ns["qr_failure_label"]({"ok": True, "result": {"ok": False, "code": "no_qr_page", "error": "x"}}),
    "ok": ns["qr_failure_label"]({"ok": True, "result": {"ok": True, "rid": "r"}}),
    "http_error": ns["qr_failure_label"]({"ok": False, "status": 409, "message": "请先打开该环境的浏览器窗口后再执行二维码转短信"}),
    "timeout": ns["resolve_qr_rpc_timeout"]({}),
    "timeout_env": ns["resolve_qr_rpc_timeout"]({"qr_rpc_timeout": "12"})
}
print(json.dumps(out, ensure_ascii=False))
`;
    const raw = execFileSync('python3', ['-c', probe, HUD_PATH], { encoding: 'utf8' });
    const labels = JSON.parse(raw.trim());
    assert.equal(labels.ok, '✓ 已转短信');
    assert.equal(labels.rpc_failed, '⚠ 请求失败');
    assert.equal(labels.no_qr_page, '⚠ 无验证页');
    assert.match(labels.http_error, /⚠ /);
    assert.equal(labels.timeout, 45.0);
    assert.equal(labels.timeout_env, 12.0);

    execFileSync('python3', ['-m', 'py_compile', HUD_PATH], { stdio: 'ignore' });
});

test('upstream Cloud Shell entry is carried over as on-demand injection only', () => {
    const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
    assert.equal(manifest.content_scripts, undefined, 'no automatic content script may be registered');

    const openPath = path.join(EXT_DIR, 'scripts', 'cloudshell-open.js');
    const verifyPath = path.join(EXT_DIR, 'scripts', 'cloudshell-verify.js');
    assert.equal(fs.existsSync(openPath), true);
    assert.equal(fs.existsSync(verifyPath), true);

    for (const scriptPath of [openPath, verifyPath]) {
        const source = fs.readFileSync(scriptPath, 'utf8');
        assert.match(source, /console\.cloud\.google\.com/, 'must stay scoped to the Cloud console');
        // Read-only apart from the intentional click: no state injection into the page.
        assert.equal(/innerHTML\s*=/.test(source), false);
        assert.equal(/document\.write/.test(source), false);
        assert.equal(/sessionStorage|localStorage/.test(source), false);
        assert.equal(/defineProperty|wrappedJSObject|exportFunction/.test(source), false);
    }

    // The Cloud Shell opener clicks the terminal entry and reports a serializable status.
    const clicked = [];
    const openResult = vm.runInNewContext(fs.readFileSync(openPath, 'utf8'), {
        location: { hostname: 'console.cloud.google.com' },
        document: {
            querySelector: (sel) => (sel.includes('cloudshell') ? { click: () => clicked.push(sel), closest: () => null } : null)
        }
    });
    assert.deepEqual(JSON.parse(JSON.stringify(openResult)), { ok: true, clicked: 'cloud-shell' });
    assert.equal(clicked.length, 1);

    // Missing entry -> explicit reason instead of a silent no-op.
    const missing = vm.runInNewContext(fs.readFileSync(openPath, 'utf8'), {
        location: { hostname: 'console.cloud.google.com' },
        document: { querySelector: () => null }
    });
    assert.deepEqual(JSON.parse(JSON.stringify(missing)), { ok: false, reason: 'no_cloud_shell_button' });

    // The Verify clicker locates the entry by visible text / aria-label.
    const verifyClicks = [];
    const verifyResult = vm.runInNewContext(fs.readFileSync(verifyPath, 'utf8'), {
        location: { hostname: 'console.cloud.google.com' },
        document: {
            querySelectorAll: () => [
                { textContent: 'Cancel', getAttribute: () => '', click: () => {} },
                { textContent: 'Verify', getAttribute: () => '', disabled: false, click: () => verifyClicks.push('verify') }
            ]
        }
    });
    assert.deepEqual(JSON.parse(JSON.stringify(verifyResult)), { ok: true, clicked: 'verify' });
    assert.equal(verifyClicks.length, 1);

    // Popup must route the Cloud console host to those helpers.
    const popupSource = fs.readFileSync(path.join(EXT_DIR, 'popup.js'), 'utf8');
    assert.match(popupSource, /const CLOUD_CONSOLE_HOST = "console\.cloud\.google\.com"/);
    assert.match(popupSource, /scripts\/cloudshell-open\.js/);
    assert.match(popupSource, /scripts\/cloudshell-verify\.js/);
    assert.match(popupSource, /accounts\.google\.com QR challenge tab or the Cloud console/);
});

test('shared rules survive malformed input and reject look-alike hosts', () => {
    // Relative / unparsable hrefs must never throw out of the redirect builder.
    for (const href of ['/challenge/iap/qrcode?TL=1', 'challenge/iap/qrcode?TL=1', 'http://[::1', '']) {
        let out = null;
        assert.doesNotThrow(() => {
            out = rules.buildDowngradeRedirectUrl(href);
        }, `buildDowngradeRedirectUrl must not throw for ${JSON.stringify(href)}`);
        assert.equal(typeof out, 'string');
    }
    const relative = new URL(rules.buildDowngradeRedirectUrl('/challenge/iap/qrcode?TL=1'));
    assert.equal(relative.hostname, 'accounts.google.com');
    assert.equal(relative.pathname, '/challenge/iap');
    assert.equal(relative.searchParams.get('idv_xdevice'), '1');

    // `idv_xdevice` must be rewritten exactly once, never duplicated or left dangling.
    const dedup = rules.buildDowngradeRedirectUrl('https://accounts.google.com/challenge/iap?idv_xdevice=1&a=2');
    assert.equal(dedup.split('idv_xdevice').length - 1, 1);

    // Look-alike hosts (accounts.google.com.attacker.tld) must not receive the iPad UA.
    assert.equal(rules.isGoogleAccountsHost('accounts.google.com'), true);
    assert.equal(rules.isGoogleAccountsHost('ACCOUNTS.GOOGLE.COM'), true);
    assert.equal(rules.isGoogleAccountsHost('accounts.google.com.attacker.tld'), false);
    assert.equal(
        getGoogleVerificationSpoofUa(
            'https://accounts.google.com.attacker.tld/challenge/iap?idv_xdevice=1',
            null,
            '',
            {}
        ),
        null
    );
    assert.equal(
        getGoogleVerificationSpoofUa('https://accounts.google.com/challenge/iap?idv_xdevice=1'),
        GOOGLE_VERIF_IPAD_MINI_UA
    );
});

test('extension API calls cannot hang the toolbar popup forever', async () => {
    const backgroundSource = fs.readFileSync(BACKGROUND_PATH, 'utf8');
    const popupSource = fs.readFileSync(path.join(EXT_DIR, 'popup.js'), 'utf8');
    assert.match(backgroundSource, /API_CALL_TIMEOUT_MS = 15000/);
    assert.match(backgroundSource, /typeof setTimeout === ['"]function['"]/);
    assert.match(popupSource, /API_CALL_TIMEOUT_MS = 15000/);

    // Callback-style engine whose API never calls back: the watchdog must settle the popup.
    const timers = [];
    let messageListener = null;
    const sandbox = {
        chrome: {
            tabs: {
                onRemoved: { addListener: () => {} },
                query: () => undefined,
                executeScript: () => undefined,
                update: () => undefined
            },
            webRequest: { onBeforeSendHeaders: { addListener: () => {} } },
            runtime: {
                lastError: null,
                onMessage: {
                    addListener: (cb) => {
                        messageListener = cb;
                    }
                }
            }
        },
        setTimeout: (fn) => {
            timers.push(fn);
            return timers.length;
        },
        clearTimeout: () => {},
        URL,
        URLSearchParams,
        Set,
        Object,
        console
    };
    vm.runInNewContext(fs.readFileSync(RULES_PATH, 'utf8'), sandbox);
    vm.runInNewContext(backgroundSource, sandbox);
    assert.equal(timers.length, 0, 'registering listeners must not arm the watchdog');
    assert.ok(typeof messageListener === 'function');

    const response = await new Promise((resolve) => {
        messageListener({ action: 'downgradeActiveTab' }, {}, resolve);
        assert.equal(timers.length, 1, 'a watchdog timer must guard the silent call');
        timers[0]();
    });
    assert.equal(response.ok, false);
    assert.match(response.error, /did not answer within 15s/);
});

test('QR candidate sweep is bounded by a wall-clock budget', async () => {
    const serverSource = fs.readFileSync(SERVER_PATH, 'utf8');
    assert.match(serverSource, /QR_EXTRACT_BUDGET_MS = 8000/);

    const { extractGoogleQrUrlReadOnly } = await import('../../desktop/server.mjs');
    let shots = 0;
    const page = {
        screenshot: async () => Buffer.from('not a png'),
        evaluate: async (fn) => {
            const src = String(fn);
            if (src.includes('getBoundingClientRect')) {
                return Array.from({ length: 24 }, (_, i) => ({ index: i, width: 200, height: 200 }));
            }
            return null;
        },
        locator: () => ({
            nth: () => ({
                screenshot: async () => {
                    shots += 1;
                    return Buffer.from('still not a png');
                }
            })
        })
    };

    const realNow = Date.now;
    let clock = 0;
    Date.now = () => (clock += 4000);
    try {
        const result = await extractGoogleQrUrlReadOnly(page);
        assert.equal(result, null);
    } finally {
        Date.now = realNow;
    }
    assert.ok(shots > 0, 'the sweep must try at least one candidate');
    assert.ok(shots <= 3, `sweep must stop once the 8s budget is exceeded (tried ${shots})`);
});

test('downgrade retries inside the page when the Node transport is rejected', async () => {
    const { executeGoogleQrDowngradeInPage } = await import('../../desktop/server.mjs');

    const realFetch = globalThis.fetch;
    const posts = [];
    let mode = 'ok';
    globalThis.fetch = async (url, options = {}) => {
        const target = String(url);
        if ((options.method || 'GET') === 'POST') posts.push(target);
        if (mode === 'reject' && target.includes('rpcids=YDtwf')) {
            return { url: target, text: async () => '[2,null,"rejected"]' };
        }
        if (target.includes('devicephoneverification/begin')) {
            return { url: target, text: async () => '"SNlM0e":"AT_1","Qzxixc":"DSH_1","ADG-page"' };
        }
        if (target.includes('devicephoneverification/consent')) {
            return { url: target, text: async () => 'session=123e4567-e89b-12d3-a456-426614174000' };
        }
        if (target.includes('rpcids=YDtwf')) {
            return { url: target, text: async () => '[3,null,4]' };
        }
        return { url: target, text: async () => 'ok' };
    };

    try {
        const page = { evaluate: async (fn, arg) => fn(arg) };
        const ok = await executeGoogleQrDowngradeInPage(
            page,
            'https://accounts.google.com/devicephoneverification/begin?tl=ADG-page'
        );
        assert.equal(ok.ok, true);
        assert.equal(ok.transport, 'page');
        assert.equal(ok.tl, 'ADG-page');
        assert.equal(ok.rid, '123e4567-e89b-12d3-a456-426614174000');
        assert.equal(posts.length, 2, 'initiate + modacintro must run inside the page');

        mode = 'reject';
        const rejected = await executeGoogleQrDowngradeInPage(
            page,
            'https://accounts.google.com/devicephoneverification/begin?tl=ADG-page'
        );
        assert.equal(rejected.ok, false);
        assert.match(rejected.error, /\[3,null,4\]/);

        // No page / evaluate support must degrade to an explicit error, never a throw.
        const broken = await executeGoogleQrDowngradeInPage({}, 'https://g.co/verify/x');
        assert.equal(broken.ok, false);
    } finally {
        globalThis.fetch = realFetch;
    }

    // The RPC path must call the fallback with the *same-origin* URL resolved first.
    const serverSource = fs.readFileSync(SERVER_PATH, 'utf8');
    assert.match(serverSource, /const pageTarget = await resolveGoogleQrBeginUrl\(apiRequest, qrUrl\)/);
    assert.match(serverSource, /await executeGoogleQrDowngradeInPage\(qrPage, pageTarget\)/);
    assert.match(serverSource, /页内重试/);

    // A g.co short link is cross-origin inside the page (CORS NetworkError): refuse it explicitly.
    const crossOrigin = await executeGoogleQrDowngradeInPage(
        { evaluate: async (fn, arg) => fn(arg) },
        'https://g.co/verify/abc123'
    );
    assert.equal(crossOrigin.ok, false);
    assert.equal(crossOrigin.code, 'cross_origin');

    // ...and resolve it through the proxied API context instead.
    const { resolveGoogleQrBeginUrl } = await import('../../desktop/server.mjs');
    const resolvingApi = {
        get: async () => ({
            url: () => 'https://accounts.google.com/devicephoneverification/begin?tl=ADG-x',
            text: async () => ''
        })
    };
    assert.equal(
        await resolveGoogleQrBeginUrl(resolvingApi, 'https://g.co/verify/abc123'),
        'https://accounts.google.com/devicephoneverification/begin?tl=ADG-x'
    );
    assert.equal(
        await resolveGoogleQrBeginUrl(resolvingApi, 'https://accounts.google.com/devicephoneverification/begin?tl=1'),
        'https://accounts.google.com/devicephoneverification/begin?tl=1',
        'same-origin URLs pass through untouched'
    );
    assert.equal(await resolveGoogleQrBeginUrl(null, 'https://g.co/verify/abc123'), null);
});

test('verification RPC ids alone never spoof the ordinary password / TOTP steps', () => {
    const batchexecute = (rpcids, sourcePath, extra = '') =>
        `https://accounts.google.com/v3/signin/_/AccountsSignInUi/data/batchexecute?rpcids=${rpcids}&source-path=${encodeURIComponent(sourcePath)}${extra}`;

    // Ordinary sign-in steps: password, TOTP and phone-recovery pages post to the same host with
    // verification-looking ids — the UA must stay the native desktop one.
    for (const rpcid of ['B4hajb', 'QDvE4b', 'w262nb']) {
        assert.equal(
            getGoogleVerificationSpoofUa(batchexecute(rpcid, '/v3/signin/challenge/pwd'), 'https://accounts.google.com/v3/signin/challenge/pwd'),
            null,
            `${rpcid} on the password step must keep the desktop UA`
        );
        assert.equal(
            getGoogleVerificationSpoofUa(batchexecute(rpcid, '/v3/signin/challenge/totp'), 'https://accounts.google.com/v3/signin/challenge/totp'),
            null,
            `${rpcid} on the TOTP step must keep the desktop UA`
        );
        // Real verification context still spoofs.
        assert.equal(
            getGoogleVerificationSpoofUa(batchexecute(rpcid, '/challenge/iap')),
            GOOGLE_VERIF_IPAD_MINI_UA,
            `${rpcid} with an IAP source-path must spoof`
        );
    }

    // Extension layers must not resurrect the broad rule behind our back.
    for (const file of ['background.js', 'popup.js']) {
        const source = fs.readFileSync(path.join(EXT_DIR, file), 'utf8');
        assert.equal(
            /runtimeApi\.(tabs|runtime)\.[A-Za-z]+\([^)]*,\s*cb\)/.test(source),
            false,
            `${file} must never pass a trailing callback to browser.* APIs`
        );
        assert.match(source, /promiseStyleApi/, `${file} must branch on the engine API style`);
    }
});

test('hot reload: plan safety, RPC wiring, watcher opt-in and CLI helper', async () => {
    const server = await import('../../desktop/server.mjs');
    const { normalizeHotReloadPlan, isHotReloadPlanFresh, resumeHotReloadAfterBoot } = server;

    // Plans are normalised, de-duplicated and bounded.
    assert.equal(normalizeHotReloadPlan(null), null);
    assert.equal(normalizeHotReloadPlan({ profiles: [] }), null);
    const plan = normalizeHotReloadPlan({
        profiles: [' a ', 'a', 'b', ''],
        requestedAt: new Date().toISOString(),
        reason: 'watch',
        generation: 3
    });
    assert.deepEqual(plan.profiles, ['a', 'b']);
    assert.equal(plan.reason, 'watch');
    assert.equal(plan.generation, 3);
    assert.equal(normalizeHotReloadPlan({ profiles: Array.from({ length: 100 }, (_, i) => `p${i}`) }).profiles.length, 64);

    // Only recent plans may relaunch windows; stale ones are dropped (no restart loops).
    const now = Date.parse('2026-12-02T00:00:00Z');
    assert.equal(isHotReloadPlanFresh({ requestedAtMs: now - 60_000 }, now), true);
    assert.equal(isHotReloadPlanFresh({ requestedAtMs: now - 11 * 60_000 }, now), false);
    assert.equal(isHotReloadPlanFresh({ requestedAtMs: now + 5_000 }, now), false);
    assert.equal(isHotReloadPlanFresh(null, now), false);

    // Nothing persisted -> the boot hook is a no-op instead of throwing.
    const resume = await resumeHotReloadAfterBoot();
    assert.equal(resume.resumed, 0);
    assert.equal(typeof resume.skipped, 'string');

    const source = fs.readFileSync(SERVER_PATH, 'utf8');
    assert.match(source, /case 'suite_hot_reload':/);
    assert.match(source, /state\.hotReload = \{/);
    assert.match(source, /await stopManyLocalBrowserWindows\(targets\)/);
    assert.match(source, /scheduleVerifiedReload[\s\S]{0,4000}CAMOUFOX_HOT_RELOAD === '1'/);
    assert.match(source, /setTimeout\(\(\) => \{\s*void resumeHotReloadAfterBoot\(\)/, 'boot must resume the hot reload');
    // Extension sources/XPI are part of the watched signature set.
    assert.match(source, /BRIDGE_WATCHED_TREES = \[\s*'desktop\/vendor\/extensions'\s*\]/);

    const cliPath = path.join(REPO_ROOT, 'scripts', 'hot-reload.mjs');
    assert.equal(fs.existsSync(cliPath), true);
    const cliSource = fs.readFileSync(cliPath, 'utf8');
    assert.match(cliSource, /suite_hot_reload/);
    assert.match(cliSource, /--keep-backend/);
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.scripts['hot:reload'], 'node scripts/hot-reload.mjs');
    assert.ok(pkg.files.includes('scripts/hot-reload.mjs'));
});

test('extension skips tabs.update when the tab already sits on the downgraded challenge URL', async () => {
    // 1. QR page -> the shared builder produces a different URL, so exactly one navigation happens.
    const firstRun = setupExtensionSandbox({
        activeTabUrl: 'https://accounts.google.com/v3/signin/challenge/iap/qrcode?TL=ADG-1&cid=1'
    });
    const first = await new Promise((resolve) => {
        firstRun.onMessageListener({ action: 'downgradeActiveTab' }, {}, resolve);
    });
    assert.equal(first.ok, true);
    assert.equal(first.navigated, true);
    assert.equal(firstRun.getUpdateCalls(), 1);
    assert.equal(
        firstRun.getUpdatedTab().url,
        'https://accounts.google.com/v3/signin/challenge/iap?TL=ADG-1&cid=1&idv_xdevice=1'
    );

    // 2. Already downgraded tab -> identical target, so no tabs.update at all (no challenge reload).
    const alreadyDowngradedUrl = 'https://accounts.google.com/challenge/iap?idv_xdevice=1&TL=ADG-2';
    const secondRun = setupExtensionSandbox({ activeTabUrl: alreadyDowngradedUrl });
    const second = await new Promise((resolve) => {
        secondRun.onMessageListener({ action: 'downgradeActiveTab' }, {}, resolve);
    });
    assert.equal(second.ok, true);
    assert.equal(second.navigated, false);
    assert.equal(second.redirectUrl, alreadyDowngradedUrl);
    assert.equal(secondRun.getUpdateCalls(), 0, 'tabs.update must not fire for an unchanged URL');
    assert.equal(secondRun.getUpdatedTab(), null);
});
