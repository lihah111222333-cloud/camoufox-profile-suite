// SPDX-License-Identifier: AGPL-3.0-or-later
// Isolated reproduction & regression suite for virtual camera fingerprint leaks (#9 section (c)#1):
//   (a) camera/kernel/child.sys.mjs writing window.__CAMERA_KERNEL__ and window.__CAMERA_GESTURE__ onto page window
//   (b) camera/kernel/child.sys.mjs defining own mozGetUserMedia/getUserMedia on pageWin.navigator
//   (c) camera/kernel/child.sys.mjs attaching getSettings/getCapabilities/getConstraints/applyConstraints/label
//       as own properties on MediaStreamTrack instances instead of MediaStreamTrack.prototype
//   (d) camera/kernel/child.sys.mjs _handleEnumerateDevices() returning plain objects (not MediaDeviceInfo,
//       no .toJSON()) and dropping audiooutput devices
//   (e) camera/inject/camoufox-camera.mjs exposing window.__CAMERA_* / __camoufoxPullCameraFrame__,
//       mounting <canvas aria-hidden="true"> into document.documentElement, and installing own properties
//       on navigator / navigator.mediaDevices

import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';

import { buildInitSource, installCameraInjection } from '../camera/inject/camoufox-camera.mjs';

const FAKE_PNG_B64 = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00,
    0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
]).toString('base64');

const LEAK_GLOBAL_RE = /__CAMERA_|__camoufoxPullCameraFrame__/i;

/**
 * Builds a realistic Gecko/Firefox page + Xray dual-realm harness for CamInjChild:
 * - WebIDL-style Navigator.prototype (with mozGetUserMedia & getUserMedia on prototype ONLY)
 * - WebIDL-style MediaDevices.prototype (with getUserMedia & enumerateDevices on prototype ONLY)
 * - WebIDL-style MediaStreamTrack.prototype & CanvasCaptureMediaStreamTrack subclass
 * - Brand-checked WebIDL-style MediaDeviceInfo.prototype (getters + toJSON + Symbol.toStringTag)
 */
function createGeckoCameraHarness({ nativeDevicesSpec } = {}) {
    const nativeDeviceBrands = new WeakMap();
    const nativeTrackBrands = new WeakMap();

    class MockDOMException extends Error {
        constructor(msg, name = 'DOMException') {
            super(msg);
            this.name = name;
        }
    }

    class MockOverconstrainedError extends Error {
        constructor(constraint, msg) {
            super(msg || `Overconstrained: ${constraint}`);
            this.name = 'OverconstrainedError';
            this.constraint = String(constraint || '');
        }
    }

    class MockMediaDeviceInfo {
        constructor(init) {
            nativeDeviceBrands.set(this, {
                deviceId: String(init.deviceId || ''),
                groupId: String(init.groupId || ''),
                kind: String(init.kind || ''),
                label: String(init.label || '')
            });
        }
        get deviceId() {
            const d = nativeDeviceBrands.get(this);
            if (!d) throw new TypeError("'deviceId' getter called on non-MediaDeviceInfo object");
            return d.deviceId;
        }
        get groupId() {
            const d = nativeDeviceBrands.get(this);
            if (!d) throw new TypeError("'groupId' getter called on non-MediaDeviceInfo object");
            return d.groupId;
        }
        get kind() {
            const d = nativeDeviceBrands.get(this);
            if (!d) throw new TypeError("'kind' getter called on non-MediaDeviceInfo object");
            return d.kind;
        }
        get label() {
            const d = nativeDeviceBrands.get(this);
            if (!d) throw new TypeError("'label' getter called on non-MediaDeviceInfo object");
            return d.label;
        }
        toJSON() {
            const d = nativeDeviceBrands.get(this);
            if (!d) throw new TypeError("'toJSON' called on non-MediaDeviceInfo object");
            return {
                deviceId: d.deviceId,
                kind: d.kind,
                label: d.label,
                groupId: d.groupId
            };
        }
    }
    Object.defineProperty(MockMediaDeviceInfo.prototype, Symbol.toStringTag, {
        value: 'MediaDeviceInfo',
        configurable: true
    });

    class MockMediaStreamTrack {
        constructor({ kind = 'video', id = 'native-track-0', label = 'Native Hardware Track', settings = {}, capabilities = {}, constraints = {} } = {}) {
            nativeTrackBrands.set(this, {
                kind,
                id,
                label,
                readyState: 'live',
                enabled: true,
                muted: false,
                settings: { ...settings },
                capabilities: { ...capabilities },
                constraints: { ...constraints },
                listeners: new Map()
            });
        }
        get kind() { return nativeTrackBrands.get(this).kind; }
        get id() { return nativeTrackBrands.get(this).id; }
        get label() { return nativeTrackBrands.get(this).label; }
        get readyState() { return nativeTrackBrands.get(this).readyState; }
        get enabled() { return nativeTrackBrands.get(this).enabled; }
        set enabled(v) { nativeTrackBrands.get(this).enabled = Boolean(v); }
        get muted() { return nativeTrackBrands.get(this).muted; }
        getSettings() { return { ...nativeTrackBrands.get(this).settings }; }
        getCapabilities() { return { ...nativeTrackBrands.get(this).capabilities }; }
        getConstraints() { return { ...nativeTrackBrands.get(this).constraints }; }
        applyConstraints(next) {
            nativeTrackBrands.get(this).constraints = { ...(next || {}) };
            return Promise.resolve();
        }
        stop() { nativeTrackBrands.get(this).readyState = 'ended'; }
        addEventListener(type, fn) {
            const m = nativeTrackBrands.get(this).listeners;
            if (!m.has(type)) m.set(type, new Set());
            m.get(type).add(fn);
        }
        removeEventListener(type, fn) {
            nativeTrackBrands.get(this).listeners.get(type)?.delete(fn);
        }
    }

    class MockCanvasCaptureMediaStreamTrack extends MockMediaStreamTrack {
        constructor() {
            super({
                kind: 'video',
                id: 'canvas-track-0',
                label: '',
                settings: { width: 640, height: 480, frameRate: 30 },
                capabilities: { width: { min: 1, max: 4096 }, height: { min: 1, max: 4096 } },
                constraints: {}
            });
        }
    }

    class MockMediaStream {
        constructor(tracks = []) {
            this._tracks = [...tracks];
        }
        getVideoTracks() { return this._tracks.filter((t) => t.kind === 'video'); }
        getAudioTracks() { return this._tracks.filter((t) => t.kind === 'audio'); }
        getTracks() { return [...this._tracks]; }
    }

    const defaultDevices = nativeDevicesSpec || [
        { kind: 'audioinput', deviceId: 'mic-hw-1', groupId: 'grp-audio-1', label: 'MacBook Pro Microphone' },
        { kind: 'audiooutput', deviceId: 'spk-hw-1', groupId: 'grp-audio-1', label: 'MacBook Pro Speakers' },
        { kind: 'videoinput', deviceId: 'cam-hw-real', groupId: 'grp-cam-real', label: 'Real Built-in Camera' }
    ];

    class MockMediaDevices {}
    MockMediaDevices.prototype.getUserMedia = function getUserMedia(_constraints) {
        return Promise.reject(new MockDOMException('native hardware blocked in test', 'NotFoundError'));
    };
    MockMediaDevices.prototype.enumerateDevices = function enumerateDevices() {
        return Promise.resolve(defaultDevices.map((spec) => new MockMediaDeviceInfo(spec)));
    };

    class MockNavigator {}
    MockNavigator.prototype.getUserMedia = function getUserMedia(_c, _ok, err) {
        if (typeof err === 'function') err(new MockDOMException('native legacy blocked', 'NotFoundError'));
    };
    MockNavigator.prototype.mozGetUserMedia = function mozGetUserMedia(_c, _ok, err) {
        if (typeof err === 'function') err(new MockDOMException('native moz legacy blocked', 'NotFoundError'));
    };
    const mediaDevicesInst = new MockMediaDevices();
    Object.defineProperty(MockNavigator.prototype, 'mediaDevices', {
        get() { return mediaDevicesInst; },
        enumerable: true,
        configurable: true
    });
    const navigatorInst = new MockNavigator();

    const RealmObject = Object.assign(function RealmObject(...a) { return Object(...a); }, {
        defineProperty: Object.defineProperty,
        defineProperties: Object.defineProperties,
        getOwnPropertyDescriptor: Object.getOwnPropertyDescriptor,
        getOwnPropertyNames: Object.getOwnPropertyNames,
        getPrototypeOf: Object.getPrototypeOf,
        setPrototypeOf: Object.setPrototypeOf,
        keys: Object.keys,
        entries: Object.entries,
        values: Object.values,
        assign: Object.assign,
        create: Object.create,
        freeze: Object.freeze
    });

    const pageWin = {
        Object: RealmObject,
        Array,
        Promise,
        Function,
        Error,
        TypeError,
        DOMException: MockDOMException,
        OverconstrainedError: MockOverconstrainedError,
        MediaStream: MockMediaStream,
        MediaStreamTrack: MockMediaStreamTrack,
        CanvasCaptureMediaStreamTrack: MockCanvasCaptureMediaStreamTrack,
        MediaDeviceInfo: MockMediaDeviceInfo,
        MediaDevices: MockMediaDevices,
        Navigator: MockNavigator,
        navigator: navigatorInst,
        Uint8ClampedArray,
        Uint8Array,
        ImageData: class { constructor(d, w, h) { this.data = d; this.width = w; this.height = h; } }
    };

    const appendedNodes = [];
    const doc = {
        hidden: false,
        documentElement: {
            appendChild(node) {
                node.isConnected = true;
                appendedNodes.push(node);
                return node;
            }
        },
        body: {
            appendChild(node) {
                node.isConnected = true;
                appendedNodes.push(node);
                return node;
            }
        },
        createElement(tag) {
            if (tag === 'canvas') {
                return {
                    tagName: 'CANVAS',
                    width: 640,
                    height: 480,
                    isConnected: false,
                    style: {},
                    attributes: {},
                    setAttribute(k, v) { this.attributes[k] = v; },
                    getContext: () => ({
                        save() {},
                        restore() {},
                        fillRect() {},
                        drawImage() {},
                        putImageData() {},
                        getImageData: (_x, _y, w, h) => ({
                            data: new Uint8ClampedArray(Math.max(1, w) * Math.max(1, h) * 4).fill(80)
                        })
                    }),
                    captureStream: () => new MockMediaStream([new MockCanvasCaptureMediaStreamTrack()])
                };
            }
            return {};
        },
        addEventListener() {},
        removeEventListener() {}
    };

    const xrayWin = {
        wrappedJSObject: pageWin,
        location: { href: 'https://kyc.example.test/camera-check' },
        document: doc,
        performance: { now: () => performance.now() },
        crypto: { getRandomValues: (a) => a.fill(3) },
        Blob,
        ImageData: pageWin.ImageData,
        MediaDevices: MockMediaDevices,
        navigator: new MockNavigator(),
        setTimeout: (fn, ms) => setTimeout(fn, ms),
        clearTimeout: (id) => clearTimeout(id),
        requestAnimationFrame: () => 1,
        cancelAnimationFrame: () => {},
        addEventListener() {},
        removeEventListener() {}
    };

    return {
        pageWin,
        xrayWin,
        appendedNodes,
        MockMediaStreamTrack,
        MockMediaDeviceInfo
    };
}

async function withMockedGeckoEnv(fn) {
    const prev = {
        JSWindowActorChild: globalThis.JSWindowActorChild,
        Services: globalThis.Services,
        Cu: globalThis.Cu
    };
    const sentMessages = [];
    globalThis.JSWindowActorChild = class {
        sendAsyncMessage(name, data) { sentMessages.push({ name, data }); }
        async sendQuery() { return null; }
    };
    globalThis.Services = {
        prefs: {
            getBoolPref: (k, d = false) => {
                if (k === 'camoufox.camera.enabled') return true;
                if (k === 'camoufox.camera.realProbe') return false;
                return d;
            },
            getIntPref: (_k, d = 0) => d,
            getStringPref: (k, d = '') => {
                if (k === 'camoufox.camera.mode') return 'pack';
                if (k === 'camoufox.camera.label') return 'FaceTime HD Camera';
                return d;
            }
        }
    };
    globalThis.Cu = {
        exportFunction: (f) => f,
        cloneInto: (v) => {
            if (v instanceof Uint8ClampedArray) return new Uint8ClampedArray(v);
            if (v instanceof Uint8Array) return new Uint8Array(v);
            if (v && typeof v === 'object') {
                if (Array.isArray(v)) return v.slice();
                return { ...v };
            }
            return v;
        },
        waiveXrays: (v) => v,
        unwaiveXrays: (v) => v
    };
    try {
        const mod = await import(`../camera/kernel/child.sys.mjs?swarm-leak=${Date.now()}-${Math.random()}`);
        return await fn({ CamInjChild: mod.CamInjChild, sentMessages });
    } finally {
        globalThis.JSWindowActorChild = prev.JSWindowActorChild;
        globalThis.Services = prev.Services;
        globalThis.Cu = prev.Cu;
    }
}

test('Leak (a): CamInjChild never exposes __CAMERA_KERNEL__ or __CAMERA_GESTURE__ onto page window', async () => {
    await withMockedGeckoEnv(async ({ CamInjChild }) => {
        const { pageWin, xrayWin } = createGeckoCameraHarness();
        const child = new CamInjChild();
        Object.defineProperty(child, 'contentWindow', { value: xrayWin, configurable: true });
        Object.defineProperty(child, 'manager', { value: { innerWindowId: 7001 }, configurable: true });

        try {
            child._maybeInstall(true);
            child._cfg.realProbe = false;
            child._paintCurrentFrame = () => true;
            child._startDrawLoop = () => {};
            child._markReady();
            child._publishKernelDiag(true);

            await pageWin.navigator.mediaDevices.getUserMedia({ video: true });

            const leakedPageKeys = Object.getOwnPropertyNames(pageWin).filter((k) => LEAK_GLOBAL_RE.test(k));
            assert.deepEqual(
                leakedPageKeys,
                [],
                `page window must not expose camera globals, found: ${leakedPageKeys.join(', ')}`
            );
            assert.equal('__CAMERA_KERNEL__' in pageWin, false, '__CAMERA_KERNEL__ must not exist on page window');
            assert.equal('__CAMERA_GESTURE__' in pageWin, false, '__CAMERA_GESTURE__ must not exist on page window');

            // Privileged actor state & IPC messaging remain fully intact
            assert.equal(child._kernelDiag.ok, true);
            assert.equal(child._kernelDiag.streamIssued, true);
            assert.equal(child._triggerAction('reset'), true);
        } finally {
            child.didDestroy();
        }
    });
});

test('Leak (b): CamInjChild patches Navigator.prototype without polluting navigator own properties', async () => {
    await withMockedGeckoEnv(async ({ CamInjChild }) => {
        const { pageWin, xrayWin } = createGeckoCameraHarness();
        const child = new CamInjChild();
        Object.defineProperty(child, 'contentWindow', { value: xrayWin, configurable: true });
        Object.defineProperty(child, 'manager', { value: { innerWindowId: 7002 }, configurable: true });

        const navOwnBefore = Object.getOwnPropertyNames(pageWin.navigator);
        const mdOwnBefore = Object.getOwnPropertyNames(pageWin.navigator.mediaDevices);

        try {
            child._maybeInstall(true);
            child._cfg.realProbe = false;
            child._paintCurrentFrame = () => true;
            child._startDrawLoop = () => {};
            child._markReady();

            const navOwnAfter = Object.getOwnPropertyNames(pageWin.navigator);
            const mdOwnAfter = Object.getOwnPropertyNames(pageWin.navigator.mediaDevices);

            assert.deepEqual(
                navOwnAfter,
                navOwnBefore,
                `navigator own properties must not be polluted: before=${JSON.stringify(navOwnBefore)}, after=${JSON.stringify(navOwnAfter)}`
            );
            assert.equal(
                Object.getOwnPropertyDescriptor(pageWin.navigator, 'mozGetUserMedia'),
                undefined,
                'mozGetUserMedia must NOT be an own property on navigator'
            );
            assert.equal(
                Object.getOwnPropertyDescriptor(pageWin.navigator, 'getUserMedia'),
                undefined,
                'getUserMedia must NOT be an own property on navigator'
            );
            assert.deepEqual(
                mdOwnAfter,
                mdOwnBefore,
                `navigator.mediaDevices own properties must not be polluted: after=${JSON.stringify(mdOwnAfter)}`
            );

            // Legacy callback API still works via Navigator.prototype
            const legacyStream = await new Promise((resolve, reject) => {
                pageWin.navigator.mozGetUserMedia({ video: true }, resolve, reject);
            });
            assert.equal(legacyStream.getVideoTracks().length, 1);
        } finally {
            child.didDestroy();
        }
    });
});

test('Leak (c): CamInjChild patches MediaStreamTrack.prototype via WeakMap with zero own track properties', async () => {
    await withMockedGeckoEnv(async ({ CamInjChild }) => {
        const { pageWin, xrayWin, MockMediaStreamTrack } = createGeckoCameraHarness();
        const child = new CamInjChild();
        Object.defineProperty(child, 'contentWindow', { value: xrayWin, configurable: true });
        Object.defineProperty(child, 'manager', { value: { innerWindowId: 7003 }, configurable: true });

        try {
            child._maybeInstall(true);
            child._cfg.realProbe = false;
            child._cfg.maxWidth = 1280;
            child._cfg.maxHeight = 720;
            child._cfg.maxFps = 30;
            child._paintCurrentFrame = () => true;
            child._startDrawLoop = () => {};
            child._markReady();

            const stream = await pageWin.navigator.mediaDevices.getUserMedia({
                video: { width: { ideal: 960 }, height: { ideal: 720 }, frameRate: { exact: 24 } }
            });
            const track = stream.getVideoTracks()[0];
            assert.ok(track instanceof pageWin.MediaStreamTrack);

            for (const prop of ['getSettings', 'getCapabilities', 'getConstraints', 'applyConstraints', 'label']) {
                assert.equal(
                    Object.getOwnPropertyDescriptor(track, prop),
                    undefined,
                    `MediaStreamTrack instance must NOT have own property "${prop}"`
                );
            }

            // Functional checks through MediaStreamTrack.prototype
            assert.equal(track.label, child._cfg.label);
            const st = track.getSettings();
            assert.equal(st.width, 960);
            assert.equal(st.height, 720);
            assert.equal(st.frameRate, 24);
            assert.equal(st.deviceId, child._cfg.deviceId);
            assert.equal(st.groupId, child._cfg.groupId);

            const caps = track.getCapabilities();
            assert.equal(caps.width.max, 1280);
            assert.equal(caps.height.max, 720);
            assert.equal(caps.frameRate.max, 30);

            await track.applyConstraints({ frameRate: 15 });
            assert.equal(track.getSettings().frameRate, 15);
            assert.deepEqual(track.getConstraints(), { frameRate: 15 });

            // Unrelated non-virtual MediaStreamTrack must keep its native behavior intact
            const nativeTrack = new MockMediaStreamTrack({
                kind: 'video',
                label: 'Unrelated Native Track',
                settings: { width: 320, height: 240, frameRate: 12 },
                capabilities: { width: { min: 64, max: 320 } },
                constraints: { width: 320 }
            });
            assert.equal(nativeTrack.label, 'Unrelated Native Track');
            assert.equal(nativeTrack.getSettings().width, 320);
            assert.equal(nativeTrack.getCapabilities().width.max, 320);
            assert.deepEqual(nativeTrack.getConstraints(), { width: 320 });
        } finally {
            child.didDestroy();
        }
    });
});

test('Leak (d): CamInjChild _handleEnumerateDevices preserves MediaDeviceInfo instances (.toJSON/instanceof) and audiooutput', async () => {
    await withMockedGeckoEnv(async ({ CamInjChild }) => {
        const { pageWin, xrayWin } = createGeckoCameraHarness();
        const child = new CamInjChild();
        Object.defineProperty(child, 'contentWindow', { value: xrayWin, configurable: true });
        Object.defineProperty(child, 'manager', { value: { innerWindowId: 7004 }, configurable: true });

        try {
            child._maybeInstall(true);
            child._cfg.realProbe = false;
            child._paintCurrentFrame = () => true;
            child._startDrawLoop = () => {};
            child._markReady();

            const checkList = (devices, phase) => {
                const kinds = devices.map((d) => d.kind);
                assert.ok(kinds.includes('audioinput'), `${phase}: audioinput must be present`);
                assert.ok(kinds.includes('audiooutput'), `${phase}: audiooutput must NOT be dropped`);
                assert.ok(kinds.includes('videoinput'), `${phase}: virtual videoinput must be present`);
                assert.equal(
                    devices.filter((d) => d.kind === 'videoinput').length,
                    1,
                    `${phase}: exactly 1 virtual videoinput must replace raw videoinput`
                );

                for (const d of devices) {
                    assert.equal(
                        d instanceof pageWin.MediaDeviceInfo,
                        true,
                        `${phase} (${d.kind}): device must be instanceof MediaDeviceInfo`
                    );
                    assert.equal(
                        typeof d.toJSON,
                        'function',
                        `${phase} (${d.kind}): device must expose .toJSON()`
                    );
                    assert.equal(
                        Object.getOwnPropertyNames(d).length,
                        0,
                        `${phase} (${d.kind}): MediaDeviceInfo instance must not carry own properties (got ${Object.getOwnPropertyNames(d).join(',')})`
                    );
                    const json = d.toJSON();
                    assert.deepEqual(json, {
                        deviceId: d.deviceId,
                        kind: d.kind,
                        label: d.label,
                        groupId: d.groupId
                    });
                    assert.equal(JSON.stringify(d), JSON.stringify(json));
                }
            };

            // Pre-grant: videoinput deviceId/label blank, audiooutput retained
            const pre = await pageWin.navigator.mediaDevices.enumerateDevices();
            checkList(pre, 'pre-grant');
            const preVideo = pre.find((d) => d.kind === 'videoinput');
            assert.equal(preVideo.deviceId, '');
            assert.equal(preVideo.label, '');
            const preOut = pre.find((d) => d.kind === 'audiooutput');
            assert.equal(preOut.deviceId, 'spk-hw-1');
            assert.equal(preOut.label, 'MacBook Pro Speakers');

            // Post-grant: videoinput exposes configured deviceId/groupId/label, audiooutput still retained
            await pageWin.navigator.mediaDevices.getUserMedia({ video: true });
            const post = await pageWin.navigator.mediaDevices.enumerateDevices();
            checkList(post, 'post-grant');
            const postVideo = post.find((d) => d.kind === 'videoinput');
            assert.equal(postVideo.deviceId, child._cfg.deviceId);
            assert.equal(postVideo.groupId, child._cfg.groupId);
            assert.equal(postVideo.label, child._cfg.label);
        } finally {
            child.didDestroy();
        }
    });
});

test('Leak (e): camera/inject/camoufox-camera.mjs exposes zero page globals, mounts zero DOM canvas, and avoids own navigator/mediaDevices props', async () => {
    function runCamoufoxCameraMode(cfg) {
        const initScript = buildInitSource(cfg);
        const appendedNodes = [];
        const intervals = [];
        let createdCanvases = 0;

        class MockHTMLCanvasElement {}
        MockHTMLCanvasElement.prototype.captureStream = function captureStream() {
            return {
                getVideoTracks: () => [{ kind: 'video', readyState: 'live', stop() {} }],
                getAudioTracks: () => [],
                getTracks: () => []
            };
        };

        class MockMediaDevices {}
        MockMediaDevices.prototype.getUserMedia = async () => {
            throw new Error('native fallback forbidden');
        };
        MockMediaDevices.prototype.enumerateDevices = async () => [];

        class MockNavigator {}
        MockNavigator.prototype.getUserMedia = (_c, _ok, err) => {
            if (typeof err === 'function') err(new Error('native legacy forbidden'));
        };
        MockNavigator.prototype.mozGetUserMedia = (_c, _ok, err) => {
            if (typeof err === 'function') err(new Error('native moz legacy forbidden'));
        };
        const mdInst = new MockMediaDevices();
        Object.defineProperty(MockNavigator.prototype, 'mediaDevices', {
            get() { return mdInst; },
            enumerable: true,
            configurable: true
        });
        const navInst = new MockNavigator();

        const pageMainWorld = {
            Object,
            Array,
            Promise,
            Function,
            Error,
            HTMLCanvasElement: MockHTMLCanvasElement,
            MediaDevices: MockMediaDevices,
            Navigator: MockNavigator,
            navigator: navInst
        };

        const makeCanvas = () => {
            createdCanvases += 1;
            const u = Object.create(MockHTMLCanvasElement.prototype);
            u.width = 300;
            u.height = 150;
            u.getContext = () => ({
                save() {}, restore() {}, fillRect() {}, drawImage() {},
                translate() {}, rotate() {}, scale() {}, setTransform() {},
                beginPath() {}, ellipse() {}, fill() {}, clip() {}
            });
            const wrap = Object.create(MockHTMLCanvasElement.prototype);
            wrap.width = 300;
            wrap.height = 150;
            wrap.isConnected = false;
            wrap.style = {};
            wrap.attributes = {};
            wrap.setAttribute = (k, v) => { wrap.attributes[k] = v; };
            wrap.wrappedJSObject = u;
            wrap.getContext = u.getContext;
            return wrap;
        };

        const xraySandbox = vm.createContext({
            Object,
            Array,
            Promise,
            Math,
            Number,
            String,
            JSON,
            Uint8Array,
            Uint8ClampedArray,
            Blob,
            atob,
            console: { warn() {}, error() {}, log() {} },
            performance: { now: () => 1000 },
            setTimeout: () => 1,
            clearTimeout: () => {},
            setInterval: (fn) => { intervals.push(fn); return intervals.length; },
            clearInterval: () => {},
            fetch: async () => ({ ok: false, status: 503, blob: async () => new Blob([]) }),
            createImageBitmap: async () => ({ width: 1, height: 1, close() {} }),
            Image: class { set src(_v) {} },
            MediaDevices: MockMediaDevices,
            Navigator: MockNavigator,
            HTMLCanvasElement: MockHTMLCanvasElement,
            navigator: navInst,
            document: {
                documentElement: {
                    appendChild(n) { n.isConnected = true; appendedNodes.push(n); return n; }
                },
                body: {
                    appendChild(n) { n.isConnected = true; appendedNodes.push(n); return n; }
                },
                createElement(tag) {
                    if (tag === 'canvas') return makeCanvas();
                    return {};
                },
                addEventListener() {}
            }
        });
        xraySandbox.window = xraySandbox;
        xraySandbox.window.wrappedJSObject = pageMainWorld;

        vm.runInContext(initScript, xraySandbox, { timeout: 3000 });
        const canvasesAfterFirst = createdCanvases;
        const intervalsAfterFirst = intervals.length;

        // Re-evaluate initScript a second time on the SAME realm -> must be strictly idempotent (no duplicate canvas/timers, zero globals/Symbols)
        vm.runInContext(initScript, xraySandbox, { timeout: 3000 });

        return {
            pageMainWorld,
            xraySandbox,
            appendedNodes,
            navInst,
            mdInst,
            canvasesAfterFirst,
            createdCanvases,
            intervalsAfterFirst,
            intervalsCount: intervals.length
        };
    }

    const modes = [
        { label: 'image', cfg: { mode: 'image', image: `data:image/png;base64,${FAKE_PNG_B64}`, width: 640, height: 480, fps: 30 } },
        { label: 'pack', cfg: { mode: 'pack', pack: { idle: [FAKE_PNG_B64], nod: [FAKE_PNG_B64] }, width: 640, height: 480, fps: 30 } },
        { label: 'frames', cfg: { mode: 'frames', url: 'http://127.0.0.1:19999/frame.jpg', width: 640, height: 480, fps: 30 } }
    ];

    for (const { label, cfg } of modes) {
        const res = runCamoufoxCameraMode(cfg);

        const leakedPage = Object.getOwnPropertyNames(res.pageMainWorld).filter((k) => LEAK_GLOBAL_RE.test(k));
        const leakedSandbox = Object.getOwnPropertyNames(res.xraySandbox).filter((k) => LEAK_GLOBAL_RE.test(k));
        assert.deepEqual(leakedPage, [], `${label}: page world must have zero __CAMERA_* / bridge globals, found: ${leakedPage.join(', ')}`);
        assert.deepEqual(leakedSandbox, [], `${label}: sandbox must have zero __CAMERA_* / bridge globals, found: ${leakedSandbox.join(', ')}`);
        assert.equal(Object.getOwnPropertySymbols(res.pageMainWorld).length, 0, `${label}: page world must have zero Symbols`);
        assert.equal(Object.getOwnPropertySymbols(res.xraySandbox).length, 0, `${label}: sandbox must have zero Symbols`);
        assert.equal(res.canvasesAfterFirst, 1, `${label}: first injection must create exactly 1 offscreen canvas`);
        assert.equal(res.createdCanvases, 1, `${label}: re-evaluating initScript twice must remain idempotent (1 canvas)`);
        assert.equal(res.intervalsAfterFirst, 1, `${label}: first injection must start exactly 1 interval`);
        assert.equal(res.intervalsCount, 1, `${label}: re-evaluating initScript twice must remain idempotent (1 interval)`);
        assert.equal(res.appendedNodes.length, 0, `${label}: must NOT append <canvas> into document.documentElement or body`);
        assert.deepEqual(
            Object.getOwnPropertyNames(res.navInst),
            [],
            `${label}: navigator must have zero own properties, found: ${Object.getOwnPropertyNames(res.navInst).join(', ')}`
        );
        assert.deepEqual(
            Object.getOwnPropertyNames(res.mdInst),
            [],
            `${label}: navigator.mediaDevices must have zero own properties, found: ${Object.getOwnPropertyNames(res.mdInst).join(', ')}`
        );

        // Verify getUserMedia and legacy mozGetUserMedia still work via prototypes
        const stream = await res.pageMainWorld.navigator.mediaDevices.getUserMedia({ video: true });
        assert.equal(stream.getVideoTracks().length, 1, `${label}: MediaDevices.prototype.getUserMedia must return virtual stream`);

        const legacyStream = await new Promise((resolve, reject) => {
            res.pageMainWorld.navigator.mozGetUserMedia({ video: true }, resolve, reject);
        });
        assert.equal(legacyStream.getVideoTracks().length, 1, `${label}: Navigator.prototype.mozGetUserMedia must return virtual stream`);
    }

    // Also verify installCameraInjection in frames mode does NOT call context.exposeFunction('__camoufoxPullCameraFrame__', ...)
    // and deduplicates fallback page.evaluate on already-open pages via WeakSet
    const exposedFns = new Set();
    const routedUrls = [];
    const addedScripts = [];
    let pageEvalCalls = 0;
    const openPage = {
        isClosed: () => false,
        async evaluate() { pageEvalCalls += 1; }
    };
    const mockContext = {
        async exposeFunction(name) { exposedFns.add(name); },
        async route(url, handler) { routedUrls.push({ url, handler }); },
        async addInitScript(spec) { addedScripts.push(spec); },
        pages: () => [openPage]
    };
    const installed1 = await installCameraInjection(mockContext, {
        mode: 'frames',
        url: 'http://127.0.0.1:19999/frame.jpg',
        fps: 24
    });
    const installed2 = await installCameraInjection(mockContext, {
        mode: 'frames',
        url: 'http://127.0.0.1:19999/frame.jpg',
        fps: 24
    });
    assert.equal(installed1, true);
    assert.equal(installed2, true);
    assert.equal(
        exposedFns.has('__camoufoxPullCameraFrame__'),
        false,
        'installCameraInjection must NOT expose __camoufoxPullCameraFrame__ on page window'
    );
    assert.equal(routedUrls.length, 1, 'frame route bridge must be registered once per context');
    assert.equal(pageEvalCalls, 1, 'fallback page.evaluate must run at most once per open page');
    assert.equal(addedScripts.length, 2);
    assert.equal(LEAK_GLOBAL_RE.test(addedScripts[0].content), false, 'initScript must not reference __CAMERA_* or __camoufoxPullCameraFrame__');
});
