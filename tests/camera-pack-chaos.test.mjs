import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

// Minimal valid magic-header payloads for MIME sniffing tests
const FAKE_JPEG_B64 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]).toString('base64');
const FAKE_PNG_B64 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x00]).toString('base64');
const FAKE_WEBP_B64 = Buffer.from([0x52, 0x49, 0x46, 0x46, 0x10, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50]).toString('base64');

const HEX64_RE = /^[0-9a-f]{64}$/;

async function withMockGeckoChild(fn, { enableCu = true, prefs = {} } = {}) {
  const prevActor = globalThis.JSWindowActorChild;
  const prevServices = globalThis.Services;
  const prevCu = globalThis.Cu;
  const prevCc = globalThis.Cc;
  const prevCi = globalThis.Ci;

  globalThis.JSWindowActorChild = class {
    constructor() {
      this._sentMessages = [];
    }
    sendAsyncMessage(name, data) {
      this._sentMessages.push({ name, data });
    }
    async sendQuery() {
      return null;
    }
  };
  if (enableCu) {
    globalThis.Cu = {
      cloneInto: (v) => (v instanceof Uint8ClampedArray ? new Uint8ClampedArray(v) : v instanceof Uint8Array ? new Uint8Array(v) : v),
      exportFunction: (f) => f,
      waiveXrays: (v) => v,
      unwaiveXrays: (v) => v,
    };
  } else {
    globalThis.Cu = undefined;
  }
  globalThis.Services = {
    prefs: {
      getBoolPref: (k, d) => (k in prefs ? prefs[k] : d),
      getIntPref: (k, d) => (k in prefs ? prefs[k] : d),
      getStringPref: (k, d) => (k in prefs ? prefs[k] : d),
    },
  };
  try {
    const mod = await import(`../camera/kernel/child.sys.mjs?packchaos=${Date.now()}-${Math.floor(Math.random() * 1e9)}`);
    return await fn(mod);
  } finally {
    globalThis.JSWindowActorChild = prevActor;
    globalThis.Services = prevServices;
    globalThis.Cu = prevCu;
    globalThis.Cc = prevCc;
    globalThis.Ci = prevCi;
  }
}

async function withMockGeckoParent(fn, { facecamDir, prefs = {}, env = {} } = {}) {
  const prevActor = globalThis.JSWindowActorParent;
  const prevServices = globalThis.Services;
  const prevCc = globalThis.Cc;
  const prevCi = globalThis.Ci;

  const prefStore = new Map(Object.entries(prefs));
  if (facecamDir) {
    prefStore.set('camoufox.camera.dir', facecamDir);
  }
  const envStore = new Map(Object.entries(env));

  class MockNsIFile {
    initWithPath(p) {
      this.path = p;
      this.leafName = path.basename(p);
    }
    exists() {
      return fs.existsSync(this.path);
    }
    isDirectory() {
      return fs.existsSync(this.path) && fs.statSync(this.path).isDirectory();
    }
    get lastModifiedTime() {
      return fs.existsSync(this.path) ? Math.floor(fs.statSync(this.path).mtimeMs) : 0;
    }
    get fileSize() {
      return fs.existsSync(this.path) ? fs.statSync(this.path).size : 0;
    }
  }

  class MockFileInputStream {
    init(file) {
      this._content = fs.readFileSync(file.path, 'utf8');
      this._offset = 0;
    }
    close() {}
  }

  class MockConverterInputStream {
    init(fis) {
      this._fis = fis;
    }
    readString(chunkSize, out) {
      if (this._fis._offset >= this._fis._content.length) {
        out.value = '';
        return 0;
      }
      const slice = this._fis._content.slice(this._fis._offset, this._fis._offset + chunkSize);
      this._fis._offset += slice.length;
      out.value = slice;
      return slice.length;
    }
    close() {}
  }

  class MockFileOutputStream {
    init(file) {
      this._path = file.path;
      this._buf = '';
    }
    close() {
      fs.writeFileSync(this._path, this._buf, 'utf8');
    }
  }

  class MockConverterOutputStream {
    init(fos) {
      this._fos = fos;
    }
    writeString(s) {
      this._fos._buf += s;
    }
    close() {}
  }

  const createdTimers = [];

  globalThis.JSWindowActorParent = class {
    constructor() {
      this._sent = [];
    }
    sendAsyncMessage(name, data) {
      this._sent.push({ name, data });
    }
  };
  globalThis.Ci = {
    nsIFile: 'nsIFile',
    nsIFileInputStream: 'nsIFileInputStream',
    nsIConverterInputStream: { DEFAULT_REPLACEMENT_CHARACTER: 0xfffd },
    nsIFileOutputStream: 'nsIFileOutputStream',
    nsIConverterOutputStream: 'nsIConverterOutputStream',
    nsITimer: { TYPE_REPEATING_SLACK: 1, TYPE_ONE_SHOT: 0 },
  };
  globalThis.Cc = {
    '@mozilla.org/file/local;1': { createInstance: () => new MockNsIFile() },
    '@mozilla.org/network/file-input-stream;1': { createInstance: () => new MockFileInputStream() },
    '@mozilla.org/intl/converter-input-stream;1': { createInstance: () => new MockConverterInputStream() },
    '@mozilla.org/network/file-output-stream;1': { createInstance: () => new MockFileOutputStream() },
    '@mozilla.org/intl/converter-output-stream;1': { createInstance: () => new MockConverterOutputStream() },
    '@mozilla.org/timer;1': {
      createInstance: () => {
        const t = {
          cancelled: false,
          initWithCallback() {},
          cancel() { this.cancelled = true; },
        };
        createdTimers.push(t);
        return t;
      },
    },
  };
  globalThis.Services = {
    prefs: {
      PREF_INVALID: 0,
      getPrefType: (k) => (prefStore.has(k) ? 128 : 0),
      getBoolPref: (k, d) => (prefStore.has(k) ? Boolean(prefStore.get(k)) : d),
      getIntPref: (k, d) => (prefStore.has(k) ? Number(prefStore.get(k)) : d),
      getStringPref: (k, d) => (prefStore.has(k) ? String(prefStore.get(k)) : d),
      setBoolPref: (k, v) => prefStore.set(k, Boolean(v)),
      setIntPref: (k, v) => prefStore.set(k, Number(v)),
      setStringPref: (k, v) => prefStore.set(k, String(v)),
    },
    env: {
      exists: (k) => envStore.has(k),
      get: (k) => envStore.get(k) || '',
    },
    obs: {
      addObserver() {},
    },
    dirsvc: {
      get() { return null; },
    },
  };

  try {
    const mod = await import(`../camera/kernel/bootstrap.sys.mjs?parentchaos=${Date.now()}-${Math.floor(Math.random() * 1e9)}`);
    return await fn(mod, { prefStore, createdTimers });
  } finally {
    globalThis.JSWindowActorParent = prevActor;
    globalThis.Services = prevServices;
    globalThis.Cc = prevCc;
    globalThis.Ci = prevCi;
  }
}

function makeRichMockEnv({ onCreateBitmap, onImageSrc, trackCcwWrites = false } = {}) {
  const createdCanvases = [];
  const drawCalls = [];
  const imageSrcs = [];
  let ccwElementWrites = 0;
  let ccwCtorCalls = 0;

  class MockImageData {
    constructor(data, width, height) {
      this.data = data;
      this.width = width;
      this.height = height;
    }
  }

  class MockBlob {
    constructor(parts, opts) {
      this.parts = parts;
      this.type = opts?.type || '';
    }
  }

  class MockDOMException extends Error {
    constructor(message, name) {
      super(message);
      this.name = name || 'DOMException';
    }
  }

  class MockOverconstrainedError extends Error {
    constructor(constraint, message) {
      super(message);
      this.name = 'OverconstrainedError';
      this.constraint = constraint || '';
    }
  }

  class MockMediaStream {
    constructor(tracks = []) {
      this._tracks = [...tracks];
    }
    getVideoTracks() { return this._tracks.filter((t) => t.kind === 'video'); }
    getAudioTracks() { return this._tracks.filter((t) => t.kind === 'audio'); }
    getTracks() { return [...this._tracks]; }
    getTrackById(id) { return this._tracks.find((t) => t.id === id) || null; }
    removeTrack(tr) {
      const idx = this._tracks.indexOf(tr);
      if (idx >= 0) this._tracks.splice(idx, 1);
    }
  }

  const makeCanvas = (w = 320, h = 180) => {
    const canvas = {
      width: w,
      height: h,
      isConnected: true,
      style: { cssText: '' },
      _lastImg: null,
      setAttribute() {},
      getContext() {
        return {
          globalCompositeOperation: 'source-over',
          globalAlpha: 1,
          fillStyle: '#000',
          imageSmoothingQuality: 'high',
          save() {},
          restore() {},
          fillRect() {},
          putImageData(img) {
            canvas._lastImg = img;
          },
          drawImage(src, ...args) {
            if (src && src._closed) {
              throw new Error('Attempted to draw closed ImageBitmap');
            }
            drawCalls.push({ canvas, src, args });
          },
          getImageData(_x, _y, rw, rh) {
            const out = new Uint8ClampedArray(Math.max(1, rw) * Math.max(1, rh) * 4);
            out.fill(132);
            return { data: out };
          },
        };
      },
      captureStream() {
        const listeners = new Map();
        const tr = {
          kind: 'video',
          id: `v-${Math.random().toString(16).slice(2)}`,
          readyState: 'live',
          enabled: true,
          muted: false,
          getSettings() { return {}; },
          getCapabilities() { return {}; },
          stop() {
            this.readyState = 'ended';
            const set = listeners.get('ended');
            if (set) for (const fn of set) fn();
          },
          addEventListener(type, fn) {
            if (!listeners.has(type)) listeners.set(type, new Set());
            listeners.get(type).add(fn);
          },
        };
        return new MockMediaStream([tr]);
      },
    };
    createdCanvases.push(canvas);
    return canvas;
  };

  const PageUint8ClampedArray = trackCcwWrites
    ? new Proxy(Uint8ClampedArray, {
        construct(Target, args) {
          ccwCtorCalls += 1;
          const raw = new Target(...args);
          return new Proxy(raw, {
            set(obj, prop, value) {
              if (typeof prop === 'string' && /^\d+$/.test(prop)) {
                ccwElementWrites += 1;
              }
              obj[prop] = value;
              return true;
            },
            get(obj, prop) {
              const v = obj[prop];
              return typeof v === 'function' ? v.bind(obj) : v;
            },
          });
        },
      })
    : Uint8ClampedArray;

  class MockImage {
    constructor() {
      this._src = '';
      this.width = 320;
      this.height = 180;
      this.naturalWidth = 320;
      this.naturalHeight = 180;
    }
    set src(val) {
      this._src = String(val || '');
      imageSrcs.push(this._src);
    }
    get src() {
      return this._src;
    }
    async decode() {
      if (onImageSrc) {
        return await onImageSrc(this._src, this);
      }
      if (!this._src.startsWith('data:image/')) {
        throw new Error(`bad image data URL: ${this._src}`);
      }
    }
  }

  const doc = {
    hidden: false,
    documentElement: { appendChild() {} },
    createElement(tag) {
      assert.equal(tag, 'canvas');
      return makeCanvas(320, 180);
    },
    addEventListener() {},
    removeEventListener() {},
  };

  const xrayWin = {
    document: doc,
    Blob: MockBlob,
    Image: MockImage,
    ImageData: MockImageData,
    performance: { now: () => performance.now() },
    setTimeout,
    clearTimeout,
    requestAnimationFrame: (cb) => setTimeout(() => cb(performance.now()), 16),
    cancelAnimationFrame: (id) => clearTimeout(id),
    createImageBitmap: async (blob) => {
      if (onCreateBitmap) return await onCreateBitmap(blob);
      const bmp = {
        width: 320,
        height: 180,
        _closed: false,
        mime: blob?.type || '',
        close() {
          this._closed = true;
        },
      };
      return bmp;
    },
  };

  const pageWin = {
    Object,
    Array,
    Promise,
    Error,
    TypeError,
    Uint8Array,
    Uint8ClampedArray: PageUint8ClampedArray,
    ImageData: MockImageData,
    Event: class MockEvent { constructor(type) { this.type = type; } },
    DOMException: MockDOMException,
    OverconstrainedError: MockOverconstrainedError,
    MediaStream: MockMediaStream,
    document: doc,
    __CAMERA_KERNEL__: null,
  };

  return {
    xrayWin,
    pageWin,
    createdCanvases,
    drawCalls,
    imageSrcs,
    getCcwElementWrites: () => ccwElementWrites,
    getCcwCtorCalls: () => ccwCtorCalls,
  };
}

test('Chaos 1: realism textures at 1280x720 incur ZERO cross-compartment element writes and meet perf/invariant budgets', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    const child = new CamInjChild();
    const env = makeRichMockEnv({ trackCcwWrites: true });
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._cfg.deviceId = 'f6fb57c453ef9596acf9c0a477e2d06abbec83c4cde1534e944c40447efe613a';

    const t0 = performance.now();
    const fpn = child._ensureFpnTexture(1280, 720);
    const vig = child._ensureVignetteTexture(1280, 720);
    for (let i = 0; i < 6; i += 1) {
      const step = child._stepTemporalPinkNoise(1280, 720);
      assert.ok(step && step.white && step.pink, `noise pool step ${i} must produce white+pink canvases`);
    }
    const elapsedMs = performance.now() - t0;

    assert.ok(fpn && fpn._lastImg, 'FPN texture must populate ImageData');
    assert.ok(vig && vig._lastImg, 'Vignette texture must populate ImageData');
    assert.equal(child._kernelDiag.fpnError, null);
    assert.match(String(child._kernelDiag.prnuSeed || ''), /^[0-9a-f]{8}$/);
    assert.ok(
      child._vignetteStats.cornerCenterRatio >= 0.89 && child._vignetteStats.cornerCenterRatio <= 0.92,
      `vignette ratio out of range: ${child._vignetteStats.cornerCenterRatio}`
    );
    assert.ok(child._vignetteStats.aeRoiAttenPct < 1.5);

    // Core regression guard: the 32.66M CCW write storm must stay strictly 0 when Cu.cloneInto is present
    assert.equal(
      env.getCcwElementWrites(),
      0,
      `expected 0 cross-compartment element writes, got ${env.getCcwElementWrites()}`
    );
    assert.equal(
      env.getCcwCtorCalls(),
      0,
      `expected 0 pageWin.Uint8ClampedArray allocations when Cu.cloneInto is available, got ${env.getCcwCtorCalls()}`
    );
    assert.ok(elapsedMs < 4000, `720p realism texture suite took too long (${elapsedMs.toFixed(1)}ms)`);
  }, { enableCu: true });

  // Also verify fallback path when Cu is unavailable (single copy into pageWin.Uint8ClampedArray, still 0 per-element CCW writes)
  await withMockGeckoChild(async ({ CamInjChild }) => {
    const child = new CamInjChild();
    const env = makeRichMockEnv({ trackCcwWrites: true });
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._cfg.deviceId = 'f6fb57c453ef9596acf9c0a477e2d06abbec83c4cde1534e944c40447efe613a';

    const fpn = child._ensureFpnTexture(160, 120);
    const vig = child._ensureVignetteTexture(160, 120);
    assert.ok(fpn && fpn._lastImg, 'fallback FPN must still succeed without Cu');
    assert.ok(vig && vig._lastImg, 'fallback vignette must still succeed without Cu');
    assert.equal(env.getCcwElementWrites(), 0, 'fallback copy constructor must still do 0 per-element CCW writes');
    assert.equal(env.getCcwCtorCalls(), 2, 'fallback without Cu must copy once per texture into pageWin.Uint8ClampedArray');
  }, { enableCu: false });
});

test('Chaos 2: _decodeSingleBase64 MIME sniffing + createImageBitmap failure falls back to Image without ReferenceError, then recovers', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    const child = new CamInjChild();
    let failBitmapDecode = true;
    const env = makeRichMockEnv({
      onCreateBitmap: async (blob) => {
        if (failBitmapDecode) {
          throw new Error('simulated CSP/codec createImageBitmap failure');
        }
        return { width: 320, height: 180, _closed: false, mime: blob.type, close() { this._closed = true; } };
      },
      onImageSrc: async (src) => {
        // Reject file-path / garbage / empty payloads just like real browser Image.decode()
        const payload = src.split(',')[1] || '';
        if (!payload || payload.includes('/') && !/^[A-Za-z0-9+/=]+$/.test(payload) || payload.includes('!') || payload.startsWith('/tmp/')) {
          throw new Error('corrupt image');
        }
      },
    });
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._installed = true;

    // 1) Mixed JPEG + PNG + WebP + corrupt string while createImageBitmap throws -> Image fallback must preserve exact sniffed MIME
    await child._applyPackPayload({
      config: { mode: 'pack', width: 320, height: 180, fps: 30 },
      idle: [FAKE_JPEG_B64, FAKE_PNG_B64, FAKE_WEBP_B64, '/tmp/not-a-base64-frame.jpg'],
    });
    assert.equal(child._kernelDiag.framesReady, true);
    assert.equal(child._idleBitmaps.length, 3);
    assert.equal(child._kernelDiag.error, null);
    assert.ok(env.imageSrcs.some((s) => s.startsWith('data:image/jpeg;base64,')), 'JPEG fallback must use image/jpeg');
    assert.ok(env.imageSrcs.some((s) => s.startsWith('data:image/png;base64,')), 'PNG fallback must use image/png');
    assert.ok(env.imageSrcs.some((s) => s.startsWith('data:image/webp;base64,')), 'WebP fallback must use image/webp');

    // 2) All-corrupt idle.json -> framesReady=false, explicit decode error, _paintCurrentFrame safely falls back without throwing
    child._ensureCanvasMounted();
    await child._applyPackPayload({
      idle: ['/tmp/a.jpg', '!!!invalid!!!', ''],
    });
    assert.equal(child._kernelDiag.framesReady, false);
    assert.equal(child._idleBitmaps.length, 0);
    assert.match(String(child._kernelDiag.error || ''), /idle frame decode failed: 0\/3/);
    assert.equal(child._paintCurrentFrame(false), false);

    // 3) Recovery when valid pack arrives via CamInj:PackUpdated
    failBitmapDecode = false;
    await child._applyPackPayload({
      config: { mode: 'pack', width: 640, height: 360, fps: 30 },
      idle: [FAKE_PNG_B64, FAKE_JPEG_B64],
    });
    assert.equal(child._kernelDiag.framesReady, true);
    assert.equal(child._idleBitmaps.length, 2);
    assert.equal(child._kernelDiag.error, null);
    assert.equal(child._paintCurrentFrame(false), true);
    assert.ok(child._framesDrawn >= 1);
  });
});

test('Chaos 3: CamInj:PackUpdated storm + out-of-order async decode races + mid-flight didDestroy leak zero bitmaps and throw zero rejections', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    const unhandled = [];
    const onUnhandled = (err) => unhandled.push(err);
    process.on('unhandledRejection', onUnhandled);
    try {
      const child = new CamInjChild();
      let openBitmaps = 0;
      let createdCount = 0;
      const pendingResolvers = [];

      const env = makeRichMockEnv({
        onCreateBitmap: () =>
          new Promise((resolve) => {
            pendingResolvers.push(() => {
              createdCount += 1;
              openBitmaps += 1;
              resolve({
                width: 320,
                height: 180,
                _closed: false,
                close() {
                  if (!this._closed) {
                    this._closed = true;
                    openBitmaps -= 1;
                  }
                },
              });
            });
          }),
      });
      child._xrayWin = env.xrayWin;
      child._pageWin = env.pageWin;
      child._installed = true;
      child._ensureCanvasMounted();

      // Fire burst of 8 overlapping PackUpdated messages including bad payloads
      child.receiveMessage({ name: 'CamInj:PackUpdated', data: null });
      child.receiveMessage({ name: 'CamInj:PackUpdated', data: { enabled: true, config: { width: 320, height: 180 }, idle: [FAKE_JPEG_B64] } });
      child.receiveMessage({ name: 'CamInj:PackUpdated', data: { enabled: true, config: { width: 640, height: 360 }, idle: [FAKE_PNG_B64, FAKE_WEBP_B64] } });
      child.receiveMessage({ name: 'CamInj:PackUpdated', data: { enabled: true, config: { width: 1280, height: 720 }, idle: [FAKE_JPEG_B64] } });

      // Resolve in reverse (out-of-order)
      while (pendingResolvers.length > 0) {
        const fn = pendingResolvers.pop();
        fn();
        await new Promise((r) => setImmediate(r));
      }
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(createdCount >= 4, 'expected multiple async bitmap decodes');
      assert.equal(child._paintCurrentFrame(false), true);

      // Start one more decode then destroy actor mid-flight
      const latePromise = child._applyPackPayload({
        enabled: true,
        config: { mode: 'pack', width: 320, height: 180, fps: 30 },
        idle: [FAKE_JPEG_B64, FAKE_PNG_B64],
      });
      await new Promise((r) => setImmediate(r));
      child.didDestroy();
      while (pendingResolvers.length > 0) {
        pendingResolvers.shift()();
        await new Promise((r) => setImmediate(r));
      }
      await latePromise;
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(openBitmaps, 0, `expected 0 leaked bitmaps after mid-flight didDestroy, got ${openBitmaps}`);
      assert.equal(child._paintCurrentFrame(false), false, 'destroyed actor must not paint');
      assert.equal(unhandled.length, 0, `unexpected unhandled rejections: ${unhandled.map(String).join('; ')}`);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });
});

test('Chaos 4: bootstrap.sys.mjs normalizeConfig & child _applyPackPayload resist adversarial config.json fuzzing', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-chaos-cfg-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'idle.json'), JSON.stringify([FAKE_JPEG_B64]), 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'actions.json'), '{}', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'action'), '', 'utf8');

    const adversarialConfigs = [
      {
        name: 'huge_1080p_model_and_empty_videoInputCount',
        cfg: {
          mode: 'pack',
          width: 100000,
          height: 100000,
          fps: 240,
          maxWidth: 3840,
          maxHeight: 2160,
          maxFps: 120,
          videoInputCount: '',
          deviceId: 'not-a-hex-id',
          groupId: 'not-a-hex-id',
          cameraModel: { model: 'MacBookPro18,1', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, maxFps: 60 },
        },
        expectCount: 1,
      },
      {
        name: 'sub_one_floats_null_count_and_identical_hex_ids',
        cfg: {
          mode: 'PACK',
          width: 0.2,
          height: 0.4,
          fps: 0.3,
          videoInputCount: null,
          deviceId: 'a'.repeat(64),
          groupId: 'a'.repeat(64),
        },
        expectCount: 1,
      },
      {
        name: 'negative_nan_and_string_garbage',
        cfg: {
          mode: 'pack',
          width: -999,
          height: 'NaN',
          fps: 'Infinity',
          videoInputCount: 'bogus',
        },
        expectCount: 1,
      },
      {
        name: 'explicit_zero_video_inputs',
        cfg: {
          mode: 'pack',
          width: 640,
          height: 480,
          fps: 30,
          videoInputCount: 0,
        },
        expectCount: 0,
      },
    ];

    for (const tc of adversarialConfigs) {
      fs.writeFileSync(path.join(tmpDir, 'config.json'), JSON.stringify(tc.cfg), 'utf8');
      await withMockGeckoParent(async ({ CamInjParent }) => {
        const parent = new CamInjParent();
        parent.actorCreated();
        const init = parent.receiveMessage({ name: 'CamInj:GetInit' });
        assert.ok(init && init.config, `${tc.name}: GetInit must return config`);
        assert.equal(init.config.videoInputCount, tc.expectCount, `${tc.name}: videoInputCount mismatch`);
        assert.match(init.config.deviceId, HEX64_RE, `${tc.name}: deviceId must be 64-hex`);
        assert.match(init.config.groupId, HEX64_RE, `${tc.name}: groupId must be 64-hex`);
        assert.notEqual(init.config.deviceId, init.config.groupId, `${tc.name}: groupId must differ from deviceId`);
        assert.ok(init.config.fps >= 1 && init.config.fps <= 30, `${tc.name}: fps must be in [1,30], got ${init.config.fps}`);
        if (tc.expectCount === 0) {
          assert.equal(init.config.maxWidth, 0);
          assert.equal(init.config.maxHeight, 0);
          assert.equal(init.config.maxFps, 0);
        } else {
          assert.equal(init.config.maxWidth, 1280, `${tc.name}: maxWidth must cap at 1280`);
          assert.equal(init.config.maxHeight, 720, `${tc.name}: maxHeight must cap at 720`);
          assert.equal(init.config.maxFps, 30, `${tc.name}: maxFps must cap at 30`);
        }

        // Feed exact parent payload into CamInjChild and verify runtime invariants
        await withMockGeckoChild(async ({ CamInjChild }) => {
          const child = new CamInjChild();
          const env = makeRichMockEnv();
          child._xrayWin = env.xrayWin;
          child._pageWin = env.pageWin;
          child._installed = true;
          await child._applyPackPayload(init);
          child._cfg.realProbe = false;

          assert.ok(child._cfg.width >= 160 && child._cfg.width <= 1280, `${tc.name}: child width out of [160,1280]`);
          assert.ok(child._cfg.height >= 120 && child._cfg.height <= 720, `${tc.name}: child height out of [120,720]`);
          assert.ok(child._cfg.fps >= 1 && child._cfg.fps <= 30, `${tc.name}: child fps out of [1,30]`);

          if (tc.expectCount === 0) {
            await assert.rejects(
              () => child._handleGetUserMedia({ video: true, audio: false }),
              (err) => err?.name === 'NotFoundError'
            );
          } else {
            const stream = await child._handleGetUserMedia({ video: { width: { ideal: 9999 }, height: { ideal: 9999 }, frameRate: { ideal: 120 } } });
            try {
              const tr = stream.getVideoTracks()[0];
              const st = tr.getSettings();
              const caps = tr.getCapabilities();
              assert.ok(st.width >= caps.width.min && st.width <= caps.width.max);
              assert.ok(st.height >= caps.height.min && st.height <= caps.height.max);
              assert.ok(st.frameRate >= caps.frameRate.min && st.frameRate <= caps.frameRate.max);
              assert.equal(caps.width.max, 1280);
              assert.equal(caps.height.max, 720);
              assert.equal(caps.frameRate.max, 30);
            } finally {
              stream.getTracks().forEach((t) => t.stop());
              child._stopDrawLoop();
            }
          }
        });
      }, { facecamDir: tmpDir });
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Chaos 5: live <-> pack fallback + rapid constraint thrashing preserves capabilities>=settings, ID stability, and 0 bitmap leaks', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    let openBitmaps = 0;
    const child = new CamInjChild();
    const env = makeRichMockEnv({
      onCreateBitmap: async () => {
        openBitmaps += 1;
        return {
          width: 640,
          height: 360,
          _closed: false,
          close() {
            if (!this._closed) {
              this._closed = true;
              openBitmaps -= 1;
            }
          },
        };
      },
    });
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._installed = true;

    const devId = '1111111111111111111111111111111111111111111111111111111111111111';
    const grpId = '2222222222222222222222222222222222222222222222222222222222222222';
    await child._applyPackPayload({
      enabled: true,
      mode: 'live',
      config: { mode: 'live', width: 640, height: 360, fps: 30, maxWidth: 1280, maxHeight: 720, maxFps: 30, deviceId: devId, groupId: grpId, videoInputCount: 1 },
      idle: [FAKE_JPEG_B64, FAKE_PNG_B64],
      actions: {},
    });
    child._cfg.realProbe = false;

    const assertCapsCoverSettings = (tr, label) => {
      const s = tr.getSettings();
      const c = tr.getCapabilities();
      assert.equal(s.deviceId, devId, `${label}: deviceId drifted`);
      assert.equal(s.groupId, grpId, `${label}: groupId drifted`);
      assert.equal(c.deviceId, devId, `${label}: cap deviceId mismatch`);
      assert.equal(c.groupId, grpId, `${label}: cap groupId mismatch`);
      assert.ok(s.width >= c.width.min && s.width <= c.width.max, `${label}: width ${s.width} outside [${c.width.min},${c.width.max}]`);
      assert.ok(s.height >= c.height.min && s.height <= c.height.max, `${label}: height ${s.height} outside [${c.height.min},${c.height.max}]`);
      assert.ok(s.frameRate >= c.frameRate.min && s.frameRate <= c.frameRate.max, `${label}: fps ${s.frameRate} outside [${c.frameRate.min},${c.frameRate.max}]`);
      assert.ok(c.facingMode.includes(s.facingMode), `${label}: facingMode not in capabilities`);
    };

    const sMain = await child._handleGetUserMedia({ video: { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } } });
    try {
      const tr = sMain.getVideoTracks()[0];
      assertCapsCoverSettings(tr, 'initial_1280x720');

      // 1) Simulate live daemon stall > 3s -> must auto-fallback to pack and paint without black fallback
      child._liveLastFrameAt = Date.now() - 4500;
      child._liveLastError = 'stream_eof';
      assert.equal(child._paintCurrentFrame(false), true);
      assert.equal(child._effectiveMode, 'live-fallback');
      assert.ok(child._fallbackCount >= 1);
      assert.equal(child._paintSkips, 0);

      // 2) Constraint thrashing while in live-fallback
      const constraintSequence = [
        { width: { exact: 160 }, height: { exact: 120 }, frameRate: { ideal: 15 } },
        { width: { ideal: 9999 }, height: { ideal: 9999 }, frameRate: { ideal: 120 } },
        { aspectRatio: { exact: 16 / 9 }, height: { exact: 360 } },
        { width: { min: 320, max: 640 }, height: { min: 240, max: 480 }, frameRate: { min: 10, max: 25 } },
        {},
      ];
      for (let i = 0; i < constraintSequence.length; i += 1) {
        await tr.applyConstraints(constraintSequence[i]);
        assertCapsCoverSettings(tr, `applyConstraints_${i}`);
        assert.equal(child._paintCurrentFrame(false), true, `paint failed after constraint step ${i}`);
      }

      // 3) Hard-constraint rejections must NOT corrupt current settings or stop painting
      for (const bad of [
        { width: { exact: 9999 } },
        { frameRate: { exact: 60 } },
        { facingMode: { exact: 'environment' } },
        { deviceId: { exact: '0'.repeat(64) } },
      ]) {
        await assert.rejects(
          () => tr.applyConstraints(bad),
          (err) => err?.name === 'OverconstrainedError'
        );
        assertCapsCoverSettings(tr, 'after_reject');
        assert.equal(child._paintCurrentFrame(false), true);
      }

      // 4) Live daemon comes back online -> receives 10 frames and recovers to mode='live'
      const jpegBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
      for (let seq = 1; seq <= 10; seq += 1) {
        child._enqueueLiveFrame({ seq, bytes: jpegBytes });
        while (child._liveDecoding) {
          await new Promise((r) => setImmediate(r));
        }
      }
      assert.equal(child._paintCurrentFrame(false), true);
      assert.equal(child._effectiveMode, 'live');
      assert.equal(child._getLiveBmpInFlight(), 0);
      assert.equal(child._liveBmpCloseFailed, 0);
    } finally {
      sMain.getTracks().forEach((t) => t.stop());
      child.didDestroy();
    }
    assert.equal(openBitmaps, 0, `expected 0 open bitmaps after destroy, got ${openBitmaps}`);
  });
});

test('Chaos 6: deferred pre-init action + 5-action LRU eviction closes evicted bitmaps and never draws closed bitmaps', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    let openBitmaps = 0;
    const child = new CamInjChild();
    const env = makeRichMockEnv({
      onCreateBitmap: async () => {
        openBitmaps += 1;
        return {
          width: 320,
          height: 180,
          _closed: false,
          close() {
            if (!this._closed) {
              this._closed = true;
              openBitmaps -= 1;
            }
          },
        };
      },
    });
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._installed = true;
    child._ensureCanvasMounted();

    // 1) Action arrives BEFORE pack/actions load -> must be deferred, not dropped
    child.receiveMessage({ name: 'CamInj:Action', data: { action: 'blink', ms: 1500, seq: 1 } });
    assert.ok(child._pendingAction && child._pendingAction.action === 'blink');

    // 2) Pack arrives with 5 actions -> deferred 'blink' fires immediately
    child._kernelDiag.streamIssued = true;
    await child._applyPackPayload({
      enabled: true,
      config: { mode: 'pack', width: 320, height: 180, fps: 30 },
      idle: [FAKE_JPEG_B64],
      actions: {
        blink: [FAKE_JPEG_B64, FAKE_PNG_B64],
        nod: [FAKE_JPEG_B64, FAKE_PNG_B64],
        left: [FAKE_JPEG_B64, FAKE_PNG_B64],
        right: [FAKE_JPEG_B64, FAKE_PNG_B64],
        turn: [FAKE_JPEG_B64, FAKE_PNG_B64],
      },
    });
    assert.equal(child._curAction, 'blink');
    assert.equal(child._pendingAction, null);

    // 3) Burst through all 5 actions (> MAX_CACHED_ACTIONS=2), decoding and painting each
    let seq = 2;
    for (const act of ['blink', 'nod', 'left', 'right', 'turn']) {
      child.receiveMessage({ name: 'CamInj:Action', data: { action: act, ms: 1200, seq: seq++ } });
      await child._ensureActionDecoded(act);
      // Paint must never throw 'Attempted to draw closed ImageBitmap'
      assert.equal(child._paintCurrentFrame(false), true, `paint failed on action ${act}`);
    }
    assert.ok(child._decodeEvictions >= 3, `expected >= 3 LRU evictions across 5 actions, got ${child._decodeEvictions}`);
    assert.ok(child._actionBitmaps.size <= 2, `action cache exceeded MAX_CACHED_ACTIONS: ${child._actionBitmaps.size}`);

    // 4) Reset and destroy -> 0 leaked bitmaps
    child.receiveMessage({ name: 'CamInj:Action', data: { action: 'reset', ms: 0, seq: seq++ } });
    assert.equal(child._curAction, null);
    assert.equal(child._paintCurrentFrame(false), true);
    child.didDestroy();
    assert.equal(openBitmaps, 0, `expected 0 leaked bitmaps after destroy, got ${openBitmaps}`);
  });
});

test('Chaos 7: verify_kernel.py compute_surface_checks catches every spoof/regression and allows expectedNoDevice', () => {
  const pyScript = `
import copy, json, sys
sys.path.insert(0, ${JSON.stringify(path.join(REPO_ROOT, 'camera', 'live'))})
from verify_kernel import compute_surface_checks

dev = "a" * 64
grp = "b" * 64
good = {
    "ok": True,
    "settings": {"width": 1280, "height": 720, "frameRate": 30, "aspectRatio": 1.7778, "deviceId": dev, "groupId": grp, "facingMode": "user"},
    "capabilities": {
        "width": {"min": 160, "max": 1280},
        "height": {"min": 120, "max": 720},
        "frameRate": {"min": 1, "max": 30},
        "aspectRatio": {"min": 0.2222, "max": 10.6667},
        "deviceId": dev,
        "groupId": grp,
        "facingMode": ["user"],
    },
    "videoDevicesAfter": [{"deviceId": dev, "groupId": grp, "label": "FaceTime HD Camera"}],
    "enumIsNative": True,
    "gumToString": "function getUserMedia() { [native code] }",
    "deviceIdStableAcrossStreams": True,
    "groupIdStableAcrossStreams": True,
    "outOfRangeIdeal": {"ok": True, "settings": {"width": 1280, "height": 720, "frameRate": 30}},
    "outOfRangeExact": {"rejected": True, "errorName": "OverconstrainedError", "constraint": "width"},
    "kernel": {"framesDrawn": 100, "liveFramesDecoded": 0},
}

r_good = compute_surface_checks(good)
assert r_good["allPassed"] is True, r_good

mutations = [
    ("fake_green_zero_frames", lambda d: d["kernel"].update({"framesDrawn": 0, "liveFramesDecoded": 0}), "framesRendered"),
    ("settings_exceed_caps_width", lambda d: d["settings"].update({"width": 1920}), "capabilitiesCoverSettings"),
    ("settings_exceed_caps_fps", lambda d: d["settings"].update({"frameRate": 60}), "capabilitiesCoverSettings"),
    ("oor_ideal_unclamped", lambda d: d["outOfRangeIdeal"]["settings"].update({"width": 9999}), "outOfRangeIdealClamped"),
    ("oor_exact_not_rejected", lambda d: d["outOfRangeExact"].update({"rejected": False, "errorName": None}), "outOfRangeExactRejected"),
    ("device_id_drifted", lambda d: d.update({"deviceIdStableAcrossStreams": False}), "deviceIdStableAcrossStreams"),
    ("group_id_drifted", lambda d: d.update({"groupIdStableAcrossStreams": False}), "deviceIdStableAcrossStreams"),
    ("group_equals_device", lambda d: (d["settings"].update({"groupId": dev}), d["capabilities"].update({"groupId": dev}), d["videoDevicesAfter"][0].update({"groupId": dev})), "groupIdDiffers"),
    ("non_hex_device_id", lambda d: (d["settings"].update({"deviceId": "default"}), d["capabilities"].update({"deviceId": "default"}), d["videoDevicesAfter"][0].update({"deviceId": "default"})), "deviceIdIs64Hex"),
]

for name, mutate, expected_key in mutations:
    sample = copy.deepcopy(good)
    mutate(sample)
    res = compute_surface_checks(sample)
    assert res["allPassed"] is False, f"{name} must fail allPassed"
    assert res[expected_key] is False, f"{name} must trip {expected_key}: {res}"

r_zero = compute_surface_checks({"ok": False, "error": "NotFoundError: Requested device not found"})
assert r_zero["expectedNoDevice"] is True and r_zero["allPassed"] is True, r_zero
print("OK")
`;
  const res = spawnSync('python3', ['-c', pyScript], { encoding: 'utf8' });
  assert.equal(res.status, 0, `Python compute_surface_checks chaos test failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
  assert.match(res.stdout, /OK/);
});
