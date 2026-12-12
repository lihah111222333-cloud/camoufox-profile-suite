import test from 'node:test';
import assert from 'node:assert/strict';

async function withMockGeckoChild(fn) {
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
  };
  globalThis.Cu = {
    cloneInto: (v) => v,
    exportFunction: (f) => f,
    waiveXrays: (v) => v,
    unwaiveXrays: (v) => v,
  };
  globalThis.Services = {
    prefs: {
      getBoolPref: (_k, d) => d,
      getIntPref: (_k, d) => d,
      getStringPref: (_k, d) => d,
    },
  };
  try {
    const mod = await import(`../camera/kernel/child.sys.mjs?mem=${Date.now()}-${Math.floor(Math.random() * 1e6)}`);
    return await fn(mod);
  } finally {
    globalThis.JSWindowActorChild = prevActor;
    globalThis.Services = prevServices;
    globalThis.Cu = prevCu;
    globalThis.Cc = prevCc;
    globalThis.Ci = prevCi;
  }
}

function makeMockCanvas(w = 1280, h = 720) {
  const draws = [];
  const canvas = {
    width: w,
    height: h,
    isConnected: true,
    style: { cssText: '' },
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
        drawImage(src, ...rest) {
          draws.push({ src, rest });
        },
        getImageData() {
          return { data: new Uint8ClampedArray(64) };
        },
      };
    },
    _draws: draws,
  };
  return canvas;
}

function makeMockEnv({ onCreateBitmap } = {}) {
  const canvases = [];
  const doc = {
    documentElement: { appendChild() {} },
    createElement(tag) {
      assert.equal(tag, 'canvas');
      const c = makeMockCanvas(1280, 720);
      canvases.push(c);
      return c;
    },
  };
  class MockBlob {
    constructor(parts, opts) {
      this.parts = parts;
      this.type = opts?.type || '';
    }
  }
  const xrayWin = {
    document: doc,
    Blob: MockBlob,
    performance: { now: () => Date.now() },
    setTimeout,
    clearTimeout,
    createImageBitmap: async (blob) => {
      if (onCreateBitmap) return await onCreateBitmap(blob);
      let closed = false;
      return {
        width: 1280,
        height: 720,
        get closed() { return closed; },
        close() { closed = true; },
      };
    },
  };
  const pageWin = {
    Uint8Array,
    document: doc,
    __CAMERA_KERNEL__: null,
  };
  return { xrayWin, pageWin, canvases };
}

test('Scenario 1: normal 30fps live stream keeps liveBmpInFlight <= 1 and closes every bitmap via staging canvas flip', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    let peakInFlight = 0;
    let openBitmaps = 0;
    const child = new CamInjChild();
    const env = makeMockEnv({
      onCreateBitmap: async () => {
        openBitmaps += 1;
        const bmp = {
          width: 1280,
          height: 720,
          close() {
            openBitmaps -= 1;
          },
        };
        return bmp;
      },
    });
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._configuredMode = 'live';
    child._mode = 'live';
    child._effectiveMode = 'live';
    child._outWidth = 1280;
    child._outHeight = 720;
    child._liveSubscribed = true;
    child._ensureCanvasMounted();

    const frameBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
    const flippedFronts = new Set();
    for (let seq = 1; seq <= 300; seq += 1) {
      child._enqueueLiveFrame({ seq, bytes: frameBytes, activeActorsSize: 1, subscribedActorsSize: 1 });
      // Wait for decode microtask to finish before checking peak
      while (child._liveDecoding) {
        await new Promise((r) => setImmediate(r));
      }
      const inFlight = child._getLiveBmpInFlight();
      if (inFlight > peakInFlight) peakInFlight = inFlight;
      assert.ok(inFlight <= 1, `expected liveBmpInFlight <= 1 at seq=${seq}, got ${inFlight}`);
      assert.equal(openBitmaps, 0, `expected 0 open ImageBitmaps after drain at seq=${seq}`);
      assert.ok(child._liveFrontCanvas, 'expected front staging canvas to be populated');
      flippedFronts.add(child._liveFrontCanvas);
      // Paint from front canvas
      assert.equal(child._paintCurrentFrame(false), true);
    }

    assert.equal(flippedFronts.size, 2, 'expected double-buffered staging canvases to alternate');
    assert.equal(child._liveBmpCreated, 300);
    assert.equal(child._liveBmpClosed, 300);
    assert.equal(child._liveBmpCloseFailed, 0);
    assert.equal(child._getLiveBmpInFlight(), 0);
    assert.ok(peakInFlight <= 1);
    assert.equal(child._liveBitmap, null, 'live ImageBitmap must not be retained across frames');
  });
});

test('Scenario 2: bmp.close() throwing is recorded without swallowing and trips hard watchdog circuit breaker', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    const child = new CamInjChild();
    const env = makeMockEnv({
      onCreateBitmap: async () => ({
        width: 1280,
        height: 720,
        close() {
          throw new Error('Xray close denied');
        },
      }),
    });
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._configuredMode = 'live';
    child._mode = 'live';
    child._effectiveMode = 'live';
    child._outWidth = 1280;
    child._outHeight = 720;
    child._liveSubscribed = true;
    child._ensureCanvasMounted();

    const frameBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
    for (let seq = 1; seq <= 4; seq += 1) {
      child._enqueueLiveFrame({ seq, bytes: frameBytes });
      while (child._liveDecoding) {
        await new Promise((r) => setImmediate(r));
      }
      child._checkMemoryWatchdog(Date.now() + seq * 500, { forceRss: true });
    }

    assert.ok(child._liveBmpCloseFailed >= 3, `expected closeFailed >= 3, got ${child._liveBmpCloseFailed}`);
    assert.match(String(child._liveBmpLastCloseError || ''), /Xray close denied/);
    assert.equal(child._memWatchdog.level, 'hard');
    assert.equal(child._liveDecodeTripped, true);
    assert.equal(child._effectiveMode, 'live-fallback');
    assert.ok(child._outWidth <= 640 && child._outHeight <= 360, `expected degraded <=640x360, got ${child._outWidth}x${child._outHeight}`);

    // Once tripped, new live frames must be dropped without creating more bitmaps
    const createdBefore = child._liveBmpCreated;
    child._enqueueLiveFrame({ seq: 99, bytes: frameBytes });
    await new Promise((r) => setImmediate(r));
    assert.equal(child._liveBmpCreated, createdBefore, 'tripped breaker must stop createImageBitmap');

    const statusMsgs = child._sentMessages.filter((m) => m.name === 'CamInj:Status');
    assert.ok(statusMsgs.some((m) => m.data?.watchdog?.level === 'hard'), 'hard trip must report status');
  });
});

test('Scenario 3: repeated live <-> pack switches leak zero bitmaps and soft watchdog evicts inactive action cache + caps 15fps', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    let openPack = 0;
    const makePackBmp = () => {
      openPack += 1;
      return { width: 1280, height: 720, close() { openPack -= 1; } };
    };
    const child = new CamInjChild();
    const env = makeMockEnv();
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._configuredMode = 'live';
    child._mode = 'live';
    child._effectiveMode = 'live';
    child._outWidth = 1280;
    child._outHeight = 720;
    child._liveSubscribed = true;
    child._ensureCanvasMounted();
    child._idleBitmaps = [makePackBmp(), makePackBmp()];

    const frameBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
    for (let i = 1; i <= 10; i += 1) {
      // Live frame
      child._configuredMode = 'live';
      child._liveLastFrameAt = Date.now();
      child._enqueueLiveFrame({ seq: i, bytes: frameBytes });
      while (child._liveDecoding) await new Promise((r) => setImmediate(r));
      assert.equal(child._paintCurrentFrame(false), true);
      assert.equal(child._getLiveBmpInFlight(), 0);

      // Switch to pack fallback
      child._liveLastFrameAt = Date.now() - 5000;
      assert.equal(child._paintCurrentFrame(false), true);
      assert.equal(child._effectiveMode, 'live-fallback');
      assert.equal(child._getLiveBmpInFlight(), 0);
    }

    // Soft watchdog: populate inactive action cache + push RSS > 1.5GB
    child._curAction = 'nod';
    child._actionBitmaps.set('nod', [makePackBmp()]);
    child._actionBitmaps.set('blink', [makePackBmp(), makePackBmp()]);
    child._livePendingFrame = { seq: 500, bytes: frameBytes };
    child._rssOverrideBytes = 1600 * 1024 * 1024; // 1.6 GB > 1.5 GB soft threshold
    const wdSoft = child._checkMemoryWatchdog(Date.now(), { forceRss: true });
    assert.equal(wdSoft.level, 'soft');
    assert.equal(wdSoft.liveFpsCap, 15);
    assert.equal(child._livePendingFrame, null, 'soft watchdog must drop pending frame');
    assert.equal(child._actionBitmaps.has('blink'), false, 'soft watchdog must evict inactive action cache');
    assert.equal(child._actionBitmaps.has('nod'), true, 'active action cache preserved on soft watchdog');

    // Recover below hysteresis
    child._rssOverrideBytes = 600 * 1024 * 1024;
    const wdRecovered = child._checkMemoryWatchdog(Date.now() + 5000, { forceRss: true });
    assert.equal(wdRecovered.level, 'normal');
    assert.equal(wdRecovered.liveFpsCap, null);

    // Cleanup verifies zero open pack bitmaps remain
    child.didDestroy();
    assert.equal(openPack, 0, 'didDestroy must close all pack bitmaps');
  });
});

test('Scenario 4: didDestroy during in-flight createImageBitmap closes resolved bitmap and cleans stray _lastDrawable', async () => {
  await withMockGeckoChild(async ({ CamInjChild }) => {
    let resolveDecode = null;
    let decodedClosed = false;
    let strayClosed = false;

    const child = new CamInjChild();
    const env = makeMockEnv({
      onCreateBitmap: () => new Promise((resolve) => {
        resolveDecode = () => resolve({
          width: 1280,
          height: 720,
          close() { decodedClosed = true; },
        });
      }),
    });
    child._xrayWin = env.xrayWin;
    child._pageWin = env.pageWin;
    child._configuredMode = 'live';
    child._liveSubscribed = true;
    child._ensureCanvasMounted();
    // Simulate a stray closeable _lastDrawable
    child._lastDrawable = { width: 1280, height: 720, close() { strayClosed = true; } };

    child._enqueueLiveFrame({ seq: 1, bytes: new Uint8Array([0xff, 0xd8, 0xff, 0xd9]) });
    // Wait until createImageBitmap is pending
    for (let i = 0; i < 10 && !resolveDecode; i += 1) {
      await new Promise((r) => setImmediate(r));
    }
    assert.ok(resolveDecode, 'createImageBitmap should be in flight');

    // Destroy actor mid-decode
    child.didDestroy();
    assert.equal(strayClosed, true, 'didDestroy must close stray _lastDrawable');
    assert.equal(child._lastDrawable, null);
    assert.equal(child._liveFrontCanvas, null);
    assert.ok(
      child._sentMessages.some((m) => m.name === 'CamInj:LiveSubscribe' && m.data?.subscribed === false),
      'didDestroy must unsubscribe live frames'
    );

    // Now resolve the in-flight decode; finally must close the late bitmap immediately
    resolveDecode();
    while (child._liveDecoding) {
      await new Promise((r) => setImmediate(r));
    }
    assert.equal(decodedClosed, true, 'late bitmap resolved after didDestroy must still be closed');
    assert.equal(child._getLiveBmpInFlight(), 0);
    assert.equal(child._liveBmpCloseFailed, 0);
  });
});

test('Scenario 5: multi-tab routing sends CamInj:LiveFrame only to subscribed actors and idle tabs decode 0 frames', async () => {
  // 5a. Child-side guard: unsubscribed actor ignores CamInj:LiveFrame
  await withMockGeckoChild(async ({ CamInjChild }) => {
    const camTab = new CamInjChild();
    const idleTab1 = new CamInjChild();
    const idleTab2 = new CamInjChild();
    for (const tab of [camTab, idleTab1, idleTab2]) {
      const env = makeMockEnv();
      tab._xrayWin = env.xrayWin;
      tab._pageWin = env.pageWin;
      tab._installed = true;
      tab._configuredMode = 'live';
      tab._mode = 'live';
    }
    camTab._liveSubscribed = true;
    camTab._ensureCanvasMounted();

    const payload = { seq: 1, bytes: new Uint8Array([0xff, 0xd8, 0xff, 0xd9]), activeActorsSize: 3, subscribedActorsSize: 1 };
    camTab.receiveMessage({ name: 'CamInj:LiveFrame', data: payload });
    idleTab1.receiveMessage({ name: 'CamInj:LiveFrame', data: payload });
    idleTab2.receiveMessage({ name: 'CamInj:LiveFrame', data: payload });

    while (camTab._liveDecoding || idleTab1._liveDecoding || idleTab2._liveDecoding) {
      await new Promise((r) => setImmediate(r));
    }

    assert.equal(camTab._liveBmpCreated, 1);
    assert.equal(camTab._liveBmpClosed, 1);
    assert.equal(camTab._getLiveBmpInFlight(), 0);
    assert.equal(idleTab1._liveBmpCreated, 0, 'idle tab 1 must decode 0 live frames');
    assert.equal(idleTab1._getLiveBmpInFlight(), 0);
    assert.equal(idleTab2._liveBmpCreated, 0, 'idle tab 2 must decode 0 live frames');
    assert.equal(idleTab2._getLiveBmpInFlight(), 0);
  });

  // 5b. Parent-side routing in bootstrap.sys.mjs: CamInj:LiveSubscribe tracks subscribedActors separately from activeActors
  const prevParent = globalThis.JSWindowActorParent;
  const prevServices = globalThis.Services;
  const prevCc = globalThis.Cc;
  const prevCi = globalThis.Ci;
  globalThis.JSWindowActorParent = class {
    constructor() {
      this.sent = [];
    }
    sendAsyncMessage(name, data) {
      this.sent.push({ name, data });
    }
  };
  globalThis.Services = {
    prefs: {
      PREF_INVALID: 0,
      getPrefType: () => 0,
      getBoolPref: (_k, d) => d,
      getIntPref: (_k, d) => d,
      getStringPref: (_k, d) => d,
      setBoolPref() {},
      setIntPref() {},
      setStringPref() {},
    },
    env: { exists: () => false, get: () => '' },
    dirsvc: { get: () => null },
    obs: { addObserver() {} },
  };
  globalThis.Cc = {};
  globalThis.Ci = {};
  try {
    const { CamInjParent } = await import(`../camera/kernel/bootstrap.sys.mjs?sub=${Date.now()}-${Math.floor(Math.random() * 1e6)}`);
    const tabCam = new CamInjParent();
    const tabIdle1 = new CamInjParent();
    const tabIdle2 = new CamInjParent();
    tabCam.actorCreated();
    tabIdle1.actorCreated();
    tabIdle2.actorCreated();

    // Only tabCam subscribes
    const rSub = tabCam.receiveMessage({ name: 'CamInj:LiveSubscribe', data: { subscribed: true } });
    assert.equal(rSub.ok, true);
    assert.equal(rSub.activeActorsSize, 3);
    assert.equal(rSub.subscribedActorsSize, 1);

    // GetInit on idle tab returns liveFrame: null and reports counts
    const initIdle = tabIdle1.receiveMessage({ name: 'CamInj:GetInit' });
    assert.equal(initIdle.activeActorsSize, 3);
    assert.equal(initIdle.subscribedActorsSize, 1);
    assert.equal(initIdle.liveFrame, null);

    // Unsubscribe + destroy cleans up cleanly
    const rUnsub = tabCam.receiveMessage({ name: 'CamInj:LiveSubscribe', data: { subscribed: false } });
    assert.equal(rUnsub.subscribedActorsSize, 0);
    tabCam.didDestroy();
    tabIdle1.didDestroy();
    tabIdle2.didDestroy();
  } finally {
    globalThis.JSWindowActorParent = prevParent;
    globalThis.Services = prevServices;
    globalThis.Cc = prevCc;
    globalThis.Ci = prevCi;
  }
});
