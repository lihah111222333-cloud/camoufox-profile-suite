import fs from 'node:fs';
import path from 'node:path';
import { getStateDirectory } from '../utils/state-paths.js';
import { ensurePrivateDirectory, writePrivateFile } from '../utils/private-storage.js';

const HOST_GPU_CACHE_INSTALLED = Symbol.for('gmail-account-creator.persistentHostGpuCacheInstalled');
const HOST_DISPLAY_CACHE_INSTALLED = Symbol.for('gmail-account-creator.hostDisplayCacheInstalled');
const DISPLAY_CACHE_HIT_TTL_MS = 60_000;
const DISPLAY_CACHE_NULL_TTL_MS = 5_000;
const DISPLAY_ENV_KEYS = [
    'DISPLAY',
    'WAYLAND_DISPLAY',
    'GDK_BACKEND',
    'LIBGL_ALWAYS_SOFTWARE',
    '__NV_PRIME_RENDER_OFFLOAD',
    '__GLX_VENDOR_LIBRARY_NAME',
    'DRI_PRIME',
    'MESA_VK_DEVICE_SELECT'
];
const GPU_PREF_KEYS = [
    'gfx.webrender.software',
    'layers.acceleration.disabled',
    'webgl.disabled',
    'media.hardware-video-decoding.enabled',
    'widget.dmabuf.force-enabled',
    'gfx.x11-egl.force-enabled'
];

const memoryHostGpuCache = new Map();
const inFlightHostGpuProbes = new Map();
let diskCacheLoadedForPath = null;

function isValidCachedGpuValue(gpu) {
    return (
        gpu === null ||
        (Array.isArray(gpu) &&
            gpu.length === 2 &&
            typeof gpu[0] === 'string' &&
            gpu[0].length > 0 &&
            typeof gpu[1] === 'string' &&
            gpu[1].length > 0)
    );
}

function resolveHostGpuCacheFilePath(stateDirHint = null) {
    try {
        const dir = stateDirHint || getStateDirectory();
        if (!dir || typeof dir !== 'string') return null;
        return path.join(dir, 'host-gpu-cache.json');
    } catch {
        return null;
    }
}

function loadDiskHostGpuCacheOnce(cacheFilePath) {
    if (!cacheFilePath || diskCacheLoadedForPath === cacheFilePath) return;
    diskCacheLoadedForPath = cacheFilePath;
    try {
        if (!fs.existsSync(cacheFilePath)) return;
        const parsed = JSON.parse(fs.readFileSync(cacheFilePath, 'utf8'));
        const entries = parsed?.entries;
        if (!entries || typeof entries !== 'object') return;
        for (const [k, v] of Object.entries(entries)) {
            if (v && typeof v === 'object' && isValidCachedGpuValue(v.gpu) && !memoryHostGpuCache.has(k)) {
                memoryHostGpuCache.set(k, v.gpu ? [v.gpu[0], v.gpu[1]] : null);
            }
        }
    } catch {
        // Ignore corrupt or inaccessible cache files and fall back to live probe.
    }
}

function persistDiskHostGpuCache(cacheFilePath) {
    if (!cacheFilePath) return;
    try {
        const dir = path.dirname(cacheFilePath);
        ensurePrivateDirectory(dir, { requireOwner: true });
        const entries = {};
        for (const [k, gpu] of memoryHostGpuCache.entries()) {
            entries[k] = { gpu: gpu ? [gpu[0], gpu[1]] : null, updatedAt: new Date().toISOString() };
        }
        writePrivateFile(cacheFilePath, `${JSON.stringify({ version: 1, entries }, null, 2)}\n`);
    } catch {
        // Best-effort persistence; in-memory cache still accelerates this process.
    }
}

let cachedDisplayEntry = null;

function patchCamoufoxUtilsDeps(utilsMod, stateDirHint = null) {
    const deps = utilsMod?.utilsDeps;
    if (!deps) return false;

    if (typeof deps.largestDisplay === 'function' && !deps.largestDisplay[HOST_DISPLAY_CACHE_INSTALLED]) {
        const originalLargestDisplay = deps.largestDisplay.bind(deps);
        const wrappedLargestDisplay = function cachedLargestDisplay() {
            const now = Date.now();
            if (cachedDisplayEntry && now < cachedDisplayEntry.expiresAt) {
                return cachedDisplayEntry.value ? { ...cachedDisplayEntry.value } : null;
            }
            const probed = originalLargestDisplay();
            const isValid = Boolean(
                probed &&
                typeof probed === 'object' &&
                Number.isFinite(probed.width) &&
                Number.isFinite(probed.height) &&
                probed.width > 0 &&
                probed.height > 0
            );
            cachedDisplayEntry = {
                value: isValid ? { width: probed.width, height: probed.height } : null,
                expiresAt: now + (isValid ? DISPLAY_CACHE_HIT_TTL_MS : DISPLAY_CACHE_NULL_TTL_MS)
            };
            return cachedDisplayEntry.value ? { ...cachedDisplayEntry.value } : null;
        };
        Object.defineProperty(wrappedLargestDisplay, HOST_DISPLAY_CACHE_INSTALLED, { value: true });
        deps.largestDisplay = wrappedLargestDisplay;
    }

    if (typeof deps.hostGpu !== 'function') return false;
    if (deps.hostGpu[HOST_GPU_CACHE_INSTALLED]) return true;

    const originalHostGpu = deps.hostGpu.bind(deps);
    const wrappedHostGpu = async function cachedHostGpu(executablePath, headless, env = {}, prefs = {}) {
        const cacheFilePath = resolveHostGpuCacheFilePath(stateDirHint);
        loadDiskHostGpuCacheOnce(cacheFilePath);

        let defaultLaunchPath = '';
        let verStr = 'unknown';
        try {
            defaultLaunchPath = String(deps.launchPath?.() || '');
        } catch {}
        try {
            verStr = String(deps.installedVerStr?.() || 'unknown');
        } catch {}

        const execStr = String(executablePath || defaultLaunchPath || '');
        const isProfileDockClone = /\/Browser-[^/]+\.app\/Contents\/MacOS\/camoufox$/i.test(execStr);
        const canonicalExecKey = isProfileDockClone && defaultLaunchPath ? defaultLaunchPath : execStr;

        const sourceEnv = env && typeof env === 'object' ? env : process.env;
        const displayEnv = DISPLAY_ENV_KEYS
            .filter((k) => sourceEnv[k] !== undefined && sourceEnv[k] !== '')
            .map((k) => [k, String(sourceEnv[k])]);
        const sourcePrefs = prefs && typeof prefs === 'object' ? prefs : {};
        const gpuPrefs = GPU_PREF_KEYS
            .filter((k) => k in sourcePrefs)
            .map((k) => [k, sourcePrefs[k]]);

        const cacheKey = JSON.stringify([
            verStr,
            process.platform,
            process.arch,
            canonicalExecKey,
            Boolean(headless),
            displayEnv,
            gpuPrefs
        ]);

        if (memoryHostGpuCache.has(cacheKey)) {
            const hit = memoryHostGpuCache.get(cacheKey);
            return hit ? [hit[0], hit[1]] : null;
        }

        let pending = inFlightHostGpuProbes.get(cacheKey);
        if (!pending) {
            const probeExecutable = isProfileDockClone && defaultLaunchPath ? defaultLaunchPath : executablePath;
            pending = Promise.resolve()
                .then(() => originalHostGpu(probeExecutable, headless, env, prefs))
                .then((gpu) => {
                    if (isValidCachedGpuValue(gpu)) {
                        memoryHostGpuCache.set(cacheKey, gpu ? [gpu[0], gpu[1]] : null);
                        persistDiskHostGpuCache(cacheFilePath);
                    }
                    return gpu;
                })
                .finally(() => {
                    inFlightHostGpuProbes.delete(cacheKey);
                });
            inFlightHostGpuProbes.set(cacheKey, pending);
        }
        const resolved = await pending;
        return Array.isArray(resolved) ? [resolved[0], resolved[1]] : resolved;
    };

    Object.defineProperty(wrappedHostGpu, HOST_GPU_CACHE_INSTALLED, { value: true });
    deps.hostGpu = wrappedHostGpu;
    return true;
}

/**
 * Wrap `camoufox/dist/utils.js` `utilsDeps.hostGpu` and `utilsDeps.largestDisplay` across BOTH
 * root `node_modules/camoufox` and `desktop/node_modules/camoufox` ESM instances so the hidden-browser
 * WebGL probe (~2-9s) and `system_profiler SPDisplaysDataType` (~260ms sync) are cached across
 * per-profile `Browser-<serial>.app` wrappers and process restarts (`<stateDir>/host-gpu-cache.json`).
 */
export async function installPersistentHostGpuCache(stateDirHint = null, extraUtilsMod = null) {
    let patchedAny = false;
    if (extraUtilsMod) {
        try {
            patchedAny = patchCamoufoxUtilsDeps(extraUtilsMod, stateDirHint) || patchedAny;
        } catch {}
    }
    try {
        const rootUtilsMod = await import('camoufox/dist/utils.js');
        patchedAny = patchCamoufoxUtilsDeps(rootUtilsMod, stateDirHint) || patchedAny;
    } catch {}
    try {
        const desktopUtilsUrl = new URL('../../desktop/node_modules/camoufox/dist/utils.js', import.meta.url);
        if (fs.existsSync(desktopUtilsUrl)) {
            const desktopUtilsMod = await import(desktopUtilsUrl.href);
            patchedAny = patchCamoufoxUtilsDeps(desktopUtilsMod, stateDirHint) || patchedAny;
        }
    } catch {}
    return patchedAny;
}
