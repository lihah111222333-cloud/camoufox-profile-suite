/** @typedef {boolean | 'virtual' | 'virtual-gpu'} HeadlessMode */

/** @returns {HeadlessMode | undefined} */
export function parseHeadlessMode(value) {
    if (typeof value === 'boolean') return value;
    if (value === 1 || value === 0) return value === 1;
    if (typeof value !== 'string') return undefined;
    const mode = value.trim().toLowerCase();
    if (mode === 'virtual' || mode === 'virtual-gpu') return mode;
    if (['true', 'yes', '1'].includes(mode)) return true;
    if (['false', 'no', '0'].includes(mode)) return false;
    return undefined;
}

// Both virtual backends draw a window, but neither uses the host monitor.
export function usesHostDisplay(mode, cloudMode = false) {
    return !cloudMode && mode === false;
}

/** @returns {HeadlessMode} */
export function resolveHeadlessMode(explicit, env = process.env, platform = process.platform, display = env) {
    for (const [name, value] of [
        ['headless', explicit],
        ['CAMOUFOX_HEADLESS_MODE', env?.CAMOUFOX_HEADLESS_MODE],
        ['CAMOUFOX_HEADLESS', env?.CAMOUFOX_HEADLESS]
    ]) {
        if (value == null || (typeof value === 'string' && !value.trim())) continue;
        const mode = parseHeadlessMode(value);
        if (mode === undefined) {
            throw new TypeError(`${name} must be true, false, virtual or virtual-gpu`);
        }
        return mode;
    }

    if (platform !== 'linux' || display?.DISPLAY?.trim() || display?.WAYLAND_DISPLAY?.trim()) return false;
    return parseHeadlessMode(env?.CAMOUFOX_NO_XVFB) === true ? true : 'virtual';
}
