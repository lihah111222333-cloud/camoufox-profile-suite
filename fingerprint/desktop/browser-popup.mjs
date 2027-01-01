// SPDX-License-Identifier: AGPL-3.0-or-later
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

// Runs in the bundled browser's existing AutoConfig scope, never in a web page.
// Keep this function self-contained. Firefox's "popup" site permission also
// allows third-party redirects and is inherited by subdomains. Do not grant it.
function studioPopupObserver() {
    const S = Services;
    if (S.env.get('CAMOUFOX_STUDIO_POPUPS') !== '1') return;
    const { classes: Cc, interfaces: Ci } = Components;
    const log = S.env.get('CAMOUFOX_STUDIO_POPUP_LOG');
    const origins = new Set(['https://cloud.google.com', 'https://console.cloud.google.com']);
    const seen = new WeakMap();
    let sequence = 0;
    let writes = 0;

    // Only append bounded ASCII records to the private file created by Studio.
    // Never put a URL, query, window name, page text or exception into the file.
    function report(kind, fields = {}) {
        if (!log || writes >= 257) return;
        let stream;
        try {
            const file = Cc['@mozilla.org/file/local;1'].createInstance(Ci.nsIFile);
            file.initWithPath(log);
            if (!file.isFile() || file.isSymlink()) return;
            const data = ++writes === 257 ? { kind: 'limit' } : { kind, at: Date.now(), ...fields };
            const line = JSON.stringify(data) + '\n';
            stream = Cc['@mozilla.org/network/file-output-stream;1'].createInstance(Ci.nsIFileOutputStream);
            stream.init(file, 0x02 | 0x10, 0o600, 0); // write + append, no create
            stream.write(line, line.length);
        } catch { /* reporting must not affect navigation */ }
        finally { try { stream?.close(); } catch {} }
    }

    // Equivalent to the browser's "Show this popup" command. Only dismiss the
    // prompt after a new tab from this opener reaches the actual requested URI.
    function recover(win, browser, popup, uri, fields) {
        const tabs = win.gBrowser;
        const blocker = browser.popupAndRedirectBlocker;
        const opener = tabs.getTabForBrowser(browser);
        let child = null;
        const onOpen = event => {
            const tab = event.target;
            if (tab.openerTab === opener || tab.linkedBrowser?.browsingContext?.opener === browser.browsingContext) {
                child = tab.linkedBrowser;
            }
        };
        const listener = {
            onLocationChange(target, progress, _request, location) {
                if (!child || target !== child || !progress.isTopLevel || !uri.equalsExceptRef(location)) return;
                finish('recovered');
                if (browser.browsingContext?.currentWindowGlobal?.innerWindowId !== popup.innerWindowId ||
                    blocker.getBlockedPopupCount() !== 1 || blocker.isRedirectBlocked()) return;
                const box = tabs.getNotificationBox(browser);
                const notification = box.getNotificationWithValue('popup-blocked');
                if (notification) box.removeNotification(notification);
            }
        };
        const finish = kind => {
            win.clearTimeout(timer);
            tabs.tabContainer.removeEventListener('TabOpen', onOpen);
            tabs.removeTabsProgressListener(listener);
            report(kind, fields);
        };
        const timer = win.setTimeout(() => finish('unconfirmed'), 8000);
        tabs.tabContainer.addEventListener('TabOpen', onOpen);
        tabs.addTabsProgressListener(listener);
        try {
            blocker.unblockPopup(popup.browsingContext, popup.innerWindowId, popup.reportIndex);
        } catch {
            finish('unconfirmed');
        }
    }

    function decide(win, browser, popup, principal, isFrame, uri) {
        if (isFrame) return 'frame';
        if (!origins.has(principal.originNoSuffix)) return 'source_origin';
        if (!uri) return 'unknown_destination';
        if (uri.userPass || !origins.has(uri.prePath)) return 'destination_origin';
        if (browser !== win.gBrowser.selectedBrowser) return 'background';
        const blocker = browser.popupAndRedirectBlocker;
        if (popup.reportIndex !== 0 || blocker.getBlockedPopupCount() !== 1) return 'multiple_blocked';
        if (blocker.isRedirectBlocked()) return 'redirect_blocked';
        if (blocker.hasBeenDismissed()) return 'dismissed';
        if (S.prefs.prefIsLocked('dom.disable_open_during_load')) return 'policy';
        if (S.perms.testPermissionFromPrincipal(principal, 'popup') !== S.perms.UNKNOWN_ACTION) return 'site_permission';
        return 'first_party';
    }

    async function onBlocked(win, browser) {
        const blocker = browser.popupAndRedirectBlocker;
        if (!blocker?.getBlockedPopupCount()) return; // also fires on navigation/teardown
        const top = browser.browsingContext;
        const document = top.currentWindowGlobal;
        const popups = await blocker.getBlockedPopups();
        if (!document || top.currentWindowGlobal !== document) return;
        for (const popup of popups) {
            const source = popup.browsingContext.currentWindowGlobal;
            if (!source || source.innerWindowId !== popup.innerWindowId ||
                popup.reportIndex < (seen.get(source) || 0)) continue;
            seen.set(source, popup.reportIndex + 1);
            const principal = source.documentPrincipal;
            if (!principal.isContentPrincipal || !/^https?:\/\//.test(principal.originNoSuffix)) continue;
            let uri;
            try { uri = S.io.newURI(popup.popupWindowURISpec); } catch {}
            const web = uri && (uri.schemeIs('http') || uri.schemeIs('https'));
            const isFrame = source !== document;
            const decision = decide(win, browser, popup, principal, isFrame, web ? uri : null);
            const fields = {
                id: ++sequence, sourceHost: principal.asciiHost, targetHost: web ? uri.asciiHost : '',
                isFrame, decision, recoveryRequested: decision === 'first_party'
            };
            report('blocked', fields);
            if (fields.recoveryRequested) recover(win, browser, popup, uri, fields);
        }
    }

    S.obs.addObserver(win => {
        win.addEventListener('DOMUpdateBlockedPopups', event => {
            onBlocked(win, event.originalTarget).catch(() => report('observer_error'));
        }, true);
        report('ready');
    }, 'browser-delayed-startup-finished');
}

const start = '// ---- STUDIO POPUP OBSERVER START ----';
const end = '// ---- STUDIO POPUP OBSERVER END ----';

export function withStudioPopupConfig(config) {
    const block = `${start}\n(${studioPopupObserver.toString()})();\n${end}`;
    const from = config.indexOf(start);
    if (from === -1) return `${config.trimEnd()}\n\n${block}\n`;
    const to = config.indexOf(end, from);
    if (to === -1) throw new Error('Incomplete Studio popup observer in camoufox.cfg');
    return config.slice(0, from) + block + config.slice(to + end.length);
}

// One private append-only channel per launch, outside the synced browser profile.
// Keep the original fd, so replacing the path never changes what we read.
export function createPopupSession({ tmpDir, telemetryEnabled, observer }) {
    const env = { CAMOUFOX_STUDIO_POPUPS: '1' };
    const filename = path.join(tmpDir, `studio-popups-${randomUUID()}.jsonl`);
    let status = telemetryEnabled ? 'pending' : 'disabled';
    let fd, watcher, pending = '', records = 0;
    function drain() {
        if (fd === undefined || records >= 257) return;
        try {
            const chunk = Buffer.allocUnsafe(8192);
            let n;
            while ((n = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
                const lines = (pending + chunk.toString('utf8', 0, n)).split('\n');
                pending = lines.pop();
                if (pending.length > 2048) throw new Error('Invalid popup record');
                for (const line of lines) {
                    if (++records > 257) { status = 'limit'; return; }
                    const record = JSON.parse(line);
                    if (record.kind === 'ready') {
                        if (status === 'pending') status = 'ready';
                    }
                    else if (record.kind === 'limit' || record.kind === 'observer_error') status = record.kind;
                    else observer?.recordNativePopup(record);
                }
            }
        } catch { status = 'observer_error'; }
    }
    if (telemetryEnabled) {
        try {
            fd = fs.openSync(filename, 'wx+', 0o600);
            watcher = fs.watch(filename, { persistent: false }, drain);
            watcher.on('error', () => { status = 'observer_error'; });
            env.CAMOUFOX_STUDIO_POPUP_LOG = filename;
        } catch { status = 'observer_error'; }
    }
    return {
        env,
        status() { drain(); return status; },
        close() {
            try { watcher?.close(); } catch {}
            drain();
            if (fd !== undefined) {
                try { fs.closeSync(fd); } catch {}
                fd = undefined;
                try { fs.unlinkSync(filename); } catch {}
            }
            return status === 'pending' ? 'unavailable' : status;
        }
    };
}
