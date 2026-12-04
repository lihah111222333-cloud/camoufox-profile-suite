/*
 * Google QR→SMS verification rules — single source of truth.
 *
 * Loaded by BOTH runtimes, in this order:
 *   1. Firefox WebExtension background page: manifest.json -> background.scripts[0]
 *   2. Camoufox Studio bridge (desktop/server.mjs): side-effect ESM import
 *
 * Any drift between the two interception layers used to produce conflicting request headers
 * (one layer spoofing iPad UA while the other passed a desktop UA through, and vice versa),
 * which Google answers with 302 loops on /challenge/iap and 500s on the sign-in flow.
 * Keeping the predicate in ONE file makes both layers return byte-identical decisions.
 */
(function (root) {
    'use strict';

    const IPHONE_UA =
        'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1';
    const IPAD_MINI_UA =
        'Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1';

    // Sign-in flow endpoints that MUST keep the native desktop UA and MUST clear any
    // in-flight QR downgrade state. Mutating the UA mid-session (or losing the downgrade
    // mark) makes Google treat the request as a session hijack: 500 / rejected.
    const CLEAN_SIGNIN_PATH_FRAGMENTS = Object.freeze([
        '/signin/continue',
        '/v3/signin/continue',
        '/signin/challenge/continue',
        '/v3/signin/challenge/continue',
        '/restart',
        '/v3/signin/restart',
        '/servicelogin',
        '/v3/signin/servicelogin',
        '/signin/v2/identifier',
        '/v3/signin/identifier',
        '/checkcookie',
        '/speedbump',
        '/signin/rejected',
        '/v3/signin/rejected'
    ]);

    // Batchexecute RPC ids that only appear inside the SMS verification challenge.
    const VERIFICATION_RPC_IDS = Object.freeze(['B4hajb', 'QDvE4b', 'w262nb']);

    const UPLEVELING_PATH_FRAGMENTS = Object.freeze(['/uplevelingstep/', '/idvuplevelingui/']);
    const IAP_PATH_FRAGMENT = '/challenge/iap';

    function lower(value) {
        if (value === undefined || value === null) return '';
        return String(value).toLowerCase();
    }

    function includesAny(haystack, needles) {
        for (let i = 0; i < needles.length; i += 1) {
            if (haystack.indexOf(needles[i]) !== -1) return true;
        }
        return false;
    }

    // Exact host match: `indexOf('accounts.google.com')` would also match hostile hosts such as
    // accounts.google.com.attacker.tld and hand them the iPad UA of an unrelated site.
    function isGoogleAccountsHost(hostname) {
        return lower(hostname) === 'accounts.google.com';
    }

    function parseUrl(rawUrl, base) {
        try {
            return new URL(String(rawUrl), base || undefined);
        } catch {
            return null;
        }
    }

    function searchParam(urlObj, name) {
        try {
            return urlObj && urlObj.searchParams ? (urlObj.searchParams.get(name) || '') : '';
        } catch {
            return '';
        }
    }

    function normalizeReferer(headersOrReferer) {
        if (!headersOrReferer) return '';
        if (typeof headersOrReferer === 'string') return headersOrReferer;
        if (typeof headersOrReferer === 'object') {
            return String(headersOrReferer.referer || headersOrReferer.Referer || '');
        }
        return '';
    }

    function hasIdvXdevice(urlObj, rawUrlLower) {
        if (searchParam(urlObj, 'idv_xdevice') === '1') return true;
        return rawUrlLower.indexOf('idv_xdevice=1') !== -1 || rawUrlLower.indexOf('idv_xdevice%3d1') !== -1;
    }

    function referralHasIdvXdevice(refLower) {
        return refLower.indexOf('idv_xdevice=1') !== -1 || refLower.indexOf('idv_xdevice%3d1') !== -1;
    }

    /**
     * Decide the User-Agent a request to accounts.google.com must carry.
     *
     * @param {string} rawUrl
     * @param {{referer?: string|object, initiatorUrl?: string, isDowngradedTab?: boolean}} [options]
     * @returns {string|null} null => pass the request through untouched (native desktop UA)
     */
    function computeGoogleVerificationUa(rawUrl, options) {
        const opts = options || {};
        const raw = String(rawUrl || '');
        if (!raw) return null;
        const urlObj = parseUrl(raw, 'https://accounts.google.com/');
        if (!urlObj) return null;
        if (!isGoogleAccountsHost(urlObj.hostname)) return null;

        const path = lower(urlObj.pathname);
        const rawUrlLower = raw.toLowerCase();
        const refLower = `${lower(normalizeReferer(opts.referer))} ${lower(opts.initiatorUrl)}`.trim();

        // 1. QR presentation page: never spoof. A mobile/iPad UA makes Google believe the
        //    device can scan itself, so the QR code is skipped ("no QR before redirect").
        if (path.indexOf('/qrcode') !== -1) return null;

        // 2. Clean sign-in flow (endpoint or initiator): never spoof.
        if (includesAny(path, CLEAN_SIGNIN_PATH_FRAGMENTS)) return null;
        if (refLower && includesAny(refLower, CLEAN_SIGNIN_PATH_FRAGMENTS)) return null;

        // 3. QR scan simulation (the phone that scans the code is an iPhone).
        if (path.indexOf('/devicephoneverification/') !== -1) return IPHONE_UA;

        const idvXdeviceInUrl = hasIdvXdevice(urlObj, rawUrlLower);
        const idvXdeviceInReferer = referralHasIdvXdevice(refLower);
        const isDowngradedTab = opts.isDowngradedTab === true;

        const isUplevelingPath = includesAny(path, UPLEVELING_PATH_FRAGMENTS);
        const isIapPath = path.indexOf(IAP_PATH_FRAGMENT) !== -1;

        const isUplevelingDowngraded = isUplevelingPath && (idvXdeviceInUrl || idvXdeviceInReferer);
        const isDowngradeTarget =
            (isIapPath && (idvXdeviceInUrl || idvXdeviceInReferer)) || isUplevelingDowngraded;

        // 4. Subresources of the QR page keep the desktop UA unless they are the downgrade itself.
        if (refLower.indexOf('/qrcode') !== -1 && !isDowngradeTarget) return null;

        let sourcePath = '';
        try {
            sourcePath = lower(decodeURIComponent(searchParam(urlObj, 'source-path')));
        } catch {
            sourcePath = lower(searchParam(urlObj, 'source-path'));
        }
        const isIapSource = sourcePath.indexOf(IAP_PATH_FRAGMENT) !== -1 && sourcePath.indexOf('/qrcode') === -1;

        // The same RPC ids also fire on the ordinary password / TOTP steps, so the id alone must
        // never force a UA swap: require explicit evidence that this really is the verification
        // challenge (idv_xdevice flag, downgraded tab/page, IAP or upleveling path, IAP source-path).
        const rpcIds = searchParam(urlObj, 'rpcids');
        let rpcIdMatched = false;
        for (let i = 0; i < VERIFICATION_RPC_IDS.length; i += 1) {
            if (rpcIds.indexOf(VERIFICATION_RPC_IDS[i]) !== -1) {
                rpcIdMatched = true;
                break;
            }
        }
        const isVerificationRpc = Boolean(
            rpcIdMatched && (idvXdeviceInUrl || idvXdeviceInReferer || isDowngradedTab || isIapPath || isUplevelingPath || isIapSource)
        );

        const isSmsVerificationFlow = Boolean(
            isUplevelingDowngraded ||
                (idvXdeviceInUrl && isIapPath) ||
                idvXdeviceInReferer ||
                isVerificationRpc ||
                (isIapSource && idvXdeviceInReferer) ||
                (isDowngradedTab && (isIapPath || isUplevelingPath))
        );

        return isSmsVerificationFlow ? IPAD_MINI_UA : null;
    }

    /**
     * True when a top-level navigation means "we left the downgraded challenge":
     * the page is a QR presentation page, a clean sign-in step, or a non-Google host.
     *
     * NOTE: subresource-style endpoints such as /_/bscframe and /generate_204 are loaded by
     * the QR page itself and MUST NOT reset the downgrade state.
     */
    function shouldResetDowngradeState(rawUrl) {
        const raw = String(rawUrl || '');
        if (!raw || raw.indexOf('about:') === 0) return false;
        const urlObj = parseUrl(raw, 'https://accounts.google.com/');
        if (!urlObj) return true;
        if (!isGoogleAccountsHost(urlObj.hostname)) return true;
        const path = lower(urlObj.pathname);
        return path.indexOf('/qrcode') !== -1 || includesAny(path, CLEAN_SIGNIN_PATH_FRAGMENTS);
    }

    function withIdvXdevice(href) {
        const base = String(href || '');
        const cleaned = base
            .replace(/([?&])idv_xdevice=[^&#]*&?/g, '$1')
            .replace(/[?&](?=$|#)/, '')
            .replace(/[?&]$/, '');
        const sep = cleaned.indexOf('?') === -1 ? '?' : '&';
        return `${cleaned}${sep}idv_xdevice=1`;
    }

    /**
     * Build the post-downgrade navigation target for a QR challenge page.
     *
     * Regression guard (commit 9f36633): following `continue=https://accounts.google.com/
     * uplevelingstep/selection` while we are ALREADY inside /challenge/iap drops the live
     * IAP session path, so Google bounces back into /challenge/iap -> infinite 302 loop.
     * The `continue` target is only valid from a pre-challenge step (e.g. /signin/continue).
     */
    function buildDowngradeRedirectUrl(curHref) {
        const href = String(curHref || '');
        const cur = parseUrl(href, 'https://accounts.google.com/');
        if (!cur) return withIdvXdevice(href);
        try {
            return buildDowngradeRedirectUrlFrom(cur, href);
        } catch {
            return withIdvXdevice(href);
        }
    }

    function buildDowngradeRedirectUrlFrom(cur, href) {

        const pathLower = lower(cur.pathname);
        // `idv_xdevice=1` is the only thing that means "this tab is already inside the downgraded
        // challenge". `/challenge/iap/qrcode` merely contains the IAP path fragment — matching it
        // suppressed the documented `uplevelingstep/selection` redirect for the QR page itself and
        // left the tab on the legacy `/challenge/iap` phone form, whose submit RPC answers with a
        // bare error and Google renders "Something went wrong. Try again.".
        const alreadyDowngradedTab = searchParam(cur, 'idv_xdevice') === '1';
        const cont = searchParam(cur, 'continue');
        const activeTL = searchParam(cur, 'TL') || searchParam(cur, 'tl');

        if (!alreadyDowngradedTab && cont && cont.indexOf('/uplevelingstep/') !== -1) {
            // Upstream (content.js): when the QR page carries
            //   continue=https://accounts.google.com/uplevelingstep/...
            // that URL is used VERBATIM — only `idv_xdevice=1` is stripped/re-appended.
            //
            // It carries its own `TL`, which is NOT the QR challenge's TL. Overwriting it with the
            // outer `TL` makes Google reject the token and 302 straight back to /challenge/iap/qrcode
            // (measured: outer TL → 302, upstream's nested TL → 200 uplevelingstep page).
            const cleaned = cont.replace(/([?&])idv_xdevice=[^&#]*&?/g, '$1').replace(/[?&]$/, '');
            const sep = cleaned.indexOf('?') === -1 ? '?' : '&';
            return `${cleaned}${sep}idv_xdevice=1`;
        }

        const target = new URL(href, cur.origin);
        target.pathname = target.pathname.replace(/\/qrcode\/?$/, '').replace('/qrcode', '');
        if (activeTL) {
            target.searchParams.delete('tl');
            target.searchParams.set('TL', activeTL);
        }
        // `cid=1` is only needed to make Google render the challenge instead of the QR page.
        // A tab that already carries idv_xdevice=1 is already inside the downgraded challenge, so
        // the rewrite must stay byte-identical and the caller can skip a pointless reload.
        const alreadyDowngraded = target.searchParams.get('idv_xdevice') === '1';
        if (!alreadyDowngraded && !target.searchParams.has('cid')) target.searchParams.set('cid', '1');
        // Preserve the challenge envelope parameters Google validated on the QR page.
        const passthrough = ['flowName', 'sarp', 'scc'];
        for (let i = 0; i < passthrough.length; i += 1) {
            const key = passthrough[i];
            const value = searchParam(cur, key);
            if (value && !target.searchParams.has(key)) target.searchParams.set(key, value);
        }
        target.searchParams.set('idv_xdevice', '1');
        return target.toString();
    }

    /**
     * Legacy in-challenge target: the QR presentation page minus `/qrcode`, tagged `idv_xdevice=1`.
     *
     * Used only as a fallback when Google bounces the documented `uplevelingstep/selection`
     * redirect back to the QR page (the 302 ping-pong) — a dead-end on the QR page is worse than
     * the legacy phone form, which at least renders the SMS option.
     */
    function buildChallengeFallbackUrl(href) {
        const raw = String(href || '');
        const cur = parseUrl(raw, 'https://accounts.google.com/');
        if (!cur) return raw;
        const target = new URL(raw, cur.origin);
        target.pathname = target.pathname.replace(/\/qrcode\/?$/, '').replace('/qrcode', '');
        const activeTL = searchParam(cur, 'TL') || searchParam(cur, 'tl');
        if (activeTL) {
            target.searchParams.delete('tl');
            target.searchParams.set('TL', activeTL);
        }
        if (!target.searchParams.has('cid')) target.searchParams.set('cid', '1');
        target.searchParams.set('idv_xdevice', '1');
        return target.toString();
    }

    const api = {
        version: 2,
        IPHONE_UA,
        IPAD_MINI_UA,
        CLEAN_SIGNIN_PATH_FRAGMENTS,
        VERIFICATION_RPC_IDS,
        UPLEVELING_PATH_FRAGMENTS,
        IAP_PATH_FRAGMENT,
        isGoogleAccountsHost,
        computeGoogleVerificationUa,
        shouldResetDowngradeState,
        buildDowngradeRedirectUrl,
        buildChallengeFallbackUrl
    };

    root.CamoufoxQrUaRules = api;
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    }
})(typeof globalThis !== 'undefined' ? globalThis : typeof self !== 'undefined' ? self : this);
