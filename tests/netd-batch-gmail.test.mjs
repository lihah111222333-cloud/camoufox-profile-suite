// Automated unit & integration tests for scripts/netd-batch-gmail.mjs
// Run: node --test tests/netd-batch-gmail.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    COUNTRY_META,
    ManualIntervention,
    parseArgs,
    resolveLocale,
    buildCamoufoxLaunchOptions,
    buildSignupUrl,
    isLanguagePickerElement,
    clickPrimaryButton,
    selectFieldComboboxOption,
    gotoSignup,
    fillBirthdayGender,
    fillUsername
} from '../scripts/netd-batch-gmail.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_PATH = path.resolve(__dirname, '..', 'scripts', 'netd-batch-gmail.mjs');

// ---------------------------------------------------------------------------
// Minimal DOM + Playwright Page mock (no live browser/network required)
// ---------------------------------------------------------------------------

function splitTopLevel(str, delimiter) {
    const parts = [];
    let cur = '';
    let depthParen = 0;
    let depthBracket = 0;
    let quote = null;
    for (let i = 0; i < str.length; i++) {
        const ch = str[i];
        if (quote) {
            cur += ch;
            if (ch === quote && str[i - 1] !== '\\') quote = null;
            continue;
        }
        if (ch === '"' || ch === "'") {
            quote = ch;
            cur += ch;
            continue;
        }
        if (ch === '(') depthParen++;
        else if (ch === ')') depthParen--;
        else if (ch === '[') depthBracket++;
        else if (ch === ']') depthBracket--;
        if (depthParen === 0 && depthBracket === 0 && ch === delimiter) {
            parts.push(cur);
            cur = '';
            continue;
        }
        cur += ch;
    }
    if (cur) parts.push(cur);
    return parts;
}

function splitTokensWhitespace(str) {
    const tokens = [];
    let cur = '';
    let depthParen = 0;
    let depthBracket = 0;
    let quote = null;
    for (let i = 0; i < str.length; i++) {
        const ch = str[i];
        if (quote) {
            cur += ch;
            if (ch === quote && str[i - 1] !== '\\') quote = null;
            continue;
        }
        if (ch === '"' || ch === "'") {
            quote = ch;
            cur += ch;
            continue;
        }
        if (ch === '(') depthParen++;
        else if (ch === ')') depthParen--;
        else if (ch === '[') depthBracket++;
        else if (ch === ']') depthBracket--;
        if (depthParen === 0 && depthBracket === 0 && /\s/.test(ch)) {
            if (cur) {
                tokens.push(cur);
                cur = '';
            }
            continue;
        }
        cur += ch;
    }
    if (cur) tokens.push(cur);
    return tokens;
}

function unescapeCss(s) {
    return String(s || '').replace(/\\(.)/g, '$1');
}

function matchesSimplePart(node, compound) {
    let s = compound.trim();
    if (!s) return false;

    // Extract :not(...) clauses
    const notSelectors = [];
    let cleaned = '';
    for (let i = 0; i < s.length; i++) {
        if (s.slice(i, i + 5) === ':not(') {
            let depth = 1;
            let j = i + 5;
            while (j < s.length && depth > 0) {
                if (s[j] === '(') depth++;
                else if (s[j] === ')') depth--;
                j++;
            }
            notSelectors.push(s.slice(i + 5, j - 1));
            i = j - 1;
        } else {
            cleaned += s[i];
        }
    }

    for (const ns of notSelectors) {
        if (matchesSelector(node, ns)) return false;
    }

    s = cleaned.trim();
    if (!s) return true;

    // Extract attribute selectors [...]
    const attrs = [];
    let rest = '';
    for (let i = 0; i < s.length; i++) {
        if (s[i] === '[') {
            let j = i + 1;
            let q = null;
            while (j < s.length) {
                if (q) {
                    if (s[j] === q && s[j - 1] !== '\\') q = null;
                } else if (s[j] === '"' || s[j] === "'") {
                    q = s[j];
                } else if (s[j] === ']') {
                    break;
                }
                j++;
            }
            attrs.push(s.slice(i + 1, j));
            i = j;
        } else {
            rest += s[i];
        }
    }

    // Parse optional tag (or *) + #id from rest
    if (rest) {
        const m = rest.match(/^(\*|[a-zA-Z0-9_-]*)(?:#((?:\\.|[^#.\s])+))?$/);
        if (!m) return false;
        const [, tagPart, idPart] = m;
        if (tagPart && tagPart !== '*' && node.tag !== tagPart.toLowerCase()) return false;
        if (idPart && node.getAttribute('id') !== unescapeCss(idPart)) return false;
    }

    for (const rawAttr of attrs) {
        const m = rawAttr.match(/^\s*([a-zA-Z0-9_-]+)(?:\s*(\*?=)\s*(?:"((?:\\.|[^"])*)"|'((?:\\.|[^'])*)'|([^\s\]]+))(?:\s+(i))?)?\s*$/);
        if (!m) return false;
        const [, attrName, op, dq, sq, bare, flagI] = m;
        const actual = node.getAttribute(attrName);
        if (!op) {
            if (actual === null || actual === undefined) return false;
            continue;
        }
        if (actual === null || actual === undefined) return false;
        const expected = unescapeCss(dq ?? sq ?? bare ?? '');
        const a = flagI ? String(actual).toLowerCase() : String(actual);
        const e = flagI ? expected.toLowerCase() : expected;
        if (op === '=' && a !== e) return false;
        if (op === '*=' && !a.includes(e)) return false;
    }

    return true;
}

function matchesSingleSelector(node, selector) {
    const parts = splitTokensWhitespace(selector.trim());
    if (!parts.length) return false;
    if (!matchesSimplePart(node, parts[parts.length - 1])) return false;
    let cur = node.parent;
    for (let idx = parts.length - 2; idx >= 0; idx--) {
        let found = false;
        while (cur) {
            if (matchesSimplePart(cur, parts[idx])) {
                found = true;
                cur = cur.parent;
                break;
            }
            cur = cur.parent;
        }
        if (!found) return false;
    }
    return true;
}

function matchesSelector(node, selector) {
    return splitTopLevel(selector, ',').some((sub) => matchesSingleSelector(node, sub));
}

class MockNode {
    constructor({ tag = 'div', id = '', attrs = {}, text = '', visible = true, value = '', onClick = null, children = [] } = {}) {
        this.tag = tag.toLowerCase();
        this.attrs = { ...attrs };
        if (id) this.attrs.id = id;
        this.id = this.attrs.id || '';
        this.text = text;
        this.visible = visible;
        this.value = value;
        this.onClick = onClick;
        this.parent = null;
        this.children = [];
        for (const c of children) this.append(c);
    }

    append(child) {
        child.parent = this;
        this.children.push(child);
        return child;
    }

    getAttribute(name) {
        if (name === 'id' && this.id) return this.id;
        return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
    }

    setAttribute(name, val) {
        this.attrs[name] = String(val);
        if (name === 'id') this.id = String(val);
    }

    isEffectivelyVisible() {
        let cur = this;
        while (cur) {
            if (!cur.visible) return false;
            cur = cur.parent;
        }
        return true;
    }

    getTextContent() {
        if (this.text) return this.text;
        return this.children.map((c) => c.getTextContent()).join(' ').trim();
    }

    closest(selector) {
        let cur = this;
        while (cur) {
            if (matchesSelector(cur, selector)) return cur;
            cur = cur.parent;
        }
        return null;
    }

    querySelectorAll(selector) {
        const out = [];
        const walk = (n) => {
            for (const c of n.children) {
                if (matchesSelector(c, selector)) out.push(c);
                walk(c);
            }
        };
        walk(this);
        return out;
    }
}

function createMockPage({
    root,
    lang = 'en-US',
    url = 'https://accounts.google.com/signup',
    bodyText = '',
    onNextClick = null
}) {
    const events = [];
    const state = { lang, url, bodyText };

    function resolveNodes(scopeNodes, selector) {
        const found = [];
        for (const scope of scopeNodes) {
            for (const match of scope.querySelectorAll(selector)) {
                if (!found.includes(match)) found.push(match);
            }
        }
        return found;
    }

    function makeLocator(getNodes) {
        const getFirst = () => {
            const nodes = getNodes();
            if (!nodes.length) throw new Error('Locator matched 0 elements');
            return nodes[0];
        };
        return {
            async count() {
                return getNodes().length;
            },
            first() {
                return makeLocator(() => {
                    const n = getNodes();
                    return n.length ? [n[0]] : [];
                });
            },
            nth(i) {
                return makeLocator(() => {
                    const n = getNodes();
                    return n[i] ? [n[i]] : [];
                });
            },
            locator(subSel) {
                return makeLocator(() => resolveNodes(getNodes(), subSel));
            },
            async getAttribute(attr) {
                return getFirst().getAttribute(attr);
            },
            async textContent() {
                return getFirst().getTextContent();
            },
            async innerText() {
                return getFirst().getTextContent();
            },
            async isVisible() {
                const nodes = getNodes();
                return nodes.length > 0 && nodes[0].isEffectivelyVisible();
            },
            async evaluate(fn) {
                return fn(getFirst());
            },
            async inputValue() {
                return String(getFirst().value || '');
            },
            async fill(val) {
                const node = getFirst();
                node.value = String(val);
                events.push({
                    type: 'fill',
                    id: node.id,
                    name: node.getAttribute('name') || '',
                    value: String(val)
                });
            },
            async selectOption(arg) {
                const node = getFirst();
                const opts = node.querySelectorAll('option');
                let matched = null;
                if (typeof arg === 'string') {
                    matched = opts.find((o) => o.getAttribute('value') === arg);
                } else if (arg && typeof arg === 'object' && arg.label) {
                    matched = opts.find((o) => o.getTextContent() === arg.label);
                }
                if (!matched) {
                    throw new Error(`No matching <option> for ${JSON.stringify(arg)}`);
                }
                node.value = matched.getAttribute('value') ?? matched.getTextContent();
                events.push({
                    type: 'selectOption',
                    id: node.id,
                    name: node.getAttribute('name') || '',
                    value: node.value,
                    label: matched.getTextContent(),
                    inFooter: Boolean(node.closest('footer, [role="contentinfo"]'))
                });
            },
            async click() {
                const node = getFirst();
                const inFooter = Boolean(node.closest('footer, [role="contentinfo"]'));
                events.push({
                    type: 'click',
                    tag: node.tag,
                    id: node.id,
                    role: node.getAttribute('role') || '',
                    dataValue: node.getAttribute('data-value') || '',
                    text: node.getTextContent(),
                    inFooter
                });
                if (typeof node.onClick === 'function') {
                    node.onClick({ node, page, state, events });
                }
            }
        };
    }

    const page = {
        _events: events,
        _state: state,
        _root: root,
        url() {
            return state.url;
        },
        async goto(targetUrl, opts) {
            state.url = targetUrl;
            events.push({ type: 'goto', url: targetUrl, opts });
        },
        async waitForTimeout() {
            // Instant in unit tests
        },
        keyboard: {
            async press(key) {
                events.push({ type: 'keypress', key });
                if (key === 'Escape') {
                    for (const lb of root.querySelectorAll('[role="listbox"]')) {
                        if (!lb.closest('footer, [role="contentinfo"]')) {
                            lb.visible = false;
                        }
                    }
                }
            }
        },
        locator(sel) {
            return makeLocator(() => resolveNodes([root], sel));
        },
        getByRole(role, { name, exact = false } = {}) {
            return makeLocator(() => {
                const all = root.querySelectorAll('*');
                return all.filter((n) => {
                    const nRole = n.getAttribute('role') || (n.tag === 'button' ? 'button' : '');
                    if (nRole !== role) return false;
                    if (name === undefined) return true;
                    const label = n.getTextContent() || n.getAttribute('aria-label') || '';
                    if (name instanceof RegExp) return name.test(label);
                    if (exact) return label === name;
                    return label.toLowerCase().includes(String(name).toLowerCase());
                });
            });
        },
        async evaluate(fn) {
            const prevDoc = globalThis.document;
            globalThis.document = {
                documentElement: { lang: state.lang },
                body: { innerText: state.bodyText }
            };
            try {
                return fn();
            } finally {
                if (prevDoc === undefined) delete globalThis.document;
                else globalThis.document = prevDoc;
            }
        }
    };

    if (onNextClick) {
        page._onNextClick = onNextClick;
    }
    return page;
}

/**
 * Build Google's 2026 Birthday & Gender page DOM:
 * - Pronouns combobox is ABSENT
 * - Footer always includes a language picker combobox + listbox with af, az, bs, ca, cy, es-ES, vi, en-US
 */
function buildBirthdayGenderDom({
    lang = 'en-US',
    nativeSelect = false,
    mixedMonthNativeGenderMaterial = false,
    includeContainerIds = true,
    includeAriaControls = true,
    includeMonthDataValues = true,
    includeGenderDataValues = true,
    includeNextId = true,
    monthOptions = [
        { value: '1', label: 'January' },
        { value: '6', label: 'June' },
        { value: '12', label: 'December' }
    ],
    genderOptions = [
        { value: '2', label: 'Female' },
        { value: '1', label: 'Male' },
        { value: '3', label: 'Rather not say' }
    ],
    dayLabel = 'Day',
    yearLabel = 'Year',
    nextLabel = 'Next',
    footerListboxVisible = false,
    onGenderTriggerClick = null
} = {}) {
    const selections = { month: null, gender: null, nextClicked: false };
    const root = new MockNode({ tag: 'html', attrs: { lang } });
    const main = root.append(new MockNode({ tag: 'main' }));
    const form = main.append(new MockNode({ tag: 'form' }));

    const monthIsNative = nativeSelect || mixedMonthNativeGenderMaterial;
    const genderIsNative = nativeSelect && !mixedMonthNativeGenderMaterial;

    // Month field
    if (monthIsNative) {
        const sel = new MockNode({
            tag: 'select',
            id: 'month',
            attrs: { name: 'month', 'aria-label': 'Month' },
            children: monthOptions.map((o) => new MockNode({
                tag: 'option',
                attrs: { value: o.value },
                text: o.label
            }))
        });
        form.append(sel);
    } else {
        const monthContainer = new MockNode({
            tag: 'div',
            id: includeContainerIds ? 'month' : '',
            attrs: includeContainerIds ? {} : { jsname: 'O1htCb' }
        });
        const monthLbId = 'month-listbox';
        const monthListbox = new MockNode({
            tag: 'ul',
            id: monthLbId,
            attrs: { role: 'listbox' },
            visible: false,
            children: monthOptions.map((o) => new MockNode({
                tag: 'li',
                attrs: {
                    role: 'option',
                    ...(includeMonthDataValues ? { 'data-value': o.value } : {})
                },
                text: o.label,
                onClick: () => {
                    selections.month = { value: o.value, label: o.label };
                    monthListbox.visible = false;
                }
            }))
        });
        const monthTrigger = new MockNode({
            tag: 'div',
            attrs: {
                role: 'combobox',
                ...(includeAriaControls ? { 'aria-controls': monthLbId } : {})
            },
            onClick: () => {
                monthListbox.visible = true;
            }
        });
        monthContainer.append(monthTrigger);
        monthContainer.append(monthListbox);
        form.append(monthContainer);
    }

    // Day & Year inputs
    const dayInput = form.append(new MockNode({
        tag: 'input',
        id: 'day',
        attrs: { name: 'day', 'aria-label': dayLabel }
    }));
    const yearInput = form.append(new MockNode({
        tag: 'input',
        id: 'year',
        attrs: { name: 'year', 'aria-label': yearLabel }
    }));

    // Gender field (NOTE: Pronouns combobox is intentionally ABSENT)
    if (genderIsNative) {
        const sel = new MockNode({
            tag: 'select',
            id: 'gender',
            attrs: { name: 'gender', 'aria-label': 'Gender' },
            children: genderOptions.map((o) => new MockNode({
                tag: 'option',
                attrs: { value: o.value },
                text: o.label
            }))
        });
        form.append(sel);
    } else {
        const genderContainer = new MockNode({
            tag: 'div',
            id: includeContainerIds ? 'gender' : '',
            attrs: includeContainerIds ? {} : { jsname: 'ZU2VHd' }
        });
        const genderLbId = 'gender-listbox';
        const genderListbox = new MockNode({
            tag: 'ul',
            id: genderLbId,
            attrs: { role: 'listbox' },
            visible: false,
            children: genderOptions.map((o) => new MockNode({
                tag: 'li',
                attrs: {
                    role: 'option',
                    ...(includeGenderDataValues ? { 'data-value': o.value } : {})
                },
                text: o.label,
                onClick: () => {
                    selections.gender = { value: o.value, label: o.label };
                    genderListbox.visible = false;
                }
            }))
        });
        const genderTrigger = new MockNode({
            tag: 'div',
            attrs: {
                role: 'combobox',
                ...(includeAriaControls ? { 'aria-controls': genderLbId } : {})
            },
            onClick: (ctx) => {
                genderListbox.visible = true;
                if (typeof onGenderTriggerClick === 'function') {
                    onGenderTriggerClick({ ...ctx, dayInput, yearInput, genderListbox });
                }
            }
        });
        genderContainer.append(genderTrigger);
        genderContainer.append(genderListbox);
        form.append(genderContainer);
    }

    // Next button
    const nextWrapper = new MockNode({
        tag: 'div',
        id: includeNextId ? 'birthdaygenderNext' : ''
    });
    nextWrapper.append(new MockNode({
        tag: 'button',
        attrs: { type: 'button' },
        text: nextLabel,
        onClick: () => {
            selections.nextClicked = true;
        }
    }));
    form.append(nextWrapper);

    // Footer language picker (always present; must NEVER be clicked)
    const footer = root.append(new MockNode({ tag: 'footer', attrs: { role: 'contentinfo' } }));
    const langOptions = [
        { value: 'af', label: 'Afrikaans' },
        { value: 'az', label: 'azərbaycan' },
        { value: 'bs', label: 'bosanski' },
        { value: 'ca', label: 'català' },
        { value: 'cy', label: 'Cymraeg' },
        { value: 'es-ES', label: 'Español (España)' },
        { value: 'vi', label: 'Tiếng Việt' },
        { value: 'en-US', label: 'English (United States)' }
    ];
    const footerLb = new MockNode({
        tag: 'ul',
        id: 'lang-chooser-listbox',
        attrs: { role: 'listbox' },
        visible: footerListboxVisible,
        children: langOptions.map((o) => new MockNode({
            tag: 'li',
            attrs: { role: 'option', 'data-value': o.value },
            text: o.label
        }))
    });
    const footerCombobox = new MockNode({
        tag: 'div',
        id: 'lang-chooser',
        attrs: {
            role: 'combobox',
            'aria-label': 'Change language',
            'aria-controls': 'lang-chooser-listbox'
        },
        onClick: () => {
            footerLb.visible = true;
        }
    });
    footer.append(footerCombobox);
    footer.append(footerLb);

    const page = createMockPage({ root, lang });
    return { page, root, selections, dayInput, yearInput, footerCombobox, footerLb };
}

// ===========================================================================
// 1. Camoufox launch config & CLI argument parsing
// ===========================================================================

test('buildCamoufoxLaunchOptions: default locale resolves to en-US with valid prefs and config.timezone (no timezone_id)', () => {
    const opts = buildCamoufoxLaunchOptions({
        timezone: 'Asia/Ho_Chi_Minh',
        proxy: { host: '54.251.38.194', port: 1080, kind: 'socks5', username: 'u', password: 'p' },
        headless: true
    });

    assert.deepEqual(opts.locale, ['en-US', 'en']);
    assert.equal(opts.firefox_user_prefs['intl.accept_languages'], 'en-US, en');
    assert.equal(opts.firefox_user_prefs['intl.locale.requested'], 'en-US');
    assert.equal(opts.config.timezone, 'Asia/Ho_Chi_Minh');
    assert.equal('timezone_id' in opts, false, 'must NOT pass invalid top-level timezone_id to Camoufox');
    assert.equal('timezone_id' in opts.config, false, 'must NOT pass timezone_id inside config');
    assert.equal(opts.geoip, false);
    assert.equal(opts.i_know_what_im_doing, true);
    assert.equal(opts.headless, true);
    assert.deepEqual(opts.proxy, {
        server: 'socks5://54.251.38.194:1080',
        username: 'u',
        password: 'p'
    });
});

test('buildCamoufoxLaunchOptions: --locale country uses country metadata locale while preserving config.timezone', () => {
    const optsByCountry = buildCamoufoxLaunchOptions({
        locale: 'country',
        country: 'VN',
        timezone: COUNTRY_META.VN.tz,
        headless: false
    });

    assert.deepEqual(optsByCountry.locale, ['vi-VN', 'vi']);
    assert.equal(optsByCountry.firefox_user_prefs['intl.accept_languages'], 'vi-VN, vi');
    assert.equal(optsByCountry.firefox_user_prefs['intl.locale.requested'], 'vi-VN');
    assert.equal(optsByCountry.config.timezone, 'Asia/Ho_Chi_Minh');
    assert.equal('timezone_id' in optsByCountry, false);
    assert.equal(optsByCountry.headless, false);

    const optsVirtual = buildCamoufoxLaunchOptions({
        os: 'windows',
        headless: 'virtual'
    });
    assert.equal(optsVirtual.headless, 'virtual');

    const optsVirtualGpu = buildCamoufoxLaunchOptions({
        os: 'windows',
        headless: 'virtual-gpu'
    });
    assert.equal(optsVirtualGpu.headless, 'virtual-gpu');

    // Also supports explicit countryLocale parameter
    const optsByCountryLocale = buildCamoufoxLaunchOptions({
        locale: 'country',
        countryLocale: COUNTRY_META.ID.locale,
        timezone: COUNTRY_META.ID.tz
    });
    assert.deepEqual(optsByCountryLocale.locale, ['id-ID', 'id']);
    assert.equal(optsByCountryLocale.firefox_user_prefs['intl.accept_languages'], 'id-ID, id');
    assert.equal(optsByCountryLocale.firefox_user_prefs['intl.locale.requested'], 'id-ID');
    assert.equal(optsByCountryLocale.config.timezone, 'Asia/Jakarta');
});

test('resolveLocale handles default, explicit BCP-47, underscore normalization, and country mode', () => {
    assert.equal(resolveLocale('', 'VN'), 'en-US');
    assert.equal(resolveLocale(undefined, 'VN'), 'en-US');
    assert.equal(resolveLocale('en-US', 'VN'), 'en-US');
    assert.equal(resolveLocale('es_ES', 'VN'), 'es-ES');
    assert.equal(resolveLocale('country', 'VN'), 'vi-VN');
    assert.equal(resolveLocale('country', 'vi_VN'), 'vi-VN');
    assert.equal(resolveLocale('country', ''), 'en-US');
});

test('parseArgs parses --locale properly, supports BATCH_LOCALE, and never swallows next --flag', () => {
    // Default without env
    const d = parseArgs([], {});
    assert.equal(d.locale, 'en-US');
    assert.equal(d.count, 1);

    // Env fallback
    const fromEnv = parseArgs([], { BATCH_LOCALE: 'es-ES' });
    assert.equal(fromEnv.locale, 'es-ES');

    // CLI overrides env
    const cliOverride = parseArgs(['--locale', 'country', '--country', 'VN', '--count', '3'], { BATCH_LOCALE: 'es-ES' });
    assert.equal(cliOverride.locale, 'country');
    assert.equal(cliOverride.country, 'VN');
    assert.equal(cliOverride.count, 3);

    // Missing value after --locale must NOT swallow --count 5
    const missingVal = parseArgs(['--locale', '--count', '5', '--country', 'VN'], {});
    assert.equal(missingVal.locale, 'en-US', '--locale missing value should keep default');
    assert.equal(missingVal.count, 5, '--count must not be swallowed by --locale');
    assert.equal(missingVal.country, 'VN');

    // Missing value after --country must NOT swallow --locale
    const missingCountry = parseArgs(['--country', '--locale', 'vi-VN'], {});
    assert.equal(missingCountry.country, '');
    assert.equal(missingCountry.locale, 'vi-VN');

    // --headless supports virtual / virtual-gpu / boolean forms without swallowing next --flag
    assert.equal(parseArgs(['--headless', 'virtual', '--count', '2'], {}).headless, 'virtual');
    assert.equal(parseArgs(['--headless=virtual-gpu'], {}).headless, 'virtual-gpu');
    assert.equal(parseArgs(['--headless', '--count', '4'], {}).headless, true);
    assert.equal(parseArgs(['--headless', '--count', '4'], {}).count, 4);
    assert.equal(parseArgs(['--headful'], {}).headless, false);
});

// ===========================================================================
// 2. Footer language-picker isolation & fillBirthdayGender
// ===========================================================================

test('isLanguagePickerElement accurately flags footer and language switchers while allowing month/gender', () => {
    assert.equal(isLanguagePickerElement({ inFooter: true }), true);
    assert.equal(isLanguagePickerElement({ ariaLabel: 'Change language' }), true);
    assert.equal(isLanguagePickerElement({ ariaLabel: 'Thay đổi ngôn ngữ' }), true);
    assert.equal(isLanguagePickerElement({ id: 'lang-chooser' }), true);
    assert.equal(isLanguagePickerElement({ dataValue: 'es-ES' }), true);
    assert.equal(isLanguagePickerElement({ dataValue: 'en-US' }), true);
    assert.equal(isLanguagePickerElement({
        optionValues: ['af', 'az', 'bs', 'ca', 'cy', 'es-ES', 'vi', 'en-US']
    }), true);

    // Legitimate month / gender fields must NOT be flagged
    assert.equal(isLanguagePickerElement({ inFooter: false, id: 'month', dataValue: '6' }), false);
    assert.equal(isLanguagePickerElement({ inFooter: false, id: 'gender', dataValue: '1' }), false);
    assert.equal(isLanguagePickerElement({
        inFooter: false,
        id: 'month-listbox',
        optionValues: ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12']
    }), false);
});

test('fillBirthdayGender: Google 2026 Material comboboxes (English, Pronouns absent) never touches footer language picker', async () => {
    const { page, selections, dayInput, yearInput } = buildBirthdayGenderDom({
        lang: 'en-US',
        footerListboxVisible: true // even if footer listbox is visible in DOM
    });

    await fillBirthdayGender(page, {
        birthday: { month: '6', day: '15', year: '1994' },
        gender: 'male'
    });

    assert.deepEqual(selections.month, { value: '6', label: 'June' });
    assert.deepEqual(selections.gender, { value: '1', label: 'Male' });
    assert.equal(dayInput.value, '15');
    assert.equal(yearInput.value, '1994');
    assert.equal(selections.nextClicked, true);

    const footerClicks = page._events.filter((e) => e.type === 'click' && e.inFooter);
    assert.equal(footerClicks.length, 0, 'must NEVER click footer language combobox or any language option');
});

test('fillBirthdayGender: works under Vietnamese UI labels (Tháng 6 / Nam / Tiếp theo) with no #birthdaygenderNext ID', async () => {
    const { page, selections, dayInput, yearInput } = buildBirthdayGenderDom({
        lang: 'vi',
        includeNextId: false,
        includeMonthDataValues: false, // force label matching in Vietnamese
        includeGenderDataValues: false,
        monthOptions: [
            { value: '1', label: 'Tháng 1' },
            { value: '6', label: 'Tháng 6' },
            { value: '12', label: 'Tháng 12' }
        ],
        genderOptions: [
            { value: '2', label: 'Nữ' },
            { value: '1', label: 'Nam' },
            { value: '3', label: 'Không muốn trả lời' }
        ],
        dayLabel: 'Ngày',
        yearLabel: 'Năm',
        nextLabel: 'Tiếp theo'
    });

    await fillBirthdayGender(page, {
        birthday: { month: '6', day: '9', year: '1997' },
        gender: 'male'
    });

    assert.deepEqual(selections.month, { value: '6', label: 'Tháng 6' });
    assert.deepEqual(selections.gender, { value: '1', label: 'Nam' });
    assert.equal(dayInput.value, '9');
    assert.equal(yearInput.value, '1997');
    assert.equal(selections.nextClicked, true, 'should click Vietnamese Tiếp theo button');

    const footerClicks = page._events.filter((e) => e.type === 'click' && e.inFooter);
    assert.equal(footerClicks.length, 0);
});

test('fillBirthdayGender: works under Azerbaijani UI labels (Gün / Ay / İl / İyun / Qadın / Növbəti)', async () => {
    const { page, selections, dayInput, yearInput } = buildBirthdayGenderDom({
        lang: 'az',
        includeNextId: false,
        monthOptions: [
            { value: '1', label: 'Yanvar' },
            { value: '6', label: 'İyun' },
            { value: '12', label: 'Dekabr' }
        ],
        genderOptions: [
            { value: '2', label: 'Qadın' },
            { value: '1', label: 'Kişi' }
        ],
        dayLabel: 'Gün',
        yearLabel: 'İl',
        nextLabel: 'Növbəti'
    });

    await fillBirthdayGender(page, {
        birthday: { month: '6', day: '22', year: '1992' },
        gender: 'female'
    });

    assert.deepEqual(selections.month, { value: '6', label: 'İyun' });
    assert.deepEqual(selections.gender, { value: '2', label: 'Qadın' });
    assert.equal(dayInput.value, '22');
    assert.equal(yearInput.value, '1992');
    assert.equal(selections.nextClicked, true);

    const footerClicks = page._events.filter((e) => e.type === 'click' && e.inFooter);
    assert.equal(footerClicks.length, 0);
});

test('fillBirthdayGender: works under Spanish UI labels (Mes / Junio / Hombre / Siguiente) and form-scoped fallback without #month/#gender IDs', async () => {
    const { page, selections, dayInput, yearInput } = buildBirthdayGenderDom({
        lang: 'es-ES',
        includeContainerIds: false,
        includeAriaControls: false,
        includeNextId: false,
        monthOptions: [
            { value: '1', label: 'Enero' },
            { value: '6', label: 'Junio' },
            { value: '12', label: 'Diciembre' }
        ],
        genderOptions: [
            { value: '2', label: 'Mujer' },
            { value: '1', label: 'Hombre' }
        ],
        dayLabel: 'Día',
        yearLabel: 'Año',
        nextLabel: 'Siguiente'
    });

    await fillBirthdayGender(page, {
        birthday: { month: '6', day: '3', year: '1990' },
        gender: 'male'
    });

    assert.deepEqual(selections.month, { value: '6', label: 'Junio' });
    assert.deepEqual(selections.gender, { value: '1', label: 'Hombre' });
    assert.equal(dayInput.value, '3');
    assert.equal(yearInput.value, '1990');
    assert.equal(selections.nextClicked, true);

    const footerClicks = page._events.filter((e) => e.type === 'click' && e.inFooter);
    assert.equal(footerClicks.length, 0);
});

test('fillBirthdayGender: native <select id="month"> and <select id="gender"> fallback works without touching footer', async () => {
    const { page, root, selections, dayInput, yearInput } = buildBirthdayGenderDom({
        lang: 'en-US',
        nativeSelect: true
    });

    await fillBirthdayGender(page, {
        birthday: { month: '6', day: '18', year: '1995' },
        gender: 'female'
    });

    const monthSelect = root.querySelectorAll('select#month')[0];
    const genderSelect = root.querySelectorAll('select#gender')[0];
    assert.equal(monthSelect.value, '6');
    assert.equal(genderSelect.value, '2');
    assert.equal(dayInput.value, '18');
    assert.equal(yearInput.value, '1995');
    assert.equal(selections.nextClicked, true);

    const footerClicks = page._events.filter((e) => e.type === 'click' && e.inFooter);
    assert.equal(footerClicks.length, 0);
});

test('fillBirthdayGender: mixed native <select id="month"> + Material #gender (Pronouns absent) never shifts onto footer combobox', async () => {
    const { page, root, selections } = buildBirthdayGenderDom({
        lang: 'en-US',
        mixedMonthNativeGenderMaterial: true
    });

    await fillBirthdayGender(page, {
        birthday: { month: '12', day: '7', year: '1998' },
        gender: 'female'
    });

    assert.equal(root.querySelectorAll('select#month')[0].value, '12');
    assert.deepEqual(selections.gender, { value: '2', label: 'Female' });
    assert.equal(selections.nextClicked, true);

    const footerClicks = page._events.filter((e) => e.type === 'click' && e.inFooter);
    assert.equal(footerClicks.length, 0);
});

test('fillBirthdayGender: guards against wiped day/year inputs and re-fills before clicking Next', async () => {
    let wipedOnce = false;
    const { page, selections, dayInput, yearInput } = buildBirthdayGenderDom({
        lang: 'en-US',
        onGenderTriggerClick: ({ dayInput: d, yearInput: y }) => {
            if (!wipedOnce) {
                wipedOnce = true;
                d.value = '';
                y.value = '';
            }
        }
    });

    await fillBirthdayGender(page, {
        birthday: { month: '6', day: '14', year: '1993' },
        gender: 'male'
    });

    assert.equal(dayInput.value, '14', 'wiped day input must be re-filled before Next');
    assert.equal(yearInput.value, '1993', 'wiped year input must be re-filled before Next');
    assert.equal(selections.nextClicked, true);
});

test('selectFieldComboboxOption: presses Escape and returns false when no option matches, never touching footer', async () => {
    const { page } = buildBirthdayGenderDom({
        lang: 'en-US',
        footerListboxVisible: true,
        genderOptions: [
            { value: '99', label: 'Unrecognized Option A' },
            { value: '98', label: 'Unrecognized Option B' }
        ]
    });

    const ok = await selectFieldComboboxOption(page, {
        field: 'gender',
        containerSelectors: ['#gender'],
        comboboxSelectors: ['#gender [role="combobox"]'],
        dataValues: ['2', 'female'],
        labelPatterns: [/^Female$/i],
        strategy: 'label-first'
    });

    assert.equal(ok, false);
    const escPresses = page._events.filter((e) => e.type === 'keypress' && e.key === 'Escape');
    assert.ok(escPresses.length >= 1, 'must press Escape to close unmatched dropdown');
    const footerClicks = page._events.filter((e) => e.type === 'click' && e.inFooter);
    assert.equal(footerClicks.length, 0, 'must never click footer combobox or options on fallback');
});

test('selectFieldComboboxOption: refuses to click a language picker combobox even if passed directly', async () => {
    const { page } = buildBirthdayGenderDom({ lang: 'en-US' });

    const ok = await selectFieldComboboxOption(page, {
        field: 'malicious-footer-target',
        comboboxSelectors: ['#lang-chooser'],
        dataValues: ['az'],
        labelPatterns: [/azərbaycan/i]
    });

    assert.equal(ok, false);
    assert.equal(page._events.filter((e) => e.type === 'click').length, 0);
});

// ===========================================================================
// 3. fillUsername attempt 0 regression & retry tests
// ===========================================================================

test('fillUsername: attempt 0 fills data.username BEFORE clicking Next', async () => {
    const root = new MockNode({ tag: 'html' });
    const form = root.append(new MockNode({ tag: 'form' }));
    const userInput = form.append(new MockNode({ tag: 'input', attrs: { name: 'Username' } }));
    const nextWrap = form.append(new MockNode({ tag: 'div', id: 'next' }));
    const nextBtn = nextWrap.append(new MockNode({
        tag: 'button',
        text: 'Next',
        onClick: ({ state }) => {
            // Advance to password step only if username was actually filled before click
            if (userInput.value) {
                state.url = 'https://accounts.google.com/signup/password';
                form.append(new MockNode({ tag: 'input', attrs: { name: 'Passwd' } }));
            }
        }
    }));
    assert.ok(nextBtn);

    const page = createMockPage({
        root,
        url: 'https://accounts.google.com/signup/username'
    });
    const data = { username: 'minhnguyen12345' };

    const result = await fillUsername(page, data);
    assert.equal(result, 'minhnguyen12345');
    assert.equal(data.username, 'minhnguyen12345');

    const fillIdx = page._events.findIndex((e) => e.type === 'fill' && e.name === 'Username' && e.value === 'minhnguyen12345');
    const clickIdx = page._events.findIndex((e) => e.type === 'click' && e.tag === 'button');
    assert.ok(fillIdx >= 0, 'attempt 0 must fill username input');
    assert.ok(clickIdx > fillIdx, 'attempt 0 must fill data.username BEFORE clicking Next');
});

test('fillUsername: retries on "That username is taken" with a newly generated username before clicking Next again', async () => {
    const root = new MockNode({ tag: 'html' });
    const form = root.append(new MockNode({ tag: 'form' }));
    const userInput = form.append(new MockNode({ tag: 'input', attrs: { name: 'Username' } }));
    const nextWrap = form.append(new MockNode({ tag: 'div', id: 'next' }));

    let submitCount = 0;
    const submittedValues = [];
    nextWrap.append(new MockNode({
        tag: 'button',
        text: 'Next',
        onClick: ({ state }) => {
            submitCount++;
            submittedValues.push(userInput.value);
            if (submitCount === 1) {
                state.bodyText = 'That username is taken. Try another.';
            } else {
                state.bodyText = 'Create a strong password';
                state.url = 'https://accounts.google.com/signup/password';
                form.append(new MockNode({ tag: 'input', attrs: { name: 'Passwd' } }));
            }
        }
    }));

    const page = createMockPage({
        root,
        url: 'https://accounts.google.com/signup/username'
    });
    const initialUsername = 'takenuser0001';
    const data = { username: initialUsername };

    const finalUsername = await fillUsername(page, data);
    assert.equal(submitCount, 2);
    assert.equal(submittedValues[0], initialUsername, 'attempt 0 must submit initial data.username');
    assert.notEqual(submittedValues[1], initialUsername, 'attempt 1 must generate a new username');
    assert.equal(finalUsername, submittedValues[1]);
    assert.equal(data.username, submittedValues[1]);

    // Verify chronological ordering: fill0 < click0 < fill1 < click1
    const fills = page._events.map((e, i) => ({ e, i })).filter(({ e }) => e.type === 'fill' && e.name === 'Username');
    const clicks = page._events.map((e, i) => ({ e, i })).filter(({ e }) => e.type === 'click' && e.tag === 'button');
    assert.equal(fills.length, 2);
    assert.equal(clicks.length, 2);
    assert.ok(fills[0].i < clicks[0].i);
    assert.ok(clicks[0].i < fills[1].i);
    assert.ok(fills[1].i < clicks[1].i);
});

test('fillUsername: throws ManualIntervention when non-taken error occurs', async () => {
    const root = new MockNode({ tag: 'html' });
    const form = root.append(new MockNode({ tag: 'form' }));
    form.append(new MockNode({ tag: 'input', attrs: { name: 'Username' } }));
    const nextWrap = form.append(new MockNode({ tag: 'div', id: 'next' }));
    nextWrap.append(new MockNode({
        tag: 'button',
        text: 'Next',
        onClick: ({ state }) => {
            state.bodyText = 'Something went wrong. Please verify captcha.';
        }
    }));

    const page = createMockPage({
        root,
        url: 'https://accounts.google.com/signup/username'
    });

    await assert.rejects(
        () => fillUsername(page, { username: 'someuser9999' }),
        (err) => err instanceof ManualIntervention && err.step === 'username'
    );
});

// ===========================================================================
// 4. Signup URL helper (buildSignupUrl & gotoSignup) & CLI guard
// ===========================================================================

test('buildSignupUrl appends matching hl= parameter cleanly across locales', () => {
    assert.equal(buildSignupUrl(), 'https://accounts.google.com/signup?hl=en');
    assert.equal(buildSignupUrl('en-US'), 'https://accounts.google.com/signup?hl=en');
    assert.equal(buildSignupUrl('vi-VN'), 'https://accounts.google.com/signup?hl=vi');
    assert.equal(buildSignupUrl('vi_VN'), 'https://accounts.google.com/signup?hl=vi');
    assert.equal(buildSignupUrl('es-ES'), 'https://accounts.google.com/signup?hl=es');
    assert.equal(buildSignupUrl('zh-CN'), 'https://accounts.google.com/signup?hl=zh-CN');
    assert.equal(buildSignupUrl('zh_TW'), 'https://accounts.google.com/signup?hl=zh-TW');
});

test('gotoSignup navigates to buildSignupUrl(locale)', async () => {
    const root = new MockNode({ tag: 'html' });
    const page = createMockPage({ root });
    await gotoSignup(page, 'en-US');
    assert.equal(page._events[0].type, 'goto');
    assert.equal(page._events[0].url, 'https://accounts.google.com/signup?hl=en');

    await gotoSignup(page, 'vi-VN');
    assert.equal(page._events[1].url, 'https://accounts.google.com/signup?hl=vi');
});

test('clickPrimaryButton ignores buttons inside footer', async () => {
    const root = new MockNode({ tag: 'html' });
    const footer = root.append(new MockNode({ tag: 'footer' }));
    footer.append(new MockNode({ tag: 'button', id: 'footerNext', text: 'Next' }));
    const page = createMockPage({ root });

    const clicked = await clickPrimaryButton(page, {
        selectors: ['#footerNext'],
        textNames: ['Next']
    });
    assert.equal(clicked, false);
    assert.equal(page._events.filter((e) => e.type === 'click').length, 0);
});

test('CLI direct execution works with --help while module import does not invoke main()', () => {
    const out = execFileSync(process.execPath, [SCRIPT_PATH, '--help'], { encoding: 'utf8' });
    assert.match(out, /--locale/);
    assert.match(out, /BATCH_LOCALE/);
});
