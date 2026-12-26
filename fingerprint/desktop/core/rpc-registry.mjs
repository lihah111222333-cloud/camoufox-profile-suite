// SPDX-License-Identifier: AGPL-3.0-or-later
// L2 Desktop Bridge Core: BridgeRuntimeContext + RpcRegistry + declarative HUD action slot registry.
// Pure core module: MUST NOT import extensions/**, farm/**, biz/**, or products/**.

function normalizeExtensionId(raw) {
    return String(raw || '').trim().toLowerCase();
}

export function parseDisabledExtensions(raw = '') {
    const out = new Set();
    if (!raw) return out;
    if (raw instanceof Set || Array.isArray(raw)) {
        for (const item of raw) {
            const id = normalizeExtensionId(item);
            if (id) out.add(id);
        }
        return out;
    }
    for (const part of String(raw).split(/[,;\s]+/)) {
        const id = normalizeExtensionId(part);
        if (id) out.add(id);
    }
    return out;
}

export function parseEnabledExtensions(raw = null) {
    if (raw === null || raw === undefined) return null;
    const out = new Set();
    if (raw instanceof Set || Array.isArray(raw)) {
        for (const item of raw) {
            const id = normalizeExtensionId(item);
            if (id) out.add(id);
        }
        return out;
    }
    const text = String(raw).trim();
    if (!text) return out;
    for (const part of text.split(/[,;\s]+/)) {
        const id = normalizeExtensionId(part);
        if (id) out.add(id);
    }
    return out;
}

function normalizeFeaturesMap(raw) {
    const out = {};
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
        for (const [k, v] of Object.entries(raw)) {
            const key = String(k || '').trim();
            if (!key) continue;
            out[key] = Boolean(v);
        }
    }
    return Object.freeze(out);
}

function normalizeMethodList(raw) {
    const out = [];
    if (!raw) return out;
    const iter = raw instanceof Set || Array.isArray(raw) ? raw : [];
    for (const item of iter) {
        const name = String(item || '').trim();
        if (name) out.push(name);
    }
    return out;
}

function normalizeBgColor(raw) {
    if (!Array.isArray(raw) || raw.length !== 4) return null;
    const nums = raw.map((v) => Number(v));
    if (!nums.every((n) => Number.isFinite(n))) return null;
    return nums.map((n) => Math.max(0, Math.min(1, n)));
}

export function normalizeHudActionDescriptor(raw, pluginId = null) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    if (raw.enabled === false) return null;
    const id = String(raw.id || '').trim();
    const label = String(raw.label || '').trim();
    const rpcMethod = String(raw.rpcMethod || raw.rpc_method || '').trim();
    if (!id || !label || !rpcMethod) return null;

    const icon = raw.icon ? String(raw.icon).trim() : '';
    const buttonLabel = raw.buttonLabel
        ? String(raw.buttonLabel).trim()
        : (icon && !label.startsWith(icon) ? `${icon} ${label}` : label);
    const out = {
        id,
        label,
        buttonLabel,
        rpcMethod
    };
    if (icon) out.icon = icon;
    if (raw.busyLabel) out.busyLabel = String(raw.busyLabel).trim();
    if (raw.defaultSuccessLabel) out.defaultSuccessLabel = String(raw.defaultSuccessLabel).trim();
    if (raw.defaultErrorLabel) out.defaultErrorLabel = String(raw.defaultErrorLabel).trim();
    if (raw.resultMapper) out.resultMapper = String(raw.resultMapper).trim();
    if (raw.timeoutEnv) out.timeoutEnv = String(raw.timeoutEnv).trim();
    if (raw.timeoutPayloadKey) out.timeoutPayloadKey = String(raw.timeoutPayloadKey).trim();
    if (raw.defaultTimeoutSec !== undefined && Number.isFinite(Number(raw.defaultTimeoutSec)) && Number(raw.defaultTimeoutSec) > 0) {
        out.defaultTimeoutSec = Number(raw.defaultTimeoutSec);
    }
    if (raw.timeoutSec !== undefined && Number.isFinite(Number(raw.timeoutSec)) && Number(raw.timeoutSec) > 0) {
        out.timeoutSec = Number(raw.timeoutSec);
    }
    const bgColor = normalizeBgColor(raw.bgColor);
    if (bgColor) out.bgColor = bgColor;
    if (raw.width !== undefined && Number.isFinite(Number(raw.width)) && Number(raw.width) > 0) {
        out.width = Math.max(56, Math.min(180, Math.round(Number(raw.width))));
    }
    if (raw.tooltip) out.tooltip = String(raw.tooltip).trim();
    if (raw.params && typeof raw.params === 'object' && !Array.isArray(raw.params)) {
        out.params = { ...raw.params };
    }
    const resolvedPluginId = pluginId || (raw.pluginId ? normalizeExtensionId(raw.pluginId) : null);
    if (resolvedPluginId) out.pluginId = resolvedPluginId;
    return out;
}

function makeRpcError(ctx, status, message, code = null, body = null) {
    if (ctx && typeof ctx.createRpcError === 'function') {
        return ctx.createRpcError(status, message, code, body);
    }
    if (ctx && typeof ctx.RpcError === 'function') {
        return new ctx.RpcError(status, message, code, body);
    }
    const err = new Error(message);
    err.status = status;
    err.code = code;
    err.body = body;
    return err;
}

/**
 * Create the immutable dependency-injection context handed to BridgeRpcPlugin.register(ctx, registry)
 * and plugin RPC handlers.
 */
export function createBridgeRuntimeContext(deps = {}) {
    const rawDeps = (deps && typeof deps === 'object' && !Array.isArray(deps)) ? deps : {};
    const productId = String(rawDeps.productId || 'platform-studio').trim() || 'platform-studio';
    const edition = String(rawDeps.edition || 'admin').trim().toLowerCase() === 'client' ? 'client' : 'admin';
    const features = normalizeFeaturesMap(rawDeps.features);
    const env = (rawDeps.env && typeof rawDeps.env === 'object') ? rawDeps.env : process.env;
    const services = Object.freeze({ ...rawDeps });

    const createRpcError = (status, message, code = null, body = null) => {
        if (typeof rawDeps.RpcError === 'function') {
            return new rawDeps.RpcError(status, message, code, body);
        }
        const err = new Error(message);
        err.status = status;
        err.code = code;
        err.body = body;
        return err;
    };

    const ctx = {
        ...rawDeps,
        productId,
        edition,
        features,
        env,
        services,
        hasFeature(name) {
            const key = String(name || '').trim();
            return Boolean(key && features[key]);
        },
        getService(name) {
            return services[name];
        },
        createRpcError
    };

    return Object.freeze(ctx);
}

/**
 * Create the L2 Desktop Bridge RPC & HUD Action Registry.
 * Security & pruning guarantees:
 *  - Plugin RPCs, plugin client-edition allowances, and plugin HUD actions take effect ONLY
 *    when the plugin is explicitly enabled (not disabled, allowed by enabledExtensions when set,
 *    and all requiredFeatures satisfied).
 *  - Default client allowlist does not hardcode Google-specific methods such as `profile.verifyAccount`.
 */
export function createRpcRegistry({
    productId = 'platform-studio',
    features = {},
    allowedClientMethods = [],
    allowedAdminGateLockedMethods = [],
    disabledExtensions = [],
    enabledExtensions = null,
    ctx = null
} = {}) {
    const normalizedProductId = String(productId || 'platform-studio').trim() || 'platform-studio';
    const featureMap = normalizeFeaturesMap(features);
    const baseClientAllowed = new Set(normalizeMethodList(allowedClientMethods));
    const pluginClientAllowed = new Set();
    const baseAdminGateLockedAllowed = new Set(normalizeMethodList(allowedAdminGateLockedMethods));
    const pluginAdminGateLockedAllowed = new Set();
    const disabledSet = parseDisabledExtensions(disabledExtensions);
    const enabledSet = parseEnabledExtensions(enabledExtensions);

    const handlers = new Map(); // method -> { method, handler, pluginId, meta }
    const plugins = new Map(); // pluginId -> status record
    const hudActionEntries = []; // Array<{ pluginId: string|null, provider: object|function }>

    function register(method, handler, opts = {}) {
        const key = String(method || '').trim();
        if (!key) throw new TypeError('RPC method name must be a non-empty string');
        if (typeof handler !== 'function') {
            throw new TypeError(`RPC handler for "${key}" must be a function`);
        }
        const options = (opts && typeof opts === 'object') ? opts : {};
        if (handlers.has(key) && options.override !== true) {
            throw new Error(`RPC method "${key}" is already registered`);
        }
        const pluginId = options.pluginId ? normalizeExtensionId(options.pluginId) : null;
        handlers.set(key, {
            method: key,
            handler,
            pluginId,
            meta: options.meta && typeof options.meta === 'object' ? { ...options.meta } : {}
        });
        if (options.clientAllowed === true) {
            if (pluginId) pluginClientAllowed.add(key);
            else baseClientAllowed.add(key);
        }
        if (options.adminGateLockedAllowed === true) {
            if (pluginId) pluginAdminGateLockedAllowed.add(key);
            else baseAdminGateLockedAllowed.add(key);
        }
        return registry;
    }

    function registerHudAction(descriptorOrProvider, opts = {}) {
        if (!descriptorOrProvider || (typeof descriptorOrProvider !== 'object' && typeof descriptorOrProvider !== 'function')) {
            throw new TypeError('HUD action must be a descriptor object or provider function');
        }
        const options = (opts && typeof opts === 'object') ? opts : {};
        const pluginId = options.pluginId ? normalizeExtensionId(options.pluginId) : null;
        hudActionEntries.push({ pluginId, provider: descriptorOrProvider });
        return registry;
    }

    function registerPlugin(plugin, runtimeCtx = ctx) {
        if (!plugin || typeof plugin !== 'object') {
            throw new TypeError('BridgeRpcPlugin must be an object');
        }
        const id = normalizeExtensionId(plugin.id);
        if (!id) throw new TypeError('BridgeRpcPlugin.id must be a non-empty string');
        if (typeof plugin.register !== 'function') {
            throw new TypeError(`BridgeRpcPlugin "${id}" must provide a register(ctx, registry) function`);
        }

        if (disabledSet.has(id)) {
            const record = {
                id,
                enabled: false,
                reason: 'disabled',
                methods: [],
                clientAllowedMethods: [],
                adminGateLockedAllowedMethods: []
            };
            plugins.set(id, record);
            return { ok: false, ...record };
        }

        if (enabledSet !== null && !enabledSet.has(id)) {
            const record = {
                id,
                enabled: false,
                reason: 'not_enabled_for_product',
                methods: [],
                clientAllowedMethods: [],
                adminGateLockedAllowedMethods: []
            };
            plugins.set(id, record);
            return { ok: false, ...record };
        }

        const requiredFeatures = Array.isArray(plugin.requiredFeatures) ? plugin.requiredFeatures : [];
        const missingFeatures = requiredFeatures
            .map((f) => String(f || '').trim())
            .filter((f) => f && !featureMap[f]);
        if (missingFeatures.length > 0) {
            const record = {
                id,
                enabled: false,
                reason: 'missing_required_features',
                missingFeatures,
                methods: [],
                clientAllowedMethods: [],
                adminGateLockedAllowedMethods: []
            };
            plugins.set(id, record);
            return { ok: false, ...record };
        }

        const existing = plugins.get(id);
        if (existing?.enabled) {
            return {
                ok: false,
                enabled: true,
                id,
                reason: 'already_registered',
                methods: [...existing.methods],
                clientAllowedMethods: [...existing.clientAllowedMethods],
                adminGateLockedAllowedMethods: [...existing.adminGateLockedAllowedMethods]
            };
        }

        const registeredMethods = [];
        const addedClientMethods = [];
        const addedAdminLockedMethods = [];
        const addedHudEntries = [];
        const effectiveCtx = runtimeCtx || ctx || createBridgeRuntimeContext({
            productId: normalizedProductId,
            features: featureMap
        });

        const scopedRegistry = {
            productId: normalizedProductId,
            features: featureMap,
            register(method, handler, opts = {}) {
                const key = String(method || '').trim();
                const mergedOpts = { ...(opts && typeof opts === 'object' ? opts : {}), pluginId: id };
                register(key, handler, mergedOpts);
                registeredMethods.push(key);
                if (mergedOpts.clientAllowed === true && !addedClientMethods.includes(key)) {
                    addedClientMethods.push(key);
                }
                if (mergedOpts.adminGateLockedAllowed === true && !addedAdminLockedMethods.includes(key)) {
                    addedAdminLockedMethods.push(key);
                }
                return scopedRegistry;
            },
            registerHudAction(descriptorOrProvider) {
                const entry = { pluginId: id, provider: descriptorOrProvider };
                hudActionEntries.push(entry);
                addedHudEntries.push(entry);
                return scopedRegistry;
            },
            has(method) {
                return handlers.has(String(method || '').trim());
            },
            listMethods() {
                return listMethods();
            }
        };

        try {
            plugin.register(effectiveCtx, scopedRegistry);

            for (const clientMethod of normalizeMethodList(plugin.clientAllowedMethods)) {
                pluginClientAllowed.add(clientMethod);
                if (!addedClientMethods.includes(clientMethod)) {
                    addedClientMethods.push(clientMethod);
                }
            }
            for (const adminLockedMethod of normalizeMethodList(plugin.adminGateLockedAllowedMethods)) {
                pluginAdminGateLockedAllowed.add(adminLockedMethod);
                if (!addedAdminLockedMethods.includes(adminLockedMethod)) {
                    addedAdminLockedMethods.push(adminLockedMethod);
                }
            }

            if (Array.isArray(plugin.hudActions)) {
                for (const action of plugin.hudActions) {
                    const entry = { pluginId: id, provider: action };
                    hudActionEntries.push(entry);
                    addedHudEntries.push(entry);
                }
            }
            if (typeof plugin.getHudActions === 'function') {
                const entry = { pluginId: id, provider: plugin.getHudActions.bind(plugin) };
                hudActionEntries.push(entry);
                addedHudEntries.push(entry);
            }
        } catch (err) {
            // Roll back partial registrations if plugin.register() throws midway
            for (const m of registeredMethods) {
                if (handlers.get(m)?.pluginId === id) handlers.delete(m);
            }
            for (const m of addedClientMethods) {
                pluginClientAllowed.delete(m);
            }
            for (const m of addedAdminLockedMethods) {
                pluginAdminGateLockedAllowed.delete(m);
            }
            for (const entry of addedHudEntries) {
                const idx = hudActionEntries.indexOf(entry);
                if (idx >= 0) hudActionEntries.splice(idx, 1);
            }
            throw err;
        }

        const record = {
            id,
            enabled: true,
            reason: null,
            methods: [...registeredMethods],
            clientAllowedMethods: [...addedClientMethods],
            adminGateLockedAllowedMethods: [...addedAdminLockedMethods]
        };
        plugins.set(id, record);
        return { ok: true, ...record };
    }

    function has(method) {
        return handlers.has(String(method || '').trim());
    }

    function isClientAllowed(method) {
        const key = String(method || '').trim();
        return Boolean(key && (baseClientAllowed.has(key) || pluginClientAllowed.has(key)));
    }

    function isAdminGateLockedAllowed(method) {
        const key = String(method || '').trim();
        return Boolean(key && (baseAdminGateLockedAllowed.has(key) || pluginAdminGateLockedAllowed.has(key)));
    }

    function getAllowedClientMethods() {
        return new Set([...baseClientAllowed, ...pluginClientAllowed]);
    }

    function listMethods() {
        return [...handlers.keys()].sort();
    }

    function listPlugins() {
        return [...plugins.values()].map((p) => ({
            ...p,
            methods: [...p.methods],
            clientAllowedMethods: [...p.clientAllowedMethods],
            adminGateLockedAllowedMethods: [...p.adminGateLockedAllowedMethods]
        }));
    }

    function isPluginEnabled(id) {
        return Boolean(plugins.get(normalizeExtensionId(id))?.enabled);
    }

    async function dispatch(method, params = {}, reqCtx = {}) {
        const key = String(method || '').trim();
        const requestCtx = (reqCtx && typeof reqCtx === 'object') ? reqCtx : {};
        const effectiveCtx = requestCtx.ctx || ctx;
        const isClientEdition = requestCtx.isClientEdition === true
            || String(requestCtx.edition || '').trim().toLowerCase() === 'client';

        if (isClientEdition && !isClientAllowed(key)) {
            throw makeRpcError(
                effectiveCtx,
                403,
                `客户端版本不支持管理员本地 RPC: ${key}`,
                'client_edition_rpc_forbidden'
            );
        }

        const entry = handlers.get(key);
        if (!entry) {
            throw makeRpcError(
                effectiveCtx,
                501,
                `Operation "${key}" is not enabled in local HTTP mode.`,
                'not_supported_local'
            );
        }
        return await entry.handler(params || {}, requestCtx, effectiveCtx);
    }

    function getHudActions(profileContext = {}) {
        const profCtx = (profileContext && typeof profileContext === 'object') ? profileContext : {};
        const isClientEdition = profCtx.isClientEdition === true
            || String(profCtx.edition || '').trim().toLowerCase() === 'client';
        const seenIds = new Set();
        const resolved = [];

        for (const entry of hudActionEntries) {
            let items;
            if (typeof entry.provider === 'function') {
                try {
                    const out = entry.provider(profCtx, ctx);
                    items = Array.isArray(out) ? out : (out ? [out] : []);
                } catch {
                    items = [];
                }
            } else {
                items = [entry.provider];
            }

            for (const raw of items) {
                const normalized = normalizeHudActionDescriptor(raw, entry.pluginId);
                if (!normalized) continue;
                if (seenIds.has(normalized.id)) continue;
                if (isClientEdition && !isClientAllowed(normalized.rpcMethod)) continue;
                seenIds.add(normalized.id);
                resolved.push(normalized);
            }
        }
        return resolved;
    }

    const registry = {
        productId: normalizedProductId,
        features: featureMap,
        register,
        registerHudAction,
        registerPlugin,
        has,
        dispatch,
        listMethods,
        listPlugins,
        isPluginEnabled,
        isClientAllowed,
        isAdminGateLockedAllowed,
        getAllowedClientMethods,
        getHudActions
    };

    return registry;
}
