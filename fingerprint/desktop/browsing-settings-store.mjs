import { randomUUID } from 'node:crypto';

function invalid() {
    throw Object.assign(new Error('Invalid browsing settings'), { statusCode: 400 });
}

function ownerKey(value) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(value)) invalid();
    return value;
}

function label(value) {
    if (typeof value !== 'string') invalid();
    const text = value.trim();
    if (!/^[\p{L}\p{N} _()（）-]{1,48}$/u.test(text)) invalid();
    return text;
}

function normalize(input) {
    if (!input || typeof input !== 'object' || Object.getPrototypeOf(input) !== Object.prototype) invalid();
    if (Reflect.ownKeys(input).some(key => !['name', 'mode', 'group'].includes(key))) invalid();
    if (!Object.hasOwn(input, 'name') || !Object.hasOwn(input, 'mode')) invalid();
    const { name, mode } = input;
    if (mode !== 'private' && mode !== 'persistent') invalid();
    const settings = { name: label(name), mode };
    if (Object.hasOwn(input, 'group')) settings.group = label(input.group);
    return settings;
}

function target(ownerId, id, version) {
    if (typeof id !== 'string' || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(id)) invalid();
    if (!Number.isInteger(version) || version < 1 || version > 2147483647) invalid();
    return [ownerKey(ownerId), id, version];
}

function record({ id, version, settings }) {
    return { id, version, settings: normalize(settings) };
}

// The trusted host supplies both the pg-compatible query client and the owner key.
// Never accept the owner key from a browser request.
export function createBrowsingSettingsStore(db) {
    if (typeof db?.query !== 'function') throw new TypeError('A query client is required');

    async function write(sql, params) {
        const { rows } = await db.query(sql, params);
        // Missing, foreign and stale records deliberately have the same response.
        if (!rows.length) throw Object.assign(new Error('Browsing settings conflict'), { statusCode: 409 });
        return record(rows[0]);
    }

    return {
        async list(ownerId) {
            const { rows } = await db.query(`SELECT id, version, settings FROM browsing.labels
                WHERE owner_id = $1 ORDER BY id`, [ownerKey(ownerId)]);
            return rows.map(record);
        },
        async create(ownerId, settings) {
            return write(`INSERT INTO browsing.labels (owner_id, id, settings)
                VALUES ($1, $2, $3::jsonb) RETURNING id, version, settings`,
            [ownerKey(ownerId), randomUUID(), JSON.stringify(normalize(settings))]);
        },
        async update(ownerId, id, version, settings) {
            return write(`UPDATE browsing.labels SET settings = $4::jsonb, version = version + 1
                WHERE owner_id = $1 AND id = $2 AND version = $3
                RETURNING id, version, settings`,
            [...target(ownerId, id, version), JSON.stringify(normalize(settings))]);
        },
        async remove(ownerId, id, version) {
            return write(`DELETE FROM browsing.labels
                WHERE owner_id = $1 AND id = $2 AND version = $3
                RETURNING id, version, settings`, target(ownerId, id, version));
        },
    };
}
