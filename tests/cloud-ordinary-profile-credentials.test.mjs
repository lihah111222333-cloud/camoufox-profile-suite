import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
    computeRfc6238Totp,
    createCloudGateway,
    parseAndValidateProfileTotp
} from '../cloud-server/gateway.mjs';

function createNoopStreamManager() {
    return {
        getSession: () => null,
        listSessions: () => [],
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async () => {
            throw new Error('stream launch not used in credential tests');
        },
        stopStreamSession: async () => ({ stopped: true }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {}
    };
}

async function createTestHarness({ allowRawSecretReveal = true } = {}) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-ordinary-creds-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'admin.json');

    const projects = [
        { id: 'proj-a', name: '运营一组', profile_count: 3 },
        { id: 'proj-b', name: '隔离二组', profile_count: 1 }
    ];
    const proxies = [
        {
            id: 'px-us-1',
            name: 'US-Static-1',
            kind: 'socks5',
            host: '198.51.100.25',
            port: 1080,
            username: 'pxuser',
            password: 'PX_SECRET_PASSWORD_01'
        }
    ];
    const profiles = [
        {
            id: 'prof-spaced-totp',
            serial_number: 1,
            name: 'Google主号01',
            project_id: 'proj-a',
            project_name: '运营一组',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            fp_seed: 101010,
            overrides: { ua: 'custom-ua-1' },
            notes: '初始备注A',
            tags: ['vip', 'us'],
            proxy_id: 'px-us-1',
            proxy: {
                id: 'px-us-1',
                name: 'US-Static-1',
                kind: 'socks5',
                host: '198.51.100.25',
                port: 1080,
                display: 'socks5://pxuser:PX_SECRET_PASSWORD_01@198.51.100.25:1080'
            },
            account_email: 'alpha.ops@example.com',
            account_password: 'ORD_SUPER_SECRET_PW_ALPHA_91!',
            account_totp: 'JBSW Y3DP EHPK 3PXP',
            allow_no_proxy: false
        },
        {
            id: 'prof-uri-totp',
            serial_number: 2,
            name: 'Google二号URI',
            project_id: 'proj-a',
            project_name: '运营一组',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            fp_seed: 202020,
            overrides: {},
            notes: '',
            tags: [],
            proxy_id: 'px-us-1',
            proxy: {
                id: 'px-us-1',
                name: 'US-Static-1',
                kind: 'socks5',
                host: '198.51.100.25',
                port: 1080,
                display: 'socks5://198.51.100.25:1080'
            },
            account_email: 'uri.ops@example.com',
            account_password: '',
            account_totp: 'otpauth://totp/Google:uri.ops@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Google&algorithm=SHA256&digits=6&period=30',
            allow_no_proxy: false
        },
        {
            id: 'prof-empty-creds',
            serial_number: 3,
            name: '未登记凭据环境',
            project_id: 'proj-a',
            project_name: '运营一组',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            fp_seed: 303030,
            overrides: { webgl: 'fixed' },
            notes: '保留备注',
            tags: ['empty'],
            proxy_id: 'px-us-1',
            proxy: {
                id: 'px-us-1',
                name: 'US-Static-1',
                kind: 'socks5',
                host: '198.51.100.25',
                port: 1080,
                display: 'socks5://198.51.100.25:1080'
            },
            account_email: '',
            account_password: '',
            account_totp: '',
            allow_no_proxy: false
        },
        {
            id: 'prof-corrupt-totp',
            serial_number: 4,
            name: '历史损坏2FA环境',
            project_id: 'proj-b',
            project_name: '隔离二组',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            fp_seed: 404040,
            overrides: {},
            notes: '',
            tags: [],
            proxy_id: 'px-us-1',
            proxy: null,
            account_email: 'corrupt@example.com',
            account_password: 'CORRUPT_PROF_PW_88',
            account_totp: 'NOT-VALID-BASE32-1890!!!',
            allow_no_proxy: false
        }
    ];

    const saveCalls = [];
    let nextNewSeq = 100;

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        allowRawSecretReveal,
        streamManager: createNoopStreamManager(),
        cloudPlugins: [],
        backendRpc: async (method, params) => {
            if (method === 'projects') return projects;
            if (method === 'proxies') return proxies;
            if (method === 'profiles') return profiles.map((p) => ({ ...p }));
            if (method === 'save_profile') {
                const incoming = params.profile;
                saveCalls.push(structuredClone(incoming));
                const existingIdx = incoming.id ? profiles.findIndex((p) => p.id === incoming.id) : -1;
                if (existingIdx >= 0) {
                    profiles[existingIdx] = {
                        ...profiles[existingIdx],
                        ...incoming,
                        id: profiles[existingIdx].id
                    };
                    // Match real server.mjs behavior (returns { id } only) to verify gateway merges payload cleanly
                    return { id: profiles[existingIdx].id };
                }
                nextNewSeq += 1;
                const created = {
                    id: incoming.id || `prof-created-${nextNewSeq}`,
                    serial_number: nextNewSeq,
                    ...incoming
                };
                profiles.push(created);
                return { id: created.id };
            }
            return { ok: true };
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${gateway.server.address().port}`;
    const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));

    async function api(method, route, { cookie, body } = {}) {
        const headers = { Origin: base };
        if (cookie) headers.Cookie = cookie;
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        const res = await fetch(`${base}${route}`, {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : undefined
        });
        const text = await res.text();
        let json = null;
        try {
            json = JSON.parse(text);
        } catch {
            json = null;
        }
        return { status: res.status, headers: res.headers, text, json };
    }

    async function login(creds) {
        const res = await api('POST', '/api/auth/login', { body: creds });
        assert.equal(res.status, 200, `Login failed: ${res.text}`);
        return res.headers.get('set-cookie').split(';')[0];
    }

    const adminCookie = await login(ownerCreds);

    async function createSubUser(displayName, projectGrants) {
        const res = await api('POST', '/api/admin/users', {
            cookie: adminCookie,
            body: {
                display_name: displayName,
                role: 'member',
                project_grants: projectGrants
            }
        });
        assert.equal(res.status, 201, `Create sub-user failed: ${res.text}`);
        const cookie = await login(res.json.credentials);
        return { user: res.json.user, credentials: res.json.credentials, cookie };
    }

    return {
        gateway,
        base,
        profiles,
        saveCalls,
        adminCookie,
        api,
        createSubUser,
        async close() {
            await gateway.close();
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    };
}

test('parseAndValidateProfileTotp and computeRfc6238Totp match RFC 6238 SHA1/SHA256/SHA512 test vectors and reject invalid Base32', () => {
    // 1. Spaced/hyphenated lowercase Base32 normalizes cleanly
    const spaced = parseAndValidateProfileTotp('  jbsw y3dp-ehpk 3pxp===  ', {
        labelFallback: 'alice@example.com'
    });
    assert.equal(spaced.ok, true);
    assert.equal(spaced.normalized, 'JBSWY3DPEHPK3PXP');
    assert.equal(spaced.cleanSecret, 'JBSWY3DPEHPK3PXP');
    assert.equal(
        spaced.otpauthUri,
        'otpauth://totp/alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Camoufox'
    );

    // 2. RFC 6238 Appendix B official vectors at t = 59s and t = 1111111109s
    //    SHA1 20-byte ASCII seed: "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    const sha1Parsed = parseAndValidateProfileTotp(
        'otpauth://totp/RFC:sha1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1'
    );
    assert.equal(sha1Parsed.ok, true);
    const sha1T59 = computeRfc6238Totp(sha1Parsed.keyBuf, {
        digits: 8,
        period: 30,
        algorithm: 'sha1',
        nowMs: 59_000
    });
    assert.equal(sha1T59.code, '94287082');
    assert.equal(sha1T59.totpSecondsRemaining, 1);

    const sha1T111 = computeRfc6238Totp(sha1Parsed.keyBuf, {
        digits: 6,
        period: 30,
        algorithm: 'sha1',
        nowMs: 1_111_111_109_000
    });
    assert.equal(sha1T111.code, '081804');
    assert.equal(sha1T111.totpSecondsRemaining, 1);

    // SHA256 32-byte ASCII seed: "12345678901234567890123456789012"
    const sha256Key = Buffer.from('12345678901234567890123456789012', 'ascii');
    const sha256T59 = computeRfc6238Totp(sha256Key, {
        digits: 8,
        period: 30,
        algorithm: 'sha256',
        nowMs: 59_000
    });
    assert.equal(sha256T59.code, '46119246');

    // SHA512 64-byte ASCII seed: "1234567890123456789012345678901234567890123456789012345678901234"
    const sha512Key = Buffer.from(
        '1234567890123456789012345678901234567890123456789012345678901234',
        'ascii'
    );
    const sha512T59 = computeRfc6238Totp(sha512Key, {
        digits: 8,
        period: 30,
        algorithm: 'sha512',
        nowMs: 59_000
    });
    assert.equal(sha512T59.code, '90693936');

    // 3. Invalid Base32 / invalid otpauth:// inputs rejected
    const invalidInputs = [
        '1890-NOT-BASE32',
        'JBSWY3DP=EHPK3PXP',
        'A',
        'otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP',
        'otpauth://totp/Test?issuer=Google',
        'otpauth://totp/Test?secret=1890BAD!',
        'otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5',
        'otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=12',
        'otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0'
    ];
    for (const bad of invalidInputs) {
        const res = parseAndValidateProfileTotp(bad);
        assert.equal(res.ok, false, `Expected invalid TOTP rejection for: ${bad}`);
        assert.equal(res.error, '2FA 密钥格式无效，请输入有效的 Base32 种子或 otpauth:// 链接');
    }
});

test('GET /api/profiles reports accurate has_password and has_totp flags across admin and sub-users', async () => {
    const h = await createTestHarness();
    try {
        const operatorNoReveal = await h.createSubUser('OperatorNoReveal', [
            { project_id: 'proj-a', perms: ['view', 'launch', 'edit_profile'] }
        ]);
        const operatorWithReveal = await h.createSubUser('OperatorWithReveal', [
            { project_id: 'proj-a', perms: ['view', 'launch', 'reveal_secrets'] }
        ]);

        // 1. Admin sees accurate boolean flags
        const adminRes = await h.api('GET', '/api/profiles', { cookie: h.adminCookie });
        assert.equal(adminRes.status, 200);
        const adminSpaced = adminRes.json.profiles.find((p) => p.id === 'prof-spaced-totp');
        const adminUri = adminRes.json.profiles.find((p) => p.id === 'prof-uri-totp');
        const adminEmpty = adminRes.json.profiles.find((p) => p.id === 'prof-empty-creds');
        assert.equal(adminSpaced.has_password, true);
        assert.equal(adminSpaced.has_totp, true);
        assert.equal(adminUri.has_password, false);
        assert.equal(adminUri.has_totp, true);
        assert.equal(adminEmpty.has_password, false);
        assert.equal(adminEmpty.has_totp, false);

        // 2. Sub-user WITH reveal_secrets sees accurate flags
        const revRes = await h.api('GET', '/api/profiles', { cookie: operatorWithReveal.cookie });
        assert.equal(revRes.status, 200);
        const revSpaced = revRes.json.profiles.find((p) => p.id === 'prof-spaced-totp');
        const revUri = revRes.json.profiles.find((p) => p.id === 'prof-uri-totp');
        const revEmpty = revRes.json.profiles.find((p) => p.id === 'prof-empty-creds');
        assert.equal(revSpaced.has_password, true);
        assert.equal(revSpaced.has_totp, true);
        assert.equal(revUri.has_password, false);
        assert.equal(revUri.has_totp, true);
        assert.equal(revEmpty.has_password, false);
        assert.equal(revEmpty.has_totp, false);

        // 3. Sub-user WITHOUT reveal_secrets still sees accurate has_password / has_totp flags while secrets are masked
        const noRevRes = await h.api('GET', '/api/profiles', { cookie: operatorNoReveal.cookie });
        assert.equal(noRevRes.status, 200);
        assert.equal(noRevRes.text.includes('ORD_SUPER_SECRET_PW_ALPHA_91!'), false);
        assert.equal(noRevRes.text.includes('JBSW Y3DP EHPK 3PXP'), false);
        const maskedSpaced = noRevRes.json.profiles.find((p) => p.id === 'prof-spaced-totp');
        const maskedUri = noRevRes.json.profiles.find((p) => p.id === 'prof-uri-totp');
        const maskedEmpty = noRevRes.json.profiles.find((p) => p.id === 'prof-empty-creds');
        assert.equal(maskedSpaced.has_password, true);
        assert.equal(maskedSpaced.has_totp, true);
        assert.equal(maskedSpaced.account_password, '••••••••');
        assert.equal(maskedSpaced.account_totp, '••••••••');
        assert.equal(maskedUri.has_password, false);
        assert.equal(maskedUri.has_totp, true);
        assert.equal(maskedUri.account_password, '');
        assert.equal(maskedUri.account_totp, '••••••••');
        assert.equal(maskedEmpty.has_password, false);
        assert.equal(maskedEmpty.has_totp, false);
        assert.equal(maskedEmpty.account_password, '');
        assert.equal(maskedEmpty.account_totp, '');
    } finally {
        await h.close();
    }
});

test('POST /api/profiles handles create, credential-only quick update, bullet-mask preservation, Base32 validation, clearing, and RBAC', async () => {
    const h = await createTestHarness();
    try {
        const credEditor = await h.createSubUser('CredEditor', [
            { project_id: 'proj-a', perms: ['view', 'launch', 'edit_profile', 'reveal_secrets'] }
        ]);
        const plainEditor = await h.createSubUser('PlainEditorNoReveal', [
            { project_id: 'proj-a', perms: ['view', 'launch', 'edit_profile'] }
        ]);
        const revealOnlyViewer = await h.createSubUser('RevealOnlyNoEdit', [
            { project_id: 'proj-a', perms: ['view', 'reveal_secrets'] }
        ]);

        // 1. Create new profile with spaced Base32 TOTP + password
        const createRes = await h.api('POST', '/api/profiles', {
            cookie: h.adminCookie,
            body: {
                name: '新建带凭据环境',
                project_id: 'proj-a',
                proxy_id: 'px-us-1',
                account_email: '  created.user@example.com  ',
                account_password: 'CREATED_PW_SECRET_77!',
                account_totp: 'jbsw-y3dp ehpk 3pxp'
            }
        });
        assert.equal(createRes.status, 201, createRes.text);
        assert.equal(createRes.json.profile.has_password, true);
        assert.equal(createRes.json.profile.has_totp, true);
        assert.equal(createRes.json.profile.account_email, 'created.user@example.com');
        const createdStored = h.profiles.find((p) => p.id === createRes.json.profile.id);
        assert.equal(createdStored.account_password, 'CREATED_PW_SECRET_77!');
        assert.equal(createdStored.account_totp, 'JBSWY3DPEHPK3PXP');

        // 2. Reject invalid Base32 on create & on update without mutating existing profile
        const badCreate = await h.api('POST', '/api/profiles', {
            cookie: h.adminCookie,
            body: {
                name: '无效2FA新建',
                project_id: 'proj-a',
                proxy_id: 'px-us-1',
                account_totp: 'invalid-seed-0189!'
            }
        });
        assert.equal(badCreate.status, 400);
        assert.equal(badCreate.json.error, '2FA 密钥格式无效，请输入有效的 Base32 种子或 otpauth:// 链接');

        const badUpdate = await h.api('POST', '/api/profiles', {
            cookie: credEditor.cookie,
            body: {
                id: 'prof-spaced-totp',
                account_totp: 'otpauth://totp/Google:bad?secret=0000INVALID'
            }
        });
        assert.equal(badUpdate.status, 400);
        assert.equal(badUpdate.json.error, '2FA 密钥格式无效，请输入有效的 Base32 种子或 otpauth:// 链接');
        assert.equal(
            h.profiles.find((p) => p.id === 'prof-spaced-totp').account_totp,
            'JBSW Y3DP EHPK 3PXP'
        );

        // 3. Bullet-mask safety: sending '••••••••' NEVER overwrites real password or TOTP
        const maskEdit = await h.api('POST', '/api/profiles', {
            cookie: h.adminCookie,
            body: {
                id: 'prof-spaced-totp',
                name: 'Google主号01-改名',
                project_id: 'proj-a',
                proxy_id: 'px-us-1',
                account_password: '••••••••',
                account_totp: '••••••••'
            }
        });
        assert.equal(maskEdit.status, 200, maskEdit.text);
        const afterMask = h.profiles.find((p) => p.id === 'prof-spaced-totp');
        assert.equal(afterMask.name, 'Google主号01-改名');
        assert.equal(afterMask.account_password, 'ORD_SUPER_SECRET_PW_ALPHA_91!');
        assert.equal(afterMask.account_totp, 'JBSW Y3DP EHPK 3PXP');

        // 4. Credential-only quick registration on prof-empty-creds by sub-user with edit_profile + reveal_secrets
        //    Preserves omitted fingerprint, proxy, notes, and tags fields!
        const quickReg = await h.api('POST', '/api/profiles', {
            cookie: credEditor.cookie,
            body: {
                id: 'prof-empty-creds',
                account_email: 'registered.now@example.com',
                account_password: 'QUICK_REG_PW_55#',
                account_totp: 'JBSW Y3DP EHPK 3PXP'
            }
        });
        assert.equal(quickReg.status, 200, quickReg.text);
        assert.equal(quickReg.json.profile.has_password, true);
        assert.equal(quickReg.json.profile.has_totp, true);
        const afterQuickReg = h.profiles.find((p) => p.id === 'prof-empty-creds');
        assert.equal(afterQuickReg.name, '未登记凭据环境');
        assert.equal(afterQuickReg.proxy_id, 'px-us-1');
        assert.equal(afterQuickReg.persona_id, 'win-desktop-i5-12400f-rtx3060-16g');
        assert.deepEqual(afterQuickReg.overrides, { webgl: 'fixed' });
        assert.equal(afterQuickReg.notes, '保留备注');
        assert.deepEqual(afterQuickReg.tags, ['empty']);
        assert.equal(afterQuickReg.account_email, 'registered.now@example.com');
        assert.equal(afterQuickReg.account_password, 'QUICK_REG_PW_55#');
        assert.equal(afterQuickReg.account_totp, 'JBSWY3DPEHPK3PXP');

        // 5. RBAC enforcement on credential-only quick update:
        //    - plainEditor (edit_profile WITHOUT reveal_secrets) -> 403
        //    - revealOnlyViewer (reveal_secrets WITHOUT edit_profile) -> 403
        const plainEditorAttempt = await h.api('POST', '/api/profiles', {
            cookie: plainEditor.cookie,
            body: {
                id: 'prof-empty-creds',
                account_password: 'HIJACK_ATTEMPT_PW'
            }
        });
        assert.equal(plainEditorAttempt.status, 403);
        assert.equal(h.profiles.find((p) => p.id === 'prof-empty-creds').account_password, 'QUICK_REG_PW_55#');

        const revealOnlyAttempt = await h.api('POST', '/api/profiles', {
            cookie: revealOnlyViewer.cookie,
            body: {
                id: 'prof-empty-creds',
                account_password: 'HIJACK_ATTEMPT_PW_2'
            }
        });
        assert.equal(revealOnlyAttempt.status, 403);

        // 6. Clearing password while keeping 2FA, then clearing 2FA
        const clearPwOnly = await h.api('POST', '/api/profiles', {
            cookie: credEditor.cookie,
            body: {
                id: 'prof-empty-creds',
                account_password: ''
            }
        });
        assert.equal(clearPwOnly.status, 200, clearPwOnly.text);
        assert.equal(clearPwOnly.json.profile.has_password, false);
        assert.equal(clearPwOnly.json.profile.has_totp, true);
        assert.equal(h.profiles.find((p) => p.id === 'prof-empty-creds').account_password, '');
        assert.equal(h.profiles.find((p) => p.id === 'prof-empty-creds').account_totp, 'JBSWY3DPEHPK3PXP');

        const clearTotpOnly = await h.api('POST', '/api/profiles', {
            cookie: credEditor.cookie,
            body: {
                id: 'prof-empty-creds',
                account_totp: ''
            }
        });
        assert.equal(clearTotpOnly.status, 200, clearTotpOnly.text);
        assert.equal(clearTotpOnly.json.profile.has_password, false);
        assert.equal(clearTotpOnly.json.profile.has_totp, false);
        assert.equal(h.profiles.find((p) => p.id === 'prof-empty-creds').account_totp, '');

        // 7. Verify audit log records credentialsUpdated: true ONLY when password/2FA changed, with ZERO secret values
        const audits = h.gateway.cloudDb.listAudit({ limit: 50 });
        const serializedAudits = JSON.stringify(audits);
        for (const secret of [
            'CREATED_PW_SECRET_77!',
            'ORD_SUPER_SECRET_PW_ALPHA_91!',
            'QUICK_REG_PW_55#',
            'JBSWY3DPEHPK3PXP',
            'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
        ]) {
            assert.equal(serializedAudits.includes(secret), false, `Audit leaked secret: ${secret}`);
        }
        const createAudit = audits.find((a) => a.action === 'profile.create' && a.target === createRes.json.profile.id);
        assert.ok(createAudit);
        assert.equal(createAudit.detail.credentialsUpdated, true);

        const maskUpdateAudit = audits.find(
            (a) => a.action === 'profile.update' && a.target === 'prof-spaced-totp' && a.detail?.name === 'Google主号01-改名'
        );
        assert.ok(maskUpdateAudit);
        assert.equal(maskUpdateAudit.detail.credentialsUpdated, undefined);

        const quickUpdateAudits = audits.filter(
            (a) => a.action === 'profile.update' && a.target === 'prof-empty-creds'
        );
        assert.equal(quickUpdateAudits.length, 3);
        for (const entry of quickUpdateAudits) {
            assert.equal(entry.detail.credentialsUpdated, true);
        }
    } finally {
        await h.close();
    }
});

test('POST /api/profiles/:id/reveal reveals password and live RFC 6238 TOTP, enforces RBAC and allowRawSecretReveal, and audits safely', async () => {
    const h = await createTestHarness({ allowRawSecretReveal: true });
    try {
        const viewerWithReveal = await h.createSubUser('ViewerWithReveal', [
            { project_id: 'proj-a', perms: ['view', 'reveal_secrets'] }
        ]);
        const operatorWithoutReveal = await h.createSubUser('OperatorNoReveal', [
            { project_id: 'proj-a', perms: ['view', 'launch', 'edit_profile'] }
        ]);

        // 1. Unauthenticated -> 401
        const unauth = await h.api('POST', '/api/profiles/prof-spaced-totp/reveal', {
            body: { fields: ['password'] }
        });
        assert.equal(unauth.status, 401);

        // 2. Non-existent profile or profile outside user's view grant -> 404
        const notFound = await h.api('POST', '/api/profiles/prof-does-not-exist/reveal', {
            cookie: h.adminCookie,
            body: { fields: ['password'] }
        });
        assert.equal(notFound.status, 404);

        const crossProjectDeniedAs404 = await h.api('POST', '/api/profiles/prof-corrupt-totp/reveal', {
            cookie: viewerWithReveal.cookie,
            body: { fields: ['password'] }
        });
        assert.equal(crossProjectDeniedAs404.status, 404);

        // 3. Authenticated user with view/launch/edit_profile but WITHOUT reveal_secrets -> 403
        const noRevealPerm = await h.api('POST', '/api/profiles/prof-spaced-totp/reveal', {
            cookie: operatorWithoutReveal.cookie,
            body: { fields: ['password'] }
        });
        assert.equal(noRevealPerm.status, 403);
        assert.equal(noRevealPerm.json.error, '当前授权未开放凭据查看');

        // 4. Invalid fields payload -> 400
        for (const badBody of [{}, { fields: [] }, { fields: ['cookies'] }, { fields: [123] }]) {
            const badReq = await h.api('POST', '/api/profiles/prof-spaced-totp/reveal', {
                cookie: viewerWithReveal.cookie,
                body: badBody
            });
            assert.equal(badReq.status, 400);
        }

        // 5. Authorized reveal of password + spaced Base32 TOTP ('JBSW Y3DP EHPK 3PXP')
        const beforeMs = Date.now();
        const revSpaced = await h.api('POST', '/api/profiles/prof-spaced-totp/reveal', {
            cookie: viewerWithReveal.cookie,
            body: { fields: ['password', 'totp_code', 'totp_secret', 'otpauth_uri'] }
        });
        const afterMs = Date.now();
        assert.equal(revSpaced.status, 200, revSpaced.text);
        assert.match(String(revSpaced.headers.get('cache-control') || ''), /no-store/i);
        assert.equal(revSpaced.json.ok, true);
        assert.equal(revSpaced.json.profileId, 'prof-spaced-totp');
        assert.equal(revSpaced.json.fields.password, 'ORD_SUPER_SECRET_PW_ALPHA_91!');
        assert.equal(revSpaced.json.fields.totp_secret, 'JBSWY3DPEHPK3PXP');
        assert.equal(
            revSpaced.json.fields.otpauth_uri,
            'otpauth://totp/alpha.ops%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Camoufox'
        );
        assert.match(revSpaced.json.fields.totp_code, /^\d{6}$/);
        assert.ok(
            Number.isInteger(revSpaced.json.totpSecondsRemaining)
            && revSpaced.json.totpSecondsRemaining >= 1
            && revSpaced.json.totpSecondsRemaining <= 30
        );

        // Cross-check live code against independent RFC 6238 calculation across [beforeMs, afterMs] window boundary
        const parsedSpaced = parseAndValidateProfileTotp('JBSW Y3DP EHPK 3PXP');
        const expectedCodes = new Set([
            computeRfc6238Totp(parsedSpaced.keyBuf, { nowMs: beforeMs }).code,
            computeRfc6238Totp(parsedSpaced.keyBuf, { nowMs: afterMs }).code
        ]);
        assert.ok(
            expectedCodes.has(revSpaced.json.fields.totp_code),
            `Expected ${revSpaced.json.fields.totp_code} to match RFC 6238 window codes ${[...expectedCodes].join(', ')}`
        );

        // 6. Authorized reveal of otpauth:// URI with SHA256
        const b0 = Date.now();
        const revUri = await h.api('POST', '/api/profiles/prof-uri-totp/reveal', {
            cookie: viewerWithReveal.cookie,
            body: { fields: ['totp_code', 'totp_secret', 'otpauth_uri'] }
        });
        const b1 = Date.now();
        assert.equal(revUri.status, 200, revUri.text);
        assert.equal(revUri.json.fields.totp_secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
        assert.equal(
            revUri.json.fields.otpauth_uri,
            'otpauth://totp/Google:uri.ops@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Google&algorithm=SHA256&digits=6&period=30'
        );
        const sha256Key = parseAndValidateProfileTotp(revUri.json.fields.otpauth_uri).keyBuf;
        const expectedSha256Codes = new Set([
            computeRfc6238Totp(sha256Key, { algorithm: 'sha256', digits: 6, period: 30, nowMs: b0 }).code,
            computeRfc6238Totp(sha256Key, { algorithm: 'sha256', digits: 6, period: 30, nowMs: b1 }).code
        ]);
        assert.ok(expectedSha256Codes.has(revUri.json.fields.totp_code));

        // 7. Empty credentials return empty strings cleanly
        const revEmpty = await h.api('POST', '/api/profiles/prof-empty-creds/reveal', {
            cookie: h.adminCookie,
            body: { fields: ['password', 'totp_code', 'totp_secret', 'otpauth_uri'] }
        });
        assert.equal(revEmpty.status, 200);
        assert.deepEqual(revEmpty.json.fields, {
            password: '',
            totp_code: '',
            totp_secret: '',
            otpauth_uri: ''
        });
        assert.equal(revEmpty.json.totpSecondsRemaining, null);

        // 8. Corrupt saved TOTP returns 400 when totp_code is requested
        const revCorrupt = await h.api('POST', '/api/profiles/prof-corrupt-totp/reveal', {
            cookie: h.adminCookie,
            body: { fields: ['totp_code'] }
        });
        assert.equal(revCorrupt.status, 400);
        assert.equal(revCorrupt.json.error, '该环境保存的 2FA 密钥格式无效，请重新编辑保存');

        // 9. Audit log contains profile.credentials.reveal entries without ANY raw secret leakage
        const audits = h.gateway.cloudDb.listAudit({ limit: 50 });
        const revealAudits = audits.filter((a) => a.action === 'profile.credentials.reveal');
        assert.equal(revealAudits.length, 3);
        const spacedAudit = revealAudits.find((a) => a.target === 'prof-spaced-totp');
        assert.ok(spacedAudit);
        assert.deepEqual(spacedAudit.detail, {
            profileId: 'prof-spaced-totp',
            fields: ['password', 'totp_code', 'totp_secret', 'otpauth_uri']
        });
        const auditText = JSON.stringify(audits);
        for (const secret of [
            'ORD_SUPER_SECRET_PW_ALPHA_91!',
            'CORRUPT_PROF_PW_88',
            'JBSWY3DPEHPK3PXP',
            'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
            revSpaced.json.fields.totp_code,
            revUri.json.fields.totp_code
        ]) {
            assert.equal(auditText.includes(secret), false, `Audit log leaked secret value: ${secret}`);
        }
    } finally {
        await h.close();
    }

    // 10. Gateway with allowRawSecretReveal: false blocks POST /api/profiles/:id/reveal with 403 even for admin
    //     while GET /api/profiles still reports accurate has_password / has_totp boolean flags
    const hLocked = await createTestHarness({ allowRawSecretReveal: false });
    try {
        const listLocked = await hLocked.api('GET', '/api/profiles', { cookie: hLocked.adminCookie });
        assert.equal(listLocked.status, 200);
        const pLocked = listLocked.json.profiles.find((p) => p.id === 'prof-spaced-totp');
        assert.equal(pLocked.has_password, true);
        assert.equal(pLocked.has_totp, true);
        assert.equal(pLocked.account_password, '••••••••');
        assert.equal(pLocked.account_totp, '••••••••');

        const revLocked = await hLocked.api('POST', '/api/profiles/prof-spaced-totp/reveal', {
            cookie: hLocked.adminCookie,
            body: { fields: ['password'] }
        });
        assert.equal(revLocked.status, 403);
        assert.equal(revLocked.json.error, '当前授权未开放凭据查看');
    } finally {
        await hLocked.close();
    }
});
