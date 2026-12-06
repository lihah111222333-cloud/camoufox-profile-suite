import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { listTargets, resolveTarget } from '../farm/core/registry.js';
import { validateTargets, runFarm } from '../farm/core/runner.js';
import { FlowRunner, FAILURE } from '../farm/core/flow.js';
import { ProxyPool, isProxyTransportError, redactProxyUrl } from '../farm/core/proxy-pool.js';
import { extractEmailOtp, createDirMailbox, createHttpMailbox, createMailboxFromConfig } from '../farm/core/mailbox.js';

test('registry: 25 个目标全部唯一且通过选择器校验', () => {
    const targets = listTargets();
    assert.equal(targets.length, 25);
    assert.ok(targets.some((t) => t.id === 'chatgpt'));
    assert.ok(targets.some((t) => t.id === 'gemini_ex'));
    const problems = validateTargets(targets.map((t) => t.id));
    assert.deepEqual(problems, []);
});

test('registry: mexc / lbank / weex / zoho / vultr / claude 使用实测 URL 与选择器，且包含 OTP 步骤', () => {
    assert.equal(resolveTarget('lbank').signupUrl, 'https://www.lbank.com/login?type=register');
    assert.equal(resolveTarget('zoho').signupUrl, 'https://www.zoho.com/signup.html');
    assert.equal(resolveTarget('vultr').signupUrl, 'https://www.vultr.com/register/');
    assert.ok(resolveTarget('mexc').selectors.emailInput.includes('input#mx_sign_account_mixed_input'));
    assert.ok(resolveTarget('weex').selectors.emailInput.includes('input[name="username"]'));
    assert.ok(resolveTarget('gemini_ex').selectors.emailInput.includes('[data-testid="emailAddressInput"]'));
    assert.ok(resolveTarget('kucoin').selectors.submitButton.includes('button:has-text("Unlock Your Bonus Now")'));

    const withEmailOtp = listTargets().filter((t) => t.flow.some((s) => s.kind === 'emailOtp'));
    const withSms = listTargets().filter((t) => t.flow.some((s) => s.kind === 'sms'));
    assert.ok(withEmailOtp.length >= 22);
    assert.ok(withSms.length >= 2);
});

test('ProxyPool: 健康检查、掉线冷却摘除、最小出口阈值与密钥脱敏', async () => {
    let nowMs = 1_000_000;
    const probeResults = new Map([
        ['http://user:secret@1.1.1.1:8080', { ok: false, reason: 'connection_refused' }],
        ['socks5h://2.2.2.2:1080', { ok: true, exitIp: '203.0.113.2' }],
        ['socks5h://3.3.3.3:1080', { ok: true, exitIp: '203.0.113.3' }]
    ]);

    const pool = new ProxyPool({
        proxies: [
            'http://user:secret@1.1.1.1:8080',
            'socks5h://2.2.2.2:1080',
            'socks5h://3.3.3.3:1080'
        ],
        probe: async (entry) => probeResults.get(entry.url) || { ok: false },
        now: () => nowMs,
        minHealthy: 3,
        cooldownMs: 60_000
    });

    const stats = await pool.checkAll();
    assert.equal(stats.total, 3);
    assert.equal(stats.healthy, 2);
    assert.equal(stats.cooldown, 1);
    assert.equal(stats.belowMinimum, true);
    assert.equal(redactProxyUrl('http://user:secret@1.1.1.1:8080'), 'http://user:***@1.1.1.1:8080');
    const plusPool = new ProxyPool({ proxies: ['socks5h://scanner+ABC123:pw@127.0.0.1:11001'] });
    assert.equal(plusPool.slots[0].entry.id, 'scanner+ABC123@127.0.0.1:11001');
    assert.equal(plusPool.slots[0].entry.browserUrl, 'socks5://scanner+ABC123:pw@127.0.0.1:11001');

    const lease1 = await pool.acquire({ verify: false });
    assert.ok(['203.0.113.2', '203.0.113.3'].includes(lease1.exitIp));
    assert.ok(lease1.proxyString.startsWith('socks5://'));

    // 运行时掉线立即摘除，下一次只能拿到另一条健康出口
    pool.reportFailure(lease1, 'ERR_CONNECTION_REFUSED', { immediate: true });
    const lease2 = await pool.acquire({ verify: false });
    assert.notEqual(lease2.id, lease1.id);

    // 超过冷却期后恢复可探活
    nowMs += 65_000;
    probeResults.set(lease1.url, { ok: true, exitIp: '203.0.113.99' });
    const lease3 = await pool.acquire({ excludeIds: [lease2.id], verify: true });
    assert.equal(lease3.exitIp, '203.0.113.99');
    assert.equal(isProxyTransportError(new Error('page.goto: net::ERR_TUNNEL_CONNECTION_FAILED')), true);
    assert.equal(isProxyTransportError(new Error('403 Forbidden')), false);
});

test('mailbox: 提取 OTP 验证码（含 Quoted-Printable 与 HTML 邮件）及 Dir/HTTP 适配器', async () => {
    assert.equal(extractEmailOtp('Your MEXC verification code=3A <b>482910</b>. Valid for 10 min.'), '482910');
    assert.equal(extractEmailOtp('<div style="color:#123456">2026 Copyright</div><p>OTP: 739104</p>'), '739104');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'farm-mail-'));
    try {
        const addr = 'alice.smith123@catchall.example';
        fs.writeFileSync(
            path.join(tmpDir, 'msg1.eml'),
            `To: ${addr}\nSubject: Verify your account\n\nYour verification code is 918273.\n`
        );
        const dirBox = createDirMailbox({ dir: tmpDir, pollIntervalMs: 100 });
        const code = await dirBox.readCode({ address: addr, timeoutMs: 1000 });
        assert.equal(code, '918273');

        const httpBox = createHttpMailbox({
            url: 'https://mailbox.example/api/messages',
            fetchImpl: async () => ({
                ok: true,
                json: async () => ({
                    messages: [
                        { to: 'other@catchall.example', text: 'Your code is 111111' },
                        { to: addr, text: 'Your security code is 654321' }
                    ]
                })
            })
        });
        assert.equal(await httpBox.readCode({ address: addr, timeoutMs: 1000 }), '654321');
        assert.equal(createMailboxFromConfig({}, { FARM_MAILBOX_DIR: tmpDir }).kind, 'dir');
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('FlowRunner & runFarm: 出口掉线自动切换代理重试，并通过 mailbox 读码完成注册流', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'farm-run-'));
    const ledgerPath = path.join(tmpDir, 'ledger.jsonl');
    const startedProxies = [];

    try {
        const fakeElement = () => ({
            fill: async () => {},
            type: async () => {},
            click: async () => {},
            check: async () => {}
        });

        const res = await runFarm({
            targets: ['mexc'],
            count: 1,
            countries: ['US'],
            emailDomain: 'catchall.example',
            ledgerPath,
            noThrottle: true,
            skipWarmup: true,
            proxyPool: ['socks5h://10.0.0.1:1080', 'socks5h://10.0.0.2:1080'],
            proxyProbe: async (entry) => ({
                ok: true,
                exitIp: entry.url.includes('10.0.0.1') ? '198.51.100.1' : '198.51.100.2'
            }),
            mailbox: {
                readCode: async ({ address }) => {
                    assert.ok(address.endsWith('@catchall.example'));
                    return '558899';
                }
            },
            captchaPolicy: 'skip',
            startProfile: async (_id, proxy, opts) => {
                startedProxies.push(proxy);
                assert.equal(opts.geoip, false);
                assert.ok(proxy.startsWith('socks5://'));
                return {
                    getPage: async () => ({
                        goto: async () => {
                            if (proxy.includes('10.0.0.1')) {
                                throw new Error('page.goto: net::ERR_CONNECTION_REFUSED');
                            }
                        },
                        waitForSelector: async () => fakeElement()
                    }),
                    stop: async () => true
                };
            },
            log: () => {}
        });

        assert.equal(res.counters.success, 1);
        assert.equal(res.counters.failed, 0);
        assert.equal(startedProxies.length, 2);
        assert.notEqual(startedProxies[0], startedProxies[1]);
        assert.equal(res.proxyStats.cooldown, 1);
        assert.equal(res.proxyStats.healthy, 1);

        // 缺少 mailbox 时精确报 EMAIL_CODE_REQUIRED
        const runnerNoBox = new FlowRunner({
            page: { waitForSelector: async () => fakeElement() },
            target: { id: 'mexc', selectors: { emailCodeInput: ['input'] }, flow: [] },
            env: { country: 'US' },
            identity: { email: 'a@b.com', password: 'pw', firstName: 'A', lastName: 'B', fullName: 'A B', localpart: 'a' }
        });
        await assert.rejects(
            () => runnerNoBox.handleEmailOtp({ codeTo: 'emailCodeInput' }),
            (err) => err.code === FAILURE.EMAIL_CODE_REQUIRED
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
