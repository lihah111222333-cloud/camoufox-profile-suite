import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { listTargets, resolveTarget, SELECTORS } from '../farm/core/registry.js';
import { validateTargets, runFarm } from '../farm/core/runner.js';
import { FlowRunner, FAILURE } from '../farm/core/flow.js';
import { ProxyPool, isProxyTransportError, redactProxyUrl } from '../farm/core/proxy-pool.js';
import { extractEmailOtp, createDirMailbox, createHttpMailbox, createMailboxFromConfig, createPoolMailbox } from '../farm/core/mailbox.js';
import { EmailPool, normalizeEmailProvider } from '../farm/core/email-pool.js';

test('registry: 25 个目标全部唯一且通过选择器校验', () => {
    const targets = listTargets();
    assert.equal(targets.length, 25);
    assert.ok(targets.some((t) => t.id === 'chatgpt'));
    assert.ok(targets.some((t) => t.id === 'gemini'));
    // gemini_ex（Gemini 交易所，exchange.gemini.com）已从 registry 移除：
    // 它是 tier1 + 需要 KYC，当前链路（邮箱注册、无手机、无 KYC）跑不了，
    // 留一个跑不动的占位条目只会让这条护栏失去意义。要恢复请照历史定义补回
    // （git show 39007d1:farm/core/registry.js）并同步本文件断言。
    const problems = validateTargets(targets.map((t) => t.id));
    assert.deepEqual(problems, []);
});

test('registry: mexc / lbank / weex / zoho / vultr / claude 使用实测 URL 与选择器，且包含 OTP 步骤', () => {
    assert.equal(resolveTarget('lbank').signupUrl, 'https://www.lbank.com/login?type=register');
    assert.equal(resolveTarget('zoho').signupUrl, 'https://www.zoho.com/mail/');
    assert.equal(resolveTarget('vultr').signupUrl, 'https://www.vultr.com/register/');
    assert.ok(resolveTarget('mexc').selectors.emailInput.includes('input#mx_sign_account_mixed_input'));
    assert.ok(resolveTarget('weex').selectors.emailInput.includes('input[name="username"]'));
    // Google 的 gemini 没有独立注册表单：它复用 google 的 delegate gmail 流程，
    // 挑战是 reCAPTCHA Enterprise（历史上 registry 写成 recaptcha-v2 是错的）。
    // 这两条锁住这个结论，防止有人再把它改回「自己填邮箱」的写法。
    assert.equal(resolveTarget('gemini').captcha, 'recaptcha-enterprise');
    assert.equal(resolveTarget('gemini').flow[0].kind, 'delegate');
    // kucoin 现在没有专属 selectors，走 EMAIL_SIGNUP 模板 + 全局选择器；
    // 历史上那条 'Unlock Your Bonus Now' 按钮已从 registry 移除（全仓 0 次命中）。
    // 这里锁住它当前的注册入口，防止入口被悄悄改掉。
    assert.equal(resolveTarget('kucoin').signupUrl, 'https://www.kucoin.com/ucenter/signup');
    // emailCodeInput 不得裸匹配 BirthYear 这类 number/numeric 生日输入框
    assert.ok(!SELECTORS.emailCodeInput.includes('input[inputmode="numeric"]'));

    // 现状基线（2026-12-08 实测，按 listTargets() 的展开 flow 统计）：
    //   引用 emailCodeInput 的目标 21 个 —— 验证码输入覆盖面的真实口径
    //   用 emailOtp 这种专门 step 的 4 个（chatgpt/mexc/weex/outlook）
    //   用 kind:'sms' 的 0 个 —— 短信链路尚未接入任何目标
    // 原来写的是 emailOtp>=22、sms>=2，属于流程重构前的旧口径，已不成立。
    const usesCodeInput = listTargets().filter((t) => JSON.stringify(t.flow).includes('emailCodeInput'));
    assert.ok(usesCodeInput.length >= 20, '验证码输入覆盖面被削到 ' + usesCodeInput.length);
    const withSms = listTargets().filter((t) => t.flow.some((s) => s.kind === 'sms'));
    // 这是「已知状态锁」：将来真的接了短信，必须同时改这一行，让改动是有意识的。
    assert.equal(withSms.length, 0);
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

    // 并发签出遇到冷却槽位时仍必须分配到不同空闲出口，避免多任务撞车
    const concPool = new ProxyPool({
        proxies: [
            'socks5h://10.1.0.1:1080',
            'socks5h://10.1.0.2:1080',
            'socks5h://10.1.0.3:1080',
            'socks5h://10.1.0.4:1080'
        ],
        probe: async (entry) => entry.url.includes('10.1.0.2')
            ? { ok: false, reason: 'connection_refused' }
            : { ok: true, exitIp: entry.ip },
        minHealthy: 2
    });
    await concPool.checkAll();
    const [a, b, c] = await Promise.all([
        concPool.acquire({ verify: false }),
        concPool.acquire({ verify: false }),
        concPool.acquire({ verify: false })
    ]);
    assert.equal(new Set([a.id, b.id, c.id]).size, 3);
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
            useEmailPool: false,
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

test('EmailPool 两阶段闭环: 先注册邮箱池(Stage 1)再借号注册业务站(Stage 2)并同浏览器读 Webmail OTP', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'farm-pool-'));
    const ledgerPath = path.join(tmpDir, 'ledger.jsonl');
    const emailPoolPath = path.join(tmpDir, 'email-pool.jsonl');
    const order = [];
    const typedValues = [];
    const addedCookies = [];
    let stage1SavedState = false;

    try {
        const fakeElement = () => ({
            fill: async (val) => { typedValues.push(val); },
            type: async (val) => { typedValues.push(val); },
            click: async () => {},
            check: async () => {}
        });

        // 即使把 mexc 排在 outlook 前面传入，runner 也必须先跑完 Stage 1(outlook) 再跑 Stage 2(mexc)
        const res = await runFarm({
            targets: ['mexc', 'outlook'],
            count: 1,
            countries: ['US'],
            ledgerPath,
            emailPoolPath,
            noThrottle: true,
            skipWarmup: true,
            captchaPolicy: 'skip',
            startProfile: async (profileId) => {
                const targetId = profileId.split('-')[1];
                order.push(targetId);
                const statePath = path.join(tmpDir, `${profileId}.json`);
                return {
                    storageStatePath: statePath,
                    saveStorageState: async () => {
                        stage1SavedState = true;
                        fs.writeFileSync(statePath, JSON.stringify({
                            cookies: [{ name: 'MSAuth', value: 'tok123', domain: '.live.com', path: '/' }],
                            origins: []
                        }));
                        return statePath;
                    },
                    getPage: async () => ({
                        goto: async () => {},
                        waitForSelector: async (sel) => {
                            // Stage 1 outlook 不要求 emailOtp，模拟跳过 emailOtp 并命中 successMarker
                            if (targetId === 'outlook' && /one-time-code|emailCode|code|otp|numeric|verification/i.test(String(sel))) return null;
                            return fakeElement();
                        },
                        context: () => ({
                            addCookies: async (cookies) => {
                                addedCookies.push(...cookies);
                            },
                            newPage: async () => ({
                                goto: async () => {},
                                evaluate: async () => 'MEXC security verification code: 774411',
                                waitForSelector: async () => null,
                                close: async () => {}
                            })
                        })
                    }),
                    stop: async () => true
                };
            },
            log: () => {}
        });

        assert.deepEqual(order, ['outlook', 'mexc']);
        assert.equal(stage1SavedState, true);
        assert.equal(addedCookies.length, 1);
        assert.equal(addedCookies[0].name, 'MSAuth');
        assert.equal(res.counters.success, 2);
        assert.equal(res.counters.failed, 0);
        assert.equal(res.emailPoolStats.total, 1);
        assert.equal(res.emailPoolStats.byProvider.outlook, 1);

        // 重读持久化后的邮箱池，确认 mexc 已记入 usedBy，且同邮箱不会重复分配给 mexc
        const reloaded = new EmailPool(emailPoolPath);
        const accounts = reloaded.list();
        assert.equal(accounts.length, 1);
        assert.ok(accounts[0].email.endsWith('@outlook.com'));
        assert.deepEqual(accounts[0].usedBy, ['mexc']);
        assert.equal(reloaded.acquire({ targetId: 'mexc' }), null);
        assert.equal(reloaded.acquire({ targetId: 'weex' }).email, accounts[0].email);
        assert.ok(typedValues.includes('774411'));
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('EmailPool 导入与 provider 归一化: 保留密码中的冒号、过滤带 error 失败行并归一化 gmail->google', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'farm-import-'));
    const poolPath = path.join(tmpDir, 'email-pool.jsonl');
    const srcPath = path.join(tmpDir, 'seed.txt');

    try {
        fs.writeFileSync(srcPath, [
            '# comment',
            JSON.stringify({ email: 'ok1@gmail.com', password: 'pw1', provider: 'gmail', country: 'us', status: 'success' }),
            JSON.stringify({ email: 'bad@gmail.com', error: '502 Bad Gateway' }),
            'colon@outlook.com:pass:with:colons',
            'csv@proton.me,csvPass,protonmail,gb'
        ].join('\n'));

        const pool = new EmailPool(poolPath);
        const res = pool.importFromFile(srcPath);
        assert.equal(res.imported, 3);
        assert.equal(res.skipped, 1);
        assert.equal(pool.get('ok1@gmail.com').provider, 'google');
        assert.equal(pool.get('colon@outlook.com').password, 'pass:with:colons');
        assert.equal(pool.get('csv@proton.me').provider, 'proton');
        assert.equal(pool.get('csv@proton.me').country, 'GB');
        assert.equal(pool.get('bad@gmail.com'), null);
        assert.equal(normalizeEmailProvider('gmail'), 'google');

        // createPoolMailbox: 无 storageState 且无 IMAP 的导入账号不该盲等 Webmail 120s，直接快速返回 null
        const box = createPoolMailbox({ emailPool: pool, pollIntervalMs: 100 });
        const noStateCode = await box.readCode({
            address: 'ok1@gmail.com',
            timeoutMs: 2000,
            context: {
                newPage: async () => {
                    throw new Error('should not open webmail without storageState');
                }
            }
        });
        assert.equal(noStateCode, null);

        // 绑定有效 storageState 后，provider=gmail 归一化到 google 并忽略旧验证码
        const statePath = path.join(tmpDir, 'ok1-state.json');
        fs.writeFileSync(statePath, JSON.stringify({ cookies: [], origins: [] }));
        pool.addAccount({ email: 'ok1@gmail.com', provider: 'gmail', storageStatePath: statePath });
        let evalCount = 0;
        const code = await box.readCode({
            address: 'ok1@gmail.com',
            timeoutMs: 8000,
            excludeCodes: ['111111'],
            context: {
                newPage: async () => ({
                    goto: async () => {},
                    evaluate: async () => {
                        evalCount += 1;
                        return evalCount === 1
                            ? 'Old verification code: 111111'
                            : 'New verification code: 882299';
                    },
                    waitForSelector: async () => null,
                    close: async () => {}
                })
            }
        });
        assert.equal(code, '882299');
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
