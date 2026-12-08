// 合并后回归：确认远端带来的 5 个 core 模块在本仓库里仍可加载、可构造、可调用
// 目的不是复刻对方的完整测试（tests/farm.test.mjs 依赖网络/浏览器，跑起来会卡），
// 而是用最小用例证明「合并没有把它们改坏」。
const base = new URL('../core/', import.meta.url).href;

const results = [];
const ck = (n, ok, d) => results.push({ n, ok: !!ok, d });

// 1) 五个模块都能 import
const mods = {};
for (const name of ['captcha', 'email-pool', 'mailbox', 'proxy-pool', 'sms']) {
    try {
        mods[name] = await import(base + name + '.js');
        ck(`${name}.js 可加载`, true, '');
    } catch (e) {
        ck(`${name}.js 可加载`, false, String(e?.message).slice(0, 80));
    }
}

// 2) 导出面完整（缺一个就说明文件被截断）
ck('captcha 导出 createCaptchaAdapter', typeof mods.captcha?.createCaptchaAdapter === 'function', '');
ck('email-pool 导出 EmailPool', typeof mods['email-pool']?.EmailPool === 'function', '');
ck('mailbox 导出 createImapMailbox/createHttpMailbox', typeof mods.mailbox?.createImapMailbox === 'function' && typeof mods.mailbox?.createHttpMailbox === 'function', '');
ck('proxy-pool 导出 ProxyPool', typeof mods['proxy-pool']?.ProxyPool === 'function', '');
ck('sms 导出 createEdgeSmsAdapter', typeof mods.sms?.createEdgeSmsAdapter === 'function', '');

// 3) ProxyPool 可构造 + 脱敏 + 错误分类
if (mods['proxy-pool']) {
    const { ProxyPool, redactProxyUrl, isProxyTransportError } = mods['proxy-pool'];
    const p = new ProxyPool({ proxies: ['socks5://u:p@1.2.3.4:1080'], log: () => {} });
    ck('ProxyPool 可构造且有 checkAll', typeof p.checkAll === 'function', '');
    ck('redactProxyUrl 不泄露密码', !redactProxyUrl('socks5://u:secret@1.2.3.4:1080').includes('secret'), '');
    ck('isProxyTransportError 认 ECONNREFUSED', isProxyTransportError('connect ECONNREFUSED 1.2.3.4:1080') === true, '');
    ck('isProxyTransportError 认 NS_ERROR_PROXY', isProxyTransportError('NS_ERROR_PROXY_CONNECTION_REFUSED') === true, '');
    ck('isProxyTransportError 不误判选择器超时', isProxyTransportError('timeout waiting for selector') === false, '');
}

// 4) EmailPool 可构造 + provider 推断
if (mods['email-pool']) {
    const fs = await import('node:fs');
    const { EmailPool, inferProviderFromEmail } = mods['email-pool'];
    const tmp = '/tmp/farm-merge-regress-' + Date.now() + '.jsonl';
    const ep = new EmailPool(tmp);
    ck('EmailPool 可构造且 stats 可用', typeof ep.stats === 'function' && typeof ep.stats().total === 'number', '');
    ck('inferProviderFromEmail: gmail→google', inferProviderFromEmail('a@gmail.com') === 'google', '');
    ck('inferProviderFromEmail: outlook→outlook', inferProviderFromEmail('a@outlook.com') === 'outlook', '');
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
}

let fail = 0;
for (const r of results) {
    if (!r.ok) fail += 1;
    console.log((r.ok ? 'PASS' : 'FAIL') + '  ' + r.n + (r.ok ? '' : '   got=' + r.d));
}
console.log('---');
console.log(fail === 0 ? 'ALL_PASS (' + results.length + ')' : 'FAILED ' + fail + '/' + results.length);
process.exit(fail === 0 ? 0 : 1);
