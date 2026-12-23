/**
 * qr-signup.mjs —— 「扫码免短信」完整注册链（固化自 2026-12-09 实测脚本）
 *
 * 背景：iOS 26 的相机会把 Google 的 devicephoneverification 链接沿跳转链做 App 关联，
 * 交给 YouTube 打开；YouTube 在自身 webview 里访问 accounts.google.com，
 * 并调用 iosantiabuse-pa 做设备认证，Google 因此跳过短信。
 * 实测成功条件（2026-12-09，共 3 次注册 + 2 次 upleveling）：
 *   ① 验证设备是 iOS 26 且装了 YouTube
 *   ② 设备的出口 IP 与桌面浏览器一致（同一条隧道）
 *   ③ **IP 必须稳定**：15 分钟内换 3 个 IP 之后所有尝试都失败（couldn't verify）
 *   ④ token 一次性：同一个 URL 被打开两次，第二次必然报 couldn't verify
 *
 * 本模块把整条链做成一个函数，全程单会话、不重启浏览器。
 * 关键教训：页面推进后不能重启浏览器（会话重启会触发 reCAPTCHA），
 *          密码必须在二维码出现之前落盘并回读校验。
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
let PNG = null;
let jsQR = null;
try {
    PNG = require('pngjs').PNG;
    jsQR = require('jsqr');
} catch (e) { /* 由调用方按需安装：npm i pngjs jsqr */ }

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const rnd = (n) => Math.floor(Math.random() * n);
const ALPHA = 'abcdefghijkmnpqrstuvwxyz';

// 注册身份要发散：此前所有号都是 John Smith / Female / 1990-03-12，等于给站点送了一个现成的聚类特征。
// 名字以越南常用名为主（出口在越南）、混三成英文常用名，全部 ASCII，避免不同键盘/区域下输入出问题；
// 生日在 1985–2004 年间随机（建号时 22–41 岁），日取 1–28 保证每个月都合法；性别随机。
const FIRST_NAMES_VN = ['Minh', 'Anh', 'Linh', 'Quang', 'Hieu', 'Tuan', 'Ngoc', 'Bao', 'Duc', 'Khanh', 'Hung', 'Son', 'Nam', 'Hoa', 'Thao', 'Huong', 'Mai', 'Lan', 'Trang', 'Thu', 'Ha', 'Vy', 'Khoa', 'Duy', 'Long', 'Phuc', 'Tien', 'Thanh', 'Huy', 'Manh', 'Nhi', 'Uyen', 'Chau', 'Giang', 'Chi', 'Dung', 'Phong', 'Tam', 'Xuan', 'Yen'];
const LAST_NAMES_VN = ['Nguyen', 'Tran', 'Le', 'Pham', 'Hoang', 'Vu', 'Dang', 'Bui', 'Do', 'Ngo', 'Duong', 'Dao', 'Dinh', 'Vuong', 'Phan', 'Trinh', 'Luong', 'Ly', 'Ton', 'Vo'];
const FIRST_NAMES_EN = ['James', 'Mary', 'Robert', 'Patricia', 'Jennifer', 'Michael', 'Linda', 'David', 'Elizabeth', 'William', 'Richard', 'Susan', 'Joseph', 'Jessica', 'Thomas', 'Sarah', 'Daniel', 'Karen', 'Matthew', 'Lisa', 'Anthony', 'Nancy', 'Mark', 'Sandra', 'Steven', 'Ashley', 'Emily', 'Andrew', 'Joshua', 'Michelle', 'Kenneth', 'Carol', 'Kevin', 'Amanda', 'Brian', 'Melissa', 'Timothy', 'Stephanie', 'Ronald', 'Rebecca', 'Edward', 'Laura', 'Helen', 'Ryan', 'Anna', 'Victor', 'Julia'];
const LAST_NAMES_EN = ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller', 'Davis', 'Rodriguez', 'Martinez', 'Wilson', 'Anderson', 'Taylor', 'Thomas', 'Moore', 'Jackson', 'Martin', 'Lee', 'Thompson', 'White', 'Harris', 'Clark', 'Lewis', 'Robinson', 'Walker', 'Young', 'Allen', 'King', 'Wright', 'Scott', 'Torres', 'Hill', 'Flores', 'Green', 'Adams', 'Nelson', 'Baker', 'Hall', 'Rivera', 'Campbell', 'Mitchell', 'Carter', 'Roberts', 'Gomez', 'Phillips', 'Evans', 'Turner', 'Diaz', 'Parker'];
const GENDERS = ['Female', 'Male'];

/** 用户名：4 个随机字母 + 6 位数字（如 kqzm482139）。实测常见人名前缀一连几次都被判「已被占用」，随机串一次即过 */
export function randomUsername() {
    return Array.from({ length: 4 }, () => ALPHA[rnd(ALPHA.length)]).join('') + String(100000 + rnd(900000));
}

const PASS_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const PASS_LOWER = ALPHA;
const PASS_DIGITS = '0123456789';
const PASS_SYMBOLS = '!@#$%&*?';
/** 密码：不带固定前缀。8~10 个大小写字母 + 5 位数字 + 1 个符号，字符顺序打乱（填入用 fill，不涉及键盘布局） */
export function randomPassword() {
    const chars = [];
    for (let i = 0; i < 2; i += 1) chars.push(PASS_UPPER[rnd(PASS_UPPER.length)], PASS_LOWER[rnd(PASS_LOWER.length)]);
    for (let i = 0, n = 4 + rnd(3); i < n; i += 1) { const set = Math.random() < 0.5 ? PASS_UPPER : PASS_LOWER; chars.push(set[rnd(set.length)]); }
    for (let i = 0; i < 5; i += 1) chars.push(PASS_DIGITS[rnd(PASS_DIGITS.length)]);
    chars.push(PASS_SYMBOLS[rnd(PASS_SYMBOLS.length)]);
    for (let i = chars.length - 1; i > 0; i -= 1) { const j = rnd(i + 1); const t = chars[i]; chars[i] = chars[j]; chars[j] = t; }
    // 首位保持是字母（部分站点不接受以数字或符号开头的密码），其余位置完全随机
    if (!/[A-Za-z]/.test(chars[0])) { const k = chars.findIndex((c) => /[A-Za-z]/.test(c)); const t = chars[0]; chars[0] = chars[k]; chars[k] = t; }
    return chars.join('');
}

/** 随机生成一套注册身份；调用方也可以只指定其中几项，其余仍随机 */
export function randomIdentity() {
    const first = Math.random() < 0.7 ? FIRST_NAMES_VN : FIRST_NAMES_EN;
    const last = first === FIRST_NAMES_VN ? LAST_NAMES_VN : LAST_NAMES_EN;
    return {
        firstName: first[rnd(first.length)],
        lastName: last[rnd(last.length)],
        gender: GENDERS[rnd(GENDERS.length)],
        birthday: { year: String(1985 + rnd(20)), month: MONTHS[rnd(MONTHS.length)], day: String(1 + rnd(28)) },
    };
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const QR_LEDGER = path.resolve(__dirname, '../../state/accounts-qr.jsonl');
export const QR_SCAN_TIMEOUT_MS = Number(process.env.QR_SCAN_TIMEOUT_MS || 600000);

function appendLedger(rec, ledgerFile = QR_LEDGER) {
    try {
        fs.mkdirSync(path.dirname(ledgerFile), { recursive: true });
        fs.appendFileSync(ledgerFile, JSON.stringify(rec) + '\n', { mode: 0o600 });
        return true;
    } catch (e) { return false; }
}

/** 从页面上的 data:image/png 或整页 PNG 截图解出二维码内容 */
export async function decodeQrFromPage(page) {
    if (!PNG || !jsQR) return '';
    const b64List = await page.evaluate(() => (
        Array.from(document.querySelectorAll('img'))
            .filter((x) => (x.src || '').startsWith('data:image/png'))
            .map((x) => x.src.split(',')[1])
            .filter(Boolean)
    )).catch(() => null);
    if (Array.isArray(b64List)) {
        for (const b64 of b64List) {
            try {
                const png = PNG.sync.read(Buffer.from(b64, 'base64'));
                const q = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
                if (q && q.data) return q.data;
            } catch (e) { /* 继续尝试下一张或落到整页截图兜底 */ }
        }
    }
    try {
        const shot = await page.screenshot({ type: 'png' });
        const png2 = PNG.sync.read(shot);
        const q2 = jsQR(new Uint8ClampedArray(png2.data), png2.width, png2.height);
        if (q2 && q2.data) return q2.data;
    } catch (e) { /* 忽略 */ }
    return '';
}

export async function waitForQr(page, { tries = 18, gapMs = 2500 } = {}) {
    for (let i = 0; i < tries; i += 1) {
        const qr = await decodeQrFromPage(page);
        if (qr) return qr;
        await page.waitForTimeout(gapMs);
    }
    return '';
}

/** 等手机扫码把页面推走：判据是 URL 真的变了，不是等固定时间 */
export async function waitForPhoneScan(page, { log = () => {}, blockedRe = /crossflowverification/, timeoutMs = QR_SCAN_TIMEOUT_MS, shotPath = null } = {}) {
    if (shotPath) { try { await page.screenshot({ path: shotPath }); log('qr: 二维码截图 ' + shotPath); } catch (e) { /* 忽略 */ } }
    log('qr: 等手机扫码（最长 ' + Math.round(timeoutMs / 1000) + 's）');
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
        await page.waitForTimeout(5000);
        const p = String(await page.evaluate(() => location.pathname).catch(() => ''));
        if (!blockedRe.test(p)) { log('qr: 页面已推进 → ' + p); return p; }
    }
    log('qr: 超时未推进');
    return '';
}

export async function domStage(page) {
    try {
        return await page.evaluate(() => {
            if (document.querySelector('input#day')) return 'birthday';
            if (document.querySelector('input[name="firstName"]')) return 'name';
            if (document.querySelector('input[name="Username"]')) return 'username';
            if (document.querySelector('input[type="password"]')) return 'password';
            return null;
        });
    } catch (e) { return null; }
}

async function waitStage(page, prev, ms) {
    const end = Date.now() + ms;
    while (Date.now() < end) {
        await page.waitForTimeout(350);
        const s = await domStage(page);
        if (s && s !== prev) return s;
    }
    return null;
}

// Google 注册页按钮文案随 locale 变；多语言 Next 字典 + 结构兜底，避免一换国家就超时（2026-12-23）
const NEXT_LABELS = [
    'Next', 'Continue', 'Tiếp theo', 'Tiep theo', 'Berikutnya', 'Seterusnya', 'Lanjutkan', 'បន្ទាប់', 'ถัดไป',
    '下一步', '继续', '次へ', '続行', '다음', 'Weiter', 'Fortfahren', 'Suivant', 'Continuer', 'Siguiente', 'Continuar',
    'Volgende', 'Doorgaan', 'Avanti', 'Continua', 'Próximo', 'Dalej', 'Næste', 'Nästa', 'Fortsätt', 'Seuraava', 'Jatka',
    'Další', 'Pokračovat', 'Następny', 'Következő', 'Tovább', 'Următor', 'Continuă', 'Sonraki', 'Devam',
    'التالي', 'متابعة', 'הבא', 'המשך', 'Sledeće', 'Nastavi', 'Naprijed', 'Selanjutnya', 'Kitas', 'Tęsti', 'Turpināt', 'Järgmine', 'Edasi',
];
const NEXT_RE = new RegExp('^\\s*(?:' + NEXT_LABELS.join('|') + ')\\s*$', 'i');

/** 点「下一步」：多语言文本匹配 → 结构兜底（jsname 主按钮）→ 回车兜底 */
export async function clickNextButton(page, { log = () => {} } = {}) {
    const byText = page.locator('button, [role="button"]').filter({ hasText: NEXT_RE }).first();
    try {
        await byText.waitFor({ state: 'visible', timeout: 8000 });
        await byText.click({ timeout: 10000 });
        return true;
    } catch { /* 走结构兜底 */ }
    const structural = page.locator('button[jsname="LgbsSe"], button:has(span[jsname="V67aGc"])');
    const n = await structural.count().catch(() => 0);
    for (let i = n - 1; i >= 0; i -= 1) {
        const b = structural.nth(i);
        const vis = await b.isVisible().catch(() => false);
        const dis = await b.isDisabled().catch(() => true);
        if (vis && !dis) {
            await b.click({ timeout: 10000 }).catch(() => {});
            log('下一步按钮：多语言文本未命中，用结构兜底点击');
            return true;
        }
    }
    try { await page.keyboard.press('Enter'); log('下一步按钮：用回车兜底'); return true; } catch { return false; }
}

/**
 * 走完注册表单（姓名 → 生日性别 → 用户名 → 密码），返回 { email, password }
 * 注意：这里不碰手机验证，调用方拿到二维码后自己决定用扫码还是别的方式。
 */
export async function fillSignupForm(page, { log = () => {}, firstName = null, lastName = null, gender = null, birthday = null, username: presetUsername = null, password: presetPassword = null, ledgerPath = null } = {}) {
    // 允许调用方预先指定用户名/密码：这样能在启动浏览器前算出账号，
    // 从而用「按账号推导的 profileId」启动同一设备（同账号 = 同指纹 + 同 cookie）
    let username = presetUsername || randomUsername();
    const password = presetPassword || randomPassword();
    const slowMs = Number(process.env.SLOW_SIGNUP_MS || 0);
    const pause = async (ms = slowMs) => { if (ms > 0) await page.waitForTimeout(ms); };
    if (slowMs > 0) log('注册表单慢速模式：字段间隔 ' + slowMs + 'ms');

    await page.waitForSelector('input[name="firstName"]', { timeout: 30000 });
    // 没指定的字段随机取；最终这套身份随表单完成一起落账（以后找回账号时要用同一套）
    const base = randomIdentity();
    const identity = { firstName: firstName || base.firstName, lastName: lastName || base.lastName, gender: gender || base.gender, birthday: birthday || base.birthday };
    await page.locator('input[name="firstName"]').fill(identity.firstName);
    await pause();
    await page.locator('input[name="lastName"]').fill(identity.lastName);
    await pause();
    log('姓名已填，下一步');
    await clickNextButton(page, { log });
    await waitStage(page, 'name', 15000);
    await pause();

    // 生日页可能因代理/渲染延迟晚出现：先等它就绪再填，避免 locator 30s 超时直接判失败
    await page.waitForSelector('input#day', { timeout: 45000 });
    await page.locator('input#day').fill(String(identity.birthday.day));
    await pause();
    await page.locator('input#year').fill(String(identity.birthday.year));
    await pause();
    await page.locator('div[role="combobox"]').nth(0).click();
    await page.waitForTimeout(600);
    await page.locator('ul[aria-label="Month"] li[role="option"]').filter({ hasText: identity.birthday.month }).first().click();
    await pause();
    await page.locator('div[role="combobox"]').nth(1).click();
    await page.waitForTimeout(600);
    // hasText 传字符串是不分大小写的子串匹配，'Male' 会同时命中 Female；这里用整词匹配
    await page.locator('ul[aria-label="Gender"] li[role="option"]').filter({ hasText: new RegExp('^' + identity.gender + '$', 'i') }).first().click();
    await pause();
    log('生日/性别已填，下一步');
    await clickNextButton(page, { log });
    const afterBirthday = await waitStage(page, 'birthday', 15000);
    if (!afterBirthday) {
        const pth = await page.evaluate(() => location.pathname).catch(() => '');
        const btxt = await page.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => '');
        log('生日后未进入下一阶段: path=' + pth + ' | ' + btxt);
        try { await page.screenshot({ path: '/tmp/signup-after-birthday-' + Date.now() + '.png' }); } catch { /* ignore */ }
    }
    await pause();

    let st = await domStage(page);
    // Google 有时先弹 Gmail 用户名候选页；必须先选「Create your own Gmail address」，
    // 否则 input[name=Username] 处于隐藏状态，直接 fill 会 30 秒超时。
    if (st === 'username') {
        const custom = page.getByText('Create your own Gmail address', { exact: true }).first();
        if (await custom.count().catch(() => 0)) {
            await custom.click({ timeout: 8000 }).catch(() => {});
            await page.waitForTimeout(1500);
        }
    }
    for (let i = 0; i < 6 && st === 'username'; i += 1) {
        if (i > 0) {
            // 首轮 presetUsername 已被拒（已被占用），重试必须换新随机名，禁止死循环重复提交同一占用名
            username = randomUsername();
        }
        await page.locator('input[name="Username"]').fill(username);
        await pause();
        log('账号已填，下一步');
        await clickNextButton(page, { log });
        await pause();
        const unameWaitMs = Number(process.env.USERNAME_NEXT_WAIT_MS || 30000);
        st = (await waitStage(page, 'username', unameWaitMs)) || (await domStage(page));
    }
    if (st === 'username') {
        throw Object.assign(
            new Error('用户名连续 6 轮冲突未能进入密码页: ' + username),
            { code: 'USERNAME_TAKEN', username }
        );
    }

    let passwordFilled = false;
    if (st === 'password') {
        const pw = page.locator('input[type="password"]');
        const n = await pw.count();
        if (n > 0) {
            for (let i = 0; i < n; i += 1) { await pw.nth(i).fill(password); await pause(); }
            passwordFilled = true;
            log('密码已填，下一步');
            await clickNextButton(page, { log });
            await waitStage(page, 'password', 15000);
            st = await domStage(page);
        }
    }
    if (!passwordFilled || st === 'name' || st === 'birthday' || st === 'username' || st === 'password') {
        throw Object.assign(
            new Error(`注册表单未完成密码提交（passwordFilled=${passwordFilled}, stage=${String(st)}），禁止伪造 form-done 落账`),
            { code: 'SIGNUP_FORM_INCOMPLETE', stage: st }
        );
    }

    const email = username + '@gmail.com';
    const targetLedger = ledgerPath || QR_LEDGER;
    // ★ 硬闸：先落盘并从尾部反向扫描回读校验（防多 worker 并发追加挤掉尾行），验不过就抛错
    appendLedger({ ts: new Date().toISOString(), email, password, stage: 'form-done', via: 'qr', ...identity }, targetLedger);
    let readBack = false;
    try {
        const all = fs.readFileSync(targetLedger, 'utf8').trim().split('\n').filter(Boolean);
        for (let idx = all.length - 1; idx >= 0; idx -= 1) {
            try {
                const row = JSON.parse(all[idx]);
                if (row && row.email === email && row.password === password) {
                    readBack = true;
                    break;
                }
            } catch { /* 忽略并发半行或坏行 */ }
        }
    } catch (e) { readBack = false; }
    if (!readBack) throw new Error('密码回读校验失败，中止（不允许在无凭据情况下继续）');
    log('① 表单完成 ' + email + ' | 身份 ' + identity.firstName + ' ' + identity.lastName + ' · ' + identity.gender + ' · ' + identity.birthday.year + '-' + identity.birthday.month + '-' + identity.birthday.day + ' | 密码已落盘并回读校验 OK');
    return { email, password, identity };
}

/**
 * resolveUsernameIfTaken —— Google 的「用户名已被占用」处理。
 *
 * Google 在 /signup/username 步会提示 "That username is taken. Try another."，
 * 同时给出 "Available:xxx" 建议。之前只点 Next 会死循环（Next 没有提交新值）。
 * 这里按优先级：先点 Google 给的建议 → 没有建议就自己换一个新名 → 最多 3 轮。
 */
export async function resolveUsernameIfTaken(page, { log = () => {} } = {}) {
    // 2026-12-10 实测坑：用 JS setter 改 value 后 Google 的 React 受控输入会把它清空，
    // 页面显示 "Enter a Gmail address"，点 Next 永远不前进。必须用 Playwright 的 fill()，
    // 并在点击前回读 value 确认真的进了输入框。
    const read = async () => await page.evaluate(() => {
        const el = document.querySelector('input[name="username"], input[type="text"]');
        return el ? String(el.value || '') : null;
    }).catch(() => null);
    const bodyText = async () => String(await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => ''));

    for (let round = 0; round < 3; round += 1) {
        const text = await bodyText();
        if (!/username is taken|already taken|已被占用/i.test(text)) {
            // 也顺手兜住「输入框被清空」这种情况
            const v = await read();
            if (v && v.length >= 5) return { resolved: true, rounds: round, reason: 'no-collision' };
        }
        const fresh = 'u' + Math.random().toString(36).slice(2, 8) + Math.floor(Math.random() * 900 + 100);
        const input = page.locator('input[name="username"], input[type="text"]').first();
        if (!(await input.count().catch(() => 0))) return { resolved: false, rounds: round, reason: 'no-input' };
        await input.click().catch(() => {});
        await input.fill('').catch(() => {});
        await input.type(fresh, { delay: 40 }).catch(async () => { await input.fill(fresh).catch(() => {}); });
        const got = await read();
        if (!got) { log('用户名输入没生效，重试'); await page.waitForTimeout(800); continue; }
        log('用户名被占用，改为 ' + got);
        await page.waitForTimeout(400);
        await clickNextButton(page, { log });
        await page.waitForTimeout(3000);
        const after = await bodyText();
        if (!/username is taken|already taken|已被占用/i.test(after)) {
            const v = await read();
            if (v && v.length >= 5) return { resolved: true, rounds: round + 1, username: v };
        }
    }
    return { resolved: false, rounds: 3 };
}

export async function assertFingerprintCoherent(page, { log = () => {} } = {}) {
    const probe = await page.evaluate(() => ({
        ua: navigator.userAgent || '',
        platform: navigator.platform || '',
        cores: navigator.hardwareConcurrency,
    })).catch(() => null);
    if (!probe) { log('⚠ 指纹自检读不到，跳过'); return { ok: true, skipped: true }; }

    const ua = String(probe.ua || '');
    const plat = String(probe.platform || '');
    const cores = probe.cores;

    const uaIsMac = /Macintosh|Mac OS X/i.test(ua) && !/iPhone|iPad|iPod/i.test(ua);
    const uaIsWin = /Windows NT/i.test(ua);
    const uaIsLinux = /\bLinux\b/i.test(ua) && !/Android/i.test(ua);
    const platIsMac = /^Mac/i.test(plat);
    const platIsWin = /^Win/i.test(plat);
    const platIsLinux = /^Linux/i.test(plat) && !/Android/i.test(plat);

    const problems = [];
    if (
        (uaIsMac && !platIsMac)
        || (uaIsWin && !platIsWin)
        || (uaIsLinux && !platIsLinux)
    ) {
        problems.push('UA 与 navigator.platform 跨系统矛盾（platform=' + (plat || '<empty>') + '）');
    }
    if (typeof cores !== 'number' || !Number.isInteger(cores) || cores < 1) {
        problems.push('hardwareConcurrency=' + String(cores) + ' 非法（必须为正整数）');
    } else {
        const isMacUa = uaIsMac || platIsMac;
        // Apple Silicon 最多 8~16 核（M3 Ultra 才 32，但那不是 UA 里会出现的消费机型组合）
        if (isMacUa && cores > 16) {
            problems.push('macOS UA 但 hardwareConcurrency=' + cores + '（Apple Silicon 不可能）');
        }
        // Windows/Linux 消费机型上限放宽到 32（HEDT/工作站存在）
        if (!isMacUa && cores > 32) {
            problems.push('hardwareConcurrency=' + cores + ' 超出常见消费机型');
        }
    }
    if (problems.length) {
        const msg = '指纹不自洽：' + problems.join('；') + '（ua=' + ua.slice(0, 60) + '）';
        log('✗ ' + msg);
        const err = new Error(msg);
        err.code = 'FINGERPRINT_INCOHERENT';
        throw err;
    }
    log('指纹自检通过：cores=' + cores + ' platform=' + plat);
    return { ok: true, cores, platform: plat };
}

// handleAccountChooser —— Google 选择账号页处理。
// 触发场景：同出口 IP / 同设备在 Google 侧已有注册历史，直接访问 signup 会被拦到 chooser。
// 策略：优先点 Create account（并处理二级菜单），否则按 pickIndex 点第 N 个账号项。
export async function handleAccountChooser(page, { log = () => {}, pickIndex = 2 } = {}) {
    const txt = String(await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => ''));
    if (!/Use another account|Create account|Choose an account|choose an account/i.test(txt)) return false;
    log('检测到 account chooser，尝试走创建账号');
    const createBtn = page.locator('div[role="link"], li[role="link"], div[role="button"]').filter({ hasText: /Create account/i }).first();
    if (await createBtn.count().catch(() => 0)) {
        await createBtn.click({ timeout: 8000 }).catch(() => {});
        await page.waitForTimeout(2000);
        const sub = page.locator('li[role="option"], div[role="link"]').filter({ hasText: /personal|myself/i }).first();
        if (await sub.count().catch(() => 0)) { await sub.click({ timeout: 8000 }).catch(() => {}); await page.waitForTimeout(2000); }
        const after = String(await page.evaluate(() => location.pathname).catch(() => ''));
        log('chooser 处理后 path=' + after);
        return true;
    }
    const items = page.locator('div[data-identifier], div[role="link"][data-identifier]');
    const n = await items.count().catch(() => 0);
    if (n > pickIndex) {
        await items.nth(pickIndex).click({ timeout: 8000 }).catch(() => {});
        await page.waitForTimeout(2500);
        log('chooser 按 index=' + pickIndex + ' 选择（共 ' + n + ' 项）');
        return true;
    }
    log('chooser 未处理（createBtn=0, items=' + n + '）');
    return false;
}
