/**
 * cloudphone.mjs —— 云手机执行体封装（Redfinger 开放 API）
 *
 * 只负责「把一个 crossflow URL 变成 { number, body }」，不做发送、不选卡、不判验证结果。
 * 所有步骤都对应 2026-12-08/09 实测踩过的坑，见每个方法上的注释。
 *
 * 用法：
 *   const cp = createCloudphone({ ak, sk, dk });
 *   const { number, body } = await cp.pickSms({ url });
 */
import crypto from 'node:crypto';

const DEFAULT_BASE = 'https://oversea-marketing-api.redfinger.com';

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

export function createCloudphone(opts = {}) {
    const AK = opts.ak || process.env.RF_AK;
    const SK = opts.sk || process.env.RF_SK;
    const DK = opts.dk || process.env.RF_DK;
    const baseUrl = opts.baseUrl || process.env.RF_BASE || DEFAULT_BASE;
    const log = opts.log || (() => {});
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

    if (!AK || !SK || !DK) throw new Error('cloudphone: 缺少 RF_AK / RF_SK / RF_DK');

    // 3DES/CBC 加密体：key = DK 前 24 字节，iv = nonce 的 8 字节大端
    function enc(payload, nonce) {
        const key = Buffer.from(DK.slice(0, 24), 'utf8');
        const iv = Buffer.alloc(8);
        iv.writeBigUInt64BE(BigInt(nonce));
        const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
        return Buffer.concat([c.update(Buffer.from(JSON.stringify(payload), 'utf8')), c.final()]).toString('base64');
    }

    async function call(path, payload = {}, { attempts = 4 } = {}) {
        let lastErr = null;
        for (let i = 0; i < attempts; i += 1) {
            const nonce = Date.now();
            const s = md5('appkey' + AK + 'auth_ver' + '2' + 'nonce' + nonce + SK);
            const body = JSON.stringify({ createTime: nonce, msg: enc(payload, nonce) });
            const url = `${baseUrl}${path}?appkey=${AK}&auth_ver=2&nonce=${nonce}&s=${s}`;
            try {
                const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
                return await res.text();
            } catch (err) {
                // 云手机 API 偶发 ECONNRESET，重试即可；不要让它打断整条链路
                lastErr = err;
                log('call 重试 ' + (i + 1) + '/' + attempts + ' ' + path + ' — ' + String(err && err.code || err).slice(0, 40));
                await sleep(1500 * (i + 1));
            }
        }
        throw lastErr || new Error('call failed: ' + path);
    }

    async function listDevices() {
        const raw = await call('/api/v1/open/device/pad/list', { page: 1, rows: 20 });
        let json = null; try { json = JSON.parse(raw); } catch {}
        const list = (json && json.data && json.data.list) || [];
        // 64 位 padId 必须以字符串保留，禁止走 Number（会丢精度）
        const idMatch = raw.match(/"padId":(\d{15,20})/);
        return { list, padId: idMatch ? idMatch[1] : (list[0] && String(list[0].padId)) };
    }

    /** 执行一段 device shell，等到 taskStatus 4/5 再返回；taskResult 只有几百字符，脚本里要先 grep 再输出 */
    async function runScript(padId, script, { waitMs = 30000 } = {}) {
        log('sh: ' + script.slice(0, 90));
        const raw = await call('/api/v1/open/device/task/execute-script', { padIds: String(padId), scriptContent: script });
        const m = raw.match(/"taskId":(\d{15,20})/);
        if (!m) throw new Error('execute-script 未拿到 taskId: ' + raw.slice(0, 160));
        const taskId = m[1];
        const deadline = Date.now() + Math.max(waitMs, 90000);
        while (Date.now() < deadline) {
            await sleep(1200);
            const t = await call('/api/v1/open/device/task/result', { taskId });
            let j = null; try { j = JSON.parse(t); } catch { continue; }
            const st = j && j.data && j.data.taskStatus;
            if (st === 4 || st === 5) return { status: st, result: String(j.data.taskResult || '').replace(/^:/, '') };
        }
        throw new Error('execute-script 超时');
    }

    const WORD_DIGIT = { zero: '0', one: '1', two: '2', three: '3', four: '4', five: '5', six: '6', seven: '7', eight: '8', nine: '9' };

    /** Messaging 的收件人字段有时把号码放在 content-desc 且写成英文单词（"+Two Seven Six Three..."），先归一化 */
    function normWordDigits(s) {
        return String(s || '').replace(/\b(zero|one|two|three|four|five|six|seven|eight|nine)\b/gi, (m) => WORD_DIGIT[m.toLowerCase()]);
    }

    /**
     * dump 当前界面。同时取 text 和 content-desc —— 2026-12-09 03:36 实测：
     * Messaging 的目标号码只出现在 content-desc 里（content-desc="+Two Seven Six Three ..."），
     * 只 grep text 会一直读不到号码。grep 必须在设备侧做，taskResult 传不回整份 XML。
     */
    async function dumpTexts(padId, file = 'cp.xml') {
        const r = await runScript(padId, `uiautomator dump /sdcard/${file} >/dev/null 2>&1; grep -oE '(text|content-desc)="[^"]+"' /sdcard/${file}`, { waitMs: 25000 });
        return [...r.result.matchAll(/(?:text|content-desc)="([^"]+)"/g)].map((m) => m[1]);
    }

    /** 按实时 bounds 点文本节点中心。绝不能用预估坐标：Chrome WebView 里节点在滚入视口前 bounds 是 [0,0][0,0] */
    async function tapByText(padId, label, file = 'cp2.xml') {
        const r = await runScript(padId, `uiautomator dump /sdcard/${file} >/dev/null 2>&1; grep -o '<node[^>]*text="${label}"[^>]*>' /sdcard/${file} | head -1`, { waitMs: 18000 });
        const m = r.result.match(/bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
        if (!m) return null;
        const x = Math.round((+m[1] + +m[3]) / 2);
        const y = Math.round((+m[2] + +m[4]) / 2);
        if (!x || !y) return null; // bounds 全 0 说明还没滚进视口
        await runScript(padId, `input tap ${x} ${y}`, { waitMs: 12000 });
        return { x, y };
    }

    /** 屏内滑动。必须用屏幕真实尺寸算坐标——720x1280 的机器上写 y=1300 等于没滑，这是最初点不到按钮的根因 */
    async function swipeUp(padId, times = 3) {
        const r = await runScript(padId, 'wm size', { waitMs: 12000 });
        const m = r.result.match(/(\d+)\s*x\s*(\d+)/);
        const W = m ? +m[1] : 720, H = m ? +m[2] : 1280;
        const x = Math.round(W / 2);
        for (let i = 0; i < times; i += 1) {
            await runScript(padId, `input swipe ${x} ${Math.round(H * 0.9)} ${x} ${Math.round(H * 0.27)} 300`, { waitMs: 12000 });
            await sleep(1100);
        }
    }

    /**
     * 关 Android 15 的「为旧版 Android 构建」兼容弹窗。
     * 两条硬约束：
     *  1) 只在弹窗真的存在时才按 BACK —— 无脑按会把 Messaging 退回桌面，后续 dump 全是空
     *  2) 用 BACK 不用 ENTER —— ENTER 会命中弹窗背后的 CHECK FOR UPDATE，把 Play 商店拉起来
     */
    async function dismissCompatDialog(padId) {
        let closedAny = false;
        // 这个「This app was built for an older version of Android」弹窗会反复出现：
        // Messaging 每被重启一次就弹一次。BACK 有时会把 Messaging 一起关掉（反而更糟），
        // 所以先试点弹窗自带的 OK，点不到再退回 BACK，并循环到不再出现为止。
        for (let i = 0; i < 3; i += 1) {
            const texts = await dumpTexts(padId, 'compat' + i + '.xml');
            const hasDialog = texts.some((t) => /older version of Android|CHECK FOR UPDATE/i.test(t));
            if (!hasDialog) break;
            const ok = await tapByText(padId, 'OK');
            if (ok) { log('pickSms: 兼容弹窗已点 OK'); }
            else { await runScript(padId, 'input keyevent 4', { waitMs: 10000 }); log('pickSms: 兼容弹窗已按 BACK'); }
            await sleep(2000);
            closedAny = true;
        }
        return closedAny;
    }

    /** 清掉 Chrome 首次启动引导。pm clear com.android.chrome 之后必做，否则验证页被挡 */
    async function clearChromeOnboarding(padId) {
        let pre = false;
        // Chrome 的「Enhanced ad privacy in Chrome」提示会整屏挡住页面，
        // 而且它的按钮要先点 More 才露出来（More → Settings / Got it）。
        // pm clear 之后每次首启都会出现，必须处理，否则表现为「找不到 Send SMS 按钮」。
        for (let i = 0; i < 2; i += 1) {
            const t = await dumpTexts(padId, 'privacy' + i + '.xml');
            if (!t.some((x) => /Enhanced ad privacy/i.test(x))) break;
            if (!(await tapByText(padId, 'More'))) break;
            await sleep(2000);
            if (await tapByText(padId, 'Got it')) { log('pickSms: 关闭 Chrome 隐私提示（More → Got it）'); pre = true; }
            await sleep(2000);
        }
        const labels = ['Use without an account', 'No thanks', 'Not now', 'Got it', 'Accept & continue'];
        let any = pre;
        for (let i = 0; i < 4; i += 1) {
            let tapped = false;
            for (const l of labels) {
                const pos = await tapByText(padId, l);
                if (pos) { log('pickSms: 关闭 Chrome 引导「' + l + '」'); tapped = true; any = true; await sleep(2500); break; }
            }
            if (!tapped) break;
        }
        return any;
    }

    const isNum = (s) => /^\+?[0-9][0-9 ().-]{6,}[0-9]$/.test(normWordDigits(String(s || '')).trim());
    const isBody = (s) => /Send this message/i.test(String(s || ''));

    /**
     * 主入口：打开 crossflow URL → 点 Send SMS → 读出目标号码与正文。
     *
     * 这条序列是 2026-12-09 02:19 实测成功（短信 delivered + 页面推进到 addrecoveryemail）的原始版本，
     * 顺序不要随意改动：
     *   - 滑动必须用屏内坐标，否则按钮的 bounds 永远是 [0,0][0,0]
     *   - 点完必须等约 3.5 秒，Messaging 才把草稿渲染出来
     *   - BACK 用来关 Android 15 兼容弹窗（ENTER 会误触 CHECK FOR UPDATE）
     *   - 读到的草稿列表是 [号码, 正文, Draft, 号码, 正文, Draft...]，最新在最前，必须成对取
     */
    async function pickSms({ url, padId } = {}) {
        if (!url) throw new Error('pickSms: 缺少 url');
        if (!padId) padId = (await listDevices()).padId;

        // 必须先清掉 Chrome 再开：每次 am start VIEW 都会新开一个 tab，
        // 实测积到 45 个 tab 后，前台显示的经常不是当前会话的那个 tab，
        // dump 出来就是别的页面 —— 这是 03:34 定位到的根因。
        await runScript(padId, 'am force-stop com.android.chrome', { waitMs: 15000 });
        await sleep(1500);
        await runScript(padId, `am start -a android.intent.action.VIEW -d '${url}'`, { waitMs: 20000 });
        await sleep(12000);

        // pm clear 之后 Chrome 会回到首启引导页（Make Chrome your own / Use without an account）。
        // 关键：首启流程会把 am start 的 URL「吃掉」——点掉引导后必须【重新】发一次 intent，
        // 否则停在新建标签页，表现为「找不到 Send SMS 按钮」。
        const cleared = await clearChromeOnboarding(padId);
        if (cleared) {
            log('pickSms: 首启引导已清，重新加载 URL');
            await runScript(padId, 'am start -a android.intent.action.VIEW -d \'' + url + '\'', { waitMs: 20000 });
            await sleep(11000);
        }

        await swipeUp(padId, 3);

        const pre = await dumpTexts(padId, 'pre.xml');
        const preNum = pre.find(isNum) || '';

        let pos = await tapByText(padId, 'Send SMS');
        if (!pos) { await swipeUp(padId, 2); pos = await tapByText(padId, 'Send SMS'); }
        if (!pos) throw new Error('pickSms: 找不到 Send SMS 按钮');

        // 点击 → 读草稿；读不到就重启 Messaging、回 Chrome 再点一次（最多 3 轮）。
        // 实测「点完却没有号码」多半是页面还没把 sms: 链接里的号码填好就触发了 intent。
        for (let attempt = 1; attempt <= 3; attempt += 1) {
            let pos2 = await tapByText(padId, 'Send SMS');
            if (!pos2) { await swipeUp(padId, 2); pos2 = await tapByText(padId, 'Send SMS'); }
            // 还是找不到：多半是页面没渲染完/被别的界面顶掉 —— 重新打开 URL 再来一次
            if (!pos2) {
                log('pickSms: 找不到 Send SMS，重新打开 URL 重试');
                await runScript(padId, 'am force-stop com.android.chrome', { waitMs: 15000 });
                await sleep(1500);
                await runScript(padId, `am start -a android.intent.action.VIEW -d '${url}'`, { waitMs: 20000 });
                await sleep(11000);
                await clearChromeOnboarding(padId);
                await swipeUp(padId, 3);
                pos2 = await tapByText(padId, 'Send SMS');
            }
            if (!pos2 && attempt === 1) throw new Error('pickSms: 找不到 Send SMS 按钮');
            if (!pos2) { await runScript(padId, 'monkey -p com.android.chrome -c android.intent.category.LAUNCHER 1', { waitMs: 15000 }); await sleep(2500); continue; }

            await sleep(3500);
            // 只在兼容弹窗真的存在时才按 BACK（无脑按会把 Messaging 退回桌面）
            const closed = await dismissCompatDialog(padId);
            log(`pickSms: 第${attempt}次点击，兼容弹窗` + (closed ? '已关闭' : '不存在'));
            await sleep(2500);

            for (let k = 0; k < 5; k += 1) {
                const texts = await dumpTexts(padId, `post${attempt}_${k}.xml`);
                const i = texts.findIndex(isNum);
                if (i >= 0) {
                    const number = '+' + normWordDigits(texts[i]).replace(/[^0-9]/g, '');
                    const body = (texts.slice(i + 1).find(isBody) || texts.find(isBody) || '').trim();
                    if (!body) throw new Error('pickSms: 有号码但没有正文');
                    if (preNum && number === '+' + preNum.replace(/[^0-9]/g, '')) {
                        log('pickSms: 号码与点击前相同（疑似旧草稿），继续等');
                    } else {
                        return { number, body, raw: texts.slice(0, 8) };
                    }
                }
                await sleep(2200);
            }
            log(`pickSms: 第${attempt}次没读到号码，重启 Messaging 后重试`);
            await runScript(padId, 'am force-stop com.android.messaging', { waitMs: 12000 });
            await sleep(1200);
            await runScript(padId, 'monkey -p com.android.chrome -c android.intent.category.LAUNCHER 1', { waitMs: 15000 });
            await sleep(2500);
        }
        throw new Error('pickSms: 连续 3 次读不到草稿里的号码');
    }

    async function setSystemProxy(padId, hostPort = '127.0.0.1:1080') {
        await runScript(padId, `settings put global http_proxy ${hostPort}`, { waitMs: 12000 });
    }

    return { call, listDevices, runScript, dumpTexts, tapByText, swipeUp, dismissCompatDialog, clearChromeOnboarding, pickSms, setSystemProxy };
}