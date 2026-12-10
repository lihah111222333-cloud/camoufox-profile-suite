import { createSession } from './core.mjs';
import { activeTab, isAccountTab, readSnapshot, openAccountPage, requestCookieAccess } from './browser.mjs';
import { ext } from './ext-api.mjs';

const $ = (id) => document.getElementById(id);
const version = ext.runtime.getManifest().version;
let snapshot = null;
let context = null;
let busy = false;
let queued = false;
let refreshTimer = null;
let connectedEmail = '';
let windowId;

$('version').textContent = 'v' + version;
const canConnect = () => !!snapshot && snapshot.cookies.length > 0;
function message(text, kind = '') {
  $('message').textContent = text;
  $('message').className = kind;
}
function setBusy(value) {
  busy = value;
  $('refresh').disabled = value;
  $('grant').disabled = value;
  $('connect').disabled = value || !canConnect();
}
function render() {
  if (!snapshot) return;
  $('email').textContent = snapshot.email;
  $('cookie-count').textContent = '账号已就绪';
  $('badge').className = 'badge ready';
  $('badge').textContent = '已读取';
  if (connectedEmail && connectedEmail.toLowerCase() !== snapshot.email.toLowerCase()) connectedEmail = '';
  message(
    connectedEmail ? '此账号已连接 Gemini，切换标签页不会清空账号。' : '账号读取成功，核对邮箱后点击“连接 Gemini”。',
    connectedEmail ? 'success' : ''
  );
}
async function refresh() {
  if (busy) {
    queued = true;
    return false;
  }
  setBusy(true);
  $('grant').hidden = true;
  if (!snapshot) {
    $('badge').textContent = '读取中';
    $('email').textContent = context?.email || '正在识别账号…';
    $('cookie-count').textContent = '正在读取';
  }
  message(snapshot ? '正在更新登录信息，已读取的账号会保留。' : '正在识别 Google 账号。');
  let success = false;
  try {
    const value = await readSnapshot({ windowId, context });
    snapshot = value;
    context = value.context;
    render();
    await ext.runtime.sendMessage({ type: 'GEMINI_ACCOUNT_REMEMBER', context }).catch(() => {});
    success = true;
  } catch (error) {
    if (error.code === 'cookie_permission_missing') $('grant').hidden = false;
    if (error.code === 'google_cookie_missing' || error.code === 'account_mismatch') {
      snapshot = null;
      connectedEmail = '';
    }
    if (snapshot) {
      render();
      message('暂时未能更新，已读取的 ' + snapshot.email + ' 仍保留。请点击重新读取重试。', 'error');
    } else {
      $('email').textContent = context?.email || '暂未识别到邮箱';
      $('badge').className = 'badge error';
      $('badge').textContent = '待确认';
      $('cookie-count').textContent = '等待读取';
      message(
        /[\u4e00-\u9fff]/.test(error.message || '')
          ? error.message
          : '读取暂未完成，请重试；无需重新下载安装。',
        'error'
      );
    }
  } finally {
    setBusy(false);
    if (queued) {
      queued = false;
      scheduleRefresh();
    }
  }
  return success;
}
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(async () => {
    const tab = await activeTab(windowId);
    if (isAccountTab(tab) || !snapshot) refresh();
  }, 350);
}

$('refresh').addEventListener('click', () => refresh());
$('grant').addEventListener('click', () =>
  requestCookieAccess()
    .then((granted) => (granted ? refresh() : message('尚未授予完整读取权限，请允许后重试。', 'error')))
    .catch(() => message('请确认已允许访问 Google 网站，然后重新读取。', 'error'))
);
$('account-page').addEventListener('click', () =>
  openAccountPage(context, windowId)
    .then(() => scheduleRefresh())
    .catch(() => message('页面未打开，请手动访问 myaccount.google.com。', 'error'))
);
$('connect').addEventListener('click', async () => {
  if (busy || !canConnect()) return;
  // A failed refresh retains the UI, but never submits an old snapshot anew.
  if (!(await refresh())) return;
  setBusy(true);
  message('正在连接网站，请稍候…');
  let timer;
  try {
    const result = await Promise.race([
      ext.runtime.sendMessage({
        type: 'GEMINI_CONNECT',
        session: createSession(snapshot.email, snapshot.cookies, version),
        context
      }),
      new Promise((_resolve, reject) => {
        timer = setTimeout(
          () => reject(Error('连接确认超时，账号读取已保留。请查看 Gemini 连接页的提示后重试。')),
          25000
        );
      })
    ]);
    if (!result?.ok || !result.connected) {
      throw Error(
        result?.error === 'shop_required'
          ? '请先打开商家提供的带前缀充值链接，再点击连接 Gemini。'
          : result?.error === 'local_not_ready'
            ? '请先在本地页填写邮箱并点击开始，等连接页显示本次邮箱后再连接。'
            : result?.error === 'page_busy'
              ? '原页面正在处理任务，请先返回查看进度。'
              : result?.error === 'page_rejected'
                ? '网站未接受本次账号，请查看连接页提示；已读取账号仍保留。'
                : '未收到连接确认，请回到连接页查看提示后重试；无需重新读取账号。'
      );
    }
    connectedEmail = result.email;
    render();
    message('已连接 Gemini 客户页面，请核对邮箱后继续。', 'success');
  } catch (error) {
    message(error.message || '连接未完成，已读取的账号会保留。', 'error');
  } finally {
    clearTimeout(timer);
    setBusy(false);
    if (queued) {
      queued = false;
      scheduleRefresh();
    }
  }
});

ext.tabs.onActivated.addListener(scheduleRefresh);
ext.tabs.onUpdated.addListener((_id, change, tab) => {
  if (change.status === 'complete' && tab?.active && isAccountTab(tab)) scheduleRefresh();
});
window.addEventListener('focus', scheduleRefresh);

(async () => {
  const tab = await activeTab();
  windowId = tab?.windowId;
  try {
    const saved = await ext.runtime.sendMessage({ type: 'GEMINI_ACCOUNT_READ', windowId });
    context = saved?.context || null;
    if (saved?.connected) connectedEmail = context?.email || '';
  } catch {}
  await refresh();
})();
