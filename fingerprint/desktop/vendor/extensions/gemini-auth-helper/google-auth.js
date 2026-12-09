// Runs only inside an extension-owned, top-level Google authorization window.
// Google security challenges are handed to the user without replacing the tab.
(() => {
  if (window.top !== window || location.origin !== 'https://accounts.google.com') return;
  const ext = globalThis.browser || globalThis.chrome;
  let running = false;
  let stopped = false;
  let misses = 0;

  const message = (value) => {
    try {
      return Promise.resolve(ext.runtime.sendMessage(value)).catch(() => null);
    } catch {
      return Promise.resolve(null);
    }
  };
  const visible = (e) => !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
  const shown = (selector) => [...document.querySelectorAll(selector)].filter(visible);
  const report = (stage) => message({ type: 'GEMINI_GOOGLE_PROGRESS', stage });
  const fill = (input, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  };

  async function step() {
    if (running || stopped) return;
    running = true;
    try {
      const state = await message({ type: 'GEMINI_GOOGLE_CONTEXT' });
      if (!state?.ok) {
        if (++misses >= 8) stopped = true;
        return;
      }
      if (!state.automatic) {
        stopped = true;
        return;
      }
      const text = document.body?.innerText || '';
      const path = location.pathname;
      if (/browser or app may not be secure|此浏览器或应用可能不安全|disallowed_useragent/i.test(text)) {
        await report(state.mode === 'normal_login' ? 'browser_rejected' : 'manual_required');
        stopped = true;
        return;
      }
      if (state.mode === 'normal_login') {
        if (
          /incorrect code|wrong code|验证码不正确|验证码有误|incorrect password|wrong password|密码错误|密码不正确|couldn.t sign you in|无法登录|登录失败/i.test(text) ||
          shown('iframe[src*="recaptcha"]').length
        ) {
          await report('manual_required');
          stopped = true;
          return;
        }
        const codeInput = shown('input[name="totpPin"]')[0];
        if (codeInput) {
          if (state.secondFactorSubmitted) return;
          const factor = state.hasSecondFactor ? await message({ type: 'GEMINI_GOOGLE_CONTEXT', challenge: 'totp' }) : null;
          if (factor?.automatic && /^\d{6}$/.test(factor.factor_code || '') && !codeInput.disabled && !codeInput.readOnly) {
            fill(codeInput, factor.factor_code);
            await report('secondFactorSubmitted');
            return;
          }
          await report('manual_required');
          stopped = true;
          return;
        }
        if (!state.emailSubmitted && path.includes('/identifier')) {
          const input = document.getElementById('identifierId');
          if (visible(input) && !input.disabled && !input.readOnly) {
            fill(input, state.email);
            await report('emailSubmitted');
          }
          return;
        }
        const input = shown('input[type="password"]')[0];
        if (input && !state.passwordSubmitted) {
          const emails = shown('[data-email]')
            .map((el) => (el.getAttribute('data-email') || '').toLowerCase())
            .filter(Boolean);
          if (
            emails.length &&
            new Set(emails).size === 1 &&
            emails[0] === state.email.toLowerCase() &&
            state.password &&
            !input.disabled &&
            !input.readOnly
          ) {
            fill(input, state.password);
            await report('passwordSubmitted');
            return;
          }
          await report('manual_required');
          stopped = true;
          return;
        }
        if (
          shown('input[name="idvPin"],input[autocomplete="one-time-code"]').length ||
          (path.includes('/challenge/') && !path.includes('/challenge/pwd'))
        ) {
          await report('manual_required');
          stopped = true;
        }
        return;
      }

      if (
        /incorrect code|wrong code|验证码不正确|验证码有误|incorrect password|wrong password|密码错误|密码不正确|browser or app may not be secure|disallowed_useragent|invalid_request|invalid_scope|couldn.t sign you in|Something went wrong|无法登录|登录失败/i.test(text) ||
        shown('iframe[src*="recaptcha"]').length
      ) {
        await report('manual_required');
        stopped = true;
        return;
      }
      const totp = shown('input[name="totpPin"]')[0];
      if (totp) {
        if (state.secondFactorSubmitted) return;
        if (state.hasSecondFactor) {
          const code = await message({ type: 'GEMINI_GOOGLE_CONTEXT', challenge: 'totp' });
          const next = document.getElementById('totpNext');
          if (code?.automatic && /^\d{6}$/.test(code.factor_code || '') && visible(next) && !totp.disabled && !totp.readOnly) {
            await report('secondFactorSubmitted');
            fill(totp, code.factor_code);
            next.click();
            return;
          }
        }
        await report('manual_required');
        stopped = true;
        return;
      }
      if (
        shown('input[name="idvPin"],input[autocomplete="one-time-code"]').length ||
        path.includes('/consent') ||
        (path.includes('/challenge/') && !path.includes('/challenge/pwd'))
      ) {
        await report('manual_required');
        stopped = true;
        return;
      }
      const target = state.email.toLowerCase();
      if (!state.selected) {
        const rows = shown('[data-identifier]').filter(
          (e) => (e.getAttribute('data-identifier') || '').toLowerCase() === target
        );
        if (rows.length === 1) {
          await report('selected');
          rows[0].click();
          return;
        }
      }
      if (!state.selected && /accountchooser/i.test(path)) {
        if (state.otherAccountSelected) return;
        let choices = shown('[data-add-session]');
        if (!choices.length) {
          choices = shown('[role="link"],[role="button"],button,a').filter((el) =>
            /^(?:Use another account|使用其他(?:账号|帐号|帳號|帳戶))$/i.test((el.innerText || '').trim())
          );
        }
        choices = choices.filter((el) => !choices.some((parent) => parent !== el && parent.contains(el)));
        if (choices.length === 1) {
          await report('otherAccountSelected');
          choices[0].click();
          return;
        }
        await report('manual_required');
        stopped = true;
        return;
      }
      if (!state.emailSubmitted && path.includes('/identifier')) {
        const input = document.getElementById('identifierId');
        const next = document.getElementById('identifierNext');
        if (visible(input) && visible(next) && !input.disabled && !input.readOnly) {
          await report('emailSubmitted');
          fill(input, state.email);
          next.click();
          return;
        }
      }
      const passwords = shown('input[type="password"]');
      if (passwords.length && !state.passwordSubmitted) {
        const emails = shown('[data-email]')
          .map((e) => (e.getAttribute('data-email') || '').toLowerCase())
          .filter(Boolean);
        if (emails.length && (new Set(emails).size !== 1 || emails[0] !== target)) {
          await report('manual_required');
          stopped = true;
          return;
        }
        const next = document.getElementById('passwordNext');
        if (
          emails.includes(target) &&
          state.password &&
          visible(next) &&
          !passwords[0].disabled &&
          !passwords[0].readOnly
        ) {
          await report('passwordSubmitted');
          fill(passwords[0], state.password);
          next.click();
          return;
        }
      }
    } finally {
      running = false;
    }
  }

  step();
  const tick = setInterval(() => {
    if (stopped) {
      clearInterval(tick);
      return;
    }
    step();
  }, 800);
  window.addEventListener('pagehide', () => clearInterval(tick), { once: true });
})();
