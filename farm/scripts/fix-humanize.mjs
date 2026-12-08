#!/usr/bin/env node
// fix-humanize.mjs —— 修复 camoufox humanize 在 camoufox 自家 evaluate 下的崩溃。
//
// 症状：humanize:true 时任何 locator.click()/fill() 都抛
//   TypeError: (intermediate value) is not iterable
//    at Actions.here (node_modules/@jwriter20/myuri/dist/actions.js:192:37)
//
// 根因：camoufox 的 _humanize_playwright.js 用 pageFunction(VIEWPORT) 之类的方式
//   把「源码字符串」塞进一个 `() => undefined` 的函数壳里（只改写 toString），
//   期望 Playwright 靠 toString() 序列化。但 camoufox 自己的 evaluate 实现**不用**
//   toString 序列化，它检查函数并直接调用 —— 于是 `() => undefined` 被执行，
//   返回 undefined，myuri 的 `const [w,h] = await host.viewport()` 解构失败。
//
// 修法：把三处 pageFunction 包装换成真箭头函数。
//   ① viewport  ② offset(FRAME_ORIGIN)  ③ clickToFocus(FILL_NEEDS_CLICK)
//
// 幂等：已打过补丁则跳过。重装依赖会丢补丁，需在本脚本后再跑一次。
import fs from 'node:fs';
import path from 'node:path';
const FILE = path.resolve('node_modules/camoufox/dist/_humanize_playwright.js');
if (!fs.existsSync(FILE)) { console.error('找不到 ' + FILE); process.exit(1); }
let s = fs.readFileSync(FILE, 'utf8');
if (s.includes('[farm patch]')) { console.log('已打过补丁，跳过'); process.exit(0); }
const bak = FILE + '.orig';
if (!fs.existsSync(bak)) fs.copyFileSync(FILE, bak);
let n = 0;
const rep = (from, to) => { if (s.includes(from)) { s = s.replace(from, to); n += 1; } };
rep(
  '        viewport: () => page.evaluate(pageFunction(VIEWPORT)),',
  ['        // [farm patch] camoufox 的 evaluate 只接受真函数，不走 toString 序列化。',
   '        // pageFunction(VIEWPORT) 是 `() => undefined` 外壳（仅 toString 被改写），',
   '        // 会被直接调用返回 undefined，导致 myuri actions.js:192 解构崩溃。',
   '        viewport: () => page.evaluate(() => [innerWidth, innerHeight]),'].join('\n'),
);
rep(
  '            const origin = await target.evaluate(pageFunction(FRAME_ORIGIN), undefined, { timeout: timeout() });',
  ['            // [farm patch] 同上：换成真箭头函数，e 由 locator.evaluate 注入',
   '            const origin = await target.evaluate((e) => { if (window === window.top) return null; const r = e.getBoundingClientRect(); return [r.x, r.y]; }, undefined, { timeout: timeout() });'].join('\n'),
);
rep(
  ['    if (!(await locator.evaluate(pageFunction(FILL_NEEDS_CLICK), undefined, {',
   '        timeout,',
   '    })))',
   '        return;'].join('\n'),
  ['    // [farm patch] 同上：把 FILL_NEEDS_CLICK 的源码串内联成真箭头函数',
   '    if (!(await locator.evaluate((e) => {',
   "        const field = e.matches('a, input, textarea, button, select') || e.isContentEditable",
   "            ? e : (e.closest('label')?.control || e);",
   "        const type = field.localName === 'input' ? field.type : null;",
   '        const typed = field.localName === \'textarea\' || field.isContentEditable ||',
   "            ['text', 'search', 'email', 'url', 'tel', 'password', 'number'].includes(type);",
   '        if (!typed || field.disabled || field.readOnly)',
   '            return false;',
   '        const active = field.getRootNode().activeElement;',
   '        return active !== field && !(field.isContentEditable && field.contains(active));',
   '    }, undefined, {',
   '        timeout,',
   '    })))',
   '        return;'].join('\n'),
);
if (n === 0) { console.error('三处锚点都没命中，camoufox 版本可能变了'); process.exit(2); }
fs.writeFileSync(FILE, s);
console.log('已应用 ' + n + ' 处补丁（备份在 ' + path.basename(bak) + '）');