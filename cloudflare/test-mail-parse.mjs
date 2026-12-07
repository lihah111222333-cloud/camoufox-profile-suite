// 回归测试：验证 mcbql3-mail Worker 的 MIME 解析与验证码排序
//
// 用例来自 2026-12-07 真实收信事故：旧解析把 from 域名 800890 当成验证码，
// 真实验证码 123321（正文 base64 段）被漏掉。修复后必须两个断言都过。

import { extractMail, rankCodes, codesFromText, decodeRfc2047, htmlToText } from './mcbql3-mail-worker.js';

const CRLF = '\r\n';
const lines = [
  'From: =?utf-8?B?5rGf6I2j56Wl?= <jiangrongxiang@800890.com>',
  'To: test@mcbql3.cc',
  'Subject: =?utf-8?B?5ZOI5ZOI?=',            // 哈哈
  'MIME-Version: 1.0',
  'Content-Type: multipart/mixed; boundary="----=_NextPart_6B161FA9_33666280_5419EE36"',
  '',
  'This is a multi-part message in MIME format.',
  '',
  '------=_NextPart_6B161FA9_33666280_5419EE36',
  'Content-Type: text/plain;',
  '\tcharset="utf-8"',
  'Content-Transfer-Encoding: base64',
  '',
  'MTIzMzIxDQogICAgICAgICAgICAgICAgICAgICAgICANCiAgICAgICAgICAgICAgICAgICAg',
  'ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIOS4',
  'nOaWueWboui0reS4reW/gyAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg',
  'ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg',
  'ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg',
  'ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIA0K',
  'ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg',
  'ICAgICAgICAgICAgICAgICAg6JKL6I2j57+UICAgICAgICAgICAgICAgICAgICAgICAgICAg',
  'ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICDlkI7nq6/lt6XnqIvluIg=',
  '------=_NextPart_6B161FA9_33666280_5419EE36',
  'Content-Type: text/html;',
  '\tcharset="utf-8"',
  'Content-Transfer-Encoding: base64',
  '',
  'PGRpdj7kuJzmlrnotK3otK3kuK3lv4M8L2Rpdj4=',   // <div>东方购购中心</div>
  '------=_NextPart_6B161FA9_33666280_5419EE36--',
  '',
];
const raw = lines.join(CRLF);

const mail = extractMail(raw);
const codes = rankCodes(mail);

const results = [];
function check(name, cond, detail) {
  results.push({ name, ok: !!cond, detail });
}

check('验证码取到正文真码 123321', codes[0] === '123321', JSON.stringify(codes));
check('不把 from 域名 800890 当验证码', !codes.includes('800890'), JSON.stringify(codes));
check('codes 只有真码一个', codes.length === 1, JSON.stringify(codes));
check('subject RFC2047 解码为 哈哈', mail.subject === '哈哈', JSON.stringify(mail.subject));
check('plain 段 base64 已解码', mail.plainText.includes('123321'), JSON.stringify(mail.plainText.slice(0, 40)));
check('html 段去标签后含中文', mail.htmlText.includes('东方购购中心'), JSON.stringify(mail.htmlText.slice(0, 60)));

// 边界用例
check('header 里的 6 位数字不参与提取', codesFromText('From: a@123456.com\nhello').length === 0, JSON.stringify(codesFromText('From: a@123456.com\nhello')));
check('正文里的 6 位数字能提取', codesFromText('your code is 654321 now').includes('654321'), '');
check('字母数字混排不误判', codesFromText('order A123456B and 998877').join(',') === '998877', JSON.stringify(codesFromText('order A123456B and 998877')));
check('RFC2047 B 编码', decodeRfc2047('=?utf-8?B?5ZOI5ZOI?=') === '哈哈', '');
check('html style 被剔除', !htmlToText('<style>.a{color:red}</style><div>hi</div>').includes('color'), '');

let fail = 0;
for (const r of results) {
  if (!r.ok) fail++;
  console.log((r.ok ? 'PASS' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   got=' + r.detail));
}
console.log('---');
console.log('codes =', JSON.stringify(codes));
console.log('subject =', JSON.stringify(mail.subject));
console.log(fail === 0 ? 'ALL_PASS (' + results.length + ')' : 'FAILED ' + fail + '/' + results.length);
process.exit(fail === 0 ? 0 : 1);
