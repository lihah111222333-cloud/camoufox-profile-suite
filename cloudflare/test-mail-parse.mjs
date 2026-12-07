// 回归测试：验证 mcbql3-mail Worker 的 MIME 解析与验证码排序
//
// 用例来自 2026-12-07 真实收信事故：旧解析把 from 域名 800890 当成验证码，
// 真实验证码 123321（正文 base64 段）被漏掉。修复后必须两个断言都过。

import { extractMail, rankCodes, codesFromText, decodeRfc2047, htmlToText, extractLinks } from './mcbql3-mail-worker.js';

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
  'PGRpdj7kuJzmlrnotK3otK3kuK3lv4M8L2Rpdj48YSBocmVmPSJodHRwczovL3d3dy5maWdtYS5jb20vdmVyaWZ5P3Rva2VuPWFiYyZhbXA7eD0xIj5WZXJpZnk8L2E+',   // div + a[href=https://www.figma.com/verify?token=abc&amp;x=1]
  '------=_NextPart_6B161FA9_33666280_5419EE36--',
  '',
];
const raw = lines.join(CRLF);

const mail = extractMail(raw);
const codes = rankCodes(mail);
const links = extractLinks(mail);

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
check('从原文 href 提取链接并解码 &amp;', links.some((u) => u === 'https://www.figma.com/verify?token=abc&x=1'), JSON.stringify(links));
check('链接不混入去标签后的正文', !mail.htmlText.includes('figma.com'), JSON.stringify(mail.htmlText.slice(0, 80)));

// 上下文加权用例：码放标题时，标题里的码要压过正文里的无关 6 位数字
check('标题带关键词的码优先于正文无关数字',
  rankCodes({ plainText: 'order 123456 shipped', htmlText: '', subject: 'Your verification code is 451251' })[0] === '451251',
  JSON.stringify(rankCodes({ plainText: 'order 123456 shipped', htmlText: '', subject: 'Your verification code is 451251' })));
check('正文带关键词的码优先于标题数字',
  rankCodes({ plainText: 'Your code is 222222 thanks', htmlText: '', subject: 'Security alert 111111' })[0] === '222222',
  JSON.stringify(rankCodes({ plainText: 'Your code is 222222 thanks', htmlText: '', subject: 'Security alert 111111' })));
check('都无关键词时正文优先于标题',
  rankCodes({ plainText: 'blah 222222 blah', htmlText: '', subject: 'note 111111' })[0] === '222222',
  JSON.stringify(rankCodes({ plainText: 'blah 222222 blah', htmlText: '', subject: 'note 111111' })));

// 复核给的冲突样例：同一封里两个 6 位数字，靠同句距离与负向词分开
check('同句 code 在前的码压过紧邻 order 的码',
  rankCodes({ plainText: 'Your code is 123456. Order 654321 confirmed.', htmlText: '', subject: '' })[0] === '123456',
  JSON.stringify(rankCodes({ plainText: 'Your code is 123456. Order 654321 confirmed.', htmlText: '', subject: '' })));
check('紧邻 # 的工单号被负向词降权',
  rankCodes({ plainText: 'Ticket #778899. Verification code 123456.', htmlText: '', subject: '' })[0] === '123456',
  JSON.stringify(rankCodes({ plainText: 'Ticket #778899. Verification code 123456.', htmlText: '', subject: '' })));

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
