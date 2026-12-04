import assert from 'node:assert/strict';
import test from 'node:test';

import { buildCampaign, parseSmsUri } from '../../scripts/verify-full.mjs';

test('parseSmsUri decodes the Google sms: deep link exactly', () => {
    const uri = 'sms://+2348139880928/&body=Send%20this%20message%20without%20editing.%20(phRjCc4i7HON)';
    const parsed = parseSmsUri(uri);
    assert.equal(parsed.number, '+2348139880928');
    assert.equal(parsed.body, 'Send this message without editing. (phRjCc4i7HON)');
    assert.equal(parsed.body.length, 49, '长度必须与 Google 要求的正文一致');
});

test('parseSmsUri keeps every character of the token (no trimming, no case fold)', () => {
    const body = 'Send this message without editing. (Q2DN1S5i11nF)';
    const parsed = parseSmsUri(`sms://+32460252005/&body=${encodeURIComponent(body)}`);
    assert.equal(parsed.body, body);
    assert.ok(parsed.body.endsWith(')'), '右括号不能丢');
    assert.ok(parsed.body.includes(' (') || parsed.body.includes('. ('), '点号后的空格必须保留');
});

test('parseSmsUri rejects strings that are not sms deep links', () => {
    assert.equal(parseSmsUri('https://accounts.google.com/'), null);
    assert.equal(parseSmsUri('sms://12345'), null, '缺 body 视为无效');
    assert.equal(parseSmsUri(''), null);
});

test('buildCampaign always uses the SMS channel and distribute mode', () => {
    const payload = buildCampaign({ number: '+27639092020', body: 'Send this message without editing. (BTueoCuH1q8M)', cc: 'VN', attempt: 2 });
    assert.equal(payload.service_center, 'SMS', '必须走真短信通道，不能用 iMessage');
    assert.equal(payload.sender_mode, 'distribute');
    assert.deepEqual(payload.country_codes, ['VN']);
    assert.deepEqual(payload.text_variants, ['Send this message without editing. (BTueoCuH1q8M)']);
    assert.equal(payload.to_numbers_raw, '+27639092020');
    assert.match(payload.name, /verify-\+27639092020-2/);
});

test('buildCampaign can drop the country constraint for the final fallback attempt', () => {
    const payload = buildCampaign({ number: '+1', body: 'x', cc: null, attempt: 9 });
    assert.deepEqual(payload.country_codes, []);
    assert.equal(payload.default_country_code, '');
});
