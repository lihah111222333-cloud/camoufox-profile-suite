// 视觉挑战适配器自测：健康检查 + Arkose 方向匹配实测
import fs from 'node:fs';
import { createVisionCaptcha, extractJson } from '../core/adapters/vision-captcha.mjs';

const V_KEY = process.env.TP4_VISION_KEY || 'tp4v_9bbe0c950336c9319626b717acd6bc8bd4b5096863893642';
const Q_KEY = process.env.TP4_QWEN_KEY || 'tp4q_f68c4bd05a157d462bcd52838c67117173367287956e0659';

const vc = createVisionCaptcha({ visionKey: V_KEY, qwenKey: Q_KEY, log: (m) => console.log(m) });
const results = [];
const check = (n, ok, d) => results.push({ n, ok: !!ok, d });

// 1) 健康检查
const h = await vc.health();
check('vision 端点可用', h.vision && !h.vision.error, JSON.stringify(h.vision).slice(0, 100));
check('qwen 端点可用', h.qwen && h.qwen.status === 200, JSON.stringify(h.qwen));

// 2) JSON 抽取（模型常包 \`\`\`json 围栏）
check('能抽出围栏 JSON', extractJson('\u0060\u0060\u0060json\n{"a":1}\n\u0060\u0060\u0060')?.a === 1, '');
check('能抽出裸 JSON', extractJson('前缀 {"b":2} 后缀')?.b === 2, '');
check('非 JSON 返回 null', extractJson('没有 json') === null, '');

// 3) Arkose 方向匹配实测（用真实挑战截图）
const img = '/Users/rich/.dsh/attachments/v1/objects/0f/0f09e3db02e337a5dad0714aa468a27fd736b8519447ffe89b3f888bed58749b';
if (fs.existsSync(img)) {
  const b64 = fs.readFileSync(img).toString('base64');
  const r = await vc.matchDirection({ imageBase64: b64 });
  console.log('--- matchDirection ---');
  console.log(JSON.stringify(r.data, null, 1));
  check('方向匹配返回结构化 JSON', r.ok && r.data && r.data.challenge_type, JSON.stringify(r.data).slice(0, 120));
  check('给出了点击方向', ['left', 'right'].includes(r.data?.click_direction), String(r.data?.click_direction));
  check('给出了左右朝向', Boolean(r.data?.left_target && r.data?.right_current), '');
} else {
  check('挑战截图存在', false, img);
}

let fail = 0;
for (const r of results) { if (!r.ok) fail++; console.log((r.ok ? 'PASS' : 'FAIL') + '  ' + r.n + (r.ok ? '' : '   got=' + r.d)); }
console.log('---');
console.log(fail === 0 ? 'ALL_PASS (' + results.length + ')' : 'FAILED ' + fail + '/' + results.length);
process.exit(fail === 0 ? 0 : 1);
