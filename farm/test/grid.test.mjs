// 九宫格 + 视觉判定 自测（坐标计算 + 真实模型单格判定）
import { gridBoxes, cellCenters } from '../core/grid.js';
import { createVisionCaptcha } from '../core/adapters/vision-captcha.mjs';

const results = [];
const ck = (n, ok, d) => results.push({ n, ok: !!ok, d });

// ---- 坐标计算 ----
const box = { x: 100, y: 200, width: 300, height: 300 };
const boxes = gridBoxes(box);
ck('切出 9 格', boxes.length === 9, String(boxes.length));
ck('格子索引 0..8 连续', boxes.map((b) => b.index).join(',') === '0,1,2,3,4,5,6,7,8', '');
ck('第 0 格落在左上', boxes[0].clip.x >= box.x && boxes[0].clip.y >= box.y, JSON.stringify(boxes[0].clip));
ck('第 8 格落在右下', boxes[8].clip.x > boxes[4].clip.x && boxes[8].clip.y > boxes[4].clip.y, '');
ck('每格宽高一致', new Set(boxes.map((b) => b.clip.width)).size === 1, '');
ck('零尺寸容器返回空', gridBoxes({ x: 0, y: 0, width: 0, height: 0 }).length === 0, '');
ck('null 容器返回空', gridBoxes(null).length === 0, '');

const centers = cellCenters(box, [0, 8]);
ck('中心点数量正确', centers.length === 2, String(centers.length));
ck('第 0 格中心在左上象限', centers[0].x < box.x + box.width / 2 && centers[0].y < box.y + box.height / 2, JSON.stringify(centers[0]));
ck('第 8 格中心在右下象限', centers[1].x > box.x + box.width / 2 && centers[1].y > box.y + box.height / 2, JSON.stringify(centers[1]));

// ---- 真实模型单格判定（需要 key）----
const vKey = process.env.TP4_VISION_KEY;
const qKey = process.env.TP4_QWEN_KEY;
if (vKey && qKey) {
    const vc = createVisionCaptcha({ visionKey: vKey, qwenKey: qKey, log: () => {} });
    const fs = await import('node:fs');
    // 用一张已知有公交车的图当正样本、纯色当负样本
    const pos = '/Users/rich/.dsh/attachments/v1/objects/0f/0f09e3db02e337a5dad0714aa468a27fd736b8519447ffe89b3f888bed58749b';
    if (fs.existsSync(pos)) {
        const b64 = fs.readFileSync(pos).toString('base64');
        const r = await vc.classifyCell({ imageBase64: b64, target: 'a green cartoon creature' });
        ck('classifyCell 返回结构化结果', r.ok && typeof r.data?.contains === 'boolean', JSON.stringify(r.data).slice(0, 100));
    }
    // classifyGrid 的空输入
    const empty = await vc.classifyGrid({ cells: [], target: 'bus' });
    ck('classifyGrid 空输入安全返回', empty.ok === false && empty.picked.length === 0, JSON.stringify(empty));
} else {
    ck('模型 key 未提供，跳过联网判定（不算失败）', true, '');
}

let fail = 0;
for (const r of results) {
    if (!r.ok) fail += 1;
    console.log((r.ok ? 'PASS' : 'FAIL') + '  ' + r.n + (r.ok ? '' : '   got=' + r.d));
}
console.log('---');
console.log(fail === 0 ? 'ALL_PASS (' + results.length + ')' : 'FAILED ' + fail + '/' + results.length);
process.exit(fail === 0 ? 0 : 1);
