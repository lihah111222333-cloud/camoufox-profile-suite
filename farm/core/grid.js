// SPDX-License-Identifier: AGPL-3.0-or-later
//
// grid.js —— 九宫格切图（零图像依赖）
//
// 为什么单独一个模块：视觉解题里最容易出错的一步是「把什么喂给模型」。
// 把整张九宫格图丢进去问「哪几格含目标」，模型对网格坐标的臆测很不可靠；
// 正确做法是切成 9 张小图逐格二分类。
//
// 切图不用 sharp/canvas —— Playwright 的 page.screenshot({ clip }) 就是在浏览器里
// 按视口坐标裁，天然零依赖，也不需要把图读进内存再算。

/**
 * 计算 3×3 网格在页面坐标系里的 9 个裁剪区域。
 * @param {{x:number,y:number,width:number,height:number}} box 容器 boundingBox
 * @param {{rows?:number, cols?:number, gap?:number}} [opts] gap 是格子间距（像素，逐格两侧各让一点）
 * @returns {Array<{index:number,row:number,col:number,clip:{x,y,width,height}}>}
 */
export function gridBoxes(box, { rows = 3, cols = 3, gap = 2 } = {}) {
    if (!box || !(box.width > 0) || !(box.height > 0)) return [];
    const cw = box.width / cols;
    const ch = box.height / rows;
    const out = [];
    for (let r = 0; r < rows; r += 1) {
        for (let c = 0; c < cols; c += 1) {
            out.push({
                index: r * cols + c,
                row: r,
                col: c,
                clip: {
                    x: Math.round(box.x + c * cw + gap),
                    y: Math.round(box.y + r * ch + gap),
                    width: Math.max(1, Math.round(cw - gap * 2)),
                    height: Math.max(1, Math.round(ch - gap * 2)),
                },
            });
        }
    }
    return out;
}

/**
 * 逐格截图，返回 9 张 base64。
 * @param {import('playwright-core').Page} page
 * @param {{x:number,y:number,width:number,height:number}} box
 * @param {object} [opts]
 * @returns {Promise<Array<{index:number,base64:string,clip:object}>>}
 */
export async function sliceGrid(page, box, opts = {}) {
    const cells = [];
    for (const b of gridBoxes(box, opts)) {
        const buf = await page.screenshot({ clip: b.clip }).catch(() => null);
        if (buf) cells.push({ index: b.index, base64: buf.toString('base64'), clip: b.clip });
    }
    return cells;
}

/**
 * 把被选中的格索引换算成页面坐标（用于点击）。
 * @param {{x:number,y:number,width:number,height:number}} box
 * @param {number[]} indexes
 * @param {{rows?:number, cols?:number}} [opts]
 */
export function cellCenters(box, indexes, { rows = 3, cols = 3 } = {}) {
    if (!box || !(box.width > 0) || !(box.height > 0)) return [];
    const cw = box.width / cols;
    const ch = box.height / rows;
    return indexes.map((i) => ({
        index: i,
        x: Math.round(box.x + (i % cols) * cw + cw / 2),
        y: Math.round(box.y + Math.floor(i / cols) * ch + ch / 2),
    }));
}

export default { gridBoxes, sliceGrid, cellCenters };
