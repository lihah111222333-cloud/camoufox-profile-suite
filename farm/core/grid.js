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
function normalizeGridDims(box, rows, cols) {
    if (
        !box
        || !Number.isFinite(box.width)
        || !Number.isFinite(box.height)
        || !(box.width > 0)
        || !(box.height > 0)
        || (box.x !== undefined && !Number.isFinite(box.x))
        || (box.y !== undefined && !Number.isFinite(box.y))
    ) {
        return null;
    }
    const r = Number(rows);
    const c = Number(cols);
    if (!Number.isFinite(r) || !Number.isFinite(c) || r < 1 || c < 1) return null;
    const safeRows = Math.floor(r);
    const safeCols = Math.floor(c);
    return {
        x: box.x ?? 0,
        y: box.y ?? 0,
        width: box.width,
        height: box.height,
        rows: safeRows,
        cols: safeCols,
    };
}

export function gridBoxes(box, { rows = 3, cols = 3, gap = 2 } = {}) {
    const dims = normalizeGridDims(box, rows, cols);
    if (!dims) return [];
    const safeGap = Number.isFinite(Number(gap)) && Number(gap) >= 0 ? Number(gap) : 0;
    const cw = dims.width / dims.cols;
    const ch = dims.height / dims.rows;
    const out = [];
    for (let r = 0; r < dims.rows; r += 1) {
        for (let c = 0; c < dims.cols; c += 1) {
            out.push({
                index: r * dims.cols + c,
                row: r,
                col: c,
                clip: {
                    x: Math.round(dims.x + c * cw + safeGap),
                    y: Math.round(dims.y + r * ch + safeGap),
                    width: Math.max(1, Math.round(cw - safeGap * 2)),
                    height: Math.max(1, Math.round(ch - safeGap * 2)),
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
    const dims = normalizeGridDims(box, rows, cols);
    if (!dims || !Array.isArray(indexes)) return [];
    const cw = dims.width / dims.cols;
    const ch = dims.height / dims.rows;
    return indexes
        .filter((i) => Number.isInteger(i) && i >= 0 && i < dims.rows * dims.cols)
        .map((i) => ({
            index: i,
            x: Math.round(dims.x + (i % dims.cols) * cw + cw / 2),
            y: Math.round(dims.y + Math.floor(i / dims.cols) * ch + ch / 2),
        }));
}

export default { gridBoxes, sliceGrid, cellCenters };
