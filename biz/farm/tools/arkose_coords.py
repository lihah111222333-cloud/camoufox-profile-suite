#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# arkose_coords.py —— Arkose「coordinatesmatch」题型几何求解器（确定性部分）
#
# 题目结构（实测，2026-12-07，DigitalOcean 注册的 Arkose 挑战）：
#   服务端下发一张 1200x400 的 JPEG：
#     上排 6 块 200x200 = 6 个候选画面，每块都是同一间放映厅的同一个机位，
#       场景里叠了三层标注：左侧 3 个行字母（自上而下 = 行 0/1/2）、
#       顶部 3 个列图标（自左向右 = 列 0/1/2）；
#       每块画面里有一个人坐在 3x3 座椅中的某一个座位上。
#     左下 200x200 = 题目：一个字母 + 一个图标，问的是「哪一块画面里的人
#       正好坐在【该字母那一行】×【该图标那一列】的座位上」。
#
# 本模块只做几何与定位，不猜字形身份：
#   1) 9 个座位：中性亮度掩膜 + 连通域，用「白度分数」剔除混进来的字母；
#   2) 每块的被占座位：与 6 块中位图的差分能量，取 3x3 里最大的一格；
#   3) 6 个字形（3 字母 + 3 图标）：白度分数 L-1.6*sat 掩膜 + 剔除座位邻域，
#      y 最小的 3 个 = 列图标，其余 3 个 = 行字母；
#   4) 目标字母 / 目标图标的包围盒。
#
# 字形身份（目标字母属于哪一行、目标图标属于哪一列）交上层用窄任务投票解决，
# 本文件另给一个像素相似度先验（跨渲染风格不可靠，只作交叉验证用）。
#
# 用法：
#   python3 arkose_coords.py IMAGE [--emit-pairs DIR]
# 输出：单行 JSON

import sys, json, os
from PIL import Image, ImageFilter, ImageDraw, ImageFont
import numpy as np

_F = '/System/Library/Fonts/Supplemental/Arial Bold.ttf'

def _font(sz):
    try:
        return ImageFont.truetype(_F, sz)
    except Exception:
        return ImageFont.load_default()

def components(mask, minpx=40, want_mask=False):
    h, w = mask.shape
    lab = np.zeros((h, w), np.int32); cur = 0; out = []
    for y in range(h):
        row = mask[y]
        for x in range(w):
            if not row[x] or lab[y, x]:
                continue
            cur += 1; st = [(y, x)]; pts = []
            while st:
                cy, cx = st.pop()
                if cy < 0 or cx < 0 or cy >= h or cx >= w or lab[cy, cx] or not mask[cy, cx]:
                    continue
                lab[cy, cx] = cur; pts.append((cy, cx))
                st.extend([(cy + 1, cx), (cy - 1, cx), (cy, cx + 1), (cy, cx - 1)])
            if len(pts) >= minpx:
                ys = [p[0] for p in pts]; xs = [p[1] for p in pts]
                out.append({'n': len(pts), 'cx': float(np.mean(xs)), 'cy': float(np.mean(ys)),
                            'box': (min(xs), min(ys), max(xs), max(ys)), 'label': cur})
    out.sort(key=lambda d: -d['n'])
    return (out, lab) if want_mask else out

def score_map(im):
    """白度分数：字形是中性白，座椅是偏蓝的淡紫，背景暗。
    L - 1.6*sat 能把三者拉开（座椅 ~165-185，字形 ~215-235）。"""
    a = np.asarray(im.convert('RGB'), dtype=np.float32)
    L = a.mean(axis=2)
    sat = a.max(axis=2) - a.min(axis=2)
    return L - 1.6 * sat, L, sat

def _otsu(v):
    hist, _ = np.histogram(v, bins=256, range=(0, 255))
    hist = hist.astype(float)
    tot = hist.sum()
    if tot == 0:
        return 128
    om = np.cumsum(hist)
    mu = np.cumsum(hist * np.arange(256))
    muT = mu[-1]
    den = om * (tot - om)
    den[den == 0] = 1e-9
    return int(np.argmax((muT * om - tot * mu) ** 2 / den))

def _chair_mask(med_img, erode):
    """座椅掩膜：按场景自适应 Otsu 亮度阈值，再按侵蚀半径把粘连的椅子分开。
    不同机位下椅子会互相贴住（live7 那类斜视角整排连成一片），
    单一固定阈值切不开，所以侵蚀半径由外层按自洽性自动选。"""
    sc, L, sat = score_map(med_img)
    t = _otsu(L)
    m = L > t
    if erode > 0:
        mi = Image.fromarray((m * 255).astype(np.uint8))
        mi = mi.filter(ImageFilter.MinFilter(2 * erode + 1)).filter(ImageFilter.MaxFilter(2 * erode + 1))
        m = np.asarray(mi, dtype=np.float32) > 127
    return m, sc

def _grid_from_seats(seats):
    """y 排序切 3 段成行、行内按 x 排序成列。返回 (grid, 校验信息)。"""
    seats = sorted(seats, key=lambda d: d['cy'])
    rows = [sorted(seats[ri * 3:ri * 3 + 3], key=lambda d: d['cx']) for ri in range(3)]
    spread = [max(c['cy'] for c in r) - min(c['cy'] for c in r) for r in rows]
    mind = min(((a['cx'] - b['cx']) ** 2 + (a['cy'] - b['cy']) ** 2) ** 0.5
               for i, a in enumerate(seats) for b in seats[i + 1:])
    grid = {}
    for ri in range(3):
        for ci in range(3):
            grid[(ri, ci)] = (rows[ri][ci]['cx'], rows[ri][ci]['cy'])
    ok = max(spread) <= 26 and mind >= 11
    return grid, {'row_y_spread': [round(v, 1) for v in spread], 'min_pair_dist': round(mind, 1)}, ok

def seat_grid(med_img):
    """返回 (grid, seats, dropped, ok, score, meta)
    自适应：侵蚀半径 0..3 依次尝试，取第一个「9 个座位 + 每行 y 扁平 + 两两不重合」的方案。"""
    best = None
    for erode in (0, 1, 2, 3):
        m, sc = _chair_mask(med_img, erode)
        m[:40, :] = False
        cand, lab = components(m, 80, want_mask=True)
        seats, dropped = [], []
        for c in cand:
            own = (lab == c['label'])
            frac = float((sc[own] > 185).mean()) if own.sum() else 0.0
            c['white_frac'] = round(frac, 3)
            (dropped if frac > 0.45 else seats).append(c)
        seats = sorted(seats, key=lambda d: d['n'])[:9]
        if len(seats) != 9:
            best = best or (None, seats, dropped, False, sc, {'erode': erode, 'why': f'only {len(seats)} seats'})
            continue
        grid, check, ok = _grid_from_seats(seats)
        info = {'erode': erode, **check}
        if ok:
            info['why'] = 'adaptive-ok'
            return grid, sorted(seats, key=lambda d: d['cy']), dropped, True, sc, info
        best = (grid, seats, dropped, False, sc, {**info, 'why': 'layout-inconsistent'})
    if best and best[0] is not None:
        return best
    return (best[0] if best else None), (best[1] if best else []), (best[2] if best else []), False, (best[4] if best else None), (best[5] if best else {})

def find_glyphs(med_img, seats, sc=None):
    """3 个列图标（y 最小的 3 个，按 x 排序）+ 3 个行字母（其余，按 y 排序）"""
    sc = score_map(med_img)[0] if sc is None else sc
    gm = sc > 195
    gm = np.asarray(Image.fromarray((gm * 255).astype(np.uint8)).filter(ImageFilter.MaxFilter(3)),
                    dtype=np.float32) > 127
    gcs = []
    for c in components(gm, 60):
        d = min(((c['cx'] - s['cx']) ** 2 + (c['cy'] - s['cy']) ** 2) ** 0.5 for s in seats)
        c['dseat'] = round(d, 1)
        if d >= 22:
            gcs.append(c)
    icons = letters = None
    if len(gcs) >= 6:
        gcs = sorted(gcs, key=lambda c: -c['n'])[:6]
        bycy = sorted(gcs, key=lambda c: c['cy'])
        icons = sorted(bycy[:3], key=lambda c: c['cx'])
        letters = sorted(bycy[3:], key=lambda c: c['cy'])
    return icons, letters, gcs

def occupied_seats(tiles, med, grid, R=26):
    out = []
    for i, t in enumerate(tiles):
        d = np.abs(t - med).sum(axis=2)
        e = []
        for ri in range(3):
            for ci in range(3):
                cx, cy = grid[(ri, ci)]
                x0, x1 = int(max(0, cx - R)), int(min(199, cx + R))
                y0, y1 = int(max(0, cy - R)), int(min(199, cy + R))
                e.append(float(d[y0:y1 + 1, x0:x1 + 1].mean()))
        order = sorted(range(9), key=lambda q: -e[q])
        k = order[0]
        out.append({'tile': i, 'seat': [k // 3, k % 3],
                    'energy': round(e[k], 1), 'second': round(e[order[1]], 1),
                    'margin': round(e[order[0]] / max(1e-6, e[order[1]]), 2),
                    'all': [round(v) for v in e]})
    return out

def find_target(img, thr=215, minpx=20):
    t = img.crop((0, 200, 200, 400))
    sc, _, _ = score_map(t)
    cs = components(sc > thr, minpx)
    left = [c for c in cs if c['cx'] < 70]
    right = [c for c in cs if c['cx'] >= 70]
    lb = max(left, key=lambda c: c['n'])['box'] if left else None
    ib = None
    if right:
        ib = (min(c['box'][0] for c in right), min(c['box'][1] for c in right),
              max(c['box'][2] for c in right), max(c['box'][3] for c in right))
    return t, lb, ib, sc

def _fill_holes(m):
    h, w = m.shape
    seen = np.zeros((h, w), bool); st = [(0, 0)]
    while st:
        y, x = st.pop()
        if y < 0 or x < 0 or y >= h or x >= w or seen[y, x] or m[y, x]:
            continue
        seen[y, x] = True
        st.extend([(y + 1, x), (y - 1, x), (y, x + 1), (y, x - 1)])
    return m | (~seen & ~m)

def _sil(sc, box, thr):
    x0, y0, x1, y1 = box
    m = sc[y0:y1 + 1, x0:x1 + 1] > thr
    return _fill_holes(m) if m.sum() >= 8 else None

def _norm(m, H=48, pad=4):
    ys, xs = np.where(m)
    m = m[ys.min():ys.max() + 1, xs.min():xs.max() + 1]
    h, w = m.shape
    nw = max(1, int(round(w * H / h)))
    a = np.asarray(Image.fromarray((m * 255).astype(np.uint8)).resize((nw, H), Image.BILINEAR),
                   dtype=np.float32) > 127
    cv = np.zeros((H + 2 * pad, nw + 2 * pad), bool)
    cv[pad:pad + H, pad:pad + nw] = a
    return cv

def _iou_shift(a, b, shift=4):
    best = 0.0
    Ha, Wa = a.shape; Hb, Wb = b.shape
    H = max(Ha, Hb) + 2 * shift; W = max(Wa, Wb) + 2 * shift
    A = np.zeros((H, W), bool); B0 = np.zeros((H, W), bool)
    A[shift:shift + Ha, shift:shift + Wa] = a
    B0[shift:shift + Hb, shift:shift + Wb] = b
    for dy in range(-shift, shift + 1):
        for dx in range(-shift, shift + 1):
            B = np.roll(np.roll(B0, dy, axis=0), dx, axis=1)
            u = (A | B).sum()
            if u:
                v = float((A & B).sum() / u)
                if v > best:
                    best = v
    return best

def pair_sheet(med_img, tgt_img, scene_boxes, tgt_box, labels, tgt_label, out, title, H=150):
    f, fh = _font(20), _font(16)
    items = [(lab, b, med_img) for lab, b in zip(labels, scene_boxes)] + [(tgt_label, tgt_box, tgt_img)]
    crops = []
    for lab, b, im in items:
        x0, y0, x1, y1 = b; pad = 5
        x0 = max(0, x0 - pad); y0 = max(0, y0 - pad)
        x1 = min(im.width - 1, x1 + pad); y1 = min(im.height - 1, y1 + pad)
        c = im.crop((x0, y0, x1 + 1, y1 + 1))
        s = max(1, int(round(H / max(1, c.height))))
        crops.append((lab, c.resize((c.width * s, c.height * s), Image.LANCZOS)))
    gap, padx = 22, 16
    W = sum(p.width for _, p in crops) + gap * (len(crops) - 1) + 2 * padx
    cv = Image.new('RGB', (W, H + 52), (245, 245, 245)); d = ImageDraw.Draw(cv)
    d.text((6, 4), title, font=fh, fill=(0, 0, 0))
    x = padx
    for lab, p in crops:
        cv.paste(p, (x, 24))
        d.text((x + 2, 24 + H + 4), lab, font=f, fill=(180, 0, 0))
        x += p.width + gap
    cv.save(out)

def analyze(src, emit_pairs=None):
    img = Image.open(src).convert('RGB')
    if img.size != (1200, 400):
        img = img.resize((1200, 400), Image.LANCZOS)
    tiles = [np.asarray(img.crop((i * 200, 0, (i + 1) * 200, 200)), dtype=np.float32) for i in range(6)]
    med = np.median(np.stack(tiles), axis=0)
    med_img = Image.fromarray(med.astype(np.uint8))

    grid, seats, dropped, seats_ok, sc, seat_meta = seat_grid(med_img)
    icons, letters, gcs = find_glyphs(med_img, seats, sc)
    occ = occupied_seats(tiles, med, grid)
    tgt, lb, ib, tsc = find_target(img)

    letter_prior = {}
    icon_prior = {}
    if lb and letters and len(letters) == 3:
        T = _sil(tsc, lb, 215)
        if T is not None:
            for i, c in enumerate(letters):
                S = _sil(sc, c['box'], 180)
                if S is not None:
                    letter_prior[str(i)] = round(_iou_shift(_norm(T), _norm(S)), 3)
    if ib and icons and len(icons) == 3:
        T = _sil(tsc, ib, 215)
        if T is not None:
            for i, c in enumerate(icons):
                S = _sil(sc, c['box'], 180)
                if S is not None:
                    icon_prior[str(i)] = round(_iou_shift(_norm(T), _norm(S)), 3)

    pairs = {}
    if emit_pairs and letters and icons and lb and ib:
        os.makedirs(emit_pairs, exist_ok=True)
        base = os.path.splitext(os.path.basename(src))[0]
        pl = os.path.join(emit_pairs, f'{base}_L.png')
        pi = os.path.join(emit_pairs, f'{base}_I.png')
        pair_sheet(med_img, tgt, [c['box'] for c in letters], lb, ['L0', 'L1', 'L2'], 'TGT-L', pl,
                   'ROW LETTERS: which scene letter equals the target letter?')
        pair_sheet(med_img, tgt, [c['box'] for c in icons], ib, ['I0', 'I1', 'I2'], 'TGT-I', pi,
                   'COL ICONS: which scene icon equals the target icon?')
        pairs = {'letters': pl, 'icons': pi}

    # 自洽性：6 块必须落在 6 个不同座位上
    seats_used = [tuple(o['seat']) for o in occ]
    distinct = len(set(seats_used)) == 6

    return {
        'src': os.path.basename(src),
        'seats_ok': seats_ok, 'n_seats': len(seats), 'seat_meta': seat_meta,
        'dropped': [[round(c['cx']), round(c['cy']), c.get('white_frac')] for c in dropped],
        'grid': [[[round(grid[(r, c)][0]), round(grid[(r, c)][1])] for c in range(3)] for r in range(3)],
        'n_glyphs': len(gcs),
        'letters': [{'xy': [round(c['cx']), round(c['cy'])], 'box': list(c['box'])} for c in (letters or [])],
        'icons': [{'xy': [round(c['cx']), round(c['cy'])], 'box': list(c['box'])} for c in (icons or [])],
        'tgt_letter_box': list(lb) if lb else None,
        'tgt_icon_box': list(ib) if ib else None,
        'letter_prior': letter_prior,
        'icon_prior': icon_prior,
        'prior_row': int(max(letter_prior, key=letter_prior.get)) if letter_prior else None,
        'prior_col': int(max(icon_prior, key=icon_prior.get)) if icon_prior else None,
        'occupied': [{'tile': o['tile'], 'seat': o['seat'], 'margin': o['margin']} for o in occ],
        'distinct_seats': distinct,
        'pairs': pairs,
    }

def answer_tile(geom, row, col):
    if row is None or col is None:
        return None
    for o in geom['occupied']:
        if o['seat'] == [row, col]:
            return o['tile']
    return None

if __name__ == '__main__':
    args = sys.argv[1:]
    emit = None
    if '--emit-pairs' in args:
        i = args.index('--emit-pairs')
        emit = args[i + 1]
        del args[i:i + 2]
    src = args[0] if args else '/tmp/live6.jpg'
    print(json.dumps(analyze(src, emit), ensure_ascii=False))
