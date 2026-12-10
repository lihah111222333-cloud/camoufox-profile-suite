#!/usr/bin/env python3
"""
render_3d.py -- single image -> geometrically consistent 3D head animation.

Pipeline
  1. 68x3 landmarks (insightface buffalo_l / 1k3d68.onnx, z in image pixels,
     smaller z == closer to camera: nose tip ~0, jaw/oval ~372)
  2. head silhouette sampled from the skin mask, depth extrapolated (dome prior)
  3. Delaunay triangulation (cv2.Subdiv2D over the canvas rect, corners inserted
     as support points, support triangles dropped)
  4. per-frame rigid 3D rotation about the head centre + perspective projection
  5. painter's algorithm: triangles sorted by mean depth, far drawn first, so the
     nose ridge overdraws the far cheek when the head yaws
  6. background layer = 9x6 mesh (corners + edge midpoints included) driven by a
     much smaller camera drift -> real parallax between face and backdrop
Outputs 1280x720 frame sequence + per-frame keypoint displacement stats.
"""
import argparse, json, math, os, sys
import numpy as np
import cv2

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from face3d_lib import Face3D, load_img, fit_face_parts

cv2.setNumThreads(8)


# ----------------------------------------------------------------- geometry
def rot_mat(yaw, pitch, roll):
    """yaw/pitch/roll in degrees. Camera looks along +z (z grows away from viewer).
       yaw>0 rotates the head so its near side moves toward +x (screen right)."""
    y, p, r = map(math.radians, (yaw, pitch, roll))
    Ry = np.array([[math.cos(y), 0, -math.sin(y)],
                   [0, 1, 0],
                   [math.sin(y), 0, math.cos(y)]], np.float64)
    Rx = np.array([[1, 0, 0],
                   [0, math.cos(p), -math.sin(p)],
                   [0, math.sin(p), math.cos(p)]], np.float64)
    Rz = np.array([[math.cos(r), -math.sin(r), 0],
                   [math.sin(r), math.cos(r), 0],
                   [0, 0, 1]], np.float64)
    return Ry @ Rx @ Rz


def project(P, centre, D):
    """P (N,3) world coords relative to camera; perspective with focal = D so that
       the plane z == centre[2] maps to identity. centre = (cx, cy, cz)."""
    cx, cy, cz = centre
    depth = D + (P[:, 2] - cz)
    depth = np.maximum(depth, 1.0)
    x = cx + D * (P[:, 0] - cx) / depth
    y = cy + D * (P[:, 1] - cy) / depth
    return np.stack([x, y], 1), depth


def smooth_z(pts, radius, iters=3, mix=0.5):
    """1k3d68 z is noisy point-to-point; with per-triangle affine warps that noise turns
       into local shear (eyes squash under yaw). Smooth it on the 2D kNN graph."""
    q = pts[:, :2]
    d = np.linalg.norm(q[:, None, :] - q[None, :, :], axis=2)
    W = (d < radius).astype(np.float64)
    np.fill_diagonal(W, 0.0)
    ssum = W.sum(1, keepdims=True)
    W = np.divide(W, np.maximum(ssum, 1e-9))
    z = pts[:, 2].astype(np.float64).copy()
    for _ in range(iters):
        z = (1 - mix) * z + mix * (W @ z)
    out = pts.copy()
    out[:, 2] = z
    return out


# ----------------------------------------------------------------- meshes
def idw_z(q2d, ref2d, refz, k=8, power=2.0):
    d = np.linalg.norm(q2d[:, None, :] - ref2d[None, :, :], axis=2)
    idx = np.argsort(d, axis=1)[:, :k]
    dd = np.take_along_axis(d, idx, 1) + 1e-6
    w = 1.0 / dd ** power
    return (w * refz[idx]).sum(1) / w.sum(1)


def dist_to_hull(pts, hull_pts):
    h = hull_pts.astype(np.float32)
    out = np.zeros(len(pts), np.float32)
    for i, p in enumerate(pts.astype(np.float32)):
        d = cv2.pointPolygonTest(h, (float(p[0]), float(p[1])), True)
        out[i] = max(0.0, -d)           # >0 only outside the hull
    return out


def skin_mask(img, dilate=6):
    B, G, R = img[:, :, 0].astype(int), img[:, :, 1].astype(int), img[:, :, 2].astype(int)
    m = ((R > 110) & (R > B + 25) & (G > 60)).astype(np.uint8) * 255
    m = cv2.morphologyEx(m, cv2.MORPH_CLOSE, np.ones((21, 21), np.uint8))
    if dilate:
        m = cv2.dilate(m, np.ones((dilate, dilate), np.uint8))
    cnts, _ = cv2.findContours(m, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_NONE)
    c = max(cnts, key=cv2.contourArea)
    out = np.zeros_like(m)
    cv2.drawContours(out, [c], -1, 255, -1)
    return out, c


def resample_contour(contour, n):
    p = contour.reshape(-1, 2).astype(np.float32)
    d = np.r_[0, np.cumsum(np.linalg.norm(np.diff(p, axis=0), axis=1))]
    s = np.linspace(0, d[-1], n, endpoint=False)
    return np.stack([np.interp(s, d, p[:, 0]), np.interp(s, d, p[:, 1])], 1)


def build_cap(L, mask, contour, n_cap=72):
    """depth for silhouette samples: IDW from landmarks + dome prior (far from the
       68-pt hull -> as far as the sides of the head)."""
    cap = resample_contour(contour, n_cap).astype(np.float32)
    z = idw_z(cap, L[:, :2], L[:, 2], k=8)
    hull = cv2.convexHull(L[:, :2].astype(np.float32)).reshape(-1, 2)
    head_w = float(hull[:, 0].max() - hull[:, 0].min())
    d = dist_to_hull(cap, hull)
    d0 = 0.12 * head_w
    w = 0.9 * (1.0 - np.exp(-d / d0))          # smooth, no hard knee
    z = z + (L[:, 2].max() - z) * w
    # circular smoothing along the silhouette: adjacent ring samples must not disagree
    # in depth, otherwise a single sample turns into a spike (beak) once yawed
    k = np.arange(-3 * 5, 3 * 5 + 1)
    ker = np.exp(-0.5 * (k / 5.0) ** 2)
    ker /= ker.sum()
    z = np.convolve(np.r_[z[-12:], z, z[:12]], ker, mode='same')[12:-12]
    return np.c_[cap, z]


def delaunay(points2d, rect, keep_ratio=0.0):
    sub = cv2.Subdiv2D((int(rect[0]), int(rect[1]), int(rect[2]), int(rect[3])))
    e = 0.5   # Subdiv2D rejects points on the rect boundary -> inset the support corners
    corners = np.array([[rect[0] + e, rect[1] + e], [rect[2] - e, rect[1] + e],
                        [rect[2] - e, rect[3] - e], [rect[0] + e, rect[3] - e]], np.float32)
    allp = np.vstack([points2d, corners]).astype(np.float32)
    for p in allp:
        sub.insert((float(p[0]), float(p[1])))
    key = {(round(float(p[0]), 2), round(float(p[1]), 2)): i for i, p in enumerate(allp)}
    n_real = len(points2d)
    tris = []
    for t in sub.getTriangleList():
        v = np.array([[t[0], t[1]], [t[2], t[3]], [t[4], t[5]]], np.float32)
        idx, ok = [], True
        for q in v:
            k = (round(float(q[0]), 2), round(float(q[1]), 2))
            i = key.get(k)
            if i is None:
                ok = False
                break
            idx.append(i)
        if not ok or max(idx) >= n_real:
            continue
        if cv2.contourArea(v.reshape(-1, 1, 2)) < 3.0:
            continue
        tris.append(idx)
    return np.array(tris, np.int32)


# ----------------------------------------------------------------- rendering
def warp_tri(src_img, s_tri, d_tri, grow=0.9):
    """warp the patch around s_tri into place. Destination triangle is grown by a
       fixed ~1px along each vertex normal so neighbouring triangles butt-join
       without seams (a *scale* grow would scallop the silhouette)."""
    sx, sy, sw, sh = cv2.boundingRect(s_tri.astype(np.float32))
    if sw <= 0 or sh <= 0:
        return None
    patch = src_img[sy:sy + sh, sx:sx + sw]
    cd = d_tri.mean(0)
    v = d_tri - cd
    n = np.linalg.norm(v, axis=1, keepdims=True) + 1e-6
    de = (d_tri + v / n * grow).astype(np.float32)
    M = cv2.getAffineTransform(s_tri.astype(np.float32) - np.float32([sx, sy]), de)
    x, y, w, h = cv2.boundingRect(de)
    if w <= 0 or h <= 0:
        return None
    M[0, 2] -= x
    M[1, 2] -= y
    warped = cv2.warpAffine(patch, M, (w, h), flags=cv2.INTER_LINEAR,
                            borderMode=cv2.BORDER_REPLICATE)
    m = np.zeros((h, w), np.uint8)
    cv2.fillConvexPoly(m, np.round(de - np.float32([x, y])).astype(np.int32), 255, cv2.LINE_8)
    return warped, (x, y), m


def paste(layer, alpha, patch, box, mask, x0, y0):
    x, y = box
    h, w = mask.shape
    X0, Y0 = x - x0, y - y0
    X1, Y1 = X0 + w, Y0 + h
    sx0, sy0 = max(0, -X0), max(0, -Y0)
    dx0, dy0 = max(0, X0), max(0, Y0)
    cw, ch = layer.shape[1], layer.shape[0]
    X1, Y1 = min(X1, cw), min(Y1, ch)
    if X1 <= dx0 or Y1 <= dy0:
        return None
    m = mask[sy0:sy0 + (Y1 - dy0), sx0:sx0 + (X1 - dx0)]
    layer[dy0:Y1, dx0:X1][m > 0] = patch[sy0:sy0 + (Y1 - dy0), sx0:sx0 + (X1 - dx0)][m > 0]
    alpha[dy0:Y1, dx0:X1][m > 0] = 255
    return (dy0, Y1, dx0, X1), m


def close_alpha(layer, alpha, k=9, inpaint_r=4):
    """triangles are painted independently; close the sub-pixel seams between them
       and inpaint the remaining pinholes so the face plate is watertight."""
    a = cv2.morphologyEx(alpha, cv2.MORPH_CLOSE, np.ones((k, k), np.uint8))
    # fill enclosed holes: flood from the border on the complement
    inv = (a == 0).astype(np.uint8)
    ff = inv.copy()
    h, w = ff.shape
    m2 = np.zeros((h + 2, w + 2), np.uint8)
    cv2.floodFill(ff, m2, (0, 0), 0)
    holes = ((inv == 1) & (ff == 1)).astype(np.uint8) * 255
    if holes.any():
        layer = cv2.inpaint(layer, holes, inpaint_r, cv2.INPAINT_TELEA)
        a = np.where(holes > 0, 255, a).astype(np.uint8)
    return layer, a


def render_face(base, pts3d, tris, R, centre, D, cw, ch):
    """returns face layer (BGR), alpha (uint8), occlusion pixel count, projected xy, depth"""
    P = pts3d.copy()
    rel = P - np.array(centre)
    P_rot = rel @ R.T
    Pw = P_rot + np.array(centre)
    xy, depth = project(Pw, centre, D)
    src_xy = pts3d[:, :2].astype(np.float32)

    order = np.argsort(-depth[tris].mean(1))          # far (large depth) first
    layer = np.zeros((ch, cw, 3), np.uint8)
    alpha = np.zeros((ch, cw), np.uint8)
    zbuf = np.full((ch, cw), np.inf, np.float64)
    idbuf = np.full((ch, cw), -1, np.int32)
    occl = 0
    for ti in order:
        idx = tris[ti]
        d = float(depth[idx].mean())
        r = warp_tri(base, src_xy[idx], xy[idx].astype(np.float32))
        if r is None:
            continue
        patch, box, mask = r
        got = paste(layer, alpha, patch, box, mask, 0, 0)
        if got is None:
            continue
        (y0, y1, x0, x1), m = got
        sub = zbuf[y0:y1, x0:x1]
        sel = m > 0
        occl += int(np.count_nonzero(sel & np.isfinite(sub) & (sub > d)))
        sub[sel] = d
        idbuf[y0:y1, x0:x1][sel] = ti
    layer, alpha = close_alpha(layer, alpha)
    return layer, alpha, occl, xy, depth, idbuf


def bg_transform(pts2d, centre2d, angle_deg, scale, tx, ty):
    M = cv2.getRotationMatrix2D((float(centre2d[0]), float(centre2d[1])), angle_deg, scale)
    M[0, 2] += tx
    M[1, 2] += ty
    P = np.hstack([pts2d, np.ones((len(pts2d), 1))]).astype(np.float64)
    return (P @ M.T).astype(np.float32), M


def render_bg(bgimg, grid_pts, grid_idx, M, cw, ch):
    layer = np.zeros((ch, cw, 3), np.uint8)
    alpha = np.zeros((ch, cw), np.uint8)
    dst = cv2.transform(grid_pts.reshape(1, -1, 2).astype(np.float32), M.astype(np.float32))[0]
    for tri in grid_idx:
        r = warp_tri(bgimg, grid_pts[tri].astype(np.float32), dst[tri].astype(np.float32), 1.02)
        if r is None:
            continue
        patch, box, mask = r
        paste(layer, alpha, patch, box, mask, 0, 0)
    return layer, alpha


# ----------------------------------------------------------------- actions
ACTIONS = {
    #                frames  yaw   pitch  roll   profile
    'left':   dict(n=32, yaw=-17.0, pitch=1.5, roll=-2.5),
    'right':  dict(n=32, yaw=17.0, pitch=1.5, roll=2.5),
    'turn':   dict(n=36, yaw=26.0, pitch=2.0, roll=4.0),
    'up':     dict(n=28, yaw=3.0, pitch=-13.0, roll=0.0),
    'down':   dict(n=28, yaw=3.0, pitch=13.0, roll=0.0),
}


def profile(n):
    t = np.arange(n) / (n - 1.0)
    return 0.5 * (1.0 - np.cos(2.0 * np.pi * t))       # 0 -> 1 -> 0, smooth


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', default=os.path.expanduser('~/facecam/source.jpg'))
    ap.add_argument('--outroot', default=os.path.expanduser('~/facecam/gestures_3d'))
    ap.add_argument('--actions', default=','.join(ACTIONS))
    ap.add_argument('--cw', type=int, default=1280)
    ap.add_argument('--ch', type=int, default=720)
    ap.add_argument('--cam-dist', type=float, default=6.0, help='camera distance in head widths')
    ap.add_argument('--bg-k', type=float, default=0.05, help='background angular drift / head yaw')
    ap.add_argument('--scale-path', default=None)
    ap.add_argument('--json', default=None)
    ap.add_argument('--bg-checker', action='store_true',
                    help='paint a faint checkerboard on the backdrop plate only; the '
                         'rendered transform is identical, it just gives phase correlation '
                         'something to measure at the image corners')
    args = ap.parse_args()

    cw, ch = args.cw, args.ch
    img0 = load_img(args.source)
    f3 = Face3D(verbose=True)
    acq = f3.acquire(img0)
    L0 = acq['pts68'].astype(np.float32)
    print('[landmark] mode=%s err=%.2fpx bbox=%s' % (acq['mode'], acq['err_px'], np.round(acq['bbox'], 1)))
    print('[landmark] z: min=%.1f (idx%d) max=%.1f (idx%d)' %
          (L0[:, 2].min(), int(L0[:, 2].argmin()), L0[:, 2].max(), int(L0[:, 2].argmax())))

    # ---- canvas: aspect-fit source to height, centred, backdrop-coloured pad
    H, W = img0.shape[:2]
    s = ch / float(H)
    if W * s > cw:
        s = cw / float(W)
    nw, nh = int(round(W * s)), int(round(H * s))
    ox, oy = (cw - nw) // 2, (ch - nh) // 2
    border = np.concatenate([img0[:4].reshape(-1, 3), img0[-4:].reshape(-1, 3),
                             img0[:, :4].reshape(-1, 3), img0[:, -4:].reshape(-1, 3)])
    pad = np.median(border, 0).astype(np.uint8)
    base = np.full((ch, cw, 3), 0, np.uint8)
    base[:, :] = pad
    base[oy:oy + nh, ox:ox + nw] = cv2.resize(img0, (nw, nh), interpolation=cv2.INTER_AREA)

    # ---- landmarks to canvas coords (x,y scaled + offset, z scaled)
    L = L0.copy()
    L[:, 0] = L0[:, 0] * s + ox
    L[:, 1] = L0[:, 1] * s + oy
    L[:, 2] = L0[:, 2] * s

    hull = cv2.convexHull(L[:, :2].astype(np.float32)).reshape(-1, 2)
    head_w = float(hull[:, 0].max() - hull[:, 0].min())
    mask, contour = skin_mask(base)
    cap = build_cap(L, mask, contour, n_cap=72)
    pts3d = np.vstack([L, cap]).astype(np.float64)
    pts_s = smooth_z(pts3d, radius=0.14 * head_w, iters=6, mix=0.6)
    rr = np.linalg.norm(pts3d[:, :2] - pts3d[30, :2], axis=1)
    nose_keep = np.exp(-(rr / (0.16 * head_w)) ** 2)      # 1 at the nose tip
    pts3d = pts_s.copy()
    pts3d[:, 2] = pts_s[:, 2] + (np.vstack([L, cap])[:, 2] - pts_s[:, 2]) * (0.35 + 0.65 * nose_keep)
    n_lmk = len(L)
    tris = delaunay(pts3d[:, :2], (0, 0, cw, ch))
    print('[mesh] landmarks=%d cap=%d points=%d triangles=%d' %
          (n_lmk, len(cap), len(pts3d), len(tris)))

    # ---- background plate: head punched out so the moving face is never ghosted
    bg = base.copy()
    big = cv2.dilate(mask, np.ones((41, 41), np.uint8))
    bg[big > 0] = pad
    bg = cv2.GaussianBlur(bg, (5, 5), 0)
    if args.bg_checker:
        yy, xx = np.mgrid[0:ch, 0:cw]
        chk = (((xx // 24) + (yy // 24)) % 2).astype(np.uint8)
        tint = np.zeros_like(bg)
        tint[:, :] = (28, 28, 28)
        keep = (mask == 0)
        for c in range(3):
            bg[:, :, c] = np.where(keep & (chk == 1), np.clip(
                bg[:, :, c].astype(np.int16) + 80, 0, 255).astype(np.uint8), bg[:, :, c])

    nx, ny = 8, 6
    gx = np.linspace(0, cw, nx + 1)
    gy = np.linspace(0, ch, ny + 1)
    grid_pts = np.array([[x, y] for y in gy for x in gx], np.float32)
    grid_idx = []
    for j in range(ny):
        for i in range(nx):
            a = j * (nx + 1) + i
            grid_idx.append([a, a + 1, a + nx + 2])
            grid_idx.append([a, a + nx + 2, a + nx + 1])
    grid_idx = np.array(grid_idx, np.int32)

    # ---- head centre / camera
    cz = float(L[:, 2].min() + 0.42 * head_w)   # yaw/pitch axis inside the skull
    centre = (float(L[:, 0].mean()), float(L[:, 1].mean()), cz)
    D = args.cam_dist * head_w
    nose = 30
    corners = np.array([[0, 0], [cw, 0], [cw, ch], [0, ch]], np.float64)

    nose_group = set(range(27, 36))
    nose_tris = np.array([ti for ti, idx in enumerate(tris) if all(int(v) in nose_group for v in idx)],
                         np.int32)
    print('[mesh] nose triangles (27-35 only): %d' % len(nose_tris))

    report = dict(source=args.source, landmark=dict(mode=acq['mode'], err_px=float(acq['err_px'])),
                  canvas=[cw, ch], head_width_px=round(head_w, 1), camera_D=round(D, 1),
                  head_centre=[round(c, 2) for c in centre], n_points=int(len(pts3d)),
                  n_triangles=int(len(tris)), bg_drift_k=args.bg_k,
                  nose_triangles=int(len(nose_tris)), actions={})

    for name in args.actions.split(','):
        spec = ACTIONS[name]
        n = spec['n']
        amp = profile(n)
        outdir = os.path.join(args.outroot, name)
        os.makedirs(outdir, exist_ok=True)
        rows = []
        allproj, allcorner = [], []
        idbuf_rest = None
        p0_nose = None
        p0_corner = None
        for i in range(n):
            yaw = spec['yaw'] * amp[i]
            pitch = spec['pitch'] * amp[i]
            roll = spec['roll'] * amp[i]
            R = rot_mat(yaw, pitch, roll)
            layer, alpha, occl, xy, depth, idbuf = render_face(base, pts3d, tris, R, centre, D, cw, ch)

            # background: much smaller drift, opposite sign (camera barely moves)
            bng = -args.bg_k * (yaw if abs(spec['yaw']) > abs(spec['pitch']) else pitch)
            bscale = 1.0
            _, Mb = bg_transform(grid_pts, (cw / 2, ch / 2), bng, bscale, 0.0, 0.0)
            bg_layer, bg_a = render_bg(bg, grid_pts, grid_idx, Mb, cw, ch)

            a = cv2.GaussianBlur(alpha, (3, 3), 0).astype(np.float32)[:, :, None] / 255.0
            frame = (bg_layer.astype(np.float32) * (1 - a) + layer.astype(np.float32) * a)
            frame = np.clip(frame, 0, 255).astype(np.uint8)
            cv2.imwrite(os.path.join(outdir, 'frame_%04d.png' % i), frame)

            allproj.append(xy.astype(np.float32))
            allcorner.append(cv2.transform(corners.reshape(1, -1, 2).astype(np.float32),
                                           Mb.astype(np.float32))[0])
            nose_xy = xy[nose]
            eye_c = xy[list(range(36, 42))].mean(0)
            heads = cv2.transform(corners.reshape(1, -1, 2).astype(np.float32),
                                  Mb.astype(np.float32))[0]
            if i == 0:
                idbuf_rest = idbuf.copy()
                p0_nose, p0_eye = nose_xy.copy(), eye_c.copy()
                p0_corners = heads.copy()
                p0_face = xy.copy()
            d_nose = nose_xy - p0_nose
            d_eye = eye_c - p0_eye
            d_corners = heads - p0_corners
            cmax = float(np.abs(d_corners).max())
            nose_occl = int(np.count_nonzero(np.isin(idbuf, nose_tris) &
                                             (idbuf_rest >= 0) & (~np.isin(idbuf_rest, nose_tris))))
            repaint = int(np.count_nonzero((idbuf != idbuf_rest) & (idbuf >= 0) & (idbuf_rest >= 0)))
            rows.append(dict(i=i, yaw=round(yaw, 2), pitch=round(pitch, 2), roll=round(roll, 2),
                             nose_dx=round(float(d_nose[0]), 2), nose_dy=round(float(d_nose[1]), 2),
                             eye_dx=round(float(d_eye[0]), 2), eye_dy=round(float(d_eye[1]), 2),
                             corner_dx=[round(float(c[0]), 2) for c in d_corners],
                             corner_dy=[round(float(c[1]), 2) for c in d_corners],
                             ratio=round(float(np.hypot(*d_nose)) / max(cmax, 1e-6), 3),
                             occl_px=int(occl), nose_occl_px=nose_occl, repaint_px=repaint))
        np.savez_compressed(os.path.join(outdir, 'landmarks.npz'),
                            proj=np.stack(allproj), corners=np.stack(allcorner),
                            rest=pts3d[:, :2].astype(np.float32),
                            pts3d=pts3d.astype(np.float32), tris=tris,
                            centre=np.array(centre), D=D, canvas=np.array([cw, ch]),
                            nose=nose)
        kpeak = int(np.argmax([abs(r['nose_dx']) + abs(r['nose_dy']) for r in rows]))
        pk = rows[kpeak]
        report['actions'][name] = dict(frames=n, peak_frame=kpeak, peak=pk, rows=rows,
                                       outdir=outdir)
        print('\n=== %s : %d frames, peak frame %d ===' % (name, n, kpeak))
        print('  frame  yaw   pitch  nose_dx  nose_dy  eye_dx  corner_max|d|  ratio  nose_occl_px  repaint_px')
        for r in rows:
            if r['i'] % max(1, n // 8) == 0 or r['i'] == kpeak:
                print('  %5d %6.2f %6.2f %8.2f %8.2f %7.2f %13.2f %7.2f %13d %11d' %
                      (r['i'], r['yaw'], r['pitch'], r['nose_dx'], r['nose_dy'],
                       r['eye_dx'], max(abs(v) for v in r['corner_dx'] + r['corner_dy']),
                       r['ratio'], r['nose_occl_px'], r['repaint_px']))
        print('  peak: nose=(%.2f,%.2f) eye_dx=%.2f corners_dx=%s ratio=%.2f' %
              (pk['nose_dx'], pk['nose_dy'], pk['eye_dx'], pk['corner_dx'], pk['ratio']))

    if args.json:
        with open(args.json, 'w') as fh:
            json.dump(report, fh, indent=1)
        print('\n[json]', args.json)


if __name__ == '__main__':
    main()
