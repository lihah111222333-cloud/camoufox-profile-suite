#!/usr/bin/env python3
"""
verify_parallax.py -- independent, pixel-level check of the 3D renderer output.

A. corner motion   : phase correlation on a checkerboard-tinted backdrop render
                     (identical transform, only the plate gets a texture)
B. eye motion      : dark-blob centroid of the near eye measured on the delivered
                     frames (no model math involved)
C. parallax ratio  : nose (landmark 30, projection) / corner displacement
D. left/right sign : peak-frame nose dx must flip sign between the two actions
"""
import argparse, json, os, sys
import numpy as np
import cv2

ap = argparse.ArgumentParser()
ap.add_argument('--root', default=os.path.expanduser('~/facecam/gestures_3d'))
ap.add_argument('--chkroot', default=os.path.expanduser('~/facecam/gestures_3d_chk'))
ap.add_argument('--patch', type=int, default=128)
a = ap.parse_args()

meta = json.load(open(os.path.join(a.root, 'metrics.json')))
print('canvas %s  head_width=%.1f px  camera_D=%.1f  bg_drift_k=%.2f' %
      (meta['canvas'], meta['head_width_px'], meta['camera_D'], meta['bg_drift_k']))

# ---------- self test: phaseCorrelate sign convention
canvas = np.full((240, 240), 20, np.uint8)
cv2.rectangle(canvas, (60, 60), (180, 180), 220, -1)
cv2.circle(canvas, (120, 120), 14, 30, -1)
shifted = np.float32(np.roll(canvas, 9, axis=1))
r, conf = cv2.phaseCorrelate(np.float32(canvas), shifted)
print('phaseCorrelate self-test: shift=(%.2f,%.2f) conf=%.3f  (expect x=+9)' % (r[0], r[1], conf))

rows = {}
for act in ['left', 'right', 'turn', 'up', 'down']:
    m = meta['actions'][act]
    n = m['frames']
    peak = m['peak_frame']
    d = os.path.join(a.root, act)
    chk = os.path.join(a.chkroot, act)

    # ---------- A: corner displacement from the checkerboard render
    corner_meas = None
    if os.path.isdir(chk):
        f0 = cv2.imread(os.path.join(chk, 'frame_0000.png'), cv2.IMREAD_GRAYSCALE)
        fp = cv2.imread(os.path.join(chk, 'frame_%04d.png' % peak), cv2.IMREAD_GRAYSCALE)
        P = a.patch
        corners = {'TL': (0, 0), 'TR': (f0.shape[1] - P, 0),
                   'BR': (f0.shape[1] - P, f0.shape[0] - P), 'BL': (0, f0.shape[0] - P)}
        corner_meas = {}
        for k, (x, y) in corners.items():
            p0 = np.float32(f0[y:y + P, x:x + P])
            pp = np.float32(fp[y:y + P, x:x + P])
            win = cv2.createHanningWindow((P, P), cv2.CV_32F)
            (dx, dy), c = cv2.phaseCorrelate(p0, pp, win)
            cx, cy = x + P / 2, y + P / 2
            corner_meas[k] = dict(dx=round(float(dx), 2), dy=round(float(dy), 2),
                                  conf=round(float(c), 4), px=(cx, cy))

    # ---------- B: near-eye blob centroid, delivered frames
    f0 = cv2.imread(os.path.join(d, 'frame_0000.png'))
    fp = cv2.imread(os.path.join(d, 'frame_%04d.png' % peak))
    g0 = cv2.cvtColor(f0, cv2.COLOR_BGR2GRAY)
    gp = cv2.cvtColor(fp, cv2.COLOR_BGR2GRAY)

    def eye_centroid(g, box):
        x0, y0, x1, y1 = box
        sub = g[y0:y1, x0:x1]
        m = (sub < 90).astype(np.uint8)
        n_, lab, st, cen = cv2.connectedComponentsWithStats(m, 8)
        best, bc = 0, None
        for i in range(1, n_):
            if st[i, cv2.CC_STAT_AREA] > best and st[i, cv2.CC_STAT_AREA] > 150:
                best, bc = st[i, cv2.CC_STAT_AREA], cen[i]
        if bc is None:
            return None
        return np.array([bc[0] + x0, bc[1] + y0]), best

    # locate eye blobs in the whole frame, match by nearest neighbour to rest pose
    def eye_blobs(g):
        m0 = (g < 90).astype(np.uint8)
        m0 = cv2.morphologyEx(m0, cv2.MORPH_OPEN, np.ones((5, 5), np.uint8))
        n_, lab, st, cen = cv2.connectedComponentsWithStats(m0, 8)
        bl = []
        for i in range(1, n_):
            ar = st[i, cv2.CC_STAT_AREA]
            w_, h_ = st[i, cv2.CC_STAT_WIDTH], st[i, cv2.CC_STAT_HEIGHT]
            ext = ar / float(max(w_ * h_, 1))
            asp = w_ / float(max(h_, 1))
            if ar > 300 and ext > 0.55 and 0.7 < asp < 1.45:   # solid round blobs = eyes
                bl.append(cen[i])
        bl.sort(key=lambda p: p[0])
        return bl

    b0 = eye_blobs(g0)
    bp = eye_blobs(gp)
    assert len(b0) >= 2 and len(bp) >= 2, 'eye blobs: rest=%d peak=%d' % (len(b0), len(bp))
    pair0 = b0[:2]
    used = set()
    meas = []
    for e in pair0:
        best, bj = 1e9, None
        for j, q in enumerate(bp):
            if j in used:
                continue
            dd = np.linalg.norm(np.array(e) - np.array(q))
            if dd < best:
                best, bj = dd, j
        used.add(bj)
        meas.append(np.array(bp[bj]) - np.array(e))
    near_i = 1 if act in ('right', 'turn') else 0
    eye_dx = round(float(meas[near_i][0]), 2)
    eye_dy = round(float(meas[near_i][1]), 2)
    far_dx = round(float(meas[1 - near_i][0]), 2)

    pk = m['peak']
    nose = pk['nose_dx'], pk['nose_dy']
    # model corner displacement magnitude (max over 4 corners)
    cmodel = max(max(abs(v) for v in pk['corner_dx']), max(abs(v) for v in pk['corner_dy']))
    cmeas = None
    if corner_meas:
        cmeas = max(max(abs(v['dx']), abs(v['dy'])) for v in corner_meas.values())
    ratio = abs(np.hypot(*nose)) / max(cmeas if cmeas else cmodel, 1e-6)
    rows[act] = dict(frames=n, peak=peak, yaw=pk['yaw'], pitch=pk['pitch'],
                     nose_dx=nose[0], nose_dy=nose[1], eye_dx_meas=eye_dx, eye_dy_meas=eye_dy,
                     corner_model=round(cmodel, 2), corner_meas=cmeas, ratio=round(ratio, 2),
                     far_eye_dx=far_dx, nose_occl_px=pk['nose_occl_px'],
                     corner_detail=corner_meas)
    print('\n[%s] frames=%d peak=%d (yaw %.1f pitch %.1f)' % (act, n, peak, pk['yaw'], pk['pitch']))
    print('  nose tip (lmk30) : dx=%+.2f dy=%+.2f' % nose)
    print('  near eye, pixels : dx=%s dy=%s   (far eye dx=%s)' % (eye_dx, eye_dy, far_dx))
    print('  corner model     : max|d|=%.2f px' % cmodel)
    if corner_meas:
        for k, v in corner_meas.items():
            print('  corner %s meas  : dx=%+.2f dy=%+.2f (conf %.3f)' % (k, v['dx'], v['dy'], v['conf']))
        print('  corner measured  : max|d|=%.2f px' % cmeas)
    print('  PARALLAX RATIO   : |nose|/|corner| = %.2f' % ratio)
    print('  nose overdraw    : %d px of the face that the nose ridge now covers' %
          pk['nose_occl_px'])

sl = rows['left']['nose_dx']
sr = rows['right']['nose_dx']
print('\n=== left/right sign ===')
print('left  peak nose_dx = %+.2f' % sl)
print('right peak nose_dx = %+.2f' % sr)
print('opposite sign: %s' % (sl * sr < 0))

out = os.path.join(a.root, 'verify.json')
json.dump(rows, open(out, 'w'), indent=1)
print('\n[ok] ->', out)
