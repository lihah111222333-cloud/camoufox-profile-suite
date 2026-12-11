#!/usr/bin/env python3
"""
mesh_debug.py -- draw the actual triangulation that drives the warp.
  * rest.png   : 68 landmarks + silhouette cap + Delaunay edges over the source canvas
  * <act>.png  : peak-frame mesh, edges coloured by per-triangle mean vertex displacement (warm = largest),
                 nose triangles (27-35) highlighted, background mesh + parallax shift shown
"""
import argparse, json, os
import numpy as np
import cv2

ap = argparse.ArgumentParser()
ap.add_argument('--root', default=os.path.expanduser('~/facecam/gestures_3d'))
ap.add_argument('--canvas', default=None)
a = ap.parse_args()

meta = json.load(open(os.path.join(a.root, 'metrics.json')))
cw, ch = meta['canvas']
outdir = os.path.join(a.root, 'mesh')
os.makedirs(outdir, exist_ok=True)


def depth_color(d, dmin, dmax):
    t = 0.0 if dmax <= dmin else (d - dmin) / (dmax - dmin)
    # near (t=0) -> warm white, far (t=1) -> cool blue
    return (int(255 * (1 - t)), int(120 * (1 - t) + 40 * t), int(40 + 200 * t))


for act in ['left', 'right', 'turn', 'up', 'down']:
    z = np.load(os.path.join(a.root, act, 'landmarks.npz'))
    proj = z['proj']
    tris = z['tris']
    kpeak = meta['actions'][act]['peak_frame']
    P = proj[kpeak]
    rest = z['rest']

    if act == 'right':
        # rest panel
        img0 = cv2.imread(os.path.join(a.root, act, 'frame_0000.png'))
        vis = img0.copy()
        for t in tris:
            for i, j in ((0, 1), (1, 2), (2, 0)):
                cv2.line(vis, tuple(np.round(rest[t[i]]).astype(int)),
                         tuple(np.round(rest[t[j]]).astype(int)), (90, 220, 90), 1, cv2.LINE_AA)
        for i, p in enumerate(rest[:68]):
            cv2.circle(vis, tuple(np.round(p).astype(int)), 2,
                       (0, 0, 255) if i in (30,) else (60, 200, 255), -1)
        cv2.putText(vis, 'rest: %d pts, %d tris (Delaunay, cv2.Subdiv2D)' % (len(rest), len(tris)),
                    (14, ch - 16), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (200, 220, 255), 2, cv2.LINE_AA)
        cv2.imwrite(os.path.join(outdir, 'mesh_rest.png'), vis)

    # peak panel
    frame = cv2.imread(os.path.join(a.root, act, 'frame_%04d.png' % kpeak))
    d = np.linalg.norm(P - rest, axis=1)
    vis = frame.copy()
    for t in tris:
        dm = d[t].mean()
        c = depth_color(dm, 0, max(d.max(), 1e-6))
        nose = all(27 <= int(v) <= 35 for v in t)
        for i, j in ((0, 1), (1, 2), (2, 0)):
            cv2.line(vis, tuple(np.round(P[t[i]]).astype(int)),
                     tuple(np.round(P[t[j]]).astype(int)),
                     (0, 0, 255) if nose else c, 2 if nose else 1, cv2.LINE_AA)
    cv2.putText(vis, '%s frame %d: |nose disp|=%.1fpx  max|d|=%.1fpx  nose tris red'
                % (act, kpeak, np.linalg.norm(P[30] - rest[30]), d[:68].max()),
                (14, ch - 16), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (200, 220, 255), 2, cv2.LINE_AA)
    cv2.imwrite(os.path.join(outdir, 'mesh_%s.png' % act), vis)
    print('wrote', outdir, act)
print('done ->', outdir)
