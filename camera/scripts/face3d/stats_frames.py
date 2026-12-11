#!/usr/bin/env python3
"""
stats_frames.py -- per-frame keypoint displacement statistics for every rendered action.
Reads landmarks.npz written by render_3d.py (68x3 landmarks + cap + triangles) and prints
a per-frame table: nose tip, eye centre, mouth centre, and mean/p95/max displacement over
the 68 landmarks, plus the background-corner displacement for the same frame.
"""
import argparse, os, sys
import numpy as np

ap = argparse.ArgumentParser()
ap.add_argument('--root', default=os.path.expanduser('~/facecam/gestures_3d'))
ap.add_argument('--actions', default='left,right,turn,up,down')
a = ap.parse_args()

GROUPS = {'eyes': (36, 48), 'nose': (27, 36), 'mouth': (48, 68), 'jaw': (0, 17)}
for act in a.actions.split(','):
    f = os.path.join(a.root, act, 'landmarks.npz')
    if not os.path.exists(f):
        print('missing', f)
        continue
    z = np.load(f)
    proj = z['proj']                     # (n,140,2)
    corners = z['corners']               # (n,4,2)
    n = proj.shape[0]
    L0 = proj[0, :68]
    print('\n=== %s : %d frames (%d points, %d triangles) ===' %
          (act, n, proj.shape[1], z['tris'].shape[0]))
    print(' frm |  nose dx   nose dy |  eye dx  eye dy | mouth dx | mean|d|  p95|d|  max|d| (idx) | corner|d|max')
    print('-----+--------------------+----------------+----------+-----------------------+--------'
          + '-' * 23 + '+' + '-' * 14)
    for i in range(n):
        P = proj[i, :68]
        d = P - L0
        mag = np.linalg.norm(d, axis=1)
        nose = d[30]
        eye = P[36:48].mean(0) - L0[36:48].mean(0)
        mouth = P[48:68].mean(0) - L0[48:68].mean(0)
        cmax = float(np.abs(corners[i] - corners[0]).max())
        print(' %3d | %+8.2f %+9.2f | %+7.2f %+7.2f | %+8.2f | %7.2f %7.2f %7.2f (%2d) | %10.2f'
              % (i, nose[0], nose[1], eye[0], eye[1], mouth[0], mag.mean(),
                 np.percentile(mag, 95), mag.max(), int(mag.argmax()), cmax))
    # group summary at the peak frame
    mag = np.linalg.norm(proj[:, :68] - L0, axis=2)
    kp = int(np.argmax(np.linalg.norm(proj[:, 30] - L0[30], axis=1)))
    print(' peak frame %d  group mean|d|: ' % kp +
          '  '.join('%s=%.2f' % (k, mag[kp, s:e].mean()) for k, (s, e) in GROUPS.items()))
    print(' peak nose displacement vector = (%.2f, %.2f), |d| = %.2f px, corner = %.2f px, ratio = %.2f'
          % (proj[kp, 30, 0] - L0[30, 0], proj[kp, 30, 1] - L0[30, 1],
             np.linalg.norm(proj[kp, 30] - L0[30]),
             np.abs(corners[kp] - corners[0]).max(),
             np.linalg.norm(proj[kp, 30] - L0[30]) / max(np.abs(corners[kp] - corners[0]).max(), 1e-6)))
