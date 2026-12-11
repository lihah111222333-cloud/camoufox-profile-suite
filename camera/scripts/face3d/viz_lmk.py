#!/usr/bin/env python3
# viz_lmk.py -- overlay 68x3 landmarks on the source image for eyeball check
import sys, os
import numpy as np, cv2
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from face3d_lib import Face3D, load_img

src = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser('~/facecam/source.jpg')
out = sys.argv[2] if len(sys.argv) > 2 else os.path.expanduser('~/facecam/logs/lmk_overlay.png')
img = load_img(src); f = Face3D(verbose=True); r = f.acquire(img)
p = r['pts68']
vis = img.copy()
# normalize z for colour coding
z = p[:, 2]; zn = (z - z.min()) / (np.ptp(z) + 1e-6)
for i in range(68):
    c = (int(255 * zn[i]), int(255 * (1 - zn[i])), 60)
    cv2.circle(vis, (int(p[i, 0]), int(p[i, 1])), 4, c, -1)
    if i % 5 == 0:
        cv2.putText(vis, str(i), (int(p[i, 0]) + 5, int(p[i, 1]) - 5),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 1, cv2.LINE_AA)
cv2.imwrite(out, vis)
print('mode', r['mode'], 'err', round(r['err_px'], 2), '->', out)
print('z min/max idx', int(np.argmin(z)), int(np.argmax(z)),
      'vals', round(float(z.min()), 1), round(float(z.max()), 1))
for name, idx in [('nose_tip30', 30), ('chin8', 8), ('leye_center', 39), ('reye_center', 42),
                  ('mouth_top51', 51), ('brow_center21', 21), ('face_left0', 0), ('face_right16', 16)]:
    print('%-14s' % name, np.round(p[idx], 1))
