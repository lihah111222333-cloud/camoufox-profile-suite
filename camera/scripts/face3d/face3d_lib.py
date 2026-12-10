#!/usr/bin/env python3
# face3d_lib.py -- single image -> 68x3 landmarks (insightface buffalo_l 1k3d68.onnx)
#
# Two acquisition paths:
#   A) detector path  : FaceAnalysis('buffalo_l') -> det_10g bbox -> landmark_3d_68
#   B) aligned path   : no detected face (flat/stylized art) -> geometric fit of the
#                       face oval / eyes / mouth from pixels -> bbox -> landmark_3d_68
#                       with a few similarity-refinement passes so the network's own
#                       68 points land on the drawn features.
# In both paths the 3D structure comes from 1k3d68.onnx (68 points, x/y/z in image px).
import os, json
import numpy as np
import cv2
from insightface.app import FaceAnalysis
from insightface.app.common import Face
from insightface.model_zoo.landmark import Landmark

MODEL_DIR = os.path.expanduser('~/.insightface/models/buffalo_l')
# 68-point index groups
L_EYE = list(range(36, 42))
R_EYE = list(range(42, 48))
MOUTH = list(range(48, 68))


def load_img(path, long_side=1920):
    img = cv2.imread(path, cv2.IMREAD_COLOR)
    if img is None:
        raise SystemExit('cannot read %s' % path)
    return img


# ---------------------------------------------------------------- path A
def _mkcrop_params(img, bbox):
    """exactly what insightface.model_zoo.landmark.Landmark.get() builds"""
    from insightface.utils import face_align
    w, h = bbox[2] - bbox[0], bbox[3] - bbox[1]
    center = ((bbox[2] + bbox[0]) / 2.0, (bbox[3] + bbox[1]) / 2.0)
    return w, h, center, face_align


def run_landmark68(img, bbox, lm):
    """run 1k3d68 on the crop defined by bbox; returns (68x3 in image px, pose)"""
    from insightface.utils import face_align
    bbox = np.asarray(bbox, dtype=np.float32)
    w, h = bbox[2] - bbox[0], bbox[3] - bbox[1]
    center = ((bbox[2] + bbox[0]) / 2.0, (bbox[3] + bbox[1]) / 2.0)
    scale = lm.input_size[0] / (max(w, h) * 1.5)
    aimg, M = face_align.transform(img, center, lm.input_size[0], scale, 0)
    inp = tuple(aimg.shape[0:2][::-1])
    blob = cv2.dnn.blobFromImage(aimg, 1.0 / lm.input_std, inp,
                                 (lm.input_mean, lm.input_mean, lm.input_mean), swapRB=True)
    pred = lm.session.run(lm.output_names, {lm.input_name: blob})[0][0]
    pred = pred.reshape((-1, 3)).astype(np.float32)
    if lm.lmk_num < pred.shape[0]:
        pred = pred[lm.lmk_num * -1:, :]
    pred[:, 0:2] += 1
    pred[:, 0:2] *= (lm.input_size[0] // 2)
    pred[:, 2] *= (lm.input_size[0] // 2)
    IM = cv2.invertAffineTransform(M)
    return face_align.trans_points(pred, IM).astype(np.float32)


# ---------------------------------------------------------------- path B
def fit_face_parts(img):
    """pixel fit for flat/stylized art: skin oval + 2 eye blobs + mouth arc.
       returns dict(bbox, l_eye, r_eye, mouth_corners, mouth_bottom, oval)"""
    h, w = img.shape[:2]
    B, G, R = img[:, :, 0].astype(int), img[:, :, 1].astype(int), img[:, :, 2].astype(int)
    # skin: warm and clearly brighter than the dark backdrop
    skin = ((R > 110) & (R > B + 25) & (G > 60)).astype(np.uint8) * 255
    skin = cv2.morphologyEx(skin, cv2.MORPH_CLOSE, np.ones((15, 15), np.uint8))
    cnts, _ = cv2.findContours(skin, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    if not cnts:
        raise SystemExit('no skin blob found')
    c = max(cnts, key=cv2.contourArea)
    x, y, bw, bh = cv2.boundingRect(c)
    oval = cv2.fitEllipse(c)  # ((cx,cy),(MA,ma),angle)
    # dark features inside the oval
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    m = np.zeros((h, w), np.uint8)
    cv2.ellipse(m, oval, 255, -1)
    dark = ((gray < 95) & (m > 0)).astype(np.uint8) * 255
    dark = cv2.morphologyEx(dark, cv2.MORPH_OPEN, np.ones((5, 5), np.uint8))
    n, lab, stats, cents = cv2.connectedComponentsWithStats(dark, 8)
    blobs = []
    for i in range(1, n):
        a = stats[i, cv2.CC_STAT_AREA]
        if a < 40:
            continue
        blobs.append(dict(area=int(a), cx=float(cents[i][0]), cy=float(cents[i][1]),
                          x=int(stats[i, cv2.CC_STAT_LEFT]), y=int(stats[i, cv2.CC_STAT_TOP]),
                          w=int(stats[i, cv2.CC_STAT_WIDTH]), h=int(stats[i, cv2.CC_STAT_HEIGHT])))
    if len(blobs) < 3:
        raise SystemExit('expected 3 dark features (2 eyes + mouth), got %d' % len(blobs))
    blobs.sort(key=lambda b: b['area'], reverse=True)
    # eyes: the two round-ish blobs highest in the image, roughly same y
    roundish = [b for b in blobs if 0.6 < b['w'] / max(b['h'], 1) < 1.7]
    eyes = sorted(roundish[:2], key=lambda b: b['cx'])
    if len(eyes) < 2:
        raise SystemExit('could not isolate two eye blobs')
    # mouth: widest remaining blob below the eyes
    rest = [b for b in blobs if b not in eyes and b['cy'] > max(e['cy'] for e in eyes)]
    rest.sort(key=lambda b: b['w'], reverse=True)
    mouth = rest[0] if rest else None
    if mouth is None:
        raise SystemExit('could not isolate mouth blob')
    l_eye = np.array([eyes[0]['cx'], eyes[0]['cy']], np.float32)
    r_eye = np.array([eyes[1]['cx'], eyes[1]['cy']], np.float32)
    mm = (lab == 0)  # placeholder
    # mouth corners + bottom from the mouth blob pixels
    ys, xs = np.nonzero(dark)
    inmouth = (xs >= mouth['x']) & (xs < mouth['x'] + mouth['w']) & \
              (ys >= mouth['y']) & (ys < mouth['y'] + mouth['h'])
    mx, my = xs[inmouth], ys[inmouth]
    left = np.array([mx.min(), my[mx == mx.min()].mean()], np.float32)
    right = np.array([mx.max(), my[mx == mx.max()].mean()], np.float32)
    bottom = np.array([mx[my == my.max()].mean(), my.max()], np.float32)
    return dict(bbox=np.array([x, y, x + bw, y + bh], np.float32), oval=oval,
                l_eye=l_eye, r_eye=r_eye, mouth_left=left, mouth_right=right,
                mouth_bottom=bottom, blobs=blobs)


def _sim_from_pairs(src, dst):
    """similarity transform (scale, rotation, translation) src->dst, dst given as Nx2"""
    m, _ = cv2.estimateAffinePartial2D(np.asarray(src, np.float32), np.asarray(dst, np.float32),
                                       method=cv2.LMEDS)
    return m


def align_bbox_iterative(img, lm, parts, iters=4, allow_rot=True, verbose=False):
    """start from the pixel-fit bbox, run 1k3d68, then use the network's own eye/mouth
       landmarks vs the drawn features to refine bbox; repeat. Returns (pts68, bbox, M_rot)."""
    bbox = parts['bbox'].copy()
    l_eye, r_eye = parts['l_eye'], parts['r_eye']
    mo_l, mo_r = parts['mouth_left'], parts['mouth_right']
    rot_deg = 0.0
    best = None
    for it in range(iters):
        img_use, Mrot = _rot_img(img, rot_deg)
        bbox_r = _rot_bbox(bbox, Mrot)
        pts = run_landmark68(img_use, bbox_r, lm)
        pts = _unrot_pts(pts, Mrot)
        pred_l = pts[L_EYE, :2].mean(0)
        pred_r = pts[R_EYE, :2].mean(0)
        pred_ml, pred_mr = pts[48, :2], pts[54, :2]
        M = _sim_from_pairs([pred_l, pred_r, pred_ml, pred_mr], [l_eye, r_eye, mo_l, mo_r])
        if M is None:
            break
        err = np.mean([np.linalg.norm(pred_l - l_eye), np.linalg.norm(pred_r - r_eye),
                       np.linalg.norm(pred_ml - mo_l), np.linalg.norm(pred_mr - mo_r)])
        if verbose:
            print('  iter%d err=%.2fpx rot=%.2fdeg bbox=%s' % (it, err, rot_deg, np.round(bbox, 1)))
        if best is None or err < best[0]:
            best = (err, pts.copy(), bbox.copy(), rot_deg)
        if err < 1.5:
            break
        # apply the similarity to the bbox and (optionally) fold the rotation part out
        cs = np.array([bbox[0], bbox[1], bbox[2], bbox[1], bbox[2], bbox[3], bbox[0], bbox[3]], np.float32).reshape(4, 2)
        cs_h = cv2.transform(cs.reshape(1, -1, 2), M)[0]
        bbox = np.array([cs_h[:, 0].min(), cs_h[:, 1].min(), cs_h[:, 0].max(), cs_h[:, 1].max()], np.float32)
        if allow_rot:
            ang = float(np.degrees(np.arctan2(M[1, 0], M[0, 0])))
            rot_deg += ang
    err, pts, bbox, rot_deg = best
    return pts, bbox, rot_deg, err


def _rot_img(img, deg):
    if abs(deg) < 1e-6:
        return img, np.array([[1, 0, 0], [0, 1, 0]], np.float32)
    h, w = img.shape[:2]
    M = cv2.getRotationMatrix2D((w / 2.0, h / 2.0), deg, 1.0)
    return cv2.warpAffine(img, M, (w, h), flags=cv2.INTER_LINEAR), M.astype(np.float32)


def _rot_bbox(bbox, M):
    cs = np.array([bbox[0], bbox[1], bbox[2], bbox[1], bbox[2], bbox[3], bbox[0], bbox[3]], np.float32).reshape(4, 2)
    cs = cv2.transform(cs.reshape(1, -1, 2), M)[0]
    return np.array([cs[:, 0].min(), cs[:, 1].min(), cs[:, 0].max(), cs[:, 1].max()], np.float32)


def _unrot_pts(pts, M):
    Mi = cv2.invertAffineTransform(M)
    out = pts.copy()
    out[:, :2] = cv2.transform(pts[:, :2].reshape(1, -1, 2), Mi)[0]
    return out


# ---------------------------------------------------------------- public
class Face3D:
    def __init__(self, use_detector=True, verbose=False):
        self.verbose = verbose
        self.lm = Landmark(os.path.join(MODEL_DIR, '1k3d68.onnx'))
        self.lm.session.set_providers(['CPUExecutionProvider'])
        self.app = None
        if use_detector:
            try:
                self.app = FaceAnalysis(name='buffalo_l', allowed_modules=['detection'],
                                        providers=['CPUExecutionProvider'])
                self.app.prepare(ctx_id=-1, det_size=(1024, 1024))
            except Exception as e:      # pragma: no cover
                print('detector unavailable:', e)
                self.app = None

    def acquire(self, img):
        """returns dict(mode, bbox, pts68(68x3), pose(3,), err_px)"""
        if self.app is not None:
            faces = self.app.get(img)
            if len(faces) > 0:
                f = max(faces, key=lambda x: (x.bbox[2] - x.bbox[0]) * (x.bbox[3] - x.bbox[1]))
                pts = run_landmark68(img, f.bbox, self.lm)
                pose = _pose_from(pts)
                return dict(mode='detector', bbox=f.bbox.astype(np.float32), pts68=pts,
                            pose=pose, err_px=0.0, det_score=float(f.det_score))
        parts = fit_face_parts(img)
        pts, bbox, rot, err = align_bbox_iterative(img, self.lm, parts, verbose=self.verbose)
        return dict(mode='pixel-fit+3dlandmark', bbox=bbox, pts68=pts, pose=_pose_from(pts),
                    err_px=float(err), rot_deg=float(rot))


def _pose_from(pts):
    """crude pose from the 68 pts: yaw from nose offset vs eye line, pitch from nose/chin."""
    l = pts[L_EYE, :2].mean(0)
    r = pts[R_EYE, :2].mean(0)
    n = pts[30, :2]
    eye_mid = (l + r) / 2.0
    eye_w = np.linalg.norm(r - l) + 1e-6
    yaw = float(np.degrees(np.arcsin(np.clip((n[0] - eye_mid[0]) / (0.5 * eye_w), -1, 1))))
    return np.array([0.0, yaw, 0.0], np.float32)


if __name__ == '__main__':
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser('~/facecam/source.jpg')
    img = load_img(path)
    f = Face3D(verbose=True)
    r = f.acquire(img)
    print('mode', r['mode'], 'bbox', np.round(r['bbox'], 1), 'err', round(r['err_px'], 2))
    p = r['pts68']
    print('pts68', p.shape, 'x', round(float(p[:, 0].min()), 1), round(float(p[:, 0].max()), 1),
          'y', round(float(p[:, 1].min()), 1), round(float(p[:, 1].max()), 1),
          'z', round(float(p[:, 2].min()), 2), round(float(p[:, 2].max()), 2))
    print('nose tip (30)', np.round(p[30], 2), 'chin (8)', np.round(p[8], 2))
