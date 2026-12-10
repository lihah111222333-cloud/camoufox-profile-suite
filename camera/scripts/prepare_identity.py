#!/usr/bin/env python3
"""从任意一张照片自动生成"只含人脸"的摄像头素材。

流程：
  1. insightface 检测人脸，取最大那张
  2. 按人脸尺寸自动算 4:3 画幅（保留发际与颈部，不含手持证件）
  3. LivePortrait retarget 生成 7 个动作
  4. 构建 idle 循环
  5. 分发到全部 GB10 节点并重启服务

用法：
  python prepare_identity.py --image /tmp/identity.jpg --name jlzefspaft815@gmail.com
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys

import cv2
import numpy as np

NODES = ["spark-f2a2", "spark-f0e0", "spark-05e6", "spark-f9b3"]
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ControlMaster=no", "-o", "ControlPath=none"]
REMOTE = "~/facecam"


def detect_faces(img: np.ndarray, repo: str):
    """用 LivePortrait 自带的 SCRFD(retinaface.py + det_10g.onnx) 检测，避免装 insightface。"""
    import importlib.util

    import onnxruntime

    rf = os.path.join(repo, "src/utils/dependencies/insightface/model_zoo/retinaface.py")
    spec = importlib.util.spec_from_file_location("lp_retinaface", rf)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    model = os.path.join(repo, "pretrained_weights/insightface/models/buffalo_l/det_10g.onnx")
    sess = onnxruntime.InferenceSession(model, providers=["CPUExecutionProvider"])
    det = mod.RetinaFace(model_file=model, session=sess)
    boxes, kps = det.detect(img, input_size=(640, 640), max_num=0)
    out = []
    for i, b in enumerate(boxes):
        x1, y1, x2, y2, sc = [float(v) for v in b[:5]]
        out.append({"bbox": [int(x1), int(y1), int(x2), int(y2)], "score": sc})
    if not out:
        raise SystemExit("[err] 没有检测到人脸")
    out.sort(key=lambda f: (f["bbox"][2] - f["bbox"][0]) * (f["bbox"][3] - f["bbox"][1]), reverse=True)
    return out


def crop_face(img: np.ndarray, bbox, out_size=(640, 480), others=None) -> np.ndarray:
    """按人脸尺寸自动算 4:3 画幅。

    目标：主脸 bbox 高度占画幅约 0.58~0.60（范围 0.50~0.65）；
    上方留 0.50 倍脸高（保留完整发际/头顶），下方约留 0.16 倍，
    并且如果下方还有次级人脸（手持证件上的头像），把下边界卡到证件上沿以上。
    """
    x1, y1, x2, y2 = bbox
    fw, fh = x2 - x1, y2 - y1
    cx = (x1 + x2) / 2.0
    top = y1 - 0.50 * fh
    height = 1.66 * fh

    # 下方若存在明显更小的脸（证件头像），下边界卡在证件上沿以上（预留证件边框高度）
    if others:
        below = [o for o in others if o["bbox"][1] > y2 and (o["bbox"][2] - o["bbox"][0]) < fw * 0.6]
        if below:
            limit = min(
                o["bbox"][1] - max(0.22 * fh, float(o["bbox"][3] - o["bbox"][1]))
                for o in below
            )
            if top + height > limit:
                top = limit - height
                if top < y1 - 0.70 * fh:
                    top = y1 - 0.70 * fh
                    height = max(fh * 1.35, limit - top)

    width = height * out_size[0] / out_size[1]
    left = cx - width / 2.0
    right = left + width
    bottom = top + height

    # 越界部分用边缘复制补齐（比黑边自然）
    pad_l = max(0, int(round(-left)))
    pad_t = max(0, int(round(-top)))
    pad_r = max(0, int(round(right - img.shape[1])))
    pad_b = max(0, int(round(bottom - img.shape[0])))
    if any((pad_l, pad_t, pad_r, pad_b)):
        img = cv2.copyMakeBorder(img, pad_t, pad_b, pad_l, pad_r, cv2.BORDER_REPLICATE)
        left += pad_l
        top += pad_t
        right += pad_l
        bottom += pad_t

    crop = img[int(top):int(bottom), int(left):int(right)]
    return cv2.resize(crop, out_size, interpolation=cv2.INTER_CUBIC)


def run(cmd, **kw):
    print("  $", " ".join(cmd) if isinstance(cmd, list) else cmd, flush=True)
    return subprocess.run(cmd, check=True, **kw)


def remote(node: str, script: str) -> str:
    out = subprocess.run(SSH + [node, script], capture_output=True, text=True)
    if out.returncode != 0:
        print(f"  ! {node}: {out.stderr.strip()[:200]}", flush=True)
    return out.stdout.strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--name", default="default", help="环境名，用于落盘目录")
    ap.add_argument("--size", default="640x480")
    ap.add_argument("--frames", type=int, default=16)
    ap.add_argument("--amp-yaw", type=float, default=26.0)
    ap.add_argument("--amp-pitch", type=float, default=30.0)
    ap.add_argument("--amp-turn", type=float, default=40.0)
    ap.add_argument("--amp-shift", type=float, default=0.035)
    ap.add_argument("--lip-open", type=float, default=0.95)
    ap.add_argument("--liveportrait", default=os.path.expanduser("~/facecam-build/LivePortrait"))
    ap.add_argument("--skip-deploy", action="store_true")
    args = ap.parse_args()

    img = cv2.imread(os.path.expanduser(args.image))
    if img is None:
        raise SystemExit(f"[err] 读不出图片 {args.image}")

    print("[1/5] 检测人脸", flush=True)
    faces = detect_faces(img, args.liveportrait)
    bbox = faces[0]["bbox"]
    fw = bbox[2] - bbox[0]
    print(f"  bbox={bbox} score={faces[0]['score']:.3f} 脸宽={fw}px 检出{len(faces)}张", flush=True)

    print("[2/5] 自动裁出人脸画幅", flush=True)
    out_size = tuple(int(v) for v in args.size.lower().split("x"))
    face = crop_face(img, bbox, out_size=out_size, others=faces[1:])
    face_path = os.path.expanduser("~/facecam/identity_face.jpg")
    cv2.imwrite(face_path, face, [int(cv2.IMWRITE_JPEG_QUALITY), 95])
    print(f"  {face.shape} -> {face_path}", flush=True)

    print("[3/5] LivePortrait retarget", flush=True)
    out_dir = os.path.expanduser("~/facecam/gestures_face")
    subprocess.run(["rm", "-rf", out_dir], check=True)
    run([
        os.path.join(args.liveportrait, ".venv/bin/python"),
        os.path.expanduser("~/camera/scripts/build_gestures_retarget.py"),
        "--source", face_path,
        "--out", out_dir,
        "--frames", str(args.frames),
        "--size", args.size,
        "--quality", "90",
        "--amp-yaw", str(args.amp_yaw),
        "--amp-pitch", str(args.amp_pitch),
        "--amp-turn", str(args.amp_turn),
        "--amp-shift", str(args.amp_shift),
        "--lip-neutral", "0.0",
        "--lip-open", str(args.lip_open),
    ], cwd=args.liveportrait)

    print("[4/5] 构建 idle 循环", flush=True)
    import glob
    import shutil

    idle = os.path.join(out_dir, "idle")
    os.makedirs(idle, exist_ok=True)
    left_tail = sorted(glob.glob(os.path.join(out_dir, "left", "frame_*.jpg")))[-5:][::-1]
    right_tail = sorted(glob.glob(os.path.join(out_dir, "right", "frame_*.jpg")))[-5:][::-1]
    # 无缝 ping-pong：neutral -> 微左 -> neutral -> 微右 -> 回到 neutral 前一帧（16 帧）
    seq = left_tail + left_tail[-2:0:-1] + right_tail + right_tail[-2:0:-1]
    idle_frames = []
    for i, f in enumerate(seq):
        dst = os.path.join(idle, "frame_%05d.jpg" % i)
        shutil.copy(f, dst)
        im = cv2.imread(dst, cv2.IMREAD_COLOR)
        if im is not None:
            idle_frames.append(im)
    idle_npy_path = os.path.expanduser("~/facecam/idle_face.npy")
    if idle_frames:
        np.save(idle_npy_path, np.stack(idle_frames, axis=0))
    print(f"  idle {len(seq)} 帧 -> {idle_npy_path}", flush=True)

    summary = {}
    for action in sorted(os.listdir(out_dir)):
        d = os.path.join(out_dir, action)
        if os.path.isdir(d):
            summary[action] = len([x for x in os.listdir(d) if x.endswith(".jpg")])
    print("  " + json.dumps(summary, ensure_ascii=False), flush=True)

    if args.skip_deploy:
        print("[5/5] 跳过分发", flush=True)
        return

    print("[5/5] 分发到节点", flush=True)
    local_host = socket.gethostname()
    local_facecam = os.path.expanduser(REMOTE)
    for node in NODES:
        if node == "spark-f9b3":
            continue
        if local_host == "spark-f9b3":
            tar = subprocess.Popen(
                ["tar", "-C", local_facecam, "-cf", "-", "gestures_face", "idle_face.npy"],
                stdout=subprocess.PIPE,
            )
        else:
            tar = subprocess.Popen(
                SSH + ["spark-f9b3", f"tar -C {REMOTE} -cf - gestures_face idle_face.npy"],
                stdout=subprocess.PIPE,
            )
        untar = subprocess.Popen(
            SSH + [node, f"tar -C {REMOTE} -xf -"],
            stdin=tar.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert tar.stdout is not None
        tar.stdout.close()  # 让 tar 在 untar 提前退出时收到 SIGPIPE，避免写管道死锁
        _, err = untar.communicate()
        tar.wait()
        status = "ok" if untar.returncode == 0 else f"fail ({err.strip()[:120]})"
        print(f"  {node}: {status}", flush=True)

    for node in NODES:
        if node == local_host:
            subprocess.run(
                ["bash", "-lc", "systemctl --user restart facecam 2>/dev/null; systemctl --user restart lbsvc 2>/dev/null; true"],
                check=False,
            )
        else:
            remote(node, "systemctl --user restart facecam 2>/dev/null; systemctl --user restart lbsvc 2>/dev/null; true")
    print("  服务已重启", flush=True)

    print(json.dumps({"ok": True, "bbox": bbox, "actions": summary, "size": args.size}, ensure_ascii=False))


if __name__ == "__main__":
    main()
