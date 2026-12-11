#!/usr/bin/env python3
"""用 LivePortrait 生成「按指令动作」的帧序列（左右摇头 / 点头 / 转头 / 张嘴）。

思路：
  1. 拿一段任意正脸说话视频当 driving（只取动作，不取身份）；
  2. 用 insightface 逐帧估头姿（yaw/pitch）与嘴部开合，按极值切出每个动作的片段；
  3. 对每段跑 LivePortrait（source 固定为你的单图），把动作转移到这张脸上；
  4. 输出 gestures/<action>/frame_%05d.jpg + meta.json，服务端按指令播放。

这样就是"怎么指挥怎么动"——动作来自模型对驱动片段的重演，而不是画面平移。

用法（在 GB10 上，已跑过 render_driving.sh setup）:
  python build_gestures.py --source face.jpg --driving talk.mp4 --out ~/facecam/gestures
  可选：--actions left,right,up,down,nod,turn,mouth --seg 1.2 --fps 25

依赖：insightface、onnxruntime、opencv、numpy；LivePortrait 仓库在 $FACECAM_ROOT/LivePortrait
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys

import cv2
import numpy as np

ACTIONS = ("left", "right", "up", "down", "nod", "turn", "mouth")


def analyse_driving(path: str, fps: float = 25.0):
    """逐帧估算头姿与嘴部开合，返回 [(frame_idx, yaw, pitch, mouth)]。"""
    try:
        import insightface
        from insightface.app import FaceAnalysis
    except ImportError:
        sys.exit("[err] 需要 insightface：pip install insightface onnxruntime-gpu")

    app = FaceAnalysis(name="buffalo_l", providers=["CUDAExecutionProvider", "CPUExecutionProvider"])
    app.prepare(ctx_id=0, det_size=(640, 640))

    cap = cv2.VideoCapture(path)
    rows = []
    idx = 0
    while True:
        ok, frame = cap.read()
        if not ok:
            break
        faces = app.get(frame)
        if faces:
            f = max(faces, key=lambda x: (x.bbox[2] - x.bbox[0]) * (x.bbox[3] - x.bbox[1]))
            # pose: [pitch, yaw, roll]（度）；kps 里 3=左嘴角, 4=右嘴角, 与 13/14 上下唇
            pitch, yaw, roll = [float(v) for v in f.pose]
            kps = f.kps
            mouth_gap = 0.0
            if kps is not None and len(kps) >= 5:
                mouth_gap = float(np.linalg.norm(kps[3] - kps[4]))
            rows.append((idx, yaw, pitch, mouth_gap))
        idx += 1
    cap.release()
    if not rows:
        sys.exit("[err] 驱动视频里没检测到人脸")
    return rows, fps


def pick_segments(rows, seg_frames: int):
    """按极值挑片段：yaw 最大/最小 -> 左/右；pitch -> 上/下；mouth -> 张嘴；yaw 幅度最大 -> 转头。"""
    yaws = np.array([r[1] for r in rows])
    pitch = np.array([r[2] for r in rows])
    mouth = np.array([r[3] for r in rows])
    idxs = np.array([r[0] for r in rows])

    def around(arr, target):
        i = int(np.argmin(np.abs(arr - target)))
        start = max(0, i - seg_frames // 2)
        return int(idxs[start]), int(idxs[min(len(idxs) - 1, start + seg_frames - 1)])

    segs = {
        "left": around(yaws, float(np.percentile(yaws, 95))),
        "right": around(yaws, float(np.percentile(yaws, 5))),
        "up": around(pitch, float(np.percentile(pitch, 95))),
        "down": around(pitch, float(np.percentile(pitch, 5))),
        "turn": around(yaws, float(yaws[np.argmax(np.abs(yaws))])),
        "mouth": around(mouth, float(np.percentile(mouth, 98))),
        "nod": around(pitch, float(np.percentile(pitch, 95))),
    }
    return segs


def cut_clip(src: str, start: int, end: int, fps: float, out_path: str):
    cmd = [
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-i", src, "-vf", f"select='between(n\\,{start}\\,{end})',setpts=N/FRAME_RATE/TB",
        "-r", str(fps), "-an", "-c:v", "libx264", "-crf", "18", "-pix_fmt", "yuv420p", out_path
    ]
    subprocess.run(cmd, check=True)


def run_liveportrait(source: str, driving: str, out_dir: str, repo: str, python: str):
    os.makedirs(out_dir, exist_ok=True)
    cmd = [
        python, "inference.py",
        "-s", source, "-d", driving, "-o", out_dir,
        "--flag_pickle", "--output_format", "mp4"
    ]
    subprocess.run(cmd, cwd=repo, check=True)


def video_to_frames(video: str, out_dir: str, quality: int = 90) -> int:
    os.makedirs(out_dir, exist_ok=True)
    cap = cv2.VideoCapture(video)
    n = 0
    while True:
        ok, frame = cap.read()
        if not ok:
            break
        cv2.imwrite(os.path.join(out_dir, f"frame_{n:05d}.jpg"), frame, [int(cv2.IMWRITE_JPEG_QUALITY), quality])
        n += 1
    cap.release()
    return n


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True, help="单图源脸")
    ap.add_argument("--driving", required=True, help="驱动视频（任意正脸说话视频，只取动作）")
    ap.add_argument("--out", default=os.path.expanduser("~/facecam/gestures"))
    ap.add_argument("--repo", default=os.path.join(os.environ.get("FACECAM_ROOT", os.path.expanduser("~/facecam-build")), "LivePortrait"))
    ap.add_argument("--python", default=None, help="LivePortrait venv 的 python")
    ap.add_argument("--actions", default=",".join(ACTIONS))
    ap.add_argument("--seg", type=float, default=1.2, help="每个动作片段时长（秒）")
    ap.add_argument("--fps", type=float, default=25.0)
    args = ap.parse_args()

    python = args.python or sys.executable
    actions = [a.strip() for a in args.actions.split(",") if a.strip()]
    seg_frames = max(8, int(args.seg * args.fps))

    rows, fps = analyse_driving(args.driving, args.fps)
    print(f"[i] 驱动视频 {len(rows)} 帧，按 {fps}fps 分析")
    segs = pick_segments(rows, seg_frames)

    tmp = os.path.join(args.out, ".clips")
    os.makedirs(tmp, exist_ok=True)
    summary = {}
    for action in actions:
        start, end = segs[action]
        clip = os.path.join(tmp, f"{action}.mp4")
        print(f"[i] {action}: 驱动帧 {start}..{end}")
        cut_clip(args.driving, start, end, fps, clip)
        lp_out = os.path.join(tmp, f"lp_{action}")
        run_liveportrait(args.source, clip, lp_out, args.repo, python)
        produced = sorted(f for f in os.listdir(lp_out) if f.endswith(".mp4"))
        if not produced:
            print(f"[!] {action}: LivePortrait 没产出视频，跳过")
            continue
        frames_dir = os.path.join(args.out, action)
        shutil.rmtree(frames_dir, ignore_errors=True)
        n = video_to_frames(os.path.join(lp_out, produced[-1]), frames_dir)
        json.dump({"action": action, "fps": fps, "frames": n}, open(os.path.join(frames_dir, "meta.json"), "w"))
        summary[action] = n
        print(f"[ok] {action}: {n} 帧 -> {frames_dir}")

    json.dump(summary, open(os.path.join(args.out, "index.json"), "w"), indent=2)
    print("[done]", summary)


if __name__ == "__main__":
    main()
