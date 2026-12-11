#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""验收脚本：通过 HTTP 触发 /gesture，抓 /frame.jpg 序列，算像素差。

证据项：
  1) idle 连抓 3 帧的两两 MAD —— 基线噪声
  2) idle 末帧 vs left 首帧 MAD —— 触发瞬间画面确实变了
  3) left 片段内 首帧 vs 第 16 帧 MAD —— 片段本身在动
  4) left 首帧 vs 其它动作首帧 MAD —— 动作之间可区分
"""
import json
import urllib.request

import cv2
import numpy as np

BASE = "http://127.0.0.1:8089"
ACTIONS = ("left", "right", "up", "down", "nod", "turn", "mouth")


def get(path: str) -> bytes:
    with urllib.request.urlopen(BASE + path, timeout=20) as r:
        return r.read()


def frame() -> np.ndarray:
    return cv2.imdecode(np.frombuffer(get("/frame.jpg"), np.uint8), cv2.IMREAD_COLOR)


def gesture(action: str) -> dict:
    return json.loads(get(f"/gesture?action={action}").decode())


def mad(a: np.ndarray, b: np.ndarray) -> float:
    return float(np.abs(a.astype(np.int16) - b.astype(np.int16)).mean())


def changed(a: np.ndarray, b: np.ndarray, thr: int = 12) -> float:
    d = np.abs(a.astype(np.int16) - b.astype(np.int16)).max(axis=2)
    return float((d > thr).mean())


def play(action: str, n: int = 32):
    resp = gesture(action)
    frames = [frame() for _ in range(n)]
    return resp, frames


def main() -> None:
    idle = [frame() for _ in range(3)]
    print("1) idle  MAD(i0,i1)=%.3f MAD(i1,i2)=%.3f changed(i0,i2)=%.5f"
          % (mad(idle[0], idle[1]), mad(idle[1], idle[2]), changed(idle[0], idle[2])))

    resp_left, left = play("left")
    print("   gesture left ->", json.dumps(resp_left, ensure_ascii=False))
    print("2) idle_last vs left_f0  MAD=%.3f  changed=%.4f"
          % (mad(idle[2], left[0]), changed(idle[2], left[0])))
    print("3) left_f0 vs left_f16  MAD=%.3f  changed=%.4f"
          % (mad(left[0], left[16]), changed(left[0], left[16])))
    print("   left_f0 vs left_f8   MAD=%.3f  left_f0 vs left_f31 MAD=%.3f"
          % (mad(left[0], left[8]), mad(left[0], left[31])))

    print("4) 动作间首帧差异（对比 left_f0）：")
    firsts = {"left": left[0]}
    for a in ACTIONS[1:]:
        resp, fr = play(a)
        firsts[a] = fr[0]
        print("   %-5s %s  MAD=%.3f  changed=%.4f"
              % (a, json.dumps(resp, ensure_ascii=False), mad(left[0], fr[0]), changed(left[0], fr[0])))

    print("   left vs right MAD=%.3f ; turn vs left MAD=%.3f ; up vs down MAD=%.3f"
          % (mad(firsts["left"], firsts["right"]), mad(firsts["turn"], firsts["left"]),
             mad(firsts["up"], firsts["down"])))

    out = "/tmp/acc"
    import os
    os.makedirs(out, exist_ok=True)
    cv2.imwrite(f"{out}/idle.png", idle[2])
    for k, v in firsts.items():
        cv2.imwrite(f"{out}/{k}_f0.png", v)
    cv2.imwrite(f"{out}/left_f16.png", left[16])
    print("saved ->", out)


if __name__ == "__main__":
    main()
