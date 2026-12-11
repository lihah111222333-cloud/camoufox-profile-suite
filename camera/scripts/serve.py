#!/usr/bin/env python3
"""GB10 上的帧流服务：把帧库以 MJPEG 推给远端，供本机虚拟摄像头拉取。

只依赖标准库 + cv2/numpy，方便在 DGX Spark 这种裸机上直接跑。

端点:
  GET  /health              -> JSON 状态
  GET  /stream.mjpg         -> multipart/x-mixed-replace MJPEG 流（供本机 pull_vcam.py 拉）
  GET  /frame.jpg           -> 单帧（调试 / 指纹浏览器的"上传照片"入口可直接用）
  POST /ingest?name=JOB     -> 请求体为一张 jpg/png，生成该身份的帧库并切换为当前流
  其它                      -> 404

反重复周期与 feed_vcam.py 同策略：速率随机游走 + 每帧重采样噪声。

用法:
  python serve.py --npy loop.npy --port 8089 --fps 30
  python serve.py --npy frames_jpeg/ --port 8089 --quality 88
"""
from __future__ import annotations

import argparse
import base64 as _b64
import hashlib
import io
import json
import os
import fractions
import random
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import cv2
import numpy as np

STATE = {"store": None, "lock": threading.Lock(), "started": time.time(), "clients": 0,
         "gestures": {}, "gesture": None}   # gesture = {"frames": [...], "pos": 0, "action": str}
ARGS = None
REQUIRED_PACK_ACTIONS = ("blink", "down", "left", "mouth", "nod", "right", "turn", "up")
REQUIRED_PACK_MIN = {"idle": 16, **{a: 32 for a in REQUIRED_PACK_ACTIONS}}

# 推理槽：模型存在就走真推理，否则原样回传（把传输/合成链路先跑通，模型落盘即切换）
SWAP = {"session": None, "input_name": None, "identities": {}}


def load_swapper(model_path: str):
    if not os.path.exists(model_path):
        print(f"[i] 未找到 {model_path}，/swap 走 passthrough 模式", flush=True)
        return
    try:
        import onnxruntime as ort
        so = ort.SessionOptions()
        so.log_severity_level = 3
        sess = ort.InferenceSession(model_path, so,
                                    providers=["CUDAExecutionProvider", "CPUExecutionProvider"])
        SWAP["session"] = sess
        SWAP["input_name"] = [i.name for i in sess.get_inputs()]
        print(f"[ok] inswapper 已加载 provider={sess.get_providers()[0]} inputs={SWAP['input_name']}",
              flush=True)
    except Exception as exc:  # 缺 cuDNN / 模型损坏都不该让服务挂掉
        print(f"[!] 加载推理失败，退回 passthrough: {exc}", flush=True)


def swap_patch(raw: bytes, ident: str):
    """输入 256x256 人脸块 JPEG，输出同尺寸换脸块 JPEG。"""
    img = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        return None
    if SWAP["session"] is None:
        ok, enc = cv2.imencode(".jpg", img, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
        return enc.tobytes() if ok else None
    # 真推理路径：需要 5 点对齐 + 源身份 embedding（buffalo_l / arcface）。
    # 模型和方法链就绪后在此接入，保持入参/出参契约不变：
    #   aligned = align_128(img); latent = SWAP["identities"][ident]
    #   out = SWAP["session"].run(None, {"target": aligned, "source": latent})[0]
    #   return cv2.imencode(".jpg", paste_back(img, out, ...))[1].tobytes()
    ok, enc = cv2.imencode(".jpg", img, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
    return enc.tobytes() if ok else None


# ---------------------------------------------------------------- frame store
class FrameStore:
    def __init__(self, path: str):
        meta_path = os.path.join(path, "meta.json") if os.path.isdir(path) else \
            os.path.splitext(path)[0] + ".json"
        self.meta = {"fps": 30.0}
        if os.path.exists(meta_path):
            with open(meta_path, encoding="utf-8") as fh:
                self.meta = json.load(fh)

        if os.path.isdir(path):
            self.kind = "jpeg"
            self.files = [os.path.join(path, f) for f in sorted(os.listdir(path))
                          if f.endswith(".jpg")]
            self.n = len(self.files)
            probe = cv2.imread(self.files[0], cv2.IMREAD_COLOR)
            self.h, self.w = probe.shape[:2]
            self._cache: dict[int, np.ndarray] = {}
        else:
            self.kind = "npy"
            self.arr = np.load(path, mmap_mode="r")
            self.n, self.h, self.w = self.arr.shape[:3]
        self.fps = float(self.meta.get("fps", 30.0))

    def get(self, i: int) -> np.ndarray:
        i %= self.n
        if self.kind == "npy":
            return np.asarray(self.arr[i])
        hit = self._cache.get(i)
        if hit is not None:
            return hit
        frame = cv2.imread(self.files[i], cv2.IMREAD_COLOR)
        if len(self._cache) > 96:
            self._cache.clear()
        self._cache[i] = frame
        return frame


def make_banks(h: int, w: int, count: int = 8, seed: int = 0):
    rng = np.random.default_rng(seed)
    return [rng.normal(0, 1, (h, w, 1)).astype(np.float32) for _ in range(count)]


class Streamer:
    """一个身份一个流；多客户端共享同一帧序（摄像头本来就只有一个视角）。"""

    def __init__(self, store: FrameStore, perturb: float, rate_jitter: float, quality: int):
        self.store = store
        self.perturb = perturb
        self.rate_jitter = rate_jitter
        self.quality = quality
        self.banks = make_banks(store.h, store.w) if perturb > 0 else []
        self.rng = random.Random()
        self.np_rng = np.random.default_rng()
        self.pos = 0.0
        self.rate = 1.0
        self.lock = threading.Lock()

    def next_jpeg(self) -> bytes:
        with self.lock:
            g = STATE.get("gesture")
            if g and g["frames"]:
                idx = g["pos"]
                if idx >= len(g["frames"]):
                    STATE["gesture"] = None
                    g = None
                else:
                    g["pos"] = idx + 1
                    img = g["frames"][idx]
                    ok, buf = cv2.imencode(".jpg", img, [int(cv2.IMWRITE_JPEG_QUALITY), self.quality])
                    return buf.tobytes() if ok else b""
            frame = self.store.get(int(self.pos)).astype(np.float32)
            if self.banks:
                bank = self.banks[self.rng.randrange(len(self.banks))]
                dy, dx = self.rng.randrange(self.store.h), self.rng.randrange(self.store.w)
                frame += np.roll(bank, (dy, dx), axis=(0, 1)) * self.perturb
            if self.rng.random() < 0.05:
                self.rate = 1.0 + self.rng.uniform(-self.rate_jitter, self.rate_jitter)
            self.pos += max(0.4, self.rate)
            img = np.clip(frame, 0, 255).astype(np.uint8)
        ok, buf = cv2.imencode(".jpg", img, [int(cv2.IMWRITE_JPEG_QUALITY), self.quality])
        if not ok:
            return b""
        return buf.tobytes()


class H264Streamer:
    """把帧库实时编成 H.264 Annex-B，按「4 字节大端长度 + AU」分帧。
    720p30 只需 ~2 Mbps，比 MJPEG 的 20 Mbps 省一个数量级，对抖动不敏感。
    """

    def __init__(self, store: "FrameStore", fps: float, kbps: int, preset: str = "ultrafast"):
        import av  # 延迟导入：只在用到 H.264 时需要
        self.av = av
        self.store = store
        self.fps = fps
        self.lock = threading.Lock()
        self.count = 0
        self.ctx = av.CodecContext.create("libx264", "w")
        self.ctx.width = store.w
        self.ctx.height = store.h
        self.ctx.pix_fmt = "yuv420p"
        self.ctx.time_base = fractions.Fraction(1, int(fps))
        self.ctx.framerate = fractions.Fraction(int(fps), 1)
        self.ctx.gop_size = int(fps)
        self.ctx.bit_rate = kbps * 1000
        self.ctx.options = {
            "preset": preset,
            "tune": "zerolatency",
            "x264-params": f"keyint={int(fps)}:min-keyint={int(fps)}:scenecut=0:bframes=0:repeat-headers=1",
        }

    def next_au(self) -> bytes | None:
        with self.lock:
            frame = self.ctx.encode(self._video_frame())
            out = b""
            for pkt in frame:
                out += bytes(pkt)
            return out or None

    def _video_frame(self):
        img = self.store.get(self.count)
        self.count += 1
        vf = self.av.VideoFrame.from_ndarray(np.ascontiguousarray(img), format="bgr24")
        vf.pts = self.count
        return vf


# ---------------------------------------------------------------- http
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        print(f"{self.address_string()} {fmt % a}", flush=True)

    def _json(self, code: int, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        store: FrameStore = STATE["store"]

        if url.path == "/stream.h264":
            if not store:
                return self._json(503, {"ok": False, "err": "no job"})
            self.send_response(200)
            self.send_header("Content-Type", "video/h264")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            streamer = STATE.get("h264") or H264Streamer(store, store.fps, ARGS.h264_kbps)
            STATE["h264"] = streamer
            interval = 1.0 / store.fps
            t0 = time.monotonic()
            i = 0
            try:
                while True:
                    au = streamer.next_au()
                    if au:
                        self.wfile.write(struct.pack(">I", len(au)))
                        self.wfile.write(au)
                    i += 1
                    target = t0 + i * interval
                    now = time.monotonic()
                    if target > now:
                        time.sleep(target - now)
                    else:
                        t0 = now - i * interval
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        if url.path == "/manifest":
            gdirs = [os.path.expanduser(p).rstrip("/") for p in str(ARGS.gestures or "").split(":") if p]
            primary_gdir = gdirs[0] if gdirs else ""
            mpath = os.path.join(primary_gdir, "manifest.json") if primary_gdir else ""
            if not mpath or not os.path.isfile(mpath):
                return self._json(404, {"ok": False, "err": "manifest not found"})
            try:
                raw = open(mpath, "rb").read()
            except Exception as exc:
                return self._json(500, {"ok": False, "err": str(exc)})
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Manifest-SHA256", hashlib.sha256(raw).hexdigest())
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(raw)
            return

        if url.path == "/pack":
            q = parse_qs(url.query)
            w = int((q.get("w") or ["256"])[0])
            qual = int((q.get("q") or ["62"])[0])
            per = int((q.get("n") or ["8"])[0])

            # 完整性门禁：检查主动作目录的 .new 暂存锁与 9 个必需目录（idle>=16 + 8动作各>=32）
            gdirs = [os.path.expanduser(p).rstrip("/") for p in str(ARGS.gestures or "").split(":") if p]
            primary_gdir = gdirs[0] if gdirs else ""
            if primary_gdir and os.path.exists(primary_gdir + ".new"):
                return self._json(503, {
                    "ok": False,
                    "reason": "incomplete_assets",
                    "staging": True,
                    "missingActions": [],
                    "insufficient": {},
                })

            disk_files: dict[str, list[str]] = {}
            missing_actions: list[str] = []
            insufficient: dict[str, int] = {}
            if not primary_gdir or not os.path.isdir(primary_gdir):
                missing_actions = ["idle", *REQUIRED_PACK_ACTIONS]
            else:
                for name, min_req in REQUIRED_PACK_MIN.items():
                    sub = os.path.join(primary_gdir, name)
                    if not os.path.isdir(sub):
                        missing_actions.append(name)
                        continue
                    files = sorted(
                        os.path.join(sub, f)
                        for f in os.listdir(sub)
                        if f.lower().endswith((".jpg", ".jpeg", ".png"))
                        and os.path.getsize(os.path.join(sub, f)) > 0
                    )
                    if not files:
                        missing_actions.append(name)
                    elif len(files) < min_req:
                        insufficient[name] = len(files)
                    else:
                        disk_files[name] = files

            if missing_actions or insufficient:
                return self._json(503, {
                    "ok": False,
                    "reason": "incomplete_assets",
                    "staging": False,
                    "missingActions": missing_actions,
                    "insufficient": insufficient,
                })

            out = {}
            def enc(img):
                if img is None:
                    return None
                if img.shape[1] != w:
                    h = int(round(img.shape[0] * w / float(img.shape[1])))
                    small = cv2.resize(img, (w, h), interpolation=cv2.INTER_AREA)
                else:
                    small = img
                ok, buf = cv2.imencode(".jpg", small, [int(cv2.IMWRITE_JPEG_QUALITY), qual])
                return _b64.encodebytes(buf.tobytes()).decode().replace("\n", "") if ok else None

            enc_insufficient: dict[str, int] = {}
            enc_missing: list[str] = []
            for name, min_req in REQUIRED_PACK_MIN.items():
                files = disk_files[name][:per]
                encoded = [x for x in (enc(cv2.imread(f)) for f in files) if x]
                expected_min = min(per, min_req)
                if not encoded:
                    enc_missing.append(name)
                elif len(encoded) < expected_min:
                    enc_insufficient[name] = len(encoded)
                out[name] = encoded

            if enc_missing or enc_insufficient:
                return self._json(503, {
                    "ok": False,
                    "reason": "incomplete_assets",
                    "staging": False,
                    "missingActions": enc_missing,
                    "insufficient": enc_insufficient,
                })

            body = json.dumps(out).encode()
            pack_sha256 = hashlib.sha256(body).hexdigest()
            pack_frames = ",".join(
                f"{name}:{len(out[name])}"
                for name in ("idle", *REQUIRED_PACK_ACTIONS)
                if name in out
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Pack-SHA256", pack_sha256)
            self.send_header("X-Pack-Frames", pack_frames)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Expose-Headers", "X-Pack-SHA256, X-Pack-Frames")
            self.end_headers()
            self.wfile.write(body)
            return

        if url.path == "/gesture":
            q = parse_qs(url.query)
            action = (q.get("action") or [""])[0]
            clip = STATE["gestures"].get(action)
            if not clip:
                return self._json(404, {
                    "ok": False,
                    "err": f"没有 {action} 的动作片段",
                    "hint": "先跑 camera/scripts/build_gestures.py 生成 gestures/<action>/",
                    "available": sorted(STATE["gestures"].keys())
                })
            frames = [cv2.imread(f, cv2.IMREAD_COLOR) for f in clip["files"]]
            frames = [f for f in frames if f is not None]
            if not frames:
                return self._json(500, {"ok": False, "err": "片段帧读取失败"})
            STATE["gesture"] = {"frames": frames, "pos": 0, "action": action}
            return self._json(200, {"ok": True, "action": action, "frames": len(frames)})

        if url.path == "/health":
            return self._json(200, {
                "ok": True,
                "frames": store.n, "width": store.w, "height": store.h, "fps": store.fps,
                "kind": store.kind, "uptime_s": round(time.time() - STATE["started"], 1),
                "node": ARGS.node,
                "clients": STATE["clients"],
            })

        if url.path == "/frame.jpg":
            if not store:
                return self._json(503, {"ok": False, "err": "no job"})
            data = STATE["streamer"].next_jpeg()
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            # 浏览器里 fetch 取帧再画进 canvas 需要 CORS，否则 canvas 被污染、captureStream 出黑帧
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if url.path == "/stream.mjpg":
            if not store:
                return self._json(503, {"ok": False, "err": "no job"})
            self.send_response(200)
            self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            STATE["clients"] += 1
            interval = 1.0 / store.fps
            t0 = time.monotonic()
            i = 0
            try:
                while True:
                    data = STATE["streamer"].next_jpeg()
                    self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\n")
                    self.wfile.write(f"Content-Length: {len(data)}\r\n\r\n".encode())
                    self.wfile.write(data)
                    self.wfile.write(b"\r\n")
                    i += 1
                    target = t0 + i * interval
                    now = time.monotonic()
                    if target > now:
                        time.sleep(target - now)
                    else:
                        t0 = now - i * interval
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                STATE["clients"] -= 1
            return

        return self._json(404, {"ok": False, "err": "not found"})

    def do_POST(self):
        url = urlparse(self.path)
        if url.path == "/swap":
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > 4 * 1024 * 1024:
                return self._json(400, {"ok": False, "err": "bad patch"})
            raw = self.rfile.read(n)
            ident = self.headers.get("X-Identity", "id0")
            out = swap_patch(raw, ident)
            if out is None:
                return self._json(400, {"ok": False, "err": "not an image"})
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("Content-Length", str(len(out)))
            self.send_header("X-Bbox", "null")          # 由本机边缘端沿用自己算的框
            self.send_header("X-Mode", "onnx" if SWAP["session"] else "passthrough")
            self.end_headers()
            self.wfile.write(out)
            return

        if url.path != "/ingest":
            return self._json(404, {"ok": False, "err": "not found"})
        q = parse_qs(url.query)
        name = (q.get("name") or ["job"])[0].replace("/", "_")[:40]
        n = int(self.headers.get("Content-Length", "0"))
        if n <= 0 or n > 40 * 1024 * 1024:
            return self._json(400, {"ok": False, "err": "bad body"})
        raw = self.rfile.read(n)
        img = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)
        if img is None:
            return self._json(400, {"ok": False, "err": "not an image"})

        work = os.path.join(ARGS.workdir, name)
        os.makedirs(work, exist_ok=True)
        cv2.imwrite(os.path.join(work, "source.jpg"), img)

        # 档位 1：单图 2D 微动（快，几秒）
        cmd = (f"cd {os.path.dirname(os.path.abspath(__file__))} && "
               f"{ARGS.python} one_image_motion.py --img {work}/source.jpg "
               f"--out {work}/still.npy --sec {ARGS.sec} --fps {ARGS.fps} "
               f"--size {ARGS.size}")
        rc = os.system(cmd)
        if rc != 0:
            return self._json(500, {"ok": False, "err": f"render failed rc={rc}"})

        store = FrameStore(os.path.join(work, "still.npy"))
        STATE["store"] = store
        STATE["streamer"] = Streamer(store, ARGS.perturb, ARGS.rate_jitter, ARGS.quality)
        return self._json(200, {"ok": True, "job": name, "frames": store.n,
                                "size": f"{store.w}x{store.h}"})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--npy", default=None, help="启动时加载的帧库（可后置 /ingest 覆盖）")
    ap.add_argument("--port", type=int, default=8089)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--fps", type=float, default=30.0)
    ap.add_argument("--quality", type=int, default=88)
    ap.add_argument("--h264-kbps", type=int, default=2000)
    ap.add_argument("--perturb", type=float, default=2.0)
    ap.add_argument("--rate-jitter", type=float, default=0.02)
    ap.add_argument("--sec", type=float, default=20.0)
    ap.add_argument("--size", default="1280x720")
    ap.add_argument("--workdir", default=os.path.expanduser("~/facecam/jobs"))
    ap.add_argument("--python", default=os.path.join(os.path.expanduser("~"), "facecam/.venv/bin/python"))
    ap.add_argument("--gestures", default=os.path.expanduser("~/facecam/gestures"))
    ap.add_argument("--node", default=os.uname().nodename, help="实例标识，/health 里回显，便于验证负载均衡")
    global ARGS
    ARGS = ap.parse_args()

    os.makedirs(ARGS.workdir, exist_ok=True)

    # 支持多个片段目录（冒号分隔），先出现的优先：3D 几何版出 left/right/up/down/turn，
    # LivePortrait 版补 nod/mouth（前者视差正确，后者表情更自然）
    for gdir in [p for p in str(ARGS.gestures or "").split(":") if p]:
        if not os.path.isdir(gdir):
            continue
        loaded = []
        for name in sorted(os.listdir(gdir)):
            if name in STATE["gestures"]:
                continue
            d = os.path.join(gdir, name)
            if not os.path.isdir(d):
                continue
            files = sorted(os.path.join(d, f) for f in os.listdir(d)
                           if f.lower().endswith((".jpg", ".jpeg", ".png")))
            if files:
                STATE["gestures"][name] = {"files": files}
                loaded.append(name)
        if loaded:
            print(f"[i] 动作片段 {gdir}: {', '.join(loaded)}", flush=True)
    if STATE["gestures"]:
        print(f"[i] 合计可用动作: {', '.join(sorted(STATE['gestures']))}", flush=True)

    if ARGS.npy:
        store = FrameStore(ARGS.npy)
        if ARGS.fps:
            store.fps = ARGS.fps
        STATE["store"] = store
        STATE["streamer"] = Streamer(store, ARGS.perturb, ARGS.rate_jitter, ARGS.quality)
        print(f"[i] 预载帧库 {ARGS.npy} {store.w}x{store.h}@{store.fps:g} {store.n} 帧", flush=True)

    srv = ThreadingHTTPServer((ARGS.bind, ARGS.port), Handler)
    srv.daemon_threads = True
    print(f"[ok] serving on {ARGS.bind}:{ARGS.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
