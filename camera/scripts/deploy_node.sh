#!/usr/bin/env bash
# 在任意 TP4 / DGX Spark 节点上部署 facecam 帧流服务（幂等，无 sudo）。
#
# 用法:
#   bash deploy_node.sh [--gpu] [--port 8089] [--workspace ~/facecam]
#
# 做的事:
#   1. 建工作目录 + venv，装 numpy/opencv（--gpu 时再装 onnxruntime-gpu + cuDNN 并修 libcudnn.so shim）
#   2. 生成单图微动帧库（若不存在）
#   3. setsid 拉起 serve.py（只绑 127.0.0.1，外网一律走 SSH 反向隧道）
#   4. 生成/打印隧道公钥，供 vpn1 侧授权
set -euo pipefail

GPU=0
PORT=8089
WS="$HOME/facecam"
while [ $# -gt 0 ]; do
  case "$1" in
    --gpu) GPU=1; shift ;;
    --port) PORT="$2"; shift 2 ;;
    --workspace) WS="$2"; shift 2 ;;
    *) echo "未知参数 $1"; exit 2 ;;
  esac
done

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$WS"
cp -f "$SRC_DIR"/*.py "$SRC_DIR"/render_driving.sh "$WS"/ 2>/dev/null || true

cd "$WS"

# ---- 1. venv ----
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
fi
if ! .venv/bin/python -c "import cv2, numpy" >/dev/null 2>&1; then
  .venv/bin/pip -q install -U pip wheel
  .venv/bin/pip -q install numpy opencv-python-headless
fi

if [ "$GPU" = "1" ]; then
  if ! .venv/bin/python -c "import onnxruntime" >/dev/null 2>&1; then
    .venv/bin/pip -q install onnxruntime-gpu==1.32.0 nvidia-cudnn-cu13 onnx
  fi
  # cuDNN wheel 只提供 libcudnn.so.9，ORT 要 dlopen libcudnn.so -> 建 shim
  CN="$(pwd)/.venv/lib/python3.12/site-packages/nvidia/cudnn/lib"
  if [ -d "$CN" ]; then
    mkdir -p shim
    for f in "$CN"/*.so.9; do ln -sf "$f" "shim/$(basename "$f")"; done
    ln -sf "$CN/libcudnn.so.9" shim/libcudnn.so
  fi
  cat > env.sh <<EOF
export PATH=/usr/local/cuda-13.0/bin:\$PATH
export LD_LIBRARY_PATH=$CN:$(pwd)/shim:/usr/local/cuda-13.0/lib64:\${LD_LIBRARY_PATH:-}
EOF
  echo "[i] GPU 环境写入 $WS/env.sh（source 后 ORT 走 CUDAExecutionProvider）"
fi

# ---- 2. 帧库 ----
if [ ! -f still.npy ]; then
  if [ ! -f source.jpg ]; then
    .venv/bin/python - <<'PY'
import cv2, numpy as np
img = np.full((1080, 1440, 3), 35, np.uint8)
cv2.ellipse(img, (720, 560), (300, 380), 0, 0, 360, (165, 175, 215), -1)
cv2.circle(img, (610, 470), 46, (25, 25, 25), -1)
cv2.circle(img, (830, 470), 46, (25, 25, 25), -1)
cv2.ellipse(img, (720, 700), (95, 40), 0, 0, 180, (55, 55, 75), 10)
cv2.imwrite("source.jpg", img)
PY
  fi
  .venv/bin/python one_image_motion.py --img source.jpg --out still.npy --sec 20 --fps 30 --size 1280x720
fi

# ---- 3. 服务 ----
pkill -f "[s]erve\.py --npy" 2>/dev/null || true
sleep 1
if [ -f env.sh ]; then
  setsid -f bash -c ". ./env.sh && exec .venv/bin/python serve.py --npy still.npy --port $PORT --bind 127.0.0.1" \
    > serve.log 2>&1
else
  setsid -f .venv/bin/python serve.py --npy still.npy --port "$PORT" --bind 127.0.0.1 > serve.log 2>&1
fi
sleep 3
echo "[i] health: $(curl -s --max-time 5 "http://127.0.0.1:$PORT/health" || echo FAILED)"

# ---- 4. 隧道密钥 ----
KEY="$HOME/.ssh/id_ed25519_vcamtunnel"
[ -f "$KEY" ] || ssh-keygen -t ed25519 -N "" -C "facecam-tunnel@$(hostname)" -f "$KEY" -q
echo "[i] 隧道公钥（授权到 vpn1 时用 permitlisten=127.0.0.1:19090）:"
cat "$KEY.pub"
