#!/usr/bin/env bash
# 一张源脸图 -> 会动的成片视频（档位 2：真表情/真眨眼）
#
# 原理：驱动视频只提供「运动」（头姿、表情、眨眼、口型），身份完全来自 --source 单图。
# 所以手里没有真人素材时，用任意正脸说话视频当 driving 即可，跑完把 driving 丢掉。
#
# 在 GB10 (spark-f2a2) 上跑：aarch64 + CUDA 13 + sm_121a
#   torch 2.14.1+cu130 与 onnxruntime-gpu 1.32.0 都有官方 aarch64 wheel
#
# 用法:
#   bash render_driving.sh setup                 # 一次性装环境（在 spark-f2a2 上）
#   bash render_driving.sh run SOURCE.jpg DRIVING.mp4 OUT.mp4
#   bash render_driving.sh realtime              # 摄像头实时版（speed.py）
set -euo pipefail

ROOT="${FACECAM_ROOT:-$HOME/facecam-build}"
REPO="$ROOT/LivePortrait"

cmd="${1:-help}"

case "$cmd" in
setup)
  export PATH=/usr/local/cuda-13.0/bin:$PATH
  export LD_LIBRARY_PATH=/usr/local/cuda-13.0/lib64:${LD_LIBRARY_PATH:-}
  sudo apt-get update -qq
  sudo apt-get install -y -qq ffmpeg git python3-venv build-essential cmake
  mkdir -p "$ROOT" && cd "$ROOT"
  [ -d "$REPO" ] || git clone --depth 1 https://github.com/KwaiVGI/LivePortrait.git
  cd "$REPO"
  python3 -m venv .venv
  source .venv/bin/activate
  pip install -U pip wheel
  # 关键：aarch64 上必须显式指定 cu130 索引，否则拿到 CPU 版 torch
  pip install torch==2.14.1 torchvision --index-url https://download.pytorch.org/whl/cu130
  pip install onnxruntime-gpu==1.32.0
  pip install -r requirements.txt || pip install -r requirements_base.txt
  # 预训练权重（约 2GB），走 HuggingFace 镜像可加速
  export HF_ENDPOINT="${HF_ENDPOINT:-https://hf-mirror.com}"
  huggingface-cli download KwaiVGI/LivePortrait --local-dir pretrained_weights \
      --exclude "*.git*" "README.md" 2>/dev/null || \
    python - <<'PY'
from huggingface_hub import snapshot_download
snapshot_download("KwaiVGI/LivePortrait", local_dir="pretrained_weights")
PY
  python - <<'PY'
import torch, onnxruntime as ort
print("torch", torch.__version__, "cuda", torch.cuda.is_available(), torch.cuda.get_device_name(0))
print("ort providers", ort.get_available_providers())
PY
  ;;

run)
  SRC="${2:?用法: run SOURCE.jpg DRIVING.mp4 OUT.mp4}"
  DRV="${3:?缺少 driving 视频}"
  OUT="${4:?缺少输出路径}"
  export PATH=/usr/local/cuda-13.0/bin:$PATH
  cd "$REPO" && source .venv/bin/activate
  # 512 分辨率 + 更细的眼部/嘴部重演，质量优先
  python inference.py \
      -s "$SRC" -d "$DRV" -o "$(dirname "$OUT")" \
      --flag_pickle \
      --output_format mp4 \
      --vgafps 30
  # 产物名由 LivePortrait 决定，统一改名为 OUT
  latest=$(ls -t "$(dirname "$OUT")"/*.mp4 | head -1)
  [ "$latest" != "$OUT" ] && mv -f "$latest" "$OUT"
  echo "[ok] $OUT"
  ;;

realtime)
  # 摄像头实时重演（低延迟模式），输出到 stdout 帧流或本机虚拟摄像头
  export PATH=/usr/local/cuda-13.0/bin:$PATH
  cd "$REPO" && source .venv/bin/activate
  python speed.py
  ;;

*)
  echo "用法: $0 {setup|run SOURCE.jpg DRIVING.mp4 OUT.mp4|realtime}"
  ;;
esac
