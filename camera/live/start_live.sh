#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_PATH="${CAMCAPTURE_APP_PATH:-$HOME/Library/Application Support/Camoufox/capture/CamCapture.app}"
BRIDGE_PORT="${CAMCAPTURE_PORT:-18766}"
DAEMON_PORT="${FACESWAP_PORT:-18765}"
SOURCE_FACE="${FACESWAP_SOURCE_FACE:-/Users/mima0000/Downloads/face.jpg}"
PYTHON_BIN="${FACESWAP_PYTHON:-$HOME/faceswap/venv/bin/python}"
WAIT_SEC="${CAMCAPTURE_WAIT_SEC:-5}"
LOG_DIR="/tmp/facecam"
CAP_LOG="$LOG_DIR/camcapture.log"
DAEMON_LOG="$LOG_DIR/live-daemon.log"
DAEMON_PID_FILE="$LOG_DIR/live-daemon.pid"

mkdir -p "$LOG_DIR"

# 0. Build CamCapture.app once if missing (idempotent; skips resign when unchanged)
if [[ ! -d "$APP_PATH" ]]; then
  echo "[start_live] CamCapture.app 未安装，正在构建到 $APP_PATH ..."
  bash "$SCRIPT_DIR/bridge/build.sh"
fi

is_port_open() {
  local port="$1"
  nc -z 127.0.0.1 "$port" >/dev/null 2>&1
}

# 1. Start CamCapture.app via LaunchServices (detached from host TCC tree)
if is_port_open "$BRIDGE_PORT"; then
  echo "[start_live] CamCapture 已在运行 (127.0.0.1:$BRIDGE_PORT)"
else
  echo "[start_live] 启动独立采集器: open -a \"$APP_PATH\""
  open -a "$APP_PATH"

  # 2. Poll READY up to WAIT_SEC seconds
  ready=0
  for ((i=0; i<WAIT_SEC*5; i++)); do
    if is_port_open "$BRIDGE_PORT" && grep -q "READY port=$BRIDGE_PORT" "$CAP_LOG" 2>/dev/null; then
      ready=1
      break
    fi
    if grep -q "^DENIED " "$CAP_LOG" 2>/dev/null; then
      echo "[start_live] 错误：CamCapture 摄像头权限被拒：" >&2
      cat "$CAP_LOG" >&2
      echo "[start_live] 建议：到「系统设置 → 隐私与安全性 → 摄像头」勾选 CamCapture，或先在面板切回 pack（预生成帧）模式。" >&2
      exit 3
    fi
    sleep 0.2
  done

  if [[ "$ready" -ne 1 ]]; then
    echo "[start_live] 错误：等待 CamCapture READY 超时 (${WAIT_SEC}s)。最近日志：" >&2
    cat "$CAP_LOG" 2>/dev/null >&2 || true
    echo "[start_live] 若系统正弹出「CamCapture 想访问相机」，请点「允许」后重试；或先回退到 pack（预生成帧）模式。" >&2
    exit 3
  fi
fi

CAP_READY_LINE="$(grep 'READY port=' "$CAP_LOG" 2>/dev/null | tail -n 1 || echo "READY port=$BRIDGE_PORT")"
echo "[start_live] 采集器状态: $CAP_READY_LINE"

# 3. Start faceswap daemon consuming tcp://127.0.0.1:18766
if curl -fsS --max-time 1 "http://127.0.0.1:$DAEMON_PORT/health" >/dev/null 2>&1; then
  echo "[start_live] 换脸 daemon 已在运行 (127.0.0.1:$DAEMON_PORT)"
else
  echo "[start_live] 启动换脸 daemon (--frames-from tcp://127.0.0.1:$BRIDGE_PORT)..."
  nohup "$PYTHON_BIN" "$SCRIPT_DIR/daemon.py" \
    --frames-from "tcp://127.0.0.1:$BRIDGE_PORT" \
    --source-face "$SOURCE_FACE" \
    --port "$DAEMON_PORT" \
    --width 1280 --height 720 --fps 30 --hf-weight 0.60 \
    --pid-file "$DAEMON_PID_FILE" \
    >"$DAEMON_LOG" 2>&1 </dev/null &

  daemon_ok=0
  for ((i=0; i<60; i++)); do
    if curl -fsS --max-time 1 "http://127.0.0.1:$DAEMON_PORT/health" >/dev/null 2>&1; then
      daemon_ok=1
      break
    fi
    sleep 0.25
  done

  if [[ "$daemon_ok" -ne 1 ]]; then
    echo "[start_live] 错误：换脸 daemon 启动失败，最近日志：" >&2
    tail -n 30 "$DAEMON_LOG" 2>/dev/null >&2 || true
    exit 1
  fi
fi

# Give daemon 1.5s to measure steady FPS
sleep 1.5
HEALTH_JSON="$(curl -fsS --max-time 2 "http://127.0.0.1:$DAEMON_PORT/health")"
echo "[start_live] daemon 状态: $HEALTH_JSON"
"$PYTHON_BIN" - "$HEALTH_JSON" <<'PY'
import json, sys
h = json.loads(sys.argv[1])
st = h.get("stageMs") or {}
print(
    f"[start_live] 当前 FPS={h.get('measuredFps')} | "
    f"e2e p50/p95={h.get('e2eP50Ms')}/{h.get('e2eP95Ms')}ms | "
    f"bridge={st.get('bridge')}ms det={st.get('detect_align')}ms "
    f"swap={st.get('swap')}ms blend={st.get('blend')}ms "
    f"encode={st.get('encode')}ms transport={st.get('transport')}ms"
)
PY
