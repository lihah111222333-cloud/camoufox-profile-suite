#!/usr/bin/env bash
set -euo pipefail

LOG_DIR="/tmp/facecam"
DAEMON_PID_FILE="$LOG_DIR/live-daemon.pid"
CAP_PID_FILE="$LOG_DIR/camcapture.pid"

stop_pid_file() {
  local label="$1"
  local pf="$2"
  if [[ -f "$pf" ]]; then
    local pid
    pid="$(tr -d '[:space:]' < "$pf" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      echo "[stop_live] Stopping $label (pid=$pid)..."
      kill -TERM "$pid" 2>/dev/null || true
      for ((i=0; i<20; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    fi
    rm -f "$pf"
  fi
}

stop_pid_file "live-daemon" "$DAEMON_PID_FILE"
stop_pid_file "CamCapture" "$CAP_PID_FILE"

# Also stop any stray CamCapture / daemon.py processes started without pid files
pkill -TERM -x CamCapture 2>/dev/null || true
pkill -TERM -f "camera/live/daemon\.py" 2>/dev/null || true

echo "[stop_live] Stopped CamCapture and live-daemon."
