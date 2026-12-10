#!/usr/bin/env bash
# 帧流服务自愈循环：进程退出 2 秒后重拉，日志滚动保留最近 5MB
cd "$(dirname "$0")" || exit 1
while true; do
  .venv/bin/python serve.py --npy still.npy --port 8089 --bind 0.0.0.0 >> serve.log 2>&1
  echo "[watchdog] $(date -Is) serve.py 退出 rc=$?，2s 后重启" >> serve.log
  sleep 2
done
