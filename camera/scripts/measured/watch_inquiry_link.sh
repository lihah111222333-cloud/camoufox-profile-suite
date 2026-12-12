#!/usr/bin/env bash
# 监听剪贴板里的 inquiry 链接，抓到立刻跑探针（A 级：走到采集步骤，不提交）
# 用法：bash camera/scripts/measured/watch_inquiry_link.sh [out_dir] [timeout_sec]
set -u
cd "$(dirname "$0")/../.." || exit 1
OUT="${1:-.tmp/persona-probe/run-live}"
SECS="${2:-300}"
WAIT="${3:-1800}"
deadline=$(( $(date +%s) + WAIT ))
echo "[watch] 等待剪贴板出现 inquiry 链接（最长 ${WAIT}s）..."
while [ "$(date +%s)" -lt "$deadline" ]; do
  url=$(pbpaste 2>/dev/null | tr -d '\r\n' | head -c 2000)
  case "$url" in
    *withpersona.com*|*claude.ai*|*claude.com*|*persona*)
      echo "[watch] captured: $url"
      node camera/scripts/measured/persona_probe.mjs --url "$url" --out "$OUT" --seconds "$SECS" --browser chrome
      exit 0
      ;;
  esac
  sleep 1
done
echo "[watch] timeout"
exit 1
