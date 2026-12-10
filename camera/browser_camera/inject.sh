#!/usr/bin/env bash
# 把伪摄像头直接注入 AdsPower 的 SunBrowser —— 不需要 OBS、不需要装驱动。
#
# 原理：AdsPower 的本地 API `/api/v1/browser/start` 支持 launch_args（JSON 数组），
# 它会把参数并进 Chromium 启动命令行（app.asar 里 mergeBrowserArgs(launchArgs) 已确认）。
# 于是用 Chromium 原生的采集替换开关：
#   --use-fake-device-for-media-stream            启用替代采集设备
#   --use-file-for-fake-video-capture=FILE        用文件当摄像头（只认 .y4m / .mjpeg）
#   --use-fake-ui-for-media-stream                自动授权，不弹权限框
#
# 用法:
#   ADS_KEY=xxxx ADS_USER=yyy bash inject.sh            # 启动并注入
#   ADS_KEY=xxxx ADS_USER=yyy ADS_STOP=1 bash inject.sh # 关闭该环境
#
# 拿 api-key：AdsPower 客户端 → 设置/API 面板 → 复制 API Key。
set -euo pipefail

API="${ADS_API:-http://127.0.0.1:50325}"
KEY="${ADS_KEY:?需要 ADS_KEY（AdsPower 的 API Key）}"
USER_ID="${ADS_USER:?需要 ADS_USER（环境 user_id）}"
CAM="${ADS_CAM:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/fake_cam.mjpeg}"

[ -f "$CAM" ] || { echo "[err] 找不到伪摄像头文件: $CAM"; exit 2; }

if [ "${ADS_STOP:-0}" = "1" ]; then
  curl -s "$API/api/v1/browser/stop?user_id=$USER_ID&api-key=$KEY" ; echo
  exit 0
fi

# launch_args 必须是 JSON 数组字符串，URL 里要转义
ARGS_JSON=$("${PYTHON:-python3}" - "$CAM" <<'PY'
import json, sys
cam = sys.argv[1]
print(json.dumps([
    "--use-fake-device-for-media-stream",
    "--use-fake-ui-for-media-stream",
    f"--use-file-for-fake-video-capture={cam}",
]))
PY
)
ENC=$("${PYTHON:-python3}" - "$ARGS_JSON" <<'PY'
import sys, urllib.parse
print(urllib.parse.quote(sys.argv[1], safe=""))
PY
)

echo "[i] 摄像头文件: $CAM"
echo "[i] launch_args: $ARGS_JSON"
RESP=$(curl -s --max-time 60 "$API/api/v1/browser/start?user_id=$USER_ID&api-key=$KEY&launch_args=$ENC")
echo "$RESP" | "${PYTHON:-python3}" -c '
import sys, json
d = json.load(sys.stdin)
print("code:", d.get("code"), d.get("msg"))
data = d.get("data") or {}
for k in ("ws", "puppeteer", "selenium", "webdriver"):
    if data.get(k):
        print(f"{k}: {data[k]}")
'
