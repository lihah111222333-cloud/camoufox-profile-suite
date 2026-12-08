#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sms —— phone-edge 后台标准 CLI（替代早期的 bash 版本）。

设计要点：
  · 所有请求体用 Python 构造并 `json.dumps`，再直接交给 urllib —— 不再经过 shell，
    从根上消除「请求体不是合法 JSON」这类转义事故（服务端日志里 7 次 400 就是这个）。
  · token 固定 24h、不续期；401 自动重登，登录失败给出明确原因。
  · 建批后会盯任务到结果稳定（sent_sms 之后仍要复查一次，国际号常见假成功）。
  · 发送按国家轮换，全部失败才返回非 0。

用法：
  sms status | countries | tunnels [n] | devices [n] [cc] | candidates [n]
  sms proxies [--country CC] | proxy --sn SN [--verify]
  sms new --country VN [--count N]
  sms start|stop|del --sn SN
  sms egress --sn SN [--spec v4|v6|prefer_v4|auto]
  sms tasks [n] | messages [n] [phone] | code <phone>
  sms send --to +2348... --text "..." [--channel SMS] [--country ID] [--countries ID,PH,VN]
           [--attempts N] [--dry-run] [--json]
  sms post <path> '<json>'      # 仍支持直接调接口（body 由 Python 校验）
  sms api <path>                # GET
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("PHONE_EDGE_BASE", "http://127.0.0.1:18080").rstrip("/")
TOKEN_FILE = os.environ.get("SMS_TOKEN_FILE", os.path.expanduser("~/.cache/sms.token"))
ENV_FILE = os.environ.get("SMS_ENV_FILE", "/etc/phone-edge/phone-edge.env")
TIMEOUT = int(os.environ.get("SMS_TIMEOUT", "40"))


class ApiError(RuntimeError):
    def __init__(self, message, status=0, code=None, body=None,
                 kind=None, hint=None, retry_after_sec=0,
                 http_status=None, body_snippet=None, edge_error=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body
        self.kind = kind
        self.hint = hint
        self.retry_after_sec = int(retry_after_sec or 0)
        self.http_status = http_status
        self.body_snippet = body_snippet
        self.edge_error = edge_error


def die(msg, code=1):
    print("sms: %s" % msg, file=sys.stderr)
    sys.exit(code)


def read_env():
    """读 /etc/phone-edge/phone-edge.env（权限 0640 root:phone-edge，ubuntu 在组里；否则走 sudo -n）。"""
    user = pw = ""
    try:
        with open(ENV_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("EDGE_USERNAME="):
                    user = line.split("=", 1)[1].strip()
                elif line.startswith("EDGE_PASSWORD="):
                    pw = line.split("=", 1)[1].strip()
    except OSError:
        import subprocess

        try:
            out = subprocess.run(
                ["sudo", "-n", "cat", ENV_FILE], capture_output=True, text=True, timeout=10
            ).stdout
            for line in out.splitlines():
                if line.startswith("EDGE_USERNAME="):
                    user = line.split("=", 1)[1].strip()
                elif line.startswith("EDGE_PASSWORD="):
                    pw = line.split("=", 1)[1].strip()
        except Exception:
            pass
    return user, pw


def http(method, path, body=None, token=None, timeout=TIMEOUT):
    url = BASE + path
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    resp_headers = {}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        status = exc.code
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
    except urllib.error.URLError as exc:
        raise ApiError("连不上 %s（%s）" % (url, exc.reason), code="unreachable")
    try:
        payload = json.loads(raw) if raw.strip() else None
    except json.JSONDecodeError:
        payload = {"raw": raw[:400]}
    edge_error = resp_headers.get("x-edge-error")
    if status >= 400:
        p = payload if isinstance(payload, dict) else {}
        msg = p.get("error") or p.get("message") or "HTTP %s" % status
        # 非 2xx 先看 kind（login/upstream/timeout/edge/backend）；后台自己的 JSON 报错原样透传，
        # 只在响应头 X-Edge-Error 标 backend。
        raise ApiError(
            str(msg),
            status=status,
            code=p.get("code"),
            body=payload,
            kind=p.get("kind") or edge_error,
            hint=p.get("hint"),
            retry_after_sec=p.get("retry_after_sec", 0),
            http_status=p.get("http_status"),
            body_snippet=p.get("body_snippet"),
            edge_error=edge_error,
        )
    return payload


def login():
    user, pw = read_env()
    if not user or not pw:
        raise ApiError("取不到账号密码（%s）" % ENV_FILE, code="no_credentials")
    payload = http("POST", "/api/v1/frontend/auth/login", {"username": user, "password": pw})
    token = (payload or {}).get("token")
    if not token:
        raise ApiError("登录未返回 token", code="login_failed", body=payload)
    os.makedirs(os.path.dirname(TOKEN_FILE), exist_ok=True)
    with open(TOKEN_FILE, "w", encoding="utf-8") as fh:
        fh.write(token)
    os.chmod(TOKEN_FILE, 0o600)
    return token, payload


def token(force=False):
    if not force:
        try:
            cached = open(TOKEN_FILE, encoding="utf-8").read().strip()
        except OSError:
            cached = ""
        if cached:
            try:
                http("GET", "/api/v1/frontend/auth/me", token=cached, timeout=15)
                return cached
            except ApiError as exc:
                if exc.status not in (401, 403):
                    raise
    return login()[0]


def describe_error(exc):
    """把 ApiError 转成一行可打日志的文本（kind / hint / retry_after 都带进去）。"""
    parts = []
    if exc.kind:
        parts.append("kind=%s" % exc.kind)
    if exc.hint:
        parts.append("hint=%s" % exc.hint)
    if exc.retry_after_sec:
        parts.append("retry_after=%ss" % exc.retry_after_sec)
    msg = str(exc)
    return (" ".join(parts) + " " + msg).strip() if parts else msg


def api(method, path, body=None):
    """带 401 重登的标准调用；非 2xx 先看 kind，retry_after_sec>0 就按它等一次。"""
    tok = token()
    try:
        return http(method, path, body, token=tok)
    except ApiError as exc:
        if exc.status in (401, 403):
            tok = token(force=True)
            return http(method, path, body, token=tok)
        if exc.retry_after_sec and exc.retry_after_sec > 0:
            time.sleep(exc.retry_after_sec)
            return http(method, path, body, token=tok)
        raise


# ----------------------------------------------------------------- 输出工具
def print_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def as_items(payload, key=None):
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    if key and isinstance(payload.get(key), list):
        return payload[key]
    for k in ("items", "tasks", "messages", "devices", "countries", "commands", "groups"):
        if isinstance(payload.get(k), list):
            return payload[k]
    return []


def cmd_status(args):
    health = "?"
    try:
        health = http("GET", "/healthz", timeout=10)
    except Exception:
        health = "unreachable"
    me = api("GET", "/api/v1/frontend/auth/me")
    print("healthz: %s" % health)
    print_json(me)


def cmd_countries(args):
    rows = as_items(api("GET", "/api/v1/sms/sendable-countries"), "countries")
    rows.sort(key=lambda r: -(r.get("count") or 0))
    for r in rows:
        print("%-3s total=%5s online=%4s" % (r.get("country_code") or "--", r.get("count"), r.get("online_count", 0)))


def cmd_tunnels(args):
    limit = args.limit or 20
    payload = api("GET", "/api/v1/frontend/tunnels?limit=%d" % limit)
    rows = as_items(payload, "items")
    print("total=%s" % (payload.get("total_count", len(rows)) if isinstance(payload, dict) else len(rows)))
    for r in rows:
        print("%-14s status=%-8s relay_ok=%-5s online=%s entry=%s" % (
            r.get("sn"), r.get("status"), r.get("relay_ok"), r.get("device_online"),
            r.get("scanner_entry") or "-"))


def cmd_devices(args):
    q = "/api/v1/frontend/devices?limit=%d" % (args.limit or 20)
    if args.country:
        q += "&country=" + urllib.parse.quote(args.country)
    payload = api("GET", q)
    rows = as_items(payload, "items")
    print("total=%s" % (payload.get("total_count", len(rows)) if isinstance(payload, dict) else len(rows)))
    for r in rows:
        print("%-14s %-3s online=%-5s sim=%-16s ip=%s" % (
            r.get("device_number"), r.get("country_code"), r.get("online"),
            r.get("sim_phone_number") or r.get("phone_number") or "-", r.get("ip") or "-"))


def cmd_candidates(args):
    q = "/api/v1/frontend/tunnels/device-candidates?limit=%d&online=1&exclude_has_tunnel=1&exclude_precious=0" % (args.limit or 20)
    rows = as_items(api("GET", q), "items")
    print("count=%d" % len(rows))
    for r in rows:
        print("%-14s %-3s online=%s precious=%s" % (r.get("sn"), r.get("country_code"), r.get("online"), r.get("precious")))


def is_running(d):
    """status=="running" 且 relay_ok!=false 才算可用；last_running 只代表设备上引擎活着。"""
    return d.get("status") == "running" and d.get("relay_ok") is not False


def proxy_entry(sn):
    d = api("GET", "/api/v1/frontend/tunnels/" + sn)
    # 拿代理直接用后台拼好的 scanner_entry（socks5h://scanner+<SN>:<口令>@relay.cnetios.cc:11001），
    # 不再按 host/entry_port 自己拼。
    return d.get("scanner_entry"), d


def cmd_proxies(args):
    sns = [r.get("sn") for r in as_items(api("GET", "/api/v1/frontend/tunnels?limit=200"), "items")]
    for sn in sns:
        if not sn:
            continue
        try:
            entry, d = proxy_entry(sn)
        except ApiError:
            continue
        if entry and is_running(d):
            print("%s online=%s %s" % (sn, d.get("device_online"), entry))


def cmd_proxy(args):
    entry, d = proxy_entry(args.sn)
    if not entry:
        die("%s 无隧道或无 scanner 口令" % args.sn)
    print(entry)
    if args.verify:
        import subprocess

        out = subprocess.run(["curl", "-s", "-m", "15", "--proxy", entry, "https://api.ipify.org"],
                             capture_output=True, text=True).stdout.strip()
        print("exit: %s" % (out or "fail"))


def wait_tunnel_running(sn, timeout=120, interval=5):
    """建隧道后轮询到 status==running（且 relay_ok!=false），返回 scanner_entry。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        d = api("GET", "/api/v1/frontend/tunnels/" + sn)
        if is_running(d) and d.get("scanner_entry"):
            return d.get("scanner_entry")
        time.sleep(interval)
    return None


def cmd_new(args):
    cand = as_items(api("GET", "/api/v1/frontend/tunnels/device-candidates?limit=60&online=1&exclude_has_tunnel=1&exclude_precious=0"), "items")
    want = (args.country or "VN").upper()
    sns = [r.get("sn") for r in cand if (r.get("country_code") or "").upper() == want and r.get("online")][: args.count or 1]
    if not sns:
        die("没有 %s 的在线候选设备" % want)
    # 只传 sns：中继/端口/TTL 走服务端默认，不再传 port / remote_port。
    res = api("POST", "/api/v1/frontend/tunnels/batch", {"sns": sns})
    print("created=%s exists=%s failed=%s" % (res.get("created"), res.get("exists"), res.get("failed")), file=sys.stderr)
    for w in res.get("warnings") or []:
        print("warning: %s" % w, file=sys.stderr)
    for sn in sns:
        entry = wait_tunnel_running(sn)
        if entry:
            print("%s running %s" % (sn, entry))
        else:
            print("%s 未等到 running" % sn, file=sys.stderr)


def cmd_tunnel_action(args):
    if args.action == "del":
        print_json(api("DELETE", "/api/v1/frontend/tunnels/" + args.sn))
    else:
        print_json(api("POST", "/api/v1/frontend/tunnels/%s/status" % args.sn,
                       {"act": "stop" if args.action == "stop" else "start"}))


def cmd_egress(args):
    print_json(api("POST", "/api/v1/frontend/tunnels/%s/egress" % args.sn, {"spec": args.spec or "v4"}))


def cmd_tasks(args):
    print_json(api("GET", "/api/v1/sms/tasks?limit=%d" % (args.limit or 10)))


def cmd_messages(args):
    q = "/api/v1/sms/messages?limit=%d" % (args.limit or 10)
    if args.phone:
        q += "&phone=" + urllib.parse.quote(args.phone)
    print_json(api("GET", q))


def extract_code(text):
    import re

    if not text:
        return None
    m = re.search(r"G-(\d{6})", text)
    if m:
        return m.group(1)
    m = re.search(r"(?<!\d)(\d{6})(?!\d)", text)
    return m.group(1) if m else None


def cmd_code(args):
    payload = api("GET", "/api/v1/sms/messages?limit=10&phone=" + urllib.parse.quote(args.phone))
    codes = []
    for r in as_items(payload, "messages"):
        text = r.get("message_text") or r.get("text") or ""
        code = extract_code(text)
        if code:
            codes.append({"code": code, "text": text[:80], "at": r.get("created_at")})
    print_json({"code": codes[0]["code"] if codes else None, "latest": codes[0] if codes else None, "count": len(codes)})


# --------------------------------------------------------------- 发送（核心）
def list_sendable(country):
    """按国家列出可用于 SMS 的设备（有本机 SIM 号 +在线），按后台给出的顺序。"""
    q = "/api/v1/sms/sendable-devices?limit=100"
    if country:
        q += "&country=" + urllib.parse.quote(country)
    rows = as_items(api("GET", q), "devices")
    out = []
    for r in rows:
        if not r.get("sim_phone_number") or not r.get("online") or r.get("frozen"):
            continue
        if country and (r.get("country_code") or "").upper() != country.upper():
            continue
        out.append({
            "device_id": str(r.get("device_id")),
            "device_number": r.get("device_number"),
            "sim": r.get("sim_phone_number"),
        })
    return out


def build_campaign(number, body, cc, tag, device_ids=None):
    payload = {
        "name": "verify-%s-%s" % (number, tag),
        "group_ids": [],
        "device_ids": list(device_ids or []),
        "to_numbers_raw": number,
        "text_variants": [body],
        "sender_mode": "distribute",
        "text_mode": "rotate",
        "service_center": os.environ.get("SMS_CHANNEL", "SMS"),
        "hide_mode": 0,
        "hide_wait_min": 1,
        "send_gap_sec": 0,
    }
    # 注意：钉了具体设备就不要再带 country_codes —— 两者同时出现后台会判 no_sendable_devices。
    if device_ids:
        payload["country_codes"] = []
        payload["default_country_code"] = ""
    elif cc:
        payload["country_codes"] = [cc]
        payload["default_country_code"] = cc
    else:
        payload["country_codes"] = []
        payload["default_country_code"] = ""
    return payload


TERMINAL_OK = {"delivered", "sent", "success"}
TERMINAL_FAIL = {"failed", "error", "rejected"}


def latest_task():
    """取最新一条任务，并解析「发送回执」。

    回执字段：status（pending/dispatched/delivered/failed）、result_code（0 成功 / 1 失败）、
    result_message（JSON，含 reason 如 smc_unreachable、steps、via）。`sent_sms` 只表示交到电台，
    必须等 status 落到终态才算数。
    """
    payload = api("GET", "/api/v1/sms/tasks?limit=1")
    rows = as_items(payload, "tasks")
    if not rows:
        return {}
    t = rows[0]
    msg = str(t.get("result_message") or "")
    status = (t.get("status") or "").lower()
    code = t.get("result_code")
    receipt = None
    try:
        receipt = json.loads(msg) if msg.startswith("{") else None
    except json.JSONDecodeError:
        receipt = None
    terminal_ok = status in TERMINAL_OK and (code in (0, None)) and not (
        receipt and receipt.get("status", "").startswith("fail"))
    terminal_fail = status in TERMINAL_FAIL or code == 1 or (
        receipt and str(receipt.get("status", "")).startswith("fail"))
    return {
        "raw": t,
        "status": status,
        "result_code": code,
        "device": t.get("device_number"),
        "sender": t.get("sender_phone"),
        "to": t.get("to_number"),
        "reason": (receipt or {}).get("reason") or (receipt or {}).get("status"),
        "terminal": terminal_ok or terminal_fail,
        "sent": terminal_ok,
        "failed": terminal_fail,
    }


def cmd_send(args):
    number = args.to
    body = args.text
    if not number or not body:
        die("用法: sms send --to <号码> --text \"<内容>\" [--countries ID,PH,VN] [--dry-run]")

    pool = [c.strip().upper() for c in (args.countries or args.country or "ID,PH,KH,TH,AR,VN").split(",") if c.strip()]
    pool.append(None)  # 最后一轮不限制国家

    if args.dry_run:
        payload = build_campaign(number, body, pool[0], "dry")
        print_json(api("POST", "/api/v1/sms/campaigns/preview", payload))
        return 0

    # 一台一台发：每次只钉一台设备，发完必须等到回执终态，再决定是否换下一台
    plan = []
    for cc in pool:
        if cc is None:
            continue
        for dev in list_sendable(cc):
            plan.append((cc, dev))
    if not plan:
        die("目标国家里没有带 SIM 且在线的可发设备")

    attempts = args.attempts or len(plan)
    tried = 0
    for i, (cc, dev) in enumerate(plan, start=1):
        if tried >= attempts:
            break
        tried += 1
        # 不钉设备：后台对「1 个号码」只会生成 1 条任务并派给 1 台设备，
        # 天然就是「一次一台」；钉 device_ids 反而会因设备状态被判 no_sendable_devices。
        payload = build_campaign(number, body, cc, "%d%02d" % (int(time.time()) % 10000, i))
        try:
            created = api("POST", "/api/v1/sms/campaigns", payload)
        except ApiError as exc:
            print("device %s (%s) 建批失败: %s %s" % (dev["device_number"], cc, exc.code or exc.status, exc), file=sys.stderr)
            continue
        print("第 %d 轮 %s（候选 %s，sim=%s）campaign=%s" % (
            i, cc, dev["device_number"], dev["sim"], str((created or {}).get("id"))[:14]), file=sys.stderr)
        # 30 秒内拿不到回执就换下一台（用户定的规则）
        for wait in range(4):
            time.sleep(6 if wait == 0 else 8)
            task = latest_task()
            if task.get("sent"):
                # 回执会二次翻转：delivered → failed(smc_unreachable)，必须复核
                time.sleep(15)
                again = latest_task()
                if again.get("failed"):
                    print("  → 回执复核转 failed（%s），换下一台" % (again.get("reason") or again.get("status")), file=sys.stderr)
                    break
                print("  → 回执 delivered 且稳定（result_code=%s）" % task.get("result_code"), file=sys.stderr)
                if args.json:
                    print_json({"ok": True, "device": dev["device_number"], "country": cc,
                                "receipt": {"status": task.get("status"), "result_code": task.get("result_code")}})
                else:
                    print("OK")
                return 0
            if task.get("failed"):
                print("  → 回执 failed（%s），换下一台" % (task.get("reason") or task.get("status")), file=sys.stderr)
                break
    print("FAILED: %d 台都没拿到 delivered 回执" % tried, file=sys.stderr)
    return 1


def cmd_receipt(args):
    if args.task_id:
        payload = api("GET", "/api/v1/sms/tasks?limit=50")
        rows = [r for r in as_items(payload, "tasks") if str(r.get("task_id")) == args.task_id or str(r.get("id")) == args.task_id]
        print_json(rows[0] if rows else {"error": "not found"})
        return 0
    task = latest_task()
    print_json({k: task.get(k) for k in ("status", "result_code", "reason", "device", "sender", "to", "terminal", "sent", "failed")})
    return 0


def cmd_post(args):
    try:
        body = json.loads(args.json) if args.json else {}
    except json.JSONDecodeError as exc:
        die("JSON 非法: %s" % exc)
    print_json(api("POST", args.path, body))


def cmd_api(args):
    print_json(api("GET", args.path))


def main(argv):
    p = argparse.ArgumentParser(prog="sms", description="phone-edge 后台 CLI")
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("countries").set_defaults(func=cmd_countries)

    t = sub.add_parser("tunnels"); t.add_argument("limit", nargs="?", type=int); t.set_defaults(func=cmd_tunnels)
    d = sub.add_parser("devices"); d.add_argument("limit", nargs="?", type=int); d.add_argument("country", nargs="?"); d.set_defaults(func=cmd_devices)
    c = sub.add_parser("candidates"); c.add_argument("limit", nargs="?", type=int); c.set_defaults(func=cmd_candidates)

    pr = sub.add_parser("proxies"); pr.add_argument("--country"); pr.set_defaults(func=cmd_proxies)
    px = sub.add_parser("proxy"); px.add_argument("--sn", required=True); px.add_argument("--verify", action="store_true"); px.set_defaults(func=cmd_proxy)

    n = sub.add_parser("new"); n.add_argument("--country", default="VN"); n.add_argument("--count", type=int, default=1); n.set_defaults(func=cmd_new)

    for act in ("start", "stop", "del"):
        s = sub.add_parser(act); s.add_argument("--sn", required=True)
        s.set_defaults(func=cmd_tunnel_action, action=act)

    e = sub.add_parser("egress"); e.add_argument("--sn", required=True); e.add_argument("--spec"); e.set_defaults(func=cmd_egress)

    tk = sub.add_parser("tasks"); tk.add_argument("limit", nargs="?", type=int); tk.set_defaults(func=cmd_tasks)
    ms = sub.add_parser("messages"); ms.add_argument("limit", nargs="?", type=int); ms.add_argument("phone", nargs="?"); ms.set_defaults(func=cmd_messages)
    cd = sub.add_parser("code"); cd.add_argument("phone"); cd.set_defaults(func=cmd_code)

    sd = sub.add_parser("send")
    sd.add_argument("--to", required=True)
    sd.add_argument("--text", required=True)
    sd.add_argument("--country")
    sd.add_argument("--countries")
    sd.add_argument("--channel", default="SMS")
    sd.add_argument("--attempts", type=int)
    sd.add_argument("--dry-run", action="store_true")
    sd.add_argument("--json", action="store_true")
    sd.set_defaults(func=cmd_send)

    rc = sub.add_parser("receipt"); rc.add_argument("task_id", nargs="?"); rc.set_defaults(func=cmd_receipt)

    ps = sub.add_parser("post"); ps.add_argument("path"); ps.add_argument("json", nargs="?"); ps.set_defaults(func=cmd_post)
    ap = sub.add_parser("api"); ap.add_argument("path"); ap.set_defaults(func=cmd_api)

    args = p.parse_args(argv)
    if not getattr(args, "func", None):
        p.print_help()
        return 2
    try:
        rc = args.func(args)
        return rc or 0
    except ApiError as exc:
        die(describe_error(exc))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
