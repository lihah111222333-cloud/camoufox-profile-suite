// SPDX-License-Identifier: AGPL-3.0-or-later
// 摄像头接入面板：为单个环境选择摄像头来源（上传图片 / 远端帧源 / 关闭）+ 实时效果预览。
//
// 后端：desktop/server.mjs 的 GET|POST /api/camera/source（仅 loopback；?preview=1 回图片字节）
// 注入：fingerprint/src/camoufox/profile.js 的 bindContext 钩子，环境下次启动生效
// 一致性：只覆盖 getUserMedia，enumerateDevices 仍由 Camoufox 原生伪造，审计照旧通过

import { useCallback, useEffect, useRef, useState } from "react";

type Mode = "off" | "image" | "frames";

interface Summary {
    mode: "image" | "frames";
    fps?: number;
    size?: string;
    label?: string;
    url?: string;
    imageBytes?: number;
}

interface State {
    default: Summary | null;
    profiles: Record<string, Summary>;
}

interface Props {
    /** 环境名（profile.js 注入时按 name / profileName / id 匹配） */
    profile: string;
    /** 环境 id，作为备用键 */
    profileId?: string;
    readOnly?: boolean;
}

const LIVE_FEED_URL = 'http://192.168.3.10:29291/frame.jpg';
const MAX_W = 1280;
const MAX_H = 720;

const guideStyle: React.CSSProperties = { paddingTop: 7, color: "var(--text-dim)" };
const inputStyle: React.CSSProperties = {
    flex: "1 1 240px",
    minWidth: 200,
    padding: "7px 9px",
    borderRadius: 6,
    border: "1px solid var(--line)",
    background: "var(--bg)",
    color: "var(--text)",
    fontSize: 12
};
const btnStyle: React.CSSProperties = { padding: "6px 12px", fontSize: 12, whiteSpace: "nowrap" };

/** 上传前缩到 1280×720 内再转 JPEG，避免把原图整块塞进配置。 */
async function shrinkToDataUrl(file: File): Promise<{ dataUrl: string; width: number; height: number }> {
    const bitmap = await createImageBitmap(file);
    const scale = Math.min(1, MAX_W / bitmap.width, MAX_H / bitmap.height);
    const w = Math.max(1, Math.round(bitmap.width * scale));
    const h = Math.max(1, Math.round(bitmap.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("canvas 不可用");
    ctx.drawImage(bitmap, 0, 0, w, h);
    if (bitmap.close) bitmap.close();
    return { dataUrl: canvas.toDataURL("image/jpeg", 0.9), width: w, height: h };
}

export function CameraSource({ profile, profileId, readOnly = false }: Props) {
    const [state, setState] = useState<State | null>(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [saved, setSaved] = useState<string | null>(null);
    const [framesUrl, setFramesUrl] = useState("");
    const [localImage, setLocalImage] = useState<string | null>(null);
    const [previewUrl, setPreviewUrl] = useState<string | null>(null);
    const [live, setLive] = useState(false);
    const [gestureNote, setGestureNote] = useState<string | null>(null);
    const [previewError, setPreviewError] = useState<string | null>(null);
    const [selfcheck, setSelfcheck] = useState<{ ok: boolean; checkedAt?: string | null; failures?: string[]; realProbe?: string | null; lastRealProbe?: string | null } | null>(null);
    const [selfcheckToast, setSelfcheckToast] = useState<string | null>(null);
    const prevSelfcheckOkRef = useRef<boolean | null>(null);

    const canvasRef = useRef<HTMLCanvasElement | null>(null);
    const fileRef = useRef<HTMLInputElement | null>(null);

    // ---- 配置读取 ----
    const load = useCallback(async () => {
        try {
            const res = await fetch("/api/camera/source", { cache: "no-store" });
            const body = await res.json();
            if (!res.ok || body?.ok === false) throw new Error(body?.message || `HTTP ${res.status}`);
            setState({ default: body.default ?? null, profiles: body.profiles ?? {} });
            setError(null);
        } catch (e: any) {
            setError(e?.message || "读取摄像头配置失败");
        }
    }, []);

    useEffect(() => {
        void load();
    }, [load]);

    useEffect(() => {
        if (!profileId && !profile) return;
        let disposed = false;
        const poll = async () => {
            try {
                const q = new URLSearchParams();
                if (profileId) q.set("profileId", profileId);
                if (profile) q.set("profile", profile);
                const r = await fetch(`/api/camera/status?${q.toString()}`, { cache: "no-store" });
                const j = await r.json().catch(() => null);
                const sc = j?.selfcheck || j?.startup || null;
                if (!disposed && sc) {
                    setSelfcheck(sc);
                    if (sc.ok === false) {
                        if (prevSelfcheckOkRef.current !== false) {
                            const reason = Array.isArray(sc.failures) && sc.failures.length > 0
                                ? sc.failures.join(", ")
                                : "环境指纹自检异常";
                            setSelfcheckToast(`环境自检告警：${reason}`);
                        }
                    } else if (sc.ok === true) {
                        setSelfcheckToast(null);
                    }
                    prevSelfcheckOkRef.current = Boolean(sc.ok);
                }
            } catch {
                // ignore
            }
        };
        void poll();
        const timer = window.setInterval(poll, 10_000);
        return () => {
            disposed = true;
            window.clearInterval(timer);
        };
    }, [profile, profileId]);

    const lookup: Summary | null = state
        ? (state.profiles[profile] ?? (profileId ? state.profiles[profileId] : undefined) ?? state.default ?? null)
        : null;
    const own = Boolean(state && (state.profiles[profile] || (profileId && state.profiles[profileId])));
    const mode: Mode = (lookup?.mode as Mode) ?? "off";

    // 解析与站点一致的画布分辨率（如 "1280x720"），缺省 1280×720
    const [canvasW, canvasH] = (() => {
        const m = /^(\d+)\s*[x×]\s*(\d+)$/i.exec(String(lookup?.size || ""));
        if (m) {
            const w = Number(m[1]);
            const h = Number(m[2]);
            if (w > 0 && h > 0) return [w, h] as const;
        }
        return [MAX_W, MAX_H] as const;
    })();

    // 切换环境或切离图片模式时清掉本地临时上传图
    useEffect(() => {
        setLocalImage(null);
    }, [profile]);

    useEffect(() => {
        if (mode !== "image") setLocalImage(null);
    }, [mode]);

    // ---- 已存图片的缩略图 ----
    useEffect(() => {
        if (mode !== "image") {
            setPreviewUrl(null);
            return undefined;
        }
        let revoked: string | null = null;
        let cancelled = false;
        (async () => {
            try {
                const res = await fetch(
                    `/api/camera/source?preview=1&profile=${encodeURIComponent(profile)}`,
                    { cache: "no-store" }
                );
                if (!res.ok) return;
                const blob = await res.blob();
                if (cancelled) return;
                revoked = URL.createObjectURL(blob);
                setPreviewUrl(revoked);
            } catch {
                /* 无缩略图不影响功能 */
            }
        })();
        return () => {
            cancelled = true;
            if (revoked) URL.revokeObjectURL(revoked);
        };
    }, [mode, profile, saved]);

    // ---- 实时预览 ----
    // 帧源模式下自动开启实时预览；关闭摄像头时自动停止预览
    useEffect(() => {
        if (mode === "frames") setLive(true);
        else if (mode === "off" && !localImage) setLive(false);
    }, [mode, localImage]);

    const previewSource = localImage || previewUrl;

    // ---- 手势 ----
    async function fireGesture(action: string) {
        setLive(true);
        try {
            const res = await fetch("/api/camera/gesture", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ profileId, profile, action, ms: 900 })
            });
            const body = await res.json().catch(() => null);
            if (res.ok) setGestureNote(body?.clip ? `已播放 ${body.clip} 帧 3D 动作` : "已发送到运行中的环境");
            else setGestureNote(body?.message || `未送达（${res.status}）`);
        } catch (e: any) {
            setGestureNote(e?.message || "发送失败");
        }
    }

    // ---- 预览：不用 getUserMedia（Tauri 的 WKWebView 里 navigator.mediaDevices 不存在），
    //      直接取帧绘制：帧源模式拉的就是站点收到的同一个 URL（串行拉帧 + bmp.close 防堆积）；
    //      图片模式绘制静帧并在 UI 明确标注「静帧预览（站点侧会有微动）」 ----
    useEffect(() => {
        if (!live) {
            setPreviewError(null);
            return undefined;
        }
        const canvas = canvasRef.current;
        const ctx = canvas?.getContext("2d", { alpha: false });
        if (!canvas || !ctx) return undefined;

        let disposed = false;
        let nextTimer: number | null = null;
        let watchdogTimer: number | null = null;
        let activeController: AbortController | null = null;
        let lastSuccessAt = performance.now();
        let lastReason: string | null = null;
        let hasDrawnFrame = false;

        setPreviewError(null);
        ctx.fillStyle = "#000";
        ctx.fillRect(0, 0, canvas.width, canvas.height);

        const paintExact = (bmp: ImageBitmap) => {
            if (disposed) return;
            // 帧源模式：与 camoufox-camera.mjs 逐像素一致（ctx.drawImage(bmp, 0, 0, w, h)）
            ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);
        };

        const paintCover = (img: ImageBitmap | HTMLImageElement) => {
            if (disposed) return;
            ctx.fillStyle = "#000";
            ctx.fillRect(0, 0, canvas.width, canvas.height);
            const sw = ("naturalWidth" in img ? img.naturalWidth : img.width) || canvas.width;
            const sh = ("naturalHeight" in img ? img.naturalHeight : img.height) || canvas.height;
            const scale = Math.max(canvas.width / sw, canvas.height / sh);
            const dw = sw * scale;
            const dh = sh * scale;
            ctx.drawImage(img, (canvas.width - dw) / 2, (canvas.height - dh) / 2, dw, dh);
        };

        const formatFetchError = (err: unknown): string => {
            const msg = err instanceof Error ? err.message : String(err || "");
            if (/abort/i.test(msg)) return "单帧请求超时（>4s）";
            if (/load failed|failed to fetch|networkerror/i.test(msg)) return "网络不可达或 CORS 被拦截";
            return msg || "取帧失败";
        };

        const feedUrl = mode === "frames" ? (lookup?.url || null) : null;

        if (feedUrl) {
            const fps = Math.max(1, Math.min(30, lookup?.fps || 30));
            const targetIntervalMs = Math.max(33, Math.round(1000 / fps));

            // 连续 3 秒未成功取帧时给出可诊断红字
            watchdogTimer = window.setInterval(() => {
                if (disposed) return;
                const staleMs = performance.now() - lastSuccessAt;
                if (staleMs >= 3000) {
                    const reason = lastReason || "帧源无响应";
                    setPreviewError(
                        hasDrawnFrame
                            ? `帧流中断超 3 秒：${reason}`
                            : `连续 3 秒未取到画面：${reason}`
                    );
                }
            }, 1000);

            // 串行自调度拉帧：同一时刻最多 1 个在途请求，避免慢帧源下 setInterval 堆积拖死主线程
            const pullLoop = async () => {
                if (disposed) return;
                const t0 = performance.now();
                const controller = new AbortController();
                activeController = controller;
                const reqTimeout = window.setTimeout(() => controller.abort(), 4000);
                try {
                    const res = await fetch(feedUrl, {
                        cache: "no-store",
                        mode: "cors",
                        signal: controller.signal
                    });
                    if (disposed) return;
                    if (!res.ok) {
                        lastReason = `HTTP ${res.status}`;
                    } else {
                        const blob = await res.blob();
                        if (disposed) return;
                        const bmp = await createImageBitmap(blob);
                        try {
                            paintExact(bmp);
                        } finally {
                            bmp.close();
                        }
                        hasDrawnFrame = true;
                        lastSuccessAt = performance.now();
                        lastReason = null;
                        setPreviewError(null);
                    }
                } catch (e: unknown) {
                    if (!disposed) {
                        lastReason = formatFetchError(e);
                    }
                } finally {
                    window.clearTimeout(reqTimeout);
                    if (activeController === controller) activeController = null;
                }

                if (!disposed) {
                    const elapsed = performance.now() - t0;
                    const delay = Math.max(0, targetIntervalMs - elapsed);
                    nextTimer = window.setTimeout(() => {
                        void pullLoop();
                    }, delay);
                }
            };

            void pullLoop();
        } else if (mode === "image" || localImage) {
            void (async () => {
                const controller = new AbortController();
                activeController = controller;
                const reqTimeout = window.setTimeout(() => controller.abort(), 5000);
                try {
                    if (localImage) {
                        const img = new Image();
                        await new Promise<void>((resolve, reject) => {
                            img.onload = () => resolve();
                            img.onerror = () => reject(new Error("本地图片解码失败"));
                            img.src = localImage;
                        });
                        if (disposed) return;
                        paintCover(img);
                        setPreviewError(null);
                        return;
                    }
                    const res = await fetch(
                        `/api/camera/source?preview=1&profile=${encodeURIComponent(profile)}`,
                        { cache: "no-store", signal: controller.signal }
                    );
                    if (disposed) return;
                    if (!res.ok) {
                        setPreviewError(`静帧加载失败：HTTP ${res.status}`);
                        return;
                    }
                    const blob = await res.blob();
                    if (disposed) return;
                    const bmp = await createImageBitmap(blob);
                    try {
                        paintCover(bmp);
                    } finally {
                        bmp.close();
                    }
                    setPreviewError(null);
                } catch (e: unknown) {
                    if (!disposed) {
                        setPreviewError(`静帧加载失败：${formatFetchError(e)}`);
                    }
                } finally {
                    window.clearTimeout(reqTimeout);
                    if (activeController === controller) activeController = null;
                }
            })();
        } else {
            setPreviewError("未配置可用的摄像头源");
        }

        return () => {
            disposed = true;
            if (nextTimer !== null) window.clearTimeout(nextTimer);
            if (watchdogTimer !== null) window.clearInterval(watchdogTimer);
            if (activeController) activeController.abort();
        };
    }, [live, profile, mode, lookup?.url, lookup?.fps, lookup?.imageBytes, localImage, saved, canvasW, canvasH]);



    const openTestPage = async () => {
        setBusy(true);
        try {
            const res = await fetch("/api/camera/test-page", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ profile, profileId })
            });
            const body = await res.json().catch(() => ({}));
            setGestureNote(body.ok ? `测试页已打开：${body.url}` : (body.message || "打开失败"));
        } catch (error) {
            setGestureNote(`打开失败：${String(error)}`);
        } finally {
            setBusy(false);
        }
    };

    // ---- 写入 ----
    async function post(payload: unknown, okText: string) {
        setBusy(true);
        setError(null);
        setSaved(null);
        try {
            const res = await fetch("/api/camera/source", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify(payload)
            });
            const body = await res.json().catch(() => null);
            if (!res.ok || body?.ok === false) throw new Error(body?.message || `HTTP ${res.status}`);
            await load();
            setSaved(okText);
        } catch (e: any) {
            setError(e?.message || "保存失败");
        } finally {
            setBusy(false);
        }
    }

    async function onPick(event: React.ChangeEvent<HTMLInputElement>) {
        const file = event.target.files?.[0];
        event.target.value = "";
        if (!file) return;
        try {
            const shot = await shrinkToDataUrl(file);
            setLocalImage(shot.dataUrl);
            setLive(true); // 选完立刻能看效果
            await post(
                {
                    profile,
                    source: { mode: "image", image: shot.dataUrl, fps: 30, width: shot.width, height: shot.height }
                },
                "图片已接入，重启该环境后生效"
            );
        } catch (e: any) {
            setError(e?.message || "图片处理失败");
        }
    }

    const badgeColor = mode === "off" ? "var(--text-faint)" : "rgb(90, 200, 150)";
    const statusText =
        mode === "off"
            ? "未接入（站点会看到本机真实摄像头）"
            : mode === "image"
              ? `图片 ${lookup?.size ?? ""} · ${lookup?.fps ?? 30}fps · ${Math.round((lookup?.imageBytes ?? 0) / 1024)} KB`
              : `帧源 ${lookup?.url ?? ""}`;
    const canPreview = Boolean(previewSource) || (mode === "frames" && Boolean(lookup?.url));

    return (
        <div className="field" style={{ alignItems: "start" }}>
            <label style={guideStyle}>摄像头</label>

            <div style={{ minWidth: 0 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span
                        style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 6,
                            fontSize: 12,
                            padding: "3px 9px",
                            borderRadius: 999,
                            border: "1px solid var(--line)",
                            background: mode === "off" ? "transparent" : "rgba(90, 200, 150, 0.12)"
                        }}
                    >
                        <span style={{ width: 7, height: 7, borderRadius: "50%", background: badgeColor }} />
                        {mode === "off" ? "未接入" : mode === "image" ? "图片已接入" : "帧源已接入"}
                        {lookup && !own ? "（继承默认）" : ""}
                    </span>
                    <span style={{ fontSize: 12, color: "var(--text-faint)" }}>{statusText}</span>
                    {selfcheck && selfcheck.ok === false && (
                        <span
                            data-testid="camera-selfcheck-error"
                            style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 4,
                                fontSize: 11.5,
                                padding: "2px 8px",
                                borderRadius: 999,
                                background: "rgba(239, 68, 68, 0.16)",
                                border: "1px solid rgba(239, 68, 68, 0.5)",
                                color: "#f87171",
                                fontWeight: 600
                            }}
                        >
                            ⚠ 自检异常：{(selfcheck.failures || []).join(", ") || "异常"}
                        </span>
                    )}
                </div>
                {selfcheckToast && (
                    <div
                        role="alert"
                        style={{
                            marginTop: 8,
                            padding: "8px 10px",
                            borderRadius: 8,
                            background: "rgba(239, 68, 68, 0.14)",
                            border: "1px solid rgba(239, 68, 68, 0.55)",
                            color: "#fca5a5",
                            fontSize: 12,
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            gap: 8
                        }}
                    >
                        <span>⚠ {selfcheckToast}</span>
                        <button
                            type="button"
                            className="ghost"
                            style={{ padding: "2px 6px", fontSize: 11 }}
                            onClick={() => setSelfcheckToast(null)}
                        >
                            知道了
                        </button>
                    </div>
                )}

                <div style={{ display: "flex", gap: 14, marginTop: 10, alignItems: "flex-start", flexWrap: "wrap" }}>
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        <canvas
                            ref={canvasRef}
                            width={canvasW}
                            height={canvasH}
                            style={{
                                width: 176,
                                height: 99,
                                borderRadius: 6,
                                border: "1px solid var(--line)",
                                background: "#000",
                                display: live ? "block" : "none"
                            }}
                        />
                        {!live && previewUrl && (
                            <img
                                src={previewUrl}
                                alt="摄像头静帧预览"
                                style={{ width: 176, borderRadius: 6, border: "1px solid var(--line)", display: "block" }}
                                onError={() => setPreviewUrl(null)}
                            />
                        )}
                        <button
                            type="button"
                            className="ghost"
                            style={{ ...btnStyle, padding: "4px 10px", fontSize: 11.5 }}
                            disabled={!canPreview}
                            onClick={() => setLive((v) => !v)}
                        >
                            {live ? "■ 停止预览" : mode === "image" ? "▶ 查看静帧预览" : "▶ 实时预览帧源"}
                        </button>
                        {live && (
                            <span style={{ fontSize: 11, color: "var(--text-faint)", width: 176, lineHeight: 1.35 }}>
                                {mode === "frames"
                                    ? `${canvasW}×${canvasH} · 帧源实时预览（与站点同源同尺寸）`
                                    : `${canvasW}×${canvasH} · 静帧预览（站点侧会有微动）`}
                            </span>
                        )}
                        {live && previewError && (
                            <span style={{ fontSize: 11, color: "rgb(240, 120, 120)", width: 176, lineHeight: 1.35 }}>
                                ✕ {previewError}
                            </span>
                        )}

                        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 4, marginTop: 6, width: 176 }}>
                            {([
                                ["left", "◀ 左"],
                                ["right", "右 ▶"],
                                ["up", "▲ 上"],
                                ["down", "▼ 下"],
                                ["shake", "摇头"],
                                ["nod", "点头"],
                                ["turn", "转头"],
                                ["mouth", "张嘴"],
                                ["blink", "眨眼"]
                            ] as const).map(([action, label]) => (
                                <button
                                    key={action}
                                    type="button"
                                    className="ghost"
                                    style={{ padding: "4px 2px", fontSize: 11, lineHeight: 1.2 }}
                                    onClick={() => void fireGesture(action)}
                                    title="同时作用于预览和已运行环境"
                                >
                                    {label}
                                </button>
                            ))}
                        </div>
                        {gestureNote && (
                            <span style={{ fontSize: 10.5, color: "var(--text-faint)", marginTop: 2 }}>
                                {gestureNote}
                            </span>
                        )}
                    </div>

                    <div style={{ flex: 1, minWidth: 260 }}>
                        {!readOnly && (
                            <>
                                {/* 自检入口：独立一行，primary 样式，避免夹在一排 ghost 按钮里看不见 */}
                                <div style={{
                                    display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap",
                                    marginTop: 10, padding: "8px 10px", borderRadius: 8,
                                    background: "rgba(255,140,0,0.08)", border: "1px solid rgba(255,140,0,0.35)"
                                }}>
                                    <button
                                        type="button"
                                        style={{ ...btnStyle, background: "#e8720c", color: "#fff", border: "none", fontWeight: 600 }}
                                        disabled={busy}
                                        onClick={() => void openTestPage()}
                                    >
                                        在环境里打开测试页
                                    </button>
                                    <span style={{ fontSize: 12, color: "var(--muted, #999)" }}>
                                        会在运行中的环境新开一页，显示站点实际拿到的画面
                                    </span>
                                </div>
                                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                                    <input
                                        ref={fileRef}
                                        type="file"
                                        accept="image/png,image/jpeg,image/webp"
                                        style={{ display: "none" }}
                                        onChange={onPick}
                                    />
                                    <button
                                        type="button"
                                        style={btnStyle}
                                        disabled={busy}
                                        onClick={() => fileRef.current?.click()}
                                    >
                                        {busy ? "处理中…" : "选择图片并应用"}
                                    </button>
                                    <button
                                        type="button"
                                        className="ghost"
                                        style={btnStyle}
                                        disabled={busy || mode === "frames"}
                                        title="切到 GB10 的实时帧流，动作按钮会播放 3D 几何片段"
                                        onClick={() =>
                                            void post(
                                                { profile, source: { mode: "frames", url: LIVE_FEED_URL, fps: 30 } },
                                                "已切到实时帧源，重启该环境后摄像头就是 3D 帧流"
                                            )
                                        }
                                    >
                                        切到实时帧源
                                    </button>
                                    {mode !== "off" && (
                                        <button
                                            type="button"
                                            className="ghost"
                                            style={btnStyle}
                                            disabled={busy}
                                            onClick={() => void post({ profile, off: true }, "已关闭摄像头接入")}
                                        >
                                            关闭
                                        </button>
                                    )}
                                </div>

                                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginTop: 8 }}>
                                    <input
                                        type="text"
                                        placeholder="http://192.168.3.11:8089/frame.jpg"
                                        value={framesUrl}
                                        onChange={(e) => setFramesUrl(e.target.value)}
                                        style={inputStyle}
                                    />
                                    <button
                                        type="button"
                                        style={btnStyle}
                                        disabled={busy || !/^https?:\/\//.test(framesUrl)}
                                        onClick={() =>
                                            void post(
                                                { profile, source: { mode: "frames", url: framesUrl, fps: 30 } },
                                                "帧源已接入，重启该环境后生效"
                                            )
                                        }
                                    >
                                        使用帧源
                                    </button>
                                </div>

                                <p className="hint" style={{ marginTop: 8 }}>
                                    只覆盖 getUserMedia，设备枚举仍由 Camoufox 原生伪造，一致性审计不受影响。图片自动缩到
                                    1280×720 内并以 JPEG 内联；改完需重启该环境。
                                </p>
                            </>
                        )}
                    </div>
                </div>

                {saved && (
                    <div style={{ marginTop: 8, fontSize: 12, color: "rgb(90, 200, 150)" }}>✓ {saved}</div>
                )}
                {error && <div style={{ marginTop: 8, fontSize: 12, color: "rgb(240, 120, 120)" }}>✕ {error}</div>}
            </div>
        </div>
    );
}

export default CameraSource;
