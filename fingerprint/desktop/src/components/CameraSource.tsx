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

    // 手势状态（与注入脚本同一套平滑逼近）
    const gesture = useRef({ yaw: 0, pitch: 0, mouth: 0 });
    const gestureTarget = useRef({ yaw: 0, pitch: 0, mouth: 0 });
    const gestureUntil = useRef({ yaw: 0, pitch: 0, mouth: 0 });
    const [gestureNote, setGestureNote] = useState<string | null>(null);
    const [faceBox, setFaceBox] = useState<{ cx: number; cy: number; w: number; h: number } | null>(null);

    const canvasRef = useRef<HTMLCanvasElement | null>(null);
    const frameRef = useRef<HTMLIFrameElement | null>(null);
    const rafRef = useRef<number | null>(null);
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

    const lookup: Summary | null = state
        ? (state.profiles[profile] ?? (profileId ? state.profiles[profileId] : undefined) ?? state.default ?? null)
        : null;
    const own = Boolean(state && (state.profiles[profile] || (profileId && state.profiles[profileId])));
    useEffect(() => {
        const f = (lookup as any)?.face;
        setFaceBox(f ? { cx: f.cx, cy: f.cy, w: f.w, h: f.h } : { cx: 0.5, cy: 0.42, w: 0.34, h: 0.44 });
    }, [lookup]);
    const mode: Mode = (lookup?.mode as Mode) ?? "off";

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

    // ---- 实时预览：与注入后摄像头同一套动作 ----
    // 帧源模式下自动开启实时预览：用户不需要再点一次「实时预览效果」
    useEffect(() => {
        if (mode === "frames") setLive(true);
    }, [mode]);

    const previewSource = localImage || previewUrl;
    const previewMode: Mode = localImage ? "image" : mode;

    useEffect(() => {
        if (!live) return undefined;
        const canvas = canvasRef.current;
        const ctx = canvas?.getContext("2d", { alpha: false });
        if (!canvas || !ctx) return undefined;

        let disposed = false;
        let still: HTMLImageElement | null = null;
        let frame: HTMLImageElement | null = null;
        let lastPull = 0;
        let lastDraw = 0;
        const startedAt = performance.now();
        const fps = lookup?.fps ?? 30;
        const isFrames = previewMode === "frames" && (lookup?.url || framesUrl);

        if (!isFrames && previewSource) {
            still = new Image();
            still.src = previewSource;
        }

        const pull = () => {
            if (!isFrames) return;
            const now = performance.now();
            if (now - lastPull < 1000 / fps) return;
            lastPull = now;
            const target = lookup?.url || framesUrl;
            const next = new Image();
            next.crossOrigin = "anonymous";
            next.onload = () => {
                frame = next;
            };
            next.src = `${target}${target.includes("?") ? "&" : "?"}t=${Date.now()}`;
        };

        const draw = () => {
            if (disposed) return;
            const now = performance.now();
            if (now - lastDraw < 45) {   // 预览限到 ~22fps，别跟主线程抢
                rafRef.current = requestAnimationFrame(draw);
                return;
            }
            lastDraw = now;
            const t = (now - startedAt) / 1000;
            const w = canvas.width;
            const h = canvas.height;
            ctx.fillStyle = "#000";
            ctx.fillRect(0, 0, w, h);

            const picture = isFrames ? frame : still;
            if (picture && picture.complete && picture.naturalWidth) {
                const breath = 1 + 0.0035 * Math.sin((2 * Math.PI * t) / 4.2);
                const dx = 2.6 * Math.sin((2 * Math.PI * t) / 7.3);
                const dy = 1.8 * Math.sin((2 * Math.PI * t) / 9.1);
                const rot = (0.3 * Math.sin((2 * Math.PI * t) / 11.7) * Math.PI) / 180;
                const expo = 1 + 0.012 * Math.sin((2 * Math.PI * t) / 5.9);

                // 手势平滑逼近 + 到期归零
                const g = gesture.current;
                const gt = gestureTarget.current;
                const gu = gestureUntil.current;
                for (const key of ["yaw", "pitch", "mouth"] as const) {
                    if (gu[key] && now > gu[key]) {
                        gu[key] = 0;
                        gt[key] = 0;
                    }
                    g[key] += (gt[key] - g[key]) * 0.22;
                }

                const yaw = g.yaw;
                const pitch = g.pitch;
                ctx.save();
                ctx.translate(w / 2 + dx * 0.35, h / 2 + dy * 0.35);
                ctx.rotate(rot * 0.35);
                ctx.scale(breath, breath);
                const scale = Math.max(w / picture.naturalWidth, h / picture.naturalHeight);
                const pw = picture.naturalWidth * scale;
                const ph = picture.naturalHeight * scale;
                ctx.globalAlpha = Math.min(1, expo);
                ctx.drawImage(picture, -pw / 2, -ph / 2, pw, ph);
                ctx.restore();
                ctx.globalAlpha = 1;

                // 人脸局部形变（与注入脚本同一套：羽化椭圆内做 yaw/pitch 压缩+位移）
                const F = faceBox;
                if (F && (Math.abs(yaw) > 0.01 || Math.abs(pitch) > 0.01)) {
                    const fw = F.w * w;
                    const fh = F.h * h;
                    const pad = 1.3;
                    const sw = Math.min(w, fw * pad);
                    const sh = Math.min(h, fh * pad);
                    const fx = Math.max(0, Math.min(w - sw, F.cx * w - sw / 2));
                    const fy = Math.max(0, Math.min(h - sh, F.cy * h - sh / 2));
                    if (sw > 8 && sh > 8) {
                        const patch = document.createElement("canvas");
                        patch.width = Math.round(sw);
                        patch.height = Math.round(sh);
                        patch.getContext("2d")?.drawImage(canvas, fx, fy, sw, sh);

                        const weight = document.createElement("canvas");
                        weight.width = patch.width;
                        weight.height = patch.height;
                        const wctx = weight.getContext("2d");
                        if (wctx) {
                            wctx.filter = "blur(14px)";
                            wctx.fillStyle = "#fff";
                            wctx.beginPath();
                            wctx.ellipse(patch.width / 2, patch.height / 2, patch.width * 0.44, patch.height * 0.44, 0, 0, Math.PI * 2);
                            wctx.fill();
                        }

                        const warped = document.createElement("canvas");
                        warped.width = patch.width;
                        warped.height = patch.height;
                        const wp = warped.getContext("2d");
                        if (wp) {
                            const gx = 1 - Math.abs(yaw) * 0.42;
                            const gy = 1 - Math.abs(pitch) * 0.3;
                            wp.translate(patch.width / 2 - yaw * fw * 0.16, patch.height / 2 + pitch * fh * 0.14);
                            wp.rotate(yaw * 0.1);
                            wp.scale(gx, gy);
                            wp.drawImage(patch, -patch.width / 2, -patch.height / 2, patch.width, patch.height);
                            wp.setTransform(1, 0, 0, 1, 0, 0);
                            wp.globalCompositeOperation = "destination-in";
                            wp.drawImage(weight, 0, 0);
                        }
                        ctx.drawImage(warped, fx, fy, sw, sh);
                    }
                }

                if (g.mouth > 0.02) {
                    const mw = w * 0.34;
                    const mh = h * 0.22;
                    const mx = w / 2 - mw / 2;
                    const my = h * 0.58;
                    const open = 1 + g.mouth * 0.16;
                    const patch = document.createElement("canvas");
                    patch.width = Math.round(mw);
                    patch.height = Math.round(mh);
                    const pctx = patch.getContext("2d");
                    if (pctx) {
                        pctx.drawImage(canvas, mx, my, mw, mh, 0, 0, mw, mh);
                        ctx.save();
                        ctx.beginPath();
                        ctx.ellipse(mx + mw / 2, my + mh / 2, mw / 2, (mh * open) / 2, 0, 0, Math.PI * 2);
                        ctx.clip();
                        ctx.drawImage(patch, 0, 0, patch.width, patch.height, mx, my + (mh - mh * open) / 2, mw, mh * open);
                        ctx.restore();
                    }
                }

                // 不加合成噪声：要接近真实摄像头画面
            } else {
                ctx.fillStyle = "#161616";
                ctx.fillRect(0, 0, w, h);
                ctx.fillStyle = "#666";
                ctx.font = "12px -apple-system, sans-serif";
                ctx.fillText(isFrames ? "等待帧源…" : "等待图片…", 12, 22);
            }

            pull();
            rafRef.current = requestAnimationFrame(draw);
        };

        rafRef.current = requestAnimationFrame(draw);
        return () => {
            disposed = true;
            if (rafRef.current) cancelAnimationFrame(rafRef.current);
            rafRef.current = null;
        };
    }, [live, previewSource, previewMode, lookup?.url, lookup?.fps, framesUrl]);

    // ---- 手势 ----
    function localGesture(action: string) {
        const hold = 900;
        const t = gestureTarget.current;
        const u = gestureUntil.current;
        const now = performance.now();
        const set = (key: "yaw" | "pitch" | "mouth", value: number) => {
            t[key] = value;
            u[key] = now + hold;
        };
        switch (action) {
            case "left": set("yaw", 0.35); break;
            case "right": set("yaw", -0.35); break;
            case "shake": set("yaw", 0.35); break;
            case "turn": set("yaw", 0.75); break;
            case "up": set("pitch", -0.3); break;
            case "down": set("pitch", 0.3); break;
            case "nod": set("pitch", 0.3); break;
            case "mouth": set("mouth", 1); break;
            case "reset": t.yaw = t.pitch = t.mouth = 0; break;
            default: return;
        }
    }

    async function fireGesture(action: string) {
        setLive(true);
        localGesture(action);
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

    // ---- 所见即所得预览：iframe + 后端生成的同一段注入脚本 ----
    // 只为每个 profile 初始化一次；退出/切换时停掉轨道，避免 setInterval 叠加把面板拖死
    const previewInitRef = useRef<string | null>(null);

    useEffect(() => {
        const iframe = frameRef.current;

        const teardown = () => {
            try {
                const doc = iframe?.contentDocument;
                const video = doc?.querySelector("video") as HTMLVideoElement | null;
                const stream = video?.srcObject as MediaStream | null;
                stream?.getTracks().forEach((track) => track.stop());
                if (video) video.srcObject = null;
            } catch {
                /* iframe 可能已销毁 */
            }
            previewInitRef.current = null;
        };

        if (!live || !iframe) {
            teardown();
            return undefined;
        }
        if (previewInitRef.current === profile) return undefined;   // 已经初始化过
        previewInitRef.current = profile;

        let cancelled = false;
        (async () => {
            try {
                const res = await fetch(`/api/camera/init-script?profile=${encodeURIComponent(profile)}`,
                    { cache: "no-store" });
                if (!res.ok || cancelled) return;
                const script = await res.text();
                const win = iframe.contentWindow as any;
                const doc = iframe.contentDocument;
                if (!win || !doc || cancelled) return;
                doc.open();
                doc.write('<!doctype html><meta charset="utf-8">'
                    + '<style>html,body{margin:0;background:#000;overflow:hidden}'
                    + 'video{width:100%;height:100%;object-fit:cover}</style>');
                doc.close();
                win.eval(script);
                const stream = await win.navigator.mediaDevices.getUserMedia({ video: true });
                if (cancelled) {
                    stream.getTracks().forEach((t: MediaStreamTrack) => t.stop());
                    return;
                }
                const video = doc.createElement("video");
                video.autoplay = true;
                video.muted = true;
                (video as any).playsInline = true;
                video.srcObject = stream;
                doc.body.appendChild(video);
            } catch {
                previewInitRef.current = null;   // 失败允许下次重试
            }
        })();

        return () => { cancelled = true; teardown(); };
    }, [live, profile]);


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
    const canPreview = Boolean(previewSource) || mode === "frames" || Boolean(framesUrl);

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
                </div>

                <div style={{ display: "flex", gap: 14, marginTop: 10, alignItems: "flex-start", flexWrap: "wrap" }}>
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        <iframe
                            ref={frameRef}
                            title="摄像头预览（与站点同源同脚本）"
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
                                alt="摄像头预览"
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
                            {live ? "■ 停止预览" : "▶ 实时预览效果"}
                        </button>
                        {live && (
                            <span style={{ fontSize: 11, color: "var(--text-faint)" }}>
                                1280×720 · 与站点收到的画面一致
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
                                ["mouth", "张嘴"]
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
