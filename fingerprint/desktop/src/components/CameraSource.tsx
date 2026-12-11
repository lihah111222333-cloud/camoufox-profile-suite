// SPDX-License-Identifier: AGPL-3.0-or-later
// 摄像头接入面板：为单个环境选择摄像头来源（上传图片 / 远端帧源 / 关闭）+ 实时效果预览。
//
// 后端：desktop/server.mjs 的 GET|POST /api/camera/source（仅 loopback；?preview=1 回图片字节）
// 注入：fingerprint/src/camoufox/profile.js 的 bindContext 钩子，环境下次启动生效
// 一致性：只覆盖 getUserMedia，enumerateDevices 仍由 Camoufox 原生伪造，审计照旧通过

import { useCallback, useEffect, useRef, useState } from "react";

type Mode = "off" | "image" | "frames" | "pack";
type SegmentKey = "image" | "frames" | "pack" | "guide";

interface Summary {
    mode: "image" | "frames" | "pack";
    fps?: number;
    size?: string;
    label?: string;
    url?: string;
    imageBytes?: number;
}

interface PackStatusInfo {
    hasPack: boolean;
    actionCount: number;
    idleCount: number;
}

interface State {
    default: Summary | null;
    profiles: Record<string, Summary>;
    packStatus?: Record<string, PackStatusInfo>;
    hasPack?: boolean;
}

type IdentityKind = "portrait" | "document";
type TelemetryWindow = "24h" | "7d" | "30d";
type TelemetryScope = "all" | "profile";

interface CameraTelemetryKpis {
    injectSuccessRate: number | null;
    injectTotal: number;
    selfcheckPassRate: number | null;
    selfcheckTotal: number;
    identityGenP95Ms: number | null;
    identityGenP50Ms: number | null;
    identityTotal: number;
    gestureApiSuccessRate: number | null;
    gestureAppliedRate: number | null;
    gestureApiOkCount: number;
    gestureAppliedCount: number;
    gestureTotal: number;
    gestureLatencyP50Ms: number | null;
    gestureLatencyP95Ms: number | null;
    firstFrameP50Ms: number | null;
    firstFrameP95Ms: number | null;
}

interface CameraTelemetryResponse {
    ok: boolean;
    window: TelemetryWindow;
    scope: TelemetryScope;
    totalEvents: number;
    kpis: CameraTelemetryKpis;
    modeDistribution: Array<{ mode: string; count: number }>;
    actionDistribution: Array<{ action: string; count: number; ok: number; fail: number }>;
    topErrors: Array<{ code: string; event: string; count: number }>;
}

function formatTelemetryPct(rate: number | null | undefined): string {
    if (typeof rate !== "number" || !Number.isFinite(rate)) return "暂无数据";
    return `${(rate * 100).toFixed(1)}%`;
}

function formatTelemetryDuration(ms: number | null | undefined): string {
    if (typeof ms !== "number" || !Number.isFinite(ms)) return "暂无数据";
    if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
    return `${Math.round(ms)}ms`;
}

interface IdentityStatus {
    state: "idle" | "running" | "done" | "failed";
    kind?: IdentityKind;
    phase?: "idle" | "extracting" | "generating" | "done" | "failed";
    jobId?: string | null;
    profileId?: string | null;
    startedAt?: string | null;
    elapsedMs?: number;
    stage?: string | null;
    facePx?: number | null;
    faceSize?: [number, number] | null;
    faceCount?: number | null;
    warnings?: string[];
    error?: string | null;
    actions?: Record<string, number> | null;
    logTail?: string[];
    hasPack?: boolean;
    byKind?: {
        portrait?: IdentityStatus;
        document?: IdentityStatus;
    };
}

function formatKindBadge(st?: IdentityStatus | null): { text: string; color: string; bg: string } {
    if (!st || st.state === "idle") {
        return { text: "未上传", color: "var(--text-faint)", bg: "rgba(255,255,255,0.04)" };
    }
    if (st.state === "running") {
        if (st.phase === "extracting" || st.stage === "extracting") {
            return { text: "校验中", color: "#fbbf24", bg: "rgba(245,158,11,0.16)" };
        }
        return { text: "生成中", color: "#60a5fa", bg: "rgba(59,130,246,0.16)" };
    }
    if (st.state === "done") {
        return { text: "完成", color: "#4ade80", bg: "rgba(34,197,94,0.16)" };
    }
    return { text: "失败", color: "#f87171", bg: "rgba(239,68,68,0.16)" };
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
    const [guideActive, setGuideActive] = useState(false);
    const [identityStatus, setIdentityStatus] = useState<IdentityStatus | null>(null);
    const [identityBusy, setIdentityBusy] = useState(false);
    const [telemetryOpen, setTelemetryOpen] = useState(false);
    const [telemetryWindow, setTelemetryWindow] = useState<TelemetryWindow>("24h");
    const [telemetryScope, setTelemetryScope] = useState<TelemetryScope>("all");
    const [telemetryData, setTelemetryData] = useState<CameraTelemetryResponse | null>(null);
    const [telemetryLoading, setTelemetryLoading] = useState(false);
    const [telemetryError, setTelemetryError] = useState<string | null>(null);
    const prevSelfcheckOkRef = useRef<boolean | null>(null);
    const guideResetTimerRef = useRef<number | null>(null);

    const canvasRef = useRef<HTMLCanvasElement | null>(null);
    const fileRef = useRef<HTMLInputElement | null>(null);
    const portraitFileRef = useRef<HTMLInputElement | null>(null);
    const documentFileRef = useRef<HTMLInputElement | null>(null);

    // ---- 配置读取（统一以 /api/camera/source 为准，前端不自行猜测模式） ----
    const load = useCallback(async () => {
        try {
            const q = new URLSearchParams();
            if (profileId) q.set("profileId", profileId);
            if (profile) q.set("profile", profile);
            const qs = q.toString();
            const res = await fetch(`/api/camera/source${qs ? `?${qs}` : ""}`, { cache: "no-store" });
            const body = await res.json();
            if (!res.ok || body?.ok === false) throw new Error(body?.message || `HTTP ${res.status}`);
            setState({
                default: body.default ?? null,
                profiles: body.profiles ?? {},
                packStatus: body.packStatus ?? {},
                hasPack: typeof body.hasPack === "boolean" ? body.hasPack : undefined
            });
            setError(null);
        } catch (e: any) {
            setError(e?.message || "读取摄像头配置失败");
        }
    }, [profile, profileId]);

    useEffect(() => {
        void load();
    }, [load]);

    // ---- 素材生成任务状态读取与轮询 ----
    const loadIdentityStatus = useCallback(async () => {
        if (!profileId && !profile) return null;
        try {
            const q = new URLSearchParams();
            if (profileId) q.set("profileId", profileId);
            if (profile) q.set("profile", profile);
            const res = await fetch(`/api/camera/identity/status?${q.toString()}`, { cache: "no-store" });
            const body = await res.json().catch(() => null);
            if (res.ok && body?.ok !== false) {
                setIdentityStatus(body);
                return body as IdentityStatus;
            }
        } catch {
            // ignore
        }
        return null;
    }, [profile, profileId]);

    useEffect(() => {
        void loadIdentityStatus();
    }, [loadIdentityStatus]);

    useEffect(() => {
        if (identityStatus?.state !== "running") return undefined;
        let disposed = false;
        const timer = window.setInterval(async () => {
            if (disposed) return;
            const next = await loadIdentityStatus();
            if (!disposed && next && next.state !== "running") {
                void load();
            }
        }, 1500);
        return () => {
            disposed = true;
            window.clearInterval(timer);
        };
    }, [identityStatus?.state, loadIdentityStatus, load]);

    useEffect(() => {
        return () => {
            if (guideResetTimerRef.current !== null) {
                window.clearTimeout(guideResetTimerRef.current);
            }
        };
    }, []);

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

    const loadTelemetry = useCallback(async () => {
        setTelemetryLoading(true);
        try {
            const q = new URLSearchParams();
            q.set("window", telemetryWindow);
            if (telemetryScope === "profile") {
                if (profileId) q.set("profileId", profileId);
                else if (profile) q.set("profile", profile);
            }
            const res = await fetch(`/api/camera/telemetry?${q.toString()}`, { cache: "no-store" });
            const body = await res.json().catch(() => null);
            if (!res.ok || !body || body.ok === false) {
                throw new Error(body?.message || `HTTP ${res.status}`);
            }
            setTelemetryData(body as CameraTelemetryResponse);
            setTelemetryError(null);
        } catch (e: any) {
            setTelemetryError(e?.message || "读取遥测统计失败");
        } finally {
            setTelemetryLoading(false);
        }
    }, [telemetryWindow, telemetryScope, profileId, profile]);

    useEffect(() => {
        if (!telemetryOpen) return;
        void loadTelemetry();
    }, [telemetryOpen, loadTelemetry]);

    const lookup: Summary | null = state
        ? (state.profiles[profile] ?? (profileId ? state.profiles[profileId] : undefined) ?? state.default ?? null)
        : null;
    const own = Boolean(state && (state.profiles[profile] || (profileId && state.profiles[profileId])));
    const mode: Mode = (lookup?.mode as Mode) ?? "off";
    const packInfo =
        (profileId ? state?.packStatus?.[profileId] : undefined)
        ?? state?.packStatus?.[profile]
        ?? null;
    const hasPack = Boolean(
        state?.hasPack
        || packInfo?.hasPack
        || identityStatus?.hasPack
        || identityStatus?.state === "done"
    );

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
    // 帧源/动作素材模式下自动开启实时预览；关闭摄像头时自动停止预览
    useEffect(() => {
        if (mode === "frames" || (mode === "pack" && hasPack)) setLive(true);
        else if (mode === "off" && !localImage) setLive(false);
    }, [mode, localImage, hasPack]);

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

        const feedUrl = (mode === "frames" || mode === "pack") ? (lookup?.url || LIVE_FEED_URL) : null;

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
                body: JSON.stringify({ profile, profileId, url: "http://127.0.0.1:18080/" })
            });
            const body = await res.json().catch(() => ({}));
            setGestureNote(body.ok ? `测试页已打开：${body.url}` : (body.message || "打开失败"));
            return Boolean(body.ok);
        } catch (error) {
            setGestureNote(`打开失败：${String(error)}`);
            return false;
        } finally {
            setBusy(false);
        }
    };

    // ---- 写入 ----
    async function post(payload: Record<string, unknown>, okText: string) {
        setBusy(true);
        setError(null);
        setSaved(null);
        try {
            const res = await fetch("/api/camera/source", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ profileId, ...payload })
            });
            const body = await res.json().catch(() => null);
            if (!res.ok || body?.ok === false) {
                const err = new Error(body?.message || `HTTP ${res.status}`) as Error & { code?: string };
                err.code = body?.code;
                throw err;
            }
            await load();
            setSaved(okText);
            return body;
        } catch (e: any) {
            setError(e?.message || "保存失败");
            return { ok: false, code: e?.code, message: e?.message };
        } finally {
            setBusy(false);
        }
    }

    async function switchMode(target: SegmentKey) {
        if (readOnly || busy) return;
        if (target === "guide") {
            // 拍摄引导不改 store，仅打开自检页，切完自动回到原模式显示
            setGuideActive(true);
            setError(null);
            await openTestPage();
            if (guideResetTimerRef.current !== null) window.clearTimeout(guideResetTimerRef.current);
            guideResetTimerRef.current = window.setTimeout(() => {
                setGuideActive(false);
                guideResetTimerRef.current = null;
            }, 1200);
            return;
        }
        setGuideActive(false);
        if (target === "image") {
            const res = await post(
                { profile, source: { mode: "image", fps: 30 } },
                "已切换到图片模式，重启环境后生效"
            );
            if (res?.code === "ENOIMAGE") {
                fileRef.current?.click();
            }
            return;
        }
        if (target === "frames") {
            await post(
                { profile, source: { mode: "frames", url: framesUrl || lookup?.url || LIVE_FEED_URL, fps: 30 } },
                "已切换到帧源模式，重启环境后生效"
            );
            return;
        }
        if (target === "pack") {
            const res = await post(
                { profile, source: { mode: "pack", url: lookup?.url || LIVE_FEED_URL, fps: 30 } },
                hasPack
                    ? "已切换到动作素材模式，重启环境后生效"
                    : "已切换到动作素材模式（尚无素材，请点击下方「用这张图生成视频素材」），重启环境后生效"
            );
            if (res?.ok !== false) {
                void loadIdentityStatus();
            }
        }
    }

    async function submitIdentityFile(file: File, kind: IdentityKind) {
        setIdentityBusy(true);
        setError(null);
        setSaved(null);
        try {
            // 原图原分辨率 multipart 上传，绝不客户端预压缩
            const fd = new FormData();
            if (profileId) fd.append("profileId", profileId);
            if (profile) fd.append("profile", profile);
            fd.append("kind", kind);
            fd.append("image", file, file.name || `${kind}.jpg`);
            const res = await fetch("/api/camera/identity", {
                method: "POST",
                body: fd
            });
            const body = await res.json().catch(() => null);
            if (!res.ok || body?.ok === false) {
                if (body?.status) setIdentityStatus(body.status);
                throw new Error(body?.message || `HTTP ${res.status}`);
            }
            setIdentityStatus(body);
            setSaved(kind === "document" ? "已上传证件，正在抠取人像并生成素材…" : "已上传人像，正在校验并生成视频素材…");
        } catch (e: any) {
            setError(e?.message || "提交素材生成失败");
        } finally {
            setIdentityBusy(false);
        }
    }

    async function onPickPortrait(event: React.ChangeEvent<HTMLInputElement>) {
        const file = event.target.files?.[0];
        event.target.value = "";
        if (!file) return;
        await submitIdentityFile(file, "portrait");
    }

    async function onPickDocument(event: React.ChangeEvent<HTMLInputElement>) {
        const file = event.target.files?.[0];
        event.target.value = "";
        if (!file) return;
        await submitIdentityFile(file, "document");
    }

    async function onGenerateFromCurrentImage() {
        setIdentityBusy(true);
        setError(null);
        setSaved(null);
        try {
            let dataUrl = localImage;
            if (!dataUrl && previewUrl) {
                const r = await fetch(`/api/camera/source?preview=1&profile=${encodeURIComponent(profile)}`, { cache: "no-store" });
                if (r.ok) {
                    const blob = await r.blob();
                    dataUrl = await new Promise<string>((resolve, reject) => {
                        const fr = new FileReader();
                        fr.onload = () => resolve(String(fr.result || ""));
                        fr.onerror = () => reject(new Error("读取当前图片失败"));
                        fr.readAsDataURL(blob);
                    });
                }
            }
            if (!dataUrl) {
                portraitFileRef.current?.click();
                return;
            }
            const res = await fetch("/api/camera/identity", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ profileId, profile, kind: "portrait", dataUrl })
            });
            const body = await res.json().catch(() => null);
            if (!res.ok || body?.ok === false) {
                if (body?.status) setIdentityStatus(body.status);
                throw new Error(body?.message || `HTTP ${res.status}`);
            }
            setIdentityStatus(body);
            setSaved("已用当前图片开始生成视频素材…");
        } catch (e: any) {
            setError(e?.message || "提交素材生成失败");
        } finally {
            setIdentityBusy(false);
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

    const activeSegment: SegmentKey | null = guideActive
        ? "guide"
        : mode === "image" || mode === "frames" || mode === "pack"
          ? mode
          : null;
    const badgeText = guideActive
        ? "引导拍摄"
        : mode === "image"
          ? "图片已接入"
          : mode === "frames"
            ? "帧源已接入"
            : mode === "pack"
              ? "素材已接入"
              : "未接入";
    const badgeColor = guideActive
        ? "#f59e0b"
        : mode === "off"
          ? "var(--text-faint)"
          : "rgb(90, 200, 150)";
    const statusText =
        mode === "off"
            ? "未接入（站点会看到本机真实摄像头）"
            : mode === "image"
              ? `图片 ${lookup?.size ?? ""} · ${lookup?.fps ?? 30}fps · ${Math.round((lookup?.imageBytes ?? 0) / 1024)} KB`
              : mode === "pack"
                ? (hasPack ? `动作素材 · 8 动作帧包（${lookup?.size ?? "960x720"}）` : "动作素材 · 尚无素材")
                : `帧源 ${lookup?.url ?? ""}`;
    const canPreview = Boolean(previewSource) || ((mode === "frames" || (mode === "pack" && hasPack)) && Boolean(lookup?.url || LIVE_FEED_URL));
    const gestureDisabled = mode === "pack" && !hasPack;

    return (
        <div className="field" style={{ alignItems: "start" }}>
            <label style={guideStyle}>摄像头</label>

            <div style={{ minWidth: 0 }}>
                {/* 顶部四模式分段切换控件 */}
                {!readOnly && (
                    <div
                        role="group"
                        aria-label="摄像头模式切换"
                        data-testid="camera-mode-segmented"
                        style={{
                            display: "inline-flex",
                            gap: 4,
                            padding: 3,
                            marginBottom: 10,
                            borderRadius: 8,
                            border: "1px solid var(--line)",
                            background: "rgba(255,255,255,0.03)",
                            flexWrap: "wrap"
                        }}
                    >
                        {([
                            ["image", "图片模式"],
                            ["frames", "帧源模式"],
                            ["pack", "动作素材"],
                            ["guide", "拍摄引导"]
                        ] as const).map(([segKey, label]) => {
                            const selected = activeSegment === segKey;
                            return (
                                <button
                                    key={segKey}
                                    type="button"
                                    data-mode={segKey}
                                    aria-pressed={selected}
                                    disabled={busy}
                                    onClick={() => void switchMode(segKey)}
                                    style={{
                                        padding: "5px 11px",
                                        fontSize: 12,
                                        fontWeight: selected ? 600 : 500,
                                        borderRadius: 6,
                                        border: selected ? "1px solid rgba(232,114,12,0.8)" : "1px solid transparent",
                                        background: selected ? "#e8720c" : "transparent",
                                        color: selected ? "#fff" : "var(--text)",
                                        cursor: busy ? "wait" : "pointer",
                                        whiteSpace: "nowrap"
                                    }}
                                >
                                    {label}
                                </button>
                            );
                        })}
                    </div>
                )}

                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span
                        data-testid="camera-mode-badge"
                        style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 6,
                            fontSize: 12,
                            padding: "3px 9px",
                            borderRadius: 999,
                            border: "1px solid var(--line)",
                            background: guideActive
                                ? "rgba(245, 158, 11, 0.16)"
                                : mode === "off"
                                  ? "transparent"
                                  : "rgba(90, 200, 150, 0.12)"
                        }}
                    >
                        <span style={{ width: 7, height: 7, borderRadius: "50%", background: badgeColor }} />
                        {badgeText}
                        {!guideActive && lookup && !own ? "（继承默认）" : ""}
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
                                    disabled={gestureDisabled}
                                    style={{
                                        padding: "4px 2px",
                                        fontSize: 11,
                                        lineHeight: 1.2,
                                        opacity: gestureDisabled ? 0.45 : 1,
                                        cursor: gestureDisabled ? "not-allowed" : "pointer"
                                    }}
                                    onClick={() => void fireGesture(action)}
                                    title={gestureDisabled ? "尚无素材，请先生成视频素材" : "同时作用于预览和已运行环境"}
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
                                {/* 动作素材生成入口：区分「上传人像」(kind=portrait) 与「上传证件」(kind=document)，各自显示独立状态 */}
                                <div style={{
                                    display: "flex", flexDirection: "column", gap: 8,
                                    marginTop: 8, marginBottom: 8, padding: "8px 10px", borderRadius: 8,
                                    background: mode === "pack" && !hasPack ? "rgba(245,158,11,0.12)" : "rgba(59,130,246,0.08)",
                                    border: mode === "pack" && !hasPack ? "1px solid rgba(245,158,11,0.45)" : "1px solid rgba(59,130,246,0.3)"
                                }}>
                                    <input
                                        ref={portraitFileRef}
                                        type="file"
                                        accept="image/png,image/jpeg,image/webp"
                                        style={{ display: "none" }}
                                        onChange={onPickPortrait}
                                    />
                                    <input
                                        ref={documentFileRef}
                                        type="file"
                                        accept="image/png,image/jpeg,image/webp"
                                        style={{ display: "none" }}
                                        onChange={onPickDocument}
                                    />
                                    {(() => {
                                        const portraitSt = identityStatus?.byKind?.portrait || (identityStatus?.kind === "portrait" ? identityStatus : null);
                                        const documentSt = identityStatus?.byKind?.document || (identityStatus?.kind === "document" ? identityStatus : null);
                                        const pBadge = formatKindBadge(portraitSt);
                                        const dBadge = formatKindBadge(documentSt);
                                        const runningAny = identityBusy || identityStatus?.state === "running";
                                        return (
                                            <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                                                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                                                    <button
                                                        type="button"
                                                        data-testid="camera-upload-portrait-btn"
                                                        style={{ ...btnStyle, background: "#2563eb", color: "#fff", border: "none", fontWeight: 600 }}
                                                        disabled={runningAny}
                                                        title="直接上传清晰人像/自拍照，校验人脸尺寸后生成 8 动作视频素材"
                                                        onClick={() => portraitFileRef.current?.click()}
                                                    >
                                                        上传人像
                                                    </button>
                                                    <span
                                                        data-testid="camera-portrait-status-pill"
                                                        style={{
                                                            fontSize: 11,
                                                            padding: "2px 7px",
                                                            borderRadius: 999,
                                                            color: pBadge.color,
                                                            background: pBadge.bg,
                                                            border: "1px solid var(--line)"
                                                        }}
                                                    >
                                                        {pBadge.text}
                                                    </span>
                                                </div>

                                                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                                                    <button
                                                        type="button"
                                                        data-testid="camera-upload-document-btn"
                                                        style={{ ...btnStyle, background: "#0f766e", color: "#fff", border: "none", fontWeight: 600 }}
                                                        disabled={runningAny}
                                                        title="上传身份证/护照等证件照，先自动抠取证件人像再生成视频素材"
                                                        onClick={() => documentFileRef.current?.click()}
                                                    >
                                                        上传证件
                                                    </button>
                                                    <span
                                                        data-testid="camera-document-status-pill"
                                                        style={{
                                                            fontSize: 11,
                                                            padding: "2px 7px",
                                                            borderRadius: 999,
                                                            color: dBadge.color,
                                                            background: dBadge.bg,
                                                            border: "1px solid var(--line)"
                                                        }}
                                                    >
                                                        {dBadge.text}
                                                    </span>
                                                </div>

                                                {previewSource && !hasPack && (
                                                    <button
                                                        type="button"
                                                        className="ghost"
                                                        data-testid="camera-identity-use-current-btn"
                                                        style={btnStyle}
                                                        disabled={runningAny}
                                                        onClick={() => void onGenerateFromCurrentImage()}
                                                    >
                                                        用当前图生成视频素材
                                                    </button>
                                                )}
                                                {!hasPack && (
                                                    <span
                                                        data-testid="camera-pack-empty-badge"
                                                        style={{
                                                            fontSize: 11.5,
                                                            padding: "2px 8px",
                                                            borderRadius: 999,
                                                            background: "rgba(245,158,11,0.2)",
                                                            border: "1px solid rgba(245,158,11,0.5)",
                                                            color: "#fbbf24",
                                                            fontWeight: 600
                                                        }}
                                                    >
                                                        尚无素材
                                                    </span>
                                                )}
                                            </div>
                                        );
                                    })()}
                                    {mode === "pack" && !hasPack && (
                                        <span style={{ fontSize: 11.5, color: "#fcd34d" }}>
                                            当前处于动作素材模式但尚无素材，请点击「上传人像」或「上传证件」生成 8 动作帧包
                                        </span>
                                    )}
                                </div>

                                {identityStatus && identityStatus.state !== "idle" && (
                                    <div
                                        data-testid="camera-identity-status"
                                        style={{
                                            marginBottom: 8,
                                            padding: "8px 10px",
                                            borderRadius: 8,
                                            fontSize: 12,
                                            border: identityStatus.state === "failed"
                                                ? "1px solid rgba(239,68,68,0.5)"
                                                : identityStatus.state === "done"
                                                  ? "1px solid rgba(34,197,94,0.45)"
                                                  : "1px solid rgba(59,130,246,0.45)",
                                            background: identityStatus.state === "failed"
                                                ? "rgba(239,68,68,0.12)"
                                                : identityStatus.state === "done"
                                                  ? "rgba(34,197,94,0.10)"
                                                  : "rgba(59,130,246,0.10)"
                                        }}
                                    >
                                        <div style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                                            <strong>
                                                [{identityStatus.kind === "document" ? "证件" : "人像"}]{" "}
                                                {identityStatus.state === "running"
                                                    ? `⏳ ${identityStatus.phase === "extracting" ? "抠取证件人像中 (extracting)" : (identityStatus.stage || "远端生成素材中…")}`
                                                    : identityStatus.state === "done"
                                                      ? "✓ 视频素材生成完成"
                                                      : "✕ 视频素材生成失败"}
                                            </strong>
                                            <span style={{ color: "var(--text-faint)", fontSize: 11 }}>
                                                {identityStatus.facePx ? `人脸 ${identityStatus.facePx}px · ` : ""}
                                                耗时 {((identityStatus.elapsedMs || 0) / 1000).toFixed(1)}s
                                            </span>
                                        </div>
                                        {Array.isArray(identityStatus.warnings) && identityStatus.warnings.length > 0 && (
                                            <div style={{ marginTop: 4, color: "#fbbf24" }}>
                                                {identityStatus.warnings.map((w, idx) => (
                                                    <div key={idx}>⚠ {w}</div>
                                                ))}
                                            </div>
                                        )}
                                        {identityStatus.error && (
                                            <div style={{ marginTop: 4, color: "#fca5a5" }}>
                                                {identityStatus.error}
                                            </div>
                                        )}
                                        {Array.isArray(identityStatus.logTail) && identityStatus.logTail.length > 0 && identityStatus.state === "running" && (
                                            <div style={{ marginTop: 4, fontSize: 11, color: "var(--text-faint)", fontFamily: "monospace" }}>
                                                {identityStatus.logTail.join(" | ")}
                                            </div>
                                        )}
                                    </div>
                                )}

                                {/* 自检入口：独立一行，primary 样式，避免夹在一排 ghost 按钮里看不见 */}
                                <div style={{
                                    display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap",
                                    marginTop: 6, marginBottom: 8, padding: "8px 10px", borderRadius: 8,
                                    background: "rgba(255,140,0,0.08)", border: "1px solid rgba(255,140,0,0.35)"
                                }}>
                                    <button
                                        type="button"
                                        style={{ ...btnStyle, background: "#e8720c", color: "#fff", border: "none", fontWeight: 600 }}
                                        disabled={busy}
                                        onClick={() => void switchMode("guide")}
                                    >
                                        在环境里打开测试页
                                    </button>
                                    <span style={{ fontSize: 12, color: "var(--muted, #999)" }}>
                                        会在运行中的环境新开一页，显示站点实际拿到的画面与拍摄引导框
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

                {/* 虚拟摄像头遥测折叠区（默认收起，仅展示脱敏聚合数值与短错误码） */}
                <div
                    data-testid="camera-telemetry-section"
                    style={{
                        marginTop: 12,
                        borderTop: "1px solid var(--line)",
                        paddingTop: 10
                    }}
                >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                        <button
                            type="button"
                            className="ghost"
                            data-testid="camera-telemetry-toggle"
                            aria-expanded={telemetryOpen}
                            onClick={() => setTelemetryOpen((v) => !v)}
                            style={{
                                padding: "4px 8px",
                                fontSize: 12,
                                fontWeight: 600,
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 6
                            }}
                        >
                            <span>{telemetryOpen ? "▼" : "▶"}</span>
                            <span>遥测统计</span>
                        </button>
                        {telemetryOpen && (
                            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                {(["24h", "7d", "30d"] as TelemetryWindow[]).map((w) => (
                                    <button
                                        key={w}
                                        type="button"
                                        className={telemetryWindow === w ? "" : "ghost"}
                                        data-testid={`camera-telemetry-window-${w}`}
                                        onClick={() => setTelemetryWindow(w)}
                                        style={{ padding: "3px 8px", fontSize: 11 }}
                                    >
                                        {w}
                                    </button>
                                ))}
                                <button
                                    type="button"
                                    className="ghost"
                                    data-testid="camera-telemetry-scope-toggle"
                                    onClick={() => setTelemetryScope((s) => (s === "all" ? "profile" : "all"))}
                                    style={{ padding: "3px 8px", fontSize: 11 }}
                                >
                                    {telemetryScope === "all" ? "全部环境" : "当前环境"}
                                </button>
                                <button
                                    type="button"
                                    className="ghost"
                                    data-testid="camera-telemetry-refresh"
                                    disabled={telemetryLoading}
                                    onClick={() => void loadTelemetry()}
                                    style={{ padding: "3px 8px", fontSize: 11 }}
                                >
                                    {telemetryLoading ? "加载中…" : "刷新"}
                                </button>
                            </div>
                        )}
                    </div>

                    {telemetryOpen && (
                        <div data-testid="camera-telemetry-body" style={{ marginTop: 10 }}>
                            {telemetryError && (
                                <div style={{ marginBottom: 8, fontSize: 12, color: "rgb(240, 120, 120)" }}>
                                    ✕ {telemetryError}
                                </div>
                            )}

                            {/* 5 张 KPI 卡片（动作成功率拆分为受理率 / 生效率两张） */}
                            <div
                                data-testid="camera-telemetry-kpis"
                                style={{
                                    display: "grid",
                                    gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))",
                                    gap: 8
                                }}
                            >
                                {[
                                    {
                                        id: "inject",
                                        label: "注入成功率",
                                        value: formatTelemetryPct(telemetryData?.kpis?.injectSuccessRate),
                                        sub: telemetryData?.kpis?.injectTotal
                                            ? `${telemetryData.kpis.injectTotal} 次启动`
                                            : "暂无数据"
                                    },
                                    {
                                        id: "selfcheck",
                                        label: "自检通过率",
                                        value: formatTelemetryPct(telemetryData?.kpis?.selfcheckPassRate),
                                        sub: telemetryData?.kpis?.selfcheckTotal
                                            ? `${telemetryData.kpis.selfcheckTotal} 次自检`
                                            : "暂无数据"
                                    },
                                    {
                                        id: "identity-p95",
                                        label: "生成 P95",
                                        value: formatTelemetryDuration(telemetryData?.kpis?.identityGenP95Ms),
                                        sub: telemetryData?.kpis?.identityTotal
                                            ? `P50 ${formatTelemetryDuration(telemetryData.kpis.identityGenP50Ms)} · ${telemetryData.kpis.identityTotal} 次`
                                            : "暂无数据"
                                    },
                                    {
                                        id: "gesture-api",
                                        label: "动作受理率",
                                        value: formatTelemetryPct(telemetryData?.kpis?.gestureApiSuccessRate),
                                        sub: telemetryData?.kpis?.gestureTotal
                                            ? `${telemetryData.kpis.gestureApiOkCount}/${telemetryData.kpis.gestureTotal} 受理`
                                            : "暂无数据"
                                    },
                                    {
                                        id: "gesture-applied",
                                        label: "动作生效率",
                                        value: formatTelemetryPct(telemetryData?.kpis?.gestureAppliedRate),
                                        sub: telemetryData?.kpis?.gestureTotal
                                            ? (typeof telemetryData.kpis.gestureLatencyP50Ms === "number"
                                                ? `P50 ${formatTelemetryDuration(telemetryData.kpis.gestureLatencyP50Ms)} · ${telemetryData.kpis.gestureAppliedCount}/${telemetryData.kpis.gestureTotal}`
                                                : `${telemetryData.kpis.gestureAppliedCount}/${telemetryData.kpis.gestureTotal} 生效`)
                                            : "暂无数据"
                                    }
                                ].map((card) => (
                                    <div
                                        key={card.id}
                                        data-testid={`camera-telemetry-kpi-${card.id}`}
                                        style={{
                                            padding: "8px 10px",
                                            borderRadius: 8,
                                            border: "1px solid var(--line)",
                                            background: "rgba(255,255,255,0.03)"
                                        }}
                                    >
                                        <div style={{ fontSize: 11, color: "var(--text-faint)" }}>{card.label}</div>
                                        <div
                                            data-testid={`camera-telemetry-kpi-${card.id}-value`}
                                            style={{ fontSize: 16, fontWeight: 700, marginTop: 2, color: "var(--text)" }}
                                        >
                                            {card.value}
                                        </div>
                                        <div style={{ fontSize: 10.5, color: "var(--text-dim)", marginTop: 2 }}>
                                            {card.sub}
                                        </div>
                                    </div>
                                ))}
                            </div>

                            {/* 模式分布 + Top5 错误码 */}
                            <div
                                style={{
                                    display: "grid",
                                    gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                                    gap: 10,
                                    marginTop: 10
                                }}
                            >
                                <div
                                    data-testid="camera-telemetry-modes"
                                    style={{
                                        padding: "8px 10px",
                                        borderRadius: 8,
                                        border: "1px solid var(--line)",
                                        background: "rgba(255,255,255,0.02)"
                                    }}
                                >
                                    <div style={{ fontSize: 11.5, fontWeight: 600, marginBottom: 6, color: "var(--text-dim)" }}>
                                        模式分布
                                    </div>
                                    {telemetryData && telemetryData.modeDistribution.length > 0 ? (
                                        <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                                            {(() => {
                                                const maxCnt = Math.max(
                                                    1,
                                                    ...telemetryData.modeDistribution.map((m) => m.count)
                                                );
                                                return telemetryData.modeDistribution.map((item) => (
                                                    <div key={item.mode} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 11.5 }}>
                                                        <span style={{ width: 54, color: "var(--text-dim)" }}>{item.mode}</span>
                                                        <div
                                                            style={{
                                                                flex: 1,
                                                                height: 6,
                                                                borderRadius: 999,
                                                                background: "rgba(255,255,255,0.08)",
                                                                overflow: "hidden"
                                                            }}
                                                        >
                                                            <div
                                                                style={{
                                                                    width: `${Math.max(4, Math.round((item.count / maxCnt) * 100))}%`,
                                                                    height: "100%",
                                                                    background: "rgb(96, 165, 250)"
                                                                }}
                                                            />
                                                        </div>
                                                        <span style={{ width: 32, textAlign: "right", color: "var(--text-faint)" }}>
                                                            {item.count}
                                                        </span>
                                                    </div>
                                                ));
                                            })()}
                                        </div>
                                    ) : (
                                        <div style={{ fontSize: 11.5, color: "var(--text-faint)" }}>暂无数据</div>
                                    )}
                                </div>

                                <div
                                    data-testid="camera-telemetry-top-errors"
                                    style={{
                                        padding: "8px 10px",
                                        borderRadius: 8,
                                        border: "1px solid var(--line)",
                                        background: "rgba(255,255,255,0.02)"
                                    }}
                                >
                                    <div style={{ fontSize: 11.5, fontWeight: 600, marginBottom: 6, color: "var(--text-dim)" }}>
                                        Top5 错误码
                                    </div>
                                    {telemetryData && telemetryData.topErrors.length > 0 ? (
                                        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                                            {telemetryData.topErrors.map((err, idx) => (
                                                <div
                                                    key={`${err.event}-${err.code}-${idx}`}
                                                    style={{
                                                        display: "flex",
                                                        alignItems: "center",
                                                        justifyContent: "space-between",
                                                        gap: 8,
                                                        fontSize: 11.5
                                                    }}
                                                >
                                                    <span
                                                        style={{
                                                            color: "#fca5a5",
                                                            fontFamily: "monospace",
                                                            overflow: "hidden",
                                                            textOverflow: "ellipsis",
                                                            whiteSpace: "nowrap"
                                                        }}
                                                        title={`${err.event}: ${err.code}`}
                                                    >
                                                        {err.code}
                                                    </span>
                                                    <span style={{ color: "var(--text-faint)", whiteSpace: "nowrap" }}>
                                                        {err.count} 次
                                                    </span>
                                                </div>
                                            ))}
                                        </div>
                                    ) : (
                                        <div style={{ fontSize: 11.5, color: "var(--text-faint)" }}>暂无数据</div>
                                    )}
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
}

export default CameraSource;
