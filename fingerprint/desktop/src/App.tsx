// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { hydrateLanguage, useI18n, type Key } from "./i18n";
import { api, ApiError, type IpReputationReport, type LocalProxy, type Me, type MirrorStatus, type Profile, type Project, type Shell, type SuiteOverview, type SuitePreset, type UpdateProgress, type WarmProgress, type Farm } from "./api";
import { IpReputationPanel } from "./components/IpReputationBadge";
import { SuiteSummaryBar } from "./components/donut/SuiteSummaryBar";
import type { LabTab } from "./components/donut/SuiteLabView";
import { RecoveryBanners } from "./components/RecoveryKey";
import { useAsk } from "./components/Ask";
import { LocalProfileDisplay } from "./components/LocalProfileDisplay";
import { canManage, deletionPrompt, latestLocalRefresh, localCommitNotice, localProfileFailure, managed, sameLocalTarget, singleLocalMutation } from "./localProfile";
import type { Command } from "./components/CommandPalette";
import { ProfileTable, isOpenHere } from "./components/ProfileTable";
import {
  adminCloudScope,
  cloudOnlyProfiles,
  DEFAULT_PROFILE_SORT,
  filterProfiles,
  groupCloudProfiles,
  isProfileActive,
  PROFILE_SORT_KEYS,
  PROFILE_SORT_STORAGE_KEY,
  type CloudProfileRow,
  type ProfileSortKey,
} from "./profileList";
import { useAdminCloudProfiles } from "./useAdminCloudProfiles";
import { Sidebar, type View } from "./components/Sidebar";
import { IconButton } from "./components/Icon";
import { hydrateTheme, useTheme } from "./theme";
import { hydrateWhenStyle } from "./when";
import { hydrateSortPrefs, useSort, type Dir } from "./sort";
import { assess, exitSharing } from "./consistency";
import { countryPrefix } from "./flag";
import { isSuggested, setStage as saveStage } from "./status";
import { Select } from "./components/Select";
import { OUR_SERVERS, versionNewer } from "./defaults";
import { proxyActionKey, proxyReputation, type ProxyAction } from "./proxyAction";

const SuiteLabView = lazy(() => import("./components/donut/SuiteLabView").then((m) => ({ default: m.SuiteLabView })));
const ApiCliView = lazy(() => import("./components/donut/ApiCliView").then((m) => ({ default: m.ApiCliView })));
const CloudConsoleView = lazy(() => import("./components/donut/CloudConsoleView").then((m) => ({ default: m.CloudConsoleView })));
const AdminGateLogin = lazy(() => import("./components/AdminGateLogin").then((m) => ({ default: m.AdminGateLogin })));
const Login = lazy(() => import("./components/Login").then((m) => ({ default: m.Login })));
const ProfileDialog = lazy(() => import("./components/ProfileDialog").then((m) => ({ default: m.ProfileDialog })));
const BulkProfiles = lazy(() => import("./components/BulkProfiles").then((m) => ({ default: m.BulkProfiles })));
const Cookies = lazy(() => import("./components/Cookies").then((m) => ({ default: m.Cookies })));
const Extensions = lazy(() => import("./components/Extensions").then((m) => ({ default: m.Extensions })));
const NetworkReport = lazy(() => import("./components/NetworkReport").then((m) => ({ default: m.NetworkReport })));
const ProxyQrModal = lazy(() => import("./components/ProxyQrModal").then((m) => ({ default: m.ProxyQrModal })));
const BookmarksView = lazy(() => import("./components/BookmarksView").then((m) => ({ default: m.BookmarksView })));
const ExtensionsView = lazy(() => import("./components/ExtensionsView").then((m) => ({ default: m.ExtensionsView })));
const AssistantsView = lazy(() => import("./components/AssistantsView").then((m) => ({ default: m.AssistantsView })));
const WarmDialog = lazy(() => import("./components/WarmDialog").then((m) => ({ default: m.WarmDialog })));
const CommandPalette = lazy(() => import("./components/CommandPalette").then((m) => ({ default: m.CommandPalette })));
const Proxies = lazy(() => import("./components/Proxies").then((m) => ({ default: m.Proxies })));
const Trash = lazy(() => import("./components/Trash").then((m) => ({ default: m.Trash })));
const Users = lazy(() => import("./components/Users").then((m) => ({ default: m.Users })));
const ServerSetup = lazy(() => import("./components/ServerSetup").then((m) => ({ default: m.ServerSetup })));
const Enrol = lazy(() => import("./components/Enrol").then((m) => ({ default: m.Enrol })));
const Signup = lazy(() => import("./components/Signup").then((m) => ({ default: m.Signup })));
const Settings = lazy(() => import("./components/Settings").then((m) => ({ default: m.Settings })));
const ShareDialog = lazy(() => import("./components/ShareDialog").then((m) => ({ default: m.ShareDialog })));
const CsvImport = lazy(() => import("./components/CsvImport").then((m) => ({ default: m.CsvImport })));
const AntidetectImport = lazy(() => import("./components/AntidetectImport").then((m) => ({ default: m.AntidetectImport })));
const AccountImportModal = lazy(() => import("./components/AccountImportModal").then((m) => ({ default: m.AccountImportModal })));
const AccountsView = lazy(() => import("./components/AccountsView").then((m) => ({ default: m.AccountsView })));

/** What the browser build the agent asks for changes, for the bar that offers
 *  it. One sentence for every build told a Mac being offered 0.3.8 about a
 *  taskbar icon, canvas fixes and "about 150 MB" (13.10.2026). A build with
 *  no line of its own gets a plain one; the size is shown by the download. */
const CORE_WHAT: Record<string, Key> = {
  "0.6.9": "app.coreWhat069",
  "0.6.8": "app.coreWhat068",
  "0.5.4": "app.coreWhat054",
  "0.4.14": "app.coreWhat0414",
  "0.4.12": "app.coreWhat0412",
  "0.3.8": "app.coreWhat038",
  "0.3.7": "app.coreWhat037",
};
function coreWhat(need: string): Key {
  return CORE_WHAT[need] ?? "app.coreWhatOther";
}

export function App() {
  // The shell answers what the interface cannot know on its own: whether this
  // installation works alone or against a server, what this machine is called,
  // and whether there is a live session. In local mode there is no session and
  // no account — that is the point of it.
  const [shell, setShell] = useState<Shell | null>(null);
  // Redeeming an invitation is reachable from the sign-in screen and, unlike
  // it, works before this machine has a server configured — the code carries
  // the address. So it is its own state rather than a branch of `signed_in`.
  const [enrolling, setEnrolling] = useState(false);
  const [acctImport, setAcctImport] = useState(false);
  // Held only between the click and the first poll that sees the download
  // running, so one button press cannot become two downloads.
  const [coreBusy, setCoreBusy] = useState(false);
  const [signingUp, setSigningUp] = useState(false);
  const [me, setMe] = useState<Me | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [active, setActive] = useState<Project | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  // For the row verdicts (consistency.ts): which personas exist, and which
  // exit each proxy was last seen coming out of. Both are cheap lists the
  // agent already keeps; refreshed with the rows.
  const [personaIds, setPersonaIds] = useState<Set<string> | null>(null);
  const [proxyList, setProxyList] = useState<LocalProxy[] | null>(null);
  const [proxyActions, setProxyActions] = useState<Map<string, ProxyAction>>(new Map());
  const proxyScope = `${shell?.mode ?? "boot"}:${shell?.server_url ?? ""}:${shell?.signed_in ?? false}:${me?.org_id ?? ""}:${me?.user_id ?? ""}`;
  const proxyScopeRef = useRef(proxyScope);
  const activeProxyActions = useRef(new Set<string>());
  const [shared, setShared] = useState<Profile[]>([]);
  const profileSort = useSort<ProfileSortKey>(PROFILE_SORT_STORAGE_KEY, PROFILE_SORT_KEYS, DEFAULT_PROFILE_SORT);
  /** The profiles a share dialog is open for, or null. */
  const [sharing, setSharing] = useState<Profile[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Profiles whose launch is in flight. Per profile, not the global `busy`:
  // a team launch can take minutes (it pulls the profile from the server
  // first), and holding every button in the list for that long read as the
  // application having frozen -- "the Open button does not press", 27.09.2026.
  const [launching, setLaunching] = useState<Set<string>>(new Set());
  const [pullingCloudIds, setPullingCloudIds] = useState<Set<string>>(new Set());
  // Pending geo-mismatch confirmation before launching a profile whose pinned
  // timezone contradicts the bound proxy exit (convert to follow exit vs open as-is).
  const [geoLaunchConfirm, setGeoLaunchConfirm] = useState<{
    profile: Profile;
    force: boolean;
    reasons: string[];
  } | null>(null);
  const [geoConfirmBusy, setGeoConfirmBusy] = useState(false);
  const [ipRiskLaunchConfirm, setIpRiskLaunchConfirm] = useState<{
    profile: Profile;
    force: boolean;
    reputation: IpReputationReport;
  } | null>(null);
  const autoCheckedProxyIds = useRef<Map<string, number>>(new Map());
  const autoCheckQueueRef = useRef<Array<{ key: string; origin: "local" | "team"; id: string }>>([]);
  const autoCheckQueuedKeysRef = useRef<Set<string>>(new Set());
  const autoCheckWorkersRunningRef = useRef(0);
  const autoCheckUnmountedRef = useRef(false);
  const runProxyActionRef = useRef<
    ((action: "check" | "rotate", origin: "local" | "team", proxyId: string) => Promise<boolean>) | null
  >(null);
  // The release feed's answer, and the version the operator said "later" to.
  const [update, setUpdate] = useState<Awaited<ReturnType<typeof api.checkUpdate>> | null>(null);
  const [dismissedUpdate, setDismissedUpdate] = useState<string | null>(() => {
    try {
      return localStorage.getItem("fury.update.dismissed");
    } catch {
      return null;
    }
  });
  // The team server's version against the newest release, for the people
  // who can update it: owners and admins of a server that is not ours. The
  // tester who runs his own heard of server updates only when told
  // (14.10.2026). A server without `server_version` predates 0.4.2.
  const [dismissedServer, setDismissedServer] = useState<string | null>(() => {
    try {
      return localStorage.getItem("fury.serverUpdate.dismissed");
    } catch {
      return null;
    }
  });
  // An in-app install under way (src-tauri/update.rs), and why one stopped.
  const [installing, setInstalling] = useState<UpdateProgress | null>(null);
  const [installError, setInstallError] = useState<string | null>(null);
  const [manualCheckingUpdate, setManualCheckingUpdate] = useState(false);
  const [updateCheckFeedback, setUpdateCheckFeedback] = useState<{ kind: "ok" | "info" | "err"; text: string } | null>(null);
  const updateFeedbackTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const updatePollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const isActiveUpdateStage = (stage?: string | null) =>
    stage === "checking" || stage === "stopping" || stage === "downloading" || stage === "installing" || stage === "restarting";

  const stopUpdatePolling = useCallback(() => {
    if (updatePollRef.current) {
      clearInterval(updatePollRef.current);
      updatePollRef.current = null;
    }
  }, []);

  const startUpdatePolling = useCallback(() => {
    if (updatePollRef.current) return;
    updatePollRef.current = setInterval(() => {
      api.updateProgress().then((p) => {
        if (!p) return;
        if (isActiveUpdateStage(p.stage)) {
          setInstalling(p);
          setInstallError(null);
        } else if (p.stage === "failed") {
          stopUpdatePolling();
          setInstalling(null);
          if (p.error || p.message) {
            setInstallError(p.error ?? p.message ?? "");
          }
        } else {
          stopUpdatePolling();
          setInstalling(null);
        }
      }, () => {});
    }, 300);
  }, [stopUpdatePolling]);

  const syncUpdateProgress = useCallback(() => {
    void api.updateProgress().then((p) => {
      if (p && isActiveUpdateStage(p.stage)) {
        setInstalling(p);
        setInstallError(null);
        startUpdatePolling();
      }
    }, () => {});
  }, [startUpdatePolling]);

  useEffect(() => {
    syncUpdateProgress();
    return () => stopUpdatePolling();
  }, [syncUpdateProgress, stopUpdatePolling]);

  useEffect(() => {
    if (update?.status === "available") {
      syncUpdateProgress();
    }
  }, [update?.status, update?.latest, syncUpdateProgress]);

  const installUpdate = async () => {
    if (!update) return;
    if (installing && isActiveUpdateStage(installing.stage)) {
      startUpdatePolling();
      return;
    }
    setInstallError(null);
    setInstalling({ stage: "checking", received: 0, total: null, error: null });
    startUpdatePolling();
    try {
      const res = await api.installUpdate({ allowAutoKnock: false }) as unknown as {
        ok?: boolean;
        restarting?: boolean;
        upToDate?: boolean;
        version?: string;
        message?: string;
      } | undefined;
      if (!res?.restarting) {
        const latestProg = await api.updateProgress().catch(() => null);
        if (!latestProg || !isActiveUpdateStage(latestProg.stage)) {
          stopUpdatePolling();
          setInstalling(null);
          if (res?.upToDate) {
            setNotice({
              text: res.message || (isZh ? `当前已是最新版本` : "Already up to date."),
              forProfile: null,
            });
            void api.checkUpdate().then(setUpdate, () => {});
            void api.shell().then(setShell, () => {});
          } else if (res?.ok) {
            setNotice({
              text:
                res.message ||
                (isZh
                  ? `更新包 v${res.version || update.latest || ""} 已安装完成，请重启应用生效。`
                  : `Update v${res.version || update.latest || ""} installed. Please restart the app.`),
              forProfile: null,
            });
            void api.checkUpdate().then(setUpdate, () => {});
            void api.shell().then(setShell, () => {});
          }
        }
      }
    } catch (e: any) {
      const code = e instanceof ApiError ? e.code : (e?.code ?? null);
      if (code === "update_in_progress") {
        startUpdatePolling();
        syncUpdateProgress();
        return;
      }
      stopUpdatePolling();
      if (code === "no_signed_update") {
        // A release without a signed build: the link, as before 0.3.0.
        void api.openUrl(update.download ?? update.url ?? "");
      } else if (code === "profiles_open") {
        setInstallError(e?.message || t("app.updateCloseProfiles"));
      } else {
        setInstallError(e?.message || t("app.updateFailed", { message: String(e) }));
      }
      setInstalling(null);
    }
  };
  useEffect(() => {
    // Hydrate UI preferences from local server state on boot so settings survive
    // ephemeral loopback port changes across restarts.
    let cancelled = false;
    void api.getUiPrefs().then((prefs) => {
      if (cancelled || !prefs || typeof prefs !== "object") return;
      if (prefs.language) hydrateLanguage(prefs.language);
      if (prefs.theme) hydrateTheme(prefs.theme);
      if (prefs.when) hydrateWhenStyle(prefs.when);
      if (prefs.sort) hydrateSortPrefs(prefs.sort);
      if (prefs.update_auto === "on" || prefs.update_auto === "off") {
        try {
          localStorage.setItem("fury.update.auto", prefs.update_auto);
        } catch {
          // ignore
        }
      }
      if (prefs.update_dismissed) {
        try {
          localStorage.setItem("fury.update.dismissed", prefs.update_dismissed);
        } catch {
          // ignore
        }
        setDismissedUpdate(prefs.update_dismissed);
      }
      if (prefs.server_update_dismissed) {
        try {
          localStorage.setItem("fury.serverUpdate.dismissed", prefs.server_update_dismissed);
        } catch {
          // ignore
        }
        setDismissedServer(prefs.server_update_dismissed);
      }
      if (prefs.workspace_mode === "user" || prefs.workspace_mode === "admin") {
        try {
          localStorage.setItem("camoufox.workspaceMode", prefs.workspace_mode);
        } catch {
          // ignore
        }
        setWorkspaceMode(prefs.workspace_mode);
      }
    }).catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    return () => {
      if (updateFeedbackTimerRef.current) {
        clearTimeout(updateFeedbackTimerRef.current);
      }
    };
  }, []);
  const [displayTarget, setDisplayTarget] = useState<Pick<Profile, "id" | "name" | "project_id"> | null>(null);
  const [editing, setEditing] = useState<Profile | null | undefined>(undefined);
  // The tab the profile dialog opens on; set only by the no-proxy refusal.
  const [editTab, setEditTab] = useState<"Proxy" | undefined>(undefined);
  // A launch refused for having no proxy: the bar then offers the way out
  // instead of describing where it is ("нашёл) неочевидно)))", 17.11.2026).
  const [noProxyFor, setNoProxyFor] = useState<Profile | null>(null);
  const [query, setQuery] = useState("");
  const [tag, setTag] = useState("");
  // The stage filter (5.5): "" is every stage, "\u0000none" is no stage.
  const [stage, setStage] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  /** `undefined` closed, `null` making new ones, a profile means copying it. */
  const [bulk, setBulk] = useState<Profile | null | undefined>(undefined);
  const [csv, setCsv] = useState(false);
  const [gologin, setGologin] = useState(false);
  const [cookiesFor, setCookiesFor] = useState<Profile | null>(null);
  const [extFor, setExtFor] = useState<Profile | null>(null);
  const [netFor, setNetFor] = useState<Profile | null>(null);
  const [qrFor, setQrFor] = useState<Profile | null>(null);
  // The synchronised group, polled while it runs so the banner's counter and
  // membership stay true to the agent rather than to the click that started it.
  const [mirror, setMirror] = useState<MirrorStatus | null>(null);
  const [mirrorNote, setMirrorNote] = useState<string | null>(null);
  // Warm-ups in progress, polled while any runs.
  const [warmFor, setWarmFor] = useState<Profile[] | null>(null);
  const [warm, setWarm] = useState<WarmProgress[]>([]);
  useEffect(() => {
    if (!shell?.agent_ready || shell.mode === "local") return;
    let stop = false;
    const tick = async () => {
      if (document.visibilityState === "hidden") return;
      try {
        const s = await api.warmStatus();
        if (!stop) setWarm(s);
      } catch {
        if (!stop) setWarm([]);
      }
    };
    void tick();
    const h = setInterval(() => void tick(), 3000);
    return () => {
      stop = true;
      clearInterval(h);
    };
  }, [shell?.agent_ready, shell?.mode]);
  // Farming plans (agent/src/farm.rs). The agent starts local sessions on
  // its own; a team one needs this window -- the lock and the keys are here --
  // so while it is open it claims the due ones and starts them the way the
  // Warm button does. It also sets the stage a finished profile asked for.
  const [farms, setFarms] = useState<{ now_ms: number; farms: Farm[] } | null>(null);
  const profilesNow = useRef<Profile[]>([]);
  profilesNow.current = profiles;
  useEffect(() => {
    if (!shell?.agent_ready || shell.mode === "local") return;
    let stop = false;
    const tick = async () => {
      if (document.visibilityState === "hidden") return;
      try {
        for (const d of await api.farmDue()) {
          let plan;
          try {
            plan = await api.farmClaim(d.farm_id, d.profile_id);
          } catch {
            continue; // no longer due: another window, or the hours ran out
          }
          try {
            const r = await api.warmStart([{ id: d.profile_id, origin: d.origin }], plan);
            const refused = r.refused.find((x) => x.id === d.profile_id);
            if (refused) await api.farmFail(d.farm_id, d.profile_id, say({ code: refused.code, message: refused.reason }));
          } catch (e) {
            await api.farmFail(d.farm_id, d.profile_id, say(e));
          }
        }
        const list = await api.farmList();
        for (const f of list.farms) {
          for (const [pid, tr] of Object.entries(f.tracks)) {
            if (!tr.stage_pending) continue;
            const p = profilesNow.current.find((x) => x.id === pid);
            if (!p) continue; // not in the list being shown; next time
            // Only over the stage the plan set: one the operator changed by
            // hand since ("banned") is theirs.
            if ((p.status ?? "") === "warming") {
              try {
                await saveStage(p, tr.stage_pending);
              } catch {
                continue;
              }
            }
            await api.farmStageApplied(f.id, pid);
          }
        }
        if (!stop) setFarms(list.farms.length > 0 ? list : null);
      } catch {
        if (!stop) setFarms(null);
      }
    };
    void tick();
    const h = setInterval(() => void tick(), 20_000);
    return () => {
      stop = true;
      clearInterval(h);
    };
  }, [shell?.agent_ready, shell?.mode]);
  const refreshFarms = async () => {
    const list = await api.farmList();
    setFarms(list.farms.length > 0 ? list : null);
  };
  useEffect(() => {
    if (!shell?.agent_ready || shell.mode === "local") return;
    let stop = false;
    const tick = async () => {
      if (document.visibilityState === "hidden") return;
      try {
        const s = await api.mirrorStatus();
        if (!stop) setMirror(s.active ? s : null);
      } catch {
        if (!stop) setMirror(null);
      }
    };
    void tick();
    const h = setInterval(() => void tick(), 2000);
    return () => {
      stop = true;
      clearInterval(h);
    };
  }, [shell?.agent_ready, shell?.mode]);
  const [view, setView] = useState<View>("profiles");
  const [labTab, setLabTab] = useState<LabTab>("coherence");
  const [suiteOverview, setSuiteOverview] = useState<SuiteOverview | null>(null);
  const [openOnly, setOpenOnly] = useState(false);
  /** A line of information at the top of the window, and — when it is about a
   *  launch — which profile it is about.
   *
   *  One piece of state rather than two, so the sentence and the thing it
   *  describes cannot get out of step. `forProfile` is null for a notice with
   *  no lifetime: an export that finished, an import that landed. */
  const [notice, setNotice] = useState<{ text: string; forProfile: string | null } | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  /** Which settings tab opens. "Connect a server" in Users means the team
   *  tab; it opened on General, one more click away from the only field that
   *  matters there, and a tester could not find where to sign in (14.10.2026). */
  const [settingsTab, setSettingsTab] = useState<"general" | "team" | "about">("general");
  // Applied at the root before anything renders, so the first paint is already
  // the right theme rather than a flash of the wrong one.
  useTheme();
  const { t, say, resolved } = useI18n();
  const isZh = resolved === "zh";
  const { ask, dialog: askDialog } = useAsk();

  const [updAuthModalOpen, setUpdAuthModalOpen] = useState(false);
  const [updAuthServer, setUpdAuthServer] = useState("https://156.240.236.16:8443");
  const [updAuthUser, setUpdAuthUser] = useState("");
  const [updAuthPass, setUpdAuthPass] = useState("");
  const [updAuthBusy, setUpdAuthBusy] = useState(false);
  const [updAuthErr, setUpdAuthErr] = useState<string | null>(null);

  const handleManualCheckUpdate = useCallback(async () => {
    if (manualCheckingUpdate) return;
    setManualCheckingUpdate(true);
    setUpdateCheckFeedback(null);
    if (updateFeedbackTimerRef.current) {
      clearTimeout(updateFeedbackTimerRef.current);
      updateFeedbackTimerRef.current = null;
    }
    try {
      const res = await api.checkUpdate({ allowAutoKnock: false });
      setUpdate(res);
      if (res.status === "available" && res.latest) {
        try {
          localStorage.removeItem("fury.update.dismissed");
        } catch {
          // ignore
        }
        setDismissedUpdate(null);
        void api.setUiPrefs({ update_dismissed: null }).catch(() => {});
        const latestClean = res.latest.replace(/^v/i, "");
        setUpdateCheckFeedback({
          kind: "info",
          text: isZh ? `发现新版本 v${latestClean}` : `Update v${latestClean} available`,
        });
      } else if (res.status === "current") {
        setUpdateCheckFeedback({
          kind: "ok",
          text: isZh ? `已是最新 v${res.current}` : `Up to date v${res.current}`,
        });
        updateFeedbackTimerRef.current = setTimeout(() => setUpdateCheckFeedback(null), 5000);
      } else if (res.status === "unauthenticated") {
        const currentSrv = shell?.admin_gate_server_url?.trim() || "https://156.240.236.16:8443";
        setUpdAuthServer(currentSrv.includes("156.238.245.223") ? "https://156.240.236.16:8443" : currentSrv);
        const defaultUser = shell?.admin_gate_user?.username || shell?.admin_gate_last_username || "";
        if (!updAuthUser && defaultUser) {
          setUpdAuthUser(defaultUser);
        }
        setUpdAuthErr(null);
        setUpdAuthModalOpen(true);
      } else {
        setUpdateCheckFeedback({
          kind: "err",
          text: res.message || (isZh ? "检测更新失败" : "Update check failed"),
        });
        updateFeedbackTimerRef.current = setTimeout(() => setUpdateCheckFeedback(null), 6000);
      }
    } catch (e: unknown) {
      setUpdateCheckFeedback({
        kind: "err",
        text: String((e as { message?: string } | null)?.message || e),
      });
      updateFeedbackTimerRef.current = setTimeout(() => setUpdateCheckFeedback(null), 6000);
    } finally {
      setManualCheckingUpdate(false);
    }
  }, [manualCheckingUpdate, isZh]);

  const [fatal, setFatal] = useState<string | null>(null);

  // A team check cannot be stored on the server yet, so keep its observation
  // while this account is open. A different server, account or organisation
  // starts a new scope instead of showing an old account's exit beside a new
  // one.
  useEffect(() => {
    proxyScopeRef.current = proxyScope;
    setProxyActions(new Map());
  }, [proxyScope]);
  const visibleProxyActions = proxyScopeRef.current === proxyScope ? proxyActions : new Map<string, ProxyAction>();

  useEffect(() => {
    // Caught, because this is the one call with nothing behind it. Without a
    // catch a failure here left the splash on screen for ever — an application
    // that looks like it is still starting, and never will.
    api.shell().then(setShell, (e) => setFatal(say(e)));
  }, []);

  // ⌘K, or Ctrl+K where there is no command key. Registered on the window so it
  // works from anywhere, including with focus in the search field.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const [workspaceMode, setWorkspaceMode] = useState<"admin" | "user">(() => {
    try {
      const saved = localStorage.getItem("camoufox.workspaceMode");
      if (saved === "user" || saved === "admin") return saved;
    } catch {
      // ignore
    }
    return "admin";
  });
  const switchWorkspaceMode = useCallback((next: "admin" | "user") => {
    setWorkspaceMode(next);
    try {
      localStorage.setItem("camoufox.workspaceMode", next);
    } catch {
      // ignore
    }
    void api.setUiPrefs({ workspace_mode: next }).catch(() => {});
  }, []);

  const local = shell?.mode === "local";
  const isClientEdition = shell?.edition === "client";
  const adminGateLocked = Boolean(shell?.admin_gate_required && !shell?.admin_gate_unlocked);
  const inUserWorkspace = isClientEdition || workspaceMode === "user";
  // Where a NEW profile is made: the open project's world, else the shell's.
  // With no project open on a connected shell the dialogs ask instead.
  const newOrigin: "local" | "team" =
    active?.origin === "local" || active?.origin === "team" ? active.origin : local ? "local" : "team";
  const canChooseOrigin = !local && !active;
  // The CSV and anti-detect imports file profiles on this computer.
  const importsHere = local || !active || active.origin === "local";
  // Local mode has nobody to sign in as. Team mode does, and until it happens
  // there is nothing to show.
  const ready = shell !== null && !adminGateLocked && !inUserWorkspace && (local || shell.signed_in);
  const cloud = useAdminCloudProfiles(ready && view === "profiles" && active?.origin !== "team" ? adminCloudScope(shell) : null);

  useEffect(() => {
    if (!shell || adminGateLocked || inUserWorkspace) return;
    let off = false;
    try {
      off = localStorage.getItem("fury.update.auto") === "off";
    } catch {
      /* default: on */
    }
    if (off) return;
    const check = () => api.checkUpdate().then(setUpdate, () => {});
    void check();
    const every = setInterval(check, 6 * 60 * 60 * 1000);
    return () => clearInterval(every);
  }, [shell?.admin_gate_unlocked, shell?.edition, adminGateLocked, inUserWorkspace]);

  useEffect(() => {
    const onLocked = () => {
      setProfiles([]);
      setProjects([]);
      setProxyList([]);
      setActive(null);
      setPaletteOpen(false);
      setSettingsOpen(false);
      void api.shell().then(setShell, () => {});
    };
    window.addEventListener("camoufox:admin-gate-locked", onLocked);
    return () => window.removeEventListener("camoufox:admin-gate-locked", onLocked);
  }, []);

  const lockAdminGate = useCallback(async () => {
    try {
      await api.adminGateLogout();
    } catch {
      // ignore network logout failure; local session is still cleared
    }
    setProfiles([]);
    setProjects([]);
    setProxyList([]);
    setActive(null);
    setPaletteOpen(false);
    setSettingsOpen(false);
    void api.shell().then(setShell, () => {});
  }, []);

  const load = useCallback(async () => {
    setError(null);
    try {
      const list = await api.projects();
      setProjects(list);
      // The app opens on every profile, not on whichever project happened to
      // sort first. A project is a filter the operator chooses; choosing one
      // for them hides the rest of their work behind a click they did not know
      // they had to make. A project that disappears while selected drops the
      // filter rather than jumping to another one.
      setActive((current) => (current ? (list.find((p) => p.id === current.id) ?? null) : null));
      void api.personas().then((ps) => setPersonaIds(new Set(ps.map((x) => x.id))), () => {});
      // Identity only exists with a server.
      setMe(local ? null : await api.me());
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) void api.shell().then(setShell);
      else setError(say(e));
    }
  }, [local]);

  useEffect(() => {
    if (ready) void load();
  }, [ready, load]);

  // `scope` overrides which project's rows to load, for the one case the state
  // cannot answer: a caller that has just deleted the active project. React
  // applies setActive on the next render, so this callback still closes over
  // the old value and would ask the server for a project that no longer
  // exists — which answers 404, and 404 renders as "not found, or you no
  // longer have access" next to a delete that in fact worked.
  const [submitTrash] = useState(singleLocalMutation);
  const [beginProfileRefresh] = useState(latestLocalRefresh);
  const refreshing = useRef(false);
  const currentRows = useRef({ profiles, launching, ready, active });
  currentRows.current = { profiles, launching, ready, active };
  const lastOverviewFetchRef = useRef(0);
  const refreshProfiles = useCallback(async (scope?: string | null, forceOverview = false) => {
    if (active !== currentRows.current.active || ready !== currentRows.current.ready) return;
    const latest = beginProfileRefresh();
    refreshing.current = ready;
    if (!ready) {
      setProfiles([]);
      return;
    }
    try {
      const [rows, list, current] = await Promise.all([
        api.profiles(
          scope === undefined ? active?.id : (scope ?? undefined),
          scope === undefined ? active?.origin : projects.find((p) => p.id === scope)?.origin,
        ),
        api.projects(),
        api.shell(),
      ]);
      if (!latest()) return;
      setProfiles(rows);
      setProjects(list);
      setShell(current);
      void api.proxies().then(setProxyList, () => {});
      const now = Date.now();
      if (forceOverview || now - lastOverviewFetchRef.current >= 15_000) {
        lastOverviewFetchRef.current = now;
        void api.suiteOverview().then(setSuiteOverview, () => {});
      }
      // A launch notice outlives its launch by exactly one poll.
      //
      // Here rather than in the Close button, because the browser is closed
      // from its own window at least as often as from ours, and a message that
      // only clears when you press the right button is the same bug with a
      // narrower door. A profile that has left the list entirely counts as
      // closed too.
      setNotice((n) => {
        if (n?.forProfile == null) return n;
        const row = rows.find((p) => p.id === n.forProfile);
        const stillOpen =
          row !== undefined &&
          isOpenHere(row, {
            local: current.mode === "local",
            userId: me?.user_id,
            machine: current.machine_name,
          });
        return stillOpen ? n : null;
      });
      // Borrowed profiles come from a different endpoint and a different
      // account's organisation, so they are fetched separately and their
      // failure is not allowed to empty the main list -- a server that answers
      // about your own profiles and stumbles on somebody else's grant should
      // cost you the borrowed ones only.
      if (current.mode !== "local") {
        try {
          const sharedRows = await api.sharedWithMe();
          if (latest()) setShared(sharedRows);
        } catch {
          if (latest()) setShared([]);
        }
      } else {
        setShared([]);
      }
    } catch (e) {
      if (!latest()) return;
      if (e instanceof ApiError && e.status === 401) void api.shell().then(setShell);
      else setError(say(e));
    } finally {
      if (latest()) refreshing.current = false;
    }
  }, [active, ready, me?.user_id, beginProfileRefresh]);

  useEffect(() => {
    void refreshProfiles(undefined, true);
    const timer = setInterval(() => {
      if (document.visibilityState !== "hidden" && !refreshing.current) {
        void refreshProfiles();
      }
    }, 5_000);
    const onVis = () => {
      if (document.visibilityState === "visible") {
        void refreshProfiles(undefined, true);
      }
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [refreshProfiles]);

  useEffect(() => {
    autoCheckUnmountedRef.current = false;
    return () => {
      autoCheckUnmountedRef.current = true;
    };
  }, []);

  // Auto-check unchecked or stale proxies in background (persistent queue, max 3 concurrent).
  // Never cancels in-flight queue on periodic 5s profile refreshes, and retries failed checks after 60s.
  useEffect(() => {
    if (!shell || !ready) return;
    const STALE_MS = 15 * 60 * 1000;
    const RETRY_COOLDOWN_MS = 60 * 1000;
    const now = Date.now();
    const isStaleRep = (rep?: IpReputationReport | null, ip?: string | null) => {
      if (!rep || !rep.checkedAt) return true;
      if ((rep.schemaVersion ?? 1) < 2) return true;
      if (ip && rep.ip && rep.ip !== ip) return true;
      const ts = Date.parse(rep.checkedAt);
      return !Number.isFinite(ts) || now - ts > STALE_MS;
    };
    const enqueueIfNeeded = (origin: "local" | "team", id: string, rep?: IpReputationReport | null, ip?: string | null) => {
      const k = `${proxyScope}:${proxyActionKey(origin, id)}`;
      if (autoCheckQueuedKeysRef.current.has(k)) return;
      const lastAttempt = autoCheckedProxyIds.current.get(k);
      if (lastAttempt && now - lastAttempt < RETRY_COOLDOWN_MS) return;
      if (isStaleRep(rep, ip)) {
        autoCheckQueuedKeysRef.current.add(k);
        autoCheckQueueRef.current.push({ key: k, origin, id });
      }
    };
    for (const p of profiles) {
      if (!p.proxy || (p.origin !== "local" && p.origin !== "team")) continue;
      if (p.proxy.kind === "wireguard") continue;
      enqueueIfNeeded(p.origin, p.proxy.id, p.proxy.last_reputation ?? null, p.proxy.last_ip ?? null);
    }
    if (Array.isArray(proxyList)) {
      const side: "local" | "team" = local ? "local" : "team";
      for (const px of proxyList) {
        if (px.kind === "wireguard") continue;
        enqueueIfNeeded(side, px.id, px.last_reputation ?? null, px.last_ip ?? null);
      }
    }
    if (autoCheckQueueRef.current.length === 0) return;

    const MAX_CONCURRENT = 3;
    const pump = async () => {
      autoCheckWorkersRunningRef.current += 1;
      try {
        while (!autoCheckUnmountedRef.current) {
          const item = autoCheckQueueRef.current.shift();
          if (!item) break;
          autoCheckedProxyIds.current.set(item.key, Date.now());
          const runner = runProxyActionRef.current;
          if (!runner) {
            autoCheckQueuedKeysRef.current.delete(item.key);
            break;
          }
          try {
            const ok = await runner("check", item.origin, item.id);
            if (ok) {
              // Mark succeeded so we don't re-check within STALE_MS
              autoCheckedProxyIds.current.set(item.key, Date.now() + STALE_MS);
            }
          } catch {
            // Allow retry after RETRY_COOLDOWN_MS
          } finally {
            autoCheckQueuedKeysRef.current.delete(item.key);
          }
        }
      } finally {
        autoCheckWorkersRunningRef.current = Math.max(0, autoCheckWorkersRunningRef.current - 1);
      }
    };

    const slotsToStart = Math.min(
      MAX_CONCURRENT - autoCheckWorkersRunningRef.current,
      autoCheckQueueRef.current.length,
    );
    for (let i = 0; i < slotsToStart; i++) {
      void pump();
    }
  }, [profiles, proxyList, proxyScope, local, shell, ready]);

  if (fatal) {
    return (
      <div className="splash">
        <div>Camoufox Studio</div>
        <p className="error" style={{ maxWidth: 460, marginTop: "var(--s-4)" }}>
          {fatal}
        </p>
        <div style={{ display: "flex", gap: 10, marginTop: 12 }}>
          <button className="ghost" onClick={() => window.location.reload()}>
            {t("app.retry")}
          </button>
          <button
            className="primary"
            onClick={() => {
              setUpdAuthErr(null);
              setUpdAuthModalOpen(true);
            }}
          >
            {isZh ? "免敲门在线修复更新" : "Knock-Free Repair Update"}
          </button>
        </div>
        {updAuthModalOpen && (
          <div
            role="dialog"
            aria-modal="true"
            style={{
              position: "fixed",
              inset: 0,
              background: "rgba(0,0,0,0.7)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              zIndex: 9999,
              padding: 20,
            }}
            onClick={() => { if (!updAuthBusy) setUpdAuthModalOpen(false); }}
          >
            <div
              className="card"
              style={{ width: "100%", maxWidth: 400, padding: 22, textAlign: "left" }}
              onClick={(ev) => ev.stopPropagation()}
            >
              <div style={{ fontSize: 16, fontWeight: 700, marginBottom: 4 }}>
                {isZh ? "免敲门在线修复更新" : "Knock-Free Repair Update"}
              </div>
              <div className="muted small" style={{ marginBottom: 14 }}>
                {isZh ? "输入云端账号密码即可免敲门下载并安装最新修复补丁。" : "Enter cloud credentials to download and install the latest hot-patch without port knocking."}
              </div>
              <form
                onSubmit={async (ev) => {
                  ev.preventDefault();
                  if (!updAuthUser.trim() || !updAuthPass) {
                    setUpdAuthErr(isZh ? "请输入账号和密码。" : "Enter username and password.");
                    return;
                  }
                  setUpdAuthBusy(true);
                  setUpdAuthErr(null);
                  try {
                    const targetSrv = updAuthServer.trim() || "https://156.240.236.16:8443";
                    const chk = await api.checkUpdate({
                      serverUrl: targetSrv,
                      username: updAuthUser.trim(),
                      password: updAuthPass,
                      allowAutoKnock: false,
                    });
                    if (chk.status === "unauthenticated") {
                      setUpdAuthErr(chk.message || (isZh ? "账号或密码错误。" : "Invalid credentials."));
                      return;
                    }
                    if (chk.status === "unreachable") {
                      setUpdAuthErr(chk.message || (isZh ? "无法连接免敲门更新服务。" : "Update server unreachable."));
                      return;
                    }
                    await api.installUpdate({
                      serverUrl: targetSrv,
                      username: updAuthUser.trim(),
                      password: updAuthPass,
                      allowAutoKnock: false,
                    });
                    window.location.reload();
                  } catch (err: unknown) {
                    setUpdAuthErr(String((err as { message?: string } | null)?.message || err));
                  } finally {
                    setUpdAuthBusy(false);
                  }
                }}
              >
                <label className="small muted" style={{ display: "block", marginBottom: 4 }}>
                  {isZh ? "更新服务器" : "Server URL"}
                </label>
                <input
                  value={updAuthServer}
                  onChange={(ev) => setUpdAuthServer(ev.target.value)}
                  style={{ width: "100%", marginBottom: 10 }}
                />
                <label className="small muted" style={{ display: "block", marginBottom: 4 }}>
                  {isZh ? "账号" : "Username"}
                </label>
                <input
                  value={updAuthUser}
                  onChange={(ev) => setUpdAuthUser(ev.target.value)}
                  autoFocus
                  style={{ width: "100%", marginBottom: 10 }}
                />
                <label className="small muted" style={{ display: "block", marginBottom: 4 }}>
                  {isZh ? "密码" : "Password"}
                </label>
                <input
                  type="password"
                  value={updAuthPass}
                  onChange={(ev) => setUpdAuthPass(ev.target.value)}
                  style={{ width: "100%", marginBottom: 12 }}
                />
                {updAuthErr && (
                  <div style={{ color: "#f87171", fontSize: 12.5, marginBottom: 10 }}>
                    {updAuthErr}
                  </div>
                )}
                <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
                  <button type="button" className="ghost" disabled={updAuthBusy} onClick={() => setUpdAuthModalOpen(false)}>
                    {isZh ? "取消" : "Cancel"}
                  </button>
                  <button type="submit" className="primary" disabled={updAuthBusy}>
                    {updAuthBusy ? (isZh ? "修复安装中…" : "Updating…") : (isZh ? "立即下载并修复" : "Download & Repair")}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}
      </div>
    );
  }

  if (!shell) return <div className="splash">Fury</div>;

  // User / Sub-account mode: render clean full-screen knock + cloud console with local engine & async sync.
  // Allowed even when Admin Gate is locked so standard cloud users can log in and use User Mode
  // while Admin Studio & local admin RPCs remain strictly locked.
  if (inUserWorkspace) {
    return (
      <div style={{ minHeight: "100vh", background: "var(--bg)", color: "var(--text)" }}>
        <Suspense fallback={null}>
          <CloudConsoleView
            isZh={isZh}
            fullScreen
            version={shell.version}
            workspaceMode="user"
            localBrowsing={shell.local_browsing && shell.firefox_menu ? { labels: !!shell.browsing_labels, menu: !!shell.firefox_menu, workspaces: !!shell.firefox_workspaces } : undefined}
            onSwitchWorkspaceMode={isClientEdition ? undefined : switchWorkspaceMode}
          />
        </Suspense>
      </div>
    );
  }

  if (adminGateLocked) {
    return (
      <Suspense fallback={<div className="splash">Camoufox Studio</div>}>
        <AdminGateLogin
          version={shell.version}
          serverUrl={shell.admin_gate_server_url}
          lastUsername={shell.admin_gate_last_username}
          onUnlocked={async (res) => {
            const nextShell = await api.shell();
            setShell(nextShell);
            switchWorkspaceMode(res.workspaceMode);
          }}
          onEnterUserMode={() => switchWorkspaceMode("user")}
        />
      </Suspense>
    );
  }

  if (signingUp) {
    return (
      <Suspense fallback={<div className="splash">Fury</div>}>
        <Signup
          version={shell.version}
          onDone={() => {
            setSigningUp(false);
            void api.shell().then(setShell);
          }}
          onCancel={() => setSigningUp(false)}
          serverUrl={shell.server_url}
        />
      </Suspense>
    );
  }

  if (enrolling) {
    return (
      <Suspense fallback={<div className="splash">Fury</div>}>
        <Enrol
          version={shell.version}
          onDone={() => {
            setEnrolling(false);
            void api.shell().then(setShell);
          }}
          onCancel={() => setEnrolling(false)}
          serverUrl={shell.server_url}
        />
      </Suspense>
    );
  }

  if (!local && !shell.signed_in) {
    return (
      <Suspense fallback={<div className="splash">Fury</div>}>
        {shell.server_url ? (
          <Login
            version={shell.version}
            onSuccess={() => void api.shell().then(setShell)}
            onEnrol={() => setEnrolling(true)}
            onSignup={() => setSigningUp(true)}
            onLocal={() => void api.shell().then(setShell)}
            lastEmail={shell.last_email}
          />
        ) : (
          <ServerSetup
            version={shell.version}
            onDone={setShell}
            onSignup={() => setSigningUp(true)}
            onEnrol={() => setEnrolling(true)}
            onLocal={() => void api.shell().then(setShell)}
            lastServer={shell.last_server}
            lastEmail={shell.last_email}
          />
        )}
      </Suspense>
    );
  }

  if (!local && !shell.org_key_ready) {
    return (
      <Suspense fallback={<div className="splash">Fury</div>}>
        <Login
          version={shell.version}
          onSuccess={() => void api.shell().then(setShell)}
          onEnrol={() => setEnrolling(true)}
          onSignup={() => setSigningUp(true)}
          onLocal={() => void api.shell().then(setShell)}
          unlockFor={shell.last_email}
          awaitingKey={shell.awaiting_key}
        />
      </Suspense>
    );
  }

  const signOut = async () => {
    await api.logout();
    setMe(null);
    setProjects([]);
    setActive(null);
    setShell(await api.shell());
  };

  const launchProfileNow = async (profile: Profile, force = false) => {
    if (launching.has(profile.id)) return;
    setLaunching((prev) => new Set(prev).add(profile.id));
    setError(null);
    setNoProxyFor(null);
    try {
      const res = await api.launch(profile.id, force, profile.origin);
      // Restrictions are the technical half of "an operator cannot take the
      // data home", and they are applied silently. Saying which ones landed is
      // the difference between a browser that behaves oddly and one whose
      // limits were explained.
      // Named in words, not in flags. This printed the field names off the
      // wire — "autofill_only, deny_cdp, lock_data_export, lock_devtools,
      // wipe_on_exit" — which is the server's vocabulary and nobody else's, and
      // in a bar that looks like the one errors use. It was read as five things
      // having gone wrong. They are one thing, decided on purpose: this account
      // was opened for somebody who may use it and may not carry it away.
      const applied = Object.entries(res.restrictions ?? {})
        .filter(([, on]) => on)
        .map(([k]) => t(restrictionKey(k)))
        .filter(Boolean);
      if (applied.length > 0) {
        setNotice({
          text: t("app.launchRestricted", { list: applied.join("; ") }),
          forProfile: profile.id,
        });
      }
      await refreshProfiles();
    } catch (e) {
      setError(say(e));
      if (e instanceof ApiError && e.code === "err.noProxy") setNoProxyFor(profile);
    } finally {
      setLaunching((prev) => {
        const next = new Set(prev);
        next.delete(profile.id);
        return next;
      });
    }
  };

  const pullCloudProfileNow = async (cloudProfile: CloudProfileRow) => {
    if (pullingCloudIds.has(cloudProfile.id)) return;
    const label = cloudProfile.name || cloudProfile.id;
    setPullingCloudIds((prev) => new Set(prev).add(cloudProfile.id));
    setError(null);
    setNotice({
      text: isZh
        ? `正在将云端环境「${label}」Zstd 压缩下载并同步到本地…`
        : `Downloading and syncing cloud profile "${label}" to local…`,
      forProfile: null,
    });
    try {
      const res = await api.cloudSyncPull([cloudProfile.id], "upsert", null, { adminWorkspace: true });
      const item = res.results?.[0];
      if (!res.ok || !item?.ok) {
        throw new Error(item?.error || (isZh ? "下载同步到本地失败" : "Failed to sync cloud profile to local"));
      }
      const wire = typeof item.wireBytes === "number" && item.wireBytes > 0
        ? item.wireBytes
        : typeof item.compressedBytes === "number" && item.compressedBytes > 0
          ? item.compressedBytes
          : (item.dataBytes ?? 0);
      const sizeLabel = wire > 0
        ? wire < 1024
          ? `${wire} B`
          : wire < 1024 * 1024
            ? `${(wire / 1024).toFixed(1)} KB`
            : `${(wire / (1024 * 1024)).toFixed(2)} MB`
        : (isZh ? "仅配置" : "config only");
      const savedTag = typeof item.savedPct === "number" && item.savedPct > 0
        ? (isZh ? `，省 ${Math.round(item.savedPct)}%` : `, -${Math.round(item.savedPct)}%`)
        : "";
      await Promise.all([load(), refreshProfiles(undefined, true)]);
      cloud.refresh();
      setNotice({
        text: isZh
          ? `✅ 已将云端环境「${item.profileName || label}」同步到本地（${sizeLabel}${savedTag}）。`
          : `✅ Synced cloud profile "${item.profileName || label}" to local (${sizeLabel}${savedTag}).`,
        forProfile: item.profileId || cloudProfile.id,
      });
    } catch (e) {
      setNotice(null);
      setError(say(e));
    } finally {
      setPullingCloudIds((prev) => {
        const next = new Set(prev);
        next.delete(cloudProfile.id);
        return next;
      });
    }
  };

  const onLaunch = async (profile: Profile, force = false) => {
    if (launching.has(profile.id)) return;
    const verdict = assess(profile, personaIds, profiles);
    if (verdict.level === "block" && !verdict.hardBlock && verdict.geoMismatch) {
      const reasons = [
        ...verdict.notes.map((n) => t(n.key, n.vars)),
        ...(verdict.customNotes?.map((cn) => (isZh ? cn.zh : cn.en)) ?? []),
      ].filter(Boolean);
      setGeoLaunchConfirm({ profile, force, reasons });
      return;
    }
    if (profile.proxy && (profile.origin === "local" || profile.origin === "team")) {
      const action = proxyActions.get(proxyActionKey(profile.origin, profile.proxy.id));
      const rep = proxyReputation(action, profile.proxy.last_reputation ?? null);
      if (rep && rep.recommendation === "reject") {
        setIpRiskLaunchConfirm({ profile, force, reputation: rep });
        return;
      }
    }
    await launchProfileNow(profile, force);
  };

  const confirmGeoLaunch = async (mode: "convert" | "keep") => {
    if (!geoLaunchConfirm || geoConfirmBusy) return;
    const { profile, force } = geoLaunchConfirm;
    if (mode === "keep") {
      setGeoLaunchConfirm(null);
      await launchProfileNow(profile, force);
      return;
    }
    setGeoConfirmBusy(true);
    setError(null);
    try {
      // Switch pinned timezone/languages to follow the proxy exit (null = dynamic follow-IP)
      const nextOverrides = profile.overrides ? { ...profile.overrides } : {};
      if ("geolocation" in nextOverrides) delete (nextOverrides as Record<string, unknown>).geolocation;
      const proxyId = profile.proxy?.id ?? profile.proxy_id ?? null;
      await api.saveProfile(
        profile.origin === "local"
          ? {
            ...profile,
            proxy_id: proxyId,
            proxy: null,
            timezone: null,
            languages: null,
            overrides: nextOverrides,
            allow_no_proxy: proxyId ? false : profile.allow_no_proxy,
          }
          : {
            ...profile,
            proxy: proxyId ? { id: proxyId } : null,
            timezone: null,
            languages: null,
            overrides: nextOverrides,
          },
        profile.origin,
      );
      await refreshProfiles();
      setGeoLaunchConfirm(null);
      setNotice({
        text: isZh
          ? `已将「${profile.name}」环境转换为跟随出口 IP（${profile.proxy?.country || ""}${profile.proxy?.last_timezone ? ` · ${profile.proxy.last_timezone}` : ""}），正在打开…`
          : `Converted "${profile.name}" to follow proxy exit${profile.proxy?.last_timezone ? ` (${profile.proxy.last_timezone})` : ""}; opening…`,
        forProfile: profile.id,
      });
      await launchProfileNow(
        { ...profile, timezone: null, languages: null, overrides: nextOverrides },
        force,
      );
    } catch (e) {
      setError(say(e));
    } finally {
      setGeoConfirmBusy(false);
    }
  };

  // Tags in use. Groups were a second, weaker version of this — one label where
  // a tag list allows several — and two ways to sort the same profiles is one
  // too many. Projects are the unit that carries access, so nothing was lost.
  const allCloudOnly = cloudOnlyProfiles(profiles, cloud.profiles, cloud.localProfileIds);
  const cloudByProject = groupCloudProfiles(projects, cloud.profiles, allCloudOnly);
  const cloudOnly = active ? cloudByProject.get(active.id) ?? [] : allCloudOnly;
  const listed = [...cloudOnly, ...profiles];
  const tags = Array.from(new Set(listed.flatMap((p) => p.tags))).sort();
  // Stages in use, lower-cased so "Banned" and "banned" are one filter.
  const stages = Array.from(new Set(listed.map((p) => (p.status ?? "").trim().toLowerCase()).filter(Boolean))).sort();

  // Cloud-only filter choices can disappear on disconnect or when entering a local project.
  const activeTag = tag === "\u0000none" || tags.includes(tag) ? tag : "";
  const activeStage = stage === "\u0000none" || stages.includes(stage) ? stage : "";
  // Bulk actions, proxy checks, launch and delete must only receive real Studio profiles.
  const shown = filterProfiles(profiles, query, activeTag, activeStage, openOnly);
  const shownCloud = filterProfiles(cloudOnly, query, activeTag, activeStage, openOnly);

  // Exit sharing over EVERY profile, not the filtered view: the question is
  // how many accounts a site sees from one address.
  const exitCounts = exitSharing(profiles, proxyList);

  const runProxyAction = async (
    action: "check" | "rotate",
    origin: "local" | "team",
    proxyId: string,
  ): Promise<boolean> => {
    const key = proxyActionKey(origin, proxyId);
    const scope = proxyScopeRef.current;
    const activeKey = `${scope}:${key}`;
    if (activeProxyActions.current.has(activeKey)) return false;
    activeProxyActions.current.add(activeKey);
    const previousExit = proxyActions.get(key)?.exit;
    setProxyActions((actions) => new Map(actions).set(key, {
      action,
      status: "pending",
      exit: previousExit,
    }));
    let rechecking = false;
    try {
      if (action === "rotate") {
        const rotated = await api.rotateProxy(proxyId, origin);
        if (!rotated.ok) {
          if (scope === proxyScopeRef.current) {
            setProxyActions((actions) => new Map(actions).set(key, {
              action,
              status: "error",
              exit: previousExit,
              error: say({
                code: rotated.error_code ? `px.${rotated.error_code}` : null,
                message: rotated.error ?? t("px.rotateFailed"),
                vars: { status: rotated.status ?? "" },
              }),
            }));
          }
          return false;
        }
        rechecking = true;
        if (scope === proxyScopeRef.current) {
          setProxyActions((actions) => new Map(actions).set(key, {
            action: "check",
            status: "pending",
            exit: null,
            afterRotation: true,
          }));
        }
      }
      const result = await api.checkProxy("", null, proxyId, origin);
      if (scope === proxyScopeRef.current) {
        setProxyActions((actions) => new Map(actions).set(key, {
          action: "check",
          status: result.ok ? "ok" : "error",
          exit: result.ok
            ? { ip: result.ip, country: result.country, timezone: result.timezone }
            : rechecking ? null : previousExit,
          reputation: result.ok ? (result.reputation ?? null) : undefined,
          ms: result.ms,
          checkerCountry: result.checker_country,
          error: result.ok
            ? undefined
            : say({
              code: result.error_code ? `pxc.${result.error_code}` : null,
              message: result.error,
              vars: { why: result.error_detail ?? "" },
            }),
          errorCode: result.ok ? null : result.error_code,
        }));
      }
      void refreshProfiles();
      return result.ok;
    } catch (e) {
      if (scope === proxyScopeRef.current) {
        setProxyActions((actions) => new Map(actions).set(key, {
          action: rechecking ? "check" : action,
          status: "error",
          exit: rechecking ? null : previousExit,
          error: say(e),
        }));
      }
      return false;
    } finally {
      activeProxyActions.current.delete(activeKey);
    }
  };

  const checkProfileProxy = async (p: Profile) => {
    if (!p.proxy || (p.origin !== "local" && p.origin !== "team")) return;
    await runProxyAction("check", p.origin, p.proxy.id);
  };

  const rotateProfileProxy = async (p: Profile) => {
    if (!p.proxy || p.origin !== "local") return;
    await runProxyAction("rotate", p.origin, p.proxy.id);
  };
  runProxyActionRef.current = runProxyAction;

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });

  const toggleAll = () =>
    setSelected((prev) =>
      // Everything visible, not everything that exists: a search is narrowing
      // on purpose, and selecting rows nobody can see is how bulk deletes go
      // wrong.
      shown.every(p => prev.has(p.id)) ? new Set() : new Set(shown.map((p) => p.id)),
    );

  const chosen = shown.filter((p) => selected.has(p.id));
  const openable = chosen.filter((p) => !p.running);
  const closable = chosen.filter((p) => p.running);
  const protectedSelection = chosen.some(managed);
  const canTrashSelection = !protectedSelection || (chosen.length === 1 && !!shell.local_profile_management && canManage(chosen[0], "trash", launching.has(chosen[0].id)));

  const trashOne = (p: Profile) => submitTrash(async () => {
    if (busy || !shell.local_profile_management || !canManage(p, "trash", launching.has(p.id))) return;
    const confirmation = await ask(deletionPrompt(p, false, isZh));
    if (confirmation !== p.id) return;
    const snapshot = currentRows.current;
    const target = snapshot.profiles.find(row => row.origin === "local" && row.id === p.id);
    if (!snapshot.ready || !target || !sameLocalTarget(p, target) || !canManage(target, "trash", snapshot.launching.has(p.id))) {
      setError(localProfileFailure({ code: "local_profile_invalid" }, isZh));
      return;
    }
    setBusy(true); setError(null); setNotice(null);
    try {
      const result = await api.trashLocalProfile(p.id, confirmation);
      const text = localCommitNotice("trash", result, isZh);
      setProfiles(prev => prev.filter(row => row.origin !== "local" || row.id !== p.id));
      setSelected(prev => { const next = new Set(prev); next.delete(p.id); return next; });
      setNotice({ text, forProfile: null });
    } catch (err) { setError(localProfileFailure(err, isZh)); }
    finally { await refreshProfiles(undefined, true); setBusy(false); }
  });

  /** One at a time, deliberately.
   *
   *  Each launch expands a profile directory, brings up a relay and starts a
   *  browser; ten of those at once turns a laptop into a space heater and makes
   *  every one of them slower. Sequential also means a failure stops the run
   *  instead of burying itself in nine others. */
  const openMany = async () => {
    const targets = [...openable];
    if (targets.length === 0) return;
    setBusy(true);
    setError(null);
    setNotice({
      text: isZh ? `正在并发打开 ${targets.length} 个环境...` : `Opening ${targets.length} profiles...`,
      forProfile: null,
    });
    try {
      const res = await api.launchMany(targets.map((p) => p.id));
      await refreshProfiles();
      if (res.failed.length > 0) {
        setError(
          isZh
            ? `已打开 ${res.launched.length}/${targets.length} 个环境，失败 ${res.failed.length} 个：${res.failed.slice(0, 3).map((f) => f.error).join("；")}`
            : `Opened ${res.launched.length}/${targets.length}; failed ${res.failed.length}`,
        );
      } else {
        setNotice({
          text: isZh ? `已批量打开全部 ${res.launched.length} 个环境` : `Opened all ${res.launched.length} profiles`,
          forProfile: null,
        });
      }
    } catch (e) {
      setError(say(e));
    } finally {
      setBusy(false);
    }
  };

  const onStop = async (profile: Profile) => {
    setBusy(true);
    try {
      await api.stop(profile.id, profile.origin);
      await refreshProfiles();
    } catch (e) {
      setError(say(e));
    } finally {
      setBusy(false);
    }
  };

  const commands: Command[] = [
    { id: "act:new", label: t("cmd.newProfile"), run: () => setEditing(null) },
    { id: "act:settings", label: t("cmd.settings"), run: () => { setSettingsTab("general"); setSettingsOpen(true); } },
    { id: "act:trash", label: t("cmd.trash"), run: () => setView("trash") },
  ];


  // Lives here rather than in Settings because it needs the active project, the
  // ask() dialog and the notice bar — all of which belong to this screen.
  const exportProject = async () => {
          if (!active) return;
          const path = await ask({
            title: t("ex.exportTitle"),
            detail: t("ex.exportDetail"),
            placeholder: t("ex.path"),
            initial: `${active.name.replace(/[^\w.-]+/g, "-")}.fury`,
            confirmLabel: t("nav.export"),
          });
          if (!path) return;
          const pass = await ask({
            title: t("ex.passphrase"),
            detail: t("ex.exportDetail"),
            placeholder: t("ex.passphrase"),
            confirmLabel: t("nav.export"),
          });
          if (!pass) return;
          try {
            const r = await api.exportProject(active.id, path, pass);
            setNotice({
              text: t("ex.done", { kb: Math.round(r.bytes / 1024), path: r.path }),
              forProfile: null,
            });
          } catch (e) {
            setError(say(e));
          }
  };

  const importProject = async () => {
          const path = await ask({
            title: t("ex.importTitle"),
            detail: t("ex.importDetail"),
            placeholder: t("ex.path"),
            confirmLabel: t("nav.import"),
          });
          if (!path) return;
          const pass = await ask({
            title: t("ex.passphrase"),
            placeholder: t("ex.passphrase"),
            confirmLabel: t("nav.import"),
          });
          if (!pass) return;
          try {
            const r = await api.importProject(path, pass);
            setNotice({ text: t("ex.imported", { n: r.profiles }), forProfile: null });
            await load();
          } catch (e) {
            setError(say(e));
          }
  };

  // Read once per render rather than reached for in three places in the JSX.
  const dl = shell?.core_download ?? null;
  const shortStudioVersion = shell?.version ? `v${shell.version.split(" ")[0].replace(/^v/i, "")}` : "";
  const hasAvailableUpdate = Boolean(update && update.status === "available" && update.latest);

  return (
    <div className="app">
      {askDialog}
      {ipRiskLaunchConfirm && (
        <div
          className="scrim"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setIpRiskLaunchConfirm(null);
          }}
        >
          <div className="modal" style={{ height: "auto", maxHeight: "90vh", width: 660 }} role="dialog" aria-modal="true">
            <div className="modalHead">
              <h2>
                {isZh
                  ? `⛔ IP 风险预警 — 不建议采用当前代理`
                  : `⛔ IP Risk Alert — Do Not Adopt This Proxy`}
              </h2>
            </div>
            <div className="form" style={{ paddingTop: "var(--s-4)", overflowY: "auto" }}>
              <p className="hint" style={{ margin: "0 0 var(--s-3)" }}>
                {isZh
                  ? `环境「${ipRiskLaunchConfirm.profile.name}」当前出口 IP (${ipRiskLaunchConfirm.reputation.ip || ipRiskLaunchConfirm.profile.proxy?.last_ip || "?"}) 未通过六维风控阈值，继续使用容易触发账号风控或封禁。建议先更换/轮换代理后再打开。`
                  : `Profile "${ipRiskLaunchConfirm.profile.name}" exit IP (${ipRiskLaunchConfirm.reputation.ip || ipRiskLaunchConfirm.profile.proxy?.last_ip || "?"}) failed multi-source reputation checks. Rotate or replace the proxy before opening.`}
              </p>
              <IpReputationPanel reputation={ipRiskLaunchConfirm.reputation} isZh={isZh} compact />
            </div>
            <div className="modalFoot">
              <button className="ghost" onClick={() => setIpRiskLaunchConfirm(null)}>
                {isZh ? "取消（不采用此 IP）" : "Cancel (Do Not Adopt)"}
              </button>
              <div className="spacer" />
              <button
                onClick={() => {
                  const target = ipRiskLaunchConfirm.profile;
                  setIpRiskLaunchConfirm(null);
                  setEditTab("Proxy");
                  setEditing(target);
                }}
              >
                {isZh ? "去更换代理" : "Change Proxy"}
              </button>
              <button
                className="danger"
                onClick={() => {
                  const { profile, force } = ipRiskLaunchConfirm;
                  setIpRiskLaunchConfirm(null);
                  void launchProfileNow(profile, force);
                }}
              >
                {isZh ? "仍然强制打开" : "Open Anyway"}
              </button>
            </div>
          </div>
        </div>
      )}
      {geoLaunchConfirm && (
        <div
          className="scrim"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget && !geoConfirmBusy) setGeoLaunchConfirm(null);
          }}
        >
          <div
            className="palette"
            style={{ maxHeight: "none", maxWidth: 540 }}
            role="dialog"
            aria-modal="true"
          >
            <div style={{ padding: "var(--s-5) var(--s-5) var(--s-3)" }}>
              <div className="name" style={{ marginBottom: "var(--s-2)" }}>
                {isZh ? "环境地理/时区与代理出口不一致" : "Profile timezone contradicts proxy exit"}
              </div>
              <p className="hint" style={{ margin: "0 0 var(--s-3)" }}>
                {isZh
                  ? `环境「${geoLaunchConfirm.profile.name}」当前固定时区为 ${geoLaunchConfirm.profile.timezone || "—"}，而绑定代理出口为 ${geoLaunchConfirm.profile.proxy?.country || "?"}${geoLaunchConfirm.profile.proxy?.last_timezone ? ` (${geoLaunchConfirm.profile.proxy.last_timezone})` : ""}。`
                  : `Profile "${geoLaunchConfirm.profile.name}" pins ${geoLaunchConfirm.profile.timezone || "—"}, while its proxy exits in ${geoLaunchConfirm.profile.proxy?.country || "?"}${geoLaunchConfirm.profile.proxy?.last_timezone ? ` (${geoLaunchConfirm.profile.proxy.last_timezone})` : ""}.`}
              </p>
              {geoLaunchConfirm.reasons.length > 0 && (
                <div className="verdict bad" style={{ marginBottom: "var(--s-3)" }}>
                  {geoLaunchConfirm.reasons.join(" · ")}
                </div>
              )}
              <p className="hint" style={{ margin: 0 }}>
                {isZh
                  ? "选择「同意转换环境」将把时区与语言改为跟随代理出口并立即打开；选择「不转换打开」将保留当前固定配置强行启动。"
                  : "Choose \"Convert & Open\" to follow the proxy exit timezone/locale and launch, or \"Open Without Converting\" to keep current settings."}
              </p>
            </div>
            <div className="modalFoot" style={{ flexWrap: "wrap" }}>
              <div className="spacer" />
              <button
                type="button"
                className="ghost"
                disabled={geoConfirmBusy}
                onClick={() => setGeoLaunchConfirm(null)}
              >
                {t("ui.cancel")}
              </button>
              <button
                type="button"
                className="danger"
                disabled={geoConfirmBusy}
                onClick={() => void confirmGeoLaunch("keep")}
              >
                {isZh ? "不转换打开" : "Open Without Converting"}
              </button>
              <button
                type="button"
                className="primary"
                autoFocus
                disabled={geoConfirmBusy}
                onClick={() => void confirmGeoLaunch("convert")}
              >
                {geoConfirmBusy
                  ? (isZh ? "转换中…" : "Converting…")
                  : (isZh ? "同意转换环境并打开" : "Convert & Open")}
              </button>
            </div>
          </div>
        </div>
      )}
      <Sidebar
        projects={projects}
        cloudByProject={cloudByProject}
        active={active}
        shell={shell}
        me={me}
        onSelect={setActive}
        view={view}
        onView={setView}
        onNewProfile={() => setEditing(null)}
        onSettings={() => { setSettingsTab("general"); setSettingsOpen(true); }}
        onSupport={() => { setSettingsTab("about"); setSettingsOpen(true); }}
        onAdminLock={shell.admin_gate_required ? (() => void lockAdminGate()) : undefined}
        onRenameProject={async (p) => {
          const name = await ask({
            title: t("proj.rename"),
            placeholder: t("proj.newName"),
            initial: p.name,
            confirmLabel: t("ui.save"),
          });
          if (!name) return;
          await api.renameProject(p.id, name, p.origin);
          await load();
          await refreshProfiles();
        }}
        onDeleteProject={async (p) => {
          const go = await ask({
            title: t("proj.delete"),
            // Naming the number is the difference between a warning someone
            // reads and one they click through.
            detail:
              p.profile_count > 0
                ? t("proj.confirmDelete", { name: p.name, n: p.profile_count })
                : t("proj.confirmDeleteEmpty", { name: p.name }),
            confirmLabel: t("ui.delete"),
            danger: true,
          });
          if (go === null) return;
          try {
            await api.deleteProject(p.id, p.origin);
          } catch (e) {
            // Reported rather than swallowed. Without this the delete failed
            // in silence and the project simply stayed in the sidebar, which
            // is indistinguishable from a click that did not register.
            setError(say(e));
            return;
          }
          setActive(null);
          await load();
          // The rows change too, not just the sidebar: every profile that was
          // in this project is now in none, and until this ran the table went
          // on naming a project that no longer exists.
          //
          // `null` explicitly: see refreshProfiles.
          await refreshProfiles(null);
        }}
        /* Which side the new folder goes on is now the caller's to say, and
           the sidebar offers both when there is a server. Connected to one, the
           + used to make a project ON IT and there was no way to make a local
           folder at all -- so a local profile had nowhere to be filed, and
           "why is a local folder not being created" was the right question with
           the answer "it never was". */
        /* A whole local folder onto the server, in one action: make a project
           of the same name, then send everything in it. Per profile was the
           only way and does not survive somebody with dozens of folders. */
        onSendProject={async (p) => {
          const rows = await api.profiles(p.id, "local");
          if (rows.length === 0) return;
          const go = await ask({
            title: t("proj.sendAll"),
            detail: t("proj.sendAllConfirm", { n: String(rows.length), name: p.name }),
            confirmLabel: t("up.send"),
          });
          if (go === null) return;
          setBusy(true);
          try {
            const made = await api.createProjectIn(p.name, "team");
            const target = (made as { id: string }).id;
            // Counted, and the first failure named rather than swallowed.
            //
            // This was a bare loop that stopped on the first error and reported
            // it alone: the folder had been created by then, so the sidebar
            // showed a team project with nothing in it and a message about a
            // request, and the two did not obviously belong to each other. What
            // an operator needs to know is how many of the n arrived — and if
            // none did, that the empty folder on the server is the reason.
            let sent = 0;
            let failure: string | null = null;
            for (const row of rows) {
              try {
                await api.uploadProfile(row.id, target);
                sent++;
              } catch (e) {
                failure ??= `${row.name}: ${say(e)}`;
              }
            }
            setError(
              failure === null
                ? t("proj.sendAllDone", { n: String(sent), name: p.name })
                : t("proj.sendAllPartly", {
                    sent: String(sent),
                    n: String(rows.length),
                    name: p.name,
                    why: failure,
                  }),
            );
          } catch (e) {
            setError(say(e));
          } finally {
            setBusy(false);
            await load();
            await refreshProfiles();
          }
        }}
        /* And the other end: everything in a server project, to one person.
           The dialog says what it cannot do -- a profile added tomorrow is not
           covered, because each carries its own key. */
        onShareProject={async (p) => {
          const rows = await api.profiles(p.id, "team");
          if (rows.length === 0) return;
          setError(t("proj.shareAllNote", { n: String(rows.length) }));
          setSharing(rows);
        }}
        onNewProject={async (origin) => {
          const name = await ask({
            title: origin === "local" ? t("app.newProjectHere") : t("app.newProject"),
            placeholder: t("app.projectName"),
            confirmLabel: t("ui.create"),
          });
          if (!name) return;
          await api.createProjectIn(name, origin);
          await load();
        }}
      />
      <main className="main">
        <header className="head">
          <h1>
            {view === "accounts"
              ? (isZh ? "账号管理 · Google 凭据与设备总览" : "Account Manager")
              : view === "cloudConsole"
              ? (isZh ? "云端浏览器控制台 · 敲门与多用户管理" : "Cloud Browser Console")
              : view === "suiteLab"
              ? (isZh ? "Suite Lab · 指纹审计与流量归因" : "Camoufox Suite Lab")
              : view === "apiCli"
              ? (isZh ? "API & CLI · 本地接口与密钥管理" : "API & CLI Access")
              : view === "trash"
              ? t("trash.title")
              : view === "proxies"
                ? t("nav.proxies")
                : view === "extensions"
                ? t("nav.extensions")
                : view === "bookmarks"
                ? t("nav.bookmarks")
                : view === "assistants"
                ? t("nav.assistants")
                : view === "users"
                  ? t("nav.users")
                  : view === "sharedWithMe"
                    ? t("nav.sharedWithMe")
                    : (active?.name ?? t("nav.profiles"))}
          </h1>
          {view === "profiles" && (
            <span className="muted">
              {t("app.profileCount", { n: listed.length })}
              {cloudOnly.length > 0 && (isZh ? ` · 仅云端 ${cloudOnly.length}` : ` · ${cloudOnly.length} cloud only`)}
              {cloud.loading && (isZh ? " · 正在加载云端环境…" : " · Loading cloud profiles…")}
            </span>
          )}
          {view === "sharedWithMe" && (
            <span className="muted">{t("app.profileCount", { n: shared.length })}</span>
          )}
          <div className="studio-head-actions">
            {shortStudioVersion && (
              <span
                className="studio-version-pill mono"
                title={shell.version || shortStudioVersion}
              >
                {shortStudioVersion}
              </span>
            )}
            <button
              type="button"
              className={`studio-update-btn${hasAvailableUpdate ? " has-update" : ""}`}
              disabled={manualCheckingUpdate || Boolean(installing)}
              onClick={() => void handleManualCheckUpdate()}
              title={
                hasAvailableUpdate
                  ? (isZh ? `发现新版本 v${(update?.latest || "").replace(/^v/i, "")}，点击查看更新` : `Update v${(update?.latest || "").replace(/^v/i, "")} available`)
                  : (isZh ? "检测客户端是否有新版本" : "Check for Studio updates")
              }
            >
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M21 12a9 9 0 1 1-2.64-6.36" />
                <polyline points="21 3 21 9 15 9" />
              </svg>
              <span>
                {manualCheckingUpdate
                  ? (isZh ? "检测中…" : "Checking…")
                  : hasAvailableUpdate
                    ? (isZh ? `新版本 v${(update?.latest || "").replace(/^v/i, "")}` : `Update v${(update?.latest || "").replace(/^v/i, "")}`)
                    : (isZh ? "检测更新" : "Check Update")}
              </span>
            </button>
            {updateCheckFeedback && (
              <span
                className={`studio-update-feedback ${updateCheckFeedback.kind}`}
                role="status"
                title={updateCheckFeedback.text}
              >
                {updateCheckFeedback.text}
              </span>
            )}
            <div
              role="group"
              aria-label={isZh ? "切换管理端与用户端" : "Switch Admin / User Mode"}
              style={{
                display: "inline-flex",
                alignItems: "center",
                padding: 2,
                borderRadius: 8,
                background: "rgba(255,255,255,0.06)",
                border: "1px solid var(--line)",
                gap: 2,
              }}
            >
              <button
                type="button"
                onClick={() => switchWorkspaceMode("admin")}
                style={{
                  fontSize: 12,
                  padding: "4px 10px",
                  borderRadius: 6,
                  border: "none",
                  background: "rgba(59,130,246,0.28)",
                  color: "#93c5fd",
                  fontWeight: 600,
                }}
              >
                {isZh ? "🛠 管理端" : "Admin"}
              </button>
              <button
                type="button"
                onClick={() => switchWorkspaceMode("user")}
                style={{
                  fontSize: 12,
                  padding: "4px 10px",
                  borderRadius: 6,
                  border: "none",
                  background: "transparent",
                  color: "var(--muted)",
                  fontWeight: 400,
                }}
              >
                {isZh ? "👤 用户端" : "User"}
              </button>
            </div>
          </div>
        </header>

        {view === "profiles" && (
          <SuiteSummaryBar
            overview={suiteOverview}
            isZh={isZh}
            onOpenLab={(tab) => {
              if (tab) setLabTab(tab);
              setView("suiteLab");
            }}
          />
        )}

        {!shell.agent_ready && (
          <div className="notice warnBar" role="status">
            {t("app.agentDown")}
          </div>
        )}

        {warm.length > 0 && (
          <div className="notice" role="status" style={{ display: "block" }}>
            {warm.map((w) => (
              <div key={w.profile_id} className="row" style={{ flexWrap: "wrap", marginBottom: "var(--s-1)" }}>
                <strong>{w.name}</strong>
                <span className="muted small">
                  {w.finished
                    ? w.error
                      ? t("warm.failed", { err: w.error })
                      : w.stopped
                        ? t("warm.stoppedAt", { done: w.done, total: w.total })
                        : t("warm.doneAll", { total: w.total })
                    : t("warm.progress", { done: w.done, total: w.total })}
                  {" · "}
                  {t("warm.cookies", { before: w.cookies_before, now: w.cookies_now })}
                </span>
                {w.current && <span className="mono small muted" style={{ maxWidth: 360, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{w.current}</span>}
                <div className="spacer" />
                {!w.finished && (
                  <button className="ghost" onClick={() => void api.warmStop(w.profile_id)}>{t("mir.stop")}</button>
                )}
              </div>
            ))}
            {warm.every((w) => w.finished) && (
              <button className="linky" onClick={async () => { await api.warmClear(); setWarm([]); }}>{t("warm.dismiss")}</button>
            )}
          </div>
        )}

        {farms && (
          <div className="notice" role="status" style={{ display: "block" }}>
            {farms.farms.map((f) => {
              const tracks = f.targets.map((x) => f.tracks[x.id]);
              const daysDone = Math.min(...tracks.map((tr) => tr?.days_done ?? 0));
              const finished = tracks.every((tr) => (tr?.days_done ?? 0) >= f.spec.days);
              const sites = tracks.reduce((n, tr) => n + (tr?.sites ?? 0), 0);
              const running = tracks.some((tr) => tr?.sessions.some((s) => s.started_ms && !s.ended));
              const next = Math.min(
                ...tracks.flatMap((tr) => (tr?.sessions ?? []).filter((s) => !s.started_ms && !s.ended).map((s) => s.at_ms)),
              );
              const errors = f.targets
                .map((x) => ({ name: x.name, err: f.tracks[x.id]?.last_error }))
                .filter((x) => x.err);
              const when = (ms: number) => {
                const d = new Date(ms);
                const hm = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
                return d.toDateString() === new Date().toDateString() ? hm : `${d.toLocaleDateString([], { day: "numeric", month: "short" })} ${hm}`;
              };
              return (
                <div key={f.id} style={{ marginBottom: "var(--s-1)" }}>
                  <div className="row" style={{ alignItems: "baseline" }}>
                    <strong style={{ flexShrink: 0 }}>{f.spec.name || t("farm.untitled")}</strong>
                    <span className="muted small" style={{ flex: 1, minWidth: 0 }}>
                      {t("farm.profiles", { n: f.targets.length })}
                      {" · "}
                      {finished ? t("farm.finished") : t("farm.dayOf", { done: daysDone, days: f.spec.days })}
                      {" · "}
                      {t("farm.sitesRead", { n: sites })}
                      {!finished && (f.paused
                        ? ` · ${t("farm.paused")}`
                        : running
                          ? ` · ${t("farm.running")}`
                          : Number.isFinite(next)
                            ? ` · ${t("farm.next", { at: when(next) })}`
                            : "")}
                    </span>
                    {!finished && (
                      <button className="ghost" onClick={async () => { await api.farmPause(f.id, !f.paused); await refreshFarms(); }}>
                        {f.paused ? t("farm.resume") : t("farm.pause")}
                      </button>
                    )}
                    <button
                      className="ghost"
                      onClick={async () => {
                        if (!finished && (await ask({ title: t("farm.deleteAsk"), detail: t("farm.deleteBody"), confirmLabel: t("farm.delete"), danger: true })) === null) return;
                        await api.farmDelete(f.id);
                        await refreshFarms();
                      }}
                    >
                      {finished ? t("warm.dismiss") : t("farm.delete")}
                    </button>
                  </div>
                  {errors.length > 0 && (
                    <div className="hint" title={errors.map((x) => `${x.name}: ${x.err}`).join("\n")}>
                      {t("farm.lastError", { name: errors[0].name, err: errors[0].err ?? "" })}
                      {errors.length > 1 ? ` (+${errors.length - 1})` : ""}
                    </div>
                  )}
                </div>
              );
            })}
            {farms.farms.some((f) => f.targets.some((x) => x.origin !== "local")) && (
              <div className="hint">{t("farm.teamNeedsWindow")}</div>
            )}
          </div>
        )}

        {(mirror || mirrorNote) && (
          <div className="notice" role="status" style={{ display: "block" }}>
            {mirror && (
              <div className="row" style={{ flexWrap: "wrap" }}>
                <strong>{t("mir.active", { n: mirror.members.length })}</strong>
                <span className="muted small">{mirror.members.map((m) => m.name).join(" · ")}</span>
                <span className="muted small">· {t("mir.mirrored", { n: mirror.mirrored })}</span>
                <div className="spacer" />
                <label className="row" style={{ gap: 6 }}>
                  <input
                    type="checkbox"
                    style={{ width: 14, height: 14, accentColor: "var(--accent)" }}
                    checked={mirror.typing}
                    onChange={async (e) => {
                      await api.mirrorTyping(e.target.checked);
                      setMirror({ ...mirror, typing: e.target.checked });
                    }}
                  />
                  <span>{t("mir.typing")}</span>
                </label>
                <button
                  className="ghost"
                  onClick={async () => {
                    await api.mirrorStop();
                    setMirror(null);
                    setMirrorNote(null);
                  }}
                >
                  {t("mir.stop")}
                </button>
              </div>
            )}
            {mirror && <div className="hint" style={{ marginTop: "var(--s-1)" }}>{t("mir.cost")}</div>}
            {mirrorNote && <div className="hint" style={{ marginTop: "var(--s-1)" }}>{mirrorNote}</div>}
          </div>
        )}

        {/* Shown before anything is attempted, not after Launch fails. The
            application is one download and the browser is another, and somebody
            who took only the first has an app that looks entirely finished
            until the moment they press the button. Saying so on arrival turns a
            confusing failure into a five-minute errand. */}
        {/* Two different situations, and they used to share one bar.
            A browser that is not installed blocks everything and needs a
            download. A FURY_CORE naming a deleted build blocks nothing any more
            — it is ignored — but it is somebody's leftover and will confuse
            them again next week, so it is worth saying without shouting. */}
        {/* A button rather than a command to paste. The browser is a second,
            134 MB download — that split is deliberate and stays — but asking
            somebody to open a terminal to finish installing a desktop
            application is asking most people to give up.

            Only ever on press. Nothing here polls for versions or downloads on
            a schedule: an anti-detect browser that phones a known host at a
            predictable time is a beacon, and this is the same request the user
            would have made by visiting the releases page. See
            agent/src/core_download.rs. */}
        {shell.agent_ready && !shell.core_ready && (
          <div className="notice warnBar" role="status">
            <div style={{ flex: 1 }}>
              <strong>
                {shell.core_outdated
                  ? t("app.coreOutdated", {
                      have: shell.core_outdated.have.split(".")[0],
                      need: String(shell.core_outdated.need),
                    })
                  : t("app.noCore")}
              </strong>
              <div className="muted" style={{ marginTop: "var(--s-1)" }}>
                {dl?.running
                  ? dl.total > 0
                    ? t("app.coreDownloading", {
                        done: Math.round(dl.downloaded / 1e6).toString(),
                        total: Math.round(dl.total / 1e6).toString(),
                      })
                    : t("app.coreStarting")
                  : (dl?.error ??
                    (shell.core_outdated ? t("app.coreOutdatedHow") : null) ??
                    shell.core_problem ??
                    t("app.noCoreHow"))}
              </div>
              {dl?.running && dl.total > 0 && (
                <progress
                  value={dl.downloaded}
                  max={dl.total}
                  style={{ width: "100%", marginTop: "var(--s-1)" }}
                />
              )}
            </div>
            <button
              disabled={dl?.running || coreBusy}
              onClick={async () => {
                setCoreBusy(true);
                try {
                  await api.downloadCore();
                } catch (e) {
                  // Said, not swallowed: a refusal here used to vanish and the
                  // button looked dead (09.10.2026).
                  setError(say(e));
                } finally {
                  // Cleared by the next poll seeing running: true. Held only
                  // for the gap between the click and that poll, so the button
                  // cannot be pressed twice into two downloads.
                  setTimeout(() => setCoreBusy(false), 3000);
                }
              }}
            >
              {dl?.running ? t("app.coreDownloadingShort") : t("app.coreDownload")}
            </button>
          </div>
        )}

        {/* A newer Fury. The check used to sit behind a button on the About
            screen, so nobody saw a release unless they went looking: the
            owner ran 0.2.10 for a week of releases and asked why the
            application never said (08.10.2026). Checked at start and every
            six hours; dismissed per version. From 0.3.0 the button installs a
            signed build and restarts; a release without one falls back to the
            download link. See src-tauri/update.rs. */}
        {update && update.status === "available" && update.latest !== dismissedUpdate && (
          <div className="notice" role="status">
            <div style={{ flex: 1 }}>
              <strong>{t("app.updateAvailable", { version: (update.latest ?? "").replace(/^v/, ""), current: update.current })}</strong>
              {installError ? (
                <div className="error" role="alert" style={{ marginTop: "var(--s-1)", fontSize: 12.5 }}>
                  {installError}
                </div>
              ) : (
                <div className="muted" style={{ marginTop: "var(--s-1)" }}>
                  {installing
                    ? installing.stage === "downloading" && installing.message && installing.message.includes("断点续传")
                      ? installing.message
                      : installing.stage === "downloading" && installing.total
                        ? t("app.updateStage.downloading", {
                            percent: Math.min(100, Math.round((installing.received / installing.total) * 100)),
                          })
                        : installing.message || t(`app.updateStage.${installing.stage === "downloading" ? "downloadingNoSize" : installing.stage}`)
                    : update.notes || t("app.updateHow")}
                </div>
              )}
            </div>
            {update.url && !update.url.includes("/api/releases/download/") && (
              <button className="ghost" onClick={() => void api.openUrl(update.url!)}>
                {t("app.updateNotes")}
              </button>
            )}
            {installError && (update.download ?? update.url) && !(update.download ?? update.url ?? "").includes("/api/releases/download/") && (
              <button className="ghost" onClick={() => void api.openUrl(update.download ?? update.url!)}>
                {t("app.updateDownload")}
              </button>
            )}
            <button className="primary" disabled={!!installing} onClick={() => void installUpdate()}>
              {installing
                ? installing.stage === "downloading" && installing.total
                  ? `${Math.min(100, Math.round((installing.received / installing.total) * 100))}%`
                  : installing.stage === "installing"
                    ? (isZh ? "安装中…" : "Installing…")
                    : installing.stage === "restarting"
                      ? (isZh ? "重启中…" : "Restarting…")
                      : (isZh ? "更新中…" : "Updating…")
                : t("app.updateInstall")}
            </button>
            <button
              className="ghost"
              disabled={!!installing}
              onClick={() => {
                try {
                  localStorage.setItem("fury.update.dismissed", update.latest ?? "");
                } catch {
                  /* a private window: dismissed for this session only */
                }
                void api.setUiPrefs({ update_dismissed: update.latest ?? null }).catch(() => {});
                setDismissedUpdate(update.latest);
              }}
            >
              {t("app.updateLater")}
            </button>
          </div>
        )}

        {/* Recovery (docs/25): an attempt to recover an account in this
            team, for the owner and admins who can cancel it, and the owner's
            reminder to make a recovery key. */}
        {me && shell?.mode === "team" && (
          <RecoveryBanners
            me={me}
            onOpenSettings={() => { setSettingsTab("team"); setSettingsOpen(true); }}
          />
        )}

        {/* The team server behind the newest release. Shown to owners and
            admins of a server we do not run, once per release; the steps are
            docs/14-team-server.md, "Обновление". */}
        {(() => {
          const latest = (update?.latest ?? update?.current ?? "").replace(/^v/, "");
          const host = (() => {
            try {
              return shell?.server_url ? new URL(shell.server_url).hostname : "";
            } catch {
              return "";
            }
          })();
          if (!me || !latest || !host || OUR_SERVERS.includes(host)) return null;
          if (me.role !== "owner" && me.role !== "admin") return null;
          if (me.server_version && !versionNewer(latest, me.server_version)) return null;
          // Without a version the server is older than 0.4.2; only worth
          // saying once a release that reports one exists.
          if (!me.server_version && !versionNewer(latest, "0.4.1")) return null;
          if (dismissedServer === latest) return null;
          return (
            <div className="notice" role="status">
              <div style={{ flex: 1 }}>
                <strong>
                  {me.server_version
                    ? t("app.serverUpdate", { host, version: me.server_version, latest })
                    : t("app.serverUpdateUnknown", { host, latest })}
                </strong>
                <div className="muted" style={{ marginTop: "var(--s-1)" }}>{t("app.serverUpdateHow", { latest })}</div>
              </div>
              <button
                className="ghost"
                onClick={() =>
                  void api.openUrl("https://github.com/furyteamtop/fury-antidetect-browser/blob/main/docs/14-team-server.md")
                }
              >
                {t("app.serverUpdateSteps")}
              </button>
              <button
                className="ghost"
                onClick={() => {
                  try {
                    localStorage.setItem("fury.serverUpdate.dismissed", latest);
                  } catch {
                    /* a private window: dismissed for this session only */
                  }
                  void api.setUiPrefs({ server_update_dismissed: latest }).catch(() => {});
                  setDismissedServer(latest);
                }}
              >
                {t("app.updateLater")}
              </button>
            </div>
          );
        })()}

        {/* The right Chrome, an older build of it -- agent/src/main.rs,
            core_stale. Profiles keep launching; this only offers the build
            the application expects, and says what the old one lacks. A
            tester ran the 0.2.3 core for days with Chromium's icon and
            without the canvas fixes, because nothing said a newer one
            existed (02.10.2026). Same download as the bar above, on press. */}
        {shell.agent_ready && shell.core_ready && shell.core_stale && (
          <div className="notice" role="status">
            <div style={{ flex: 1 }}>
              <strong>
                {shell.core_stale.have
                  ? t("app.coreStale", { have: shell.core_stale.have, need: shell.core_stale.need })
                  : t("app.coreStaleUnknown", { need: shell.core_stale.need })}
              </strong>
              <div className="muted" style={{ marginTop: "var(--s-1)" }}>
                {dl?.running
                  ? dl.total > 0
                    ? t("app.coreDownloading", {
                        done: Math.round(dl.downloaded / 1e6).toString(),
                        total: Math.round(dl.total / 1e6).toString(),
                      })
                    : t("app.coreStarting")
                  : (dl?.error ?? t("app.coreStaleHow", { what: t(coreWhat(shell.core_stale.need)) }))}
              </div>
              {dl?.running && dl.total > 0 && (
                <progress
                  value={dl.downloaded}
                  max={dl.total}
                  style={{ width: "100%", marginTop: "var(--s-1)" }}
                />
              )}
            </div>
            <button
              disabled={dl?.running || coreBusy}
              onClick={async () => {
                setCoreBusy(true);
                try {
                  await api.downloadCore();
                } catch (e) {
                  setError(say(e));
                } finally {
                  setTimeout(() => setCoreBusy(false), 3000);
                }
              }}
            >
              {dl?.running ? t("app.coreDownloadingShort") : t("app.coreUpdate")}
            </button>
          </div>
        )}

        {shell.agent_ready && shell.core_ready && shell.core_problem && (
          <div className="notice" role="status">
            <div>
              <strong>{t("app.staleCoreVar")}</strong>
              <div className="muted" style={{ marginTop: "var(--s-1)" }}>
                {shell.core_problem}
              </div>
            </div>
          </div>
        )}

        {notice && (
          <div className="notice infoBar" role="status">
            {notice.text}
            <button className="ghost" onClick={() => setNotice(null)}>
              {t("app.dismiss")}
            </button>
          </div>
        )}

        {error && (
          <div className="notice" role="status">
            {error}
            {noProxyFor && (
              <button
                className="primary"
                onClick={() => {
                  setEditTab("Proxy");
                  setEditing(noProxyFor);
                  setError(null);
                  setNoProxyFor(null);
                }}
              >
                {t("app.openProxySettings")}
              </button>
            )}
            <button className="ghost" onClick={() => { setError(null); setNoProxyFor(null); }}>
              {t("app.dismiss")}
            </button>
          </div>
        )}

        {cloud.failed && (
          <div className="notice warnBar" role="status">
            {isZh ? "云端环境加载失败，当前仅显示本机环境。请检查云端登录和连接。" : "Cloud profiles unavailable. Showing local profiles only. Check your cloud sign-in and connection."}
            <button className="ghost" onClick={cloud.refresh}>{isZh ? "重试" : "Retry"}</button>
          </div>
        )}
        {view === "profiles" && (
          <div className="toolbar">
            {/* No "New profile" here. It is the first thing in the sidebar,
                permanently, and a second copy of the primary action a few
                pixels away is two places to look for one decision.

                Making MANY is a different decision and does belong here: it is
                the one people reach for after the first few profiles, and it
                acts on the project this toolbar is already filtering. */}
            {/* The three ways to get many profiles at once, in one menu: three
                buttons of their own pushed the filters and Refresh onto a
                second line at an ordinary window width (14.10.2026).

                CSV and the other antidetect import into this computer only: a
                team profile's proxy carries sealed credentials on the server --
                see CsvImport. Offered whenever the profiles would land here:
                local mode, a local project, or no project on a connected shell.
                It used to follow the shell's mode alone, so a connected shell
                never showed it, even inside a local project (reported
                10.10.2026: "where is the import"). */}
            <Select
              style={{ width: "auto" }}
              value=""
              onChange={(e) => {
                const v = e.target.value;
                if (v === "many") setBulk(null);
                else if (v === "accounts") setAcctImport(true);
                else if (v === "csv") setCsv(true);
                else if (v === "antidetect") setGologin(true);
              }}
            >
              <option value="">{t("bar.addMany")}</option>
              <option value="accounts">{isZh ? "导入账号 + 密码 + 2FA" : "Import Email + Password + 2FA"}</option>
              <option value="many">{t("bp.button")}</option>
              {importsHere && <option value="csv">{t("csv.button")}</option>}
              {importsHere && <option value="antidetect">{t("gl.button")}</option>}
            </Select>
            <button
              type="button"
              className="ghost"
              style={{ whiteSpace: "nowrap" }}
              onClick={() => setAcctImport(true)}
            >
              {isZh ? "导入账密+2FA" : "Import +2FA"}
            </button>
            <input
              className="search"
              placeholder={isZh ? "按名称、邮箱/账号、项目、标签或代理搜索" : "Search name, email, project, tag, or proxy"}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            {tags.length > 0 && (
              <Select style={{ width: "auto" }} value={activeTag} onChange={(e) => setTag(e.target.value)}>
                <option value="">{t("bar.allTags")}</option>
                <option value={"\u0000none"}>{t("bar.untagged")}</option>
                {tags.map((x) => (
                  <option key={x} value={x}>
                    {x}
                  </option>
                ))}
              </Select>
            )}
            {stages.length > 0 && (
              <Select style={{ width: "auto" }} value={activeStage} onChange={(e) => setStage(e.target.value)}>
                <option value="">{t("bar.allStages")}</option>
                <option value={"\u0000none"}>{t("bar.noStage")}</option>
                {stages.map((x) => (
                  <option key={x} value={x}>
                    {isSuggested(x) ? t(`status.${x}` as never) : x} ({listed.filter((p) => (p.status ?? "").trim().toLowerCase() === x).length})
                  </option>
                ))}
              </Select>
            )}
            <Select
              aria-label={isZh ? "排序方式" : "Sort order"}
              title={isZh ? "选择浏览器环境列表排序方式（默认按编号从大到小）" : "Choose profile sort order (default: # high to low)"}
              style={{ width: "auto" }}
              value={profileSort.key ? `${profileSort.key}:${profileSort.dir}` : "serial:desc"}
              onChange={(e) => {
                const [k, d] = e.target.value.split(":") as [ProfileSortKey, Dir];
                profileSort.set(k, d);
              }}
            >
              <option value="serial:desc">{isZh ? "编号：从大到小" : "Number: High → Low"}</option>
              <option value="serial:asc">{isZh ? "编号：从小到大" : "Number: Low → High"}</option>
              <option value="name:asc">{isZh ? "名称：A → Z" : "Name: A → Z"}</option>
              <option value="name:desc">{isZh ? "名称：Z → A" : "Name: Z → A"}</option>
              <option value="lastOpened:desc">{isZh ? "上次打开：最近优先" : "Last opened: Newest"}</option>
              <option value="lastOpened:asc">{isZh ? "上次打开：最早优先" : "Last opened: Oldest"}</option>
              {profileSort.key && !["serial", "name", "lastOpened"].includes(profileSort.key) && (
                <option value={`${profileSort.key}:${profileSort.dir}`}>
                  {(() => {
                    const labels: Record<string, [string, string]> = {
                      account: [isZh ? "账号：A → Z" : "Account: A → Z", isZh ? "账号：Z → A" : "Account: Z → A"],
                      project: [isZh ? "项目：A → Z" : "Project: A → Z", isZh ? "项目：Z → A" : "Project: Z → A"],
                      proxy: [isZh ? "代理：A → Z" : "Proxy: A → Z", isZh ? "代理：Z → A" : "Proxy: Z → A"],
                      status: [isZh ? "状态：A → Z" : "Status: A → Z", isZh ? "状态：Z → A" : "Status: Z → A"],
                    };
                    const pair = labels[profileSort.key];
                    return pair ? pair[profileSort.dir === "asc" ? 0 : 1] : `${profileSort.key}:${profileSort.dir}`;
                  })()}
                </option>
              )}
            </Select>
            <label className="row" style={{ gap: 6, whiteSpace: "nowrap" }}>
              <input
                type="checkbox"
                style={{ width: 14, height: 14, accentColor: "var(--accent)" }}
                checked={openOnly}
                onChange={(e) => setOpenOnly(e.target.checked)}
              />
              <span className="muted small">
                {t("bar.openOnly", { n: listed.filter(isProfileActive).length })}
              </span>
            </label>
            <div className="spacer" />
            <IconButton
              icon="refresh"
              label={t("bar.refresh")}
              onClick={() => { void refreshProfiles(); cloud.refresh(); }}
            />
            {/* Its own line, always: it appears and disappears with the
                selection, and a block that reflows the filters above it every
                time a checkbox is ticked is the "visual mess" this replaced. */}
            {chosen.length > 0 && (
              <div className="bulk">
                {/* One kind of control, each saying what it does in words, in
                    the order a person reaches for them: what is selected, open
                    or close it, where it lives, who gets it, its proxy, the
                    rest, and Delete apart at the end. Until 14.10.2026 this was
                    text buttons, bare icons and two dropdowns side by side, and
                    the way to hand a profile from this machine to the team was
                    an unlabelled arrow that filed it into a project of its own
                    choosing ("I don't understand how to give my team access"). */}
                <span className="muted small">{t("bar.selected", { n: chosen.length })}</span>
                <button className="ghost" onClick={() => setSelected(new Set())}>
                  {t("bar.clearSelection")}
                </button>
                <span className="bulkGap" />
                {openable.length > 0 && (
                  <button disabled={busy} onClick={openMany}>
                    {t("bar.openSelected", { n: openable.length })}
                  </button>
                )}
                {closable.length > 0 && (
                  <button
                    disabled={busy}
                    onClick={async () => {
                      const targets = [...closable];
                      setBusy(true);
                      setError(null);
                      try {
                        const res = await api.stopMany(targets.map((p) => p.id));
                        await refreshProfiles();
                        setNotice({
                          text: isZh ? `已快速关闭 ${res.stopped}/${targets.length} 个环境` : `Closed ${res.stopped}/${targets.length} profiles`,
                          forProfile: null,
                        });
                      } catch (e) {
                        setError(say(e));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    {t("bar.closeSelected", { n: closable.length })}
                  </button>
                )}
                {/* Where the selection lives, both sides in one list. A folder
                    on the same side is a move, as before. A team project for
                    profiles from this machine is how the team gets them: they
                    go to the server, into that project, and everyone the
                    project is open to sees them -- the copy here goes to the
                    trash, so the profile is not listed twice. The other way
                    (server to this machine) does not exist, so a team selection
                    is offered team projects only. */}
                {(() => {
                  const side = chosen.every((p) => p.origin === "local")
                    ? "local"
                    : chosen.every((p) => p.origin === "team")
                      ? "team"
                      : null;
                  const here = projects.filter((p) => p.origin === "local");
                  const team = projects.filter((p) => p.origin === "team");
                  if (here.length + team.length === 0) return null;
                  const sendToTeam = async (target: string) => {
                    const project = projects.find((p) => p.id === target)?.name ?? "";
                    const go = await ask({
                      title: t("bar.moveTo"),
                      detail: t("up.moveConfirm", { n: String(chosen.length), project }),
                      confirmLabel: t("up.moveGo"),
                    });
                    if (go === null) return;
                    setBusy(true);
                    setError(null);
                    let moved = 0;
                    let proxyMoved = false;
                    try {
                      for (const p of chosen) {
                        const r = await api.uploadProfile(p.id, target);
                        proxyMoved = proxyMoved || r.proxy_moved;
                        // Only once it is on the server: a failed send leaves
                        // the profile where it was.
                        await api.deleteProfile(p.id, "local");
                        moved += 1;
                      }
                    } catch (e) {
                      setError(say(e));
                    } finally {
                      setSelected(new Set());
                      await load();
                      await refreshProfiles();
                      setBusy(false);
                    }
                    if (moved > 0) {
                      setNotice({
                        text: t("up.moved", { n: moved, project }) + (proxyMoved ? " " + t("up.proxyMoved") : ""),
                        forProfile: null,
                      });
                    }
                  };
                  return (
                    <Select
                      style={{ width: "auto" }}
                      value=""
                      disabled={busy || side === null}
                      title={side === null ? t("bar.moveMixed") : undefined}
                      onChange={async (e) => {
                        const to = e.target.value;
                        if (to === "") return;
                        if (side === "local" && team.some((p) => p.id === to)) {
                          await sendToTeam(to);
                          return;
                        }
                        setBusy(true);
                        try {
                          // "\u0000none" rather than "" for out-of-every-folder:
                          // an empty value is the placeholder, and the two must
                          // not be the same string or picking one does nothing.
                          await api.moveProfiles(
                            chosen.map((p) => p.id),
                            to === "\u0000none" ? null : to,
                            chosen[0].origin,
                          );
                          setSelected(new Set());
                          await load();
                          await refreshProfiles();
                        } catch (err) {
                          setError(say(err));
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      <option value="">{t("bar.moveTo")}</option>
                      {side === "local" && (
                        <optgroup label={t("app.projectsHere")}>
                          {here.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name}
                            </option>
                          ))}
                          {/* Out of every folder is a local idea: on a server a
                              profile always belongs to a project, because the
                              project is what carries access to it. */}
                          <option value={"\u0000none"}>{t("bar.moveOut")}</option>
                        </optgroup>
                      )}
                      {team.length > 0 && (
                        <optgroup label={t("app.projectsTeam")}>
                          {team.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name}
                            </option>
                          ))}
                        </optgroup>
                      )}
                    </Select>
                  );
                })()}
                {/* To one person, by address -- not the same thing as the
                    team. The hover says which is which. A profile from this
                    machine is copied to the server on the way, by the dialog. */}
                {!local && (
                  <button disabled={busy} title={t("bar.shareWhy")} onClick={() => setSharing(chosen)}>
                    {t("row.share")}
                  </button>
                )}
                {/* Proxy for the whole selection (5.7). Offered when every
                    chosen row is on the side the proxy list describes: the
                    list is this machine's in local mode and the server's
                    otherwise, and a local profile cannot point at a server
                    proxy. "Each its own" hands out proxies nobody uses yet,
                    one per profile — the answer to the household warning in
                    the proxy column. */}
                {(() => {
                  const side = local ? "local" : "team";
                  if (!proxyList || proxyList.length === 0 || !chosen.every((p) => p.origin === side)) return null;
                  const used = new Set(profiles.map((p) => p.proxy?.id).filter(Boolean));
                  const free = proxyList.filter((x) => !used.has(x.id));
                  const assign = async (pairs: [Profile, string | null][]) => {
                    setBusy(true);
                    setError(null);
                    let failed = 0;
                    for (const [p, id] of pairs) {
                      try {
                        // The agent takes the id and refuses a partial proxy
                        // object; the server path reads `proxy.id`. Each side
                        // gets the shape it reads.
                        await api.saveProfile(
                          local
                            ? { ...p, proxy_id: id ?? null, proxy: null, allow_no_proxy: id ? false : p.allow_no_proxy }
                            : { ...p, proxy: id ? { id } : null },
                          p.origin,
                        );
                      } catch {
                        failed++;
                      }
                    }
                    setSelected(new Set());
                    await refreshProfiles();
                    setBusy(false);
                    setNotice({ text: failed > 0 ? t("bar.proxySetFailed", { n: pairs.length - failed, f: failed }) : t("bar.proxySet", { n: pairs.length }), forProfile: null });
                  };
                  return (
                    <Select
                      style={{ width: "auto" }}
                      value=""
                      disabled={busy}
                      onChange={(e) => {
                        const v = e.target.value;
                        if (v === "") return;
                        if (v === "\u0000each") {
                          void assign(chosen.map((p, i) => [p, free[i].id] as [Profile, string]));
                        } else if (v === "\u0000none") {
                          void assign(chosen.map((p) => [p, null] as [Profile, null]));
                        } else {
                          void assign(chosen.map((p) => [p, v] as [Profile, string]));
                        }
                      }}
                    >
                      <option value="">{t("bar.proxyTo")}</option>
                      <option value={"\u0000each"} disabled={free.length < chosen.length}>
                        {t("bar.proxyEach", { n: free.length })}
                      </option>
                      {proxyList.map((x) => (
                        <option key={x.id} value={x.id}>
                          {countryPrefix(x.last_country)}{x.name}{x.last_country ? "" : ` · ${x.host}`}{used.has(x.id) ? ` · ${t("px.usedByN", { n: profiles.filter((p) => p.proxy?.id === x.id).length })}` : ""}
                        </option>
                      ))}
                      {/* A team profile must have a proxy: the server refuses one without. */}
                      {local && <option value={"\u0000none"}>{t("bar.proxyNone")}</option>}
                    </Select>
                  );
                })()}
                {/* A team profile is warmed the way it is opened: under its
                    lock, so only by someone who may open it. */}
                {chosen.length >= 1 && chosen.every((p) => p.permissions.includes("launch")) && (
                  <button disabled={busy} title={t("warm.why")} onClick={() => setWarmFor(chosen)}>
                    {t("warm.button", { n: chosen.length })}
                  </button>
                )}
                {chosen.length >= 2 && local && (
                  <button
                    disabled={busy}
                    title={t("mir.hint")}
                    onClick={async () => {
                      setMirrorNote(null);
                      try {
                        const r = await api.mirrorStart(chosen.map((p) => p.id), mirror?.typing ?? true);
                        setMirror(r.status.active ? r.status : null);
                        if (r.refused.length > 0) {
                          setMirrorNote(
                            r.refused
                              .map((x) => {
                                const name = profiles.find((p) => p.id === x.id)?.name ?? x.id;
                                return x.reason === "open_without_cdp" ? t("mir.refusedOpen", { name }) : `${name}: ${say({ code: x.code, message: x.reason })}`;
                              })
                              .join(" "),
                          );
                        }
                        await refreshProfiles();
                      } catch (e) {
                        setMirrorNote(say(e));
                      }
                    }}
                  >
                    {t("mir.start", { n: chosen.length })}
                  </button>
                )}
                {/* One profile, not many. Copying acts on a single source and
                    cookies belong to a single jar, so offering either for a
                    multi-selection would mean guessing which one was meant. */}
                {chosen.length === 1 && (
                  <>
                    <button disabled={busy} onClick={() => setBulk(chosen[0])}>
                      {t("bar.cloneOne")}
                    </button>
                    <button disabled={busy} onClick={() => setCookiesFor(chosen[0])}>
                      {t("bar.cookiesOne")}
                    </button>
                  </>
                )}
                <button
                  className="danger bulkDelete"
                  title={protectedSelection && chosen.length > 1 ? (isZh ? "受保护的本机环境需逐项移入回收站" : "Move protected local profiles to Trash individually") : closable.length > 0 ? t("row.closeFirst") : undefined}
                  disabled={busy || closable.length > 0 || !canTrashSelection}
                  onClick={async () => {
                    if (protectedSelection) { if (chosen.length === 1) await trashOne(chosen[0]); return; }
                    const go = await ask({
                      title: t("bar.deleteSelected", { n: chosen.length }),
                      detail: t("bar.confirmDeleteMany", { n: chosen.length }),
                      confirmLabel: t("ui.delete"),
                      danger: true,
                    });
                    if (go === null) return;
                    setBusy(true);
                    for (const p of chosen) await api.deleteProfile(p.id, p.origin);
                    setSelected(new Set());
                    await load();
                    await refreshProfiles();
                    setBusy(false);
                  }}
                >
                  {t("bar.deleteSelected", { n: chosen.length })}
                </button>
              </div>
            )}

          </div>
        )}

        {/* No project selected is not the same as a project with no profiles,
            and saying the latter to someone who has been granted nothing sends
            them looking for a profile list that was never theirs. */}
        <Suspense fallback={null}>
        {view === "cloudConsole" && (
          <CloudConsoleView isZh={isZh} studioUsername={shell.admin_gate_user?.username} />
        )}

        {view === "suiteLab" && (
          <SuiteLabView
            isZh={isZh}
            initialTab={labTab}
            onProfilesChanged={() => {
              void load();
              void refreshProfiles();
            }}
            onCreateFromPreset={async (preset: SuitePreset) => {
              try {
                await api.saveProfile({
                  name: preset.deviceModel,
                  persona_id: preset.presetId,
                  project_id: active?.id ?? null,
                  tags: [preset.os, "sku-verified"],
                  allow_no_proxy: true,
                }, "local");
                await load();
                await refreshProfiles();
                setNotice({
                  text: isZh
                    ? `已基于 ${preset.deviceModel} (${preset.presetId}) 创建 Camoufox 环境`
                    : `Created Camoufox profile from ${preset.deviceModel} (${preset.presetId})`,
                  forProfile: null,
                });
                setView("profiles");
              } catch (e) {
                setError(say(e));
              }
            }}
          />
        )}

        {view === "apiCli" && (
          <ApiCliView isZh={isZh} profiles={profiles} />
        )}

        {view === "accounts" && (
          <AccountsView isZh={isZh} />
        )}

        {view === "proxies" && (
          <Proxies
            profiles={profiles}
            local={local}
            myEmail={me?.email ?? null}
            canCheck={local || me?.role === "owner" || me?.role === "admin"}
            onCheckProxy={(proxy) => runProxyAction("check", local ? "local" : "team", proxy.id)}
            onRotateProxy={(proxy) => runProxyAction("rotate", "local", proxy.id)}
            canRotate={local}
            proxyActionFor={(proxy) => visibleProxyActions.get(proxyActionKey(local ? "local" : "team", proxy.id))}
            onProxySaved={(id) => {
              const key = proxyActionKey(local ? "local" : "team", id);
              setProxyActions((actions) => {
                if (!actions.has(key)) return actions;
                const next = new Map(actions);
                next.delete(key);
                return next;
              });
            }}
          />
        )}
        {view === "extensions" && <ExtensionsView profiles={profiles} />}
        {view === "bookmarks" && <BookmarksView profiles={profiles} />}
        {view === "assistants" && <AssistantsView />}

        {view === "users" && (
          <Users
            projects={projects}
            local={local}
            serverUrl={shell.server_url}
            onSignOut={signOut}
            onConnect={() => { setSettingsTab("team"); setSettingsOpen(true); }}
          />
        )}

        {view === "trash" && (
          <Trash
            localManagement={!!shell.local_profile_management}
            onChanged={async () => {
              await load();
              await refreshProfiles();
            }}
          />
        )}

        {/* Borrowed profiles, in a room of their own.
            Not merged into the main list, and deliberately: one of these can be
            taken back while you are looking at it, its name was chosen by
            somebody else, and two people can both have a "Shop DE". The column
            that shows a project shows who lent it instead. */}
        {view === "sharedWithMe" && (
          <div className="tableWrap">
            {shared.length === 0 ? (
              <p className="muted" style={{ padding: "var(--s-3)" }}>{t("shared.empty")}</p>
            ) : (
              <ProfileTable
                profiles={shared}
                showProject
                selected={new Set()}
                onToggle={() => {}}
                onToggleAll={() => {}}
                me={me}
                thisMachine={shell.machine_name}
                local={false}
                busy={busy}
                launching={launching}
                onLaunch={onLaunch}
                onStop={onStop}
              />
            )}
          </div>
        )}

        {view === "profiles" && (
          <div className="tableWrap">
            <ProfileTable
              profiles={shown}
              cloudProfiles={shownCloud}
              onCloudConsole={() => setView("cloudConsole")}
              onPullCloudProfile={(p) => void pullCloudProfileNow(p)}
              pullingCloudIds={pullingCloudIds}
              allProfiles={profiles}
              showProject={active === null}
              selected={selected}
              onToggle={toggle}
              onToggleAll={toggleAll}
              me={me}
              thisMachine={shell.machine_name}
              local={local}
              busy={busy}
              launching={launching}
              onLaunch={onLaunch}
              onStop={onStop}
              onEditDisplay={shell.local_profile_management ? ({ id, name, project_id }) => setDisplayTarget({ id, name, project_id }) : undefined}
              onEdit={(p) => { setEditTab(undefined); setEditing(p); }}
              onEditProxy={(p) => { setEditTab("Proxy"); setEditing(p); }}
              onCheckProxy={checkProfileProxy}
              onRotateProxy={rotateProfileProxy}
              onProxyQr={setQrFor}
              proxyActions={visibleProxyActions}
              onExtensions={setExtFor}
              onShare={local ? undefined : (p) => setSharing([p])}
              onNetwork={setNetFor}
              onClone={(p) => setBulk(p)}
              personas={personaIds}
              sharing={exitCounts}
              /* Offered always, and gated per row rather than per mode.
                 It used to be handed over only in local mode, so connecting to
                 a server removed the delete button from EVERY row -- including
                 the local ones now shown beside the server's, which the server
                 has no say over at all. The table shows it when the row's own
                 permissions allow it, and a local row carries all of them. */
              onDelete={
                (async (p) => {
                      if (managed(p)) return trashOne(p);
                      const go = await ask({
                        title: t("row.delete"),
                        detail: t("row.confirmDelete", { name: p.name }),
                        confirmLabel: t("ui.delete"),
                        danger: true,
                      });
                      if (go === null) return;
                      await api.deleteProfile(p.id, p.origin);
                      await refreshProfiles();
                })
              }
            />
          </div>
        )}

        {sharing && (
          <ShareDialog
            profiles={sharing}
            onClose={() => {
              setSharing(null);
              void refreshProfiles();
            }}
          />
        )}

        {paletteOpen && (
          <CommandPalette
            actions={[
              ...commands,
              ...profiles.map((p) => ({
                id: `run:${p.id}`,
                label: `${p.running ? t("cmd.closeProfile") : t("cmd.openProfile")} ${p.name}`,
                hint: p.proxy?.display,
                run: () => void (p.running ? onStop(p) : onLaunch(p)),
              })),
              ...projects.map((p) => ({
                id: `go:${p.id}`,
                label: p.name,
                hint: t("app.projects"),
                run: () => {
                  setActive(p);
                  setView("profiles");
                },
              })),
            ]}
            onClose={() => setPaletteOpen(false)}
          />
        )}

        {settingsOpen && (
          <Settings
            shell={shell}
            initialTab={settingsTab}
            hasProject={active !== null}
            onExport={exportProject}
            onImport={importProject}
            onChanged={setShell}
            onEnrol={() => {
              setSettingsOpen(false);
              setEnrolling(true);
            }}
            onSignup={() => {
              setSettingsOpen(false);
              setSigningUp(true);
            }}
            onClose={() => setSettingsOpen(false)}
          />
        )}

        {displayTarget && shell.local_profile_management && (
          <LocalProfileDisplay
            initial={displayTarget}
            current={profiles.find(p => p.origin === "local" && p.id === displayTarget.id)}
            projects={projects}
            starting={launching.has(displayTarget.id) || busy}
            onClose={() => setDisplayTarget(null)}
            onSaved={(text, name, project_id) => {
              setDisplayTarget(null);
              // Reflect the committed edit even if the following list refresh fails.
              const project_name = projects.find(p => p.origin === "local" && p.id === project_id)?.name ?? null;
              setProfiles(prev => prev.flatMap(row => {
                if (row.origin !== "local" || row.id !== displayTarget.id) return [row];
                if (active && active.id !== project_id) return [];
                return [{ ...row, name, project_id, project_name }];
              }));
              setSelected(prev => { const next = new Set(prev); next.delete(displayTarget.id); return next; });
              setNotice({ text, forProfile: null });
              void refreshProfiles(undefined, true);
            }}
          />
        )}

        {editing !== undefined && (
          <ProfileDialog
            projectId={active?.id ?? null}
            teamProjects={projects.filter((p) => p.origin === "team")}
            localProjects={projects.filter((p) => p.origin === "local")}
            editing={editing}
            origin={newOrigin}
            canChoose={canChooseOrigin}
            initialTab={editTab}
            onClose={() => { setEditing(undefined); setEditTab(undefined); }}
            onSaved={async () => {
              setEditing(undefined);
              setEditTab(undefined);
              await load();
              await refreshProfiles();
            }}
          />
        )}

        {bulk !== undefined && (
          <BulkProfiles
            cloneOf={bulk}
            projectId={active?.id ?? null}
            origin={newOrigin}
            canChoose={canChooseOrigin}
            onClose={() => setBulk(undefined)}
            onDone={async () => {
              setSelected(new Set());
              await load();
              await refreshProfiles();
            }}
          />
        )}
        {acctImport && (
          <AccountImportModal
            isZh={isZh}
            projectId={active?.origin === "local" ? active.id : null}
            localProjects={projects.filter((p) => p.origin === "local")}
            onClose={() => setAcctImport(false)}
            onDone={async (summary) => {
              setAcctImport(false);
              await load();
              await refreshProfiles();
              setNotice({ text: summary, forProfile: null });
            }}
          />
        )}
        {csv && (
          <CsvImport
            projectId={active?.origin === "local" ? active.id : null}
            onDone={() => void refreshProfiles()}
            onClose={() => setCsv(false)}
          />
        )}

        {gologin && (
          <AntidetectImport
            projectId={active?.origin === "local" ? active.id : null}
            onDone={() => void refreshProfiles()}
            onClose={() => setGologin(false)}
          />
        )}

        {cookiesFor && (
          <Cookies profile={cookiesFor} onClose={() => setCookiesFor(null)} />
        )}
        {warmFor && (
          <WarmDialog
            profiles={warmFor}
            onStarted={(note) => {
              setMirrorNote(note);
              void refreshProfiles();
            }}
            onClose={() => setWarmFor(null)}
          />
        )}
        {netFor && netFor.proxy && (() => {
          const liveAct = (netFor.origin === "local" || netFor.origin === "team")
            ? visibleProxyActions.get(proxyActionKey(netFor.origin, netFor.proxy.id))
            : undefined;
          const liveRep = proxyReputation(liveAct, netFor.proxy.last_reputation ?? null);
          const mergedProxy = liveRep && liveRep !== netFor.proxy.last_reputation
            ? { ...netFor.proxy, last_reputation: liveRep }
            : netFor.proxy;
          return (
            <NetworkReport
              proxy={mergedProxy}
              onCompleted={() => void refreshProfiles()}
              onClose={() => setNetFor(null)}
            />
          );
        })()}
        {qrFor && qrFor.proxy && (
          <ProxyQrModal
            proxy={proxyList?.find((x) => x.id === qrFor.proxy!.id) ?? null}
            proxySummary={qrFor.proxy}
            origin={qrFor.origin}
            profileName={qrFor.name}
            onClose={() => setQrFor(null)}
          />
        )}
        {extFor && (
          <Extensions
            profile={extFor}
            running={isOpenHere(extFor, { local, userId: me?.user_id, machine: shell.machine_name })}
            onClose={() => setExtFor(null)}
          />
        )}
        {updAuthModalOpen && (
          <div
            role="dialog"
            aria-modal="true"
            style={{
              position: "fixed",
              inset: 0,
              background: "rgba(0,0,0,0.62)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              zIndex: 9999,
              padding: 20,
            }}
            onClick={() => { if (!updAuthBusy) setUpdAuthModalOpen(false); }}
          >
            <div
              className="card"
              style={{ width: "100%", maxWidth: 400, padding: 22 }}
              onClick={(ev) => ev.stopPropagation()}
            >
              <div style={{ fontSize: 16, fontWeight: 700, marginBottom: 4 }}>
                {isZh ? "免敲门在线更新" : "Knock-Free Update"}
              </div>
              <div className="muted small" style={{ marginBottom: 14 }}>
                {isZh ? "仅校验云端账号密码即可检测并下载更新，无需敲门。" : "Verify your cloud username and password to check and install updates without port knocking."}
              </div>
              <form
                onSubmit={async (ev) => {
                  ev.preventDefault();
                  if (!updAuthUser.trim() || !updAuthPass) {
                    setUpdAuthErr(isZh ? "请输入账号和密码。" : "Enter username and password.");
                    return;
                  }
                  setUpdAuthBusy(true);
                  setUpdAuthErr(null);
                  try {
                    const res = await api.checkUpdate({
                      serverUrl: updAuthServer.trim() || "https://156.240.236.16:8443",
                      username: updAuthUser.trim(),
                      password: updAuthPass,
                      allowAutoKnock: false,
                    });
                    if (res.status === "unauthenticated") {
                      setUpdAuthErr(res.message || (isZh ? "账号或密码错误。" : "Invalid username or password."));
                      return;
                    }
                    if (res.status === "unreachable") {
                      setUpdAuthErr(res.message || (isZh ? "无法连接免敲门更新服务。" : "Update server unreachable."));
                      return;
                    }
                    setUpdate(res);
                    setUpdAuthModalOpen(false);
                    setUpdAuthPass("");
                    if (res.status === "available" && res.latest) {
                      setDismissedUpdate(null);
                      setUpdateCheckFeedback({
                        kind: "info",
                        text: isZh ? `发现新版本 v${res.latest.replace(/^v/i, "")}（点击上方更新）` : `Update v${res.latest} available`,
                      });
                    } else if (res.status === "current") {
                      setUpdateCheckFeedback({
                        kind: "ok",
                        text: isZh ? `已是最新 v${res.current}` : `Up to date v${res.current}`,
                      });
                      updateFeedbackTimerRef.current = setTimeout(() => setUpdateCheckFeedback(null), 5000);
                    }
                  } catch (err: unknown) {
                    setUpdAuthErr(String((err as { message?: string } | null)?.message || err));
                  } finally {
                    setUpdAuthBusy(false);
                  }
                }}
              >
                <label className="small muted" style={{ display: "block", marginBottom: 4 }}>
                  {isZh ? "更新服务器" : "Server URL"}
                </label>
                <input
                  value={updAuthServer}
                  onChange={(ev) => setUpdAuthServer(ev.target.value)}
                  style={{ width: "100%", marginBottom: 10 }}
                />
                <label className="small muted" style={{ display: "block", marginBottom: 4 }}>
                  {isZh ? "账号" : "Username"}
                </label>
                <input
                  value={updAuthUser}
                  onChange={(ev) => setUpdAuthUser(ev.target.value)}
                  autoFocus
                  style={{ width: "100%", marginBottom: 10 }}
                />
                <label className="small muted" style={{ display: "block", marginBottom: 4 }}>
                  {isZh ? "密码" : "Password"}
                </label>
                <input
                  type="password"
                  value={updAuthPass}
                  onChange={(ev) => setUpdAuthPass(ev.target.value)}
                  style={{ width: "100%", marginBottom: 12 }}
                />
                {updAuthErr && (
                  <div style={{ color: "#f87171", fontSize: 12.5, marginBottom: 10 }}>
                    {updAuthErr}
                  </div>
                )}
                <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
                  <button type="button" className="ghost" disabled={updAuthBusy} onClick={() => setUpdAuthModalOpen(false)}>
                    {isZh ? "取消" : "Cancel"}
                  </button>
                  <button type="submit" className="primary" disabled={updAuthBusy}>
                    {updAuthBusy ? (isZh ? "检测中…" : "Checking…") : (isZh ? "免敲门检测更新" : "Check Update")}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}
        </Suspense>
      </main>
    </div>
  );
}

/** A restriction as a sentence, from the flag the server sends.
 *
 *  Spelled out rather than composed as `restrict.${k}`: the flags arrive as
 *  free text over the wire, and a key built from one would neither typecheck
 *  nor fail visibly — it would render the key, which is the thing this exists
 *  to stop. An unknown flag falls back to `restrict.other`, so a server that
 *  learns a new one says something true rather than something raw. */
function restrictionKey(
  flag: string,
): "restrict.autofillOnly" | "restrict.denyCdp" | "restrict.lockDataExport" | "restrict.lockDevtools" | "restrict.wipeOnExit" | "restrict.other" {
  switch (flag) {
    case "autofill_only":
      return "restrict.autofillOnly";
    case "deny_cdp":
      return "restrict.denyCdp";
    case "lock_data_export":
      return "restrict.lockDataExport";
    case "lock_devtools":
      return "restrict.lockDevtools";
    case "wipe_on_exit":
      return "restrict.wipeOnExit";
    default:
      return "restrict.other";
  }
}
