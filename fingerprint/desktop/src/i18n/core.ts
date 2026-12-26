// SPDX-License-Identifier: AGPL-3.0-or-later
// Core i18n pack shared by all pure-web and desktop shells.
// Contains strictly neutral browser-session copy with zero admin or business-specific wording.

export type PackLocale = "zh" | "en";
export type I18nDictionary = Record<PackLocale, Record<string, string>>;

export const coreMessages: I18nDictionary = {
  zh: {
    "core.policyBadge": "纯云端 · 数据零落地 · 免敲门",
    "core.policyCloudOnly": "仅限云端运行",
    "core.policyZeroLocal": "数据零落地",
    "core.policyKnockFree": "免敲门直连",
    "core.langSwitch": "EN",
    "core.productLabel": "产品",
    "core.versionLabel": "版本",
    "core.coreVersionLabel": "基座",
    "core.runtimeLabel": "模式",
    "core.ticketTitle": "一次性云端会话入口",
    "core.ticketSubtitle": "粘贴业务平台签发的一次性启动票据（或完整会话链接），立即在浏览器中打开隔离云端画面。",
    "core.ticketInputLabel": "一次性会话票据 / Viewer 链接",
    "core.ticketPlaceholder": "粘贴一次性 ticket 或 /viewer.html?ticket=...",
    "core.openInline": "在当前页打开云端浏览器",
    "core.openNewTab": "新标签页打开",
    "core.closeViewer": "退出当前画面",
    "core.invalidTicket": "请输入有效的会话票据（ticket）后再启动。",
    "core.statusLabel": "会话状态",
    "core.status.idle": "等待票据",
    "core.status.connecting": "正在连接云端浏览器…",
    "core.status.ready": "视图已就绪",
    "core.status.connected": "已连接实时画面",
    "core.status.disconnected": "连接已断开",
    "core.status.stopped": "会话已优雅关闭",
    "core.status.expired": "会话已到期回收",
    "core.eventsTitle": "生命周期事件",
    "core.eventsEmpty": "尚未收到云端视图事件。",
    "core.viewerFrameTitle": "Camoufox 云端隔离浏览器画面",
    "core.endedHint": "本次一次性票据已消费并作废。如需继续操作，请在业务平台重新申请会话票据。",
    "core.baasTitle": "云端浏览器即服务（Cloud BaaS）",
    "core.baasSubtitle": "面向外部业务平台的标准 Web 接入壳，支持 S2S 签发一次性票据、新标签页直连与 iframe 跨域嵌入。",
    "core.gatewayHealthTitle": "云端网关状态",
    "core.gatewayOnline": "服务在线",
    "core.gatewayStandby": "网关状态待检",
    "core.s2sGuideTitle": "S2S 接入流程",
    "core.s2sStep1": "1. 业务后端携带租户令牌调用 POST /api/cloud/v1/sessions 创建隔离会话。",
    "core.s2sStep2": "2. 获取 60 秒一次性 launchTicket 或 viewerUrl，透传至前端页面或 iframe。",
    "core.s2sStep3": "3. 视图页在内存兑现单会话令牌建连 WSS，并向父窗口广播 cfx:* 生命周期事件。",
  },
  en: {
    "core.policyBadge": "Cloud-Only · Zero Local Data · Knock-Free",
    "core.policyCloudOnly": "Cloud-Only",
    "core.policyZeroLocal": "Zero Local Data",
    "core.policyKnockFree": "Knock-Free",
    "core.langSwitch": "中文",
    "core.productLabel": "Product",
    "core.versionLabel": "Version",
    "core.coreVersionLabel": "Core",
    "core.runtimeLabel": "Runtime",
    "core.ticketTitle": "One-Time Cloud Session Launcher",
    "core.ticketSubtitle": "Paste a one-time launch ticket (or full viewer URL) issued by your platform to open an isolated cloud browser session.",
    "core.ticketInputLabel": "One-Time Launch Ticket / Viewer URL",
    "core.ticketPlaceholder": "Paste one-time ticket or /viewer.html?ticket=...",
    "core.openInline": "Open Cloud Browser Here",
    "core.openNewTab": "Open in New Tab",
    "core.closeViewer": "Close Active View",
    "core.invalidTicket": "Please enter a valid one-time session ticket.",
    "core.statusLabel": "Session State",
    "core.status.idle": "Waiting for ticket",
    "core.status.connecting": "Connecting to cloud browser…",
    "core.status.ready": "Viewer ready",
    "core.status.connected": "Live stream connected",
    "core.status.disconnected": "Disconnected",
    "core.status.stopped": "Session gracefully stopped",
    "core.status.expired": "Session expired",
    "core.eventsTitle": "Lifecycle Events",
    "core.eventsEmpty": "No cloud viewer events received yet.",
    "core.viewerFrameTitle": "Camoufox Isolated Cloud Browser",
    "core.endedHint": "This one-time ticket has been consumed. Request a fresh session ticket from your platform to reconnect.",
    "core.baasTitle": "Cloud Browser-as-a-Service",
    "core.baasSubtitle": "Standard knock-free web shell for external platforms supporting S2S one-time tickets, direct tabs, and cross-origin iframe embedding.",
    "core.gatewayHealthTitle": "Gateway Status",
    "core.gatewayOnline": "Online",
    "core.gatewayStandby": "Status Pending",
    "core.s2sGuideTitle": "S2S Integration Flow",
    "core.s2sStep1": "1. Backend calls POST /api/cloud/v1/sessions with tenant bearer token.",
    "core.s2sStep2": "2. Deliver the 60s one-time launchTicket or viewerUrl to your web client or iframe.",
    "core.s2sStep3": "3. Viewer redeems an in-memory scoped token for WSS streaming and emits cfx:* lifecycle events.",
  },
};

export function detectBrowserLocale(): PackLocale {
  if (typeof navigator === "undefined") return "zh";
  const lang = String(navigator.language || "").toLowerCase();
  return lang.startsWith("zh") ? "zh" : "en";
}

export function formatMessage(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (_match, key: string) => {
    const val = vars[key];
    return val === undefined ? `{${key}}` : String(val);
  });
}

export function createPackTranslator(
  packs: I18nDictionary[],
  locale: PackLocale,
): (key: string, vars?: Record<string, string | number>) => string {
  return (key: string, vars?: Record<string, string | number>) => {
    for (let i = packs.length - 1; i >= 0; i -= 1) {
      const pack = packs[i];
      const hit = pack?.[locale]?.[key] ?? pack?.en?.[key] ?? pack?.zh?.[key];
      if (hit !== undefined) {
        return formatMessage(hit, vars);
      }
    }
    return key;
  };
}
