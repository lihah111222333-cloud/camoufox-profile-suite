// SPDX-License-Identifier: AGPL-3.0-or-later
import { useRef, useState } from "react";
import { api, ApiError, type BrowsingLabel, type BrowsingSettings } from "../api";
import "./LocalBrowsing.css";

type Props = { isZh: boolean; menu: boolean; labels: boolean; workspaces: boolean };

export function LocalBrowsing({ isZh, menu, labels, workspaces }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [persistent, setPersistent] = useState(false);
  const t = (zh: string, en: string) => isZh ? zh : en;
  return <>
    <button type="button" onClick={() => { setPersistent(false); setOpen(true); dialog.current?.showModal(); }}>
      {t("本机浏览 · Firefox", "Local browsing · Firefox")}
    </button>
    <dialog className="local-browsing" ref={dialog} aria-labelledby="local-browsing-title" onClose={() => setOpen(false)}>
      <header>
        <h2 id="local-browsing-title">{t("管理 Firefox 配置", "Manage Firefox profiles")}</h2>
        <button type="button" onClick={() => dialog.current?.close()}>{t("关闭", "Close")}</button>
      </header>
      <p>{t("使用本机 Firefox 和系统网络，不使用工作区代理。这里不切换或绑定 Camoufox 环境。", "Uses local Firefox and system networking, not the workspace proxy. No Camoufox profile is switched or linked.")}</p>
      <div className="lb-row">
        <button type="button" aria-pressed={!persistent} onClick={() => setPersistent(false)}>{t("临时 · 隐私窗口", "Temporary · Private window")}</button>
        <button type="button" aria-pressed={persistent} onClick={() => setPersistent(true)}>{t("持久 · 独立配置", "Persistent · Separate profile")}</button>
      </div>
      <section aria-live="polite">
        {persistent ? <>
          {workspaces ? <>
            <strong>{t("保持本应用在前台，点击 macOS 菜单栏 Firefox → 新建独立工作区，确认后打开。", "With this app active, choose Firefox → New Workspace in the macOS menu bar. Confirm to open it.")}</strong>
            <p>{t("每次新建都会分配专用目录和随机编号。记下菜单中新增的编号；下次点击 Firefox → 打开 · 同一编号，直接重开。若已打开，请切回原窗口。", "Each new workspace gets a separate folder and a random ID. Note the new menu ID. Next time, choose Firefox → Open with that same ID. If already open, return to its window.")}</p>
            <p>{t("Firefox 按其设置保留数据。要清除选定数据，请进入该工作区的设置 → 隐私与安全。关闭窗口、删除标签都不会删除目录；本版不提供工作区删除。目录缺失或校验失败时不会改用默认配置。", "Firefox controls retention. Clear selected data under Settings → Privacy & Security in that workspace. Closing windows or deleting labels does not remove the folder. Workspace deletion is not provided. Missing or unverified folders never fall back to the default profile.")}</p>
          </> : <>
            {menu && <p>{t("请检查应用数据目录及其父目录的所有权、写入权限和符号链接。应用不会自动更改权限。", "Check ownership, write permissions and symbolic links for the app data directory and its parents. Permissions are never changed automatically.")}</p>}
            <strong>{t("应用工作区不可用。可在 Firefox 地址栏输入 about:profiles，自行管理 Firefox 配置。", "App workspaces are unavailable. To manage Firefox profiles separately, enter about:profiles in Firefox.")}</strong>
            <p>{t("首次创建新配置，使用默认新目录。重开时回到同一管理页并选择原配置。清除选定数据请使用设置 → 隐私与安全；移除配置不等于清除数据，删除文件前请备份。", "Create a profile in a new default folder. To reopen, return to the same page and choose that profile. Clear selected data under Settings → Privacy & Security. Removing a profile need not delete files; back up before deleting files.")}</p>
          </>}
        </> : <>
          <strong>{menu ? t("点击系统菜单栏 Firefox → 隐私窗口，在系统提示中确认。", "In the macOS menu bar, choose Firefox → Private Window and confirm.") : t("在 Firefox 菜单中选择“新建隐私窗口”。", "Choose New Private Window from the Firefox menu.")}</strong>
          <p>{t("确认窗口显示隐私标记。同一配置的隐私窗口可能共享临时数据；关闭所有隐私窗口后才结束。下载文件和书签会保留，隐私浏览不隐藏 IP。", "Check the private indicator. Private windows in one profile may share data until all are closed. Downloads and bookmarks remain. Private browsing does not hide your IP.")}</p>
        </>}
      </section>
      {open && labels && <Labels isZh={isZh} />}
    </dialog>
  </>;
}

function Labels({ isZh }: { isZh: boolean }) {
  const t = (zh: string, en: string) => isZh ? zh : en;
  const [rows, setRows] = useState<BrowsingLabel[]>();
  const [editing, setEditing] = useState<BrowsingLabel>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const empty: BrowsingSettings = { name: "", mode: "private" };
  const [draft, setDraft] = useState(empty);
  function reset() { setEditing(undefined); setDraft(empty); }
  async function run(work: () => Promise<BrowsingLabel[]>) {
    setBusy(true); setError("");
    try { setRows(await work()); reset(); }
    catch (e) {
      const status = e instanceof ApiError ? e.status : 0;
      setError(status === 409 ? t("记录已变更，请刷新后重新确认。", "Record changed. Refresh and review again.")
        : status === 400 ? t("名称与分组限 1–48 个字母、数字、空格、下划线、短横线或圆括号。", "Use 1–48 letters, numbers, spaces, underscores, hyphens or parentheses.")
        : t("无法确认操作结果，请检查数据库配置并刷新。", "Could not confirm the result. Check database settings and refresh."));
    } finally { setBusy(false); }
  }
  return <section>
    <strong>{t("可选 · PostgreSQL 标签", "Optional · PostgreSQL labels")}</strong>
    <p>{t("仅保存显示名称、分组和分类，不绑定 Firefox。删除标签不会删除浏览数据。请勿填写个人信息或凭据。", "Only display names, groups and categories are saved. No Firefox link. Deleting a label does not delete browsing data. Do not enter personal data or credentials.")}</p>
    <button type="button" disabled={busy} onClick={() => void run(api.browsingLabels)}>{rows ? t("刷新并重置表单", "Refresh and reset form") : t("加载标签", "Load labels")}</button>
    {error && <p role="alert">{error}</p>}
    {rows && <>
      <form className="lb-row" onSubmit={e => {
        e.preventDefault();
        if (busy) return;
        void run(async () => {
          const saved = await api.saveBrowsingLabel(draft, editing);
          return [saved, ...rows.filter(r => r.id !== saved.id)];
        });
      }}>
        <input required maxLength={48} disabled={busy} aria-label={t("名称", "Name")} placeholder={t("名称", "Name")} value={draft.name} onChange={e => setDraft({ ...draft, name: e.target.value })} />
        <input maxLength={48} disabled={busy} aria-label={t("分组", "Group")} placeholder={t("可选分组", "Optional group")} value={draft.group || ""} onChange={e => setDraft({ ...draft, group: e.target.value || undefined })} />
        <select disabled={busy} aria-label={t("分类", "Category")} value={draft.mode} onChange={e => setDraft({ ...draft, mode: e.target.value === "private" ? "private" : "persistent" })}>
          <option value="private">{t("临时", "Private")}</option><option value="persistent">{t("持久", "Persistent")}</option>
        </select>
        <button disabled={busy || !draft.name.trim()}>{editing ? t("保存修改", "Save changes") : t("添加标签", "Add label")}</button>
        {editing && <button type="button" disabled={busy} onClick={reset}>{t("取消", "Cancel")}</button>}
      </form>
      {rows.map(row => <div key={row.id} className="lb-row">
        <span>{row.settings.group && `${row.settings.group} / `}{row.settings.name} · {row.settings.mode === "private" ? t("临时", "Private") : t("持久", "Persistent")}</span>
        <button type="button" disabled={busy} onClick={() => { setEditing(row); setDraft(row.settings); }}>{t("编辑", "Edit")}</button>
        <button type="button" disabled={busy} onClick={() => {
          if (window.confirm(t(`仅删除标签“${row.settings.name}”？`, `Delete only the label “${row.settings.name}”?`))) {
            void run(async () => { await api.removeBrowsingLabel(row); return rows.filter(r => r.id !== row.id); });
          }
        }}>{t("删除标签", "Delete label")}</button>
      </div>)}
    </>}
  </section>;
}
