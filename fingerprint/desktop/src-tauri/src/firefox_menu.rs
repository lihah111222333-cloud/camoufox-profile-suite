// SPDX-License-Identifier: AGPL-3.0-or-later
// Only native menu events reach this module. No browser-controlled names, paths or URLs.
use crate::firefox_workspaces::Store;
use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::menu::{MenuItem, Submenu};
use tauri::{Manager, Runtime};

const FIREFOX: &str = "/Applications/Firefox.app";
static BUSY: AtomicBool = AtomicBool::new(false);
pub static INSTALLED: AtomicBool = AtomicBool::new(false);
pub static WORKSPACES: AtomicBool = AtomicBool::new(false);

fn system_command(path: &str) -> Command {
    let mut cmd = Command::new(path);
    cmd.env_clear().env("PATH", "/usr/bin:/bin").current_dir("/")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    for name in ["HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "__CF_USER_TEXT_ENCODING"] {
        if let Some(value) = std::env::var_os(name) { cmd.env(name, value); }
    }
    cmd
}

fn dialog(script: &str) -> bool {
    system_command("/usr/bin/osascript").args(["-e", script]).status()
        .map(|status| status.success()).unwrap_or(false)
}

fn launch(profile: Option<&Path>) -> bool {
    let mut cmd = system_command("/usr/bin/open");
    cmd.args(["-n", "-a", FIREFOX, "--args"]);
    if let Some(directory) = profile {
        // A distinct instance must not forward this request to a running default profile.
        cmd.args(["-no-remote", "-profile"]).arg(directory);
    } else {
        cmd.arg("-private-window");
    }
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

type Entries = Arc<Mutex<HashMap<String, String>>>;

fn add_entry<R: Runtime>(app: &tauri::AppHandle<R>, menu: &Submenu<R>, entries: &Entries, id: &str) -> tauri::Result<()> {
    // Tauri supplies a menu ID unrelated to the workspace. Never interpret an event as a path.
    let item = MenuItem::new(app, format!("打开 / Open · {id}"), true, None::<&str>)?;
    menu.append(&item)?;
    entries.lock().unwrap().insert(item.id().as_ref().to_owned(), id.to_owned());
    Ok(())
}

enum Action { Private, Create, Reopen(String) }

fn perform<R: Runtime>(action: Action, app: &tauri::AppHandle<R>, menu: &Submenu<R>, entries: &Entries, store: Option<&Store>) {
    let opened = match action {
        Action::Private => {
            if !dialog(r#"display dialog "使用系统网络打开 Firefox 隐私窗口？窗口之间可能共享隐私数据。\nOpen Firefox Private Window using system networking? Private windows may share data." buttons {"Cancel", "Open"} default button 1 cancel button 1"#) { return; }
            launch(None)
        }
        action => {
            let Some(store) = store else { return };
            let id = match action {
                Action::Reopen(id) => id,
                Action::Create => {
                    if !dialog(r#"display dialog "创建本机独立工作区并打开 Firefox？使用系统网络，浏览数据保留在本机，不自动删除。\nCreate a local Firefox workspace? Uses system networking. Browsing data remains on this Mac." buttons {"Cancel", "Create"} default button 1 cancel button 1"#) { return; }
                    let Ok(id) = store.create() else {
                        dialog(r#"display alert "无法创建工作区 / Could not create workspace""#);
                        return;
                    };
                    if add_entry(app, menu, entries, &id).is_err() {
                        dialog(r#"display alert "工作区已创建，重启应用后重试 / Workspace created. Restart the app to refresh the menu.""#);
                        return;
                    }
                    id
                }
                Action::Private => unreachable!(),
            };
            let Ok(path) = store.resolve(&id) else {
                dialog(r#"display alert "工作区缺失或无法验证，未打开或重建 / Workspace missing or unverified. Nothing opened or recreated.""#);
                return;
            };
            launch(Some(&path))
        }
    };
    if !opened { dialog(r#"display alert "无法启动 Firefox / Could not launch Firefox""#); }
}

pub fn install(app: &tauri::App) -> tauri::Result<()> {
    if !Path::new(FIREFOX).join("Contents/MacOS/firefox").is_file() { return Ok(()); }
    let Some(menu) = app.menu() else { return Ok(()) };
    let private = MenuItem::with_id(app, "firefox-private", "隐私窗口 / Private Window…", true, None::<&str>)?;
    let firefox = Submenu::with_items(app, "Firefox", true, &[&private])?;
    let entries = Entries::default();
    let storage = app.path().app_local_data_dir().ok().and_then(|root| Store::open(root).ok())
        .and_then(|store| store.list().ok().map(|ids| (store, ids)));
    let store = if let Some((store, ids)) = storage {
        let create = MenuItem::with_id(app, "firefox-create", "新建独立工作区 / New Workspace…", true, None::<&str>)?;
        firefox.append(&create)?;
        for id in ids { add_entry(app.handle(), &firefox, &entries, &id)?; }
        Some(store)
    } else {
        firefox.append(&MenuItem::new(app, "本机工作区不可用 / Workspaces unavailable", false, None::<&str>)?)?;
        None
    };
    menu.append(&firefox)?;
    WORKSPACES.store(store.is_some(), Ordering::Release);
    app.on_menu_event(move |app, event| {
        let action = match event.id().as_ref() {
            "firefox-private" => Action::Private,
            "firefox-create" if store.is_some() => Action::Create,
            key => match entries.lock().unwrap().get(key).cloned() {
                Some(id) => Action::Reopen(id),
                None => return,
            },
        };
        if BUSY.swap(true, Ordering::AcqRel) { return; }
        let (app, menu, entries, store) = (app.clone(), firefox.clone(), entries.clone(), store.clone());
        std::thread::spawn(move || {
            perform(action, &app, &menu, &entries, store.as_ref());
            BUSY.store(false, Ordering::Release);
        });
    });
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}
