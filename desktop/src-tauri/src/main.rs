//! NetworkTools desktop app: a native window and tray icon around the local engine.
//!
//! The window first shows a small start page (desktop/splash), starts the bundled engine, then loads the UI the
//! engine serves at http://127.0.0.1:<port>/. The page gets no access to Tauri's own commands: everything it does
//! goes through the engine's API as before. The tray and window talk to the engine with the same session token.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine::{Endpoint, Engine, Event};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::{NewWindowResponse, WebviewWindowBuilder};
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tauri_plugin_opener::OpenerExt;

const MAIN: &str = "main";
const TRAY: &str = "tray";
const ICON_OK: &[u8] = include_bytes!("../icons/tray.png");
const ICON_ALERT: &[u8] = include_bytes!("../icons/tray-alert.png");

/// What the tray last heard from the engine (GET /api/shell/state).
#[derive(Default, Clone)]
struct ShellState {
    background: bool, // Monitor or Network watch is on: closing the window keeps the app in the tray
    alerts: u64,
    admin: bool,
    monitoring: bool,
    watching: bool,
}

struct App {
    engine: Arc<Engine>,
    state: Mutex<ShellState>,
    quitting: AtomicBool,
    popouts: AtomicU64,
}

fn main() {
    wait_for_previous_copy();

    let engine = Arc::new(Engine::default());
    let app = tauri::Builder::default()
        // a second start (Start menu, desktop icon, jump list) brings this window forward instead
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_denylist(&["popout"]) // pop-out windows open where Windows puts them
                .build(),
        )
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(App {
            engine: engine.clone(),
            state: Mutex::new(ShellState::default()),
            quitting: AtomicBool::new(false),
            popouts: AtomicU64::new(0),
        })
        .setup(|app| {
            let handle = app.handle().clone();
            if updates::configured(&handle) {
                handle.plugin(tauri_plugin_updater::Builder::new().build())?;
            }
            build_main_window(&handle)?;
            build_tray(&handle)?;
            start_engine(&handle);
            poll_state(handle.clone());
            updates::check_later(handle);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("NetworkTools could not start its window");

    app.run(move |handle, event| match event {
        RunEvent::ExitRequested { .. } => {
            handle.state::<App>().quitting.store(true, Ordering::SeqCst);
        }
        RunEvent::Exit => engine.stop(),
        _ => {}
    });
}

/// "Restart as administrator" starts a new, elevated copy with --wait-for <old pid>. It must wait until the old copy
/// has closed, or the single-instance check would hand over to the old copy and close the new one.
fn wait_for_previous_copy() {
    let args: Vec<String> = std::env::args().collect();
    let Some(i) = args.iter().position(|a| a == "--wait-for") else { return };
    let Some(pid) = args.get(i + 1).and_then(|p| p.parse::<u32>().ok()) else { return };
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !h.is_null() {
            WaitForSingleObject(h, 15_000);
            CloseHandle(h);
        }
    }
    #[cfg(not(windows))]
    let _ = pid;
}

fn app_state(handle: &AppHandle) -> tauri::State<'_, App> {
    handle.state::<App>()
}

fn engine_origin(handle: &AppHandle) -> Option<Endpoint> {
    app_state(handle).engine.endpoint.lock().unwrap().clone()
}

/// Pages that belong to the app: the start page and the engine's own UI. Anything else opens in the browser.
fn is_app_url(handle: &AppHandle, url: &Url) -> bool {
    let host = url.host_str().unwrap_or("");
    if url.scheme() == "tauri" || host == "tauri.localhost" || url.scheme() == "about" {
        return true;
    }
    match engine_origin(handle) {
        Some(ep) => url.scheme() == "http" && host == "127.0.0.1" && url.port() == Some(ep.port),
        None => false,
    }
}

fn open_outside(handle: &AppHandle, url: &Url) {
    if matches!(url.scheme(), "http" | "https" | "mailto") {
        let _ = handle.opener().open_url(url.as_str(), None::<&str>);
    }
}

fn build_main_window(handle: &AppHandle) -> tauri::Result<()> {
    let nav = handle.clone();
    let popup = handle.clone();
    WebviewWindowBuilder::new(handle, MAIN, WebviewUrl::App("index.html".into()))
        .title("NetworkTools")
        .inner_size(1440.0, 900.0)
        .min_inner_size(1024.0, 680.0)
        .center()
        .visible(true)
        // Tauri's file-drop handler swallows HTML5 drag and drop in WebView2 (panels, tabs, sidebar, SFTP drops)
        .disable_drag_drop_handler()
        .on_navigation(move |url| {
            if is_app_url(&nav, url) {
                return true;
            }
            open_outside(&nav, url);
            false
        })
        .on_new_window(move |url, _features| {
            // "Open in new window" on an app page becomes a pop-out window; other links open in the browser
            if is_app_url(&popup, &url) {
                let _ = open_popout(&popup, url);
            } else {
                open_outside(&popup, &url);
            }
            NewWindowResponse::Deny
        })
        .build()?;
    let win = handle.get_webview_window(MAIN).expect("main window");
    let h = handle.clone();
    win.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            let st = app_state(&h);
            if st.quitting.load(Ordering::SeqCst) {
                return;
            }
            let background = st.state.lock().unwrap().background;
            if background {
                // Monitor or Network watch is on: keep watching from the tray
                api.prevent_close();
                if let Some(w) = h.get_webview_window(MAIN) {
                    let _ = w.hide();
                }
                first_hide_note(&h);
            } else {
                st.quitting.store(true, Ordering::SeqCst);
                h.exit(0);
            }
        }
    });
    Ok(())
}

/// A second window on the same engine page (for a second monitor): terminals, captures, dossiers.
fn open_popout(handle: &AppHandle, url: Url) -> tauri::Result<()> {
    let n = app_state(handle).popouts.fetch_add(1, Ordering::SeqCst) + 1;
    let nav = handle.clone();
    let label = format!("popout-{n}");
    WebviewWindowBuilder::new(handle, &label, WebviewUrl::External(url))
        .title("NetworkTools")
        .inner_size(1200.0, 800.0)
        .min_inner_size(640.0, 480.0)
        .disable_drag_drop_handler()
        .on_navigation(move |url| {
            if is_app_url(&nav, url) {
                return true;
            }
            open_outside(&nav, url);
            false
        })
        .on_document_title_changed(|w, title| {
            let _ = w.set_title(&title);
        })
        .build()?;
    Ok(())
}

/// The first time closing hides the window, say where the app went.
fn first_hide_note(handle: &AppHandle) {
    let marker = engine::data_dir().join("tray-note-shown");
    if marker.exists() {
        return;
    }
    let _ = std::fs::write(&marker, b"1");
    handle
        .dialog()
        .message("NetworkTools keeps running in the system tray while Monitor or Network watch is on, so it can alert you.\n\nOpen it again from the tray icon. To close it completely, right-click the tray icon and choose Quit.")
        .title("Still running in the tray")
        .kind(MessageDialogKind::Info)
        .show(|_| {});
}

fn show_main(handle: &AppHandle) {
    if let Some(w) = handle.get_webview_window(MAIN) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Show the start page again, with an error message (the query is already URL-escaped).
fn splash(handle: &AppHandle, query: &str) {
    // the app's own pages: http://tauri.localhost on Windows, tauri://localhost elsewhere
    let base = if cfg!(windows) { "http://tauri.localhost/index.html" } else { "tauri://localhost/index.html" };
    if let (Some(w), Ok(url)) = (handle.get_webview_window(MAIN), Url::parse(&format!("{base}{query}"))) {
        let _ = w.navigate(url);
    }
}

fn url_escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn start_engine(handle: &AppHandle) {
    let resources = handle.path().resource_dir().ok();
    let h = handle.clone();
    let result = app_state(handle).engine.start(resources.as_deref(), move |event| match event {
        Event::Ready(ep) => {
            let url = ep.base_url();
            *app_state(&h).engine.endpoint.lock().unwrap() = Some(ep);
            if let (Some(w), Ok(url)) = (h.get_webview_window(MAIN), Url::parse(&url)) {
                let _ = w.navigate(url);
            }
            refresh_state(&h);
        }
        Event::Quit => {
            app_state(&h).quitting.store(true, Ordering::SeqCst);
            h.exit(0);
        }
        Event::Exited => {
            if app_state(&h).quitting.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(300));
            let code = app_state(&h).engine.exit_code().flatten();
            let msg = match code {
                Some(c) => format!("The engine stopped unexpectedly (exit code {c})."),
                None => "The engine stopped unexpectedly.".to_string(),
            };
            *app_state(&h).engine.endpoint.lock().unwrap() = None;
            let log = engine::log_path().to_string_lossy().into_owned();
            splash(&h, &format!("?error={}&log={}", url_escape(&msg), url_escape(&log)));
            show_main(&h);
        }
    });
    if let Err(msg) = result {
        splash(handle, &format!("?error={}", url_escape(&msg)));
    }
}

/// Ask the engine every 15 seconds whether monitoring is on and whether alerts are unread, for the tray.
fn poll_state(handle: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(15));
        refresh_state(&handle);
    });
}

fn refresh_state(handle: &AppHandle) {
    let Ok(v) = app_state(handle).engine.request("GET", "/api/shell/state", None) else { return };
    let st = ShellState {
        background: v["background"].as_bool().unwrap_or(false),
        alerts: v["alerts"].as_u64().unwrap_or(0),
        admin: v["admin"].as_bool().unwrap_or(false),
        monitoring: v["monitoring"].as_bool().unwrap_or(false),
        watching: v["watching"].as_bool().unwrap_or(false),
    };
    *app_state(handle).state.lock().unwrap() = st.clone();
    if let Some(tray) = handle.tray_by_id(TRAY) {
        let icon = if st.alerts > 0 { ICON_ALERT } else { ICON_OK };
        if let Ok(img) = Image::from_bytes(icon) {
            let _ = tray.set_icon(Some(img));
        }
        let mut tip = vec!["NetworkTools".to_string()];
        if st.alerts > 0 {
            tip.push(format!("{} unread alert{}", st.alerts, if st.alerts == 1 { "" } else { "s" }));
        }
        if st.monitoring {
            tip.push("Monitor on".into());
        }
        if st.watching {
            tip.push("Network watch on".into());
        }
        tip.push(if st.admin { "Administrator".into() } else { "Standard user".into() });
        let _ = tray.set_tooltip(Some(tip.join(" · ")));
    }
    if let Some(item) = handle.try_state::<TrayItems>() {
        let _ = item.admin.set_enabled(!st.admin);
        let _ = item.admin.set_text(if st.admin { "Running as administrator" } else { "Restart as administrator" });
    }
}

struct TrayItems {
    admin: MenuItem<tauri::Wry>,
}

fn build_tray(handle: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(handle, "open", "Open NetworkTools", true, None::<&str>)?;
    let scan = MenuItem::with_id(handle, "scan", "Scan network", true, None::<&str>)?;
    let alerts = MenuItem::with_id(handle, "alerts", "Show alerts", true, None::<&str>)?;
    let admin = MenuItem::with_id(handle, "admin", "Restart as administrator", true, None::<&str>)?;
    let data = MenuItem::with_id(handle, "data", "Open data folder", true, None::<&str>)?;
    let log = MenuItem::with_id(handle, "log", "Open engine log", true, None::<&str>)?;
    let update = MenuItem::with_id(handle, "update", "Check for updates", updates::configured(handle), None::<&str>)?;
    let quit = MenuItem::with_id(handle, "quit", "Quit NetworkTools", true, None::<&str>)?;
    let sep = || PredefinedMenuItem::separator(handle);
    let menu = Menu::with_items(handle, &[&open, &scan, &alerts, &sep()?, &admin, &data, &log, &update, &sep()?, &quit])?;
    handle.manage(TrayItems { admin: admin.clone() });

    TrayIconBuilder::with_id(TRAY)
        .icon(Image::from_bytes(ICON_OK)?)
        .tooltip("NetworkTools")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main(tray.app_handle());
            }
        })
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main(app),
            "scan" => {
                show_main(app);
                page_event(app, "scan");
            }
            "alerts" => {
                show_main(app);
                go(app, "#/monitor");
            }
            "admin" => restart_admin(app),
            "data" => {
                let _ = app.opener().open_path(engine::data_dir().to_string_lossy(), None::<&str>);
            }
            "log" => {
                let _ = app.opener().reveal_item_in_dir(engine::log_path());
            }
            "update" => updates::check_now(app.clone()),
            "quit" => {
                app_state(app).quitting.store(true, Ordering::SeqCst);
                app.exit(0);
            }
            _ => {}
        })
        .build(handle)?;
    Ok(())
}

/// Tell the page about a tray action (the page listens for "nt-shell" events).
fn page_event(handle: &AppHandle, what: &str) {
    if let Some(w) = handle.get_webview_window(MAIN) {
        let _ = w.eval(format!("window.dispatchEvent(new CustomEvent('nt-shell', {{ detail: '{what}' }}))"));
    }
}

fn go(handle: &AppHandle, hash: &str) {
    if engine_origin(handle).is_none() {
        return;
    }
    if let Some(w) = handle.get_webview_window(MAIN) {
        let _ = w.eval(format!("location.hash = '{hash}'"));
    }
}

/// Same path as the page's own button: the engine starts the elevated copy and then asks this app to close.
fn restart_admin(handle: &AppHandle) {
    let h = handle.clone();
    handle
        .dialog()
        .message("Windows will ask for permission. NetworkTools then closes and opens again with full rights; running tools stop.")
        .title("Restart as administrator?")
        .buttons(MessageDialogButtons::OkCancelCustom("Restart".into(), "Cancel".into()))
        .show(move |ok| {
            if !ok {
                return;
            }
            if let Err(e) = app_state(&h).engine.request("POST", "/api/restart-admin", Some("{}")) {
                h.dialog().message(e).title("Could not restart").kind(MessageDialogKind::Warning).show(|_| {});
            }
        });
}

mod updates {
    //! Updates come from GitHub releases (latest.json, signed with the project's updater key). They are only on
    //! when the build was given a public key (tauri.updater.conf.json, merged in by build.ps1).
    use super::*;
    use tauri_plugin_updater::UpdaterExt;

    pub fn configured(handle: &AppHandle) -> bool {
        handle
            .config()
            .plugins
            .0
            .get("updater")
            .and_then(|u| u.get("pubkey"))
            .and_then(|k| k.as_str())
            .is_some_and(|k| !k.trim().is_empty())
    }

    pub fn check_later(handle: AppHandle) {
        if !configured(&handle) {
            return;
        }
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(20));
            tauri::async_runtime::block_on(check(handle, false));
        });
    }

    pub fn check_now(handle: AppHandle) {
        tauri::async_runtime::spawn(check(handle, true));
    }

    async fn check(handle: AppHandle, manual: bool) {
        let Ok(updater) = handle.updater() else { return };
        match updater.check().await {
            Ok(Some(update)) => {
                let notes = update.body.clone().unwrap_or_default();
                let text = format!(
                    "NetworkTools {} is available (you have {}).\n\n{}\n\nInstall it now? NetworkTools closes and restarts.",
                    update.version, update.current_version, notes.trim()
                );
                let h = handle.clone();
                handle
                    .dialog()
                    .message(text)
                    .title("Update available")
                    .buttons(MessageDialogButtons::OkCancelCustom("Install and restart".into(), "Later".into()))
                    .show(move |ok| {
                        if ok {
                            tauri::async_runtime::spawn(async move {
                                app_state(&h).engine.stop(); // free the engine's files before the installer runs
                                if let Err(e) = update.download_and_install(|_, _| {}, || {}).await {
                                    h.dialog()
                                        .message(format!("The update failed: {e}\n\nStart NetworkTools again to keep using this version."))
                                        .kind(MessageDialogKind::Error)
                                        .show(|_| {});
                                }
                            });
                        }
                    });
            }
            Ok(None) if manual => {
                handle.dialog().message("NetworkTools is up to date.").title("No updates").show(|_| {});
            }
            Err(e) if manual => {
                handle.dialog().message(format!("Could not check for updates: {e}")).kind(MessageDialogKind::Warning).show(|_| {});
            }
            _ => {}
        }
    }
}
