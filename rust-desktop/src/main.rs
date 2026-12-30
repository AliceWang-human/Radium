#![cfg(target_os = "macos")]
mod backup;
mod core;
#[cfg(feature = "updater")]
mod install;
#[cfg(feature = "network")]
mod lifecycle;
mod native;
mod session_owner;
mod share;
mod storage;
mod tray;
#[cfg(feature = "updater")]
mod update_flow;
#[cfg(feature = "updater")]
mod updater;

use crate::core::{Client, Reply, Session};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{
    AppHandle, Emitter, Manager, RunEvent, State, WebviewWindow, WebviewWindowBuilder, WindowEvent,
    webview::NewWindowResponse,
};

struct Desktop {
    idle_checks: Arc<core::IdleChecks>,
    session: session_owner::Owner,
    startup_error: Mutex<Option<String>>,
    cancel_boot: Arc<AtomicBool>,
    home: PathBuf,
    test: bool,
    steps: AtomicUsize,
    done: AtomicBool,
    smoke_result: Arc<OnceLock<Result<u32, i32>>>,
    #[cfg(feature = "network")]
    shutdown: lifecycle::Shutdown,
    vault: Arc<backup::Vault>,
}
impl Desktop {
    fn available(&self) -> Result<(), String> {
        #[cfg(feature = "network")]
        if self.shutdown.closing() {
            return Err("正在退出或更新，请稍后重试".into());
        }
        Ok(())
    }
    fn client(&self) -> Result<Client, String> {
        self.session.view().map(|s| s.client).ok_or_else(|| {
            self.startup_error
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "实验核心未连接".into())
        })
    }
    fn notify_connected(&self, app: &AppHandle) -> Reply {
        let view = self
            .session
            .view()
            .filter(|s| !s.client.closed())
            .ok_or("core_session_closed")?;
        let info = view.info();
        let _ = app.emit_to(
            "main",
            "lab-core",
            json!({"method":"event/coreReconnected",
            "sessionGeneration":view.generation,"params":info}),
        );
        Ok(info)
    }
    #[cfg(feature = "network")]
    fn stop_session(&self, app: &AppHandle, updating: bool) -> Result<(), String> {
        let mut owner = self.session.acquire()?;
        if owner.live.as_ref().is_none_or(|s| s.client.closed()) {
            if !owner.connected_once {
                if updating {
                    return Err("mac_update_busy".into());
                }
                let resources = app.path().resource_dir().map_err(|_| "找不到资源")?;
                if !Session::background_responds(&self.home, &resources) {
                    return Ok(());
                }
            }
            drop(owner);
            self.connect_inner(app, true)?;
            owner = self.session.acquire()?;
        }
        let session = owner.live.as_mut().ok_or("core_session_closed")?;
        #[cfg(feature = "updater")]
        if updating {
            session.shutdown_for_update()?;
        } else {
            session.shutdown()?;
        }
        #[cfg(not(feature = "updater"))]
        session.shutdown()?;
        self.vault.clear();
        drop(owner.live.take());
        Ok(())
    }
    fn connect(&self, app: &AppHandle) -> Result<(), String> {
        self.connect_inner(app, false)
    }
    fn connect_inner(&self, app: &AppHandle, exiting: bool) -> Result<(), String> {
        let mut lease = self.session.acquire()?;
        if !exiting {
            self.available()?;
        }
        if lease.live.as_ref().is_some_and(|s| !s.client.closed()) {
            return Ok(());
        }
        self.vault.clear();
        let generation = lease.replace();
        let host = app.clone();
        #[cfg(feature = "network")]
        let ready = Arc::new(AtomicBool::new(false));
        #[cfg(feature = "network")]
        let established = ready.clone();
        // Serialize borrowed payloads directly. Activity snapshots can contain thousands of rows.
        #[derive(Clone, serde::Serialize)]
        struct CoreEvent<'a> {
            method: &'a str,
            params: &'a Value,
            #[serde(rename = "sessionGeneration")]
            generation: u64,
        }
        let emit = Arc::new(move |method: &str, params: Value| {
            if !host
                .try_state::<Desktop>()
                .is_some_and(|d| d.session.is_current(generation))
            {
                return;
            }

            let _ = host.emit_to(
                "main",
                "lab-core",
                CoreEvent {
                    method,
                    params: &params,
                    generation,
                },
            );
            #[cfg(feature = "network")]
            if method == "event/coreDisconnected" && established.load(Ordering::Acquire) {
                lifecycle::lost(host.clone());
            }
        });
        let resources = app.path().resource_dir().map_err(|_| "找不到实验核心")?;
        match Session::start_scoped(
            &resources,
            &self.home,
            self.test,
            emit,
            self.idle_checks.clone(),
            (!exiting).then(|| self.cancel_boot.clone()),
        ) {
            Ok(session) => {
                lease.live = Some(session);
                #[cfg(feature = "network")]
                ready.store(true, Ordering::Release);
                if lease.live.as_ref().is_some_and(|s| s.client.closed()) {
                    return Err("core_session_closed".into());
                }
                *self.startup_error.lock().unwrap() = None;
            }
            Err(err) => {
                *self.startup_error.lock().unwrap() = Some(err.clone());
                return Err(err);
            }
        }
        Ok(())
    }
}

fn quit(app: &AppHandle) {
    #[cfg(feature = "network")]
    lifecycle::disconnect_and_quit(app);
    #[cfg(not(feature = "network"))]
    app.exit(0);
}

fn invalidate(app: &AppHandle) {
    if let Some(d) = app.try_state::<Desktop>() {
        d.vault.clear()
    }
}

fn trusted(window: &WebviewWindow) -> Result<(), String> {
    if window.label() == "main" && window.url().is_ok_and(|url| local(&url)) {
        Ok(())
    } else {
        Err("禁止从外部页面调用".into())
    }
}
fn local(url: &tauri::Url) -> bool {
    url.scheme() == "tauri"
        && url.host_str() == Some("localhost")
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && matches!(url.path(), "" | "/" | "/index.html")
        && url.query().is_none()
        && url.fragment().is_none()
}

async fn worker(run: impl FnOnce() -> Reply + Send + 'static) -> Reply {
    tauri::async_runtime::spawn_blocking(run)
        .await
        .map_err(|_| "桌面操作失败")?
}

#[tauri::command]
fn environment(window: WebviewWindow, d: State<'_, Desktop>) -> Reply {
    trusted(&window)?;
    #[cfg(feature = "updater")]
    let trial = update_flow::trial();
    #[cfg(not(feature = "updater"))]
    let trial = false;
    Ok(json!({"test":d.test,"network":cfg!(feature="network"),
            "updates":cfg!(feature="updater") && !d.test,
            "sessionGeneration": d.session.view().map(|s|s.generation), "trial":trial,
            "dataDir":core::data_path(&d.home),"appVersion":window.config().version}))
}

#[tauri::command]
async fn retry_core(window: WebviewWindow, app: AppHandle) -> Reply {
    trusted(&window)?;
    worker(move || {
        let d = app.state::<Desktop>();
        d.available()?;
        d.connect(&app)?;
        d.notify_connected(&app)
    })
    .await
}

#[tauri::command]
async fn desktop_rpc(
    window: WebviewWindow,
    d: State<'_, Desktop>,
    method: String,
    params: Value,
) -> core::DetailedReply {
    trusted(&window)?;
    d.available()?;
    #[cfg(feature = "updater")]
    let trial = update_flow::trial();
    #[cfg(not(feature = "updater"))]
    let trial = false;
    if trial && !core::during_trial(&method) {
        return Err("正在验证更新，请稍后重试".into());
    }
    if matches!(method.as_str(), "privilege/install" | "privilege/uninstall")
        && (!params.as_object().is_some_and(|m| m.is_empty())
            || !window.is_visible().unwrap_or(false))
    {
        return Err("请在可见的设置窗口操作".into());
    }
    if method == "egress/inspect"
        && params["idleOnce"] == true
        && (!window.is_visible().unwrap_or(false) || window.is_minimized().unwrap_or(true))
    {
        return Err("mac_probe_cancelled".into());
    }
    let params = if d.test && method == "settings/update" {
        // Test only the theme branch. Reconstruct the payload instead of
        // passing through any network or launch preferences.
        let theme = params["settings"]["themeMode"].as_str().ok_or("缺少主题")?;
        if params["fields"] != json!(["themeMode"]) || !matches!(theme, "LIGHT" | "DARK" | "SYSTEM")
        {
            return Err("仅允许切换测试主题".into());
        }
        json!({"fields":["themeMode"],"settings":{"themeMode":theme},"reloadIfRunning":false})
    } else if core::allowed(&method, d.test) && params.is_object() {
        params
    } else {
        return Err("当前模式不允许此操作".into());
    };
    let client = d.client()?;
    tauri::async_runtime::spawn_blocking(move || client.desktop_request(&method, params))
        .await
        .map_err(|_| "桌面操作失败")?
}

#[tauri::command]
async fn native_action(
    window: WebviewWindow,
    d: State<'_, Desktop>,
    action: String,
    value: Value,
) -> Reply {
    trusted(&window)?;
    d.available()?;
    #[cfg(feature = "updater")]
    if update_flow::trial() && matches!(action.as_str(), "handoff" | "dashboard") {
        return Err("正在验证更新，请稍后重试".into());
    }
    #[cfg(feature = "network")]
    if action == "handoff" && value.is_null() && !d.test {
        return worker(move || lifecycle::handoff(window.app_handle())).await;
    }
    #[cfg(feature = "network")]
    if action == "dashboard" {
        if d.test || !value.is_null() || !window.is_visible().unwrap_or(false) {
            return Err("dashboard_unavailable".into());
        }
        let client = d.client()?;
        return worker(move || {
            let ticket = client.request("dashboard/open", json!({}))?;
            native::open_dashboard(&window, ticket)
        })
        .await;
    }
    #[cfg(feature = "network")]
    if let Some(op) = action.strip_prefix("mcp-") {
        if d.test || !value.is_null() || (op != "status" && !window.is_visible().unwrap_or(false)) {
            return Err("mac_mcp_unavailable".into());
        }
        #[cfg(feature = "updater")]
        if update_flow::trial() && op != "status" {
            return Err("mac_mcp_unavailable".into());
        }
        let client = d.client()?;
        let op = op.to_owned();
        return worker(move || client.mcp(&op, |text| native::copy_mcp(&window, text))).await;
    }
    let home = d.home.clone();
    let test = d.test;
    worker(move || native::perform(&window, &action, &value, home, test)).await
}

#[tauri::command]
async fn backup(
    window: WebviewWindow,
    d: State<'_, Desktop>,
    action: String,
    id: Option<String>,
    password: Option<String>,
    receipt: Option<backup::Receipt>,
) -> Reply {
    trusted(&window)?;
    d.available()?;
    #[cfg(feature = "updater")]
    if update_flow::trial() {
        return Err("正在验证更新，请稍后重试".into());
    }
    if d.test {
        return Err("自测期间禁用文件对话框".into());
    }
    let vault = d.vault.clone();
    let client = d.client()?;
    worker(move || {
        Ok(vault.handle(
            &window,
            &client,
            &action,
            backup::Input {
                id: id.unwrap_or_default(),
                password: password.unwrap_or_default(),
                receipt,
            },
        ))
    })
    .await
}

const PAGES: [&str; 9] = [
    "profiles",
    "proxies",
    "routing",
    "logs",
    "traffic_stats",
    "developer_tools",
    "cloud_sync",
    "settings",
    "dashboard",
];

#[tauri::command]
fn test_step(window: WebviewWindow, d: State<'_, Desktop>, page: String) -> Result<(), String> {
    trusted(&window)?;
    if !d.test || !window.is_visible().unwrap_or(false) {
        return Err("未在测试模式".into());
    }
    let index = d.steps.load(Ordering::Acquire);
    if PAGES.get(index) != Some(&page.as_str()) {
        return Err("页面顺序异常".into());
    }
    d.steps.fetch_add(1, Ordering::AcqRel);
    eprintln!("Rendered {}", PAGES[index]);
    Ok(())
}

fn reopen_test(app: &AppHandle) -> Result<u32, String> {
    let win = app.get_webview_window("main").ok_or("窗口不可用")?;
    let d = app.state::<Desktop>();
    let pid = d.session.view().ok_or("未连接")?.pid;
    let check = || d.client()?.request("state/get", json!({}));
    let initial = check()?;
    if app.tray_by_id("desktop").is_none()
        || initial["profiles"].as_array().is_none_or(|p| p.len() != 3)
    {
        return Err("未就绪".into());
    }
    for _ in 0..3 {
        win.close().map_err(|_| "窗口未关闭")?;
        let until = Instant::now() + Duration::from_secs(2);
        while win.is_visible().unwrap_or(true) && Instant::now() < until {
            thread::sleep(Duration::from_millis(25));
        }
        if win.is_visible().unwrap_or(true) {
            return Err("窗口未隐藏".into());
        }
        native::show(app);
        let until = Instant::now() + Duration::from_secs(2);
        while !win.is_visible().unwrap_or(false) && Instant::now() < until {
            thread::sleep(Duration::from_millis(25));
        }
        let current = check()?;
        if !win.is_visible().unwrap_or(false)
            || current["serverInstanceId"] != initial["serverInstanceId"]
            || current["status"]["state"] != "STOPPED"
        {
            return Err("窗口未复用".into());
        }
    }
    Ok(pid)
}

#[tauri::command]
fn finish_test(
    window: WebviewWindow,
    app: AppHandle,
    d: State<'_, Desktop>,
    success: bool,
    stage: Option<String>,
) -> Result<(), String> {
    trusted(&window)?;
    if !d.test || d.done.swap(true, Ordering::AcqRel) {
        return Err("未在测试模式".into());
    }
    let complete = success && d.steps.load(Ordering::Acquire) == PAGES.len();
    let result = d.smoke_result.clone();
    thread::spawn(move || {
        let outcome = if complete {
            reopen_test(&app).map_err(|message| {
                eprintln!("Desktop smoke failed during reopen: {message}");
                1
            })
        } else {
            let stage = smoke_stage(stage.as_deref());
            eprintln!("Desktop smoke failed at {stage}");
            Err(1)
        };
        if result.set(outcome).is_ok() {
            app.exit(outcome.err().unwrap_or(0));
        }
    });
    Ok(())
}

fn smoke_stage(stage: Option<&str>) -> &'static str {
    const STAGES: [&str; 12] = [
        "bridge",
        "renderer",
        "menu",
        "mount",
        "bootstrap",
        "offline",
        "seed",
        "snapshot",
        "icon",
        "sync",
        "theme",
        "rpc",
    ];
    STAGES
        .into_iter()
        .chain(PAGES)
        .find(|s| Some(*s) == stage)
        .unwrap_or("unknown")
}

// A cold WebView in a VM can take most of the old 45-second budget to start.
// Bound both inactivity and total runtime, including the final reopen checks.
fn smoke_expired(elapsed: Duration, idle: Duration, pages: usize) -> bool {
    elapsed >= Duration::from_secs(180)
        || idle >= Duration::from_secs(if pages == 0 { 90 } else { 45 })
}

fn smoke_exit_code(code: i32, outcome: Option<&Result<u32, i32>>) -> i32 {
    // macOS can return zero from the event loop even after a failed test.
    match outcome {
        Some(Ok(_)) => code,
        Some(Err(reason)) => *reason,
        None => 1,
    }
}

fn build_window(app: &AppHandle, hidden: bool, test: bool) -> tauri::Result<()> {
    WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
        .incognito(test)
        .visible(!hidden)
        .on_navigation(local)
        .on_page_load(|win, _| invalidate(win.app_handle()))
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .build()
        .map(|_| ())
}

// Keychain interaction and the initial snapshot must never block AppKit.
// Keep the tray available during startup and respect the saved hidden state.
fn launch_desktop(app: AppHandle) {
    let d = app.state::<Desktop>();
    if d.connect(&app).err().as_deref() == Some("该实验目录已在使用") {
        #[cfg(feature = "network")]
        d.shutdown.finish(true);
        app.exit(0);
        return;
    }
    let Ok(mut owner) = d.session.acquire() else {
        return;
    };
    let (hidden, autoconnect) = owner
        .live
        .as_mut()
        .map(|s| (s.hidden, s.connect_on_start.take()))
        .unwrap_or_default();
    drop(owner);
    #[cfg(feature = "updater")]
    let (hidden, autoconnect) = if install::relaunching() {
        (false, None)
    } else {
        (hidden, autoconnect)
    };
    let host = app.clone();
    let _ = app.run_on_main_thread(move || {
        let desktop = host.state::<Desktop>();
        if desktop.available().is_err() {
            return;
        }
        if build_window(&host, hidden, false).is_err() {
            quit(&host);
            return;
        }
        #[cfg(feature = "network")]
        tray::idle::visibility(&host, hidden);
        #[cfg(feature = "updater")]
        if install::relaunching() {
            native::show(&host);
        }
        if let Some(params) = autoconnect
            && let Ok(client) = desktop.client()
        {
            let handle = host.clone();
            thread::spawn(move || {
                if client.request("core/start", params).is_err() {
                    native::show(&handle);
                }
            });
        }
    });
}

fn main() {
    let test = std::env::args().nth(1).as_deref() == Some("--smoke-test");
    #[cfg(feature = "updater")]
    if !test {
        if let Err(code) = install::startup() {
            eprintln!("{code}");
            std::process::exit(1);
        }
        #[cfg(feature = "qa-updater")]
        if install::relaunching() && option_env!("BARIUM_QA_FAIL_BOOT") == Some("1") {
            std::process::exit(78);
        }
    }
    let temp = test.then(|| {
        tempfile::Builder::new()
            .prefix("barium-rust-desktop-")
            .tempdir()
            .expect("Cannot create isolated test home")
    });
    let test_home = temp.as_ref().map(|dir| {
        let root = dir.path().canonicalize().expect("test home");
        if cfg!(feature = "network") {
            root.join("io.github.beargrandfather.boreallab.rust.network")
        } else {
            root
        }
    });
    let smoke_result = Arc::new(OnceLock::new());
    let outcome = smoke_result.clone();
    let app = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            desktop_rpc,
            environment,
            retry_core,
            native_action,
            backup,
            #[cfg(feature = "updater")]
            update_flow::update,
            #[cfg(feature = "updater")]
            update_flow::update_ready,
            tray::menu_state,
            tray::menu_ready,
            #[cfg(feature = "network")]
            tray::idle::idle_ready,
            test_step,
            finish_test
        ])
        .setup(move |app| {
            let root = test_home.unwrap_or(app.path().app_data_dir()?);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&root)?;
            if root.is_symlink() {
                return Err("Invalid Lab home".into());
            }
            #[cfg(feature = "network")]
            if !test && !lifecycle::consent(app.handle(), &root)? {
                app.handle().exit(0);
                return Ok(());
            }
            #[cfg(feature = "network")]
            if !test {
                lifecycle::install_quit_handler(app.handle())?;
            }
            // Refresh the Dock before the first snapshot, including on
            // startup failure. A reattached running core can then light it.
            #[cfg(feature = "network")]
            native::dock_connected(false);
            let home = core::private_dir(&root, "Private")?;
            app.manage(Desktop {
                idle_checks: Arc::default(),
                session: session_owner::Owner::default(),
                startup_error: Mutex::new(None),
                cancel_boot: Arc::default(),
                home,
                test,
                steps: AtomicUsize::new(0),
                done: AtomicBool::new(false),
                smoke_result,
                #[cfg(feature = "network")]
                shutdown: lifecycle::Shutdown::default(),
                vault: Arc::default(),
            });
            let d = app.state::<Desktop>();
            #[cfg(feature = "updater")]
            if !test {
                update_flow::setup(app.handle(), &d)?;
            }
            #[cfg(feature = "network")]
            if !test {
                native::refresh_installed_icon();
                lifecycle::observe(app.handle().clone());
            }
            tray::install(app)?;
            if test {
                d.connect(app.handle())?;
                build_window(app.handle(), false, true)?;
            } else {
                let handle = app.handle().clone();
                thread::spawn(move || launch_desktop(handle));
            }
            if test {
                let handle = app.handle().clone();
                thread::spawn(move || {
                    let d = handle.state::<Desktop>();
                    let start = Instant::now();
                    let (mut last, mut pages) = (start, 0);
                    loop {
                        thread::sleep(Duration::from_secs(1));
                        if d.smoke_result.get().is_some() {
                            break;
                        }
                        let current = d.steps.load(Ordering::Acquire);
                        if current != pages {
                            (last, pages) = (Instant::now(), current);
                        }
                        if smoke_expired(start.elapsed(), last.elapsed(), pages) {
                            if d.smoke_result.set(Err(2)).is_ok() {
                                eprintln!("Desktop smoke timeout after {pages} pages");
                                handle.exit(2);
                            }
                            break;
                        }
                    }
                });
            }
            Ok(())
        })
        .on_window_event(|w, ev| match ev {
            WindowEvent::CloseRequested { api, .. } => {
                let Some(d) = w.try_state::<Desktop>() else {
                    return;
                };
                api.prevent_close();
                invalidate(w.app_handle());
                if d.test || d.session.view().is_some_and(|s| s.client.close_to_tray()) {
                    let _ = w.hide();
                    #[cfg(feature = "network")]
                    tray::idle::visibility(w.app_handle(), true);
                } else {
                    quit(w.app_handle());
                }
            }
            WindowEvent::Destroyed => invalidate(w.app_handle()),
            WindowEvent::Resized(_) => {
                let _ = w.emit("lab-window", w.is_maximized().unwrap_or(false));
                #[cfg(feature = "network")]
                let _ = w.emit("lab-fullscreen", w.is_fullscreen().unwrap_or(false));
            }
            _ => (),
        })
        .build(tauri::generate_context!())
        .expect("Cannot initialize Rust Desktop Lab");
    let code = app.run_return(|app, event| match event {
        // A process relaunched by the swap helper does not inherit the old
        // application's frontmost window. Activate once, including on rollback.
        #[cfg(feature = "updater")]
        RunEvent::Ready
            if app.try_state::<Desktop>().is_some_and(|d| !d.test) && install::relaunching() =>
        {
            native::show(app)
        }
        RunEvent::Reopen { .. } if app.try_state::<Desktop>().is_some() => native::show(app),
        #[cfg(feature = "network")]
        RunEvent::ExitRequested { api, code, .. } => {
            if code.is_none() && tray::idle::suppress_destroy_exit(app) {
                api.prevent_exit();
            } else {
                lifecycle::exit_requested(app, api)
            }
        }
        RunEvent::Exit => {
            #[cfg(feature = "network")]
            {
                native::clear_private_pasteboard();
                native::restore_dock_icon();
            }
            #[cfg(feature = "updater")]
            if let Some(u) = app.try_state::<updater::Updater>() {
                u.shutdown();
            }
            if let Some(d) = app.try_state::<Desktop>() {
                d.vault.clear();
                drop(d.session.retire());
            }
        }
        _ => (),
    });
    drop(temp);
    if test {
        let code = smoke_exit_code(code, outcome.get());
        if code == 0
            && let Some(Ok(pid)) = outcome.get()
        {
            println!(
                "{}",
                json!({"ready":true,"pages":PAGES.len(),"reopens":3,"pid":pid,"tray":true})
            );
        }
        std::process::exit(code);
    }
    std::process::exit(code)
}

#[cfg(test)]
mod navigation_tests {
    use super::*;
    #[test]
    fn smoke_logs_only_known_stages() {
        assert_eq!(smoke_stage(None), "unknown");
        assert_eq!(smoke_stage(Some("renderer")), "renderer");
        assert_eq!(smoke_stage(Some("profiles")), "profiles");
        assert_eq!(smoke_stage(Some("menu\nprivate")), "unknown");
    }

    #[test]
    fn smoke_has_bounded_progress_and_requires_positive_completion() {
        let s = Duration::from_secs;
        assert!(!smoke_expired(s(61), s(61), 0));
        assert!(!smoke_expired(s(62), s(1), 2));
        assert!(smoke_expired(s(90), s(90), 0));
        assert!(smoke_expired(s(92), s(45), 2));
        assert!(smoke_expired(s(180), s(1), 8));
        assert_eq!(smoke_exit_code(0, None), 1);
        assert_eq!(smoke_exit_code(0, Some(&Err(2))), 2);
        assert_eq!(smoke_exit_code(0, Some(&Err(1))), 1);
        assert_eq!(smoke_exit_code(1, Some(&Ok(42))), 1);
        assert_eq!(smoke_exit_code(0, Some(&Ok(42))), 0);
    }

    #[test]
    fn only_own_main_document() {
        for url in ["tauri://localhost/", "tauri://localhost/index.html"] {
            assert!(local(&tauri::Url::parse(url).unwrap()));
        }
        for url in [
            "https://localhost/",
            "tauri://elsewhere/",
            "tauri://user@localhost/",
            "tauri://:x@localhost/",
            "tauri://localhost/file",
            "tauri://localhost/#tray",
            "tauri://localhost:81/",
            "tauri://localhost/?custom=1",
        ] {
            assert!(!local(&tauri::Url::parse(url).unwrap()));
        }
    }
}
