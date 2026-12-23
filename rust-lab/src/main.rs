use barium_rust_lab::{Phase, Session, Snapshot};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{
    AppHandle, Manager, RunEvent, State, WebviewWindowBuilder, WindowEvent,
    webview::NewWindowResponse,
};

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Interactive,
    Smoke,
    Benchmark,
}

struct Lab {
    core: Mutex<Option<Session>>,
    mode: Mode,
    measured: AtomicBool,
}

#[tauri::command]
fn lab_snapshot(lab: State<'_, Lab>) -> Snapshot {
    lab.core
        .lock()
        .unwrap()
        .as_ref()
        .map_or_else(Snapshot::unavailable, Session::snapshot)
}

fn reopen(app: &AppHandle) -> tauri::Result<()> {
    if let Some(window) = app.get_webview_window("main") {
        window.unminimize()?;
        window.show()?;
        window.set_focus()?;
    }
    Ok(())
}

fn check_reopen(app: &AppHandle, initial: &Snapshot) -> tauri::Result<bool> {
    let Some(window) = app.get_webview_window("main") else {
        return Ok(false);
    };
    for _ in 0..3 {
        window.close()?;
        let deadline = Instant::now() + Duration::from_secs(1);
        while window.is_visible()? && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        if window.is_visible()? {
            return Ok(false);
        }
        reopen(app)?;
        thread::sleep(Duration::from_millis(100));
        let current = lab_snapshot(app.state());
        if !window.is_visible()?
            || current.phase != Phase::Ready
            || current.pid != initial.pid
            || current.instance_id != initial.instance_id
        {
            return Ok(false);
        }
    }
    Ok(true)
}

// Interactive windows never perform automated actions. Test binaries use the
// same WebKit document and notify the external timer after two animation frames.
#[tauri::command]
fn lab_visible(app: AppHandle, lab: State<'_, Lab>) {
    let mode = lab.mode;
    if mode == Mode::Interactive {
        return;
    }
    let view = lab_snapshot(lab.clone());
    if view.phase != Phase::Ready || lab.measured.swap(true, Ordering::AcqRel) {
        return;
    }
    println!(
        "{}",
        serde_json::json!({"ready":true, "pid":view.pid, "nodes":view.nodes})
    );
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(650));
        let passed = match mode {
            Mode::Smoke => {
                let reopened = check_reopen(&app, &view).unwrap_or(false);
                println!("{}", serde_json::json!({"reopened":reopened, "cycles":3}));
                reopened
            }
            _ => lab_snapshot(app.state()).phase == Phase::Ready,
        };
        app.exit(if passed { 0 } else { 1 });
    });
}

// Start WebKit as soon as the runtime exists, before AppKit's ready event.
// The core is already owned and registered before the first document can run.
fn prepare(app: &tauri::App, mode: Mode) -> tauri::Result<bool> {
    let core = match Session::start(&app.path().resource_dir()?, &app.path().app_cache_dir()?) {
        Ok(session) => Some(session),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            return Ok(false);
        }
        Err(_) => None,
    };
    app.manage(Lab {
        core: Mutex::new(core),
        mode,
        measured: AtomicBool::new(false),
    });
    WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
        .initialization_script(
            r#"
              if (window === window.top && !document.hidden) {
                window.__labInitial = window.__TAURI__.core.invoke('lab_snapshot').catch(() => null);
              }
            "#,
        )
        .on_navigation(|url| {
            url.scheme() == "tauri"
                && url.host_str() == Some("localhost")
                && matches!(url.path(), "" | "/" | "/index.html")
        })
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .build()?;
    if mode != Mode::Interactive {
        let handle = app.handle().clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(15));
            eprintln!("Lab window timeout");
            handle.exit(2);
        });
    }
    Ok(true)
}

fn main() {
    let mode = match std::env::args().nth(1).as_deref() {
        Some("--smoke-test") => Mode::Smoke,
        Some("--benchmark") => Mode::Benchmark,
        _ => Mode::Interactive,
    };
    let app = tauri::Builder::default()
        .enable_macos_default_menu(false)
        .setup(|app| {
            app.set_menu(tauri::menu::Menu::default(app.handle())?)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![lab_snapshot, lab_visible])
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("Cannot initialize Barium Rust Lab");
    if !prepare(&app, mode).expect("Cannot open Lab window") {
        return;
    }
    let code = app.run_return(|app, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => {
            let _ = reopen(app);
        }
        RunEvent::Exit => {
            if let Some(lab) = app.try_state::<Lab>()
                && let Some(core) = lab.core.lock().unwrap().as_mut()
            {
                core.shutdown();
            }
        }
        _ => (),
    });
    std::process::exit(code);
}
