//! macOS lifecycle integration for the optional network build.
use super::*;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    sync::{OnceLock, mpsc},
};

const APP_ID: &str = "io.github.beargrandfather.boreallab.rust.network";
static QUIT_APP: OnceLock<AppHandle> = OnceLock::new();
static POWER: OnceLock<mpsc::Sender<bool>> = OnceLock::new();
unsafe extern "C" {
    fn network_quit_handler(begin: extern "C" fn() -> bool) -> bool;
    fn network_quit_reply(success: bool);
    fn radium_install_location_notice();
    fn network_notice() -> bool;
    fn network_exit_failed();
    fn network_observe_power(callback: extern "C" fn(bool));
}
extern "C" fn power(resume: bool) {
    if let Some(send) = POWER.get() {
        let _ = send.send(resume);
    }
}

fn installed_at_network_path(exe: Option<&std::path::Path>) -> bool {
    exe == Some(std::path::Path::new(
        "/Applications/Radium.app/Contents/MacOS/barium-rust-desktop",
    ))
}

pub fn consent(app: &AppHandle, root: &std::path::Path) -> Result<bool, String> {
    if app.config().identifier != APP_ID
        || app.config().product_name.as_deref() != Some("Radium")
        || root.file_name().is_none_or(|n| n != APP_ID)
        || root.canonicalize().as_deref().ok() != Some(root)
    {
        return Err("请将 Radium 安装至 /Applications/Radium.app 后再打开".into());
    }
    // Opening the app on its DMG or in a user folder is an ordinary
    // installation mistake. Exit before the core, notices or helper start.
    if !installed_at_network_path(std::env::current_exe().as_deref().ok()) {
        unsafe { radium_install_location_notice() };
        return Ok(false);
    }
    let notice = fs::read(
        app.path()
            .resource_dir()
            .map_err(|_| "缺少声明")?
            .join("network-notice.json"),
    )
    .map_err(|_| "缺少声明")?;
    let v: Value = serde_json::from_slice(&notice).map_err(|_| "声明损坏")?;
    let revision = v["revision"].as_u64().ok_or("声明版本无效")?;
    let marker = format!("network-notice-v{revision}");
    let path = root.join(&marker);
    if let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        let mut buf = String::new();
        if file.metadata().is_ok_and(|m| m.is_file())
            && file.take(128).read_to_string(&mut buf).is_ok()
            && buf == marker
        {
            return Ok(true);
        }
    }
    // Called on the main thread before creating any network client.
    if !unsafe { network_notice() } {
        return Ok(false);
    }
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(marker.as_bytes()))
        .map_err(|_| "无法保存本地确认")?;
    Ok(true)
}

pub fn notify_connected(app: &AppHandle) {
    let desktop = app.state::<Desktop>();
    let background = desktop
        .session
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(Session::background);
    let _=app.emit_to("main","lab-core",json!({"method":"event/coreReconnected","params":{"mode":if background {"background"}else{"stdio"}}}));
}

// Restart transport only. Never replay a failed mutation, grant, Start or
// last-known takeover. Stale proxy recovery belongs to the signed Go driver.
pub fn lost(app: AppHandle) {
    thread::spawn(move || {
        for delay in [700, 1600, 4000] {
            thread::sleep(Duration::from_millis(delay));
            let Some(d) = app.try_state::<Desktop>() else {
                return;
            };
            if d.test || d.closing.load(Ordering::Acquire) || d.client().is_ok_and(|c| !c.closed())
            {
                return;
            }
            if d.connect(&app).is_ok() {
                notify_connected(&app);
                native::show(&app);
                return;
            }
        }
        native::show(&app);
    });
}

pub fn install_quit_handler(app: &AppHandle) -> Result<(), String> {
    QUIT_APP
        .set(app.clone())
        .map_err(|_| "duplicate application")?;
    if unsafe { network_quit_handler(system_quit) } {
        Ok(())
    } else {
        Err("mac_quit_handler_unavailable".into())
    }
}

extern "C" fn system_quit() -> bool {
    QUIT_APP
        .get()
        .is_some_and(|app| begin_shutdown(app, ExitSource::AppKit))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExitSource {
    AppKit,
    Tauri,
}

pub fn observe(app: AppHandle) {
    let (tx, rx) = mpsc::channel();
    if POWER.set(tx).is_err() {
        return;
    }
    unsafe {
        network_observe_power(power);
    }
    thread::spawn(move || {
        for resume in rx {
            // Desktop idle tracking is independent of the daemon connection.
            tray::idle::power(&app, resume);
            let Some(d) = app.try_state::<Desktop>() else {
                break;
            };
            if d.closing.load(Ordering::Acquire) {
                continue;
            }
            if let Ok(c) = d.client() {
                let event = if resume { "resume" } else { "suspend" };
                let _ = c.request(
                    "core/powerEvent",
                    json!({"event":event,"source":"rust-desktop"}),
                );
            }
        }
    });
}

pub fn handoff(app: &AppHandle) -> Reply {
    handoff_if(app, || true)
}
pub fn handoff_if(app: &AppHandle, current: impl Fn() -> bool) -> Reply {
    let d = app.state::<Desktop>();
    if d.test || d.closing.swap(true, Ordering::AcqRel) {
        return Err("无法交接".into());
    }
    let mut slot = d.session.lock().unwrap();
    if let Err(err) = slot
        .as_mut()
        .ok_or_else(|| "实验核心未连接".to_string())
        .and_then(|s| s.handoff_if(current))
    {
        d.closing.store(false, Ordering::Release);
        return Err(err);
    }
    d.vault.clear();
    drop(slot.take());
    drop(slot);
    d.exit_ready.store(true, Ordering::Release);
    app.exit(0);
    Ok(Value::Null)
}

pub fn exit_requested(app: &AppHandle, api: tauri::ExitRequestApi) {
    let Some(d) = app.try_state::<Desktop>() else {
        return;
    };
    if d.test || d.exit_ready.load(Ordering::Acquire) {
        return;
    }
    api.prevent_exit();
    begin_shutdown(app, ExitSource::Tauri);
}

fn claim_exit(closing: &AtomicBool, ready: bool) -> bool {
    !ready
        && closing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
}

fn begin_shutdown(app: &AppHandle, source: ExitSource) -> bool {
    let Some(d) = app.try_state::<Desktop>() else {
        return false;
    };
    if !claim_exit(&d.closing, d.exit_ready.load(Ordering::Acquire)) {
        return false;
    }
    let host = app.clone();
    thread::spawn(move || {
        let d = host.state::<Desktop>();
        let close = || -> Result<(), String> {
            // If the background socket dropped, reconnect to the authenticated
            // owner before attempting to stop it. Never signal a PID from disk.
            if d.client().is_ok_and(|c| c.closed()) {
                d.connect(&host)?;
            }
            let mut slot = d.session.lock().unwrap();
            if let Some(s) = slot.as_mut() {
                s.shutdown()?;
            }
            drop(slot.take());
            Ok(())
        };
        let ok = close().is_ok();
        if ok {
            d.exit_ready.store(true, Ordering::Release);
        } else {
            d.closing.store(false, Ordering::Release);
        }
        if source == ExitSource::AppKit {
            // Dispatch directly to AppKit's modal terminate loop.
            unsafe {
                network_quit_reply(ok);
            }
        } else if ok {
            host.exit(0);
        } else {
            let _ = host.run_on_main_thread(|| unsafe { network_exit_failed() });
        }
        if !ok {
            native::show(&host);
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_system_installation_may_continue_to_the_network_notice() {
        use std::path::Path;
        let app = "/Applications/Radium.app/Contents/MacOS/barium-rust-desktop";
        assert!(installed_at_network_path(Some(Path::new(app))));
        for prefix in ["/Users/test", "/Volumes/Radium", "/tmp"] {
            assert!(!installed_at_network_path(Some(Path::new(&format!(
                "{prefix}{app}"
            )))));
        }
        assert!(!installed_at_network_path(None));
    }
    #[test]
    fn both_quit_sources_share_one_exit_and_failed_cleanup_can_retry() {
        let closing = AtomicBool::new(false);
        assert!(claim_exit(&closing, false));
        assert!(!claim_exit(&closing, false));
        closing.store(false, Ordering::Release);
        assert!(claim_exit(&closing, false));
        assert!(!claim_exit(&closing, true));
        closing.store(false, Ordering::Release);
        assert!(!claim_exit(&closing, true));
    }
}
