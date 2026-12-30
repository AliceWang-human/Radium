//! macOS lifecycle integration for the optional network build.
use super::*;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    sync::{OnceLock, mpsc},
};

const APP_ID: &str = "io.github.beargrandfather.boreallab.rust.network";
static QUIT_APP: OnceLock<AppHandle> = OnceLock::new();
static POWER: OnceLock<mpsc::Sender<bool>> = OnceLock::new();
unsafe extern "C" {
    fn network_quit_handler(begin: extern "C" fn() -> u8) -> bool;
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
    confirm_marker(&path, &marker, || unsafe { network_notice() })
}

fn confirm_marker(
    path: &std::path::Path,
    marker: &str,
    ask: impl FnOnce() -> bool,
) -> Result<bool, String> {
    const FAILED: &str = "无法保存本地确认";
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => {
            let meta = file.metadata().map_err(|_| FAILED)?;
            if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.nlink() != 1 {
                return Err(FAILED.into());
            }
            let mut buf = vec![];
            file.take(128).read_to_end(&mut buf).map_err(|_| FAILED)?;
            if buf == marker.as_bytes() {
                return Ok(true);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(FAILED.into()),
    }
    if !ask() {
        return Ok(false);
    }
    let mut temp =
        tempfile::NamedTempFile::new_in(path.parent().ok_or(FAILED)?).map_err(|_| FAILED)?;
    temp.write_all(marker.as_bytes())
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|_| FAILED)?;
    temp.persist(path).map_err(|_| FAILED)?;
    Ok(true)
}

// Only a current, published session may announce a new connection.
pub fn lost(app: AppHandle) {
    thread::spawn(move || {
        for delay in [700, 1600, 4000] {
            thread::sleep(Duration::from_millis(delay));
            let Some(d) = app.try_state::<Desktop>() else {
                return;
            };
            if d.test || d.shutdown.closing() || d.client().is_ok_and(|c| !c.closed()) {
                return;
            }
            if d.connect(&app).is_ok() {
                let _ = d.notify_connected(&app);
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

extern "C" fn system_quit() -> u8 {
    QUIT_APP
        .get()
        .map_or(ReplyToQuit::Now, |app| request_quit(app, true)) as u8
}

// The menu, Tauri and AppKit can all ask to quit in the same run loop.
// Never hold this lock across an RPC or a main-thread dispatch.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    #[default]
    Open,
    Exclusive, // intentional handoff or application replacement
    Disconnecting {
        appkit: bool,
    },
    Ready,
}

#[derive(Default)]
pub(super) struct Shutdown(Mutex<Phase>);

#[derive(Debug, PartialEq)]
#[repr(u8)]
enum ReplyToQuit {
    Cancel = 0,
    Now = 1,
    Later = 2,
}

impl Shutdown {
    pub fn closing(&self) -> bool {
        *self.0.lock().unwrap() != Phase::Open
    }
    pub fn reserve(&self) -> bool {
        let mut phase = self.0.lock().unwrap();
        if *phase != Phase::Open {
            return false;
        }
        *phase = Phase::Exclusive;
        true
    }
    fn begin(&self, system: bool) -> (ReplyToQuit, bool) {
        let mut phase = self.0.lock().unwrap();
        match &mut *phase {
            Phase::Open => {
                *phase = Phase::Disconnecting { appkit: system };
                (ReplyToQuit::Later, true)
            }
            Phase::Disconnecting { appkit } => {
                *appkit |= system;
                (ReplyToQuit::Later, false)
            }
            Phase::Ready => (ReplyToQuit::Now, false),
            Phase::Exclusive => (ReplyToQuit::Cancel, false),
        }
    }
    pub fn finish(&self, ok: bool) -> bool {
        let mut phase = self.0.lock().unwrap();
        let reply = matches!(*phase, Phase::Disconnecting { appkit: true });
        *phase = if ok { Phase::Ready } else { Phase::Open };
        reply
    }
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
            if d.shutdown.closing() {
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
    if d.test || !d.shutdown.reserve() {
        return Err("无法交接".into());
    }
    let step = || -> Result<(), String> {
        let mut owner = d.session.acquire()?;
        owner
            .live
            .as_mut()
            .ok_or("实验核心未连接")?
            .handoff_if(current)?;
        drop(owner.live.take());
        Ok(())
    };
    if let Err(err) = step() {
        d.shutdown.finish(false);
        return Err(err);
    }
    d.vault.clear();
    d.shutdown.finish(true);
    app.exit(0);
    Ok(Value::Null)
}

pub fn exit_requested(app: &AppHandle, api: tauri::ExitRequestApi) {
    if request_quit(app, false) != ReplyToQuit::Now {
        api.prevent_exit();
    }
}

pub fn disconnect_and_quit(app: &AppHandle) {
    if request_quit(app, false) == ReplyToQuit::Now {
        app.exit(0);
    }
}

fn request_quit(app: &AppHandle, system: bool) -> ReplyToQuit {
    let Some(d) = app.try_state::<Desktop>() else {
        return ReplyToQuit::Now;
    };
    if d.test {
        return ReplyToQuit::Now;
    }
    let (reply, start) = d.shutdown.begin(system);
    if !start {
        return reply;
    }
    d.cancel_boot.store(true, Ordering::Release);
    let host = app.clone();
    thread::spawn(move || {
        let d = host.state::<Desktop>();
        let ok = d.stop_session(&host, false).is_ok();
        d.cancel_boot.store(false, Ordering::Release);
        if d.shutdown.finish(ok) {
            // This also covers a logout that arrived after a menu quit.
            unsafe { network_quit_reply(ok) };
        } else if ok {
            host.exit(0);
        } else {
            let _ = host.run_on_main_thread(|| unsafe { network_exit_failed() });
        }
        if !ok {
            native::show(&host);
        }
    });
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_marker_requires_renewed_consent_and_can_be_repaired() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("consent");
        fs::write(&file, b"").unwrap();
        assert!(!confirm_marker(&file, "approved", || false).unwrap());
        assert_eq!(fs::read(&file).unwrap(), b"");
        assert!(confirm_marker(&file, "approved", || true).unwrap());
        assert!(confirm_marker(&file, "approved", || panic!("duplicate prompt")).unwrap());
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&file, &alias).unwrap();
        assert!(confirm_marker(&alias, "bad", || true).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"approved");
    }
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
        let state = Shutdown::default();
        use ReplyToQuit::*;
        assert_eq!(state.begin(false), (Later, true));
        assert_eq!(state.begin(false), (Later, false));
        assert_eq!(state.begin(true), (Later, false));
        assert!(!state.reserve());
        assert!(state.finish(false));
        assert!(!state.closing());
        assert!(state.reserve());
        assert_eq!(state.begin(true), (Cancel, false));
        assert!(!state.finish(false));
        assert_eq!(state.begin(true), (Later, true));
        assert_eq!(state.begin(false), (Later, false));
        assert!(state.finish(true));
        assert_eq!(state.begin(true), (Now, false));
        assert_eq!(state.begin(false), (Now, false));
    }
}
