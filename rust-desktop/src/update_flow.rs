//! Native orchestration. The WebView never supplies a download, path, PID or version.
use super::{updater::Updater, *};

const BUSY: &str = "mac_update_busy";

fn result(mut state: Value) -> Value {
    if let Some(status) = install::result() {
        state["macResult"] = json!(status);
    }
    state
}

pub fn setup(app: &AppHandle, d: &Desktop) -> Result<(), String> {
    let host = app.clone();
    let version = app.config().version.as_deref().ok_or("缺少版本信息")?;
    let updates = Updater::new(version, &d.home, move |s| {
        let _ = host.emit_to("main", "lab-update", result(s));
    });
    app.manage(updates.clone());
    let host = app.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(30));
        loop {
            let Some(d) = host.try_state::<Desktop>() else {
                return;
            };
            if d.available().is_ok() && !trial() {
                updates.automatic();
            }
            thread::sleep(Duration::from_secs(15 * 60));
        }
    });
    Ok(())
}

pub fn trial() -> bool {
    install::relaunching() && install::result().is_none()
}

fn verify_trial_idle(d: &Desktop) -> Result<(), String> {
    d.session
        .acquire()?
        .live
        .as_ref()
        .ok_or(BUSY)?
        .update_idle()
        .map_err(|_| BUSY.into())
}

#[tauri::command]
pub async fn update_ready(window: WebviewWindow, app: AppHandle, app_version: String) -> Reply {
    trusted(&window)?;
    worker(move || {
        let d = app.state::<Desktop>();
        d.available()?;
        if d.test {
            return Err(BUSY.into());
        }
        if app.config().version.as_deref() != Some(&app_version) {
            return Err("mac_update_version_mismatch".into());
        }
        if trial() {
            verify_trial_idle(&d)?;
            install::ready()?;
        }
        Ok(Value::Null)
    })
    .await
}

#[tauri::command]
pub async fn update(window: WebviewWindow, app: AppHandle, action: String) -> Reply {
    trusted(&window)?;
    worker(move || {
        let d = app.state::<Desktop>();
        d.available()?;
        if d.test || (action != "get" && trial()) {
            return Err(BUSY.into());
        }
        let u = app.try_state::<Updater>().ok_or(BUSY)?;
        if action != "install" {
            return u.action(&action).map(result);
        }
        if !window.is_visible().unwrap_or(false) {
            return Err(BUSY.into());
        }
        let Ok(package) = u.begin_install() else {
            return Ok(result(u.state()));
        };
        let prepare = || -> Result<install::Staged, String> {
            // Cancellation and an invalid/unwritable package leave a live proxy alone.
            if !native::confirm_install(&window, &package.version)? {
                return Err("mac_update_cancelled".into());
            }
            trusted(&window)?;
            if !window.is_visible().unwrap_or(false) || d.closing.swap(true, Ordering::AcqRel) {
                return Err(BUSY.into());
            }
            let staged = install::stage(
                &package.image,
                &package.version,
                &package.digest,
                package.size,
            );
            if staged.is_err() {
                d.closing.store(false, Ordering::Release);
            }
            staged
        };
        let staged = match prepare() {
            Ok(staged) => staged,
            Err(e) => return Ok(result(u.install_failed(&e))),
        };
        let switch = || -> Result<(), String> {
            {
                let mut owner = d.session.acquire()?;
                owner.live.as_mut().ok_or(BUSY)?.shutdown_for_update()?;
                d.vault.clear();
                drop(owner.live.take());
            }
            staged.launch()
        };
        if let Err(e) = switch() {
            d.closing.store(false, Ordering::Release);
            if d.client().is_err() || d.client().is_ok_and(|c| c.closed()) {
                if d.connect(&app).is_ok() {
                    let _ = d.notify_connected(&app);
                } else {
                    lifecycle::lost(app.clone());
                }
            }
            return Ok(result(u.install_failed(&e)));
        }
        u.shutdown();
        d.exit_ready.store(true, Ordering::Release);
        app.exit(0);
        Ok(result(u.state()))
    })
    .await
}
