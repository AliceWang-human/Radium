//! Native timer: hidden WKWebViews throttle JavaScript timers. The renderer
//! still has to approve each attempt, so an editor can never be discarded
//! merely because it missed a deadline.
use super::*;
use crate::{Reply, lifecycle};
use serde_json::{Value, json};
use std::{
    sync::{OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};

static APP: OnceLock<AppHandle> = OnceLock::new();
unsafe extern "C" {
    fn observe_idle(callback: extern "C" fn(i32));
}

#[derive(Default)]
struct Schedule {
    hidden: Option<Instant>,
    suspended: bool,
    menu_depth: usize,
    parked: bool,
    generation: u64,
    retry: Option<Instant>,
    attempt: bool,
    current: MenuState,
    click: Option<(Instant, MenuState, String)>,
    ignore_close: bool,
    failures: u32,
}

impl Schedule {
    fn menu_tracking(&mut self, open: bool) -> bool {
        if open {
            self.menu_depth += 1;
        } else {
            self.menu_depth = self.menu_depth.saturating_sub(1);
        }
        self.invalidate();
        self.menu_depth == 0
    }
    fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.retry = None;
        self.failures = 0;
    }
    fn defer_retry(&mut self, now: Instant) {
        self.retry = Some(now + Duration::from_secs((3_u64 << self.failures.min(5)).min(60)));
        self.failures = (self.failures + 1).min(5);
    }
    fn hidden(&mut self, yes: bool, now: Instant) {
        if yes != self.hidden.is_some() {
            self.hidden = yes.then_some(now);
            self.invalidate();
        }
    }
    fn power(&mut self, resume: bool, now: Instant) {
        self.suspended = !resume;
        if resume && self.hidden.is_some() {
            self.hidden = Some(now)
        }
        self.invalidate();
    }
    fn deadline(&self) -> Option<Instant> {
        if self.parked
            || self.suspended
            || self.menu_depth != 0
            || self.attempt
            || !self.current.automatic
            || !self.current.enabled()
        {
            return None;
        }
        let delay = match self.current.delay {
            0 => 60,
            s => s.min(3600),
        };
        let due = self.hidden? + Duration::from_secs(delay);
        Some(self.retry.map_or(due, |t| t.max(due)))
    }
    fn accepts(&self, generation: u64, version: u64, core: bool, now: Instant) -> bool {
        let m = &self.current;
        self.generation == generation
            && m.version == version
            && core == (m.core_only && m.status == "RUNNING")
            && (!core || m.handoff)
            && self.deadline().is_some_and(|t| t <= now)
    }
    // Latency labels are presentation data. All identities, access checks,
    // selections and listener state are still compared for a parked click.
    fn align_labels(old: &mut MenuState, next: &MenuState) {
        old.version = next.version;
        for (a, b) in old
            .profiles
            .iter_mut()
            .zip(&next.profiles)
            .chain(old.active.iter_mut().zip(&next.active))
        {
            a.latency = b.latency;
        }
    }
    fn publish(&mut self, next: MenuState, now: Instant) -> Option<String> {
        let mut action = None;
        if next.enabled()
            && let Some((start, mut old, name)) = self.click.take()
            && now.saturating_duration_since(start) < Duration::from_secs(12)
        {
            Self::align_labels(&mut old, &next);
            if !name.starts_with("copy-") {
                old.listener_ready = next.listener_ready;
            }
            if old == next && !old.session_key.is_empty() {
                action = Some(name)
            } else if name.starts_with("copy-")
                && !next.listener_ready
                && old.session_key == next.session_key
            {
                self.click = Some((start, old, name));
            }
        }
        Self::align_labels(&mut self.current, &next);
        if self.current != next {
            self.current = next;
            self.invalidate();
        }
        action
    }
}
struct Control {
    state: Mutex<Schedule>,
    notify: mpsc::SyncSender<()>,
}
impl Control {
    fn change<T>(&self, f: impl FnOnce(&mut Schedule) -> T) -> T {
        let value = f(&mut self.state.lock().unwrap());
        let _ = self.notify.try_send(());
        value
    }
}
pub fn visibility(app: &AppHandle, hidden: bool) {
    if let Some(c) = app.try_state::<Control>() {
        c.change(|s| s.hidden(hidden, Instant::now()));
    }
}
pub fn power(app: &AppHandle, resume: bool) {
    if let Some(c) = app.try_state::<Control>() {
        c.change(|s| s.power(resume, Instant::now()));
    }
}
extern "C" fn native_event(event: i32) {
    let Some(app) = APP.get() else { return };
    match event {
        0 | 1 => visibility(app, event == 1),
        _ => {
            if app
                .state::<Control>()
                .change(|s| s.menu_tracking(event == 2))
            {
                let _ = app.emit_to("main", "lab-reprobe", ());
            }
        }
    }
}
pub fn install(app: &AppHandle) {
    let (tx, rx) = mpsc::sync_channel(1);
    app.manage(Control {
        state: Mutex::default(),
        notify: tx,
    });
    let _ = APP.set(app.clone());
    unsafe {
        observe_idle(native_event);
    }
    let host = app.clone();
    thread::spawn(move || {
        loop {
            let ctrl = host.state::<Control>();
            let due = ctrl.state.lock().unwrap().deadline();
            if let Some(at) = due {
                match rx.recv_timeout(at.saturating_duration_since(Instant::now())) {
                    Ok(()) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
                let generation = {
                    let mut s = ctrl.state.lock().unwrap();
                    if !s.deadline().is_some_and(|t| t <= Instant::now()) {
                        continue;
                    }
                    // Retry if the document is busy, throttled or editing.
                    s.defer_retry(Instant::now());
                    s.generation
                };
                let _ = host.emit_to("main", "lab-idle", generation);
            } else if rx.recv().is_err() {
                break;
            }
        }
    });
}

pub fn publish(app: &AppHandle, state: MenuState) -> Option<String> {
    app.state::<Control>()
        .change(|s| s.publish(state, Instant::now()))
}
pub fn suppress_destroy_exit(app: &AppHandle) -> bool {
    app.try_state::<Control>()
        .is_some_and(|c| std::mem::take(&mut c.state.lock().unwrap().ignore_close))
}

// Only a click on the actual last menu may wake a dormant window. Bind it
// to the listener, selected profile, modes, full menu and a short lifetime.
pub fn dispatch_parked(app: &AppHandle, item: &str) -> bool {
    let wake = app.state::<Control>().change(|s| {
        if !s.parked {
            return false;
        }
        if let Some((v, name)) = item.split_once('/')
            && v.parse::<u64>().ok() == Some(s.current.version)
            && s.current.enabled()
        {
            s.click = Some((Instant::now(), s.current.clone(), name.to_owned()));
        }
        true
    });
    if wake {
        restore(app, false);
    }
    wake
}
pub fn restore(app: &AppHandle, show: bool) {
    let Some(c) = app.try_state::<Control>() else {
        return;
    };
    let create = c.change(|s| {
        if show {
            s.click = None;
        }
        s.hidden = if show { None } else { Some(Instant::now()) };
        s.invalidate();
        std::mem::take(&mut s.parked)
    });
    if create
        && app.get_webview_window("main").is_none()
        && crate::build_window(app, !show, false).is_err()
    {
        c.change(|s| {
            s.parked = true;
            s.click = None;
        });
    }
}
fn away(w: &WebviewWindow) -> bool {
    w.is_minimized().unwrap_or(false) || !w.is_visible().unwrap_or(true)
}
fn package_idle(app: &AppHandle) -> bool {
    #[cfg(feature = "updater")]
    if crate::update_flow::trial()
        || app.try_state::<crate::updater::Updater>().is_some_and(|u| {
            !matches!(
                u.state()["phase"].as_str(),
                Some("IDLE" | "READY" | "FAILED" | "PAUSED")
            )
        })
    {
        return false;
    }
    let _ = app;
    true
}

#[tauri::command]
pub async fn idle_ready(window: WebviewWindow, generation: u64, version: u64, core: bool) -> Reply {
    trusted(&window)?;
    crate::worker(move || {
        let app = window.app_handle();
        let d = app.state::<Desktop>();
        if d.test || d.shutdown.closing() || !away(&window) || !package_idle(app) {
            return Ok(Value::Null);
        }
        let ctrl = app.state::<Control>();
        let accepted = ctrl.change(|s| {
            let retry = s.retry.take();
            if !s.accepts(generation, version, core, Instant::now()) {
                s.retry = retry;
                return false;
            }
            s.attempt = true;
            true
        });
        if !accepted {
            return Ok(Value::Null);
        }
        let current = || {
            let s = ctrl.state.lock().unwrap();
            s.generation == generation && s.hidden.is_some() && s.menu_depth == 0 && !s.suspended
        };
        let result = (|| {
            let client = d.client()?;
            let work = client.work_version();
            let snap = client.request("state/get", json!({}))?;
            let settings = &snap["settings"];
            let status = &snap["status"];
            if settings["autoLightweight"] != true
                || (settings["lightweightMode"] == "CORE" && status["state"] == "RUNNING") != core
                || !matches!(status["state"].as_str(), Some("RUNNING" | "STOPPED"))
                || status["coreCleanupPending"] == true
                || status["macStopDeferred"] == true
                || status["proxyRecoveryPending"] == true
                || status["systemProxyWaiting"] == true
                || !current()
                || !away(&window)
                || !package_idle(app)
            {
                return Err("busy".into());
            }
            if core {
                return lifecycle::handoff_if(app, current);
            }
            if snap["operationProtocol"] == 1
                && client.request("operation/list", json!({}))?["busy"] != false
            {
                return Err("busy".into());
            }
            client.request("logs/setStream", json!({"enabled":false}))?;
            if !current() || !away(&window) || d.shutdown.closing() {
                return Err("busy".into());
            }
            // Commit on the AppKit thread, serialized with show/minimize.
            let (tx, rx) = mpsc::channel();
            let w = window.clone();
            app.run_on_main_thread(move || {
                let c = w.state::<Control>();
                let valid = !client.closed()
                    && client.work_version() == work
                    && away(&w)
                    && package_idle(w.app_handle())
                    && c.change(|s| {
                        if s.generation != generation
                            || s.current.version != version
                            || s.hidden.is_none()
                            || s.parked
                            || s.suspended
                            || s.menu_depth != 0
                        {
                            return false;
                        }
                        s.parked = true;
                        s.ignore_close = true;
                        true
                    });
                let ok = valid && w.destroy().is_ok();
                if valid && !ok {
                    c.change(|s| {
                        s.parked = false;
                        s.ignore_close = false;
                    });
                }
                let _ = tx.send(ok);
            })
            .map_err(|_| "busy")?;
            if rx.recv().unwrap_or(false) {
                Ok(Value::Null)
            } else {
                Err("busy".into())
            }
        })();
        ctrl.change(|s| {
            s.attempt = false;
            if result.is_err() && s.generation == generation {
                s.defer_retry(Instant::now());
            }
        });
        result
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> Schedule {
        Schedule {
            current: MenuState {
                automatic: true,
                status: "RUNNING".into(),
                version: 4,
                delay: 8,
                session_key: "a".into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
    #[test]
    fn hidden_deduplicated_resume_restarts_and_show_cancels() {
        let mut s = example();
        let t = Instant::now();
        s.hidden(true, t);
        s.hidden(true, t + Duration::from_secs(4));
        assert_eq!(s.deadline(), Some(t + Duration::from_secs(8)));
        let before = s.generation;
        s.power(false, t);
        assert_eq!(s.deadline(), None);
        s.power(true, t + Duration::from_secs(12));
        assert_eq!(s.deadline(), Some(t + Duration::from_secs(20)));
        assert!(!s.accepts(before, 4, false, t + Duration::from_secs(30)));
        s.hidden(false, t);
        assert!(s.deadline().is_none());
    }
    #[test]
    fn core_requires_handoff_and_stopped_falls_back_to_tray() {
        let mut s = example();
        let t = Instant::now();
        s.hidden(true, t);
        let due = t + Duration::from_secs(10);
        s.current.core_only = true;
        assert!(!s.accepts(s.generation, 4, true, due));
        s.current.handoff = true;
        assert!(s.accepts(s.generation, 4, true, due));
        s.current.status = "STOPPED".into();
        assert!(s.accepts(s.generation, 4, false, due));
        assert!(!s.menu_tracking(true));
        assert!(!s.menu_tracking(true));
        assert!(!s.menu_tracking(false));
        assert!(s.deadline().is_none());
        assert!(s.menu_tracking(false));
        assert!(s.deadline().is_some());
        s.current.automatic = false;
        assert!(s.deadline().is_none());
    }
    #[test]
    fn idle_backoff_and_latency_only_updates() {
        let mut s = example();
        let t = Instant::now();
        s.current.profiles.push(Node {
            id: 7,
            name: "test".into(),
            latency: 10,
        });
        s.hidden(true, t);
        for seconds in [3, 6, 12, 24, 48, 60, 60] {
            s.defer_retry(t);
            assert_eq!(s.retry, Some(t + Duration::from_secs(seconds)));
        }
        s.click = Some((t, s.current.clone(), "profile/7".into()));
        let mut next = s.current.clone();
        next.profiles[0].latency = 99;
        next.version += 1;
        assert_eq!(s.publish(next, t).as_deref(), Some("profile/7"));
        assert!(s.retry.is_some());
        s.hidden(false, t);
        assert!(s.retry.is_none());
    }

    #[test]
    fn old_tray_action_does_not_cross_sessions_or_repeat() {
        let mut s = example();
        let now = Instant::now();
        s.click = Some((now, s.current.clone(), "toggle".to_string()));
        let mut changed = s.current.clone();
        changed.session_key = "b".into();
        assert!(s.publish(changed, now).is_none());
        s.click = Some((now, s.current.clone(), "toggle".to_string()));
        assert_eq!(s.publish(s.current.clone(), now).as_deref(), Some("toggle"));
        assert!(s.publish(s.current.clone(), now).is_none());
    }
}
