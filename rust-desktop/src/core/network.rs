//! Desktop-only control channel. Never pass the endpoint or the auth reply to WebKit.
use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
};

const BAD: &str = "后台进程身份无法核实，未启动第二个核心";
const BUSY: &str = "正在处理请求，请稍后重试";
const RESTORE: &str = "网络恢复尚未确认，请检查状态后重试";
const RECORD: &str = "background-endpoint.json";
#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Endpoint {
    addr: SocketAddrV4,
    pub(super) token: String,
    pub(super) pid: u32,
    started_at: u64,
    binary_path: PathBuf,
    binary_sha256: String,
}

fn valid_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
// A saved endpoint predating this boot cannot have a live owner. This
// also covers legacy records whose PID is now owned by a system process.
fn boot_ms() -> Option<u64> {
    let mut time = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut len = std::mem::size_of_val(&time);
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&mut time as *mut libc::timeval).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (result == 0 && len == std::mem::size_of_val(&time) && time.tv_sec > 0)
        .then(|| time.tv_sec as u64 * 1000 + time.tv_usec as u64 / 1000)
}

fn process_birth_ms(pid: u32) -> Option<u64> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as i32;
    let read = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (read == size && info.pbi_pid == pid)
        .then(|| info.pbi_start_tvsec * 1000 + info.pbi_start_tvusec / 1000)
}

impl Endpoint {
    fn load(dir: &Path, core: &Path) -> Result<Option<Self>, String> {
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = match opts.open(dir.join(RECORD)) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(BAD.into()),
            Ok(f) => f,
        };
        let meta = file.metadata().map_err(|_| BAD)?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
            || meta.len() > 8192
        {
            return Err(BAD.into());
        }
        let ep: Self = serde_json::from_reader(file.take(8193)).map_err(|_| BAD)?;
        if *ep.addr.ip() != Ipv4Addr::LOCALHOST
            || ep.addr.port() < 1024
            || !(2..=i32::MAX as u32).contains(&ep.pid)
            || ep.started_at == 0
            || !valid_hex(&ep.token)
            || !valid_hex(&ep.binary_sha256)
            || ep.binary_path != core
        {
            return Err(BAD.into());
        }
        Ok(Some(ep))
    }
    fn dead(&self) -> bool {
        // Signal zero only checks for an existing process. EPERM is not proof of death.
        unsafe {
            libc::kill(self.pid as i32, 0) == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        }
    }
    fn stale(&self, dir: &Path) -> bool {
        if self.dead() {
            return true;
        }
        let Ok(meta) = fs::symlink_metadata(dir.join(RECORD)) else {
            return false;
        };
        let Ok(written) = meta.modified().and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .map_err(std::io::Error::other)
        }) else {
            return false;
        };
        let last = self.started_at.max(written.as_millis() as u64);
        // EPERM cannot prove that a process died. Check time independently
        // of the PID, and keep the record if the listener still responds.
        let replaced = boot_ms().is_some_and(|boot| boot > last)
            || process_birth_ms(self.pid).is_some_and(|birth| birth > last);
        replaced && self.refused()
    }

    fn refused(&self) -> bool {
        TcpStream::connect_timeout(&self.addr.into(), Duration::from_millis(250))
            .is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
    }

    fn wait_for_exit(&self, dir: &Path, core: &Path, require_exit: bool) -> Result<(), String> {
        let until = Instant::now() + Duration::from_secs(8);
        let path = dir.join(RECORD);
        loop {
            match Self::load(dir, core) {
                Ok(None) if !require_exit || self.dead() => return Ok(()),
                Ok(Some(now)) if now != *self => return Err(BAD.into()),
                // The daemon unlinks its record just after acknowledging exit.
                // If open raced unlink, fstat can see a zero link count. Retry
                // only a vanished path. Never accept a substituted record/link.
                Err(_)
                    if fs::symlink_metadata(&path)
                        .is_err_and(|e| e.kind() == ErrorKind::NotFound) => {}
                Err(error) => return Err(error),
                _ => {}
            }
            if Instant::now() >= until {
                return Err(RESTORE.into());
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn verify(&self, dir: &Path, core: &Path) -> Result<(), String> {
        let mut buf = [0u8; 4096];
        let n = unsafe {
            libc::proc_pidpath(self.pid as i32, buf.as_mut_ptr().cast(), buf.len() as u32)
        };
        if n <= 0 || &buf[..n as usize] != core.as_os_str().as_bytes() {
            return Err(BAD.into());
        }
        let mut sha = Sha256::new();
        let mut bin = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(core)
            .map_err(|_| BAD)?;
        std::io::copy(&mut bin, &mut sha).map_err(|_| BAD)?;
        if format!("{:x}", sha.finalize()) != self.binary_sha256 {
            return Err(BAD.into());
        }
        // Check ownership of this exact listening socket, not merely a live PID.
        let out = Command::new("/usr/sbin/lsof")
            .env_clear()
            .args([
                "-nP",
                "-a",
                "-p",
                &self.pid.to_string(),
                "-iTCP",
                "-sTCP:LISTEN",
                "-Fn",
            ])
            .output()
            .map_err(|_| BAD)?;
        let addr = format!("n{}", self.addr);
        if !out.status.success()
            || !out
                .stdout
                .split(|&b| b == b'\n')
                .any(|b| b == addr.as_bytes())
            || Self::load(dir, core)?.as_ref() != Some(self)
        {
            return Err(BAD.into());
        }
        Ok(())
    }
    pub(super) fn check_auth(&self, v: &Value) -> Result<(), String> {
        if v["ok"] != true || v["background"] != true || v["pid"] != self.pid {
            return Err(BAD.into());
        }
        Ok(())
    }
}

pub(super) fn connect(dir: &Path, core: &Path) -> Result<Option<(TcpStream, Endpoint)>, String> {
    let Some(ep) = Endpoint::load(dir, core)? else {
        return Ok(None);
    };
    if ep.stale(dir) {
        // Only retire our unchanged record while holding the desktop home lock.
        if Endpoint::load(dir, core)?.as_ref() != Some(&ep) || !ep.stale(dir) {
            return Err(BAD.into());
        }
        fs::remove_file(dir.join(RECORD)).map_err(|_| BAD)?;
        return Ok(None);
    }
    ep.verify(dir, core)?;
    let sock =
        TcpStream::connect_timeout(&ep.addr.into(), Duration::from_secs(3)).map_err(|_| BAD)?;
    sock.set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| BAD)?;
    sock.set_nodelay(true).map_err(|_| BAD)?;
    ep.verify(dir, core)?;
    Ok(Some((sock, ep)))
}

#[derive(Clone, Copy)]
enum Transition {
    Handoff,
    Stop,
}

impl Transition {
    // Only discard polling replies that neither publish configuration nor
    // participate in recovery. Keep this list aligned with scheduleRequest.
    // The Stop path still verifies the daemon write fence and network state.
    fn poll(method: &str) -> bool {
        matches!(
            method,
            "connections/list"
                | "traffic/stats"
                | "state/get"
                | "logs/recent"
                | "policy/list"
                | "policy/runtimeGroups"
                | "tailscale/status"
                | "privilege/status"
                | "ruleset/list"
        )
    }

    fn blocked_by(self, request: &Waiting) -> bool {
        !matches!(self, Self::Stop)
            || (!matches!(
                request.method.as_str(),
                "egress/inspect" | "urltest/batch" | "policy/testGroup" | "tailscale/ping"
            ) && !Self::poll(&request.method))
    }
}

impl State {
    fn freeze(&self, transition: Transition) -> Result<(), String> {
        let mut p = self.pending.lock().unwrap();
        if self.closed.load(Ordering::Acquire)
            || p.values().any(|request| transition.blocked_by(request))
            || self.draining.swap(true, Ordering::AcqRel)
        {
            return Err(BUSY.into());
        }
        // Admission and cancellation use the same mutex as send_detailed.
        // A delayed poll reply no longer has a waiter. Egress is cancelled
        // separately by core/stop. Never disturb a rejected handoff or write.
        if matches!(transition, Transition::Stop) {
            p.retain(|_, request| {
                if Transition::poll(&request.method) {
                    let _ = request.response.send(Err(BUSY.into()));
                    false
                } else {
                    true
                }
            });
        }
        Ok(())
    }
}
fn handoff_ready(s: &Value) -> bool {
    let status = &s["status"];
    let settings = &s["settings"];
    status["state"] == "RUNNING"
        && status["mixedPort"]
            .as_u64()
            .is_some_and(|port| (1024..=65535).contains(&port))
        && status["mixedPort"] == settings["mixedPort"]
        && status["systemProxyActive"] == settings["systemProxyEnabled"]
        && status["tunActive"] == settings["tunEnabled"]
        && status["systemProxyWaiting"] != true
        && status["proxyRecoveryPending"] != true
        && status["macStopDeferred"] != true
        && status["systemProxyActive"].is_boolean()
        && status["tunActive"].is_boolean()
        && !restart_required(status)
        && status.get("coreCleanupPending").is_none_or(|v| v == false)
}
fn stopped(s: &Value) -> bool {
    let st = &s["status"];
    st["state"] == "STOPPED"
        && st["systemProxyActive"] == false
        && st["tunActive"] == false
        && st["proxyRecoveryPending"] != true
        && st["macStopDeferred"] != true
        && !restart_required(st)
        && st.get("coreCleanupPending").is_none_or(|v| v == false)
}
impl Session {
    // Only used after the initial connection failed. No session ever
    // belonged to this desktop. Leave unverifiable records untouched.
    pub fn background_responds(home: &Path, resources: &Path) -> bool {
        Endpoint::load(&data_path(home), &resources.join("bin/boreal-core"))
            .is_ok_and(|ep| ep.is_some_and(|e| !e.dead() && !e.refused()))
    }
    #[cfg(feature = "updater")]
    pub fn update_idle(&self) -> Result<(), String> {
        if self.detached || !update_idle(&self.client.request("state/get", json!({}))?) {
            return Err(RESTORE.into());
        }
        if self.background() {
            self.check_owner()?;
        }
        Ok(())
    }

    #[cfg(feature = "updater")]
    pub fn shutdown_for_update(&mut self) -> Result<(), String> {
        self.shutdown_inner(true).map_err(|reason| {
            if reason == BUSY {
                "mac_update_busy"
            } else {
                "mac_update_restore_failed"
            }
            .into()
        })
    }
    fn drain_changes(&self) {
        let end = Instant::now() + Duration::from_secs(5);
        while self
            .client
            .shared
            .pending
            .lock()
            .unwrap()
            .values()
            .any(|r| Transition::Stop.blocked_by(r))
            && Instant::now() < end
        {
            thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn background(&self) -> bool {
        self.endpoint.is_some()
    }
    fn check_owner(&self) -> Result<(), String> {
        let ep = Endpoint::load(&self.data, &self.core_path)?.ok_or(BAD)?;
        if ep.pid != self.pid || self.endpoint.as_ref().is_some_and(|old| old != &ep) {
            return Err(BAD.into());
        }
        ep.verify(&self.data, &self.core_path)
    }
    // Local queue admission has already closed. Also fence accepted writes
    // after a lost reply, across WebViews and in the core's own schedulers.
    fn freeze_core(&self) -> Result<(), String> {
        if self
            .client
            .shared
            .operation_protocol
            .load(Ordering::Acquire)
            && self
                .client
                .send_request("core/freezeWrites", json!({}), true)?
                != true
        {
            return Err(BUSY.into());
        }
        Ok(())
    }
    fn resume_core(&self) {
        if self
            .client
            .shared
            .operation_protocol
            .load(Ordering::Acquire)
            && !self.client.closed()
            && !matches!(
                self.client.send_request("core/thawWrites", json!({}), true),
                Ok(Value::Bool(true))
            )
        {
            // Losing the acknowledgement must not strand a write fence.
            self.client.shared.transport_lost();
        }
        self.client.shared.resume_after_failure();
    }
    pub fn handoff_if(&mut self, current: impl Fn() -> bool) -> Result<(), String> {
        self.client.shared.freeze(Transition::Handoff)?;
        let mut prepared = false;
        let step = (|| {
            self.freeze_core()?;
            let snap = self.client.send_request("state/get", json!({}), true)?;
            if !handoff_ready(&snap) || !current() {
                return Err("请先连接代理，等待网络操作结束".into());
            }
            if self.endpoint.is_none() {
                prepared = true;
                if self
                    .client
                    .send_request("core/prepareBackground", json!({}), true)?
                    != true
                {
                    return Err(BAD.into());
                }
            }
            self.check_owner()?;
            if !handoff_ready(&self.client.send_request("state/get", json!({}), true)?)
                || !current()
            {
                return Err(RESTORE.into());
            }
            self.detached = true;
            self.client.shared.close();
            Ok(())
        })();
        if step.is_err() {
            if prepared {
                let cancel = self
                    .client
                    .send_request("core/cancelBackground", json!({}), true);
                if !matches!(cancel, Ok(Value::Bool(true))) {
                    self.resume_core();
                    return Err(RESTORE.into());
                }
            }
            self.resume_core();
        }
        step
    }
    pub fn shutdown(&mut self) -> Result<(), String> {
        self.shutdown_inner(false)
    }
    fn shutdown_inner(&mut self, updating: bool) -> Result<(), String> {
        if self.detached {
            return if updating { Err(BUSY.into()) } else { Ok(()) };
        }
        self.drain_changes();
        self.client.shared.freeze(Transition::Stop)?;
        let result = (|| {
            self.freeze_core()?;
            if updating {
                let before = self.client.send_request("state/get", json!({}), true)?;
                if !can_stop_for_update(&before) {
                    return Err(BUSY.into());
                }
                // Only the verified owner can restore a detached daemon's proxy.
                if self.background() {
                    self.check_owner()?;
                }
                // The Go core cancels pending reconnects, restores system proxy
                // settings and closes the TUN device and every tracked connection.
                // Never persist temporary "off" preferences in the user's profile.
                let ack = self.client.send_request("core/stop", json!({}), true)?;
                if !update_idle(&ack) || ack["serverInstanceId"] != before["serverInstanceId"] {
                    return Err(RESTORE.into());
                }
                let live = self.client.send_request("state/get", json!({}), true)?;
                if !update_idle(&live) || live["serverInstanceId"] != before["serverInstanceId"] {
                    return Err(RESTORE.into());
                }
            }
            if let Some(ep) = &self.endpoint {
                self.check_owner()?;
                if self
                    .client
                    .send_request("core/exitBackground", json!({}), true)?
                    != true
                {
                    return Err(RESTORE.into());
                }
                ep.wait_for_exit(&self.data, &self.core_path, updating)?;
            } else if !updating {
                let snapshot = self.client.send_request("core/stop", json!({}), true)?;
                if !stopped(&snapshot) {
                    return Err(RESTORE.into());
                }
            }
            self.client.shared.close();
            Ok(())
        })();
        if result.is_err() {
            self.resume_core();
        }
        result
    }
}

// Only a confirmed update is allowed to stop a running session. Trial
// startup and the post-stop checks still require a fully idle core.
fn can_stop_for_update(s: &Value) -> bool {
    let st = &s["status"];
    update_idle(s)
        || (st["state"] == "RUNNING"
            && lab(st)
            && !restart_required(st)
            && st.get("coreCleanupPending").is_none_or(|v| v == false)
            && [
                "systemProxyWaiting",
                "proxyRecoveryPending",
                "macStopDeferred",
            ]
            .iter()
            .all(|&key| st.get(key).is_none_or(Value::is_boolean)))
}

fn update_idle(s: &Value) -> bool {
    let st = &s["status"];
    stopped(s)
        && [
            "systemProxyWaiting",
            "proxyRecoveryPending",
            "macStopDeferred",
            "runningAsService",
        ]
        .iter()
        .all(|&field| st.get(field).is_none_or(|v| v == false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn frame(running: bool) -> Value {
        let id = "1".repeat(32);
        json!({
          "serverInstanceId":id,"snapshotRevision":7,"profiles":[],
          "settings":{"mixedPort":17891,"systemProxyEnabled":running,"tunEnabled":false},
          "status":{"mixedPort":17891,"serverInstanceId":id,"statusRevision":7,
            "state":if running{"RUNNING"}else{"STOPPED"},
            "runningAsService":false,"tunActive":false,"systemProxyActive":running,
            "macNetwork":{"edition":"release","systemProxy":true,"tun":true,"perApp":true}}
        })
    }
    fn record(core: &Path) -> Value {
        json!({"addr":"127.0.0.1:32000","token":"b".repeat(64),"pid":std::process::id(),
        "startedAt":100,"binaryPath":core,"binarySha256":"a".repeat(64)})
    }
    fn save(dir: &Path, v: &Value) {
        let file = dir.join(RECORD);
        fs::write(&file, serde_json::to_vec(v).unwrap()).unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[test]
    fn radium_does_not_adopt_a_legacy_lab_daemon() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let radium = Path::new("/Applications/Radium.app/Contents/Resources/bin/boreal-core");
        let legacy = Path::new(
            "/Applications/Barium Rust Network Lab.app/Contents/Resources/bin/boreal-core",
        );
        save(dir, &record(legacy));
        assert!(Endpoint::load(dir, radium).is_err());
        assert!(Endpoint::load(dir, legacy).unwrap().is_some());
        save(dir, &record(radium));
        assert!(Endpoint::load(dir, radium).unwrap().is_some());
    }
    #[test]
    fn previous_boot_does_not_require_access_to_reused_pid() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let core = dir.join("boreal-core");
        let mut old = record(&core);
        let idle = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        old["addr"] = json!(idle.local_addr().unwrap().to_string());
        save(dir, &old);
        let path = dir.join(RECORD);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1))
            .unwrap();
        assert!(boot_ms().unwrap() > 1000);
        assert!(connect(dir, &core).is_err());
        drop(idle);
        assert!(connect(dir, &core).unwrap().is_none());
    }

    #[test]
    fn unreadable_session_is_not_a_reason_to_loop_on_first_quit() {
        let home = tempfile::tempdir().unwrap();
        let d = data_path(home.path());
        fs::create_dir_all(&d).unwrap();
        save(&d, &json!({"partial":true}));
        assert!(!Session::background_responds(home.path(), home.path()));
        assert!(d.join(RECORD).exists());
    }

    #[test]
    fn newer_process_cannot_own_an_older_endpoint_file() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let core = dir.join("boreal-core");
        let mut r = record(&core);
        let unused = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        r["addr"] = json!(unused.local_addr().unwrap().to_string());
        save(dir, &r);
        let path = dir.join(RECORD);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(10))
            .unwrap();
        assert!(connect(dir, &core).is_err());
        assert!(path.exists());
        drop(unused);
        assert!(connect(dir, &core).unwrap().is_none());
        assert!(!path.exists());
    }
    #[test]
    fn acknowledged_exit_never_accepts_a_replacement_or_dangling_link() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let core = dir.join("boreal-core");
        let mut changed = record(&core);
        let ep: Endpoint = serde_json::from_value(changed.clone()).unwrap();
        changed["startedAt"] = json!(101);
        save(dir, &changed);
        assert!(ep.wait_for_exit(dir, &core, true).is_err());
        let path = dir.join(RECORD);
        assert!(path.is_file());
        fs::remove_file(&path).unwrap();
        symlink(dir.join("missing"), &path).unwrap();
        assert!(ep.wait_for_exit(dir, &core, true).is_err());
        assert!(path.is_symlink());
    }
    #[test]
    fn rejects_foreign_endpoint_before_auth_and_preserves_records() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let core = dir.join("boreal-core");
        assert!(Endpoint::load(dir, &core).unwrap().is_none());
        for (key, bad) in [
            ("addr", json!("0.0.0.0:32000")),
            ("addr", json!("127.0.0.1:22")),
            ("addr", json!("localhost:32000")),
            ("pid", json!(0)),
            ("startedAt", json!(0)),
            ("token", json!("1".repeat(63))),
            (
                "binaryPath",
                json!("/Applications/Barium.app/Contents/Resources/bin/boreal-core"),
            ),
            ("binarySha256", json!("g".repeat(64))),
            ("other", json!(true)),
        ] {
            let mut raw = record(&core);
            raw[key] = bad;
            save(dir, &raw);
            assert!(Endpoint::load(dir, &core).is_err());
            assert!(dir.join(RECORD).is_file());
        }
        save(dir, &record(&core));
        assert!(connect(dir, &core).is_err());
        assert!(dir.join(RECORD).is_file());
        fs::set_permissions(dir.join(RECORD), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Endpoint::load(dir, &core).is_err());
        let other = dir.join("other");
        fs::rename(dir.join(RECORD), &other).unwrap();
        symlink(other, dir.join(RECORD)).unwrap();
        assert!(Endpoint::load(dir, &core).is_err());
    }
    #[test]
    fn authentication_requires_same_pid_and_background_ack() {
        let ep: Endpoint = serde_json::from_value(record(Path::new("core"))).unwrap();
        assert!(
            ep.check_auth(&json!({"ok":true,"pid":ep.pid,"background":true}))
                .is_ok()
        );
        for auth in [
            json!({"ok":true,"pid":ep.pid}),
            json!({"ok":true,"pid":ep.pid+1,"background":true}),
            json!({"ok":false,"pid":ep.pid,"background":true}),
            json!({"ok":true,"pid":ep.pid,"background":false}),
        ] {
            assert!(ep.check_auth(&auth).is_err());
        }
    }
    #[test]
    fn dual_mode_requires_reattach_and_matching_settings_for_handoff() {
        assert!(Origin::default().snapshot(&frame(true), true).is_err());
        let mut o = Origin {
            background: true,
            ..Origin::default()
        };
        assert!(o.snapshot(&frame(true), true).unwrap());
        let mut invalid = frame(true);
        invalid["status"]["tunActive"] = json!(true);
        assert!(!handoff_ready(&invalid));
        let mut dual = invalid;
        dual["settings"]["tunEnabled"] = json!(true);
        dual["snapshotRevision"] = json!(8);
        dual["status"]["statusRevision"] = json!(8);
        assert!(o.accepts("event/stateSync", &dual).unwrap());
        let mut attached = Origin {
            background: true,
            ..Origin::default()
        };
        assert!(attached.snapshot(&dual, true).unwrap());
        assert!(handoff_ready(&dual));
        dual["status"]["coreCleanupPending"] = json!(true);
        assert!(!handoff_ready(&dual));
        for key in [
            "proxyRecoveryPending",
            "systemProxyWaiting",
            "macStopDeferred",
        ] {
            let mut s = frame(true);
            s["status"][key] = json!(true);
            assert!(!handoff_ready(&s));
        }
        let mut s = frame(true);
        s["settings"]["mixedPort"] = json!(17890);
        assert!(!handoff_ready(&s));
        let mut s = frame(true);
        s["settings"]["systemProxyEnabled"] = json!(false);
        assert!(!handoff_ready(&s));
        assert!(handoff_ready(&frame(true)));
        assert!(stopped(&frame(false)));
        for running in [false, true] {
            let mut legacy = frame(running);
            legacy["status"]["lastError"] = json!("core_restart_required");
            assert!(!stopped(&legacy));
            assert!(!handoff_ready(&legacy));
        }
    }
    #[test]
    fn no_new_commands_cross_the_handoff_barrier() {
        for _ in 0..100 {
            let state = Arc::new(State::default());
            let (send, rx) = mpsc::sync_channel(1);
            let c = Client {
                shared: state.clone(),
                send,
            };
            let (response, _) = mpsc::channel();
            state.pending.lock().unwrap().insert(
                88,
                Waiting {
                    method: "core/start".into(),
                    response,
                },
            );
            assert!(state.freeze(Transition::Handoff).is_err());
            state.pending.lock().unwrap().clear();
            state.freeze(Transition::Handoff).unwrap();
            assert!(state.freeze(Transition::Handoff).is_err());
            assert!(c.request("settings/update", json!({})).is_err());
            assert!(c.request("core/start", json!({})).is_err());
            assert!(rx.try_recv().is_err());
        }
    }
    #[test]
    fn update_requires_idle_and_unambiguous_recovery_state() {
        assert!(update_idle(&frame(false)));
        assert!(!update_idle(&frame(true)));
        for key in [
            "systemProxyWaiting",
            "proxyRecoveryPending",
            "macStopDeferred",
            "coreCleanupPending",
            "systemProxyActive",
            "tunActive",
            "runningAsService",
        ] {
            for value in [json!(true), json!("false"), Value::Null] {
                let mut s = frame(false);
                s["status"][key] = value;
                assert!(!update_idle(&s), "{key}");
            }
        }
    }
    fn session_for_test(dir: &Path) -> (Session, Arc<State>, mpsc::Receiver<Vec<u8>>) {
        let (send, rx) = mpsc::sync_channel::<Vec<u8>>(4);
        let shared = Arc::new(State::default());
        let s = Session {
            pid: 8,
            child: None,
            workers: vec![],
            socket: None,
            detached: false,
            data: dir.into(),
            core_path: dir.join("core"),
            endpoint: None,
            client: Client {
                shared: shared.clone(),
                send,
            },
            hidden: false,
            connect_on_start: None,
            _lock: File::open(dir).unwrap(),
        };
        (s, shared, rx)
    }

    #[test]
    fn quit_retires_only_safe_polls_after_admission_closes() {
        for method in [
            "connections/list",
            "traffic/stats",
            "state/get",
            "logs/recent",
            "tailscale/status",
            "policy/runtimeGroups",
            "ruleset/list",
            "policy/list",
            "privilege/status",
        ] {
            let state = State::default();
            let (response, rx) = mpsc::channel();
            state.pending.lock().unwrap().insert(
                41,
                Waiting {
                    method: method.into(),
                    response,
                },
            );
            assert!(!commands::lookup(method).changes_state());
            assert!(state.freeze(Transition::Handoff).is_err());
            assert!(rx.try_recv().is_err());
            let (response, _) = mpsc::channel();
            state.pending.lock().unwrap().insert(
                42,
                Waiting {
                    method: "settings/update".into(),
                    response,
                },
            );
            assert!(state.freeze(Transition::Stop).is_err());
            assert_eq!(state.pending.lock().unwrap().len(), 2);
            assert!(!state.draining.load(Ordering::Acquire));
            state.pending.lock().unwrap().remove(&42);
            state.freeze(Transition::Stop).unwrap();
            assert!(state.draining.load(Ordering::Acquire));
            assert!(state.pending.lock().unwrap().is_empty());
            assert!(rx.recv_timeout(Duration::from_secs(1)).unwrap().is_err());
        }
        for method in [
            "core/start",
            "core/stop",
            "sync/push",
            "traffic/reset",
            "backup/import",
            "operation/ack",
            "unknown",
        ] {
            let (response, _) = mpsc::channel();
            assert!(Transition::Stop.blocked_by(&Waiting {
                method: method.into(),
                response
            }));
        }
    }

    #[test]
    fn quit_cancels_pending_ip_without_skipping_write_or_recovery_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut session, state, requests) = session_for_test(tmp.path());
        state.operation_protocol.store(true, Ordering::Release);
        state.idle_checks.observe(&frame(false)["status"]);
        let probe = session.client.clone();
        let lookup =
            thread::spawn(move || probe.request("egress/inspect", json!({"idleOnce":true})));
        let recv = || requests.recv_timeout(Duration::from_secs(2)).unwrap();
        let req: Value = serde_json::from_slice(&recv()).unwrap();
        assert_eq!(req["method"], "egress/inspect");
        assert!(session.handoff_if(|| true).is_err());
        let (response, _answer) = mpsc::channel();
        state.pending.lock().unwrap().insert(
            0,
            Waiting {
                method: "settings/update".into(),
                response,
            },
        );
        assert!(session.shutdown().is_err());
        assert!(!state.draining.load(Ordering::Acquire));
        assert!(requests.try_recv().is_err());
        state.pending.lock().unwrap().remove(&0);
        let late = session.client.clone();
        let worker = thread::spawn(move || {
            let mut unsafe_stop = frame(false);
            unsafe_stop["status"]["proxyRecoveryPending"] = json!(true);
            for (expected, result) in [
                ("core/freezeWrites", json!(true)),
                ("core/stop", unsafe_stop),
                ("core/thawWrites", json!(true)),
                ("core/freezeWrites", json!(true)),
                ("core/stop", frame(false)),
            ] {
                let raw = requests.recv_timeout(Duration::from_secs(2)).unwrap();
                let msg: Value = serde_json::from_slice(&raw).unwrap();
                assert_eq!(msg["method"], expected);
                assert!(late.request("core/start", json!({})).is_err());
                let response = state
                    .pending
                    .lock()
                    .unwrap()
                    .remove(&msg["id"].as_u64().unwrap())
                    .unwrap();
                response.response.send(Ok(result)).unwrap();
            }
        });
        assert!(session.shutdown().is_err());
        assert!(!session.client.closed());
        session.shutdown().unwrap();
        assert!(session.client.closed());
        assert!(lookup.join().unwrap().is_err());
        worker.join().unwrap();
    }

    #[cfg(feature = "updater")]
    fn update_session(replies: Vec<(&'static str, Reply)>, expect: Result<(), &str>) {
        let tmp = tempfile::tempdir().unwrap();
        let (mut session, shared, rx) = session_for_test(tmp.path());
        let contender = session.client.clone();
        let worker = thread::spawn(move || {
            for (expected, reply) in replies {
                let request: Value =
                    serde_json::from_slice(&rx.recv_timeout(Duration::from_secs(2)).unwrap())
                        .unwrap();
                assert_eq!(request["method"], expected);
                assert_eq!(request["params"], json!({}));
                assert!(contender.request("core/start", json!({})).is_err());
                assert!(contender.request("settings/update", json!({})).is_err());
                let pending = shared
                    .pending
                    .lock()
                    .unwrap()
                    .remove(&request["id"].as_u64().unwrap())
                    .unwrap();
                pending.response.send(reply.map_err(Into::into)).unwrap();
            }
            assert!(rx.try_recv().is_err());
        });
        let result = session.shutdown_for_update();
        assert_eq!(
            result.as_ref().map_err(|e| e.as_str()),
            expect.as_ref().map_err(|e| *e)
        );
        assert_eq!(session.client.closed(), expect.is_ok());
        assert_eq!(
            session.client.shared.draining.load(Ordering::Acquire),
            expect.is_ok()
        );
        worker.join().unwrap();
    }

    #[test]
    #[cfg(feature = "updater")]
    fn update_stops_live_modes_then_confirms_restoration_under_one_barrier() {
        for (running, proxy, tun) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, false, true),
            (true, true, true),
        ] {
            let mut current = frame(running);
            current["status"]["systemProxyActive"] = json!(proxy);
            current["status"]["tunActive"] = json!(tun);
            update_session(
                vec![
                    ("state/get", Ok(current)),
                    ("core/stop", Ok(frame(false))),
                    ("state/get", Ok(frame(false))),
                ],
                Ok(()),
            );
        }
    }

    #[test]
    #[cfg(feature = "updater")]
    fn update_does_not_exit_on_failed_stop_or_incomplete_cleanup() {
        let failure = Err("mac_update_restore_failed");
        update_session(
            vec![
                ("state/get", Ok(frame(true))),
                ("core/stop", Err("mac_proxy_restore_failed".into())),
            ],
            failure,
        );
        for key in [
            "tunActive",
            "systemProxyActive",
            "proxyRecoveryPending",
            "macStopDeferred",
            "systemProxyWaiting",
            "coreCleanupPending",
            "runningAsService",
            "serverInstanceId",
            "lastError",
        ] {
            let mut unsafe_stop = frame(false);
            if key == "serverInstanceId" {
                unsafe_stop[key] = json!("changed");
            } else if key == "lastError" {
                unsafe_stop["status"][key] = json!("core_restart_required");
            } else {
                unsafe_stop["status"][key] = json!(true);
            }
            update_session(
                vec![
                    ("state/get", Ok(frame(true))),
                    ("core/stop", Ok(unsafe_stop.clone())),
                ],
                failure,
            );
            update_session(
                vec![
                    ("state/get", Ok(frame(true))),
                    ("core/stop", Ok(frame(false))),
                    ("state/get", Ok(unsafe_stop)),
                ],
                failure,
            );
        }
        for phase in ["STARTING", "STOPPING", "UNKNOWN"] {
            let mut current = frame(true);
            current["status"]["state"] = json!(phase);
            update_session(vec![("state/get", Ok(current))], Err("mac_update_busy"));
        }
    }

    #[test]
    fn missing_endpoint_cancels_prepare_and_failed_stop_allows_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, shared, rx) = session_for_test(tmp.path());
        let replies = thread::spawn(move || {
            let mut deferred = frame(false);
            deferred["status"]["proxyRecoveryPending"] = json!(true);
            for (method, reply) in [
                ("state/get", frame(false)),
                ("state/get", frame(true)),
                ("core/stop", deferred.clone()),
                ("state/get", frame(true)),
                ("core/prepareBackground", json!(true)),
                ("core/cancelBackground", json!(true)),
                ("core/stop", deferred),
                ("core/stop", frame(false)),
            ] {
                let bytes = rx.recv_timeout(Duration::from_secs(1)).unwrap();
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(v["method"], method);
                let pending = shared
                    .pending
                    .lock()
                    .unwrap()
                    .remove(&v["id"].as_u64().unwrap())
                    .unwrap();
                pending.response.send(Ok(reply)).unwrap();
            }
        });
        // An idle snapshot alone cannot authorize an exit on an unverified
        // background endpoint. Do not send core/exitBackground or core/stop.
        s.endpoint = Some(serde_json::from_value(record(&s.core_path)).unwrap());
        assert!(s.shutdown_inner(true).is_err());
        assert!(!s.client.closed() && !s.client.shared.draining.load(Ordering::Acquire));
        s.endpoint = None;
        assert!(s.shutdown_inner(true).is_err());
        assert!(!s.client.closed() && !s.client.shared.draining.load(Ordering::Acquire));
        assert!(s.handoff_if(|| true).is_err());
        assert!(!s.detached && !s.client.closed());
        assert!(s.shutdown().is_err());
        assert!(!s.client.closed());
        s.shutdown().unwrap();
        assert!(s.client.closed());
        replies.join().unwrap();
    }
    #[test]
    fn diagnostics_discard_system_details() {
        assert_eq!(
            safe_error("mac_proxy_restore_failed: private network diagnostics"),
            "mac_proxy_restore_failed"
        );
        assert!(!safe_error("mac_unexpected: account details").contains("account"));
    }
}
