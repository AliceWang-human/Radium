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
    if ep.dead() {
        // Only retire our unchanged record while holding the desktop home lock.
        if Endpoint::load(dir, core)?.as_ref() != Some(&ep) || !ep.dead() {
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

impl State {
    fn freeze(&self) -> Result<(), String> {
        let p = self.pending.lock().unwrap();
        if self.closed.load(Ordering::Acquire)
            || !p.is_empty()
            || self.draining.swap(true, Ordering::AcqRel)
        {
            return Err(BUSY.into());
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
        // Staging already verified the package and blocked new UI commands.
        // Let outstanding requests drain, without racing a start or privilege change.
        let end = Instant::now() + Duration::from_secs(5);
        while !self.client.shared.pending.lock().unwrap().is_empty() && Instant::now() < end {
            thread::sleep(Duration::from_millis(25));
        }
        self.shutdown_inner(true).map_err(|reason| {
            if reason == BUSY {
                "mac_update_busy"
            } else {
                "mac_update_restore_failed"
            }
            .into()
        })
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
    pub fn handoff_if(&mut self, current: impl Fn() -> bool) -> Result<(), String> {
        self.client.shared.freeze()?;
        let mut prepared = false;
        let step = (|| {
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
                    self.client.shared.draining.store(false, Ordering::Release);
                    return Err(RESTORE.into());
                }
            }
            self.client.shared.draining.store(false, Ordering::Release);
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
        self.client.shared.freeze()?;
        let result = (|| {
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
            self.client.shared.draining.store(false, Ordering::Release);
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
            assert!(state.freeze().is_err());
            state.pending.lock().unwrap().clear();
            state.freeze().unwrap();
            assert!(state.freeze().is_err());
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
                pending.response.send(reply).unwrap();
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
