//! One desktop owner per private home. The default Lab is strictly stdio-only.
#[cfg(feature = "network")]
mod mcp;
#[cfg(feature = "network")]
mod network;
#[cfg(feature = "network")]
use std::os::unix::process::CommandExt;
const DATA_NAME: &str = if cfg!(feature = "network") {
    "Boreal"
} else {
    "Boreal Lab"
};
pub fn data_path(home: &std::path::Path) -> std::path::PathBuf {
    home.join("Library/Application Support").join(DATA_NAME)
}
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub type Reply = Result<Value, String>;
type Events = Arc<dyn Fn(&str, Value) + Send + Sync>;
const CLOSED: &str = "实验核心连接已关闭";
const INVALID: &str = "实验核心响应无效";
const MAX: usize = 65 << 20;
const LIMIT: usize = 48;
const SEED: &[u8] = include_bytes!("../../rust-lab/fixtures/seed.json");

pub fn allowed(method: &str, test: bool) -> bool {
    match method {
        #[cfg(feature = "network")]
        "privilege/install" | "privilege/uninstall" => !test,
        "state/get"
        | "profile/select"
        | "profile/save"
        | "profile/delete"
        | "profile/exportLink"
        | "profiles/clearLatencies"
        | "profiles/deleteTimedOut"
        | "profiles/deduplicate"
        | "profiles/exportLinks"
        | "profiles/resetTraffic"
        | "group/activate"
        | "group/save"
        | "group/edit"
        | "group/delete"
        | "policy/list"
        | "policy/runtimeGroups"
        | "policy/save"
        | "policy/delete"
        | "policy/reorder"
        | "policy/applyTemplate"
        | "policy/select"
        | "rule/save"
        | "rule/delete"
        | "rule/resetDefaults"
        | "config/undo"
        | "routingProfile/save"
        | "routingProfile/duplicate"
        | "routingProfile/delete"
        | "routingProfile/select"
        | "ruleset/list"
        | "traffic/stats"
        | "traffic/reset"
        | "logs/recent"
        | "logs/clear"
        | "logs/setStream"
        | "urltest/cancel"
        | "localPort/tools"
        | "privilege/status"
        | "core/checkConfig"
        | "core/previewConfig"
        | "connections/list"
        | "tailscale/status" => true,
        "import/text"
        | "subscription/importRaw"
        | "settings/update"
        | "subscription/add"
        | "subscription/refresh"
        | "subscription/refreshAll"
        | "policy/testGroup"
        | "urltest/batch"
        | "ruleset/save"
        | "ruleset/delete"
        | "ruleset/updateAll"
        | "ruleset/update"
        | "sync/test"
        | "sync/push"
        | "sync/pull"
        | "sync/inspect"
        | "localPort/check"
        | "localPort/suggest"
        | "localPort/forgetTool"
        | "apps/syncLocalTool"
        | "apps/installed"
        | "apps/running"
        | "apps/bundles"
        | "connections/close"
        | "connections/closeAll"
        | "egress/inspect"
        | "core/start"
        | "core/stop"
        | "core/reload"
        | "tailscale/setExitNode"
        | "tailscale/ping"
        | "tailscale/logout" => !test,
        _ => false,
    }
}

fn safe_error(message: &str) -> String {
    if let Some((code, _)) = message.split_once(':')
        && matches!(
            code,
            "mac_tun_authorization_required"
                | "mac_proxy_recovery_pending"
                | "mac_proxy_listener_required"
                | "mac_proxy_restore_failed"
                | "mac_network_disconnected"
                | "mac_network_service_required"
                | "mac_proxy_conflict"
                | "mac_proxy_apply_failed"
                | "mac_tun_start_failed"
                | "mac_per_app_invalid_match"
                | "mac_network_busy"
                | "mac_network_recovery_pending"
                | "mac_start_cancelled"
        )
    {
        return code.into();
    }
    let port = |s: &str| s.parse::<u16>().ok().filter(|p| *p > 0);
    let mut parts = message.split(':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("local_port_busy"), Some(p), _) if port(p).is_some() => {
            return format!("local_port_busy:{p}");
        }
        (Some("controller_port_busy"), Some(kind @ ("native" | "clash")), Some(p))
            if port(p).is_some() =>
        {
            return format!("controller_port_busy:{kind}:{p}");
        }
        (Some("controller_host_unavailable"), Some(kind @ ("native" | "clash")), Some(_)) => {
            // The UI already has the configured address. Never echo daemon error text.
            return format!("controller_host_unavailable:{kind}:unavailable");
        }
        _ => (),
    }
    if message == "tailscale_exit_restore_failed" {
        return "切换出口后写入与恢复均失败，请核对当前出口。".into();
    }
    if message == "this node cannot be exported as a portable share link" {
        return "profile_not_portable".into();
    }
    if message == "group changed; reopen the editor" || message == "group no longer exists" {
        return "订阅已变更，请重新打开编辑窗口。".into();
    }

    if message.len() <= 120
        && message
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c == b'_' || c.is_ascii_digit())
        && [
            "backup_",
            "mac_",
            "local_",
            "subscription_",
            "sync_",
            "group_",
            "webdav_",
            "profile_",
            "dns_",
            "custom_",
            "rule_",
            "policy_",
        ]
        .iter()
        .any(|p| message.starts_with(p))
    {
        return message.into();
    }
    "操作未完成，请检查配置及核心状态。".into()
}

fn lab(status: &Value) -> bool {
    let net = &status["macNetwork"];
    if cfg!(feature = "network") {
        return net["edition"] == "release"
            && net["tun"] == true
            && net["systemProxy"] == true
            && net["perApp"] == true
            && status["runningAsService"] == false
            && status["systemProxyActive"].is_boolean()
            && status["tunActive"].is_boolean()
            && (status["state"] != "STOPPED"
                || status["proxyRecoveryPending"] == true
                || status["coreCleanupPending"] == true
                || status["macStopDeferred"] == true
                || (status["systemProxyActive"] == false && status["tunActive"] == false));
    }
    net["edition"] == "lab"
        && net["tun"] == false
        && net["systemProxy"] == false
        && net["perApp"] == false
        && status["systemProxyActive"] == false
        && status["tunActive"] == false
        && status["runningAsService"] == false
}

#[derive(Default)]
struct Origin {
    id: String,
    revision: u64,
    background: bool,
    running: bool,
    on_running: Option<fn(bool)>,
}
impl Origin {
    // Only accepted core frames can change this signal. The webview can be
    // asleep or destroyed while the app and its Dock tile are still alive.
    fn set_running(&mut self, running: bool) {
        if self.running != running {
            self.running = running;
            if let Some(notify) = self.on_running {
                notify(running);
            }
        }
    }

    fn snapshot(&mut self, s: &Value, initial: bool) -> Result<bool, String> {
        let status = &s["status"];
        let id = s["serverInstanceId"].as_str().ok_or(INVALID)?;
        let rev = s["snapshotRevision"].as_u64().ok_or(INVALID)?;
        if !lab(status)
            || id.len() != 32
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || status["serverInstanceId"] != id
            || status["statusRevision"] != rev
            || rev > (1u64 << 53) - 1
            || (initial && !self.background && status["state"] != "STOPPED")
            || !s["settings"].is_object()
            || !s["profiles"].is_array()
        {
            return Err(INVALID.into());
        }
        if initial {
            self.id = id.into();
        }
        if self.id != id || rev < self.revision {
            return Ok(false);
        }
        self.revision = rev;
        self.set_running(status["state"] == "RUNNING");
        Ok(true)
    }
    fn accepts(&mut self, event: &str, v: &Value) -> Result<bool, String> {
        if self.id.is_empty() {
            return Ok(false);
        }
        match event {
            "event/stateSync" => self.snapshot(v, false),
            "event/coreState" => {
                let Some(rev) = v["statusRevision"].as_u64() else {
                    return Ok(false);
                };
                if !lab(v)
                    || v["serverInstanceId"] != self.id
                    || rev < self.revision
                    || rev >= (1u64 << 53)
                {
                    return Ok(false);
                }
                self.revision = rev;
                self.set_running(v["state"] == "RUNNING");
                Ok(true)
            }
            "event/stats"
            | "event/log"
            | "event/urlTestResult"
            | "event/tailscaleStatus"
            | "event/systemProxyCheck"
            | "event/networkResumed" => Ok(true),
            _ => Ok(false),
        }
    }
}

struct Waiting {
    method: String,
    response: mpsc::Sender<Reply>,
}
#[derive(Default)]
struct State {
    #[cfg(feature = "network")]
    mcp: mcp::Service,
    pending: Mutex<HashMap<u64, Waiting>>,
    closed: AtomicBool,
    draining: AtomicBool,
    unlocking: AtomicBool,
    next: AtomicU64,
    close_to_tray: AtomicBool,
    startup_error: Mutex<Option<String>>,
}
impl State {
    fn preferences(&self, snap: &Value) {
        #[cfg(feature = "network")]
        self.mcp.status(&snap["status"]);
        if let Some(close) = snap["settings"]["closeToTray"].as_bool() {
            self.close_to_tray.store(close, Ordering::Release);
        }
    }
    fn stderr(&self, bytes: &[u8]) {
        match bytes {
            b"mac_state_unlocking" => self.unlocking.store(true, Ordering::Release),
            b"mac_state_unlocked" => self.unlocking.store(false, Ordering::Release),
            b"mac_keychain_unavailable"
            | b"mac_keychain_missing"
            | b"mac_state_invalid"
            | b"mac_state_busy"
            | b"mac_state_write_failed" => {
                *self.startup_error.lock().unwrap() =
                    Some(String::from_utf8_lossy(bytes).into_owned())
            }
            _ => (),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        #[cfg(feature = "network")]
        self.mcp.stop();
        for (_, w) in self.pending.lock().unwrap().drain() {
            let _ = w.response.send(Err(CLOSED.into()));
        }
    }
    fn receive(&self, mut frame: Value, origin: &mut Origin, emit: &Events) -> Result<(), String> {
        if frame["jsonrpc"] != "2.0" {
            return Err(INVALID.into());
        }
        if let Some(method) = frame.get_mut("method").map(Value::take) {
            if frame.get("id").is_some() {
                return Err(INVALID.into());
            }
            let name = method.as_str().ok_or(INVALID)?;
            if origin.accepts(name, &frame["params"])? {
                if name == "event/stateSync" {
                    self.preferences(&frame["params"])
                }
                #[cfg(feature = "network")]
                match name {
                    "event/coreState" => self.mcp.status(&frame["params"]),
                    "event/stats" => self.mcp.traffic(&frame["params"]),
                    _ => (),
                }
                emit(name, frame["params"].take());
            }
            return Ok(());
        }
        let id = frame["id"].as_u64().ok_or(INVALID)?;
        let Some(w) = self.pending.lock().unwrap().remove(&id) else {
            return Ok(());
        };
        if let Some(error) = frame.get("error").filter(|e| !e.is_null()) {
            let _ = w
                .response
                .send(Err(safe_error(error["message"].as_str().unwrap_or(""))));
            return Ok(());
        }
        let result = &frame["result"];
        let snap = if w.method == "state/get" || result["snapshotRevision"].is_number() {
            Some(result)
        } else if result["state"]["snapshotRevision"].is_number() {
            Some(&result["state"])
        } else {
            None
        };
        if let Some(snap) = snap {
            let first = origin.id.is_empty() && w.method == "state/get";
            // A newer event can precede a successful mutation reply. Its
            // acknowledgement is still valid; the store's SnapshotVersionGuard
            // discards the older payload. Never accept another process's reply.
            if origin.snapshot(snap, first)? {
                self.preferences(snap);
            } else if snap["serverInstanceId"] != origin.id {
                let _ = w.response.send(Err("已忽略过期状态".into()));
                return Ok(());
            }
        }
        let _ = w.response.send(Ok(frame["result"].take()));
        Ok(())
    }
}

#[derive(Clone)]
pub struct Client {
    shared: Arc<State>,
    send: mpsc::SyncSender<Vec<u8>>,
}
impl Client {
    pub fn close_to_tray(&self) -> bool {
        !self.closed() && self.shared.close_to_tray.load(Ordering::Acquire)
    }
    pub fn closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }
    pub fn request(&self, method: &str, params: Value) -> Reply {
        self.send_request(method, params, false)
    }
    fn send_request(&self, method: &str, params: Value, lifecycle: bool) -> Reply {
        let id = self.shared.next.fetch_add(1, Ordering::Relaxed) + 1;
        #[derive(serde::Serialize)]
        struct Request<'a> {
            jsonrpc: &'static str,
            method: &'a str,
            params: Value,
            id: u64,
        }
        let mut bytes = serde_json::to_vec(&Request {
            jsonrpc: "2.0",
            method,
            params,
            id,
        })
        .map_err(|_| INVALID)?;
        if bytes.len() >= MAX {
            return Err("backup_too_large".into());
        }
        bytes.push(b'\n');
        let (response, rx) = mpsc::channel();
        {
            let mut p = self.shared.pending.lock().unwrap();
            if self.closed() {
                return Err(CLOSED.into());
            }
            if !lifecycle && self.shared.draining.load(Ordering::Acquire) {
                return Err("正在交接或退出，请稍后重试".into());
            }
            if p.len() >= LIMIT - usize::from(method != "urltest/cancel") {
                return Err("请等待进行中的操作完成".into());
            }
            p.insert(
                id,
                Waiting {
                    method: method.to_owned(),
                    response,
                },
            );
            if self.send.try_send(bytes).is_err() {
                p.remove(&id);
                return Err("实验核心繁忙".into());
            }
        }
        let deadline = match method {
            "ping" => Duration::from_secs(10),
            "auth" | "core/prepareBackground" | "core/cancelBackground" => Duration::from_secs(6),
            "privilege/install" | "privilege/uninstall" => Duration::from_secs(150),
            "core/stop" | "core/exitBackground" if cfg!(feature = "network") => {
                Duration::from_secs(65)
            }
            "subscription/add"
            | "subscription/refresh"
            | "subscription/refreshAll"
            | "policy/testGroup"
            | "urltest/batch"
            | "ruleset/updateAll"
            | "ruleset/update"
            | "ruleset/save"
            | "sync/pull"
            | "sync/push"
            | "sync/inspect"
            | "sync/test" => Duration::from_secs(100),
            _ => Duration::from_secs(35),
        };
        let mut remaining = deadline;
        loop {
            let before = Instant::now();
            match rx.recv_timeout(remaining.min(Duration::from_millis(200))) {
                Ok(reply) => return reply,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(CLOSED.into()),
                Err(_) if method == "ping" && self.shared.unlocking.load(Ordering::Acquire) => {
                    continue;
                }
                Err(_) => remaining = remaining.saturating_sub(before.elapsed()),
            }
            if remaining.is_zero() {
                self.shared.pending.lock().unwrap().remove(&id);
                return Err("操作超时，请刷新状态后重试".into());
            }
        }
    }
}

fn line(r: &mut impl BufRead, max: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    r.take((max + 1) as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|_| CLOSED)?;
    if buf.len() > max || buf.pop() != Some(b'\n') {
        return Err(INVALID.into());
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(buf)
}

pub fn private_dir(parent: &Path, child: &str) -> Result<PathBuf, String> {
    let dir = parent.join(child);
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err("无法创建隔离目录".into()),
    }
    let m = fs::symlink_metadata(&dir).map_err(|_| INVALID)?;
    if !m.is_dir() || m.permissions().mode() & 0o077 != 0 {
        return Err("隔离目录权限无效".into());
    }
    Ok(dir)
}

pub struct Session {
    pub client: Client,
    child: Option<Child>,
    #[cfg(feature = "network")]
    socket: Option<std::net::TcpStream>,
    #[cfg(feature = "network")]
    endpoint: Option<network::Endpoint>,
    #[cfg(feature = "network")]
    core_path: PathBuf,
    #[cfg(feature = "network")]
    data: PathBuf,
    detached: bool,
    workers: Vec<JoinHandle<()>>,
    pub pid: u32,
    pub hidden: bool,
    pub connect_on_start: Option<Value>,
    _lock: File,
}

// Older snapshots may carry only the stop-timeout marker.
fn restart_required(status: &Value) -> bool {
    status["lastError"]
        .as_str()
        .is_some_and(|s| s.contains("core_restart_required"))
}

fn launch_request(initial: &Value, test: bool, background: bool) -> Option<Value> {
    let status = &initial["status"];
    let settings = &initial["settings"];
    if test
        || background
        || status["state"] != "STOPPED"
        || restart_required(status)
        || settings["autoConnect"] != true
        || initial["profiles"].as_array().is_none_or(Vec::is_empty)
        || [
            "proxyRecoveryPending",
            "coreCleanupPending",
            "macStopDeferred",
            "systemProxyWaiting",
            "systemProxyActive",
            "tunActive",
        ]
        .iter()
        .any(|&k| status.get(k).is_some_and(|v| v != false))
    {
        return None;
    }
    // Match desktop auto-connect. Preserve a legacy local-only preference
    // and never reactivate TUN on an unattended login.
    if cfg!(feature = "network")
        && status["macNetwork"]["systemProxy"] == true
        && (settings["systemProxyEnabled"] == true || settings["tunEnabled"] == true)
    {
        Some(json!({"macMode":"systemProxy"}))
    } else {
        Some(json!({}))
    }
}

impl Session {
    pub fn start(resources: &Path, home: &Path, test: bool, emit: Events) -> Result<Self, String> {
        let lock = File::open(home).map_err(|_| INVALID)?;
        lock.try_lock().map_err(|_| "该实验目录已在使用")?;
        let lib = private_dir(home, "Library")?;
        let support = private_dir(&lib, "Application Support")?;
        let data = private_dir(&support, DATA_NAME)?;
        let tmp = private_dir(home, "tmp")?;
        let core = resources.join(if cfg!(feature = "network") {
            "bin/boreal-core"
        } else {
            "bin/boreal-lab-core"
        });
        let rules = resources.join("rulesets");
        if !core.is_file() || core.is_symlink() || !rules.is_dir() || rules.is_symlink() {
            return Err("缺少实验核心或规则".into());
        }
        if test && !data.join("hacbox-state.json").exists() {
            fs::write(data.join("hacbox-state.json"), SEED).map_err(|_| INVALID)?;
        }
        #[cfg(feature = "network")]
        let peer = if test {
            None
        } else {
            network::connect(&data, &core)?
        };
        #[cfg(not(feature = "network"))]
        let peer: Option<(std::net::TcpStream, ())> = None;
        let (child, pid, input, output, errors): (
            Option<Child>,
            u32,
            Box<dyn Write + Send>,
            Box<dyn Read + Send>,
            _,
        ) = if let Some((stream, _endpoint)) = &peer {
            #[cfg(feature = "network")]
            let pid = _endpoint.pid;
            #[cfg(not(feature = "network"))]
            let pid = 0;
            (
                None,
                pid,
                Box::new(stream.try_clone().map_err(|_| CLOSED)?),
                Box::new(stream.try_clone().map_err(|_| CLOSED)?),
                None,
            )
        } else {
            let mut command = Command::new(&core);
            #[cfg(feature = "network")]
            // Detaching the process group alone never keeps the core alive.
            // Ordinary EOF still invokes Go shutdown until preparation succeeds.
            command.process_group(0);
            let mut child = command
                .env_clear()
                .env("HOME", home)
                .env("CFFIXED_USER_HOME", home)
                .env("TMPDIR", tmp)
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .current_dir(home)
                .arg("--stdio")
                .arg("--data-dir")
                .arg(&data)
                .arg("--ruleset-dir")
                .arg(rules)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|_| "无法启动实验核心")?;
            let input = child.stdin.take().unwrap();
            let out = child.stdout.take().unwrap();
            let err = child.stderr.take();
            let pid = child.id();
            (Some(child), pid, Box::new(input), Box::new(out), err)
        };
        let background = peer.is_some();
        let mut out = BufReader::new(output);
        let mut input = input;
        let (send, rx) = mpsc::sync_channel::<Vec<u8>>(LIMIT);
        let shared = Arc::new(State::default());
        let client = Client {
            send,
            shared: shared.clone(),
        };
        let mut session = Self {
            pid,
            detached: false,
            #[cfg(feature = "network")]
            endpoint: peer.as_ref().map(|(_, ep)| ep.clone()),
            #[cfg(feature = "network")]
            socket: peer.map(|(sock, _)| sock),
            #[cfg(feature = "network")]
            core_path: core,
            #[cfg(feature = "network")]
            data,
            hidden: false,
            connect_on_start: None,
            child,
            workers: Vec::new(),
            client,
            _lock: lock,
        };
        let writer = shared.clone();
        session.workers.push(thread::spawn(move || {
            while !writer.closed.load(Ordering::Acquire) {
                match rx.recv_timeout(Duration::from_millis(25)) {
                    Ok(bytes) => {
                        if input.write_all(&bytes).is_err() {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(_) => break,
                }
            }
        }));
        if let Some(errors) = errors {
            let mut errors = BufReader::new(errors);
            let watcher = shared.clone();
            session.workers.push(thread::spawn(move || {
                while let Ok(b) = line(&mut errors, 64 << 10) {
                    watcher.stderr(&b);
                }
            }));
        }
        session.workers.push(thread::spawn(move || {
            let mut origin = Origin {
                background,
                #[cfg(feature = "network")]
                on_running: Some(crate::native::dock_connected),
                ..Default::default()
            };
            while let Ok(bytes) = line(&mut out, MAX) {
                let Ok(frame) = serde_json::from_slice(&bytes) else {
                    break;
                };
                if shared.receive(frame, &mut origin, &emit).is_err() {
                    break;
                }
            }
            origin.set_running(false);
            let notify = !shared.closed.load(Ordering::Acquire);
            shared.close();
            if notify {
                emit("event/coreDisconnected", json!({"message":CLOSED}));
            }
        }));
        #[cfg(feature = "network")]
        if let Some(ep) = &session.endpoint {
            let auth = session.client.request("auth", json!({"token":ep.token}))?;
            ep.check_auth(&auth)?;
        }
        let pong = match session.client.request("ping", json!({})) {
            Ok(pong) => pong,
            Err(e) => {
                // stderr and stdout run independently. Join before taking a
                // final exit code so a late keychain marker isn't lost.
                let state = session.client.shared.clone();
                drop(session);
                return Err(state.startup_error.lock().unwrap().take().unwrap_or(e));
            }
        };
        if pong["pong"] != true {
            return Err(INVALID.into());
        }
        let initial = session.client.request("state/get", json!({}))?;
        session.hidden = !test && !background && initial["settings"]["startMinimized"] == true;
        session.connect_on_start = launch_request(&initial, test, background);
        Ok(session)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.client.shared.close();
        #[cfg(feature = "network")]
        if let Some(socket) = &self.socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        if self.detached {
            // Only the writer owns stdin. Join it to commit prepared EOF, but
            // never join stdout/stderr readers kept open by a live daemon.
            if !self.workers.is_empty() {
                let _ = self.workers.remove(0).join();
            }
            return;
        }
        if let Some(child) = self.child.as_mut() {
            for _ in 0..if cfg!(feature = "network") { 1500 } else { 150 } {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

// Match the network binary's profile guard without relaxing it for test runs.
#[cfg(test)]
pub(crate) fn bundled_home(root: &Path) -> PathBuf {
    let root = root.canonicalize().expect("canonical temporary directory");
    if cfg!(feature = "network") {
        let app = private_dir(&root, "io.github.beargrandfather.boreallab.rust.network").unwrap();
        private_dir(&app, "Private").unwrap()
    } else {
        root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    const ID: &str = "0123456789abcdef0123456789abcdef";
    fn snapshot(r: u64) -> Value {
        let mut v = json!({"serverInstanceId":ID,"snapshotRevision":r,"profiles":[],"settings":{"closeToTray":true},
            "status":{"serverInstanceId":ID,"statusRevision":r,"state":"STOPPED","systemProxyActive":false,
                "tunActive":false,"runningAsService":false,
                "macNetwork":{"edition":"lab","systemProxy":false,"tun":false,"perApp":false}}});
        if cfg!(feature = "network") {
            v["status"]["macNetwork"] =
                json!({"edition":"release","tun":true,"systemProxy":true,"perApp":true});
        }
        v
    }
    #[test]
    fn login_respects_local_only_and_never_replays_tun_or_pending_cleanup() {
        let mut v = snapshot(1);
        v["profiles"] = json!([{"id": 7}]);
        assert_eq!(launch_request(&v, false, false), None);
        v["settings"]["autoConnect"] = json!(true);
        assert_eq!(launch_request(&v, false, false), Some(json!({})));
        v["settings"]["tunEnabled"] = json!(true);
        v["settings"]["systemProxyEnabled"] = json!(true);
        let expected = if cfg!(feature = "network") {
            json!({"macMode":"systemProxy"})
        } else {
            json!({})
        };
        assert_eq!(launch_request(&v, false, false), Some(expected));
        assert_eq!(launch_request(&v, true, false), None);
        assert_eq!(launch_request(&v, false, true), None);
        for k in [
            "proxyRecoveryPending",
            "coreCleanupPending",
            "macStopDeferred",
            "systemProxyWaiting",
        ] {
            v["status"][k] = json!(true);
            assert_eq!(launch_request(&v, false, false), None);
            v["status"][k] = json!(false);
        }
        v["status"]["lastError"] = json!("core_stop_timeout: core_restart_required");
        assert_eq!(launch_request(&v, false, false), None);
        v["status"]["lastError"] = json!("");
        v["profiles"] = json!([]);
        assert_eq!(launch_request(&v, false, false), None);
    }
    #[test]
    fn reject_privileged_and_network_test_calls() {
        for m in ["privilege/install", "privilege/uninstall"] {
            assert_eq!(allowed(m, false), cfg!(feature = "network"));
            assert!(!allowed(m, true));
        }
        for m in [
            "backup/preview",
            "backup/export",
            "backup/import",
            "core/exitBackground",
            "core/prepareBackground",
            "core/cancelBackground",
            "core/powerEvent",
            "auth",
            "ping",
            "none",
            "",
        ] {
            assert!(!allowed(m, false));
            assert!(!allowed(m, true));
        }
        for m in [
            "subscription/add",
            "subscription/importRaw",
            "import/text",
            "core/start",
            "sync/pull",
            "apps/syncLocalTool",
            "settings/update",
            "egress/inspect",
            "policy/testGroup",
            "urltest/batch",
        ] {
            assert!(allowed(m, false));
            assert!(!allowed(m, true));
        }
    }
    #[test]
    fn state_and_status_never_regress() {
        let mut o = Origin::default();
        assert!(!o.accepts("event/stateSync", &snapshot(10)).unwrap());
        assert!(o.snapshot(&snapshot(2), true).unwrap());
        assert!(
            o.accepts("event/coreState", &snapshot(6)["status"])
                .unwrap()
        );
        assert!(!o.accepts("event/stateSync", &snapshot(5)).unwrap());
        assert!(
            !o.accepts("event/coreState", &snapshot(3)["status"])
                .unwrap()
        );
        assert!(
            !o.accepts("event/coreState", &snapshot(1 << 53)["status"])
                .unwrap()
        );
        assert!(o.accepts("event/stateSync", &snapshot(6)).unwrap());
        let mut other = snapshot(9);
        other["serverInstanceId"] = json!("f".repeat(32));
        other["status"]["serverInstanceId"] = other["serverInstanceId"].clone();
        assert!(!o.accepts("event/stateSync", &other).unwrap());
        assert!(!o.accepts("event/coreDisconnected", &other).unwrap());
        assert_eq!(o.revision, 6);
        for key in ["systemProxyActive", "tunActive", "runningAsService"] {
            let mut s = snapshot(10);
            s["status"][key] = json!(true);
            if cfg!(feature = "network") {
                s["status"]["tunActive"] = json!(true);
                s["status"]["systemProxyActive"] = json!(true);
            }
            assert!(o.snapshot(&s, false).is_err());
        }
        let mut s = snapshot(10);
        s["status"]["macNetwork"]["edition"] = json!("unknown");
        assert!(o.snapshot(&s, false).is_err());
    }
    fn wait(state: &State, id: u64, method: &str) -> mpsc::Receiver<Reply> {
        let (response, rx) = mpsc::channel();
        state.pending.lock().unwrap().insert(
            id,
            Waiting {
                method: method.to_owned(),
                response,
            },
        );
        rx
    }
    #[test]
    fn dock_follows_accepted_transitions_and_clears_on_transport_loss() {
        static CHANGES: Mutex<Vec<bool>> = Mutex::new(Vec::new());
        let mut origin = Origin {
            background: true,
            on_running: Some(|running| CHANGES.lock().unwrap().push(running)),
            ..Default::default()
        };
        let mut start = snapshot(3);
        start["status"]["state"] = json!("RUNNING");
        // Reattaching to a background core can start with a running snapshot.
        assert!(origin.snapshot(&start, true).unwrap());
        assert!(origin.accepts("event/coreState", &start["status"]).unwrap());
        assert!(!origin.accepts("event/stateSync", &snapshot(2)).unwrap());
        let mut foreign = snapshot(9);
        foreign["status"]["serverInstanceId"] = json!("another");
        assert!(
            !origin
                .accepts("event/coreState", &foreign["status"])
                .unwrap()
        );
        assert_eq!(*CHANGES.lock().unwrap(), [true]);
        let mut ending = snapshot(4);
        ending["status"]["state"] = json!("STOPPING");
        assert!(
            origin
                .accepts("event/coreState", &ending["status"])
                .unwrap()
        );
        assert!(origin.accepts("event/stateSync", &snapshot(5)).unwrap());
        let mut next = snapshot(6);
        next["status"]["state"] = json!("RUNNING");
        assert!(origin.accepts("event/coreState", &next["status"]).unwrap());
        origin.set_running(false);
        assert_eq!(*CHANGES.lock().unwrap(), [true, false, true, false]);
    }
    #[test]
    fn out_of_order_acknowledgements_and_disconnect() {
        let s = State::default();
        let mut o = Origin::default();
        let emit: Events = Arc::new(|_, _| panic!("unexpected notification"));
        let one = wait(&s, 1, "profile/save");
        let two = wait(&s, 2, "state/get");
        let three = wait(&s, 3, "traffic/stats");
        let b = json!({"jsonrpc":"2.0","id":2,"result":snapshot(4)});
        s.receive(b.clone(), &mut o, &emit).unwrap();
        s.receive(b, &mut o, &emit).unwrap();
        assert_eq!(two.recv().unwrap().unwrap()["snapshotRevision"], 4);
        let mut older = snapshot(3);
        older["settings"]["closeToTray"] = json!(false);
        s.receive(
            json!({"jsonrpc":"2.0","id":1,"result":{"state":older}}),
            &mut o,
            &emit,
        )
        .unwrap();
        assert!(one.recv().unwrap().is_ok());
        assert!(s.close_to_tray.load(Ordering::Acquire));
        s.close();
        assert!(three.recv().unwrap().is_err());
        assert!(s.pending.lock().unwrap().is_empty());
    }
    #[test]
    fn large_replies_and_events_keep_the_original_allocation() {
        let state = State::default();
        let mut origin = Origin::default();
        assert!(origin.snapshot(&snapshot(1), true).unwrap());
        let (tx, rx) = mpsc::channel();
        let emit: Events = Arc::new(move |name, payload| {
            assert_eq!(name, "event/stats");
            tx.send(payload).unwrap();
        });
        let reply = wait(&state, 42, "connections/list");
        let response = json!({"jsonrpc":"2.0","id":42,"result":[{"host":"a".repeat(65536)}]});
        let address = response["result"][0]["host"].as_str().unwrap().as_ptr();
        state.receive(response, &mut origin, &emit).unwrap();
        let result = reply.try_recv().unwrap().unwrap();
        assert_eq!(address, result[0]["host"].as_str().unwrap().as_ptr());
        let event =
            json!({"jsonrpc":"2.0","method":"event/stats","params":{"data":"b".repeat(65536)}});
        let address = event["params"]["data"].as_str().unwrap().as_ptr();
        state.receive(event, &mut origin, &emit).unwrap();
        let payload = rx.try_recv().unwrap();
        assert_eq!(address, payload["data"].as_str().unwrap().as_ptr());
    }
    #[test]
    fn reserve_a_cancellation_slot() {
        let state = Arc::new(State::default());
        for id in 100..100 + LIMIT - 1 {
            let _ = wait(&state, id as u64, "state/get");
        }
        let (send, rx) = mpsc::sync_channel(1);
        let client = Client {
            shared: state.clone(),
            send,
        };
        assert!(client.request("state/get", json!({})).is_err());
        let join = thread::spawn(move || client.request("urltest/cancel", json!({})));
        let frame: Value =
            serde_json::from_slice(&rx.recv_timeout(Duration::from_secs(2)).unwrap()).unwrap();
        assert_eq!(frame["method"], "urltest/cancel");
        state.close();
        assert!(join.join().unwrap().is_err());
    }
    #[test]
    fn subscription_codes_preserve_only_safe_labels() {
        for code in [
            "subscription_busy",
            "subscription_timeout",
            "subscription_empty",
            "subscription_reload_failed",
            "subscription_preserved",
            "subscription_policy_conflict",
        ] {
            assert_eq!(safe_error(code), code);
            assert!(!safe_error(&format!("{code}: /private/example")).contains("private"));
        }
    }
    #[test]
    fn line_bounds_and_startup_errors() {
        assert_eq!(line(&mut &b"a\r\n"[..], 3).unwrap(), b"a");
        assert!(line(&mut &b"123"[..], 3).is_err());
        assert!(line(&mut &b"123\n"[..], 3).is_err());
        let s = State::default();
        s.stderr(b"mac_state_unlocking");
        assert!(s.unlocking.load(Ordering::Acquire));
        s.stderr(b"mac_state_unlocked");
        assert!(!s.unlocking.load(Ordering::Acquire));
        s.stderr(b"mac_state_invalid: detail");
        assert!(s.startup_error.lock().unwrap().is_none());
        s.stderr(b"mac_state_invalid");
        assert_eq!(
            s.startup_error.lock().unwrap().as_deref(),
            Some("mac_state_invalid")
        );
        assert_eq!(
            safe_error("controller_port_busy:native:1234: private data"),
            "controller_port_busy:native:1234"
        );
        assert!(!safe_error("local_port_busy:99999:secret").contains("secret"));
        assert!(!safe_error("https://example.invalid/token").contains("token"));
    }
    #[cfg(feature = "updater")]
    #[test]
    #[ignore = "requires packaged core with localhost-only sandbox"]
    fn bundled_update_disconnect() {
        check_packaged_disconnect(false);
        check_packaged_disconnect(true);
    }

    #[cfg(feature = "updater")]
    fn check_packaged_disconnect(background: bool) {
        use std::net::{TcpListener, TcpStream};
        let root = tempfile::tempdir().unwrap();
        let home = bundled_home(root.path());
        let resources = PathBuf::from(std::env::var_os("BARIUM_DESKTOP_RESOURCES").unwrap());
        let mut session = Session::start(&resources, &home, true, Arc::new(|_, _| {})).unwrap();
        let client = &session.client;
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let settings =
            json!({"mixedPort":addr.port(), "systemProxyEnabled":false, "tunEnabled":false});
        client
            .request(
                "settings/update",
                json!({
                    "fields":["mixedPort","systemProxyEnabled","tunEnabled"], "settings":settings
                }),
            )
            .unwrap();
        client
            .request("profile/select", json!({"profileId":1}))
            .unwrap();
        let initial = client.request("state/get", json!({})).unwrap();
        for key in ["systemProxyEnabled", "tunEnabled", "mixedPort"] {
            assert_eq!(initial["settings"][key], settings[key]);
        }
        let live = client.request("core/start", json!({})).unwrap();
        assert_eq!(live["status"]["state"], "RUNNING");
        assert_eq!(live["status"]["systemProxyActive"], false);
        assert_eq!(live["status"]["tunActive"], false);
        assert!(session.update_idle().is_err());
        // Complete only SOCKS5 method selection. Never send a destination.
        let mut sockets = Vec::new();
        for _ in 0..3 {
            let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            sock.write_all(&[5, 1, 0]).unwrap();
            let mut reply = [0; 2];
            sock.read_exact(&mut reply).unwrap();
            assert_eq!(reply, [5, 0]);
            sockets.push(sock);
        }
        // In a real handoff the original UI exits and launchd reaps its child.
        // This test owns the process, so reap it here even on an assertion failure.
        thread::scope(|scope| {
            if background {
                session.handoff_if(|| true).unwrap();
                let mut child = session.child.take().unwrap();
                drop(session);
                scope.spawn(move || {
                    for _ in 0..400 {
                        if let Some(code) = child.try_wait().unwrap() {
                            assert!(code.success());
                            return;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("test core did not exit");
                });
                session = Session::start(&resources, &home, false, Arc::new(|_, _| {})).unwrap();
                assert!(session.background());
                let current = session.client.request("state/get", json!({})).unwrap();
                assert_eq!(current["serverInstanceId"], initial["serverInstanceId"]);
                assert_eq!(current["status"]["state"], "RUNNING");
            }
            let endpoint = session.client.mcp("enable", |_| Ok(())).unwrap();
            let mcp = endpoint
                .as_str()
                .unwrap()
                .strip_prefix("http://")
                .unwrap()
                .strip_suffix("/mcp")
                .unwrap();
            assert!(TcpStream::connect(mcp).is_ok());
            session.shutdown_for_update().unwrap();
            assert!(session.client.closed());
            drop(session);
            assert!(TcpStream::connect(addr).is_err());
            assert!(TcpStream::connect(mcp).is_err());
        });
        for mut sock in sockets {
            assert!(match sock.read(&mut [0]) {
                Ok(0) => true,
                Err(err) => err.kind() == std::io::ErrorKind::ConnectionReset,
                _ => false,
            });
        }
        let next = Session::start(&resources, &home, true, Arc::new(|_, _| {})).unwrap();
        next.update_idle().unwrap();
        let after = next.client.request("state/get", json!({})).unwrap();
        assert_ne!(after["serverInstanceId"], initial["serverInstanceId"]);
        assert_eq!(after["settings"]["mixedPort"], addr.port());
        assert_eq!(after["settings"]["selectedProfileId"], 1);
        assert_eq!(next.client.mcp("status", |_| Ok(())).unwrap(), "");
    }

    #[test]
    #[ignore = "requires the packaged macOS Lab core in the offline sandbox"]
    fn bundled_workflows() {
        let root = tempfile::tempdir().unwrap();
        let home = bundled_home(root.path());
        let resources = PathBuf::from(std::env::var_os("BARIUM_DESKTOP_RESOURCES").unwrap());
        let events = Arc::new(AtomicUsize::new(0));
        let log = events.clone();
        let session = Session::start(
            &resources,
            &home,
            true,
            Arc::new(move |name, _| {
                if name == "event/stateSync" {
                    log.fetch_add(1, Ordering::AcqRel);
                }
            }),
        )
        .unwrap();
        assert!(Session::start(&resources, &home, true, Arc::new(|_, _| {})).is_err());
        let c = &session.client;
        let initial = c.request("state/get", json!({})).unwrap();
        assert_eq!(initial["status"]["state"], "STOPPED");
        assert_eq!(initial["status"]["systemProxyActive"], false);
        assert_eq!(initial["status"]["tunActive"], false);
        let group = &initial["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == 2)
            .unwrap();
        let edit = json!({"id":2,"baseRevision":group["editRevision"],"changes":{"name":"Offline Edited"}});
        c.request("group/edit", edit.clone()).unwrap();
        assert!(c.request("group/edit", edit).is_err());
        let saved = c
            .request(
                "profile/save",
                json!({"groupId":1,"name":"Synthetic","protocol":"HTTP",
            "config":{"protocol":"HTTP","server":"192.0.2.42","serverPort":8888}}),
            )
            .unwrap();
        let id = saved["profile"]["id"].as_u64().unwrap();
        assert_eq!(saved["state"]["profiles"].as_array().unwrap().len(), 4);
        c.request("profile/delete", json!({"profileId":id}))
            .unwrap();
        let saved = c
            .request(
                "policy/save",
                json!({"group":{"tag":"qa-selector","type":"selector",
            "memberRefs":["node:1","direct"],"selected":"node:1"}}),
            )
            .unwrap();
        let id = saved["group"]["id"].as_u64().unwrap();
        c.request("policy/delete", json!({"id":id})).unwrap();
        let rule=c.request("rule/save",json!({"name":"Offline rule","enabled":true,"domains":"docs.invalid","outbound":"direct"})).unwrap();
        let saved = rule["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "Offline rule")
            .unwrap();
        c.request("rule/delete", json!({"ruleId":saved["id"]}))
            .unwrap();
        c.request("settings/update",json!({"fields":["themeMode","closeToTray"],"settings":{"themeMode":"DARK","closeToTray":false}})).unwrap();
        assert!(!c.close_to_tray());
        for method in [
            "localPort/tools",
            "policy/list",
            "logs/recent",
            "traffic/stats",
            "urltest/cancel",
            "ruleset/list",
        ] {
            c.request(method, json!({"range":"day"}))
                .unwrap_or_else(|e| panic!("{method}: {e}"));
        }
        assert!(events.load(Ordering::Acquire) > 0);
        drop(session);
        let reopened = Session::start(&resources, &home, true, Arc::new(|_, _| {})).unwrap();
        let current = reopened.client.request("state/get", json!({})).unwrap();
        assert_ne!(initial["serverInstanceId"], current["serverInstanceId"]);
        assert_eq!(current["settings"]["themeMode"], "DARK");
        assert_eq!(current["profiles"].as_array().unwrap().len(), 3);
        assert_eq!(current["status"]["state"], "STOPPED");
    }
}
