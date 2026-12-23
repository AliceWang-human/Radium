use serde::Serialize;
use serde_json::Value;
use std::time::{Duration, Instant};

pub(crate) const REQUESTS: &str = include_str!("../fixtures/requests.jsonl");
pub(crate) const INVALID: &str = "核心响应格式无效";
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    #[default]
    Starting,
    Ready,
    Stopped,
    Error,
}

#[derive(Clone, Serialize)]
pub struct Log {
    level: &'static str,
    message: &'static str,
}

// Only a projection crosses the IPC boundary. In particular, never forward
// application settings, daemon errors, log text or configuration objects.
#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub phase: Phase,
    pub pid: Option<u32>,
    pub version: String,
    pub instance_id: String,
    pub revision: u64,
    pub nodes: usize,
    pub groups: usize,
    pub rules: usize,
    logs: Vec<Log>,
    pub error: Option<&'static str>,
}

impl Snapshot {
    pub fn unavailable() -> Self {
        let mut view = Self::default();
        view.finish(Some("实验核心未能启动，请检查 Lab 应用包"));
        view
    }

    fn log(&mut self, level: &'static str, message: &'static str) {
        if self.logs.len() == 80 {
            self.logs.remove(0);
        }
        self.logs.push(Log { level, message });
    }

    pub(crate) fn finish(&mut self, error: Option<&'static str>) {
        self.pid = None;
        self.error = error;
        self.phase = if let Some(message) = error {
            self.log("error", message);
            Phase::Error
        } else {
            Phase::Stopped
        };
    }
}

type Result<T> = std::result::Result<T, &'static str>;

fn check_status(status: &Value) -> Result<()> {
    let drivers = &status["macNetwork"];
    if drivers["edition"] != "lab"
        || drivers["perApp"] != false
        || drivers["systemProxy"] != false
        || drivers["tun"] != false
        || status["state"] != "STOPPED"
        || status["systemProxyActive"] != false
        || status["tunActive"] != false
        || status["runningAsService"] != false
    {
        return Err("检测到非 Lab 核心或网络已启用，已停止会话");
    }
    Ok(())
}

fn version(value: &Value) -> Result<String> {
    // Keep only the numeric sing-box version; ignore untrusted build details.
    let text = value
        .as_str()
        .and_then(|s| s.strip_prefix("sing-box "))
        .ok_or(INVALID)?;
    let number = text.split_ascii_whitespace().next().ok_or(INVALID)?;
    if number.len() > 24
        || number.split('.').count() != 3
        || !number
            .split('.')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(INVALID);
    }
    Ok(format!("sing-box {number}"))
}

#[derive(Clone)]
struct Counts {
    id: String,
    revision: u64,
    nodes: usize,
    groups: usize,
    rules: usize,
}

impl Counts {
    fn parse(state: &Value) -> Result<Self> {
        let status = &state["status"];
        check_status(status)?;
        let id = state["serverInstanceId"].as_str().ok_or(INVALID)?;
        let revision = state["snapshotRevision"].as_u64().ok_or(INVALID)?;
        if id.len() != 32
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || status["serverInstanceId"] != id
            || status["statusRevision"] != revision
            || revision > (1 << 53) - 1
        {
            return Err(INVALID);
        }
        let count = |key: &str| state[key].as_array().map(Vec::len).ok_or(INVALID);
        Ok(Self {
            id: id.to_owned(),
            revision,
            nodes: count("profiles")?,
            groups: count("groups")?,
            rules: count("rules")?,
        })
    }

    fn apply(self, view: &mut Snapshot) {
        if !view.instance_id.is_empty()
            && (view.instance_id != self.id || self.revision <= view.revision)
        {
            return;
        }
        view.instance_id = self.id;
        view.revision = self.revision;
        view.nodes = self.nodes;
        view.groups = self.groups;
        view.rules = self.rules;
    }
}

// Request IDs are single-use within this connection. Only state/get establishes
// an instance. Notifications and late replies cannot select a different writer.
pub(crate) struct Protocol {
    pub view: Snapshot,
    deadline: Option<Instant>,
    stream: bool,
    early: Option<Counts>,
}

impl Protocol {
    pub fn new(pid: u32, now: Instant) -> Self {
        Self {
            view: Snapshot {
                pid: Some(pid),
                ..Snapshot::default()
            },
            deadline: Some(now + TIMEOUT),
            stream: false,
            early: None,
        }
    }

    pub fn marker(&mut self, line: &[u8], now: Instant) {
        if !self.view.version.is_empty() {
            return;
        }
        match line {
            b"mac_state_unlocking" => self.deadline = None,
            b"mac_state_unlocked" if self.deadline.is_none() => self.deadline = Some(now + TIMEOUT),
            _ => (),
        }
    }

    pub fn expired(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|end| now >= end)
    }

    // True only for the first valid pong, authorizing the other two reads.
    pub fn receive(&mut self, frame: &Value, now: Instant) -> Result<bool> {
        if frame["jsonrpc"] != "2.0" {
            return Err(INVALID);
        }
        if let Some(method) = frame.get("method") {
            if frame.get("id").is_some() {
                return Err(INVALID);
            }
            self.notify(method.as_str().ok_or(INVALID)?, &frame["params"])?;
            return Ok(false);
        }
        let id = frame["id"].as_u64().ok_or(INVALID)?;
        let waiting_ping = self.view.version.is_empty();
        let pending = match id {
            1 => waiting_ping,
            2 => !waiting_ping && !self.stream,
            3 => !waiting_ping && self.view.instance_id.is_empty(),
            _ => false,
        };
        if !pending {
            return Ok(false);
        }
        if !frame["error"].is_null() {
            return Err("核心拒绝了只读请求");
        }
        let result = &frame["result"];
        match id {
            1 if result["pong"] == true => {
                self.view.version = version(&result["version"])?;
                self.view.log("info", "已收到核心握手响应");
                self.deadline = Some(now + TIMEOUT);
                return Ok(true);
            }
            2 if result["enabled"] == true => {
                self.stream = true;
                self.view.log("info", "已订阅核心日志，仅显示级别");
            }
            3 => {
                Counts::parse(result)?.apply(&mut self.view);
                if let Some(update) = self.early.take() {
                    update.apply(&mut self.view);
                }
                self.view.log("info", "已读取合成数据，代理和 TUN 均未启用");
            }
            _ => return Err(INVALID),
        }
        if self.stream && !self.view.instance_id.is_empty() {
            self.view.phase = Phase::Ready;
            self.deadline = None;
        }
        Ok(false)
    }

    fn notify(&mut self, method: &str, data: &Value) -> Result<()> {
        if !self.view.instance_id.is_empty()
            && matches!(method, "event/stateSync" | "event/coreState")
            && data["serverInstanceId"] != self.view.instance_id
        {
            return Ok(());
        }
        match method {
            "event/stateSync" => {
                let next = Counts::parse(data)?;
                if self.view.instance_id.is_empty() {
                    if self
                        .early
                        .as_ref()
                        .is_none_or(|old| old.revision < next.revision)
                    {
                        self.early = Some(next);
                    }
                } else {
                    next.apply(&mut self.view);
                }
            }
            "event/coreState" => check_status(data)?,
            "event/log" => {
                let level = match data["level"].as_i64().ok_or(INVALID)? {
                    ..=2 => "error",
                    3 => "warn",
                    _ => "info",
                };
                self.view.log(level, "收到核心日志，正文已隐藏");
            }
            _ => (),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn replay() -> Vec<Value> {
        include_str!("../fixtures/replay.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn requests_can_only_ping_subscribe_and_read() {
        let sent: Vec<Value> = REQUESTS
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            sent,
            vec![
                json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}),
                json!({"jsonrpc":"2.0","id":2,"method":"logs/setStream","params":{"enabled":true}}),
                json!({"jsonrpc":"2.0","id":3,"method":"state/get","params":{}}),
            ]
        );
        assert!(REQUESTS.ends_with('\n'));
    }

    #[test]
    fn recorded_handshake_out_of_order_duplicate_and_early_notification() {
        let now = Instant::now();
        let mut p = Protocol::new(12, now);
        let rows = replay();
        assert!(!p.receive(&rows[2], now).unwrap()); // not sent yet
        assert!(p.view.instance_id.is_empty());
        assert!(p.receive(&rows[0], now).unwrap());
        assert!(!p.receive(&rows[0], now).unwrap());
        for i in [3, 2, 2, 4] {
            assert!(!p.receive(&rows[i], now).unwrap());
        }
        assert_eq!(p.view.phase, Phase::Starting);
        assert!(!p.receive(&rows[1], now).unwrap());
        assert_eq!(p.view.phase, Phase::Ready);
        assert_eq!(p.view.version, "sing-box 1.14.6");
        assert_eq!(p.view.revision, 2);
        assert_eq!((p.view.nodes, p.view.groups, p.view.rules), (3, 2, 1));
        assert!(!p.expired(now + TIMEOUT));
    }

    #[test]
    fn stale_state_or_wrong_instance_cannot_roll_back_or_hijack_view() {
        let now = Instant::now();
        let mut p = Protocol::new(9, now);
        let rows = replay();
        for frame in &rows {
            p.receive(frame, now).unwrap();
        }
        let mut change = rows[3].clone();
        let state = &mut change["params"];
        state["profiles"] = json!([]);
        for (id, rev) in [('a', 1), ('a', 2), ('b', 99), ('a', 3)] {
            let body = &mut change["params"];
            body["serverInstanceId"] = json!(id.to_string().repeat(32));
            body["status"]["serverInstanceId"] = body["serverInstanceId"].clone();
            body["snapshotRevision"] = json!(rev);
            body["status"]["statusRevision"] = json!(rev);
            p.receive(&change, now).unwrap();
            assert_eq!(p.view.nodes, if rev == 3 { 0 } else { 3 });
        }
        assert_eq!(p.view.revision, 3);
    }

    #[test]
    fn release_service_active_or_incomplete_status_is_rejected() {
        let now = Instant::now();
        for (pointer, bad) in [
            ("/status/macNetwork/edition", json!("release")),
            ("/status/state", json!("RUNNING")),
            ("/status/macNetwork/tun", json!(true)),
            ("/status/macNetwork/systemProxy", json!(true)),
            ("/status/tunActive", json!(true)),
            ("/status/systemProxyActive", json!(true)),
            ("/status/runningAsService", json!(true)),
            ("/status/statusRevision", json!(100)),
            ("/serverInstanceId", json!("other")),
            ("/groups", Value::Null),
        ] {
            let mut p = Protocol::new(9, now);
            let mut frames = replay();
            *frames[2]["result"].pointer_mut(pointer).unwrap() = bad;
            for row in &frames[..2] {
                p.receive(row, now).unwrap();
            }
            assert!(p.receive(&frames[2], now).is_err(), "accepted {pointer}");
            assert_ne!(p.view.phase, Phase::Ready);
        }
    }

    #[test]
    fn data_and_log_text_never_cross_the_bridge_and_ring_is_capped() {
        let now = Instant::now();
        let mut p = Protocol::new(8, now);
        let mut rows = replay();
        rows[2]["result"]["settings"] = json!({"token":"private"});
        rows[2]["result"]["profiles"][0] = json!({"url":"private"});
        rows[4]["params"]["message"] = json!("private");
        for frame in &rows {
            p.receive(frame, now).unwrap();
        }
        for _ in 0..200 {
            p.receive(&rows[4], now).unwrap();
        }
        let view = serde_json::to_value(&p.view).unwrap();
        assert_eq!(view["logs"].as_array().unwrap().len(), 80);
        assert_eq!(view["logs"][0]["level"], "warn");
        assert!(!view.to_string().contains("private"));
    }

    #[test]
    fn unlock_only_pauses_pending_ping() {
        let mut t = Instant::now();
        let mut p = Protocol::new(8, t);
        assert!(p.expired(t + TIMEOUT));
        p.marker(b"mac_state_unlocking", t);
        t += Duration::from_secs(90);
        assert!(!p.expired(t));
        p.marker(b"mac_state_unlocked", t);
        assert!(!p.expired(t));
        assert!(p.expired(t + TIMEOUT));
        p.receive(&replay()[0], t).unwrap();
        p.marker(b"mac_state_unlocking", t);
        assert!(p.expired(t + TIMEOUT));
    }

    #[test]
    fn malformed_responses_rpc_errors_and_unsolicited_handoff_fail_closed() {
        let t = Instant::now();
        for bad in [
            json!({"id":1,"result":true}),
            json!({"jsonrpc":"2.0","id":1,"error":{"message":"private"}}),
            json!({"jsonrpc":"2.0","id":1,"result":{"pong":true,"version":"private"}}),
            json!({"jsonrpc":"2.0","id":42,"method":"core/prepareBackground"}),
        ] {
            let mut p = Protocol::new(1, t);
            let error = p.receive(&bad, t).unwrap_err();
            assert!(!error.contains("private"));
            assert_ne!(p.view.phase, Phase::Ready);
        }
    }
}
