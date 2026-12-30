//! Session-local, read-only MCP. No listener until explicitly enabled. The HTTP
//! task only owns a small allowlist of values, never a core client or a profile.
use super::{Client, Reply};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    net::Ipv4Addr,
    sync::{Arc, Mutex, atomic::Ordering},
    thread,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    runtime::Builder,
    sync::{Semaphore, oneshot},
};
use uuid::Uuid;

const ERROR: &str = "mac_mcp_unavailable";
const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
const MAX_BODY: usize = 16 * 1024;

#[derive(Default)]
struct Sample {
    state: &'static str,
    proxy: bool,
    tun: bool,
    recovery: bool,
    up: u64,
    down: u64,
    uploaded: u64,
    downloaded: u64,
    connections: u64,
}
impl Sample {
    fn status(&mut self, value: &Value) {
        let state = match value["state"].as_str() {
            Some("STOPPED") => "STOPPED",
            Some("STARTING") => "STARTING",
            Some("RUNNING") => "RUNNING",
            Some("STOPPING") => "STOPPING",
            _ => "UNKNOWN",
        };
        if state != "RUNNING" || self.state != "RUNNING" {
            *self = Self::default();
        }
        self.state = state;
        self.proxy = value["systemProxyActive"] == true;
        self.tun = value["tunActive"] == true;
        self.recovery = [
            "systemProxyWaiting",
            "proxyRecoveryPending",
            "macStopDeferred",
            "coreCleanupPending",
        ]
        .iter()
        .any(|&key| value[key] == true);
    }
    fn traffic(&mut self, value: &Value) {
        if self.state != "RUNNING" {
            return;
        }
        let counter = |key: &str| value[key].as_u64().unwrap_or(0);
        self.up = counter("uplinkRate");
        self.down = counter("downlinkRate");
        self.uploaded = counter("uplinkTotal");
        self.downloaded = counter("downlinkTotal");
        self.connections = counter("activeConnections");
    }
    fn call(&self, name: &str) -> Option<Value> {
        Some(match name {
            "radium_status" => json!({
                "state": self.state, "systemProxyActive": self.proxy, "tunActive": self.tun,
                "networkRecoveryPending": self.recovery, "activeConnections": self.connections
            }),
            "radium_traffic" => json!({
                "uploadBytesPerSecond": self.up, "downloadBytesPerSecond": self.down,
                "uploadedBytes": self.uploaded, "downloadedBytes": self.downloaded
            }),
            _ => return None,
        })
    }
}

type Shared = Arc<Mutex<Sample>>;
type Body = Full<Bytes>;
#[derive(Default)]
pub(super) struct Service {
    sample: Shared,
    active: Mutex<ListenerSlot>,
}

#[derive(Default)]
struct ListenerSlot {
    current: Option<Listener>,
    closing: bool,
}
impl Service {
    pub(super) fn status(&self, data: &Value) {
        self.sample.lock().unwrap().status(data);
    }
    pub(super) fn traffic(&self, data: &Value) {
        self.sample.lock().unwrap().traffic(data);
    }
    pub(super) fn stop(&self) -> bool {
        let listener = {
            let mut slot = self.active.lock().unwrap();
            if slot.closing {
                return false;
            }
            let Some(listener) = slot.current.take() else {
                return true;
            };
            slot.closing = true;
            listener
        };
        // Join outside the state lock. Do not allow a second listener to
        // start, or report "off", until the loopback socket is released.
        drop(listener);
        self.active.lock().unwrap().closing = false;
        true
    }
}

impl Client {
    pub(crate) fn mcp(&self, action: &str, copy: impl FnOnce(&str) -> Result<(), String>) -> Reply {
        let service = &self.shared.mcp;
        if action == "disable" {
            return if service.stop() {
                Ok(json!(""))
            } else {
                Err(ERROR.into())
            };
        }
        let _finished;
        let mut slot = service.active.lock().unwrap();
        if slot.closing || self.closed() || self.shared.draining.load(Ordering::Acquire) {
            return Err(ERROR.into());
        }
        let active = &mut slot.current;
        if active
            .as_ref()
            .is_some_and(|s| s.task.as_ref().is_none_or(|t| t.is_finished()))
        {
            _finished = active.take();
        }
        match action {
            "status" => (),
            "enable" if active.is_none() => {
                *active = Some(Listener::start(service.sample.clone()).map_err(|_| ERROR)?);
            }
            "enable" => (),
            "rotate" => {
                let service = active.as_ref().ok_or(ERROR)?;
                *service.auth.token.lock().unwrap() = new_token();
            }
            "copy-config" | "copy-token" => {
                let service = active.as_ref().ok_or(ERROR)?;
                let endpoint = service.auth.endpoint();
                let token = service.auth.token.lock().unwrap().clone();
                let text = if action == "copy-token" {
                    token
                } else {
                    serde_json::to_string_pretty(&json!({
                        "mcpServers": {"radium": {
                            "type": "http", "url": endpoint,
                            "headers": {"Authorization": format!("Bearer {token}")}
                        }}
                    }))
                    .map_err(|_| ERROR)?
                };
                // Do not hold the lifecycle lock while waiting on AppKit. The
                // native clipboard receives the secret directly, never the DOM.
                drop(slot);
                copy(&text)?;
                return Ok(json!(endpoint));
            }
            _ => return Err(ERROR.into()),
        }
        Ok(json!(
            active
                .as_ref()
                .map(|s| s.auth.endpoint())
                .unwrap_or_default()
        ))
    }
}

fn new_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}
struct Access {
    host: String,
    token: Mutex<String>,
    sample: Shared,
}
impl Access {
    fn endpoint(&self) -> String {
        format!("http://{}/mcp", self.host)
    }
    fn authorized(&self, auth: &str) -> bool {
        let Some(token) = auth.strip_prefix("Bearer ") else {
            return false;
        };
        let expected = self.token.lock().unwrap();
        token.len() == expected.len()
            && token
                .bytes()
                .zip(expected.bytes())
                .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
                == 0
    }
}
struct Listener {
    auth: Arc<Access>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<thread::JoinHandle<()>>,
}
impl Listener {
    fn start(sample: Shared) -> std::io::Result<Self> {
        let rt = Builder::new_current_thread().enable_all().build()?;
        let listener = rt.block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        let auth = Arc::new(Access {
            host: listener.local_addr()?.to_string(),
            token: Mutex::new(new_token()),
            sample,
        });
        let (stop, stopped) = oneshot::channel();
        let access = auth.clone();
        let task = thread::Builder::new()
            .name("radium-mcp".into())
            .spawn(move || {
                let handle = rt.spawn(serve(listener, access));
                // Dropping the runtime also closes outstanding or half-read requests.
                rt.block_on(async {
                    let _ = stopped.await;
                    handle.abort();
                });
            })?;
        Ok(Self {
            auth,
            stop: Some(stop),
            task: Some(task),
        })
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        // Wait for the loopback socket to close before reporting "Off".
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}
async fn serve(listener: TcpListener, access: Arc<Access>) {
    let slots = Arc::new(Semaphore::new(8));
    loop {
        let Ok(permit) = slots.clone().acquire_owned().await else {
            break;
        };
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let auth = access.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req| {
                let auth = auth.clone();
                async move { Ok::<_, Infallible>(handle(req, auth).await) }
            });
            let http = http1::Builder::new()
                .keep_alive(false)
                .max_buf_size(16 * 1024)
                .serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(Duration::from_secs(6), http).await;
        });
    }
}

fn response(status: StatusCode, data: Option<Value>) -> Response<Body> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    if status == StatusCode::UNAUTHORIZED {
        builder = builder.header(header::WWW_AUTHENTICATE, "Bearer");
    }
    if status == StatusCode::METHOD_NOT_ALLOWED {
        builder = builder.header(header::ALLOW, "POST");
    }
    if data.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    builder
        .body(Full::new(
            data.map_or_else(Bytes::new, |v| Bytes::from(v.to_string())),
        ))
        .unwrap()
}
fn single_header<'a>(headers: &'a hyper::HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}
async fn handle(req: Request<Incoming>, access: Arc<Access>) -> Response<Body> {
    let (head, body) = req.into_parts();
    let headers = &head.headers;
    let reject = |status| response(status, None);
    if head.uri.path_and_query().map(|p| p.as_str()) != Some("/mcp")
        || head.uri.authority().is_some()
    {
        return reject(StatusCode::NOT_FOUND);
    }
    // This endpoint is for native clients. No cross-origin or browser access.
    if single_header(headers, "host") != Some(access.host.as_str())
        || headers.contains_key(header::ORIGIN)
    {
        return reject(StatusCode::FORBIDDEN);
    }
    let auth = single_header(headers, "authorization").unwrap_or_default();
    if !access.authorized(auth) {
        return reject(StatusCode::UNAUTHORIZED);
    }
    if head.method != Method::POST {
        return reject(StatusCode::METHOD_NOT_ALLOWED);
    }
    if headers.contains_key("mcp-protocol-version")
        && !single_header(headers, "mcp-protocol-version").is_some_and(|v| VERSIONS.contains(&v))
    {
        return reject(StatusCode::BAD_REQUEST);
    }
    if !single_header(headers, "content-type").is_some_and(|s| {
        s.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json")
    }) {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Ok(body) = Limited::new(body, MAX_BODY).collect().await else {
        return reject(StatusCode::PAYLOAD_TOO_LARGE);
    };
    if !access.authorized(auth) {
        return reject(StatusCode::UNAUTHORIZED);
    }
    let Ok(input) = serde_json::from_slice::<Value>(&body.to_bytes()) else {
        return response(
            StatusCode::BAD_REQUEST,
            Some(rpc_error(&Value::Null, -32700, "Parse error")),
        );
    };
    match dispatch(&input, &access.sample.lock().unwrap()) {
        Some(reply) => response(StatusCode::OK, Some(reply)),
        None => reject(StatusCode::ACCEPTED),
    }
}

fn rpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
fn tool(name: &str, description: &str) -> Value {
    json!({
        "name":name, "description":description,
        "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
    })
}
// Stateless Streamable HTTP. No user-supplied command, path, destination,
// expression, or RPC name is forwarded to the proxy core.
fn dispatch(input: &Value, sample: &Sample) -> Option<Value> {
    let invalid = || rpc_error(&Value::Null, -32600, "Invalid Request");
    if input["jsonrpc"] != "2.0" || !input["method"].is_string() {
        return Some(invalid());
    }
    let id = input.get("id")?;
    if !id.is_string() && !id.is_i64() && !id.is_u64() {
        return Some(invalid());
    }
    let params = &input["params"];
    if input.get("params").is_some() && !params.is_object() {
        return Some(rpc_error(id, -32602, "Invalid params"));
    }
    let result = match input["method"].as_str()? {
        "initialize" => {
            let Some(version) = params["protocolVersion"].as_str() else {
                return Some(rpc_error(id, -32602, "Missing protocolVersion"));
            };
            json!({
                "protocolVersion":if VERSIONS.contains(&version){version}else{VERSIONS[0]},
                "capabilities":{"tools":{"listChanged":false}},
                "serverInfo":{"name":"Radium","version":env!("CARGO_PKG_VERSION")}
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools":[
            tool("radium_status","Read the proxy and TUN state, network recovery status and active connection count."),
            tool("radium_traffic","Read current upload and download rates and session totals in bytes.")
        ]}),
        "tools/call" => {
            if params
                .get("arguments")
                .is_some_and(|v| !v.as_object().is_some_and(|m| m.is_empty()))
            {
                return Some(rpc_error(id, -32602, "This tool takes no arguments"));
            }
            let Some(data) = sample.call(params["name"].as_str().unwrap_or_default()) else {
                return Some(rpc_error(id, -32602, "Unknown tool"));
            };
            json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data,"isError":false})
        }
        _ => return Some(rpc_error(id, -32601, "Method not found")),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::State;
    use std::{
        io::{self, BufRead, BufReader, Write},
        net::{SocketAddr, TcpStream},
        sync::mpsc,
    };

    fn client() -> Client {
        let (send, _rx) = mpsc::sync_channel(1);
        Client {
            shared: Arc::new(State::default()),
            send,
        }
    }
    fn run(c: &Client, action: &str) -> Value {
        c.mcp(action, |_| panic!("unexpected clipboard use"))
            .unwrap()
    }
    fn token(c: &Client) -> String {
        let mut value = String::new();
        c.mcp("copy-token", |s| {
            value.push_str(s);
            Ok(())
        })
        .unwrap();
        value
    }
    fn send(addr: SocketAddr, method: &str, path: &str, headers: &str, body: &str) -> (u16, Value) {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        read_response(BufReader::new(stream)).unwrap()
    }

    // All replies here use a fixed-length body. When a request is rejected
    // before the body is read, macOS may reset the socket after the complete
    // response. Waiting for EOF would turn that response into a spurious error.
    fn read_response(mut input: impl BufRead) -> io::Result<(u16, Value)> {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if input.read_line(&mut head)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            assert!(head.len() <= 16 * 1024);
        }
        let code = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        let head = head.to_ascii_lowercase();
        assert!(head.lines().any(|line| line == "cache-control: no-store"));
        let mut lengths = head
            .lines()
            .filter_map(|line| line.strip_prefix("content-length:"));
        let len: usize = lengths
            .next()
            .expect("fixed-length reply")
            .trim()
            .parse()
            .unwrap();
        assert!(lengths.next().is_none() && len <= MAX_BODY);
        let mut data = vec![0; len];
        input.read_exact(&mut data)?;
        let value = if data.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&data)?
        };
        Ok((code, value))
    }

    #[test]
    fn loopback_response_requires_complete_headers_and_declared_body() {
        let mut data = b"HTTP/1.1 401 Unauthorized\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\nnext".as_slice();
        assert_eq!(read_response(&mut data).unwrap(), (401, Value::Null));
        assert_eq!(data, b"next");
        for incomplete in [
            b"HTTP/1.1 200 OK\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 3\r\n\r\n{}",
        ] {
            assert_eq!(
                read_response(incomplete).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }

    fn post(addr: SocketAddr, token: &str, input: Value) -> (u16, Value) {
        send(
            addr,
            "POST",
            "/mcp",
            &format!("Authorization: Bearer {token}\r\n"),
            &input.to_string(),
        )
    }
    fn start(c: &Client) -> SocketAddr {
        assert_eq!(run(c, "status"), "");
        let url = run(c, "enable");
        assert_eq!(run(c, "enable"), url);
        let a: SocketAddr = url
            .as_str()
            .unwrap()
            .strip_prefix("http://")
            .unwrap()
            .strip_suffix("/mcp")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(a.ip(), Ipv4Addr::LOCALHOST);
        a
    }
    #[test]
    fn repeated_restarts_release_the_listener_and_forget_its_token() {
        let c = client();
        let mut last = String::new();
        for _ in 0..4 {
            let addr = start(&c);
            let next = token(&c);
            assert!(next != last);
            last = next;
            run(&c, "disable");
            assert!(TcpStream::connect(addr).is_err());
            assert_eq!(run(&c, "status"), "");
        }
    }
    #[test]
    fn loopback_tools_never_share_user_supplied_text() {
        let c = client();
        let a = start(&c);
        let key = token(&c);
        let init = json!({"jsonrpc":"2.0","method":"initialize","id":0,"params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}});
        let (code, r) = post(a, &key, init);
        assert_eq!(code, 200);
        assert_eq!(r["result"]["protocolVersion"], VERSIONS[0]);
        assert_eq!(r["result"]["capabilities"]["tools"]["listChanged"], false);
        assert_eq!(
            post(
                a,
                &key,
                json!({"jsonrpc":"2.0","method":"notifications/initialized"})
            ),
            (202, Value::Null)
        );
        let (_, tools) = post(
            a,
            &key,
            json!({"jsonrpc":"2.0","method":"tools/list","id":1}),
        );
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 2);
        c.shared.mcp.status(&json!({"state":"RUNNING","systemProxyActive":true,"tunActive":true,
            "activeProfileName":"private-name","serverInstanceId":"private-instance","lastError":"private-error"}));
        c.shared.mcp.traffic(&json!({"uplinkRate":1234,"downlinkRate":4567,"uplinkTotal":890,"downlinkTotal":56789,"activeConnections":9,
            "extra":"private-subscription"}));
        let call = |name: &str| {
            post(a,&key,json!({"jsonrpc":"2.0","method":"tools/call","id":"x","params":{"name":name,"arguments":{}}})).1
        };
        let status = call("radium_status");
        assert_eq!(status["result"]["structuredContent"]["tunActive"], true);
        assert_eq!(
            status["result"]["structuredContent"]["activeConnections"],
            9
        );
        assert!(!status.to_string().contains("private-"));
        let stats = call("radium_traffic");
        assert_eq!(
            stats["result"]["structuredContent"]["uploadBytesPerSecond"],
            1234
        );
        assert!(!stats.to_string().contains("private-"));
        assert_eq!(call("core/stop")["error"]["code"], -32602);
        assert_eq!(
            post(
                a,
                &key,
                json!({"jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"radium_status","arguments":{"extra":true}}})
            )
            .1["error"]["code"],
            -32602
        );
        c.shared.mcp.status(&json!({"state":"STOPPED"}));
        c.shared.mcp.traffic(&json!({"uplinkRate":42}));
        assert_eq!(
            call("radium_traffic")["result"]["structuredContent"]["uploadBytesPerSecond"],
            0
        );
        assert_eq!(
            call("radium_status")["result"]["structuredContent"]["activeConnections"],
            0
        );
        let mut config = String::new();
        let reply = c
            .mcp("copy-config", |s| {
                config = s.into();
                Ok(())
            })
            .unwrap();
        assert!(!reply.to_string().contains(&key));
        let v: Value = serde_json::from_str(&config).unwrap();
        assert_eq!(v["mcpServers"]["radium"]["url"], reply);
        assert!(v["mcpServers"]["radium"]["headers"]["Authorization"] == format!("Bearer {key}"));
        run(&c, "disable");
        assert_eq!(run(&c, "status"), "");
        assert!(TcpStream::connect(a).is_err());
        assert!(c.mcp("copy-token", |_| panic!("off")).is_err());
    }
    #[test]
    fn loopback_access_control_rotation_and_shutdown() {
        let c = client();
        let a = start(&c);
        let key = token(&c);
        let ping = json!({"jsonrpc":"2.0","method":"ping","id":7});
        let auth = format!("Authorization: Bearer {key}\r\n");
        assert_eq!(post(a, "wrong", ping.clone()).0, 401);
        assert_eq!(send(a, "POST", "/mcp", "", "{}").0, 401);
        assert_eq!(
            send(a, "POST", "/mcp", &format!("{auth}{auth}"), "{}").0,
            401
        );
        assert_eq!(
            send(
                a,
                "POST",
                "/mcp",
                &format!("{auth}Origin: https://example.org\r\n"),
                "{}"
            )
            .0,
            403
        );
        assert_eq!(
            send(
                a,
                "POST",
                "/mcp",
                &format!("{auth}MCP-Protocol-Version: invalid\r\n"),
                "{}"
            )
            .0,
            400
        );
        assert_eq!(send(a, "GET", "/mcp", &auth, "").0, 405);
        assert_eq!(send(a, "POST", "/mcp?token=x", &auth, "").0, 404);
        assert_eq!(send(a, "POST", "/mcp", &auth, "{").0, 400);
        assert_eq!(
            send(a, "POST", "/mcp", &auth, &" ".repeat(MAX_BODY + 1)).0,
            413
        );
        assert_eq!(post(a, &key, ping.clone()).1["id"], 7);
        run(&c, "rotate");
        assert_eq!(post(a, &key, ping.clone()).0, 401);
        assert_eq!(post(a, &token(&c), ping).0, 200);
        let _half_open = TcpStream::connect(a).unwrap();
        c.shared.close();
        assert!(TcpStream::connect(a).is_err());
        assert!(c.mcp("enable", |_| Ok(())).is_err());
    }
}
