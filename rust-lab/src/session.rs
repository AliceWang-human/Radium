use crate::Snapshot;
use crate::protocol::{INVALID, Protocol, REQUESTS};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const CLOSED: &str = "核心意外退出或通信中断";
const MAX_FRAME: u64 = 65 << 20;
const TICK: Duration = Duration::from_millis(50);
const SEED: &[u8] = include_bytes!("../fixtures/seed.json");

pub struct Session {
    _lock: File,
    view: Arc<Mutex<Snapshot>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Session {
    /// Both paths are supplied by the native host, never by the webview.
    pub fn start(resources: &Path, private_cache: &Path) -> io::Result<Self> {
        fs::create_dir_all(private_cache)?;
        if !fs::symlink_metadata(private_cache)?.is_dir() {
            return Err(io::Error::other("Invalid Lab cache"));
        }
        let lock = File::open(private_cache)?;
        lock.try_lock()?;
        let rules = resources.join("rulesets");
        let core = resources.join("bin/boreal-lab-core");
        if !rules.is_dir() || !core.is_file() || core.is_symlink() {
            return Err(io::Error::other("Missing Lab resources"));
        }

        let home = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .prefix("barium-rust-lab-")
            .tempdir()?;
        let data = home.path().join("Library/Application Support/Boreal Lab");
        fs::create_dir_all(&data)?;
        // Stage only the embedded synthetic fixture, before Go takes ownership.
        // The daemon itself migrates it to the device-bound storage format.
        fs::write(data.join("hacbox-state.json"), SEED)?;
        let child = Command::new(core)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", home.path())
            .env("CFFIXED_USER_HOME", home.path())
            .env("TMPDIR", home.path())
            .current_dir(home.path())
            .arg("--stdio")
            .arg("--data-dir")
            .arg(data)
            .arg("--ruleset-dir")
            .arg(rules)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut child = OwnedCore(child);
        let mut protocol = Protocol::new(child.0.id(), Instant::now());
        let view = Arc::new(Mutex::new(protocol.view.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let published = view.clone();
        let cancel = stop.clone();
        let worker = thread::Builder::new()
            .name("lab-stdio".into())
            .spawn(move || {
                let result = serve(&mut child.0, &mut protocol, &published, &cancel);
                drop(child);
                drop(home);
                published.lock().unwrap().finish(result.err());
            })?;
        Ok(Self {
            _lock: lock,
            view,
            stop,
            worker: Some(worker),
        })
    }

    pub fn snapshot(&self) -> Snapshot {
        self.view.lock().unwrap().clone()
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// Closing stdin is the Lab shutdown protocol. Reap even on malformed frames,
// startup errors and unwinding. Never address a process by a stored PID.
struct OwnedCore(Child);
impl Drop for OwnedCore {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        for _ in 0..100 {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

enum Input {
    Frame(Vec<u8>),
    Marker(Vec<u8>),
    End(&'static str),
}

fn read_pipe(pipe: impl Read, tx: SyncSender<Input>, stderr: bool, limit: u64) {
    let mut reader = BufReader::new(pipe);
    loop {
        let mut bytes = Vec::new();
        let n = reader
            .by_ref()
            .take(limit + 1)
            .read_until(b'\n', &mut bytes);
        if matches!(n, Ok(0) | Err(_)) {
            if !stderr {
                let _ = tx.send(Input::End(CLOSED));
            }
            break;
        }
        if bytes.len() as u64 > limit || bytes.pop() != Some(b'\n') {
            let _ = tx.send(Input::End(INVALID));
            break;
        }
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
        if bytes.is_empty() {
            continue;
        }
        let input = if stderr {
            if !matches!(&bytes[..], b"mac_state_unlocking" | b"mac_state_unlocked") {
                continue;
            }
            Input::Marker(bytes)
        } else {
            Input::Frame(bytes)
        };
        if tx.send(input).is_err() {
            break;
        }
    }
}

fn serve(
    child: &mut Child,
    protocol: &mut Protocol,
    output: &Mutex<Snapshot>,
    stop: &AtomicBool,
) -> Result<(), &'static str> {
    let (tx, rx) = mpsc::sync_channel(2);
    let stdout = child.stdout.take().ok_or(CLOSED)?;
    let stderr = child.stderr.take().ok_or(CLOSED)?;
    let errors = tx.clone();
    thread::spawn(move || read_pipe(stdout, tx, false, MAX_FRAME));
    thread::spawn(move || read_pipe(stderr, errors, true, 64 << 10));
    let input = child.stdin.as_mut().ok_or(CLOSED)?;
    let (ping, reads) = REQUESTS.split_at(REQUESTS.find('\n').ok_or(INVALID)? + 1);
    input.write_all(ping.as_bytes()).map_err(|_| CLOSED)?;
    while !stop.load(Ordering::Acquire) {
        if protocol.expired(Instant::now()) {
            return Err("核心握手或读取状态超时");
        }
        match rx.recv_timeout(TICK) {
            Ok(Input::Marker(line)) => protocol.marker(&line, Instant::now()),
            Ok(Input::Frame(bytes)) => {
                let frame = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
                if protocol.receive(&frame, Instant::now())? {
                    input.write_all(reads.as_bytes()).map_err(|_| CLOSED)?;
                }
                *output.lock().unwrap() = protocol.view.clone();
            }
            Ok(Input::End(reason)) => return Err(reason),
            Err(RecvTimeoutError::Timeout) => (),
            Err(_) => return Err(CLOSED),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_frames_utf8_crlf_and_escaped_newlines() {
        let (send, recv) = mpsc::sync_channel(4);
        let json = serde_json::json!({"text":"日志\n下一行"}).to_string();
        let wire = format!("{json}\r\n{{}}\n");
        read_pipe(
            BufReader::with_capacity(1, wire.as_bytes()),
            send,
            false,
            MAX_FRAME,
        );
        assert!(matches!(recv.recv(), Ok(Input::Frame(v)) if v == json.as_bytes()));
        assert!(matches!(recv.recv(), Ok(Input::Frame(v)) if v == b"{}"));
        assert!(matches!(recv.recv(), Ok(Input::End(CLOSED))));
    }

    #[test]
    fn truncated_and_over_limit_frames_fail_without_parsing_partial_data() {
        for wire in [b"123".as_slice(), b"12345\n", b"123456789"] {
            let (send, recv) = mpsc::sync_channel(2);
            read_pipe(wire, send, false, 4);
            assert!(matches!(recv.recv(), Ok(Input::End(INVALID))));
        }
    }

    #[test]
    fn doubled_size_of_32_mib_payload_under_mac_limit() {
        let (send, recv) = mpsc::sync_channel(2);
        let wire = io::repeat(b'x').take(64 << 20).chain(&b"\n"[..]);
        read_pipe(wire, send, false, MAX_FRAME);
        assert!(matches!(recv.recv(), Ok(Input::Frame(v)) if v.len() == 64 << 20));
    }
}
