// Use Apple's curl for TLS with the system trust store. No shell, curlrc,
// cookies, ambient proxy/certificate variables or automatic redirects.
use super::release::{API, Asset, MAX_METADATA};
use super::{CANCELLED, DOWNLOAD_FAILED, INVALID, Result, UNAVAILABLE};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::Ipv6Addr,
    process::{Child, Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const QA: bool = cfg!(feature = "qa-updater");

#[derive(Default)]
pub(super) struct Job {
    stopped: AtomicBool,
    child: Mutex<Option<Child>>,
}

impl Job {
    pub fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(child) = self.child.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
    }

    pub fn running(&self) -> Result<()> {
        if self.stopped.load(Ordering::Acquire) {
            Err(CANCELLED)
        } else {
            Ok(())
        }
    }

    pub fn metadata(&self) -> Result<Vec<u8>> {
        self.get(API, None, |headers, body| {
            if headers.status != 200 || headers.length.is_some_and(|n| n > MAX_METADATA) {
                return Err(UNAVAILABLE);
            }
            let mut bytes = Vec::new();
            body.take(MAX_METADATA + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| UNAVAILABLE)?;
            if bytes.len() as u64 > MAX_METADATA
                || headers.length.is_some_and(|n| n != bytes.len() as u64)
            {
                return Err(UNAVAILABLE);
            }
            Ok(bytes)
        })
    }

    pub fn package(
        &self,
        asset: &Asset,
        offset: u64,
        write: impl FnOnce(u64, &mut dyn Read) -> Result<()>,
    ) -> Result<()> {
        self.get(&asset.download_url, Some(offset), |headers, body| {
            write(headers.start(offset, asset.size)?, body)
        })
    }

    fn get<T>(
        &self,
        url: &str,
        offset: Option<u64>,
        read: impl FnOnce(Headers, &mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        let package = offset.is_some();
        let deadline = Instant::now() + Duration::from_secs(if package { 1200 } else { 12 });
        let proxy = if QA { None } else { system_proxy()? };
        let mut target = url.to_owned();
        for hop in 0..=3 {
            self.running()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DOWNLOAD_FAILED);
            }
            let mut cmd = Command::new("/usr/bin/curl");
            cmd.env_clear()
                .args([
                    "-q",
                    "--silent",
                    "--globoff",
                    "--include",
                    "--suppress-connect-headers",
                    "--no-buffer",
                ])
                .args(["--proto", if QA { "=http" } else { "=https" }])
                .args([
                    "--connect-timeout",
                    "12",
                    "--max-time",
                    &remaining.as_secs_f64().ceil().to_string(),
                ])
                .args([
                    "--speed-limit",
                    "1",
                    "--speed-time",
                    "45",
                    "--user-agent",
                    "Radium",
                ])
                .args([
                    "--header",
                    "Cache-Control: no-store",
                    "--header",
                    if package {
                        "Accept: application/octet-stream"
                    } else {
                        "Accept: application/vnd.github+json"
                    },
                ])
                .args(["--config", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            if let Some(address) = &proxy {
                cmd.arg("--proxy").arg(address);
            }
            if let Some(n @ 1..) = offset {
                cmd.arg("--range").arg(format!("{n}-"));
            }
            let mut child = self.child.lock().unwrap();
            self.running()?;
            *child = Some(cmd.spawn().map_err(|_| DOWNLOAD_FAILED)?);
            let task = child.as_mut().unwrap();
            let mut input = task.stdin.take().unwrap();
            let mut stream = BufReader::new(task.stdout.take().unwrap());
            drop(child);
            let guard = Request(self);
            // Keep signed GitHub query strings out of process listings. All
            // targets are constructed locally or validated before interpolation.
            writeln!(input, "url = \"{target}\"").map_err(|_| DOWNLOAD_FAILED)?;
            drop(input);
            let headers = Headers::read(&mut stream)?;
            if matches!(headers.status, 301 | 302 | 303 | 307 | 308) {
                let location = headers.location.ok_or(DOWNLOAD_FAILED)?;
                if QA || !package || hop == 3 || !github_asset(&location) {
                    return Err(DOWNLOAD_FAILED);
                }
                target = location;
                continue;
            }
            let result = read(headers, &mut stream)?;
            guard.finish(deadline)?;
            return Ok(result);
        }
        Err(DOWNLOAD_FAILED)
    }
}

// On an early header/body error or a redirect, always reap this single child.
// Network reads do not hold the mutex, so Pause/Cancel can interrupt a stall.
struct Request<'a>(&'a Job);
impl Request<'_> {
    fn finish(self, deadline: Instant) -> Result<()> {
        loop {
            self.0.running()?;
            let status = self
                .0
                .child
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .try_wait()
                .map_err(|_| DOWNLOAD_FAILED)?;
            if let Some(exit) = status {
                self.0.running()?;
                return if exit.success() {
                    Ok(())
                } else {
                    Err(DOWNLOAD_FAILED)
                };
            }
            if Instant::now() >= deadline {
                return Err(DOWNLOAD_FAILED);
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}
impl Drop for Request<'_> {
    fn drop(&mut self) {
        let child = self.0.child.lock().unwrap().take();
        if let Some(mut task) = child {
            let _ = task.kill();
            let _ = task.wait();
        }
    }
}

pub(super) fn github_asset(url: &str) -> bool {
    url.len() <= 16 * 1024
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b'#'))
        && [
            "https://release-assets.githubusercontent.com/github-production-release-asset/",
            "https://objects.githubusercontent.com/github-production-release-asset/",
        ]
        .iter()
        .any(|prefix| {
            // A literal prefix alone would allow curl to normalize ../ out
            // of the approved directory. Query parameters carry the signed
            // URL token and may include percent escapes.
            let path = url.split('?').next().unwrap_or_default();
            path.strip_prefix(prefix).is_some_and(|suffix| {
                !suffix.contains('%')
                    && suffix
                        .split('/')
                        .all(|part| !matches!(part, "" | "." | ".."))
            })
        })
}

#[derive(Default)]
pub(super) struct Headers {
    status: u16,
    location: Option<String>,
    length: Option<u64>,
    range: Option<String>,
}

impl Headers {
    pub fn read(input: &mut impl BufRead) -> Result<Self> {
        let mut input = input.take(64 * 1024);
        let mut line = String::new();
        input.read_line(&mut line).map_err(|_| DOWNLOAD_FAILED)?;
        let mut parts = line.split_ascii_whitespace();
        if !matches!(
            parts.next(),
            Some("HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/3")
        ) {
            return Err(DOWNLOAD_FAILED);
        }
        let mut out = Self {
            status: parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or(DOWNLOAD_FAILED)?,
            ..Self::default()
        };
        loop {
            line.clear();
            input.read_line(&mut line).map_err(|_| DOWNLOAD_FAILED)?;
            if line == "\r\n" || line == "\n" {
                return Ok(out);
            }
            let (key, value) = line.split_once(':').ok_or(DOWNLOAD_FAILED)?;
            let value = value.trim();
            let duplicate = match key.to_ascii_lowercase().as_str() {
                "location" => out.location.replace(value.into()).is_some(),
                "content-length" => out
                    .length
                    .replace(value.parse().map_err(|_| DOWNLOAD_FAILED)?)
                    .is_some(),
                "content-range" => out.range.replace(value.into()).is_some(),
                "content-encoding" if !value.eq_ignore_ascii_case("identity") => {
                    return Err(INVALID);
                }
                _ => false,
            };
            if duplicate {
                return Err(DOWNLOAD_FAILED);
            }
        }
    }

    pub fn start(&self, requested: u64, total: u64) -> Result<u64> {
        // If the server ignored Range, truncate before writing a fresh body.
        let start = match self.status {
            200 if self.range.is_none() => 0,
            206 if requested > 0
                && requested < total
                && self.range.as_deref()
                    == Some(&format!("bytes {requested}-{}/{total}", total - 1)) =>
            {
                requested
            }
            _ => return Err(DOWNLOAD_FAILED),
        };
        if self.length.is_some_and(|len| len != total - start) {
            return Err(DOWNLOAD_FAILED);
        }
        Ok(start)
    }
}

fn system_proxy() -> Result<Option<String>> {
    let config = Command::new("/usr/sbin/scutil")
        .arg("--proxy")
        .env_clear()
        .output()
        .map_err(|_| UNAVAILABLE)?;
    if !config.status.success() {
        return Err(UNAVAILABLE);
    }
    proxy_address(&String::from_utf8_lossy(&config.stdout))
}

pub(super) fn proxy_address(text: &str) -> Result<Option<String>> {
    // Only read global HTTPS / SOCKS settings. Do not execute PAC scripts
    // or silently bypass a proxy we cannot resolve.
    let get = |key: &str| {
        text.lines()
            .filter_map(|line| line.strip_prefix("  ")?.split_once(" : "))
            .find_map(|(k, v)| (k == key).then_some(v))
    };
    for (key, scheme) in [("HTTPS", "http"), ("SOCKS", "socks5h")] {
        if get(&format!("{key}Enable")) == Some("1") {
            let host = get(&format!("{key}Proxy")).ok_or(UNAVAILABLE)?;
            let port = get(&format!("{key}Port"))
                .and_then(|n| n.parse::<u16>().ok())
                .filter(|n| *n != 0)
                .ok_or(UNAVAILABLE)?;
            let host = if let Ok(ip) = host.parse::<Ipv6Addr>() {
                format!("[{ip}]")
            } else if !host.is_empty()
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
            {
                host.to_owned()
            } else {
                return Err(UNAVAILABLE);
            };
            return Ok(Some(format!("{scheme}://{host}:{port}")));
        }
    }
    if get("ProxyAutoConfigEnable") == Some("1") || get("ProxyAutoDiscoveryEnable") == Some("1") {
        return Err(UNAVAILABLE);
    }
    Ok(None)
}

#[test]
fn cancel_reaches_the_child_after_body_eof() {
    let job = Job::default();
    *job.child.lock().unwrap() = Some(Command::new("/bin/sleep").arg("5").spawn().unwrap());
    let start = Instant::now();
    std::thread::scope(|s| {
        let done = s.spawn(|| Request(&job).finish(start + Duration::from_secs(4)));
        std::thread::sleep(Duration::from_millis(50));
        job.cancel();
        assert_eq!(done.join().unwrap(), Err(CANCELLED));
    });
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(job.child.lock().unwrap().is_none());
}
