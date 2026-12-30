//! Native release controller. Only the controller owns the staging file and
//! chooses network targets. The webview receives no filesystem authority.
mod http;
mod release;
mod resume;
#[cfg(test)]
mod tests;

use http::Job;
use release::{Asset, Release};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

const UNAVAILABLE: &str = "mac_update_unavailable";
const NO_ASSET: &str = "mac_update_no_asset";
const DOWNLOAD_FAILED: &str = "mac_update_download_failed";
const INTERRUPTED: &str = "mac_update_interrupted";
const INVALID: &str = "mac_update_invalid";
const CANCELLED: &str = "mac_update_cancelled";
const BUSY: &str = "mac_update_busy";
const PREFS: &str = "release-check.json";
type Result<T> = std::result::Result<T, &'static str>;

pub struct Package {
    pub image: PathBuf,
    pub version: String,
    pub digest: String,
    pub size: u64,
}

// Keep all of these under INSTALLING. No intermediate step may re-enable
// download, cancel, or another install while the native handoff is running.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum InstallStep {
    CheckingApp,
    RestoringNetwork,
    PreparingRestart,
}

#[derive(Clone)]
pub struct Updater(Arc<Controller>);

struct Controller {
    dir: PathBuf,
    state: Mutex<State>,
    emit: Box<dyn Fn(Value) + Send + Sync>,
}

struct State {
    version: String,
    automatic: bool,
    next_check: Instant,
    checked_ms: u64,
    revision: u64,
    phase: &'static str,
    install_step: Option<InstallStep>,
    error: Option<&'static str>,
    release: Option<Release>,
    // Independent metadata for a new offer while a verified or partial file
    // is still bound to its original version, asset ID and digest.
    offer: Option<(Release, bool)>,
    newer: bool,
    active: Option<Arc<Job>>,
    image: Option<NamedTempFile>,
    bytes: u64,
    speed: u64,
    closed: bool,
}

impl State {
    fn replaced(&self) -> bool {
        self.offer.as_ref().is_some_and(|(latest, _)| {
            self.release.as_ref().is_some_and(|bound| {
                release::version(&latest.latest_version) <= release::version(&bound.latest_version)
            })
        })
    }

    fn snapshot(&self) -> Value {
        let ready = matches!(self.phase, "READY" | "INSTALLING");
        let asset = self
            .release
            .as_ref()
            .and_then(|r| r.installer_asset.as_ref());
        let target = self
            .release
            .as_ref()
            .filter(|_| ready)
            .map_or("", |r| &r.latest_version);
        json!({
            "currentVersion":self.version,"macAutomatic":self.automatic,"macRevision":self.revision,
            "macChecking":self.active.is_some() && matches!(self.phase,"READY"|"PAUSED"),
            "macOfferedVersion":self.offer.as_ref().map(|(r,_)| &r.latest_version),
            "macPackageReplaced":self.replaced(),
            "phase":self.phase,"macInstallStep":self.install_step,
            "error":self.error,"checkedAtMs":self.checked_ms,
            "release":self.release,"hasUpdate":self.newer,
            "downloadedBytes":self.bytes,"speedBytesPerSec":self.speed,
            "totalBytes":if self.image.is_some() {asset.map_or(0, |a| a.size)} else {0},
            "sha256Verified":ready,"targetVersion":target,"readyFilePath":""
        })
    }

    fn start(&mut self, phase: &'static str) -> Arc<Job> {
        let job = Arc::new(Job::default());
        self.active = Some(job.clone());
        self.phase = phase;
        self.error = None;
        job
    }

    fn owns(&self, job: &Arc<Job>) -> bool {
        self.active
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, job))
    }

    fn stop(&mut self, pause: bool) {
        if let Some(job) = self.active.take() {
            job.cancel();
        }
        self.phase = if pause { "PAUSED" } else { "IDLE" };
        self.install_step = None;
        self.speed = 0;
        self.error = None;
        if !pause {
            self.image = None;
            self.bytes = 0;
            if let Some((release, newer)) = self.offer.take() {
                self.release = Some(release);
                self.newer = newer;
            }
        }
    }

    fn fail(&mut self, error: &'static str) {
        self.stop(false);
        self.phase = "FAILED";
        self.error = Some(error);
    }
}

impl Updater {
    pub fn new(version: &str, dir: &Path, emit: impl Fn(Value) + Send + Sync + 'static) -> Self {
        let automatic = automatic_enabled(&dir.join(PREFS));
        Self(Arc::new(Controller {
            dir: dir.canonicalize().unwrap_or_else(|_| dir.to_owned()),
            emit: Box::new(emit),
            state: Mutex::new(State {
                version: version.into(),
                automatic,
                next_check: Instant::now(),
                checked_ms: 0,
                revision: 0,
                phase: "IDLE",
                install_step: None,
                error: None,
                release: None,
                offer: None,
                newer: false,
                active: None,
                image: None,
                bytes: 0,
                speed: 0,
                closed: false,
            }),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap()
    }

    pub fn state(&self) -> Value {
        self.lock().snapshot()
    }

    // Never call into a webview under the state lock. Revisions also order
    // responses racing with cancel, pause, and asynchronous progress events.
    fn publish(&self, mut s: MutexGuard<'_, State>) -> Value {
        s.revision += 1;
        let state = s.snapshot();
        let closed = s.closed;
        drop(s);
        if !closed {
            (self.0.emit)(state.clone());
        }
        state
    }

    pub fn action(&self, action: &str) -> std::result::Result<Value, String> {
        let mut s = self.lock();
        if s.closed {
            return Ok(s.snapshot());
        }
        match action {
            "get" => Ok(s.snapshot()),
            "enable" | "disable" => {
                let automatic = action == "enable";
                save_preference(&self.0.dir, automatic).map_err(|_| UNAVAILABLE)?;
                if !automatic && s.phase == "CHECKING" {
                    s.stop(false);
                }
                s.automatic = automatic;
                Ok(self.publish(s))
            }
            "check" | "silent" => {
                drop(s);
                Ok(self.check(action == "silent", Job::metadata))
            }
            "open" => {
                let url = s.release.as_ref().ok_or(UNAVAILABLE)?.html_url.clone();
                drop(s);
                if !Command::new("/usr/bin/open")
                    .arg(url)
                    .status()
                    .is_ok_and(|v| v.success())
                {
                    return Err(UNAVAILABLE.into());
                }
                Ok(self.state())
            }
            "download" => {
                drop(s);
                Ok(self.download(|job, asset, offset| {
                    job.package(asset, offset, |start, body| {
                        self.write_body(job, asset, start, body)
                    })
                }))
            }
            "pause" | "cancel" => {
                if s.phase == "INSTALLING" || (action == "pause" && s.phase != "DOWNLOADING") {
                    return Ok(s.snapshot());
                }
                s.stop(action == "pause");
                Ok(self.publish(s))
            }
            _ => Err(UNAVAILABLE.into()),
        }
    }

    pub fn shutdown(&self) {
        let mut s = self.lock();
        s.closed = true;
        s.persist_partial();
        s.stop(false);
    }

    pub fn automatic(&self) -> Value {
        self.check(true, Job::metadata)
    }

    fn check(&self, silent: bool, fetch: impl FnOnce(&Job) -> Result<Vec<u8>>) -> Value {
        self.check_release(silent, |job, installed| {
            release::parse(&fetch(job)?, installed)
        })
    }

    fn check_release(
        &self,
        silent: bool,
        resolve: impl FnOnce(&Job, &str) -> Result<(Release, bool)>,
    ) -> Value {
        let mut s = self.lock();
        if s.closed
            || s.active.is_some()
            || (s.image.is_some() && (silent || !matches!(s.phase, "PAUSED" | "READY")))
            || (silent && (!s.automatic || Instant::now() < s.next_check))
        {
            return s.snapshot();
        }
        let installed = s.version.clone();
        let staged = s.image.is_some();
        let phase = if staged { s.phase } else { "CHECKING" };
        let prior = s.error;
        let job = s.start(phase);
        self.publish(s);
        let response = resolve(&job, &installed);
        let mut s = self.lock();
        if !s.owns(&job) {
            return s.snapshot();
        }
        s.active = None;
        match response {
            Ok((release, newer)) => {
                s.next_check = Instant::now() + Duration::from_secs(6 * 3600);
                s.checked_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                if staged {
                    s.error = prior.filter(|&e| e != UNAVAILABLE);
                    if s.release.as_ref().is_some_and(|r| {
                        r.latest_version == release.latest_version
                            && r.installer_asset == release.installer_asset
                    }) {
                        s.offer = None;
                        s.release = Some(release);
                    } else {
                        s.offer = Some((release, newer));
                    }
                    return self.publish(s);
                }
                s.accept(&self.0.dir, release, newer);
                // A complete file from a previous run is untrusted until the
                // freshly bound asset and the entire file have been checked.
                if s.image.is_some()
                    && let Some(asset) = s.release.as_ref().and_then(|r| r.installer_asset.clone())
                    && s.bytes == asset.size
                {
                    return self.verify_download(s, &asset);
                }
            }
            Err(_) => {
                s.next_check = Instant::now() + Duration::from_secs(1800);
                if staged {
                    s.error = Some(UNAVAILABLE);
                } else {
                    s.fail(UNAVAILABLE);
                }
            }
        }
        self.publish(s)
    }

    fn download(&self, transfer: impl FnOnce(&Arc<Job>, &Asset, u64) -> Result<()>) -> Value {
        let mut s = self.lock();
        if s.closed
            || !s.newer
            || s.active.is_some()
            || s.replaced()
            || matches!(s.phase, "READY" | "INSTALLING")
        {
            return s.snapshot();
        }
        let Some(asset) = s.release.as_ref().and_then(|r| r.installer_asset.clone()) else {
            s.fail(NO_ASSET);
            return self.publish(s);
        };
        if s.image.is_none() {
            let version = &s.release.as_ref().unwrap().latest_version;
            let Ok(image) = resume::create(&self.0.dir, &s.version, version, &asset) else {
                s.fail("mac_update_storage");
                return self.publish(s);
            };
            s.image = Some(image);
        }
        let offset = s.bytes;
        let job = s.start("DOWNLOADING");
        self.publish(s);
        let result = if offset < asset.size {
            transfer(&job, &asset, offset)
        } else {
            Ok(())
        };
        let mut s = self.lock();
        if !s.owns(&job) {
            return s.snapshot();
        }
        if let Err(error) = result {
            // Failed requests and short reads leave the validated prefix
            // intact. Malformed bodies and explicit cancellation do not.
            if matches!(
                error,
                INTERRUPTED | DOWNLOAD_FAILED | UNAVAILABLE | "mac_update_storage"
            ) && s.bytes > 0
                && s.bytes <= asset.size
            {
                s.stop(true);
                s.error = Some(if error == "mac_update_storage" {
                    error
                } else {
                    INTERRUPTED
                });
            } else {
                s.fail(if error == INTERRUPTED {
                    DOWNLOAD_FAILED
                } else {
                    error
                });
            }
            return self.publish(s);
        }
        self.verify_download(s, &asset)
    }

    fn verify_download(&self, mut s: MutexGuard<'_, State>, asset: &Asset) -> Value {
        let job = s.start("VERIFYING");
        s.speed = 0;
        let path = s.image.as_ref().unwrap().path().to_owned();
        self.publish(s);
        let verified = verify(&path, asset, &job);
        let mut s = self.lock();
        if !s.owns(&job) {
            return s.snapshot();
        }
        s.active = None;
        if verified.is_ok() {
            s.phase = "READY";
        } else {
            s.fail(INVALID);
        }
        self.publish(s)
    }

    // Only hold the lock while committing a chunk to our own file. A stale
    // worker cannot append to, truncate, or delete a resumed/replaced transfer.
    fn write_body(
        &self,
        job: &Arc<Job>,
        asset: &Asset,
        start: u64,
        body: &mut dyn Read,
    ) -> Result<()> {
        // Do not truncate a previous download merely because the server
        // replied 200 instead of 206. Wait for the first replacement bytes.
        let mut position = start;
        let mut sample = Instant::now();
        let mut previous = start;
        let mut buf = [0; 64 * 1024];
        loop {
            let n = body.read(&mut buf).map_err(|_| INTERRUPTED)?;
            let mut s = self.lock();
            if !s.owns(job) {
                return Err(CANCELLED);
            }
            if n == 0 {
                return if s.bytes == asset.size {
                    Ok(())
                } else {
                    Err(INTERRUPTED)
                };
            }
            if position + n as u64 > asset.size || (position != 0 && position != s.bytes) {
                return Err(INVALID);
            }
            let file = s.image.as_mut().unwrap().as_file_mut();
            if position == 0 {
                file.rewind()
                    .and_then(|()| file.set_len(0))
                    .map_err(|_| INVALID)?;
            }
            if file.write_all(&buf[..n]).is_err() {
                file.set_len(position)
                    .and_then(|()| file.seek(std::io::SeekFrom::End(0)))
                    .map_err(|_| INVALID)?;
                s.bytes = position;
                return Err("mac_update_storage");
            }
            position += n as u64;
            s.bytes = position;
            let elapsed = sample.elapsed().as_millis() as u64;
            if elapsed >= 250 {
                s.speed = (s.bytes - previous) * 1000 / elapsed;
                previous = s.bytes;
                sample = Instant::now();
                self.publish(s);
            }
        }
    }

    pub fn begin_install(&self) -> std::result::Result<Package, String> {
        let mut s = self.lock();
        if s.closed || s.phase != "READY" || !s.newer || s.active.is_some() || s.replaced() {
            return Err(BUSY.into());
        }
        let release = s.release.as_ref().ok_or(INVALID)?;
        let asset = release.installer_asset.clone().ok_or(NO_ASSET)?;
        let version = release.latest_version.clone();
        let image = s.image.as_ref().ok_or(INVALID)?.path().to_owned();
        let job = s.start("VERIFYING");
        self.publish(s);
        let result = verify(&image, &asset, &job);
        let mut s = self.lock();
        if !s.owns(&job) {
            return Err(CANCELLED.into());
        }
        s.active = None;
        if let Err(code) = result {
            s.fail(code);
            self.publish(s);
            return Err(code.into());
        }
        s.phase = "INSTALLING";
        self.publish(s);
        Ok(Package {
            image,
            version,
            digest: asset.sha256,
            size: asset.size,
        })
    }

    pub fn install_progress(&self, step: InstallStep) {
        let mut s = self.lock();
        if s.phase == "INSTALLING" {
            s.install_step = Some(step);
            self.publish(s);
        }
    }

    pub fn install_failed(&self, code: &str) -> Value {
        let mut s = self.lock();
        if s.phase != "INSTALLING" {
            return s.snapshot();
        }
        s.install_step = None;
        if code == INVALID {
            s.fail(INVALID);
        } else {
            s.phase = "READY";
            s.error = match code {
                CANCELLED => None,
                BUSY => Some(BUSY),
                "mac_update_restore_failed" => Some("mac_update_restore_failed"),
                "mac_update_location" => Some("mac_update_location"),
                crate::install::MOUNT_BUSY => Some(crate::install::MOUNT_BUSY),
                _ => Some("mac_update_install_failed"),
            };
        }
        self.publish(s)
    }
}

fn open_regular(path: &Path) -> std::io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn automatic_enabled(path: &Path) -> bool {
    match open_regular(path) {
        Err(e) => e.kind() == std::io::ErrorKind::NotFound && !cfg!(feature = "qa-updater"),
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(129).read_to_end(&mut bytes).is_ok()
                && bytes.len() <= 128
                && serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| v["automatic"] == true)
        }
    }
}

fn save_preference(dir: &Path, automatic: bool) -> std::io::Result<()> {
    let mut prefs = NamedTempFile::new_in(dir)?;
    prefs.write_all(json!({"automatic":automatic}).to_string().as_bytes())?;
    prefs.as_file().sync_all()?;
    prefs.persist(dir.join(PREFS))?;
    Ok(())
}

fn verify(path: &Path, asset: &Asset, job: &Job) -> Result<()> {
    let mut file = open_regular(path).map_err(|_| INVALID)?;
    let meta = file.metadata().map_err(|_| INVALID)?;
    if meta.len() != asset.size || meta.mode() & 0o077 != 0 {
        return Err(INVALID);
    }
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut buf = [0; 128 * 1024];
    while bytes < asset.size {
        job.running()?;
        let n = file.read(&mut buf).map_err(|_| INVALID)?;
        if n == 0 {
            return Err(INVALID);
        }
        bytes += n as u64;
        hash.update(&buf[..n]);
    }
    if bytes != asset.size
        || file.metadata().map_err(|_| INVALID)?.len() != asset.size
        || format!("{:x}", hash.finalize()) != asset.sha256
    {
        return Err(INVALID);
    }
    Ok(())
}
