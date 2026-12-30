//! A partial download has no authority. Only a freshly accepted release
//! selects the cache entry. Its length is an offset, never proof of validity.
use super::{Asset, NamedTempFile, Release, State, open_regular};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use tempfile::TempPath;

const PREFIX: &str = ".radium-part-";

fn path(dir: &Path, installed: &str, target: &str, asset: &Asset) -> PathBuf {
    // Includes the GitHub asset id, URL, filename, length and expected hash.
    let identity = serde_json::to_vec(&(installed, target, asset)).expect("asset identity");
    dir.join(format!("{PREFIX}{:x}.dmg", Sha256::digest(identity)))
}

pub(super) fn create(
    dir: &Path,
    installed: &str,
    target: &str,
    asset: &Asset,
) -> io::Result<NamedTempFile> {
    let slot = path(dir, installed, target, asset);
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&slot)?;
    Ok(NamedTempFile::from_parts(f, TempPath::try_from_path(slot)?))
}

fn resume(slot: &Path, size: u64) -> io::Result<(NamedTempFile, u64)> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(slot)?;
    let info = file.metadata()?;
    if !info.is_file() || info.uid() != unsafe { libc::geteuid() } || info.nlink() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let offset = file.seek(SeekFrom::End(0))?;
    let image = NamedTempFile::from_parts(file, TempPath::try_from_path(slot)?);
    // Only a regular single-link file owned by the current user can reach
    // this point. Drop a malformed part so the next download can start fresh.
    if info.mode() & 0o077 != 0 || offset == 0 || offset > size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((image, offset))
}

fn retire_old(dir: &Path, current: Option<&Path>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for item in entries.flatten() {
        let name = item.file_name();
        let Some(key) = name
            .to_str()
            .and_then(|v| v.strip_prefix(PREFIX))
            .and_then(|v| v.strip_suffix(".dmg"))
        else {
            continue;
        };
        if key.len() != 64 || !key.bytes().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let path = item.path();
        if Some(path.as_path()) != current
            && open_regular(&path).is_ok_and(|f| f.metadata().is_ok_and(|m| m.mode() & 0o077 == 0))
        {
            let _ = fs::remove_file(path);
        }
    }
}

impl State {
    pub(super) fn accept(&mut self, dir: &Path, release: Release, newer: bool) {
        self.phase = "IDLE";
        self.newer = newer;
        self.bytes = 0;
        if let Some(asset) = release.installer_asset.as_ref().filter(|_| newer) {
            let slot = path(dir, &self.version, &release.latest_version, asset);
            retire_old(dir, Some(&slot));
            match resume(&slot, asset.size) {
                Ok((image, n)) => {
                    self.bytes = n;
                    self.image = Some(image);
                    self.phase = "PAUSED";
                    self.error = Some("mac_update_recovered");
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    self.error = Some("mac_update_cache_invalid");
                }
                _ => {}
            }
        } else if !newer {
            retire_old(dir, None);
        }
        self.release = Some(release);
    }

    pub(super) fn persist_partial(&mut self) {
        if self.bytes > 0
            && matches!(self.phase, "PAUSED" | "DOWNLOADING")
            && let Some(image) = self.image.as_mut()
            && image.as_file().sync_data().is_ok()
        {
            image.disable_cleanup(true);
        }
    }
}
