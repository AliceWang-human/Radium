//! Only the installed Radium app can request an update. No path, version,
//! digest, or swap instruction comes from WebView IPC.
mod transaction;

use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::Path,
    process::{self, Command, Stdio},
    sync::OnceLock,
};
use tempfile::{Builder, NamedTempFile, TempDir};
use transaction::{
    NAME, RECEIPT, ROLLBACK, Receipt, TRIAL, Transaction, applications, installed, relaunch,
    rename, slot,
    verify::{Bundle, MAIN, SWAP, directory, regular, require, run, version},
};
use uuid::Uuid;

const INVALID: &str = "mac_update_invalid";
const LOCATION: &str = "mac_update_location";
const FAILED: &str = "mac_update_install_failed";
const RECOVERY: &str = "mac_update_rollback_failed";
const BUSY: &str = "mac_update_busy";
pub const MOUNT_BUSY: &str = "mac_update_mount_busy";
static RESULT: OnceLock<&'static str> = OnceLock::new();

pub struct Staged {
    dir: TempDir,
    token: String,
}

// Hash and copy the same open file. A replaced cache entry or an interrupted
// download must never reach hdiutil. The private copy lives only until detach.
fn snapshot(image: &Path, digest: &str, size: u64) -> io::Result<NamedTempFile> {
    let digest = digest.strip_prefix("sha256:").unwrap_or(digest);
    require(
        (1..=512 * 1024 * 1024).contains(&size)
            && digest.len() == 64
            && digest.bytes().all(|b| b.is_ascii_hexdigit()),
    )?;
    let source = regular(image, size)?;
    require(source.metadata()?.len() == size)?;
    let mut source = source.take(size + 1);
    let mut copy = Builder::new()
        .prefix("Radium-")
        .suffix(".dmg")
        .tempfile_in("/private/tmp")?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 * 1024];
    loop {
        let n = source.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        copy.write_all(&buf[..n])?;
    }
    require(
        copy.as_file().metadata()?.len() == size
            && format!("{:x}", hash.finalize()).eq_ignore_ascii_case(digest),
    )?;
    Ok(copy)
}

// Other readers may still have the mounted volume open just after ditto.
fn detach_image(mut detach: impl FnMut() -> io::Result<()>) -> Result<(), &'static str> {
    for attempt in 0..3 {
        match detach() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::TimedOut || attempt == 2 => {
                return Err(MOUNT_BUSY);
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(250)),
        }
    }
    Err(MOUNT_BUSY)
}

fn unpack(image: &Path, dest: &Path, expected: &str, old: &Bundle) -> Result<Bundle, &'static str> {
    // Never allow recursive TempDir cleanup to enter a mount, even when
    // hdiutil timed out or detach was refused.
    let mount = Builder::new()
        .prefix("Radium-Mount-")
        .tempdir_in("/private/tmp")
        .map_err(|_| FAILED)?
        .keep();
    let result: io::Result<Bundle> = (|| {
        run(
            Command::new("/usr/bin/hdiutil")
                .args([
                    "attach",
                    "-readonly",
                    "-nobrowse",
                    "-noautoopen",
                    "-mountpoint",
                ])
                .arg(&mount)
                .arg("-plist")
                .arg(image),
            false,
        )?;
        let source = mount.join(NAME);
        let original = Bundle::inspect(&source)?;
        require(
            original.dev == directory(&mount)?.dev()
                && original.dev != directory(Path::new("/private/tmp"))?.dev()
                && original.version == expected
                && original.team == old.team,
        )?;
        run(Command::new("/usr/bin/ditto").arg(source).arg(dest), false)
            .map_err(io::Error::other)?;
        let staged = Bundle::inspect(dest)?;
        require(
            staged.version == expected && staged.seal == original.seal && staged.team == old.team,
        )?;
        Ok(staged)
    })();
    let temp_dev = directory(Path::new("/private/tmp"))
        .map_err(|_| FAILED)?
        .dev();
    detach_image(|| {
        match directory(&mount) {
            Ok(dir) if dir.dev() != temp_dev => {
                run(
                    Command::new("/usr/bin/hdiutil").arg("detach").arg(&mount),
                    false,
                )?;
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        Ok(())
    })?;
    if let Err(e) = fs::remove_dir(&mount)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(FAILED);
    }
    result.map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidData {
            INVALID
        } else {
            FAILED
        }
    })
}

pub fn stage(image: &Path, expected: &str, digest: &str, size: u64) -> Result<Staged, String> {
    installed(MAIN).map_err(|_| LOCATION)?;
    if slot().try_exists().map_err(|_| LOCATION)? {
        return Err(BUSY.into());
    }
    let old = Bundle::inspect(&applications().join(NAME)).map_err(|_| INVALID)?;
    if version(expected).map_err(|_| INVALID)? <= version(&old.version).map_err(|_| INVALID)? {
        return Err(INVALID.into());
    }
    let image = snapshot(image, digest, size).map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidData {
            INVALID
        } else {
            FAILED
        }
    })?;
    let dir = Builder::new()
        .prefix(".Radium-Network-")
        .tempdir_in(applications())
        .map_err(|_| LOCATION)?;
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).map_err(|_| LOCATION)?;
    let new = unpack(image.path(), &dir.path().join(NAME), expected, &old)?;
    let token = Uuid::new_v4().to_string();
    let receipt = Receipt {
        token: token.clone(),
        old,
        new,
    };
    receipt.validate().map_err(|_| INVALID)?;
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.path().join(RECEIPT))
        .map_err(|_| FAILED)?;
    serde_json::to_writer(&file, &receipt).map_err(|_| FAILED)?;
    file.sync_all().map_err(|_| FAILED)?;
    File::open(dir.path())
        .and_then(|d| d.sync_all())
        .map_err(|_| FAILED)?;
    Ok(Staged { dir, token })
}

impl Staged {
    // Only called after the Lab has positively confirmed an idle network
    // session and closed its core. Failed preflight leaves the app in place.
    pub fn launch(self) -> Result<(), String> {
        installed(MAIN).map_err(|_| LOCATION)?;
        let mut tx = Transaction::read(self.dir.path().into()).map_err(|_| INVALID)?;
        tx.file.try_lock().map_err(|_| BUSY)?;
        if tx.receipt.token != self.token {
            return Err(INVALID.into());
        }
        tx.verify(false).map_err(|_| INVALID)?;
        // Pass the already locked file description as stdin. This avoids
        // any ownership gap between the old UI exiting and helper startup.
        let lock = tx.file.try_clone().map_err(|_| FAILED)?;
        let dest = slot();
        rename(self.dir.path(), &dest, libc::RENAME_EXCL).map_err(|_| BUSY)?;
        let _ = self.dir.keep();
        tx.dir = dest;
        let launched = Command::new(applications().join(NAME).join(SWAP))
            .arg(self.token)
            .arg(process::id().to_string())
            .current_dir("/")
            .process_group(0)
            .stdin(Stdio::from(lock))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if launched.is_err() {
            let _ = tx.finish(false);
            return Err(FAILED.into());
        }
        Ok(())
    }
}

pub fn result() -> Option<&'static str> {
    RESULT.get().copied()
}

pub fn relaunching() -> bool {
    result().is_some() || env::var_os(TRIAL).is_some()
}

fn mark(status: &'static str) {
    let _ = RESULT.set(status);
}

// Run before opening Lab data. A crashed helper leaves its receipt unlocked.
// The observed inode order tells us whether to discard an unswapped staging
// bundle, complete an acknowledged transaction, or restore the previous app.
pub fn startup() -> Result<(), String> {
    let token = env::var(TRIAL).ok();
    if installed(MAIN).is_err() || !slot().try_exists().map_err(|_| RECOVERY)? {
        if token.is_some() {
            return Err(RECOVERY.into());
        }
        if env::var_os(ROLLBACK).is_some() {
            mark("rolled-back");
        }
        return Ok(());
    }
    let tx = Transaction::read(slot()).map_err(|_| RECOVERY)?;
    match tx.file.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => {
            if token.as_ref() == Some(&tx.receipt.token) && matches!(tx.order(), Ok(true)) {
                return Ok(());
            }
            return Err(BUSY.into());
        }
        Err(_) => return Err(RECOVERY.into()),
        Ok(()) => (),
    }
    let swapped = tx.order().map_err(|_| RECOVERY)?;
    if swapped && tx.acknowledged(None) && tx.verify(true).is_ok() {
        tx.finish(true).map_err(|_| RECOVERY)?;
        mark("installed");
    } else {
        tx.restore().map_err(|_| RECOVERY)?;
        if swapped {
            let _old = relaunch(None).map_err(|_| RECOVERY)?;
            process::exit(0);
        }
        mark("rolled-back");
    }
    Ok(())
}

// Called after both the trusted WebView and the new core have answered.
pub fn ready() -> Result<(), String> {
    if result().is_some() {
        return Ok(());
    }
    let Ok(token) = env::var(TRIAL) else {
        return Ok(());
    };
    installed(MAIN).map_err(|_| LOCATION)?;
    let tx = Transaction::read(slot()).map_err(|_| RECOVERY)?;
    if tx.receipt.token != token || !tx.order().map_err(|_| RECOVERY)? {
        return Err(RECOVERY.into());
    }
    let mut marker = NamedTempFile::new_in(&tx.dir).map_err(|_| RECOVERY)?;
    write!(marker, "{token}:{}", process::id()).map_err(|_| RECOVERY)?;
    marker.as_file().sync_all().map_err(|_| RECOVERY)?;
    marker
        .persist_noclobber(tx.dir.join("ready"))
        .map_err(|_| RECOVERY)?;
    mark("installed");
    Ok(())
}

#[cfg(test)]
mod tests;
