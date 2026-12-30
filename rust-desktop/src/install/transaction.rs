//! The on-disk order of the two directory inodes is the journal's phase.
//! There is no separate "swapped" bit that can get out of sync on a crash.
//! The receipt contains no paths, shell fragments or PIDs to signal.
#[path = "verify.rs"]
pub mod verify;

use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::CString,
    fs::{self, File},
    io::{self, Read},
    os::unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};
use uuid::Uuid;
use verify::{Bundle, MAIN, directory, regular, require, version};

pub const NAME: &str = "Radium.app";
pub const RECEIPT: &str = "receipt.json";
pub const TRIAL: &str = "BARIUM_UPDATE_TRIAL";
pub const ROLLBACK: &str = "BARIUM_UPDATE_ROLLBACK";

pub fn applications() -> &'static Path {
    Path::new("/Applications")
}

pub fn slot() -> PathBuf {
    // Old Lab receipts refer to a different pair of sibling directories.
    applications().join(format!(".Radium-Network-Update-{}", unsafe {
        libc::getuid()
    }))
}

pub fn installed(binary: &str) -> io::Result<()> {
    let expected = applications().join(NAME).join(binary);
    let uid = unsafe { libc::getuid() };
    require(
        uid != 0
            && uid == unsafe { libc::geteuid() }
            && env::current_exe()? == expected
            && expected.canonicalize()? == expected,
    )
}

pub fn rename(from: &Path, to: &Path, flags: u32) -> io::Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: the arguments are live NUL-terminated strings. Never fall back
    // to move/delete on filesystems without atomic exchange.
    if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub token: String,
    pub old: Bundle,
    pub new: Bundle,
}

impl Receipt {
    pub fn validate(&self) -> io::Result<()> {
        require(
            Uuid::parse_str(&self.token).is_ok_and(|id| id.to_string() == self.token)
                && self.old.dev == self.new.dev
                && self.old.ino != self.new.ino
                && self.old.team == self.new.team
                && self.old.seal != self.new.seal
                && version(&self.old.version)? < version(&self.new.version)?,
        )
    }
}

pub struct Transaction {
    pub dir: PathBuf,
    pub receipt: Receipt,
    pub file: File,
}

impl Transaction {
    pub fn read(dir: PathBuf) -> io::Result<Self> {
        let m = directory(&dir)?;
        require(m.mode() & 0o7777 == 0o700 && m.uid() == unsafe { libc::getuid() })?;
        let file = regular(&dir.join(RECEIPT), 4096)?;
        let fm = file.metadata()?;
        require(fm.uid() == m.uid() && fm.mode() & 0o077 == 0 && fm.dev() == m.dev())?;
        let receipt: Receipt = serde_json::from_reader((&file).take(4097))?;
        receipt.validate()?;
        require(receipt.old.dev == m.dev())?;
        Ok(Self { dir, receipt, file })
    }

    fn target(&self) -> PathBuf {
        self.dir.parent().expect("private sibling").join(NAME)
    }

    fn pair(&self, swapped: bool) -> (&Bundle, &Bundle) {
        let r = &self.receipt;
        if swapped {
            (&r.new, &r.old)
        } else {
            (&r.old, &r.new)
        }
    }

    pub fn order(&self) -> io::Result<bool> {
        let private = directory(&self.dir)?;
        let fm = fs::symlink_metadata(self.dir.join(RECEIPT))?;
        let a = directory(&self.target())?;
        let b = directory(&self.dir.join(NAME))?;
        let swapped = a.ino() == self.receipt.new.ino;
        let (first, second) = self.pair(swapped);
        require(
            private.uid() == unsafe { libc::getuid() }
                && private.mode() & 0o7777 == 0o700
                && private.dev() == first.dev
                && fm.dev() == first.dev
                && fm.ino() == self.file.metadata()?.ino()
                && a.dev() == first.dev
                && a.ino() == first.ino
                && b.dev() == second.dev
                && b.ino() == second.ino,
        )?;
        Ok(swapped)
    }

    pub fn verify(&self, swapped: bool) -> io::Result<()> {
        let (a, b) = self.pair(swapped);
        require(
            self.order()? == swapped
                && Bundle::inspect(&self.target())? == *a
                && Bundle::inspect(&self.dir.join(NAME))? == *b
                && self.order()? == swapped,
        )
    }

    pub fn exchange(&self, swapped: bool) -> io::Result<()> {
        require(self.order()? == swapped)?;
        rename(&self.target(), &self.dir.join(NAME), libc::RENAME_SWAP)?;
        require(self.order()? != swapped)
    }

    pub fn restore(&self) -> io::Result<()> {
        let swapped = self.order()?;
        let old = if swapped {
            self.dir.join(NAME)
        } else {
            self.target()
        };
        // The candidate itself may be damaged. Verify the original, even
        // when the failed candidate can no longer pass codesign validation.
        require(Bundle::inspect(&old)? == self.receipt.old)?;
        if swapped {
            self.exchange(true)?;
        }
        self.finish(false)
    }

    pub fn acknowledged(&self, child: Option<u32>) -> bool {
        let Ok(mut file) = regular(&self.dir.join("ready"), 80) else {
            return false;
        };
        let mut text = String::new();
        if file.read_to_string(&mut text).is_err() {
            return false;
        }
        let Some((token, pid)) = text.split_once(':') else {
            return false;
        };
        token == self.receipt.token
            && pid
                .parse::<u32>()
                .is_ok_and(|p| p > 1 && child.is_none_or(|c| c == p))
    }

    // Retire atomically so interrupted garbage collection cannot look like
    // an unfinished install. Never traverse unrelated siblings or user data.
    pub fn finish(&self, swapped: bool) -> io::Result<()> {
        require(self.order()? == swapped)?;
        let retired = self
            .dir
            .with_file_name(format!(".Radium-Network-retired-{}", Uuid::new_v4()));
        rename(&self.dir, &retired, libc::RENAME_EXCL)?;
        // From this point the verified app is in place and no live receipt
        // blocks startup. Residual files must not prevent the old app reopening.
        if self.cleanup(&retired, swapped).is_err() {
            eprintln!("Radium update cleanup incomplete");
        }
        Ok(())
    }

    fn cleanup(&self, retired: &Path, swapped: bool) -> io::Result<()> {
        let backup = retired.join(NAME);
        let m = directory(&backup)?;
        let (_, expected) = self.pair(swapped);
        require(m.dev() == expected.dev && m.ino() == expected.ino)?;
        fs::remove_dir_all(backup)?;
        fs::remove_file(retired.join(RECEIPT))?;
        let _ = fs::remove_file(retired.join("ready"));
        fs::remove_dir(retired)
    }
}

pub fn relaunch(trial: Option<&str>) -> io::Result<Child> {
    let mut command = Command::new(applications().join(NAME).join(MAIN));
    command
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove(TRIAL)
        .env_remove(ROLLBACK);
    if let Some(token) = trial {
        command.env(TRIAL, token);
    } else {
        command.env(ROLLBACK, "1");
    }
    command.spawn()
}
