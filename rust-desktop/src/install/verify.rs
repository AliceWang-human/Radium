//! Verification is repeated from disk by the old, already installed helper.
//! An ad hoc signature checks integrity only. The image digest must come
//! from the native updater's trusted release metadata, never the renderer.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Seek},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub const MAIN: &str = "Contents/MacOS/barium-rust-desktop";
pub const SWAP: &str = "Contents/Helpers/BariumSwap";
const CORE: &str = "Contents/Resources/bin/boreal-core";
const NETWORK: &str = "Contents/Resources/bin/boreal-network";
const ID: &str = "io.github.beargrandfather.boreallab.rust.network";

pub fn require(condition: bool) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

pub fn directory(path: &Path) -> io::Result<Metadata> {
    let m = fs::symlink_metadata(path)?;
    require(m.is_dir() && path.canonicalize()? == path)?;
    Ok(m)
}

pub fn regular(path: &Path, max: u64) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    require(m.is_file() && m.nlink() == 1 && m.len() <= max && path.canonicalize()? == path)?;
    Ok(file)
}

// Only fixed system tools with separate arguments. A blocked disk image or
// signature check must not indefinitely freeze the update lifecycle.
pub fn run(command: &mut Command, stderr: bool) -> io::Result<String> {
    let mut output = tempfile::tempfile()?;
    let stream = Stdio::from(output.try_clone()?);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if stderr {
        command.stderr(stream);
    } else {
        command.stdout(stream);
    }
    let mut child = command.spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            require(status.success())?;
            break;
        }
        if start.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(15));
    }
    require(output.metadata()?.len() < 1024 * 1024)?;
    output.rewind()?;
    let mut text = String::new();
    output.read_to_string(&mut text)?;
    Ok(text)
}

pub fn version(s: &str) -> io::Result<[u32; 3]> {
    let mut parts = s.split('.');
    let mut result = [0; 3];
    for field in &mut result {
        let n = parts.next().ok_or(io::ErrorKind::InvalidData)?;
        *field = n.parse().map_err(|_| io::ErrorKind::InvalidData)?;
        require(n == field.to_string())?;
    }
    require(parts.next().is_none())?;
    Ok(result)
}

fn system_version(s: &str) -> io::Result<[u32; 3]> {
    if s.matches('.').count() == 1 {
        version(&format!("{s}.0"))
    } else {
        version(s)
    }
}

fn validate_info(info: &serde_json::Value, os: &str) -> io::Result<String> {
    let field = |name: &str| info[name].as_str().ok_or(io::ErrorKind::InvalidData);
    let release = field("CFBundleShortVersionString")?;
    version(release)?;
    let build = field("CFBundleVersion")?;
    require(
        field("CFBundleIdentifier")? == ID
            && field("CFBundleExecutable")? == "barium-rust-desktop"
            && field("CFBundlePackageType")? == "APPL"
            && field("CFBundleName")? == "Radium"
            && info
                .get("CFBundleDisplayName")
                .is_none_or(|v| v == "Radium")
            && (build == release
                || ((1..=4).contains(&build.len())
                    && !build.starts_with('0')
                    && build.bytes().all(|c| c.is_ascii_digit())))
            && system_version(field("LSMinimumSystemVersion")?)? <= system_version(os)?,
    )?;
    Ok(release.into())
}

// Reject links, special files, different volumes, and unbounded trees before
// ditto gets to see a mounted bundle, including resources outside bin/.
fn tree(dir: &Path, dev: u64, depth: u8, budget: &mut (usize, u64)) -> io::Result<()> {
    require(depth < 16)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let m = fs::symlink_metadata(entry.path())?;
        require(budget.0 > 0 && m.dev() == dev && m.mode() & 0o6002 == 0)?;
        budget.0 -= 1;
        if m.is_dir() {
            tree(&entry.path(), dev, depth + 1, budget)?;
        } else {
            require(m.is_file() && m.nlink() == 1 && m.len() <= budget.1)?;
            budget.1 -= m.len();
        }
    }
    Ok(())
}

fn executable(path: &Path) -> io::Result<File> {
    let mut file = regular(path, 256 * 1024 * 1024)?;
    let mut header = [0; 16];
    file.read_exact(&mut header)?;
    // The Lab ships only thin arm64 Mach-O executables (MH_EXECUTE).
    require(
        file.metadata()?.mode() & 0o111 != 0
            && header[..8] == [0xcf, 0xfa, 0xed, 0xfe, 12, 0, 0, 1]
            && header[12..] == [2, 0, 0, 0],
    )?;
    file.rewind()?;
    Ok(file)
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub dev: u64,
    pub ino: u64,
    pub version: String,
    pub team: String,
    pub seal: String,
}

impl Bundle {
    pub fn inspect(path: &Path) -> io::Result<Self> {
        let m = directory(path)?;
        require(m.mode() & 0o002 == 0)?;
        tree(path, m.dev(), 0, &mut (4096, 512 * 1024 * 1024))?;
        let plist = path.join("Contents/Info.plist");
        regular(&plist, 64 * 1024)?;
        let json = run(
            Command::new("/usr/bin/plutil")
                .args(["-convert", "json", "-o", "-"])
                .arg(plist),
            false,
        )?;
        let os = run(
            Command::new("/usr/bin/sw_vers").arg("-productVersion"),
            false,
        )?;
        let version = validate_info(&serde_json::from_str(&json)?, os.trim())?;
        let details = run(
            Command::new("/usr/bin/codesign")
                .args(["-dv", "--verbose=4"])
                .arg(path),
            true,
        )?;
        let value = |key: &str| {
            details
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .ok_or(io::ErrorKind::InvalidData)
        };
        let team = value("TeamIdentifier=")?;
        let seal = value("CandidateCDHashFull sha256=")?;
        require(
            value("Identifier=")? == ID
                && seal.len() == 64
                && seal.bytes().all(|b| b.is_ascii_hexdigit()),
        )?;
        let mut verify = Command::new("/usr/bin/codesign");
        verify.args(["--verify", "--strict", "--deep"]);
        if team == "not set" {
            require(value("Signature=")? == "adhoc")?;
        } else {
            require(
                team.len() == 10
                    && team
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
            )?;
            verify.arg(format!(
                "-R=anchor apple generic and certificate leaf[subject.OU] = \"{team}\""
            ));
        }
        run(verify.arg(path), false)?;
        for binary in [MAIN, SWAP, CORE, NETWORK] {
            executable(&path.join(binary))?;
            if binary != MAIN {
                run(
                    Command::new("/usr/bin/codesign")
                        .args(["--verify", "--strict"])
                        .arg(path.join(binary)),
                    false,
                )?;
            }
        }
        // The privileged helper's bytes are pinned into this build of the core.
        let mut hash = Sha256::new();
        io::copy(&mut executable(&path.join(NETWORK))?, &mut hash)?;
        let fingerprint = format!("{:x}", hash.finalize());
        let mut core = executable(&path.join(CORE))?;
        let mut chunk = vec![0; 128 * 1024];
        let mut overlap = 0;
        loop {
            let count = core.read(&mut chunk[overlap..])?;
            require(count > 0)?;
            let end = overlap + count;
            if chunk[..end]
                .windows(fingerprint.len())
                .any(|w| w == fingerprint.as_bytes())
            {
                break;
            }
            overlap = end.min(fingerprint.len() - 1);
            chunk.copy_within(end - overlap..end, 0);
        }
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            version,
            team: team.into(),
            seal: seal.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_malformed_versions_and_incompatible_metadata() {
        let valid = serde_json::json!({
            "CFBundleIdentifier": ID,
            "CFBundleExecutable": "barium-rust-desktop",
            "CFBundlePackageType": "APPL",
            "CFBundleName": "Radium",
            "CFBundleShortVersionString": "1.0.6",
            "CFBundleVersion": "4",
            "LSMinimumSystemVersion": "13.0"
        });
        assert_eq!(validate_info(&valid, "14.7.6").unwrap(), "1.0.6");
        for (key, wrong) in [
            ("CFBundleIdentifier", "io.github.other.barium"),
            ("CFBundleExecutable", "../Barium"),
            ("CFBundlePackageType", "FMWK"),
            ("CFBundleName", "Barium"),
            ("CFBundleName", "Barium Rust Network Lab"),
            ("CFBundleDisplayName", "Barium Rust Network Lab"),
            ("CFBundleShortVersionString", "01.0.6"),
            ("CFBundleShortVersionString", "1.0.6-beta"),
            ("CFBundleShortVersionString", "1.0.6.1"),
            ("CFBundleVersion", "1.0.5"),
            ("CFBundleVersion", "0"),
            ("CFBundleVersion", "037"),
            ("CFBundleVersion", "10000"),
            ("LSMinimumSystemVersion", "14.7.7"),
            ("LSMinimumSystemVersion", "15.0"),
        ] {
            let mut edited = valid.clone();
            edited[key] = wrong.into();
            assert!(validate_info(&edited, "14.7.6").is_err(), "{key}: {wrong}");
        }
    }

    #[test]
    fn mount_scan_rejects_nested_symlinks_and_oversized_payloads() {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let root = dir.path();
        let dev = directory(root).unwrap().dev();
        fs::create_dir(root.join("Resources")).unwrap();
        fs::write(root.join("Resources/good"), b"test").unwrap();
        assert!(tree(root, dev, 0, &mut (8, 4)).is_ok());
        assert!(tree(root, dev, 0, &mut (8, 3)).is_err());
        symlink("/Applications", root.join("Resources/link")).unwrap();
        assert!(tree(root, dev, 0, &mut (8, 4)).is_err());
    }
}
