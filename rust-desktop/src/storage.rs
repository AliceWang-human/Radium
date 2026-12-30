//! Read-only preflight. No file contents, user paths or names reach the webview.
use serde::Serialize;
use std::{
    ffi::CString,
    fs, io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
};

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    total: u64,
    state: u64,
    rules: u64,
    temporary: u64,
    updates: u64,
    local: u64,
    other: u64,
    files: u64,
    skipped: u64,
    tailscale: bool,
    target: Option<&'static str>,
    available: Option<u64>,
}

pub const UPDATE_PREFIX: &str = ".radium-part-";

pub fn update_file(name: &str) -> bool {
    name.strip_prefix(UPDATE_PREFIX)
        .and_then(|name| name.strip_suffix(".dmg"))
        .is_some_and(|key| key.len() == 64 && key.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn present<T>(item: io::Result<T>) -> io::Result<Option<T>> {
    match item {
        Ok(item) => Ok(Some(item)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn inspect_home(home: &Path, destination: Option<&Path>) -> io::Result<Usage> {
    let mut usage = inspect(&crate::core::data_path(home), destination)?;
    // Downloads sit outside the data directory and do not move with it.
    for item in fs::read_dir(home)? {
        let Some(entry) = present(item)? else {
            continue;
        };
        if !entry.file_name().to_str().is_some_and(update_file) {
            continue;
        }
        if let Some(meta) = present(entry.metadata())?
            && meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == unsafe { libc::geteuid() }
        {
            usage.updates += meta.len();
        }
    }
    Ok(usage)
}

pub fn inspect(root: &Path, destination: Option<&Path>) -> io::Result<Usage> {
    if !fs::symlink_metadata(root)?.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut result = Usage::default();
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        let Some(items) = present(fs::read_dir(dir))? else {
            continue;
        };
        for item in items {
            let Some(item) = present(item)? else { continue };
            let path = item.path();
            let relative = path.strip_prefix(root).expect("child of data directory");
            let Some(info) = present(item.metadata())? else {
                continue;
            };
            if info.is_dir() {
                dirs.push(path);
                continue;
            }
            if !info.is_file() || info.nlink() != 1 || info.uid() != unsafe { libc::geteuid() } {
                result.skipped += 1;
                continue;
            }
            let size = info.len();
            result.total += size;
            result.files += 1;
            if relative.starts_with("runtime/tailscale") || relative.starts_with("tailscale") {
                result.tailscale = true;
                result.local += size;
            } else if relative.starts_with(".boreal-local-v2") {
                result.local += size;
            } else if relative.starts_with("rulesets") {
                result.rules += size;
            } else if matches!(
                relative.to_str(),
                Some("hacbox-state.json" | "hacbox-traffic.json" | "radium-node-totals.json")
            ) {
                result.state += size;
            } else if relative.starts_with("tmp")
                || relative.starts_with("runtime")
                || relative.to_str().is_some_and(|v| {
                    v.ends_with("-endpoint.json") || v.starts_with(".radium-part-")
                })
            {
                result.temporary += size;
            } else {
                result.other += size
            }
        }
    }
    if let Some(dir) = destination {
        result.target = Some(result.check(root, dir).unwrap_or("unavailable"))
    }
    Ok(result)
}
impl Usage {
    fn check(&mut self, root: &Path, dir: &Path) -> io::Result<&'static str> {
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Ok("unavailable");
        }
        let (from, to) = (root.canonicalize()?, dir.canonicalize()?);
        if to.starts_with(&from) || from.starts_with(&to) {
            return Ok("overlap");
        }
        for item in fs::read_dir(&to)? {
            let Some(item) = present(item)? else { continue };
            let Some(kind) = present(item.file_type())? else {
                continue;
            };
            if item.file_name() != ".DS_Store" || !kind.is_file() {
                return Ok("occupied");
            }
        }
        let path = CString::new(to.as_os_str().as_bytes())?;
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // No test files are created in the selected directory.
        let info = unsafe {
            if libc::access(path.as_ptr(), libc::W_OK | libc::X_OK) != 0
                || libc::statfs(path.as_ptr(), stat.as_mut_ptr()) != 0
            {
                return Ok("unavailable");
            }
            stat.assume_init()
        };
        if info.f_flags & libc::MNT_RDONLY as u32 != 0 {
            return Ok("unavailable");
        }
        let available = info.f_bavail.saturating_mul(info.f_bsize as u64);
        self.available = Some(available);
        Ok(if available < self.total - self.temporary {
            "space"
        } else {
            "empty"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_cache_is_excluded_from_data_migration() {
        let home = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(crate::core::data_path(home.path())).unwrap();
        fs::write(
            home.path()
                .join(format!("{UPDATE_PREFIX}{}.dmg", "a".repeat(64))),
            b"image",
        )
        .unwrap();
        fs::write(home.path().join(".radium-part-note.dmg"), b"ignore").unwrap();
        fs::write(target.path().join(".DS_Store"), b"Finder").unwrap();
        let usage = inspect_home(home.path(), Some(target.path())).unwrap();
        assert_eq!(
            (usage.updates, usage.total, usage.target),
            (5, 0, Some("empty"))
        );
        assert!(present::<()>(Err(io::ErrorKind::PermissionDenied.into())).is_err());
    }
    #[test]
    fn inventory_does_not_follow_links_or_move_a_file() {
        let root = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let path = root.path();
        for (file, n) in [
            ("hacbox-state.json", 6),
            ("runtime/cache.db", 3),
            ("runtime/tailscale/me", 5),
            (".boreal-local-v2/device.key", 8),
            ("rulesets/a", 4),
        ] {
            let f = path.join(file);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, vec![1; n]).unwrap();
        }
        std::os::unix::fs::symlink(target.path(), path.join("external")).unwrap();
        let u = inspect(path, Some(target.path())).unwrap();
        assert_eq!(
            (u.total, u.local, u.state, u.rules, u.temporary, u.skipped),
            (26, 13, 6, 4, 3, 1)
        );
        assert!(u.tailscale);
        assert!(fs::read_dir(target.path()).unwrap().next().is_none());
        assert_eq!(u.target, Some("empty"));
        fs::write(target.path().join("existing"), b"user").unwrap();
        assert_eq!(
            inspect(path, Some(target.path())).unwrap().target,
            Some("occupied")
        );
        assert_eq!(
            inspect(path, Some(&path.join("runtime"))).unwrap().target,
            Some("overlap")
        );
        assert_eq!(
            inspect(path, Some(&path.join("external"))).unwrap().target,
            Some("unavailable")
        );
        assert_eq!(fs::read(target.path().join("existing")).unwrap(), b"user");
    }
}
