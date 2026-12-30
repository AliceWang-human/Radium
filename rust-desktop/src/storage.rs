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
    local: u64,
    other: u64,
    files: u64,
    skipped: u64,
    tailscale: bool,
    target: Option<&'static str>,
    available: Option<u64>,
}

pub fn inspect(root: &Path, destination: Option<&Path>) -> io::Result<Usage> {
    if !fs::symlink_metadata(root)?.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut result = Usage::default();
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        for item in fs::read_dir(dir)? {
            let item = item?;
            let path = item.path();
            let relative = path.strip_prefix(root).expect("child of data directory");
            let info = match item.metadata() {
                Ok(info) => info,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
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
                Some("hacbox-state.json" | "hacbox-traffic.json")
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
        if fs::read_dir(&to)?.next().transpose()?.is_some() {
            return Ok("occupied");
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
