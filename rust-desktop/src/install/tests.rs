use super::*;
use std::os::unix::fs::symlink;

#[test]
fn private_dmg_snapshot_pins_size_and_digest_before_mount() {
    let tmp = tempfile::tempdir_in("/private/tmp").unwrap();
    let path = tmp.path().join("candidate.dmg");
    let content = vec![42; 256 * 1024 + 17];
    let digest = format!("sha256:{:x}", Sha256::digest(&content));
    let size = content.len() as u64;
    fs::write(&path, &content).unwrap();
    assert!(snapshot(&path, &digest, size - 1).is_err());
    assert!(snapshot(&path, &digest, size + 1).is_err());
    assert!(snapshot(&path, &"0".repeat(64), size).is_err());
    let verified = snapshot(&path, &digest, size).unwrap();
    fs::write(&path, vec![21; size as usize]).unwrap();
    assert!(snapshot(&path, &digest, size).is_err());
    assert_eq!(fs::read(verified.path()).unwrap(), content);
    assert_eq!(verified.as_file().metadata().unwrap().mode() & 0o077, 0);
}

#[test]
fn refuses_image_links_and_non_files() {
    let tmp = tempfile::tempdir_in("/private/tmp").unwrap();
    let path = tmp.path().join("candidate.dmg");
    fs::write(&path, b"1").unwrap();
    let digest = format!("{:x}", Sha256::digest(b"1"));
    let link = tmp.path().join("link");
    symlink(&path, &link).unwrap();
    assert!(snapshot(&link, &digest, 1).is_err());
    assert!(snapshot(tmp.path(), &digest, 1).is_err());
    fs::hard_link(&path, tmp.path().join("second")).unwrap();
    assert!(snapshot(&path, &digest, 1).is_err());
}

#[test]
fn ordinary_boot_never_acks_or_targets_other_apps() {
    assert!(installed(MAIN).is_err());
    assert!(stage(Path::new("/nonexistent"), "1.0.6", "", 10).is_err());
    assert!(!relaunching());
    assert!(ready().is_ok());
    assert_eq!(result(), None);
}

#[test]
fn transient_volume_busy_is_retried_and_timeout_keeps_the_download() {
    let mut attempts = 0;
    detach_image(|| {
        attempts += 1;
        if attempts == 1 {
            Err(io::ErrorKind::ResourceBusy.into())
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(
        detach_image(|| Err(io::ErrorKind::TimedOut.into())),
        Err(MOUNT_BUSY)
    );
}
