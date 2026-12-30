use super::*;
use std::{
    fs::{self, OpenOptions, Permissions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::Path,
    process::{Command, Stdio},
};
use tempfile::TempDir;
use transaction::{NAME, RECEIPT, Receipt, verify::Bundle};

fn fixture() -> (TempDir, Transaction) {
    let root = tempfile::tempdir_in("/private/tmp").unwrap();
    let dir = root.path().join("slot");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    let bundle = |parent: &Path, release: &str| {
        let path = parent.join(NAME);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("version"), release).unwrap();
        let m = fs::metadata(path).unwrap();
        Bundle {
            dev: m.dev(),
            ino: m.ino(),
            version: release.into(),
            team: "not set".into(),
            seal: release.into(),
        }
    };
    let receipt = Receipt {
        token: uuid::Uuid::new_v4().to_string(),
        old: bundle(root.path(), "1.0.5"),
        new: bundle(&dir, "1.0.6"),
    };
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(RECEIPT))
        .unwrap();
    serde_json::to_writer(file, &receipt).unwrap();
    fs::write(root.path().join("user-data"), "untouched").unwrap();
    (root, Transaction::read(dir).unwrap())
}

#[test]
fn radium_updates_are_separate_from_legacy_lab_transactions() {
    assert_eq!(
        transaction::applications().join(NAME),
        Path::new("/Applications/Radium.app")
    );
    let uid = unsafe { libc::getuid() };
    assert_eq!(
        slot(),
        Path::new(&format!("/Applications/.Radium-Network-Update-{uid}"))
    );
}

#[test]
fn interrupted_exchange_is_recoverable_from_inodes_without_a_phase_bit() {
    let (root, tx) = fixture();
    let version = root.path().join(NAME).join("version");
    assert!(!tx.order().unwrap());
    tx.exchange(false).unwrap();
    assert_eq!(fs::read_to_string(&version).unwrap(), "1.0.6");
    let slot = tx.dir.clone();
    drop(tx);
    let resumed = Transaction::read(slot.clone()).unwrap();
    assert!(resumed.order().unwrap());
    assert!(!resumed.acknowledged(None));
    assert!(resumed.exchange(false).is_err());
    resumed.exchange(true).unwrap();
    assert_eq!(fs::read_to_string(&version).unwrap(), "1.0.5");
    resumed.finish(false).unwrap();
    assert!(!slot.exists());
    assert_eq!(
        fs::read_to_string(root.path().join("user-data")).unwrap(),
        "untouched"
    );
}

#[test]
fn lock_follows_child_and_is_released_if_it_exits() {
    let (_root, tx) = fixture();
    tx.file.try_lock().unwrap();
    let other = Transaction::read(tx.dir.clone()).unwrap();
    let mut child = Command::new("/bin/sleep")
        .arg("5")
        .stdin(Stdio::from(tx.file.try_clone().unwrap()))
        .spawn()
        .unwrap();
    drop(tx);
    assert!(matches!(
        other.file.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    child.kill().unwrap();
    child.wait().unwrap();
    // Parallel process launches may briefly inherit the descriptor before exec.
    // Keep the live-child check above strict and bound the eventual release.
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match other.file.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("update lock was not released: {e}"),
        }
    }
}

#[test]
fn stale_or_wrong_process_ack_cannot_retire_the_previous_version() {
    let (root, tx) = fixture();
    tx.exchange(false).unwrap();
    let mut child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
    let ack = tx.dir.join("ready");
    fs::write(&ack, format!("stale:{}", child.id())).unwrap();
    assert!(!tx.acknowledged(None));
    fs::write(&ack, format!("{}:{}", tx.receipt.token, child.id() + 1)).unwrap();
    assert!(!tx.acknowledged(Some(child.id())));
    fs::write(&ack, format!("{}:{}", tx.receipt.token, child.id())).unwrap();
    assert!(healthy(&tx, &mut child, Duration::ZERO).unwrap());
    assert!(child.try_wait().unwrap().is_none());
    child.kill().unwrap();
    child.wait().unwrap();
    tx.finish(true).unwrap();
    assert_eq!(
        fs::read_to_string(root.path().join(NAME).join("version")).unwrap(),
        "1.0.6"
    );
}

#[test]
fn crashed_or_hung_trial_cannot_pass_readiness() {
    let (_root, tx) = fixture();
    let mut failed = Command::new("/usr/bin/false").spawn().unwrap();
    assert!(!healthy(&tx, &mut failed, Duration::from_secs(1)).unwrap());
    let mut hung = Command::new("/bin/sleep").arg("5").spawn().unwrap();
    assert!(!healthy(&tx, &mut hung, Duration::ZERO).unwrap());
    assert!(hung.try_wait().unwrap().is_some());
}

#[test]
fn replaced_inodes_and_symlinks_never_get_swapped_or_retired() {
    let (root, tx) = fixture();
    let path = tx.dir.join(NAME);
    let saved = root.path().join("saved");
    fs::rename(&path, &saved).unwrap();
    symlink(&saved, &path).unwrap();
    assert!(tx.exchange(false).is_err());
    assert!(tx.finish(false).is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(tx.exchange(false).is_err());
    assert_eq!(fs::read_to_string(saved.join("version")).unwrap(), "1.0.6");
    assert_eq!(
        fs::read_to_string(root.path().join(NAME).join("version")).unwrap(),
        "1.0.5"
    );
}

#[test]
fn downgrade_and_signing_team_changes_are_blocked() {
    let (_root, mut tx) = fixture();
    tx.receipt.new.version = "1.0.4".into();
    assert!(tx.receipt.validate().is_err());
    tx.receipt.new.version = tx.receipt.old.version.clone();
    assert!(tx.receipt.validate().is_err());
    tx.receipt.new.version = "1.0.6".into();
    tx.receipt.old.team = "TEAM123456".into();
    assert!(tx.receipt.validate().is_err());
}

#[test]
fn exchange_failure_requires_explicit_qa_flag() {
    let fault = cfg!(feature = "qa-updater") && option_env!("BARIUM_QA_FAIL_SWAP") == Some("1");
    for version in ["1.0.8", "1.0.9"] {
        let (_root, mut tx) = fixture();
        tx.receipt.new.version = version.into();
        let result = exchange(&tx);
        if fault {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        } else {
            result.unwrap();
        }
        assert_eq!(tx.order().unwrap(), !fault);
    }
}

#[test]
fn a_failed_check_can_reap_an_already_exited_trial() {
    let mut trial = Command::new("/usr/bin/false").spawn().unwrap();
    trial.wait().unwrap();
    assert!(!stop_trial(&mut trial).unwrap());
}

#[test]
fn retired_cleanup_error_does_not_block_the_restored_app() {
    let (root, tx) = fixture();
    fs::write(tx.dir.join(".unrelated"), b"unchanged").unwrap();
    tx.exchange(false).unwrap();
    tx.exchange(true).unwrap();
    tx.finish(false).unwrap();
    assert!(!tx.dir.exists());
    assert_eq!(
        fs::read_to_string(root.path().join(NAME).join("version")).unwrap(),
        "1.0.5"
    );
    let retired = fs::read_dir(root.path())
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".Radium-Network-retired-")
        })
        .unwrap();
    assert_eq!(
        fs::read(retired.path().join(".unrelated")).unwrap(),
        b"unchanged"
    );
}
