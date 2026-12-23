#![cfg(unix)]
use barium_rust_lab::{Phase, Session, Snapshot};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};
use tempfile::{TempDir, tempdir};

fn fake_core(script: &str) -> TempDir {
    let root = tempdir().unwrap();
    fs::create_dir(root.path().join("bin")).unwrap();
    fs::create_dir(root.path().join("rulesets")).unwrap();
    let core = root.path().join("bin/boreal-lab-core");
    fs::write(&core, format!("#!/bin/sh\nset -eu\n{script}\n")).unwrap();
    fs::set_permissions(core, fs::Permissions::from_mode(0o700)).unwrap();
    root
}

fn wait_for(session: &Session, phase: Phase) -> Snapshot {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let view = session.snapshot();
        if view.phase == phase {
            return view;
        }
        assert!(
            Instant::now() < deadline && view.phase != Phase::Error,
            "unexpected phase {:?} {:?}",
            view.phase,
            view.error
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn isolated_home_single_core_and_shutdown_by_eof() {
    let frames: Vec<_> = include_str!("../fixtures/replay.jsonl").lines().collect();
    let core = fake_core(&format!(
        r#"
test "$1" = "--stdio"
test "$2" = "--data-dir"
test "$3" = "$HOME/Library/Application Support/Boreal Lab"
test "$4" = "--ruleset-dir"
test "$HOME" = "$TMPDIR"
test "$HOME" = "$CFFIXED_USER_HOME"
test -s "$3/hacbox-state.json"
test -z "${{HTTP_PROXY:-}}${{HTTPS_PROXY:-}}"
printf '%s' "$HOME" > "$5/home"
read -r a
printf '%s\n' '{}'
read -r b
read -r c
printf '%s\n' '{}' '{}'
if read -r extra; then exit 10; fi
touch "$5/eof"
"#,
        frames[0], frames[2], frames[1]
    ));
    let cache = tempdir().unwrap();
    let mut first = Session::start(core.path(), cache.path()).unwrap();
    let ready = wait_for(&first, Phase::Ready);
    let home = fs::read_to_string(core.path().join("rulesets/home")).unwrap();
    assert_eq!(
        fs::metadata(&home).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(Session::start(core.path(), cache.path()).is_err());
    assert_eq!(first.snapshot().pid, ready.pid);
    first.shutdown();
    first.shutdown();
    assert!(core.path().join("rulesets/eof").is_file());
    assert!(!Path::new(&home).exists());
    assert_eq!(first.snapshot().phase, Phase::Stopped);
    assert!(first.snapshot().pid.is_none());
    drop(first);
    let second = Session::start(core.path(), cache.path()).unwrap();
    assert_ne!(wait_for(&second, Phase::Ready).pid, ready.pid);
}

#[test]
fn failure_before_unlock_or_broken_rpc_is_terminal() {
    for script in [
        "echo mac_state_unlocking >&2;exit 78",
        "printf '{broken'",
        "echo malformed",
    ] {
        let core = fake_core(script);
        let cache = tempdir().unwrap();
        let session = Session::start(core.path(), cache.path()).unwrap();
        let failed = wait_for(&session, Phase::Error);
        assert!(failed.pid.is_none() && failed.error.is_some());
    }
}

#[test]
fn nonresponsive_child_cannot_hold_quit_open() {
    let core = fake_core("exec /bin/sleep 30");
    let cache = tempdir().unwrap();
    let mut session = Session::start(core.path(), cache.path()).unwrap();
    let now = Instant::now();
    session.shutdown();
    assert!(now.elapsed() < Duration::from_secs(6));
    assert_eq!(session.snapshot().phase, Phase::Stopped);
}

#[test]
fn missing_lab_resources_never_fall_back_to_release() {
    let root = tempdir().unwrap();
    let cache = tempdir().unwrap();
    assert!(Session::start(root.path(), cache.path()).is_err());
}

#[test]
#[ignore = "requires a locally built macOS Lab core"]
fn bundled_real_core() {
    let cache = tempdir().unwrap();
    let resources = std::env::var_os("BARIUM_LAB_RESOURCES").unwrap();
    let mut lab = Session::start(Path::new(&resources), cache.path()).unwrap();
    let view = wait_for(&lab, Phase::Ready);
    assert_eq!(view.version, "sing-box 1.14.6");
    assert_eq!((view.nodes, view.groups, view.rules), (3, 2, 1));
    assert_eq!(view.revision, 1);
    lab.shutdown();
    assert_eq!(lab.snapshot().phase, Phase::Stopped);
}
