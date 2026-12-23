use super::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

const DATA: &[u8] = b"candidate";

fn fixture() -> Value {
    let name = "Radium-v1.0.6-macos-arm64.dmg";
    let base = if cfg!(feature = "qa-updater") {
        "http://127.0.0.1:18766"
    } else {
        "https://github.com/AliceWang-human/Radium/releases"
    };
    json!({
        "tag_name":"v1.0.6", "draft":false, "prerelease":false,
        "html_url":"https://github.com/AliceWang-human/Radium/releases/tag/v1.0.6",
        "body":"   中文\n\nnotes   ",
        "assets":[{
            "name":name, "state":"uploaded", "id":1, "size":DATA.len(),
            "digest":format!("sha256:{:X}", Sha256::digest(DATA)),
            "browser_download_url":format!("{base}/download/v1.0.6/{name}")
        }]
    })
}

#[test]
fn independent_release_channel() {
    let mut first = fixture();
    first["tag_name"] = json!("v1.0.0");
    first["html_url"] = json!("https://github.com/AliceWang-human/Radium/releases/tag/v1.0.0");
    assert!(!release::decode(&first, "1.0.8").unwrap().1);
    assert!(!release::decode(&first, "1.0.0").unwrap().1);
    let mut next = fixture();
    assert!(release::decode(&next, "1.0.0").unwrap().1);
    next["assets"][0]["browser_download_url"] = json!(
        "https://github.com/AliceWang-human/Barium/releases/download/v1.0.6/Radium-v1.0.6-macos-arm64.dmg"
    );
    assert!(
        release::decode(&next, "1.0.0")
            .unwrap()
            .0
            .installer_asset
            .is_none()
    );
    next["html_url"] = json!("https://github.com/AliceWang-human/Barium/releases/tag/v1.0.6");
    assert!(release::decode(&next, "1.0.0").is_err());
}

#[test]
fn only_stable_fixed_repository_releases() {
    let mut data = fixture();
    for invalid in [
        "",
        "1.0",
        "+1.0.6",
        "01.0.6",
        "1.0.6.0",
        "1.0.6-rc1",
        "1.0.1000000000",
    ] {
        assert!(release::version(invalid).is_err());
    }
    assert!(release::decode(&data, "1.0.5").unwrap().1);
    assert!(!release::decode(&data, "1.0.6").unwrap().1);
    assert!(!release::decode(&data, "1.0.10").unwrap().1);
    assert!(release::parse(&vec![0; 524289], "1.0.5").is_err());
    for (key, value) in [
        ("draft", json!(true)),
        ("prerelease", json!(true)),
        ("tag_name", json!("1.0.6")),
        (
            "html_url",
            json!("https://github.com/example/Barium/releases/tag/v1.0.6"),
        ),
    ] {
        data[key] = value;
        assert!(release::decode(&data, "1.0.5").is_err());
        data = fixture();
    }
}

#[test]
fn exact_fixture_pin_checks_all_bytes_before_decoding() {
    let bytes = fixture().to_string();
    let pins = format!(
        "{:x},{:x}",
        Sha256::digest(b"previous"),
        Sha256::digest(bytes.as_bytes())
    );
    assert!(release::pin(bytes.as_bytes(), Some(&pins)).is_ok());
    assert!(release::pin(b"previous", Some(&pins)).is_ok());
    assert!(release::pin(bytes.as_bytes(), None).is_err());
    assert!(release::pin((bytes + "\n").as_bytes(), Some(&pins)).is_err());
}

#[test]
#[cfg(target_arch = "aarch64")]
fn radium_never_selects_a_previous_lab_or_electron_package() {
    let mut release = fixture();
    let radium = release["assets"][0].clone();
    let url = radium["browser_download_url"].as_str().unwrap();
    let mut assets = vec![];
    for previous in ["Barium", "Barium-Rust-Network-Lab"] {
        let mut old = radium.clone();
        old["name"] = json!(format!("{previous}-v1.0.6-macos-arm64.dmg"));
        old["browser_download_url"] = json!(url.replace("Radium-", &format!("{previous}-")));
        assets.push(old);
    }
    release["assets"] = json!(assets);
    let decode = |data: &Value| release::decode(data, "1.0.5").unwrap().0.installer_asset;
    assert!(decode(&release).is_none());
    release["assets"]
        .as_array_mut()
        .unwrap()
        .push(radium.clone());
    assert_eq!(decode(&release).unwrap().download_url, url);
    release["assets"][2]["browser_download_url"] =
        release["assets"][1]["browser_download_url"].clone();
    assert!(decode(&release).is_none());
}

#[test]
fn rejects_ambiguous_or_substituted_installer() {
    let rejected = |data: Value| {
        assert!(
            release::decode(&data, "1.0.5")
                .unwrap()
                .0
                .installer_asset
                .is_none()
        )
    };
    let mut data = fixture();
    data["assets"] = json!([data["assets"][0], data["assets"][0]]);
    rejected(data);
    for (key, value) in [
        ("name", json!("Barium-v1.0.6-macos-arm64.dmg")),
        (
            "browser_download_url",
            json!("https://example.org/file.dmg"),
        ),
        ("size", json!(0)),
        ("size", json!(536870913)),
        ("size", json!(1.5)),
        ("id", json!(-1)),
        ("id", json!(9007199254740992_u64)),
        ("state", json!("failed")),
        ("digest", json!(null)),
        ("digest", json!("sha256:ab")),
        ("digest", json!(format!("sha256:{}", "z".repeat(64)))),
    ] {
        let mut data = fixture();
        data["assets"][0][key] = value;
        rejected(data);
    }
}

#[test]
fn explicit_range_or_complete_restart_only() {
    let offset = |text: &str| http::Headers::read(&mut text.as_bytes())?.start(4, 9);
    assert_eq!(
        offset("HTTP/2 206\r\nContent-range: bytes 4-8/9\r\ncontent-length: 5\r\n\r\n"),
        Ok(4)
    );
    assert_eq!(
        offset("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"),
        Ok(0)
    );
    for invalid in [
        "HTTP/2 200\r\nContent-Length: 8\r\n\r\n",
        "HTTP/2 206\r\nContent-Range: bytes 3-8/9\r\n\r\n",
        "HTTP/2 206\r\nContent-Range: bytes 4-8/9\r\nContent-Length: 4\r\n\r\n",
        "HTTP/2 206\r\n\r\n",
        "HTTP/2 200\r\nContent-Encoding: gzip\r\n\r\n",
        "HTTP/2 200\r\nContent-Length: 9\r\nContent-Length: 9\r\n\r\n",
        "HTTP/2 404\r\n\r\n",
        "HTTP/2 200\r\n",
    ] {
        assert!(offset(invalid).is_err());
    }
    assert!(offset(&format!("HTTP/2 200\r\nX: {}\r\n\r\n", "a".repeat(65536))).is_err());
}

#[test]
fn only_github_asset_redirects_and_unambiguous_system_proxies() {
    let url = "https://release-assets.githubusercontent.com/github-production-release-asset/1?x=y";
    assert!(http::github_asset(url));
    for invalid in [
        url.replace("https:", "http:"),
        url.replace(".com", ".com.evil.test"),
        url.replace(".com", ".com@evil.test"),
        url.replace(".com", ".com:123"),
        url.replace("github-production", "other"),
        url.replace("/1?", "/../1?"),
        url.replace("/1?", "/%2e%2e/1?"),
        format!("{url}#trick"),
        format!("{url}\nurl=https://example.org"),
        format!("{url}\""),
        format!("{url}\\"),
    ] {
        assert!(!http::github_asset(&invalid));
    }
    let proxy = "  HTTPSEnable : 1\n  HTTPSProxy : 127.0.0.1\n  HTTPSPort : 17891";
    assert_eq!(
        http::proxy_address(proxy).unwrap().as_deref(),
        Some("http://127.0.0.1:17891")
    );
    assert!(http::proxy_address(&proxy.replace("127.0.0.1", "local@example.org")).is_err());
    assert!(http::proxy_address("  ProxyAutoConfigEnable : 1").is_err());
    assert_eq!(http::proxy_address("  HTTPSEnable : 0"), Ok(None));
}

#[test]
fn preferences_are_private_persistent_and_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(PREFS);
    assert_eq!(automatic_enabled(&path), !cfg!(feature = "qa-updater"));
    fs::write(&path, "junk").unwrap();
    assert!(!automatic_enabled(&path));
    fs::write(&path, format!("{{\"automatic\":true}}{}", " ".repeat(128))).unwrap();
    assert!(!automatic_enabled(&path));
    fs::remove_file(&path).unwrap();
    let other = dir.path().join("other");
    fs::write(&other, r#"{"automatic":true}"#).unwrap();
    symlink(&other, &path).unwrap();
    let app = Updater::new("1.0.5", dir.path(), |_| {});
    assert_eq!(app.state()["macAutomatic"], false);
    app.action("enable").unwrap();
    assert!(automatic_enabled(&path));
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o077, 0);
    app.action("disable").unwrap();
    assert!(!automatic_enabled(&path));
    assert!(automatic_enabled(&other));
    assert_eq!(app.automatic()["phase"], "IDLE");
    assert!(app.action("https://example.org").is_err());
}

#[test]
fn cancelled_check_cannot_republish_or_activate_package() {
    let dir = tempfile::tempdir().unwrap();
    let app = Updater::new("1.0.5", dir.path(), |_| {});
    app.action("enable").unwrap();
    let response = app.check(true, |job| {
        assert_eq!(app.state()["phase"], "CHECKING");
        app.action("disable").unwrap();
        assert_eq!(job.running(), Err(CANCELLED));
        Ok(fixture().to_string().into_bytes())
    });
    assert_eq!(response["phase"], "IDLE");
    assert!(response["release"].is_null());
    app.action("enable").unwrap();
    let result = app.check(true, |_| Err(UNAVAILABLE));
    assert_eq!(result["error"], UNAVAILABLE);
    assert_eq!(app.check(true, |_| panic!()), result);
}

#[test]
#[cfg(not(feature = "qa-updater"))]
fn check_publishes_release_notes_but_never_downloads_the_electron_installer() {
    let dir = tempfile::tempdir().unwrap();
    let app = Updater::new("1.0.5", dir.path(), |_| {});
    let mut data = fixture();
    data["assets"][0]["name"] = json!("Barium-v1.0.6-macos-arm64.dmg");
    let state = app.check(true, |_| Ok(data.to_string().into_bytes()));
    assert_eq!(state["phase"], "IDLE");
    assert_eq!(state["hasUpdate"], true);
    assert_eq!(state["release"]["releaseNotes"], "中文\n\nnotes");
    assert!(state["release"]["installerAsset"].is_null());
    assert_ne!(state["checkedAtMs"], 0);
    assert_eq!(app.check(true, |_| panic!()), state);
    assert_eq!(app.action("download").unwrap()["error"], NO_ASSET);
    assert!(app.begin_install().is_err());
}

#[cfg(target_arch = "aarch64")]
mod arm64 {
    use super::*;

    fn candidate(dir: &Path) -> Updater {
        let app = Updater::new("1.0.5", dir, |_| {});
        let (release, newer) = release::decode(&fixture(), "1.0.5").unwrap();
        let mut state = app.lock();
        state.release = Some(release);
        state.newer = newer;
        drop(state);
        app
    }

    fn download(app: &Updater, mut bytes: &[u8]) -> Value {
        app.download(|job, asset, offset| app.write_body(job, asset, offset, &mut bytes))
    }

    #[test]
    fn verified_file_rechecked_before_install_and_removed_after_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let app = candidate(dir.path());
        let ready = download(&app, DATA);
        assert_eq!(ready["phase"], "READY");
        assert_eq!(ready["sha256Verified"], true);
        assert_eq!(ready["targetVersion"], "1.0.6");
        assert_eq!(ready["readyFilePath"], "");
        assert_eq!(app.check(false, |_| panic!()), ready);
        let pkg = app.begin_install().unwrap();
        assert_eq!(pkg.version, "1.0.6");
        assert_eq!(pkg.digest, format!("{:x}", Sha256::digest(DATA)));
        assert_eq!(pkg.size, DATA.len() as u64);
        assert!(pkg.image.is_absolute());
        assert_eq!(app.action("cancel").unwrap()["phase"], "INSTALLING");
        assert!(app.begin_install().is_err());
        assert!(app.install_failed(CANCELLED)["error"].is_null());
        app.begin_install().unwrap();
        assert_eq!(app.install_failed(BUSY)["phase"], "READY");
        app.begin_install().unwrap();
        assert_eq!(
            app.install_failed("private error")["error"],
            "mac_update_install_failed"
        );
        app.begin_install().unwrap();
        app.shutdown();
        assert!(!pkg.image.exists());
        assert_eq!(app.action("download").unwrap()["phase"], "IDLE");
    }

    #[test]
    fn altered_linked_and_public_files_never_reach_installer() {
        for scenario in ["digest", "symlink", "hardlink", "permissions"] {
            let dir = tempfile::tempdir().unwrap();
            let app = candidate(dir.path());
            assert_eq!(download(&app, DATA)["phase"], "READY");
            let file = app.lock().image.as_ref().unwrap().path().to_owned();
            let other = dir.path().join("other");
            match scenario {
                "digest" => fs::write(&file, b"modified!").unwrap(),
                "symlink" => {
                    fs::rename(&file, &other).unwrap();
                    symlink(&other, &file).unwrap();
                }
                "hardlink" => fs::hard_link(&file, &other).unwrap(),
                _ => fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap(),
            }
            assert_eq!(app.begin_install().err().as_deref(), Some(INVALID));
            assert_eq!(app.state()["error"], INVALID);
            assert!(!file.exists());
            if other.exists() {
                assert_eq!(fs::read(other).unwrap(), DATA);
            }
        }
    }

    #[test]
    fn interrupted_download_and_tampered_bytes_can_retry_from_zero() {
        let dir = tempfile::tempdir().unwrap();
        let app = candidate(dir.path());
        for data in [&DATA[..2], b"modified!", b"toolong!123"] {
            let failed = download(&app, data);
            assert_eq!(failed["phase"], "FAILED");
            assert_eq!(failed["downloadedBytes"], 0);
            assert_eq!(failed["sha256Verified"], false);
            assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
        }
        assert_eq!(download(&app, DATA)["phase"], "READY");
        app.begin_install().unwrap();
        assert_eq!(app.install_failed(INVALID)["error"], INVALID);
        assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[test]
    fn pause_and_resume_excludes_stale_worker_writes() {
        for restart in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let app = candidate(dir.path());
            let finished = app.download(|job, asset, _| {
                assert_eq!(
                    app.write_body(job, asset, 0, &mut &DATA[..4]),
                    Err(DOWNLOAD_FAILED)
                );
                let paused = app.action("pause").unwrap();
                assert_eq!(paused["phase"], "PAUSED");
                assert_eq!(paused["downloadedBytes"], 4);
                assert_eq!(app.check(false, |_| panic!()), paused);
                let resumed = app.download(|new_job, asset, offset| {
                    assert_eq!(offset, 4);
                    assert_eq!(
                        app.write_body(job, asset, 0, &mut &b"stale"[..]),
                        Err(CANCELLED)
                    );
                    let start = if restart { 0 } else { offset };
                    app.write_body(new_job, asset, start, &mut &DATA[start as usize..])
                });
                assert_eq!(resumed["phase"], "READY");
                assert!(resumed["macRevision"].as_u64() > paused["macRevision"].as_u64());
                Err(CANCELLED)
            });
            assert_eq!(finished["phase"], "READY");
            assert_eq!(app.action("cancel").unwrap()["phase"], "IDLE");
            assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
        }
    }
}
