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
        state.accept(dir, release, newer);
        drop(state);
        app
    }

    // State transitions use the same decoded fixture as candidate(). A QA
    // binary only accepts its actual, separately pinned loopback feed.
    fn recheck(app: &Updater, data: &Value) -> Value {
        app.check_release(false, |_, version| release::decode(data, version))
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
        let latest = fixture().to_string().replace("1.0.6", "1.0.7");
        let checked = recheck(&app, &serde_json::from_str(&latest).unwrap());
        assert_eq!(checked["phase"], "READY");
        assert_eq!(checked["targetVersion"], "1.0.6");
        assert_eq!(checked["macOfferedVersion"], "1.0.7");
        let pkg = app.begin_install().unwrap();
        assert_eq!(pkg.version, "1.0.6");
        assert_eq!(pkg.digest, format!("{:x}", Sha256::digest(DATA)));
        assert_eq!(pkg.size, DATA.len() as u64);
        assert!(pkg.image.is_absolute());
        let mut rev = app.state()["macRevision"].as_u64().unwrap();
        for (step, label) in [
            (InstallStep::CheckingApp, "checkingApp"),
            (InstallStep::RestoringNetwork, "restoringNetwork"),
            (InstallStep::PreparingRestart, "preparingRestart"),
        ] {
            app.install_progress(step);
            let state = app.state();
            assert_eq!(state["phase"], "INSTALLING");
            assert_eq!(state["macInstallStep"], label);
            assert!(state["macRevision"].as_u64().unwrap() > rev);
            rev = state["macRevision"].as_u64().unwrap();
            assert_eq!(app.action("cancel").unwrap(), state);
            assert!(app.begin_install().is_err());
        }
        assert_eq!(app.action("cancel").unwrap()["phase"], "INSTALLING");
        assert!(app.begin_install().is_err());
        assert!(app.install_failed(CANCELLED)["error"].is_null());
        app.install_progress(InstallStep::PreparingRestart);
        assert!(app.state()["macInstallStep"].is_null());
        app.begin_install().unwrap();
        assert_eq!(app.install_failed(BUSY)["phase"], "READY");
        app.begin_install().unwrap();
        let retry = app.install_failed(crate::install::MOUNT_BUSY);
        assert_eq!(retry["phase"], "READY");
        assert_eq!(retry["error"], crate::install::MOUNT_BUSY);
        assert!(pkg.image.is_file());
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
    fn empty_oversize_or_tampered_download_can_retry_from_zero() {
        let dir = tempfile::tempdir().unwrap();
        let app = candidate(dir.path());
        for data in [&DATA[..0], b"modified!", b"toolong!123"] {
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
    fn manual_recheck_preserves_binding_and_retains_new_offer() {
        let dir = tempfile::tempdir().unwrap();
        let app = candidate(dir.path());
        download(&app, &DATA[..4]);
        let offline = app.check(false, |_| Err(UNAVAILABLE));
        assert_eq!(offline["phase"], "PAUSED");
        assert_eq!(offline["downloadedBytes"], 4);
        let next = fixture().to_string().replace("1.0.6", "1.0.7");
        let checked = recheck(&app, &serde_json::from_str(&next).unwrap());
        assert_eq!(checked["release"]["latestVersion"], "1.0.6");
        assert_eq!(checked["macOfferedVersion"], "1.0.7");
        let current = app.action("cancel").unwrap();
        assert_eq!(current["release"]["latestVersion"], "1.0.7");
        assert_eq!(current["downloadedBytes"], 0);
        assert!(current["macOfferedVersion"].is_null());
        let other = candidate(dir.path());
        download(&other, DATA);
        let mut changed = fixture();
        changed["assets"][0]["id"] = json!(1234);
        let replaced = recheck(&other, &changed);
        assert_eq!(replaced["macPackageReplaced"], true);
        assert!(other.begin_install().is_err());
        assert_eq!(other.state()["phase"], "READY");
    }

    #[test]
    fn an_interrupted_body_can_resume_or_restart_but_needs_the_full_digest() {
        for scenario in ["resume", "restart", "tampered", "cancel", "quit", "disk"] {
            let dir = tempfile::tempdir().unwrap();
            let app = candidate(dir.path());
            let prefix = if scenario == "tampered" {
                b"not!"
            } else {
                &DATA[..4]
            };
            let paused = download(&app, prefix);
            assert_eq!(paused["phase"], "PAUSED");
            assert_eq!(paused["error"], INTERRUPTED);
            assert_eq!(paused["downloadedBytes"], 4);
            assert_eq!(paused["sha256Verified"], false);
            assert_eq!(app.check(true, |_| panic!()), paused);
            assert!(app.begin_install().is_err());
            match scenario {
                "cancel" => {
                    app.action("cancel").unwrap();
                }
                "quit" => {
                    app.shutdown();
                    let next = candidate(dir.path());
                    assert_eq!(next.state()["downloadedBytes"], 4);
                    assert_eq!(next.state()["phase"], "PAUSED");
                    assert!(next.begin_install().is_err());
                    assert_eq!(download(&next, &DATA[4..])["phase"], "READY");
                    next.action("cancel").unwrap();
                }
                scenario => {
                    let done = app.download(|job, asset, offset| {
                        assert_eq!(offset, 4);
                        if scenario == "disk" {
                            return Err(DOWNLOAD_FAILED);
                        }
                        let start = if scenario == "restart" { 0 } else { offset };
                        app.write_body(job, asset, start, &mut &DATA[start as usize..])
                    });
                    if scenario == "disk" {
                        assert_eq!(done["phase"], "PAUSED");
                        assert_eq!(done["downloadedBytes"], 4);
                        app.action("cancel").unwrap();
                    } else if scenario == "tampered" {
                        assert_eq!(done["phase"], "FAILED");
                        assert!(!done["sha256Verified"].as_bool().unwrap());
                    } else {
                        assert_eq!(done["phase"], "READY");
                        assert_eq!(done["sha256Verified"], true);
                        assert!(done["error"].is_null());
                        app.action("cancel").unwrap();
                    }
                }
            }
            assert_eq!(app.state()["downloadedBytes"], 0);
            assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
        }
    }

    #[test]
    fn reopen_requires_fresh_metadata_and_the_entire_digest() {
        for change in [
            "asset",
            "digest",
            "size",
            "version",
            "installed",
            "unchanged",
            "tamper",
            "permissions",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let app = candidate(dir.path());
            download(&app, &DATA[..4]);
            let file = app.lock().image.as_ref().unwrap().path().to_owned();
            app.shutdown();
            assert!(file.is_file());
            let installed = if change == "installed" {
                "1.0.4"
            } else {
                "1.0.5"
            };
            let newer = Updater::new(installed, dir.path(), |_| {});
            assert_eq!(newer.state()["phase"], "IDLE");
            assert_eq!(newer.state()["downloadedBytes"], 0);
            assert!(newer.begin_install().is_err());
            let mut data = fixture();
            let tag = "v1.0.7";
            let asset = &mut data["assets"][0];
            match change {
                "asset" => asset["id"] = json!(77),
                "digest" => asset["digest"] = json!(format!("sha256:{}", "d".repeat(64))),
                "size" => asset["size"] = json!(DATA.len() + 1),
                "version" => {
                    asset["name"] = json!(asset["name"].as_str().unwrap().replace("v1.0.6", tag));
                    asset["browser_download_url"] = json!(
                        asset["browser_download_url"]
                            .as_str()
                            .unwrap()
                            .replace("v1.0.6", tag)
                    );
                    data["tag_name"] = json!(tag);
                    data["html_url"] = json!(format!(
                        "https://github.com/AliceWang-human/Radium/releases/tag/{tag}"
                    ));
                }
                "tamper" => fs::write(&file, b"oops").unwrap(),
                "permissions" => {
                    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap()
                }
                _ => {}
            }
            let (release, yes) = release::decode(&data, installed).unwrap();
            assert!(yes && release.installer_asset.is_some());
            newer.lock().accept(dir.path(), release, yes);
            if matches!(change, "unchanged" | "tamper") {
                assert_eq!(newer.state()["phase"], "PAUSED");
                assert_eq!(newer.state()["error"], "mac_update_recovered");
                let state = download(&newer, &DATA[4..]);
                assert_eq!(state["sha256Verified"], change == "unchanged");
                if change == "tamper" {
                    assert_eq!(state["error"], INVALID)
                }
                newer.action("cancel").unwrap();
            } else {
                assert_eq!(newer.state()["downloadedBytes"], 0);
                if change == "permissions" {
                    assert_eq!(newer.state()["error"], "mac_update_cache_invalid");
                    assert!(!file.exists());
                    assert_eq!(download(&newer, DATA)["sha256Verified"], true);
                } else {
                    assert!(!file.exists(), "{change}");
                }
            }
        }
    }

    #[test]
    fn network_failure_preserves_release_and_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let app = candidate(dir.path());
        let state = app.check(false, |_| Err(UNAVAILABLE));
        assert_eq!(state["hasUpdate"], true);
        assert!(!state["release"].is_null());
        download(&app, &DATA[..4]);
        for error in [UNAVAILABLE, DOWNLOAD_FAILED, INTERRUPTED] {
            let state = app.download(|_, _, _| Err(error));
            assert_eq!(state["phase"], "PAUSED");
            assert_eq!(state["downloadedBytes"], 4);
        }
        let state =
            app.download(|job, asset, _| app.write_body(job, asset, 0, &mut std::io::empty()));
        assert_eq!(state["downloadedBytes"], 4);
        assert_eq!(download(&app, &DATA[4..])["phase"], "READY");
    }

    #[test]
    fn complete_image_is_preserved_and_reverified_after_fresh_release() {
        for tamper in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let app = candidate(dir.path());
            download(&app, DATA);
            let image = app.lock().image.as_ref().unwrap().path().to_owned();
            app.shutdown();
            assert!(image.is_file());
            if tamper {
                fs::write(&image, vec![7; DATA.len()]).unwrap();
            }
            let next = Updater::new("1.0.5", dir.path(), |_| {});
            assert!(next.begin_install().is_err());
            let state = recheck(&next, &fixture());
            assert_eq!(state["sha256Verified"], !tamper);
            assert_eq!(state["phase"], if tamper { "FAILED" } else { "READY" });
            assert_eq!(next.begin_install().is_ok(), !tamper);
            next.shutdown();
            assert!(!image.exists());
        }
    }

    #[test]
    fn pause_and_resume_excludes_stale_worker_writes() {
        for restart in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let app = candidate(dir.path());
            let finished = app.download(|job, asset, _| {
                assert_eq!(
                    app.write_body(job, asset, 0, &mut &DATA[..4]),
                    Err(INTERRUPTED)
                );
                let paused = app.action("pause").unwrap();
                assert_eq!(paused["phase"], "PAUSED");
                assert_eq!(paused["downloadedBytes"], 4);
                assert_eq!(app.check(true, |_| panic!()), paused);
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
