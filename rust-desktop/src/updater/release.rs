use super::{Result, UNAVAILABLE};
use serde::Serialize;
use serde_json::Value;

pub(super) const MAX_METADATA: u64 = 512 * 1024;
const MAX_PACKAGE: u64 = 512 * 1024 * 1024;
const RELEASES: &str = "https://github.com/AliceWang-human/Radium/releases";

#[cfg(not(feature = "qa-updater"))]
pub(super) const API: &str = "https://api.github.com/repos/AliceWang-human/Radium/releases/latest";
#[cfg(feature = "qa-updater")]
pub(super) const API: &str = "http://127.0.0.1:18766/releases/latest";

#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Asset {
    asset_id: String,
    name: String,
    pub size: u64,
    pub download_url: String,
    pub sha256: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Release {
    latest_tag: String,
    pub latest_version: String,
    sing_box_version: &'static str,
    published_at: String,
    prerelease: bool,
    release_notes: String,
    pub html_url: String,
    update_asset: Option<Asset>,
    pub installer_asset: Option<Asset>,
}

pub(super) fn version(text: &str) -> Result<[u32; 3]> {
    let mut parts = text.split('.');
    let mut values = [0; 3];
    for value in &mut values {
        let part = parts.next().ok_or(UNAVAILABLE)?;
        if part.len() > 9
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(UNAVAILABLE);
        }
        *value = part.parse().map_err(|_| UNAVAILABLE)?;
    }
    if parts.next().is_some() {
        return Err(UNAVAILABLE);
    }
    Ok(values)
}

fn installer(tag: &str, assets: &Value) -> Option<Asset> {
    if !cfg!(target_arch = "aarch64") {
        return None;
    }
    let name = format!("Radium-{tag}-macos-arm64.dmg");
    let mut matches = assets.as_array()?.iter().filter(|v| v["name"] == name);
    let asset = matches.next()?;
    let id = asset["id"].as_u64()?;
    let size = asset["size"].as_u64()?;
    let sha256 = asset["digest"].as_str()?.strip_prefix("sha256:")?;
    #[cfg(not(feature = "qa-updater"))]
    let download_url = format!("{RELEASES}/download/{tag}/{name}");
    #[cfg(feature = "qa-updater")]
    let download_url = format!("http://127.0.0.1:18766/download/{tag}/{name}");
    if matches.next().is_some()
        || asset["state"] != "uploaded"
        || asset["browser_download_url"] != download_url
        || !(1..=9_007_199_254_740_991).contains(&id)
        || !(1..=MAX_PACKAGE).contains(&size)
        || sha256.len() != 64
        || !sha256.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    Some(Asset {
        asset_id: id.to_string(),
        name,
        size,
        download_url,
        sha256: sha256.to_ascii_lowercase(),
    })
}

// The loopback server is untrusted too. Pin whole, exact fixtures in QA binaries,
// including the URL, version and package digest. Never read this from app state.
#[cfg(any(feature = "qa-updater", test))]
pub(super) fn pin(bytes: &[u8], pins: Option<&str>) -> Result<()> {
    use sha2::{Digest, Sha256};
    let digest = format!("{:x}", Sha256::digest(bytes));
    if pins.is_some_and(|list| list.split(',').any(|pin| pin == digest)) {
        Ok(())
    } else {
        Err(super::INVALID)
    }
}

pub(super) fn parse(bytes: &[u8], installed: &str) -> Result<(Release, bool)> {
    if bytes.len() as u64 > MAX_METADATA {
        return Err(UNAVAILABLE);
    }
    #[cfg(feature = "qa-updater")]
    pin(bytes, option_env!("BARIUM_QA_FEED_SHA256"))?;
    let data: Value = serde_json::from_slice(bytes).map_err(|_| UNAVAILABLE)?;
    decode(&data, installed)
}

pub(super) fn decode(data: &Value, installed: &str) -> Result<(Release, bool)> {
    let tag = data["tag_name"].as_str().ok_or(UNAVAILABLE)?;
    let candidate = tag.strip_prefix('v').ok_or(UNAVAILABLE)?;
    let newer = version(candidate)? > version(installed)?;
    let html_url = format!("{RELEASES}/tag/{tag}");
    if data["draft"] != false || data["prerelease"] != false || data["html_url"] != html_url {
        return Err(UNAVAILABLE);
    }
    Ok((
        Release {
            latest_tag: tag.into(),
            latest_version: candidate.into(),
            sing_box_version: "",
            published_at: data["published_at"].as_str().unwrap_or_default().into(),
            prerelease: false,
            release_notes: data["body"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .chars()
                .take(65536)
                .collect(),
            html_url,
            update_asset: None,
            installer_asset: installer(tag, &data["assets"]),
        },
        newer,
    ))
}
