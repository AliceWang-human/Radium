//! Only the native save panel supplies destinations. The renderer supplies
//! links, never a path or encoded file bytes.
use crate::{core::Reply, native};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::{ffi::c_char, fs, io::Write, path::Path};
use tauri::WebviewWindow;

unsafe extern "C" {
    fn radium_qr(bytes: *const u8, len: usize) -> *mut c_char;
}

const ERROR: &str = "share_failed";
fn validate(text: &str) -> Result<(), &'static str> {
    if text.len() > 8 << 20
        || text.is_empty()
        || !text.split('\n').all(|line| {
            line.split_once("://").is_some_and(|(scheme, rest)| {
                scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
                    && !rest.is_empty()
                    && !line.chars().any(char::is_control)
            })
        })
    {
        return Err(ERROR);
    }
    Ok(())
}
fn png(text: &str) -> Result<String, &'static str> {
    // SAFETY: radium_qr copies this slice before returning an owned C string.
    unsafe { native::take_text(radium_qr(text.as_ptr(), text.len())) }.ok_or(ERROR)
}
fn save(path: &Path, ext: &str, bytes: &[u8]) -> Result<(), &'static str> {
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
        || fs::symlink_metadata(path).is_ok_and(|m| !m.is_file())
    {
        return Err(ERROR);
    }
    let mut tmp =
        tempfile::NamedTempFile::new_in(path.parent().ok_or(ERROR)?).map_err(|_| ERROR)?;
    tmp.write_all(bytes).map_err(|_| ERROR)?;
    tmp.as_file().sync_all().map_err(|_| ERROR)?;
    tmp.persist(path).map_err(|_| ERROR)?;
    Ok(())
}
pub fn run(window: &WebviewWindow, cmd: &str, text: &str) -> Reply {
    validate(text)?;
    if cmd == "share-qr" {
        return Ok(json!(png(text)?));
    }
    let (kind, ext, data) = match cmd {
        "share-png" => (4, "png", STANDARD.decode(png(text)?).map_err(|_| ERROR)?),
        "share-txt" => (5, "txt", text.as_bytes().to_vec()),
        _ => return Err(ERROR.into()),
    };
    let Some(path) = native::choose(window, kind)? else {
        return Ok(json!(false));
    };
    if !window.is_visible().unwrap_or(false) {
        return Err(ERROR.into());
    }
    save(&path, ext, &data)?;
    Ok(json!(true))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn links_and_png_are_bounded() {
        for bad in [
            "",
            "abc",
            "file\0://x",
            "https://x\r\nabc",
            "https://a\n",
            "a://",
        ] {
            assert!(validate(bad).is_err());
        }
        assert!(validate("vless://demo#名称\nss://user").is_ok());
        assert!(png(&"a".repeat(2001)).is_err());
        let bytes = STANDARD
            .decode(png("socks5://example.invalid:1111#QA").unwrap())
            .unwrap();
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    }
    #[test]
    fn private_atomic_save_rejects_wrong_extension_and_links() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("share.txt");
        let link = dir.path().join("alias.txt");
        save(&file, "txt", b"test").unwrap();
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o077, 0);
        symlink(&file, &link).unwrap();
        assert!(save(&link, "txt", b"bad").is_err());
        assert!(save(&file, "png", b"bad").is_err());
        assert_eq!(fs::read(file).unwrap(), b"test");
    }
}
