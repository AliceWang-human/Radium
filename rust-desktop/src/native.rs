use crate::core::Reply;
use serde_json::{Value, json};
use std::{
    ffi::{CStr, CString, c_char},
    path::PathBuf,
    sync::mpsc,
};
use tauri::{AppHandle, Manager, WebviewWindow};

unsafe extern "C" {
    #[cfg(feature = "network")]
    fn radium_refresh_installed_icon();
    #[cfg(feature = "network")]
    fn radium_dock_connected(connected: bool);
    #[cfg(feature = "network")]
    fn radium_restore_dock_icon();
    #[cfg(feature = "network")]
    fn radium_clear_private_pasteboard();
    #[cfg(feature = "updater")]
    fn confirm_update(version: *const c_char) -> bool;
    fn lab_choose(action: i32) -> *mut c_char;
    fn lab_clipboard(image: i32) -> *mut c_char;
    fn lab_login(desired: i32) -> i32;
    fn lab_action(action: i32, value: *const c_char) -> i32;
}

#[cfg(feature = "network")]
pub fn refresh_installed_icon() {
    // The native side only considers the main bundle in Applications.
    unsafe { radium_refresh_installed_icon() }
}

#[cfg(feature = "network")]
pub fn dock_connected(connected: bool) {
    // AppKit dispatches asynchronously onto the main queue.
    unsafe { radium_dock_connected(connected) }
}

#[cfg(feature = "network")]
pub fn clear_private_pasteboard() {
    unsafe { radium_clear_private_pasteboard() }
}

#[cfg(feature = "network")]
pub fn restore_dock_icon() {
    // RunEvent::Exit is the last chance to update this tile on the UI thread.
    unsafe { radium_restore_dock_icon() }
}

#[cfg(feature = "updater")]
pub fn confirm_install(window: &WebviewWindow, version: &str) -> Result<bool, String> {
    let version = CString::new(version).map_err(|_| "mac_update_invalid")?;
    main_thread(window, move || unsafe { confirm_update(version.as_ptr()) })
}

pub fn show(app: &AppHandle) {
    #[cfg(feature = "network")]
    crate::tray::idle::restore(app, true);
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

// Call from a blocking worker, never from AppKit's main thread.
fn main_thread<T: Send + 'static>(
    window: &WebviewWindow,
    run: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = mpsc::channel();
    window
        .run_on_main_thread(move || {
            let _ = tx.send(run());
        })
        .map_err(|_| "窗口不可用")?;
    rx.recv().map_err(|_| "操作已取消".to_owned())
}

pub(crate) unsafe fn take_text(ptr: *mut c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: panel/clipboard return an owned strdup buffer or null.
    let result = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_owned);
    unsafe { libc::free(ptr.cast()) };
    result
}

pub fn choose(window: &WebviewWindow, kind: i32) -> Result<Option<PathBuf>, String> {
    main_thread(window, move || {
        unsafe { take_text(lab_choose(kind)) }.map(PathBuf::from)
    })
}

fn action(window: &WebviewWindow, code: i32, value: &str) -> Result<(), String> {
    let text = CString::new(value).map_err(|_| "内容无效")?;
    if main_thread(window, move || unsafe { lab_action(code, text.as_ptr()) })? == 1 {
        Ok(())
    } else {
        Err("系统未完成操作".into())
    }
}

#[cfg(feature = "network")]
pub fn copy_mcp(window: &WebviewWindow, text: &str) -> Result<(), String> {
    action(window, 3, text)
}

#[cfg(feature = "network")]
pub fn open_dashboard(window: &WebviewWindow, ticket: Value) -> Reply {
    #[derive(serde::Deserialize)]
    struct Ticket {
        port: u16,
        handoff: u16,
        nonce: String,
    }
    let Ticket {
        port,
        handoff,
        nonce,
    } = serde_json::from_value(ticket).map_err(|_| "dashboard_unavailable")?;
    if port == 0
        || handoff == 0
        || nonce.len() != 48
        || !nonce.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("dashboard_unavailable".into());
    }
    action(
        window,
        2,
        &format!("http://127.0.0.1:{port}/dashboard/#radium={handoff}.{nonce}"),
    )?;
    Ok(Value::Null)
}

pub fn perform(
    window: &WebviewWindow,
    cmd: &str,
    value: &Value,
    home: PathBuf,
    test: bool,
) -> Reply {
    let text = value.as_str().unwrap_or("");
    let error = |_: tauri::Error| "窗口操作失败";
    match cmd {
        "show" => show(window.app_handle()),
        "close" => window.close().map_err(error)?,
        "hide" => {
            crate::invalidate(window.app_handle());
            window.hide().map_err(error)?;
            #[cfg(feature = "network")]
            crate::tray::idle::visibility(window.app_handle(), true);
        }
        "minimize" => window.minimize().map_err(error)?,
        "maximize" => {
            if window.is_maximized().map_err(error)? {
                window.unmaximize().map_err(error)?
            } else {
                window.maximize().map_err(error)?
            }
        }
        "maximized" => return Ok(json!(window.is_maximized().map_err(error)?)),
        "background" if text.len() == 7 && text.starts_with('#') => {
            let rgb = u32::from_str_radix(&text[1..], 16).map_err(|_| "颜色无效")?;
            window
                .set_background_color(Some(tauri::window::Color(
                    (rgb >> 16) as u8,
                    (rgb >> 8) as u8,
                    rgb as u8,
                    255,
                )))
                .map_err(error)?;
        }
        _ if test || !window.is_visible().unwrap_or(false) => {
            return Err("当前环境禁止此操作".into());
        }
        "share-qr" | "share-png" | "share-txt" if cfg!(feature = "network") => {
            return crate::share::run(window, cmd, text);
        }
        "quit" => crate::quit(window.app_handle()),
        "clipboard" => {
            let text = main_thread(window, || unsafe { take_text(lab_clipboard(0)) })?;
            return Ok(json!(text.unwrap_or_default()));
        }
        "image" => {
            // perform() already runs on a blocking worker. AppKit captures only
            // the resized bitmap synchronously, then returns to the event loop.
            return Ok(json!(unsafe { take_text(lab_clipboard(1)) }));
        }
        #[cfg(feature = "network")]
        "copy-sensitive" if value.is_string() && text.len() <= 8 << 20 => action(window, 4, text)?,
        "copy" if value.is_string() && text.len() <= 8 << 20 => action(window, 0, text)?,
        "pick" if matches!(text, "file" | "directory") => {
            return Ok(json!(choose(window, if text == "file" { 2 } else { 3 })?));
        }
        "storage" if !test && value.is_boolean() && window.is_visible().unwrap_or(false) => {
            let target = if value == true {
                let Some(path) = choose(window, 3)? else {
                    return Ok(Value::Null);
                };
                Some(path)
            } else {
                None
            };
            let result = crate::storage::inspect_home(&home, target.as_deref())
                .map_err(|_| "storage_unavailable")?;
            return Ok(json!(result));
        }
        "data" => action(
            window,
            1,
            crate::core::data_path(&home).to_str().ok_or("目录无效")?,
        )?,
        "external" => {
            let url = tauri::Url::parse(text).map_err(|_| "链接无效")?;
            if !matches!(url.scheme(), "https" | "http")
                || !url.has_host()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err("链接不受支持".into());
            }
            action(window, 2, url.as_str())?;
        }
        "login_read" | "login" => {
            let desired = match (cmd, value) {
                ("login_read", Value::Null) => -1,
                ("login", Value::Bool(enabled)) => i32::from(*enabled),
                _ => return Err("登录项参数无效".into()),
            };
            let status = main_thread(window, move || unsafe { lab_login(desired) })?;
            return Ok(json!(match status {
                -2 => "signature",
                0 => "disabled",
                1 => "enabled",
                2 => "approval",
                3 => "missing",
                _ => "unavailable",
            }));
        }
        _ => return Err("不支持的桌面操作".into()),
    }
    Ok(Value::Null)
}
