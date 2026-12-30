mod application;
#[cfg(feature = "network")]
pub mod idle;
use crate::{Desktop, invalidate, native, trusted};
use serde::Deserialize;
use std::sync::Mutex;
use tauri::{
    AppHandle, Emitter, Manager, WebviewWindow,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::TrayIconBuilder,
};

fn translate<'a>(locale: &str, label: &'a str) -> &'a str {
    let (tw, en) = match label {
        "显示仪表盘" => ("顯示儀表板", "Show Dashboard"),
        "订阅与配置" => ("訂閱與設定檔", "Subscriptions and Profiles"),
        "代理节点与策略组" => ("代理節點與策略群組", "Proxies and Groups"),
        "路由规则" => ("路由規則", "Routing Rules"),
        "运行日志" => ("執行記錄", "Logs"),
        "流量统计" => ("流量統計", "Traffic"),
        "开发工具" => ("開發工具", "Developer Tools"),
        "云同步" => ("雲端同步", "Cloud Sync"),
        "设置" => ("設定", "Settings"),
        "本地核心运行中 · 系统代理待恢复" => (
            "本機核心執行中 · 系統代理待復原",
            "Local core running · Proxy recovery pending",
        ),
        "本地核心已停止 · 系统代理待恢复" => (
            "本機核心已停止 · 系統代理待復原",
            "Local core stopped · Proxy recovery pending",
        ),
        "本地核心运行中 · 系统代理未确认" => (
            "本機核心執行中 · 系統代理未確認",
            "Local core running · Proxy unconfirmed",
        ),
        "系统代理与 TUN 运行中" => {
            ("系統代理與 TUN 執行中", "System Proxy and TUN running")
        }
        "TUN 运行中" => ("TUN 執行中", "TUN running"),
        "系统代理运行中" => ("系統代理執行中", "System Proxy running"),
        "本地核心运行中" => ("本機核心執行中", "Local core running"),
        "正在连接" => ("正在連線", "Connecting"),
        "正在断开" => ("正在中斷連線", "Disconnecting"),
        "未连接" => ("未連線", "Disconnected"),
        "核心未连接" => ("核心未連線", "Core offline"),
        "正在读取状态" => ("正在讀取狀態", "Loading status"),
        "取消连接" => ("取消連線", "Cancel connection"),
        "重试恢复" => ("重試復原", "Retry recovery"),
        "断开代理" => ("中斷代理", "Disconnect"),
        "断开本地代理" => ("中斷本機代理", "Disconnect local proxy"),
        "连接代理" => ("連線代理", "Connect"),
        "连接本地代理" => ("連線本機代理", "Connect local proxy"),
        "重试关闭系统代理" => ("重試關閉系統代理", "Retry turning off System Proxy"),
        "系统代理（待恢复）" => ("系統代理（待復原）", "System Proxy (Recovery pending)"),
        "关闭系统代理" => ("關閉系統代理", "Turn off System Proxy"),
        "系统代理（未授权）" => ("系統代理（未授權）", "System Proxy (Not authorized)"),
        "系统代理" => ("系統代理", "System Proxy"),
        "TUN 模式" => ("TUN 模式", "TUN Mode"),
        "TUN 模式（未授权）" => ("TUN 模式（未授權）", "TUN Mode (Not authorized)"),
        "复制 HTTP 地址" => ("複製 HTTP 位址", "Copy HTTP Address"),
        "复制 SOCKS5 地址" => ("複製 SOCKS5 位址", "Copy SOCKS5 Address"),
        "出站模式" => ("輸出模式", "Outbound Mode"),
        "规则" => ("規則", "Rule"),
        "全局" => ("全域", "Global"),
        "直连" => ("直連", "Direct"),
        "代理节点（直连）" => ("代理節點（直連）", "Proxies (Direct)"),
        "代理节点" => ("代理節點", "Proxies"),
        "节点" => ("節點", "Node"),
        "外观" => ("外觀", "Appearance"),
        "浅色" => ("淺色", "Light"),
        "深色" => ("深色", "Dark"),
        "跟随系统" => ("跟隨系統", "System"),
        "隐藏窗口" => ("隱藏視窗", "Hide Window"),
        "退出界面并保留代理" => (
            "退出介面並保留代理",
            "Close Interface and Keep Proxy Running",
        ),
        "完全退出并断开代理" => ("完全退出並中斷代理", "Quit and Disconnect"),
        "退出 Rust Desktop Lab" => ("退出 Rust Desktop Lab", "Quit Rust Desktop Lab"),
        _ => return label,
    };
    match locale {
        "tw" => tw,
        "en" => en,
        _ => label,
    }
}

const PAGES: &[(&str, &str)] = &[
    ("dashboard", "显示仪表盘"),
    ("profiles", "订阅与配置"),
    ("proxies", "代理节点与策略组"),
    ("routing", "路由规则"),
    ("logs", "运行日志"),
    ("traffic_stats", "流量统计"),
    ("developer_tools", "开发工具"),
    ("cloud_sync", "云同步"),
    ("settings", "设置"),
];

// Navigation may arrive before the webview exists or while it is reloading.
// Only the latest destination is useful. Never replay an action such as Start.
#[derive(Default)]
struct Pending(Mutex<Option<&'static str>>);

impl Pending {
    fn remember(&self, route: &str) -> bool {
        if let Some(&(page, _)) = PAGES.iter().find(|(page, _)| *page == route) {
            *self.0.lock().unwrap() = Some(page);
            return true;
        }
        false
    }
    fn take(&self) -> Option<&'static str> {
        self.0.lock().unwrap().take()
    }
}

#[tauri::command]
pub fn menu_ready(window: WebviewWindow) -> Result<Option<&'static str>, String> {
    trusted(&window)?;
    let page = window.state::<Pending>().take();
    if page.is_some() {
        // The first click may have preceded creation of a start-hidden window.
        native::show(window.app_handle());
    }
    Ok(page)
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    id: u64,
    name: String,
    #[serde(default, rename = "latencyMs")]
    latency: i64,
}

impl Node {
    fn label(&self, locale: &str) -> String {
        // No menu mnemonics, line breaks, or direction overrides from imported names.
        let name: String = self
            .name
            .chars()
            .filter(|c| {
                !c.is_control() && !matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
            .take(60)
            .collect();
        let clean = name.trim().replace('&', "&&");
        if clean.is_empty() {
            format!("{} {}", translate(locale, "节点"), self.id)
        } else {
            clean
        }
    }
}

#[derive(Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MenuState {
    version: u64,
    status: String,
    mode: String,
    theme: String,
    busy: bool,
    #[serde(default)]
    handoff: bool,
    #[serde(default)]
    recovery: bool,
    #[serde(default)]
    unconfirmed: bool,
    #[serde(default)]
    authorized: bool,
    #[serde(default)]
    cancelling: bool,
    #[serde(default)]
    proxy_active: bool,
    #[serde(default)]
    tun_active: bool,
    #[serde(default)]
    proxy_enabled: bool,
    #[serde(default)]
    tun_enabled: bool,
    #[serde(default)]
    locale: String,
    #[serde(default)]
    listener_ready: bool,
    #[serde(default)]
    session_key: String,
    #[serde(default)]
    automatic: bool,
    #[serde(default)]
    core_only: bool,
    #[serde(default)]
    delay: u64,
    active: Option<Node>,
    profiles: Vec<Node>,
}

impl MenuState {
    fn enabled(&self) -> bool {
        !self.busy && matches!(self.status.as_str(), "STOPPED" | "RUNNING")
    }

    fn status_label(&self) -> &'static str {
        match self.status.as_str() {
            "RUNNING" if self.recovery => "本地核心运行中 · 系统代理待恢复",
            "STOPPED" if self.recovery => "本地核心已停止 · 系统代理待恢复",
            "RUNNING" if self.unconfirmed => "本地核心运行中 · 系统代理未确认",
            "RUNNING" if self.proxy_active && self.tun_active => "系统代理与 TUN 运行中",
            "RUNNING" if self.tun_active => "TUN 运行中",
            "RUNNING" if self.proxy_active => "系统代理运行中",
            "RUNNING" => "本地核心运行中",
            "STARTING" => "正在连接",
            "STOPPING" => "正在断开",
            "STOPPED" => "未连接",
            "OFFLINE" => "核心未连接",
            _ => "正在读取状态",
        }
    }

    fn menu(&self, app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
        let menu = Menu::new(app)?;
        let add = |id: &str, text: &str, enabled| {
            menu.append(&MenuItem::with_id(
                app,
                format!("lab-{id}"),
                translate(&self.locale, text),
                enabled,
                None::<&str>,
            )?)
        };
        let separator = || menu.append(&PredefinedMenuItem::separator(app)?);
        let choice = |id: &str, title: &str, checked| {
            CheckMenuItem::with_id(
                app,
                format!("lab-{}/{id}", self.version),
                title,
                self.enabled(),
                checked,
                None::<&str>,
            )
        };
        add("status", self.status_label(), false)?;
        if cfg!(feature = "network") {
            for (id, title) in [
                ("copy-http", "复制 HTTP 地址"),
                ("copy-socks5", "复制 SOCKS5 地址"),
            ] {
                add(
                    &format!("{}/{id}", self.version),
                    title,
                    self.enabled() && self.status == "RUNNING" && self.listener_ready,
                )?;
            }
            separator()?;
        }
        add(
            &format!("{}/toggle", self.version),
            match self.status.as_str() {
                _ if self.cancelling => "取消连接",
                _ if self.recovery => "重试恢复",
                "RUNNING" if cfg!(feature = "network") => "断开代理",
                "RUNNING" => "断开本地代理",
                _ if cfg!(feature = "network") => "连接代理",
                _ => "连接本地代理",
            },
            self.enabled() || self.cancelling,
        )?;
        if cfg!(feature = "network") {
            for (id, title, checked, allowed) in [
                (
                    "systemProxy",
                    if self.recovery && self.proxy_enabled {
                        "重试关闭系统代理"
                    } else if self.recovery {
                        "系统代理（待恢复）"
                    } else if self.unconfirmed && self.proxy_enabled {
                        "关闭系统代理"
                    } else if !self.authorized && !self.proxy_active {
                        "系统代理（未授权）"
                    } else {
                        "系统代理"
                    },
                    self.proxy_active,
                    self.proxy_enabled,
                ),
                (
                    "tun",
                    if self.authorized || self.tun_active {
                        "TUN 模式"
                    } else {
                        "TUN 模式（未授权）"
                    },
                    self.tun_active,
                    self.tun_enabled,
                ),
            ] {
                menu.append(&CheckMenuItem::with_id(
                    app,
                    format!("lab-{}/{id}", self.version),
                    translate(&self.locale, title),
                    self.enabled() && allowed,
                    checked,
                    None::<&str>,
                )?)?;
            }
        }
        let modes = Submenu::new(app, translate(&self.locale, "出站模式"), self.enabled())?;
        for (id, text) in [("RULE", "规则"), ("GLOBAL", "全局"), ("DIRECT", "直连")] {
            modes.append(&choice(id, translate(&self.locale, text), self.mode == id)?)?;
        }
        menu.append(&modes)?;
        let direct = self.mode == "DIRECT";
        let title = if direct {
            translate(&self.locale, "代理节点（直连）").to_string()
        } else if let Some(active) = &self.active {
            format!(
                "{} · {}",
                translate(&self.locale, "代理节点"),
                active.label(&self.locale)
            )
        } else {
            translate(&self.locale, "代理节点").to_string()
        };
        let nodes = Submenu::new(
            app,
            title,
            self.enabled() && !direct && !self.profiles.is_empty(),
        )?;
        for node in &self.profiles {
            let mut label = node.label(&self.locale);
            if node.latency > 0 {
                label.push_str(&format!(" ({} ms)", node.latency));
            }
            nodes.append(&choice(
                &format!("node/{}", node.id),
                &label,
                !direct && self.active.as_ref().is_some_and(|n| n.id == node.id),
            )?)?;
        }
        menu.append(&nodes)?;
        separator()?;
        for &(id, text) in PAGES {
            add(id, text, true)?;
        }
        let themes = Submenu::new(app, translate(&self.locale, "外观"), self.enabled())?;
        for (id, text) in [("LIGHT", "浅色"), ("DARK", "深色"), ("SYSTEM", "跟随系统")] {
            themes.append(&choice(
                id,
                translate(&self.locale, text),
                self.theme == id,
            )?)?;
        }
        menu.append(&themes)?;
        separator()?;
        add("hide", "隐藏窗口", true)?;
        if cfg!(feature = "network") && self.handoff && self.status == "RUNNING" {
            add(
                &format!("{}/handoff", self.version),
                "退出界面并保留代理",
                self.enabled(),
            )?;
        }
        add(
            "quit",
            if cfg!(feature = "network") {
                "完全退出并断开代理"
            } else {
                "退出 Rust Desktop Lab"
            },
            true,
        )?;
        Ok(menu)
    }
}

#[cfg(feature = "network")]
fn status_icon(status: &str) -> tauri::image::Image<'static> {
    // AppKit scales the Retina artwork to the menu bar's logical size.
    let logo = tauri::include_image!("icons/radium-tray@2x.png");
    if status == "RUNNING" {
        return logo;
    }
    let mut idle = logo.rgba().to_vec();
    for pixel in idle.as_chunks_mut::<4>().0 {
        pixel[3] /= 2;
    }
    tauri::image::Image::new_owned(idle, logo.width(), logo.height())
}

#[tauri::command]
pub fn menu_state(window: WebviewWindow, mut state: MenuState) -> Result<Option<String>, String> {
    trusted(&window)?;
    if state.profiles.len() > 12 || state.profiles.iter().any(|n| n.id == 0 || n.id >= 1 << 53) {
        return Err("无效的托盘节点".into());
    }
    let app = window.app_handle();
    state.busy |= app.state::<Desktop>().test;
    application::apply(app, &state.locale).map_err(|_| "menu locale")?;
    let tray = app.tray_by_id("desktop").ok_or("托盘不可用")?;
    #[cfg(feature = "network")]
    tray.set_icon(Some(status_icon(&state.status)))
        .map_err(|_| "无法刷新托盘图标")?;
    state
        .menu(app)
        .and_then(|menu| tray.set_menu(Some(menu)))
        .map_err(|_| "无法刷新托盘".to_owned())?;
    #[cfg(feature = "network")]
    return Ok(idle::publish(app, state));
    #[cfg(not(feature = "network"))]
    Ok(None)
}

pub fn install(app: &tauri::App) -> tauri::Result<()> {
    app.manage(Pending::default());
    app.manage(application::Locale::default());
    #[cfg(feature = "network")]
    idle::install(app.handle());
    let menu = MenuState::default().menu(app.handle())?;
    let mut builder = TrayIconBuilder::with_id("desktop")
        .tooltip(app.package_info().name.clone())
        .menu(&menu);
    #[cfg(feature = "network")]
    {
        builder = builder.icon(status_icon("LOADING"));
    }
    #[cfg(not(feature = "network"))]
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder
        .on_menu_event(|app, event| {
            let Some(action) = event.id().as_ref().strip_prefix("lab-") else {
                return;
            };
            match action {
                "quit" => crate::quit(app),
                "hide" => {
                    if let Some(w) = app.get_webview_window("main") {
                        invalidate(app);
                        let _ = w.hide();
                        #[cfg(feature = "network")]
                        idle::visibility(app, true);
                    }
                }
                page if app.state::<Pending>().remember(page) => {
                    native::show(app);
                    let _ = app.emit_to("main", "lab-navigate", ());
                }
                item if item.contains('/') && !app.state::<Desktop>().test => {
                    #[cfg(feature = "network")]
                    if idle::dispatch_parked(app, item) {
                        return;
                    }
                    let _ = app.emit_to("main", "lab-menu", item);
                }
                _ => {}
            }
        })
        .build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "network")]
    #[test]
    fn radium_only_shows_active_artwork_while_connected() {
        let active = status_icon("RUNNING");
        let idle = status_icon("STOPPED");
        assert_eq!((active.width(), active.height()), (44, 44));
        assert_eq!((idle.width(), idle.height()), (44, 44));
        assert_ne!(active.rgba(), idle.rgba());
        for state in ["LOADING", "STARTING", "STOPPING", "OFFLINE", "unknown"] {
            assert_eq!(status_icon(state).rgba(), idle.rgba());
        }
    }

    #[test]
    fn cold_navigation_is_latest_only_and_never_replays_actions() {
        let pending = Pending::default();
        assert!(pending.remember("profiles"));
        assert!(pending.remember("routing"));
        assert!(!pending.remember("1/toggle"));
        assert!(!pending.remember("2/node/3"));
        assert_eq!(pending.take(), Some("routing"));
        assert_eq!(pending.take(), None);
    }

    #[test]
    fn all_routes_and_modes_are_translated() {
        for text in PAGES.iter().map(|p| p.1).chain([
            "复制 HTTP 地址",
            "复制 SOCKS5 地址",
            "系统代理",
            "TUN 模式",
            "浅色",
            "全局",
            "退出界面并保留代理",
        ]) {
            assert!(translate("en", text).is_ascii(), "{text}");
            assert!(!translate("en", text).contains('&'));
            assert_eq!(translate("zh", text), text);
        }
        assert_eq!(translate("tw", "复制 HTTP 地址"), "複製 HTTP 位址");
        assert_eq!(translate("en", "untrusted node"), "untrusted node");
    }
    #[test]
    fn listener_is_not_a_takeover() {
        let mut state = MenuState {
            status: "RUNNING".into(),
            ..Default::default()
        };
        assert_eq!(state.status_label(), "本地核心运行中");
        state.proxy_active = true;
        state.tun_active = true;
        assert_eq!(state.status_label(), "系统代理与 TUN 运行中");
        state.recovery = true;
        assert!(state.status_label().contains("待恢复"));
    }

    #[test]
    fn menu_only_accepts_labels_and_stable_states() {
        let node: Node = serde_json::from_str(r#"{"id":1,"name":" A&\nB\u202e"}"#).unwrap();
        assert_eq!(node.label("zh"), "A&&B");
        assert!(serde_json::from_str::<Node>(r#"{"id":1,"name":"A","password":"x"}"#).is_err());
        let mut state = MenuState::default();
        for status in ["", "STARTING", "STOPPING", "OFFLINE", "RUNNING", "STOPPED"] {
            state.status = status.into();
            assert_eq!(state.enabled(), matches!(status, "RUNNING" | "STOPPED"));
        }
        state.busy = true;
        assert!(!state.enabled());
    }
}
