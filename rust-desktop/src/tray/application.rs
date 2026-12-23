// Keep the macOS responders (including ⌘Q and ⌘W) provided by Tauri.
// Only change the titles of the known, pinned Tauri 2 menu layout.
use super::*;
use tauri::menu::MenuItemKind;
#[derive(Default)]
pub struct Locale(pub Mutex<String>);

type Title = (&'static str, &'static str, &'static str);
const SEP: Title = ("", "", "");
const BAR: &[(Title, &[Title])] = &[
    (
        ("Radium", "Radium", "Radium"),
        &[
            ("关于 Radium", "關於 Radium", "About Radium"),
            SEP,
            ("服务", "服務", "Services"),
            SEP,
            ("隐藏 Radium", "隱藏 Radium", "Hide Radium"),
            ("隐藏其他", "隱藏其他", "Hide Others"),
            SEP,
            ("退出 Radium", "結束 Radium", "Quit Radium"),
        ],
    ),
    (
        ("文件", "檔案", "File"),
        &[("关闭窗口", "關閉視窗", "Close Window")],
    ),
    (
        ("编辑", "編輯", "Edit"),
        &[
            ("撤销", "還原", "Undo"),
            ("重做", "重做", "Redo"),
            SEP,
            ("剪切", "剪下", "Cut"),
            ("复制", "拷貝", "Copy"),
            ("粘贴", "貼上", "Paste"),
            ("全选", "全選", "Select All"),
        ],
    ),
    (
        ("显示", "顯示方式", "View"),
        &[("切换全屏", "切換全螢幕", "Toggle Full Screen")],
    ),
    (
        ("窗口", "視窗", "Window"),
        &[
            ("最小化", "縮到最小", "Minimize"),
            ("缩放", "縮放", "Zoom"),
            SEP,
            ("关闭窗口", "關閉視窗", "Close Window"),
        ],
    ),
    (("帮助", "說明", "Help"), &[]),
];
fn title(locale: &str, label: Title) -> &'static str {
    match locale {
        "tw" => label.1,
        "en" => label.2,
        _ => label.0,
    }
}
pub fn apply(app: &AppHandle, locale: &str) -> tauri::Result<()> {
    let current = app.state::<Locale>();
    if locale.is_empty() || *current.0.lock().unwrap() == locale {
        return Ok(());
    }
    let Some(menu) = app.menu() else {
        return Ok(());
    };
    let items = menu.items()?;
    if items.len() != BAR.len() {
        return Ok(());
    }
    for (item, (header, labels)) in items.iter().zip(BAR) {
        let Some(sub) = item.as_submenu() else {
            continue;
        };
        sub.set_text(title(locale, *header))?;
        let entries = sub.items()?;
        if entries.len() != labels.len() {
            continue;
        }
        for (i, label) in entries.iter().zip(labels.iter()) {
            if *label != SEP
                && let MenuItemKind::Predefined(entry) = i
            {
                entry.set_text(title(locale, *label))?;
            }
        }
    }
    *current.0.lock().unwrap() = locale.to_owned();
    Ok(())
}
