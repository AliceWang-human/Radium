//! Native file selection and one-use preview, bound to the current main document.
use crate::{
    core::{Client, Reply},
    native,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tauri::WebviewWindow;
use uuid::Uuid;
const MAX: usize = 32 << 20;
const STALE: &str = "backup_stale";
const INVALID: &str = "backup_invalid";
const FAILED: &str = "backup_failed";
const LARGE: &str = "backup_too_large";
const TTL: Duration = Duration::from_secs(300);

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    operation_id: String,
    operation_instance: String,
}

pub struct Input {
    pub id: String,
    pub password: String,
    pub receipt: Option<Receipt>,
}

fn password_ok(password: &str) -> bool {
    password.len() <= 1024
        && password.chars().count() >= 12
        && password
            .chars()
            .any(|c| !c.is_whitespace() && c != '\u{feff}')
}
fn envelope(v: &Value) -> bool {
    let valid = |v: &Value, min: usize, max: usize| {
        v.as_str().is_some_and(|s| {
            s.len() <= max.div_ceil(3) * 4
                && STANDARD
                    .decode(s)
                    .is_ok_and(|bytes| (min..=max).contains(&bytes.len()))
        })
    };
    v.as_object().is_some_and(|o| o.len() == 4)
        && v["format"] == "boreal-backup"
        && v["version"] == 1
        && valid(&v["salt"], 16, 16)
        && valid(&v["data"], 29, (20 << 20) + 28)
}
fn valid_name(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}
fn save(path: &Path, raw: &str) -> Result<(), String> {
    if !valid_name(path) || fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(INVALID.into());
    }
    if raw.len() > MAX {
        return Err(LARGE.into());
    }
    let v: Value = serde_json::from_str(raw).map_err(|_| INVALID)?;
    if !envelope(&v) {
        return Err(INVALID.into());
    }
    let mut temp =
        tempfile::NamedTempFile::new_in(path.parent().ok_or(INVALID)?).map_err(|_| FAILED)?;
    temp.write_all(v.to_string().as_bytes())
        .map_err(|_| FAILED)?;
    temp.as_file().sync_all().map_err(|_| FAILED)?;
    temp.persist(path).map_err(|_| FAILED)?;
    Ok(())
}

struct FileTicket {
    raw: String,
    encrypted: bool,
    expires: Instant,
    confirmed: Option<(String, String)>,
}
impl FileTicket {
    fn open(path: &Path) -> Result<Self, String> {
        if !valid_name(path) {
            return Err(INVALID.into());
        }
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| INVALID)?;
        let meta = f.metadata().map_err(|_| INVALID)?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(INVALID.into());
        }
        if meta.len() > MAX as u64 {
            return Err(LARGE.into());
        }
        let mut raw = String::new();
        f.take(meta.len() + 1)
            .read_to_string(&mut raw)
            .map_err(|_| INVALID)?;
        if raw.len() as u64 != meta.len() {
            return Err(INVALID.into());
        }
        let v: Value = serde_json::from_str(&raw).map_err(|_| INVALID)?;
        let encrypted = envelope(&v);
        if !encrypted
            && (v.get("format").is_some()
                || v["version"] != 1
                || !v["settings"].is_object()
                || ["profiles", "groups", "rules"]
                    .iter()
                    .any(|k| v.get(k).is_none()))
        {
            return Err(INVALID.into());
        }
        Ok(Self {
            raw,
            encrypted,
            expires: Instant::now() + TTL,
            confirmed: None,
        })
    }
    fn preview(&mut self, client: &Client, password: String) -> Reply {
        if self.confirmed.is_some() || Instant::now() >= self.expires {
            return Err(STALE.into());
        }
        if (self.encrypted && !password_ok(&password)) || (!self.encrypted && !password.is_empty())
        {
            return Err("backup_password".into());
        }
        let p = client.request(
            "backup/preview",
            json!({"json":self.raw,"password":password}),
        )?;
        let token = p["token"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(INVALID)?;
        if p["encrypted"] != self.encrypted {
            return Err(INVALID.into());
        }
        let mut counts = json!({});
        if p["appendGroup"] == true {
            counts["appendGroup"] = json!(true);
        }
        for name in ["profiles", "groups", "rules", "policyGroups"] {
            counts[name] = json!(p[name].as_u64().filter(|n| *n < (1 << 53)).ok_or(INVALID)?);
        }
        if let Some(items) = p["ruleDependencies"].as_array() {
            counts["ruleDependencies"] = json!(items);
        }
        self.confirmed = Some((password, token.into()));
        Ok(counts)
    }
    fn confirm(&mut self, client: &Client, receipt: Option<Receipt>) -> Reply {
        let (password, token) = self.confirmed.take().ok_or(STALE)?;
        if Instant::now() >= self.expires {
            return Err(STALE.into());
        }
        let mut params = json!({"json":self.raw,"password":password,"token":token,"confirm":true});
        if let Some(receipt) = receipt {
            params["operationId"] = json!(receipt.operation_id);
            params["operationInstance"] = json!(receipt.operation_instance);
        }
        client.request("backup/import", params)?;
        Ok(json!(true))
    }
}

struct Selection {
    id: String,
    // Retain the revocable id while the preview worker owns the file bytes.
    ticket: Option<FileTicket>,
}

#[derive(Default)]
pub struct Vault {
    selection: Mutex<Option<Selection>>,
    epoch: AtomicU64,
    busy: AtomicBool,
}
impl Vault {
    pub fn clear(&self) {
        let mut slot = self.selection.lock().unwrap();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        *slot = None;
    }
    fn current(&self, epoch: u64) -> bool {
        self.epoch.load(Ordering::Acquire) == epoch
    }
    fn discard(&self, id: &str) {
        let mut slot = self.selection.lock().unwrap();
        if slot.as_ref().is_some_and(|s| s.id == id) {
            *slot = None;
        }
    }
    fn install(&self, epoch: u64, file: FileTicket) -> Result<String, String> {
        let mut slot = self.selection.lock().unwrap();
        if !self.current(epoch) || Instant::now() >= file.expires {
            return Err(STALE.into());
        }
        let id = Uuid::new_v4().to_string();
        *slot = Some(Selection {
            id: id.clone(),
            ticket: Some(file),
        });
        Ok(id)
    }
    fn preview(
        &self,
        epoch: u64,
        id: &str,
        run: impl FnOnce(&mut FileTicket) -> Reply,
        active: impl FnOnce() -> bool,
    ) -> Reply {
        let mut file = {
            let mut slot = self.selection.lock().unwrap();
            slot.as_mut()
                .filter(|s| self.current(epoch) && s.id == id)
                .and_then(|s| s.ticket.take())
                .ok_or(STALE)?
        };
        // Both the RPC and the visibility check can block on other threads.
        // A concurrent discard, timeout or window close must still be able to run.
        let result = run(&mut file);
        let visible = active();
        let mut slot = self.selection.lock().unwrap();
        let selected = slot
            .as_mut()
            .filter(|s| self.current(epoch) && s.id == id && s.ticket.is_none())
            .ok_or(STALE)?;
        if !visible || Instant::now() >= file.expires {
            *slot = None;
            return Err(STALE.into());
        }
        selected.ticket = Some(file);
        result
    }
    fn consume(&self, epoch: u64, id: &str) -> Result<FileTicket, String> {
        // Claim a confirmed import once, atomically with respect to revocation.
        let mut slot = self.selection.lock().unwrap();
        let file = slot
            .as_ref()
            .filter(|s| self.current(epoch) && s.id == id)
            .and_then(|s| s.ticket.as_ref())
            .filter(|f| f.confirmed.is_some())
            .ok_or(STALE)?;
        if Instant::now() >= file.expires {
            *slot = None;
            return Err(STALE.into());
        }
        slot.as_mut()
            .and_then(|s| s.ticket.take())
            .ok_or_else(|| STALE.into())
    }

    fn finish_confirmation(&self, epoch: u64, id: &str, file: FileTicket, reply: Reply) -> Reply {
        let mut slot = self.selection.lock().unwrap();
        if self.current(epoch)
            && let Some(s) = slot.as_mut().filter(|s| s.id == id && s.ticket.is_none())
        {
            // The original approval and password are consumed even on a
            // revision mismatch. Only an explicit new preview can authorize it.
            if matches!(&reply, Err(code) if code == STALE || code == "backup_requires_stopped")
                && Instant::now() < file.expires
                && file.confirmed.is_none()
            {
                s.ticket = Some(file);
                return Err("backup_repreview".into());
            }
            *slot = None;
        }
        reply
    }
    pub fn handle(
        self: &Arc<Self>,
        win: &WebviewWindow,
        client: &Client,
        action: &str,
        input: Input,
    ) -> Value {
        let Input {
            id,
            password,
            receipt,
        } = input;
        let id = id.as_str();
        let fail = |s: &str| json!({"ok":false,"error":s});
        if action == "discard" {
            self.discard(id);
            return Value::Null;
        }
        let epoch = self.epoch.load(Ordering::Acquire);
        if self.busy.swap(true, Ordering::AcqRel) {
            return fail(FAILED);
        }
        let active = || self.current(epoch) && win.is_visible().unwrap_or(false);
        let result = (|| -> Reply {
            if !active() {
                return Err(STALE.into());
            }
            match action {
                "planGroup" => {
                    let group = id.parse::<u64>().ok().filter(|id| *id > 0).ok_or(INVALID)?;
                    client.request("backup/preview", json!({"groupId":group}))
                }
                "save" | "saveGroup" => {
                    if !password_ok(&password) {
                        return Err("backup_password".into());
                    }
                    let mut request = json!({"password":password});
                    if action == "saveGroup" {
                        let (group, token) = id.split_once(':').ok_or(STALE)?;
                        request["groupId"] = json!(
                            group
                                .parse::<u64>()
                                .ok()
                                .filter(|id| *id > 0)
                                .ok_or(INVALID)?
                        );
                        request["token"] = json!(token);
                    }
                    let payload = client.request("backup/export", request)?;
                    if !active() {
                        return Err(STALE.into());
                    }
                    let Some(path) = native::choose(win, 0)? else {
                        return Ok(json!(false));
                    };
                    if !active() {
                        return Err(STALE.into());
                    }
                    save(&path, payload["json"].as_str().ok_or(INVALID)?)?;
                    Ok(json!(true))
                }
                "choose" => {
                    *self.selection.lock().unwrap() = None;
                    let Some(path) = native::choose(win, 1)? else {
                        return Ok(Value::Null);
                    };
                    let file = FileTicket::open(&path)?;
                    if !active() {
                        return Err(STALE.into());
                    }
                    let encrypted = file.encrypted;
                    let key = self.install(epoch, file)?;
                    let out = json!({"id":key,"encrypted":encrypted});
                    let vault = Arc::downgrade(self);
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(TTL).await;
                        if let Some(v) = vault.upgrade() {
                            v.discard(&key);
                        }
                    });
                    Ok(out)
                }
                "preview" => self.preview(epoch, id, |file| file.preview(client, password), active),
                "confirm" => {
                    let mut file = self.consume(epoch, id)?;
                    let reply = file.confirm(client, receipt);
                    self.finish_confirmation(epoch, id, file, reply)
                }
                _ => Err(INVALID.into()),
            }
        })();
        self.busy.store(false, Ordering::Release);
        match result {
            Ok(v) => json!({"ok":true,"value":v}),
            Err(s) => match s.as_str() {
                "backup_invalid"
                | "backup_password"
                | "backup_too_large"
                | "backup_stale"
                | "backup_repreview"
                | "backup_requires_stopped"
                | "operation_outcome_unknown"
                | "operation_registered"
                | "backup_missing_node" => fail(&s),
                _ => fail(FAILED),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn bounded_regular_files_only() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("a.json");
        let link = tmp.path().join("link.json");
        let old = r#"{"version":1,"settings":{},"groups":[],"profiles":[],"rules":[]}"#;
        fs::write(&path, old).unwrap();
        symlink(&path, &link).unwrap();
        assert!(!FileTicket::open(&path).unwrap().encrypted);
        assert!(FileTicket::open(&link).is_err());
        assert!(save(&path, old).is_err());
        let fixture=json!({"format":"boreal-backup","version":1,"salt":STANDARD.encode([0;16]),"data":STANDARD.encode([0;29])}).to_string();
        assert!(save(&link, &fixture).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
        save(&path, &fixture).unwrap();
        assert!(FileTicket::open(&path).unwrap().encrypted);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        fs::File::create(&path)
            .unwrap()
            .set_len(MAX as u64 + 1)
            .unwrap();
        assert!(FileTicket::open(&path).is_err());
        assert!(!password_ok("             "));
        assert!(!password_ok("123"));
    }
    #[test]
    fn failed_restore_keeps_only_uncommitted_content() {
        for code in [
            STALE,
            "backup_requires_stopped",
            "operation_outcome_unknown",
        ] {
            let vault = Vault::default();
            let mut file = fixture();
            file.confirmed = None;
            let id = vault.install(0, file).unwrap();
            let file = vault
                .selection
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .ticket
                .take()
                .unwrap();
            let reply = vault.finish_confirmation(0, &id, file, Err(code.into()));
            let retained = code != "operation_outcome_unknown";
            assert_eq!(reply.unwrap_err() == "backup_repreview", retained);
            assert_eq!(vault.selection.lock().unwrap().is_some(), retained);
            assert!(vault.consume(0, &id).is_err());
        }
    }

    fn fixture() -> FileTicket {
        FileTicket {
            raw: "{}".into(),
            encrypted: true,
            expires: Instant::now() + TTL,
            confirmed: None,
        }
    }
    fn approve(file: &mut FileTicket) -> Reply {
        file.confirmed = Some(("password".into(), "token".into()));
        Ok(json!({"profiles":3}))
    }
    #[test]
    fn discard_during_preview_revokes_result_and_confirmation() {
        let vault = Vault::default();
        let id = vault.install(0, fixture()).unwrap();
        let result = vault.preview(
            0,
            &id,
            |file| {
                let counts = approve(file);
                std::thread::scope(|s| {
                    s.spawn(|| vault.discard(&id));
                });
                counts
            },
            || true,
        );
        assert_eq!(result, Err(STALE.into()));
        assert!(vault.consume(0, &id).is_err());
        assert_eq!(vault.preview(0, &id, approve, || true), Err(STALE.into()));
    }
    #[test]
    fn old_preview_and_timer_cannot_replace_or_discard_new_selection() {
        let vault = Vault::default();
        let old = vault.install(0, fixture()).unwrap();
        let mut new = String::new();
        let result = vault.preview(0, &old, approve, || {
            vault.clear();
            new = vault.install(1, fixture()).unwrap();
            true
        });
        assert_eq!(result, Err(STALE.into()));
        assert!(vault.install(0, fixture()).is_err());
        vault.discard(&old);
        vault.preview(1, &new, approve, || true).unwrap();
        assert!(vault.consume(0, &new).is_err());
        assert!(vault.consume(1, &new).is_ok());
    }
    #[test]
    fn password_retry_and_exactly_one_confirmation() {
        let vault = Vault::default();
        let id = vault.install(0, fixture()).unwrap();
        let result = vault.preview(0, &id, |_| Err("backup_password".into()), || true);
        assert_eq!(result, Err("backup_password".into()));
        assert!(vault.consume(0, &id).is_err());
        vault.preview(0, &id, approve, || true).unwrap();
        assert!(vault.consume(0, &id).is_ok());
        assert!(vault.consume(0, &id).is_err());
    }
    #[test]
    fn hidden_or_expired_preview_is_rejected() {
        for expired in [false, true] {
            let vault = Vault::default();
            let id = vault.install(0, fixture()).unwrap();
            let result = vault.preview(
                0,
                &id,
                |file| {
                    if expired {
                        file.expires = Instant::now();
                    }
                    approve(file)
                },
                || expired,
            );
            assert_eq!(result, Err(STALE.into()));
            assert!(vault.selection.lock().unwrap().is_none());
        }
    }
    fn roundtrip(home: &Path, client: &Client) -> Result<(), String> {
        let password = Uuid::new_v4().to_string();
        let path = home.join("smoke.json");
        client.request("profile/select", json!({"profileId":1}))?;
        let result = client.request("backup/export", json!({"password":password}))?;
        save(&path, result["json"].as_str().ok_or(INVALID)?)?;
        let mut ticket = FileTicket::open(&path)?;
        assert!(!ticket.raw.contains(&password));
        assert!(!ticket.raw.contains("selectedProfileId"));
        assert!(ticket.preview(client, Uuid::new_v4().to_string()).is_err());
        assert!(ticket.confirmed.is_none());
        let mut damaged = FileTicket::open(&path)?;
        let mut doc: Value = serde_json::from_str(&damaged.raw).unwrap();
        doc["data"] = json!(STANDARD.encode([1u8; 64]));
        damaged.raw = doc.to_string();
        assert!(damaged.preview(client, password.clone()).is_err());
        assert!(damaged.confirmed.is_none());
        if !ticket.encrypted {
            return Err(INVALID.into());
        }
        client.request("profile/select", json!({"profileId":2}))?;
        let selected = || -> Reply {
            let state = client.request("state/get", json!({}))?;
            Ok(state["settings"]["selectedProfileId"].clone())
        };
        assert_eq!(selected()?, 2);
        let vault = Vault::default();
        let id = vault.install(0, ticket)?;
        let counts = vault.preview(0, &id, |file| file.preview(client, password), || true)?;
        if counts.get("token").is_some() || counts["profiles"] != 3 {
            return Err(INVALID.into());
        }
        assert_eq!(selected()?, 2);
        vault.consume(0, &id)?.confirm(client, None)?;
        assert_eq!(selected()?, 1);
        assert!(vault.consume(0, &id).is_err());
        Ok(())
    }
    #[test]
    #[ignore = "requires isolated bundled Lab core and BARIUM_DESKTOP_RESOURCES"]
    fn bundled_backup() {
        let resources = std::env::var_os("BARIUM_DESKTOP_RESOURCES")
            .expect("set BARIUM_DESKTOP_RESOURCES to Contents/Resources");
        let resources = Path::new(&resources);
        assert!(resources.is_absolute());
        let root = tempfile::tempdir().unwrap();
        let home = crate::core::bundled_home(root.path());
        let session = crate::core::Session::start(resources, &home, true, Arc::new(|_, _| {}))
            .expect("start isolated Lab core");
        roundtrip(&home, &session.client).expect("encrypted backup roundtrip");
    }
}
