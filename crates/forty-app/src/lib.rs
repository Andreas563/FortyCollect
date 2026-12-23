//! FortyCollect's application logic, shared by the desktop app (Tauri) and the
//! Docker server. A shell opens the encrypted store, creates an [`App`] and
//! passes UI calls to [`rpc`].
//!
//! Security notes:
//! * Secrets go *into* the vault from the UI but never come back out. The UI
//!   only ever receives summaries with `has_*` flags.
//! * Every write goes through `forty_core::guard`. The UI cannot send arbitrary
//!   requests: it can only stage, confirm (echoing the digest of the text it
//!   showed) or cancel. All of it is written to the encrypted audit log.

pub mod commands;
pub mod net;

use std::path::Path;
use std::sync::{Arc, Mutex};

use forty_core::audit::AuditLog;
use forty_core::crypto::RootSecret;
use forty_core::guard::Guard;
use forty_core::revisions::RevisionStore;
use forty_core::vault::Vault;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

pub type CmdResult<T> = Result<T, String>;
/// Sends an event (name, payload) to the UI.
pub type Emit = Arc<dyn Fn(&str, Value) + Send + Sync>;

pub const VAULT_FILE: &str = "vault.fcv";

pub struct Core {
    pub vault: Vault,
    pub guard: Guard,
    pub audit: AuditLog,
    pub revisions: RevisionStore,
}

impl Core {
    pub fn open(dir: &Path, root: RootSecret) -> forty_core::Result<Self> {
        let revisions = RevisionStore::new(dir.join("revisions"), RootSecret::from_bytes(*root.as_bytes()));
        let audit_key = root.audit_key();
        let vault = Vault::open(dir.join(VAULT_FILE), root)?;
        let audit = AuditLog::open(dir.join("audit.fcl"), audit_key, vault.audit_head())?;
        Ok(Self { vault, guard: Guard::new(), audit, revisions })
    }
}

pub struct App {
    core: Mutex<Option<Core>>,
    /// Why the vault is not open, shown to the user.
    closed_reason: Mutex<String>,
    pub(crate) snaps: net::Snapshots,
    pub(crate) version: String,
    /// "desktop" or "server"; the UI adapts file handling and texts to it.
    pub(crate) shell: &'static str,
    pub(crate) emit: Emit,
}

impl App {
    pub fn new(core: forty_core::Result<Core>, version: &str, shell: &'static str, emit: Emit) -> Self {
        let (core, why) = match core {
            Ok(c) => (Some(c), String::new()),
            Err(e) => (None, format!("Could not open the encrypted vault: {e}")),
        };
        Self { core: Mutex::new(core), closed_reason: Mutex::new(why), snaps: Default::default(), version: version.into(), shell, emit }
    }

    pub fn is_open(&self) -> bool {
        self.core.lock().map(|c| c.is_some()).unwrap_or(false)
    }

    pub fn set_core(&self, core: Core) {
        *self.core.lock().unwrap() = Some(core);
    }

    /// Drop the keys, the open vault and everything collected from memory.
    pub fn lock(&self) {
        *self.core.lock().unwrap() = None;
        *self.closed_reason.lock().unwrap() = "the vault is locked".into();
        self.snaps.0.lock().unwrap().clear();
    }
}

pub(crate) fn with_core<T>(app: &App, f: impl FnOnce(&mut Core) -> forty_core::Result<T>) -> CmdResult<T> {
    let mut guard = app.core.lock().map_err(|_| "internal lock poisoned".to_string())?;
    match guard.as_mut() {
        Some(core) => {
            let out = f(core);
            // The log may be ahead of what the vault remembers, so a failure
            // here is caught up by the next entry.
            if let Some(head) = core.audit.head().filter(|h| core.vault.audit_head() != Some(h)) {
                let _ = core.vault.set_audit_head(head);
            }
            out.map_err(|e| e.to_string())
        }
        None => {
            let why = app.closed_reason.lock().unwrap().clone();
            Err(if why.is_empty() { "the vault is not open".into() } else { why })
        }
    }
}

struct Args(Value);

impl Args {
    /// Argument by its camelCase name. A missing argument reads as null.
    fn get<T: DeserializeOwned>(&mut self, name: &str) -> CmdResult<T> {
        let v = self.0.get_mut(name).map(Value::take).unwrap_or(Value::Null);
        // The value itself is not put in the message: it may be a password.
        serde_json::from_value(v).map_err(|_| format!("missing or invalid argument `{name}`"))
    }
}

fn out<T: Serialize>(v: T) -> CmdResult<Value> {
    serde_json::to_value(v).map_err(|e| e.to_string())
}

/// Run one UI command. File commands (backup, config import) need a file
/// dialog or an upload and are handled by the shell.
pub async fn rpc(app: &App, cmd: &str, args: Value) -> CmdResult<Value> {
    use commands as c;
    let mut a = Args(args);
    match cmd {
        "app_info" => out(c::app_info(app)?),
        "vault_list" => out(c::vault_list(app)?),
        "customer_add" => out(c::customer_add(app, a.get("name")?, a.get("notes")?)?),
        "customer_update" => out(c::customer_update(app, a.get("id")?, a.get("name")?, a.get("notes")?)?),
        "customer_delete" => out(c::customer_delete(app, a.get("id")?)?),
        "site_add" => out(c::site_add(app, a.get("customerId")?, a.get("name")?, a.get("notes")?)?),
        "site_update" => out(c::site_update(app, a.get("id")?, a.get("name")?, a.get("notes")?)?),
        "site_delete" => out(c::site_delete(app, a.get("id")?)?),
        "device_add" => out(c::device_add(app, a.get("siteId")?, a.get("input")?)?),
        "device_update" => out(c::device_update(app, a.get("id")?, a.get("input")?)?),
        "device_delete" => out(c::device_delete(app, a.get("id")?)?),
        "quick_connect" => out(net::quick_connect(app, a.get("input")?).await?),
        "guard_mode" => out(c::guard_mode(app)?),
        "guard_arm" => out(c::guard_arm(app, a.get("minutes")?)?),
        "guard_disarm" => out(c::guard_disarm(app)?),
        "cli_classify" => out(forty_core::guard::classify_cli(&a.get::<String>("line")?)),
        "write_pending" => out(c::write_pending(app)?),
        "write_stage" => out(c::write_stage(app, a.get("deviceId")?, a.get("action")?, a.get("reason")?)?),
        "write_cancel" => out(c::write_cancel(app, a.get("id")?)?),
        "write_confirm" => out(net::confirm_and_send(app, a.get("id")?, a.get("digest")?).await?),
        "drafts_get" => out(c::drafts_get(app)?),
        "drafts_set" => out(c::drafts_set(app, a.get("drafts")?)?),
        "audit_read" => out(c::audit_read(app)?),
        "clients_fetch" => out(net::clients_fetch(app, a.get("deviceId")?).await?),
        "logs_fetch" => out(net::logs_fetch(app, a.get("deviceId")?, a.get("query")?).await?),
        "lldp_check" => out(net::lldp_check(app, a.get("deviceId")?).await?),
        "path_check" => out(net::path_check(app, a.get("deviceId")?, a.get("query")?).await?),
        "health_fetch" => out(net::health_fetch(app, a.get("deviceId")?).await?),
        "api_setup_stage" => out(net::api_setup_stage(app, a.get("deviceId")?)?),
        "api_setup_confirm" => out(net::api_setup_confirm(app, a.get("id")?, a.get("digest")?).await?),
        "revisions_list" => out(net::revisions_list(app, a.get("deviceId")?)?),
        "revision_diff" => out(net::revision_diff(app, a.get("deviceId")?, a.get("from")?, a.get("to")?)?),
        "revision_text" => out(net::revision_text(app, a.get("deviceId")?, a.get("id")?)?),
        "device_diagnose" => out(net::device_diagnose(app, a.get("deviceId")?).await?),
        "snapshot_list" => out(net::snapshot_list(app)),
        "snapshot_get" => net::snapshot_get(app, a.get("id")?),
        "snapshot_remove" => {
            net::snapshot_remove(app, a.get("id")?);
            Ok(Value::Null)
        }
        "device_collect" => out(net::device_collect(app, a.get("deviceId")?, a.get("note")?).await?),
        "device_trust" => out(net::device_trust(app, a.get("deviceId")?, a.get("channel")?, a.get("fingerprint")?)?),
        "device_untrust" => out(net::device_untrust(app, a.get("deviceId")?, a.get("channel")?)?),
        "sessions_fetch" => out(net::sessions_fetch(app, a.get("deviceId")?, a.get("filter")?).await?),
        "cli_read" => out(net::cli_read(app, a.get("deviceId")?, a.get("command")?).await?),
        other => Err(format!("unknown command `{other}`")),
    }
}
