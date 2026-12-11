//! Tauri shell: wires the core (vault, guard, audit) to the OS key store and UI.
//!
//! Security notes:
//! * Secrets go *into* the vault from the UI but never come back out. The UI
//!   only ever receives summaries with `has_*` flags.
//! * Every write goes through `forty_core::guard`. The UI cannot send arbitrary
//!   requests: it can only stage, confirm (echoing the digest of the text it
//!   showed) or cancel. All of it is written to the encrypted audit log.

mod net;
mod os_keystore;

use std::path::PathBuf;
use std::sync::Mutex;

use forty_core::audit::{AuditEvent, AuditLog, AuditReport, NewEntry};
use forty_core::crypto::HybridPublicKey;
use forty_core::guard::{classify_cli, CliClass, Guard, Mode, StagedWrite, Target, WriteAction};
use forty_core::keystore::load_or_create_root;
use forty_core::vault::{CustomerSummary, DeviceInput, Vault};
use serde::Serialize;
use tauri::{Manager, State};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

pub(crate) struct Core {
    vault: Vault,
    guard: Guard,
    audit: AuditLog,
    revisions: forty_core::revisions::RevisionStore,
}

pub(crate) struct AppState {
    core: Mutex<Option<Core>>,
    startup_error: Option<String>,
}

pub(crate) type CmdResult<T> = Result<T, String>;

pub(crate) fn with_core<T>(state: &State<AppState>, f: impl FnOnce(&mut Core) -> forty_core::Result<T>) -> CmdResult<T> {
    let mut guard = state.core.lock().map_err(|_| "internal lock poisoned".to_string())?;
    match guard.as_mut() {
        Some(core) => f(core).map_err(|e| e.to_string()),
        None => Err(state
            .startup_error
            .clone()
            .unwrap_or_else(|| "the vault is not open".into())),
    }
}

fn open_core(dir: PathBuf) -> forty_core::Result<Core> {
    let vault_path = dir.join("vault.fcv");
    let root = load_or_create_root(&os_keystore::OsKeyStore, !vault_path.exists())?;
    let audit = AuditLog::open(dir.join("audit.fcl"), root.audit_key())?;
    let revisions = forty_core::revisions::RevisionStore::new(dir.join("revisions"), forty_core::crypto::RootSecret::from_bytes(*root.as_bytes()));
    let vault = Vault::open(vault_path, root)?;
    Ok(Core { vault, guard: Guard::new(), audit, revisions })
}

// ----- App info ------------------------------------------------------------

#[derive(Serialize)]
struct AppInfo {
    version: String,
    vault_path: String,
    public_key: HybridPublicKey,
    fingerprint: String,
    crypto_suite: &'static str,
    mode: Mode,
}

#[tauri::command]
fn app_info(app: tauri::AppHandle, state: State<AppState>) -> CmdResult<AppInfo> {
    let version = app.package_info().version.to_string();
    with_core(&state, |c| {
        let pk = c.vault.public_key();
        Ok(AppInfo {
            version,
            vault_path: c.vault.path().display().to_string(),
            fingerprint: pk.fingerprint(),
            public_key: pk,
            crypto_suite: forty_core::crypto::HYBRID_SUITE,
            mode: c.guard.mode(),
        })
    })
}

// ----- Vault ---------------------------------------------------------------

#[tauri::command]
fn vault_list(state: State<AppState>) -> CmdResult<Vec<CustomerSummary>> {
    with_core(&state, |c| Ok(c.vault.summary()))
}

#[tauri::command]
fn customer_add(state: State<AppState>, name: String, notes: String) -> CmdResult<Uuid> {
    with_core(&state, |c| c.vault.add_customer(&name, &notes))
}

#[tauri::command]
fn customer_update(state: State<AppState>, id: Uuid, name: String, notes: String) -> CmdResult<()> {
    with_core(&state, |c| c.vault.rename_customer(id, &name, &notes))
}

#[tauri::command]
fn customer_delete(state: State<AppState>, id: Uuid) -> CmdResult<()> {
    with_core(&state, |c| {
        let devs: Vec<Uuid> = c.vault.summary().into_iter().filter(|x| x.id == id).flat_map(|x| x.sites).flat_map(|s| s.devices).map(|d| d.id).collect();
        c.vault.delete_customer(id)?;
        for d in devs {
            c.revisions.delete_device(d)?;
        }
        Ok(())
    })
}

#[tauri::command]
fn site_add(state: State<AppState>, customer_id: Uuid, name: String, notes: String) -> CmdResult<Uuid> {
    with_core(&state, |c| c.vault.add_site(customer_id, &name, &notes))
}

#[tauri::command]
fn site_update(state: State<AppState>, id: Uuid, name: String, notes: String) -> CmdResult<()> {
    with_core(&state, |c| c.vault.rename_site(id, &name, &notes))
}

#[tauri::command]
fn site_delete(state: State<AppState>, id: Uuid) -> CmdResult<()> {
    with_core(&state, |c| {
        let devs: Vec<Uuid> = c.vault.summary().into_iter().flat_map(|x| x.sites).filter(|s| s.id == id).flat_map(|s| s.devices).map(|d| d.id).collect();
        c.vault.delete_site(id)?;
        for d in devs {
            c.revisions.delete_device(d)?;
        }
        Ok(())
    })
}

#[tauri::command]
fn device_add(state: State<AppState>, site_id: Uuid, input: DeviceInput) -> CmdResult<Uuid> {
    with_core(&state, |c| c.vault.add_device(site_id, input))
}

#[tauri::command]
fn device_update(state: State<AppState>, id: Uuid, input: DeviceInput) -> CmdResult<()> {
    with_core(&state, |c| c.vault.update_device(id, input))
}

#[tauri::command]
fn device_delete(state: State<AppState>, id: Uuid) -> CmdResult<()> {
    with_core(&state, |c| {
        c.vault.delete_device(id)?;
        c.revisions.delete_device(id)
    })
}

// ----- Backup --------------------------------------------------------------

/// Export an encrypted backup addressed to `recipient` (the public key shown
/// in Settings on the destination PC, or this PC's own key).
#[tauri::command]
async fn backup_export(app: tauri::AppHandle, state: State<'_, AppState>, recipient: Option<HybridPublicKey>) -> CmdResult<Option<String>> {
    let bytes = with_core(&state, |c| {
        let pk = recipient.clone().unwrap_or_else(|| c.vault.public_key());
        c.vault.export_backup(&pk)
    })?;
    let Some(path) = app
        .dialog()
        .file()
        .set_file_name("FortyCollect-backup.fcb")
        .add_filter("FortyCollect backup", &["fcb"])
        .blocking_save_file()
    else {
        return Ok(None);
    };
    let path = path.into_path().map_err(|e| e.to_string())?;
    forty_core::vault::atomic_write(&path, &bytes).map_err(|e| e.to_string())?;
    Ok(Some(path.display().to_string()))
}

#[tauri::command]
async fn backup_import(app: tauri::AppHandle, state: State<'_, AppState>) -> CmdResult<bool> {
    let Some(path) = app
        .dialog()
        .file()
        .add_filter("FortyCollect backup", &["fcb"])
        .blocking_pick_file()
    else {
        return Ok(false);
    };
    let path = path.into_path().map_err(|e| e.to_string())?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    with_core(&state, |c| c.vault.import_backup(&bytes))?;
    Ok(true)
}

// ----- Guard ---------------------------------------------------------------

#[tauri::command]
fn guard_mode(state: State<AppState>) -> CmdResult<Mode> {
    with_core(&state, |c| Ok(c.guard.mode()))
}

#[tauri::command]
fn guard_arm(state: State<AppState>, minutes: i64) -> CmdResult<Mode> {
    with_core(&state, |c| {
        let m = c.guard.arm(minutes)?;
        c.audit.append(NewEntry {
            event: Some(AuditEvent::WriteModeEnabled),
            detail: format!("write mode enabled for {minutes} min"),
            ..Default::default()
        })?;
        Ok(m)
    })
}

#[tauri::command]
fn guard_disarm(state: State<AppState>) -> CmdResult<Mode> {
    with_core(&state, |c| {
        let dropped = c.guard.disarm();
        c.audit.append(NewEntry {
            event: Some(AuditEvent::WriteModeDisabled),
            detail: format!("back to read-only; {} staged command(s) discarded", dropped.len()),
            ..Default::default()
        })?;
        Ok(c.guard.mode())
    })
}

#[tauri::command]
fn cli_classify(line: String) -> CliClass {
    classify_cli(&line)
}

#[tauri::command]
fn write_pending(state: State<AppState>) -> CmdResult<Vec<StagedWrite>> {
    with_core(&state, |c| Ok(c.guard.pending()))
}

#[tauri::command]
fn write_stage(state: State<AppState>, device_id: Uuid, action: WriteAction, reason: String) -> CmdResult<StagedWrite> {
    with_core(&state, |c| {
        let d = c.vault.device(device_id)?;
        let target = Target {
            device_id,
            label: c.vault.device_label(device_id)?,
            host: d.host.clone(),
            api_port: d.api_port,
            ssh_port: d.ssh_port,
            ssh_username: d.credentials.ssh_username.clone(),
        };
        let s = c.guard.stage(target, action, &reason)?;
        c.audit.append(NewEntry {
            event: Some(AuditEvent::Staged),
            device_id: Some(device_id),
            device_label: Some(s.target.label.clone()),
            staged_id: Some(s.id),
            rendered: Some(s.rendered.clone()),
            digest: Some(s.digest.clone()),
            detail: reason,
        })?;
        Ok(s)
    })
}

#[tauri::command]
fn write_cancel(state: State<AppState>, id: Uuid) -> CmdResult<()> {
    with_core(&state, |c| {
        if let Some(s) = c.guard.cancel(id) {
            c.audit.append(NewEntry {
                event: Some(AuditEvent::Cancelled),
                device_id: Some(s.target.device_id),
                device_label: Some(s.target.label),
                staged_id: Some(s.id),
                rendered: Some(s.rendered),
                digest: Some(s.digest),
                detail: "cancelled by user".into(),
            })?;
        }
        Ok(())
    })
}

#[derive(Serialize)]
pub(crate) struct SendOutcome {
    pub sent: bool,
    pub message: String,
    pub output: String,
    /// FortiOS error lines found in the CLI output. A push with errors may
    /// have been applied only in part.
    pub errors: Vec<String>,
}

#[tauri::command]
fn drafts_get(state: State<AppState>) -> CmdResult<Vec<forty_core::vault::Draft>> {
    with_core(&state, |c| Ok(c.vault.drafts().to_vec()))
}

#[tauri::command]
fn drafts_set(state: State<AppState>, drafts: Vec<forty_core::vault::Draft>) -> CmdResult<()> {
    with_core(&state, |c| c.vault.set_drafts(drafts))
}

#[tauri::command]
async fn write_confirm(state: State<'_, AppState>, id: Uuid, digest: String) -> CmdResult<SendOutcome> {
    net::confirm_and_send(&state, id, digest).await
}

#[tauri::command]
fn audit_read(state: State<AppState>) -> CmdResult<AuditReport> {
    with_core(&state, |c| c.audit.read_all())
}

// ----- Entry point ---------------------------------------------------------

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            let (core, err) = match open_core(dir) {
                Ok(c) => (Some(c), None),
                Err(e) => (None, Some(format!("Could not open the encrypted vault: {e}"))),
            };
            app.manage(AppState { core: Mutex::new(core), startup_error: err });
            app.manage(net::Snapshots::default());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            vault_list,
            customer_add,
            customer_update,
            customer_delete,
            site_add,
            site_update,
            site_delete,
            device_add,
            device_update,
            device_delete,
            backup_export,
            backup_import,
            guard_mode,
            guard_arm,
            guard_disarm,
            cli_classify,
            write_pending,
            write_stage,
            write_cancel,
            write_confirm,
            drafts_get,
            drafts_set,
            audit_read,
            net::clients_fetch,
            net::logs_fetch,
            net::lldp_check,
            net::api_setup_stage,
            net::api_setup_confirm,
            net::revisions_list,
            net::device_diagnose,
            net::revision_diff,
            net::revision_text,
            net::snapshot_list,
            net::snapshot_get,
            net::snapshot_remove,
            net::config_import,
            net::device_collect,
            net::device_trust,
            net::device_untrust,
            net::sessions_fetch,
            net::cli_read,
        ])
        .run(tauri::generate_context!())
        .expect("error while running FortyCollect");
}
