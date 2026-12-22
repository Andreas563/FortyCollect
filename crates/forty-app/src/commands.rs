//! Vault, guard and audit commands. See the crate docs for the rules.

use forty_core::audit::{AuditEvent, AuditReport, NewEntry};
use forty_core::crypto::HybridPublicKey;
use forty_core::guard::{Mode, StagedWrite, Target, WriteAction};
use forty_core::vault::{CustomerSummary, DeviceInput};
use serde::Serialize;
use uuid::Uuid;

use crate::{with_core, App, CmdResult};

// ----- App info ------------------------------------------------------------

#[derive(Serialize)]
pub struct AppInfo {
    version: String,
    vault_path: String,
    public_key: HybridPublicKey,
    fingerprint: String,
    crypto_suite: &'static str,
    mode: Mode,
    shell: &'static str,
}

pub fn app_info(app: &App) -> CmdResult<AppInfo> {
    let version = app.version.clone();
    with_core(app, |c| {
        let pk = c.vault.public_key();
        Ok(AppInfo {
            version,
            vault_path: c.vault.path().display().to_string(),
            fingerprint: pk.fingerprint(),
            public_key: pk,
            crypto_suite: forty_core::crypto::HYBRID_SUITE,
            mode: c.guard.mode(),
            shell: app.shell,
        })
    })
}

// ----- Vault ---------------------------------------------------------------

pub fn vault_list(app: &App) -> CmdResult<Vec<CustomerSummary>> {
    with_core(app, |c| Ok(c.vault.summary()))
}

pub fn customer_add(app: &App, name: String, notes: String) -> CmdResult<Uuid> {
    with_core(app, |c| c.vault.add_customer(&name, &notes))
}

pub fn customer_update(app: &App, id: Uuid, name: String, notes: String) -> CmdResult<()> {
    with_core(app, |c| c.vault.rename_customer(id, &name, &notes))
}

pub fn customer_delete(app: &App, id: Uuid) -> CmdResult<()> {
    with_core(app, |c| {
        let devs: Vec<Uuid> = c.vault.summary().into_iter().filter(|x| x.id == id).flat_map(|x| x.sites).flat_map(|s| s.devices).map(|d| d.id).collect();
        c.vault.delete_customer(id)?;
        for d in devs {
            c.revisions.delete_device(d)?;
        }
        Ok(())
    })
}

pub fn site_add(app: &App, customer_id: Uuid, name: String, notes: String) -> CmdResult<Uuid> {
    with_core(app, |c| c.vault.add_site(customer_id, &name, &notes))
}

pub fn site_update(app: &App, id: Uuid, name: String, notes: String) -> CmdResult<()> {
    with_core(app, |c| c.vault.rename_site(id, &name, &notes))
}

pub fn site_delete(app: &App, id: Uuid) -> CmdResult<()> {
    with_core(app, |c| {
        let devs: Vec<Uuid> = c.vault.summary().into_iter().flat_map(|x| x.sites).filter(|s| s.id == id).flat_map(|s| s.devices).map(|d| d.id).collect();
        c.vault.delete_site(id)?;
        for d in devs {
            c.revisions.delete_device(d)?;
        }
        Ok(())
    })
}

pub fn device_add(app: &App, site_id: Uuid, input: DeviceInput) -> CmdResult<Uuid> {
    with_core(app, |c| c.vault.add_device(site_id, input))
}

pub fn device_update(app: &App, id: Uuid, input: DeviceInput) -> CmdResult<()> {
    with_core(app, |c| c.vault.update_device(id, input))
}

pub fn device_delete(app: &App, id: Uuid) -> CmdResult<()> {
    with_core(app, |c| {
        c.vault.delete_device(id)?;
        c.revisions.delete_device(id)
    })
}

// ----- Backup --------------------------------------------------------------

/// Export an encrypted backup addressed to `recipient` (the public key shown
/// in Settings on the destination PC, or this PC's own key).
pub fn backup_export_bytes(app: &App, recipient: Option<HybridPublicKey>) -> CmdResult<Vec<u8>> {
    with_core(app, |c| {
        let pk = recipient.unwrap_or_else(|| c.vault.public_key());
        c.vault.export_backup(&pk)
    })
}

pub fn backup_import_bytes(app: &App, bytes: &[u8]) -> CmdResult<()> {
    with_core(app, |c| c.vault.import_backup(bytes))
}

// ----- Guard ---------------------------------------------------------------

pub fn guard_mode(app: &App) -> CmdResult<Mode> {
    with_core(app, |c| Ok(c.guard.mode()))
}

pub fn guard_arm(app: &App, minutes: i64) -> CmdResult<Mode> {
    with_core(app, |c| {
        let m = c.guard.arm(minutes)?;
        c.audit.append(NewEntry {
            event: Some(AuditEvent::WriteModeEnabled),
            detail: format!("write mode enabled for {minutes} min"),
            ..Default::default()
        })?;
        Ok(m)
    })
}

pub fn guard_disarm(app: &App) -> CmdResult<Mode> {
    with_core(app, |c| {
        let dropped = c.guard.disarm();
        c.audit.append(NewEntry {
            event: Some(AuditEvent::WriteModeDisabled),
            detail: format!("back to read-only; {} staged command(s) discarded", dropped.len()),
            ..Default::default()
        })?;
        Ok(c.guard.mode())
    })
}

pub fn write_pending(app: &App) -> CmdResult<Vec<StagedWrite>> {
    with_core(app, |c| Ok(c.guard.pending()))
}

pub fn write_stage(app: &App, device_id: Uuid, action: WriteAction, reason: String) -> CmdResult<StagedWrite> {
    with_core(app, |c| {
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

pub fn write_cancel(app: &App, id: Uuid) -> CmdResult<()> {
    with_core(app, |c| {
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
pub struct SendOutcome {
    pub sent: bool,
    pub message: String,
    pub output: String,
    /// FortiOS error lines found in the CLI output. A push with errors may
    /// have been applied only in part.
    pub errors: Vec<String>,
}

pub fn drafts_get(app: &App) -> CmdResult<Vec<forty_core::vault::Draft>> {
    with_core(app, |c| Ok(c.vault.drafts().to_vec()))
}

pub fn drafts_set(app: &App, drafts: Vec<forty_core::vault::Draft>) -> CmdResult<()> {
    with_core(app, |c| c.vault.set_drafts(drafts))
}

pub fn audit_read(app: &App) -> CmdResult<AuditReport> {
    with_core(app, |c| c.audit.read_all())
}

