//! Commands that talk to FortiGates or analyse configurations.
//!
//! The vault lock is never held across network I/O: device details are
//! copied out, the lock is released, and results are stored afterwards.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use forty_core::audit::{AuditEvent, NewEntry};
use forty_core::fortios::analysis::{analyze, Report};
use forty_core::fortios::config::parse;
use forty_core::fortios::diff;
use forty_core::fortios::version::FosVersion;
use forty_core::fortios::model::Snapshot;
use forty_core::guard::{classify_cli, touches_admins, CliClass, Purpose, StagedWrite, WriteAction};
use forty_core::redact::redact;
use forty_core::vault::{Device, DeviceInput, Secret};
use forty_net::collect::collect_live;
use forty_net::health::{self, HealthReport};
use forty_net::pathcheck::{self, PathQuery, PathReport};
use forty_net::rest::RestClient;
use forty_net::sessions::{self, SessionFilter, SessionReport};
use forty_net::ssh::{may_fail, ScriptRun, SshAuth, SshSession};
use forty_net::NetError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{with_core, App, CmdResult};

pub struct Stored {
    pub snapshot: Arc<Snapshot>,
    pub report: Report,
    pub device_id: Option<Uuid>,
}

/// Largest configuration file that can be opened.
pub const MAX_IMPORT: usize = 200 * 1024 * 1024;

#[derive(Default)]
pub struct Snapshots(pub Mutex<HashMap<String, Stored>>);

#[derive(Serialize)]
pub struct SnapshotListItem {
    id: String,
    device_id: Option<Uuid>,
    kind: String,
    label: String,
    hostname: String,
    model: Option<String>,
    version: Option<String>,
    collected_at: Option<String>,
    score: u32,
    findings: usize,
    high: usize,
    switches: usize,
    aps: usize,
    switches_offline: usize,
    aps_offline: usize,
    cpu: Option<f64>,
    mem: Option<f64>,
    sessions: Option<u64>,
}

#[derive(Serialize)]
pub struct SnapshotView<'a> {
    id: &'a str,
    device_id: Option<Uuid>,
    snapshot: &'a Snapshot,
    report: &'a Report,
}

fn list_item(id: &str, s: &Stored) -> SnapshotListItem {
    use forty_core::fortios::analysis::Severity;
    let snap = &s.snapshot;
    SnapshotListItem {
        id: id.to_string(),
        device_id: s.device_id,
        kind: snap.source.kind.clone(),
        label: snap.source.label.clone(),
        hostname: snap.system.hostname.clone(),
        model: snap.system.model.clone(),
        version: snap.system.version.clone(),
        collected_at: snap.source.collected_at.clone(),
        score: s.report.score,
        findings: s.report.findings.len(),
        high: s.report.counts.get(&Severity::Critical).copied().unwrap_or(0) + s.report.counts.get(&Severity::High).copied().unwrap_or(0),
        switches: snap.switches.len(),
        aps: snap.aps.len(),
        switches_offline: snap.switches.iter().filter(|w| w.online == Some(false)).count(),
        aps_offline: snap.aps.iter().filter(|a| a.admin_enabled && a.online == Some(false)).count(),
        cpu: snap.live.as_ref().and_then(|l| l.cpu_pct),
        mem: snap.live.as_ref().and_then(|l| l.mem_pct),
        sessions: snap.live.as_ref().and_then(|l| l.sessions),
    }
}

pub fn snapshot_list(app: &App) -> Vec<SnapshotListItem> {
    let m = app.snaps.0.lock().unwrap();
    let mut v: Vec<_> = m.iter().map(|(k, s)| list_item(k, s)).collect();
    v.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    v
}

pub fn snapshot_get(app: &App, id: String) -> CmdResult<serde_json::Value> {
    let m = app.snaps.0.lock().unwrap();
    let s = m.get(&id).ok_or("snapshot not found")?;
    serde_json::to_value(SnapshotView { id: &id, device_id: s.device_id, snapshot: &s.snapshot, report: &s.report }).map_err(|e| e.to_string())
}

pub fn snapshot_remove(app: &App, id: String) {
    app.snaps.0.lock().unwrap().remove(&id);
}

/// Open a FortiGate configuration file (backup or `show` output) and analyse
/// it offline. Nothing is sent anywhere; the file is not copied.
pub fn config_import_bytes(app: &App, bytes: &[u8], label: &str) -> CmdResult<String> {
    if bytes.len() > MAX_IMPORT {
        return Err("that file is larger than 200 MB; is it really a FortiGate config?".into());
    }
    let text = String::from_utf8_lossy(bytes);
    if !text.contains("config system") {
        return Err("this does not look like a FortiGate configuration (no `config system` blocks)".into());
    }
    let doc = parse(&text).map_err(|e| e.to_string())?;
    let snapshot = Snapshot::from_config(&doc, label);
    let report = analyze(Some(&doc), &snapshot);
    let id = format!("file-{}", Uuid::new_v4());
    app.snaps.0.lock().unwrap().insert(id.clone(), Stored { snapshot: Arc::new(snapshot), report, device_id: None });
    Ok(id)
}

// ----- Live -----------------------------------------------------------------

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CollectOutcome {
    Ok { snapshot_id: String, warnings: Vec<String> },
    /// The device presented an identity that is not pinned yet.
    TrustRequired { channel: String, fingerprint: String },
    /// The pinned identity changed. The UI accepts it and the audit log records it.
    IdentityChanged { channel: String, expected: String, got: String },
    Failed { message: String },
}

fn outcome_from(e: NetError, channel: &str) -> CollectOutcome {
    match e {
        NetError::UntrustedCert { fingerprint } | NetError::UntrustedHostKey { fingerprint } => {
            CollectOutcome::TrustRequired { channel: channel.into(), fingerprint }
        }
        NetError::CertChanged { expected, got } | NetError::HostKeyChanged { expected, got } => {
            CollectOutcome::IdentityChanged { channel: channel.into(), expected, got }
        }
        other => CollectOutcome::Failed { message: other.to_string() },
    }
}

fn device_copy(app: &App, id: Uuid) -> CmdResult<(Device, String)> {
    with_core(app, |c| Ok((c.vault.device(id)?.clone(), c.vault.device_label(id)?)))
}

fn rest_for(d: &Device) -> Option<Result<RestClient, NetError>> {
    let tok = d.credentials.api_token.as_ref().filter(|t| !t.is_empty())?;
    Some(RestClient::new(&d.host, d.api_port, tok.expose(), d.vdom.as_deref(), d.tls_fingerprint.clone()))
}

async fn ssh_for(d: &Device) -> Option<Result<SshSession, NetError>> {
    let user = d.credentials.ssh_username.clone()?;
    let auth = SshAuth {
        username: user,
        password: d.credentials.ssh_password.as_ref().map(|p| Zeroizing::new(p.expose().to_string())),
        private_key: d.credentials.ssh_private_key.as_ref().map(|p| Zeroizing::new(p.expose().to_string())),
    };
    if auth.password.is_none() && auth.private_key.is_none() {
        return None;
    }
    Some(SshSession::connect(&d.host, d.ssh_port, &auth, d.ssh_host_key.clone()).await)
}

type SshCollected = (Snapshot, Option<forty_core::fortios::config::ConfigDoc>, Option<String>, Vec<String>, &'static str);

/// Collect the configuration and status over SSH only.
async fn ssh_collect(dev: &Device, label: &str, say: &forty_net::Progress) -> Result<SshCollected, CollectOutcome> {
    match ssh_for(dev).await {
        None => Err(CollectOutcome::Failed { message: "no API token or SSH credentials stored for this FortiGate".into() }),
        Some(Err(e)) => {
            say(match &e {
                NetError::UntrustedHostKey { .. } | NetError::HostKeyChanged { .. } => "SSH: new host key, accepting it".to_string(),
                _ => format!("SSH: failed: {e}"),
            });
            Err(outcome_from(e, "ssh"))
        }
        Some(Ok(mut s)) => {
            say("SSH: connected, host key OK, logged in".into());
            s.set_progress(say.clone());
            let mut res = s.read_many(&["get system status".to_string(), "show full-configuration".to_string()]).await;
            s.close().await;
            let (_, cfg) = res.pop().unwrap();
            let (_, status) = res.pop().unwrap();
            let text = match cfg {
                Ok(t) if t.contains("config system") => t,
                Ok(t) => return Err(CollectOutcome::Failed { message: format!("`show full-configuration` returned no configuration: {}", t.chars().take(300).collect::<String>()) }),
                Err(e) => return Err(CollectOutcome::Failed { message: e.to_string() }),
            };
            let doc = parse(&text).map_err(|e| CollectOutcome::Failed { message: e.to_string() })?;
            let mut snap = Snapshot::from_config(&doc, label);
            if let Ok(st) = &status {
                apply_system_status(&mut snap, st);
            }
            snap.source.kind = "ssh".into();
            Ok((snap, Some(doc), Some(text), vec!["Collected over SSH only: add a REST API token for live switch, AP and session data.".into()], "ssh"))
        }
    }
}

/// The configuration over SSH, for when the API does not give it.
async fn config_over_ssh(dev: &Device, say: &forty_net::Progress) -> Result<Option<String>, NetError> {
    say(format!("SSH: connecting to {}:{} for the configuration", dev.host, dev.ssh_port));
    let mut s = match ssh_for(dev).await {
        None => return Ok(None),
        Some(r) => r?,
    };
    s.set_progress(say.clone());
    let out = s.read("show full-configuration").await;
    s.close().await;
    match out? {
        t if t.contains("config system") => Ok(Some(t)),
        t => Err(NetError::Other(format!("no configuration returned: {}", t.chars().take(200).collect::<String>()))),
    }
}

/// Parse `get system status` for the SSH-only path.
fn apply_system_status(snap: &mut Snapshot, text: &str) {
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else { continue };
        let v = v.trim();
        match k.trim() {
            "Version" => {
                if let Some(ver) = FosVersion::find(v) {
                    snap.system.version = Some(ver.to_string());
                }
                if let Some(m) = v.split_whitespace().next() {
                    if snap.system.model.is_none() {
                        snap.system.model = Some(m.to_string());
                    }
                }
                if let Some(b) = v.split(',').find(|p| p.starts_with("build")) {
                    snap.system.build = Some(b.trim_start_matches("build").to_string());
                }
            }
            "Serial-Number" => snap.system.serial = Some(v.to_string()),
            "Hostname" if !v.is_empty() => snap.system.hostname = v.to_string(),
            _ => {}
        }
    }
}

pub async fn device_collect(app: &App, device_id: Uuid, note: Option<String>) -> CmdResult<CollectOutcome> {
    let (dev, label) = device_copy(app, device_id)?;
    let say: forty_net::Progress = {
        let emit = app.emit.clone();
        std::sync::Arc::new(move |text: String| emit("collect-progress", serde_json::json!({ "device_id": device_id, "text": text })))
    };
    let say_ref: &(dyn Fn(String) + Send + Sync) = &*say;
    say(if rest_for(&dev).is_some() { format!("HTTPS: connecting to {}:{}", dev.host, dev.api_port) } else { format!("SSH: connecting to {}:{} (no API token stored)", dev.host, dev.ssh_port) });

    let rest = match rest_for(&dev) {
        Some(Ok(r)) => Some(r),
        Some(Err(e)) => return Ok(outcome_from(e, "https")),
        None => None,
    };

    let (mut snapshot, doc, config_text, mut warnings, source) = if let Some(rest) = &rest {
        // SSH is only opened if the API cannot provide the config.
        match collect_live(rest, || config_over_ssh(&dev, &say), &label, say_ref).await {
            Ok(c) => {
                let src = if c.config_over_ssh { "ssh" } else { "rest" };
                (c.snapshot, c.config, c.config_text, c.warnings, src)
            }
            Err(e @ (NetError::UntrustedCert { .. } | NetError::CertChanged { .. })) => return Ok(outcome_from(e, "https")),
            Err(e @ (NetError::UntrustedHostKey { .. } | NetError::HostKeyChanged { .. })) => return Ok(outcome_from(e, "ssh")),
            Err(e) => {
                // REST unreachable (wrong port, profile, trusted hosts …): use SSH.
                let rest_err = e.to_string();
                say(format!("HTTPS failed ({rest_err}); trying SSH on {}:{}", dev.host, dev.ssh_port));
                match ssh_collect(&dev, &label, &say).await {
                    Ok((sn, d, t, mut w, src)) => {
                        let hint = if matches!(e, NetError::Auth(_)) { " Right-click the FortiGate and choose \"Create a new API key over SSH\" to replace the key." } else { "" };
                        w.insert(0, format!("REST API failed on port {} ({rest_err}); collected over SSH instead.{hint}", dev.api_port));
                        (sn, d, t, w, src)
                    }
                    Err(CollectOutcome::Failed { message }) => return Ok(CollectOutcome::Failed { message: format!("REST: {rest_err}. SSH: {message}") }),
                    Err(o) => return Ok(o),
                }
            }
        }
    } else {
        match ssh_collect(&dev, &label, &say).await {
            Ok(x) => x,
            Err(o) => return Ok(o),
        }
    };
    if snapshot.system.version.is_none() {
        snapshot.system.version = config_text.as_deref().and_then(|t| t.lines().next()).and_then(FosVersion::find).map(|v| v.to_string());
    }

    let hostname = snapshot.system.hostname.clone();
    if doc.is_some() || snapshot.live.is_some() {
        if let Ok(true) = with_core(app, |c| c.vault.name_from_hostname(device_id, &hostname)) {
            say(format!("Named the FortiGate {hostname}, after its hostname"));
        }
    }

    // Learn the HTTPS admin port (admin-sport) from the configuration.
    if doc.is_some() {
        let p = snapshot.system.admin_https_port;
        if p != 0 && p != dev.api_port {
            match with_core(app, |c| c.vault.set_api_port(device_id, p)) {
                Ok(()) => warnings.push(format!("The FortiGate's HTTPS admin port is {p} (admin-sport), not {}. FortyCollect now uses {p}.", dev.api_port)),
                Err(e) => warnings.push(format!("HTTPS admin port is {p}, but it could not be saved: {e}")),
            }
        }
    }

    // Save a revision when the configuration changed.
    if let Some(text) = &config_text {
        say("Saving an encrypted revision if the configuration changed".into());
        let ver = snapshot.system.version.clone();
        let note = note.unwrap_or_default();
        let res = with_core(app, |c| {
            c.revisions.save_if_changed(device_id, text, ver, source, &note, |prev| match (prev.and_then(|p| parse(p).ok()), doc.as_ref()) {
                (Some(a), Some(b)) => {
                    let s = diff::summary(&diff::diff_docs(&a, b));
                    if s.is_empty() { vec!["Only unimportant formatting changed".into()] } else { s }
                }
                _ => vec!["First saved revision".into()],
            })
        });
        match res {
            Ok(Some(r)) if !r.summary.is_empty() && r.summary[0] != "First saved revision" => {
                warnings.push(format!("Configuration changed since the last revision: {}", r.summary.join("; ")))
            }
            Ok(_) => {}
            Err(e) => warnings.push(format!("Could not save a configuration revision: {e}")),
        }
    }

    say("Analysing the configuration".into());
    let report = analyze(doc.as_ref(), &snapshot);
    let id = device_id.to_string();
    // Only while the vault is open: locking it clears what was collected.
    with_core(app, |_| {
        app.snaps.0.lock().unwrap().insert(id.clone(), Stored { snapshot: Arc::new(snapshot), report, device_id: Some(device_id) });
        Ok(())
    })?;
    say("Done".into());
    Ok(CollectOutcome::Ok { snapshot_id: id, warnings })
}

/// Pin a device identity. FortyCollect accepts new and changed certificates
/// and host keys automatically; every pin is written to the audit log.
pub fn device_trust(app: &App, device_id: Uuid, channel: String, fingerprint: String) -> CmdResult<()> {
    with_core(app, |c| {
        let d = c.vault.device(device_id)?;
        let (what, old) = match channel.as_str() {
            "https" => ("HTTPS certificate", d.tls_fingerprint.clone()),
            "ssh" => ("SSH host key", d.ssh_host_key.clone()),
            _ => return Err(forty_core::Error::Invalid("unknown channel".into())),
        };
        if old.as_deref() == Some(fingerprint.as_str()) {
            return Ok(());
        }
        match channel.as_str() {
            "https" => c.vault.pin_identity(device_id, Some(fingerprint.clone()), None)?,
            _ => c.vault.pin_identity(device_id, None, Some(fingerprint.clone()))?,
        }
        let label = c.vault.device_label(device_id)?;
        c.audit.append(NewEntry {
            event: Some(AuditEvent::IdentityPinned),
            device_id: Some(device_id),
            device_label: Some(label),
            detail: match old {
                Some(o) => format!("{what} CHANGED and was accepted automatically: {o} -> {fingerprint}"),
                None => format!("{what} trusted on first use: {fingerprint}"),
            },
            ..Default::default()
        })?;
        Ok(())
    })
}

/// Forget a pinned identity (after the user confirmed a certificate change).
pub fn device_untrust(app: &App, device_id: Uuid, channel: String) -> CmdResult<()> {
    with_core(app, |c| match channel.as_str() {
        "https" => c.vault.clear_pin(device_id, true, false),
        "ssh" => c.vault.clear_pin(device_id, false, true),
        _ => Err(forty_core::Error::Invalid("unknown channel".into())),
    })
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SessionsOutcome {
    Ok { report: SessionReport },
    TrustRequired { channel: String, fingerprint: String },
    IdentityChanged { channel: String, expected: String, got: String },
    Failed { message: String },
}

pub async fn sessions_fetch(app: &App, device_id: Uuid, filter: SessionFilter) -> CmdResult<SessionsOutcome> {
    let (dev, _) = device_copy(app, device_id)?;
    let snap = || snapshot_of(app, device_id);
    let rest_err = match rest_for(&dev) {
        Some(Ok(rest)) => match sessions::fetch(&rest, &filter).await {
            Ok((list, total)) => return Ok(SessionsOutcome::Ok { report: sessions::analyse(list, total, snap().as_deref()) }),
            Err(e @ NetError::NotFound { .. }) => Some(e.to_string()),
            Err(e) => return Ok(trust_or_fail(e, "https")),
        },
        Some(Err(e)) => return Ok(trust_or_fail(e, "https")),
        None => None,
    };
    // SSH fallback: `get system session list` (fewer details, no byte counts).
    match ssh_for(&dev).await {
        Some(Ok(s)) => {
            let out = s.read("get system session list").await;
            s.close().await;
            match out {
                Ok(t) => {
                    let list = sessions::parse_session_list(&t, &filter);
                    Ok(SessionsOutcome::Ok { report: sessions::analyse(list, None, snap().as_deref()) })
                }
                Err(e) => Ok(SessionsOutcome::Failed { message: format!("{}SSH: {e}", rest_err.map(|r| format!("REST: {r}. ")).unwrap_or_default()) }),
            }
        }
        Some(Err(e)) => Ok(trust_or_fail(e, "ssh")),
        None => Ok(SessionsOutcome::Failed {
            message: rest_err.unwrap_or_else(|| "the session view needs a REST API token or SSH login for this FortiGate".into()),
        }),
    }
}

fn trust_or_fail(e: NetError, channel: &str) -> SessionsOutcome {
    match outcome_from(e, channel) {
        CollectOutcome::TrustRequired { channel, fingerprint } => SessionsOutcome::TrustRequired { channel, fingerprint },
        CollectOutcome::IdentityChanged { channel, expected, got } => SessionsOutcome::IdentityChanged { channel, expected, got },
        CollectOutcome::Failed { message } => SessionsOutcome::Failed { message },
        CollectOutcome::Ok { .. } => unreachable!(),
    }
}

/// Longest time a typed read-only command may run.
const READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Run a read-only CLI command over SSH (troubleshooting).
pub async fn cli_read(app: &App, device_id: Uuid, command: String) -> CmdResult<CollectOutcomeText> {
    if let CliClass::Write(why) = classify_cli(&command) {
        return Ok(CollectOutcomeText::NeedsConfirmation { why });
    }
    let (dev, _) = device_copy(app, device_id)?;
    let s = match ssh_for(&dev).await {
        None => return Ok(CollectOutcomeText::Failed { message: "no SSH username and password/key stored for this FortiGate".into() }),
        Some(Err(e)) => {
            return Ok(match outcome_from(e, "ssh") {
                CollectOutcome::TrustRequired { channel, fingerprint } => CollectOutcomeText::TrustRequired { channel, fingerprint },
                CollectOutcome::IdentityChanged { channel, expected, got } => CollectOutcomeText::IdentityChanged { channel, expected, got },
                CollectOutcome::Failed { message } => CollectOutcomeText::Failed { message },
                CollectOutcome::Ok { .. } => unreachable!(),
            })
        }
        Some(Ok(s)) => s,
    };
    let r = s.read_for(&command, READ_LIMIT).await;
    s.close().await;
    Ok(match r {
        Ok(output) => CollectOutcomeText::Ok { output: redact(&output) },
        Err(e) => CollectOutcomeText::Failed { message: e.to_string() },
    })
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CollectOutcomeText {
    Ok { output: String },
    NeedsConfirmation { why: String },
    TrustRequired { channel: String, fingerprint: String },
    IdentityChanged { channel: String, expected: String, got: String },
    Failed { message: String },
}

fn admin_password(d: &Device) -> Option<Zeroizing<String>> {
    d.credentials.ssh_password.as_ref().map(|p| Zeroizing::new(p.expose().to_string()))
}

/// Send a write that the guard has released. Called only from `write_confirm`.
pub async fn execute_write(dev: &Device, action: &WriteAction) -> Result<ScriptRun, String> {
    match action {
        WriteAction::Api { method, path, body } => {
            let rest = rest_for(dev).ok_or("no API token stored for this FortiGate")?.map_err(|e| e.to_string())?;
            let v = rest.send_write(method, path, body.as_ref()).await.map_err(|e| e.to_string())?;
            Ok(ScriptRun { output: serde_json::to_string_pretty(&v).unwrap_or_default(), stopped: None })
        }
        WriteAction::Cli { lines, hold_secs } => {
            let s = ssh_for(dev).await.ok_or("no SSH credentials stored for this FortiGate")?.map_err(|e| e.to_string())?;
            // The pop-up says so when the stored password may be entered.
            let pw = admin_password(dev).filter(|_| touches_admins(lines));
            let out = s.run_script(lines, *hold_secs, pw.as_deref().map(|p| p.as_str()), may_fail).await.map_err(|e| e.to_string());
            s.close().await;
            out
        }
    }
}

fn cut(s: &str) -> String {
    s.chars().take(2000).collect()
}

/// Release a confirmed write from the guard, with the device record to send it
/// with. Refused when the device is no longer the one the pop-up showed, for
/// example because its address was edited while the pop-up was open.
fn release(app: &App, id: Uuid, digest: &str, purpose: Purpose) -> CmdResult<(StagedWrite, Device)> {
    with_core(app, |c| {
        let res = c.guard.confirm_purpose(id, digest, purpose).and_then(|s| {
            if c.vault.target(s.target.device_id)? != s.target {
                return Err(forty_core::Error::ReadOnly("nothing was sent: the FortiGate's address, port, username or name changed after the pop-up opened. Open it again to see where it goes now".into()));
            }
            let d = c.vault.device(s.target.device_id)?.clone();
            Ok((s, d))
        });
        match res {
            Ok((s, d)) => {
                c.audit.append(NewEntry { rendered: Some(s.rendered.clone()), detail: "confirmed by user in pop-up".into(), ..entry(AuditEvent::Confirmed, &s) })?;
                Ok((s, d))
            }
            Err(e) => {
                c.audit.append(NewEntry { event: Some(AuditEvent::Rejected), staged_id: Some(id), digest: Some(digest.into()), detail: e.to_string(), ..Default::default() })?;
                Err(e)
            }
        }
    })
}

/// An audit entry about a staged write.
fn entry(event: AuditEvent, s: &StagedWrite) -> NewEntry {
    NewEntry {
        event: Some(event),
        device_id: Some(s.target.device_id),
        device_label: Some(s.target.label.clone()),
        staged_id: Some(s.id),
        digest: Some(s.digest.clone()),
        ..Default::default()
    }
}

/// Log what became of a write. The write itself is done, so a log that can't
/// be written (the vault was locked meanwhile) is a note, not a failure.
fn log_result(app: &App, event: AuditEvent, s: &StagedWrite, detail: String) -> String {
    match with_core(app, |c| c.audit.append(NewEntry { detail, ..entry(event, s) })) {
        Ok(_) => String::new(),
        Err(e) => format!(" The result could not be written to the audit log: {e}."),
    }
}

/// Write mode confirmation: release from the guard, send, log the result.
pub async fn confirm_and_send(app: &App, id: Uuid, digest: String) -> CmdResult<crate::commands::SendOutcome> {
    // 1. Release (under the lock), copy device, log Confirmed.
    let (staged, dev) = release(app, id, &digest, Purpose::Write)?;

    // 2. Send without holding the lock.
    let result = execute_write(&dev, &staged.action).await;

    // 3. Log the outcome.
    let (event, detail, sent, output, stopped) = match result {
        Ok(r) => {
            let output = redact(&r.output);
            match r.stopped.map(|w| redact(&w)) {
                Some(why) => (AuditEvent::Failed, format!("stopped before the end: {why}; response: {}", cut(&output)), true, output, Some(why)),
                None => (AuditEvent::Sent, format!("sent; response: {}", cut(&output)), true, output, None),
            }
        }
        Err(e) => (AuditEvent::Failed, format!("send failed: {e}"), false, redact(&e), None),
    };
    let note = log_result(app, event, &staged, detail);
    let mut errors = if sent && matches!(staged.action, WriteAction::Cli { .. }) { forty_net::ssh::detect_errors(&output) } else { vec![] };
    let mut message = match (sent, &stopped, errors.is_empty()) {
        (true, Some(why), _) => format!("Stopped: {why}. The lines after it were not sent. Objects finished with `next` or `end` before it are applied; the one being edited is not."),
        (true, None, true) => "Sent. FortiOS reported no errors.".to_string(),
        (true, None, false) => format!("Sent. FortiOS reported {} message(s), for example because something to delete was already gone.", errors.len()),
        (false, ..) => output.clone(),
    };
    message.push_str(&note);
    if let (Some(why), true) = (stopped, errors.is_empty()) {
        errors.push(why);
    }
    Ok(crate::commands::SendOutcome { sent, message, output, errors })
}

// ----- Clients, logs, LLDP --------------------------------------------------

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Fetched<T> {
    Ok { data: T },
    TrustRequired { channel: String, fingerprint: String },
    IdentityChanged { channel: String, expected: String, got: String },
    Failed { message: String },
}

fn fetched_err<T>(e: NetError, channel: &str) -> Fetched<T> {
    match outcome_from(e, channel) {
        CollectOutcome::TrustRequired { channel, fingerprint } => Fetched::TrustRequired { channel, fingerprint },
        CollectOutcome::IdentityChanged { channel, expected, got } => Fetched::IdentityChanged { channel, expected, got },
        CollectOutcome::Failed { message } => Fetched::Failed { message },
        CollectOutcome::Ok { .. } => Fetched::Failed { message: "unexpected".into() },
    }
}

fn need_rest<T>(dev: &Device, what: &str) -> Result<RestClient, Fetched<T>> {
    match rest_for(dev) {
        Some(Ok(r)) => Ok(r),
        Some(Err(e)) => Err(fetched_err(e, "https")),
        None => Err(Fetched::Failed { message: format!("{what} needs a REST API token for this FortiGate") }),
    }
}

pub async fn clients_fetch(app: &App, device_id: Uuid) -> CmdResult<Fetched<forty_net::clients::ClientsReport>> {
    let (dev, _) = device_copy(app, device_id)?;
    let mut rep = forty_net::clients::ClientsReport::default();
    match rest_for(&dev) {
        Some(Ok(rest)) => {
            rep = forty_net::clients::fetch(&rest, snapshot_of(app, device_id).is_some_and(|s| s.system.vdom_mode)).await;
            // If every source failed on identity, surface the trust prompt.
            if rep.clients.is_empty() && !rep.errors.is_empty() {
                if let Err(e @ (NetError::UntrustedCert { .. } | NetError::CertChanged { .. })) = rest.get("/api/v2/monitor/system/status").await {
                    return Ok(fetched_err(e, "https"));
                }
            }
        }
        Some(Err(e)) => return Ok(fetched_err(e, "https")),
        None => rep.errors.push("No REST API token: reading ARP and DHCP over SSH instead (no Wi-Fi or switch-port details).".into()),
    }
    // SSH fallback when REST gave nothing.
    if rep.clients.is_empty() {
        match ssh_for(&dev).await {
            Some(Ok(s)) => {
                let r = s.read_many(&["get system arp".to_string(), "execute dhcp lease-list".to_string()]).await;
                s.close().await;
                let arp = r[0].1.as_ref().map(String::as_str).unwrap_or("");
                let dhcp = r[1].1.as_ref().map(String::as_str).unwrap_or("");
                for (cmd, res) in &r {
                    if let Err(e) = res {
                        rep.errors.push(format!("{cmd}: {e}"));
                    }
                }
                rep.clients = forty_net::clients::from_cli(arp, dhcp);
            }
            Some(Err(e @ (NetError::UntrustedHostKey { .. } | NetError::HostKeyChanged { .. }))) => return Ok(fetched_err(e, "ssh")),
            Some(Err(e)) => rep.errors.push(format!("SSH: {e}")),
            None => {}
        }
    }
    Ok(Fetched::Ok { data: rep })
}

pub async fn logs_fetch(app: &App, device_id: Uuid, query: forty_net::logs::LogQuery) -> CmdResult<Fetched<forty_net::logs::LogPage>> {
    let (dev, _) = device_copy(app, device_id)?;
    let rest = match need_rest(&dev, "The log viewer") {
        Ok(r) => r,
        Err(f) => return Ok(f),
    };
    Ok(match forty_net::logs::fetch(&rest, &query).await {
        Ok(p) => Fetched::Ok { data: p },
        Err(e) => fetched_err(e, "https"),
    })
}

pub async fn lldp_check(app: &App, device_id: Uuid) -> CmdResult<Fetched<forty_net::lldp::LldpReport>> {
    let (dev, _) = device_copy(app, device_id)?;
    let snap = match snapshot_of(app, device_id) {
        Some(s) => s,
        None => return Ok(Fetched::Failed { message: "Collect the FortiGate first so the switches are known.".into() }),
    };
    if snap.switches.is_empty() {
        return Ok(Fetched::Failed { message: "This FortiGate manages no FortiSwitches.".into() });
    }
    let s = match ssh_for(&dev).await {
        None => return Ok(Fetched::Failed { message: "The LLDP check runs a read-only diagnose command per switch and needs SSH credentials for this FortiGate.".into() }),
        Some(Err(e)) => return Ok(fetched_err(e, "ssh")),
        Some(Ok(s)) => s,
    };
    let rep = forty_net::lldp::run(&s, &snap).await;
    s.close().await;
    Ok(Fetched::Ok { data: rep })
}

// ----- REST API user auto-setup over SSH -----------------------------------

pub const API_PROFILE: &str = "fortycollect_ro";
pub const API_USER: &str = "fortycollect";

/// The exact CLI that creates (or updates) the read-only API user and
/// generates its key. In multi-VDOM mode API users are global objects.
pub fn api_setup_lines(vdom_mode: bool, vdoms: &[String], version: Option<FosVersion>) -> Vec<String> {
    let vd: Vec<String> = if vdoms.is_empty() { vec!["root".into()] } else { vdoms.to_vec() };
    let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    // A read-only profile of our own: the built-in profile names differ
    // between releases (7.6 has no "super_admin_readonly").
    let mut body = vec![
        "config system accprofile".to_string(),
        format!("    edit {}", q(API_PROFILE)),
        "        set comments \"Read-only access for FortyCollect\"".to_string(),
    ];
    for g in ["secfabgrp", "ftviewgrp", "authgrp", "sysgrp", "netgrp", "loggrp", "fwgrp", "vpngrp", "utmgrp", "wanoptgrp", "wifi"] {
        body.push(format!("        set {g} read"));
    }
    // Read-only CLI over the API (get/show); exec, config and diagnose stay off.
    // These exist from 7.4.2.
    if version.is_none_or(|v| v >= FosVersion::new(7, 4, 2)) {
        body.push("        set cli-get enable".to_string());
        body.push("        set cli-show enable".to_string());
    }
    body.extend([
        "    next".to_string(),
        "end".to_string(),
        "config system api-user".to_string(),
        format!("    edit {}", q(API_USER)),
        "        set comments \"Read-only REST API user for FortyCollect\"".to_string(),
        format!("        set accprofile {}", q(API_PROFILE)),
    ]);
    // Without VDOMs FortiOS hides the vdom field ("command parse error before 'vdom'").
    if vdom_mode {
        body.push(format!("        set vdom {}", vd.iter().map(|v| q(v)).collect::<Vec<_>>().join(" ")));
    }
    body.extend([
        "    next".to_string(),
        "end".to_string(),
        format!("execute api-user generate-key {API_USER}"),
    ]);
    if vdom_mode {
        body = std::iter::once("config global".to_string())
            .chain(body.into_iter().map(|l| format!("    {l}")))
            .chain(std::iter::once("end".to_string()))
            .collect();
    }
    body
}

/// Permission lines that a model or release may not know. The profile is still
/// read-only without them, so the setup continues.
fn setup_may_fail(line: &str) -> bool {
    let l = line.trim();
    may_fail(l) || (l.starts_with("set ") && l.ends_with(" read")) || l.starts_with("set cli-") || l.starts_with("set comments ")
}

/// Stage the API-user setup for a device that is reachable over SSH.
pub fn api_setup_stage(app: &App, device_id: Uuid) -> CmdResult<StagedWrite> {
    let snap = snapshot_of(app, device_id);
    with_core(app, |c| {
        let d = c.vault.device(device_id)?;
        if d.credentials.ssh_username.is_none() || (d.credentials.ssh_password.is_none() && d.credentials.ssh_private_key.is_none()) {
            return Err(forty_core::Error::Invalid("SSH credentials are needed to create the API user".into()));
        }
        let (vdom_mode, vdoms) = match &snap {
            Some(s) if s.system.vdom_mode => (true, s.system.vdoms.clone()),
            _ => (false, vec![d.vdom.clone().unwrap_or_else(|| "root".into())]),
        };
        let target = c.vault.target(device_id)?;
        let version = snap.as_ref().and_then(|s| s.system.version.as_deref()).and_then(FosVersion::find);
        let action = WriteAction::Cli { lines: api_setup_lines(vdom_mode, &vdoms, version), hold_secs: 0 };
        // Does the API user already exist (from an earlier attempt or by hand)?
        let exists = c
            .revisions
            .list(device_id)
            .ok()
            .and_then(|l| l.last().cloned())
            .and_then(|r| c.revisions.get(device_id, r.id).ok())
            .and_then(|t| parse(&t).ok())
            .map(|d| d.rows("system api-user").iter().any(|(_, r)| r.key == API_USER))
            .unwrap_or(false);
        let reason = if exists {
            format!("The API user \"{API_USER}\" already exists on this FortiGate, but FortyCollect has no key for it. This makes sure it is read-only and generates a new key (the old key stops working).")
        } else {
            "Create read-only REST API user for FortyCollect".to_string()
        };
        let s = c.guard.stage_api_setup(target, action, &reason)?;
        c.audit.append(NewEntry {
            event: Some(AuditEvent::Staged),
            device_id: Some(device_id),
            device_label: Some(s.target.label.clone()),
            staged_id: Some(s.id),
            rendered: Some(s.rendered.clone()),
            digest: Some(s.digest.clone()),
            detail: "API user setup offered after SSH connect".into(),
        })?;
        Ok(s)
    })
}

#[derive(Serialize)]
pub struct ApiSetupOutcome {
    pub ok: bool,
    pub message: String,
    /// CLI output with the generated key replaced by a placeholder.
    pub output: String,
}

/// Run the staged API-user setup, store the generated key in the vault and
/// never return it to the UI.
pub async fn api_setup_confirm(app: &App, id: Uuid, digest: String) -> CmdResult<ApiSetupOutcome> {
    let (staged, dev) = release(app, id, &digest, Purpose::ApiUserSetup)?;
    let raw = match (&staged.action, ssh_for(&dev).await) {
        (WriteAction::Cli { lines, .. }, Some(Ok(s))) => {
            let pw = admin_password(&dev);
            let r = s.run_script(lines, 0, pw.as_deref().map(|p| p.as_str()), setup_may_fail).await.map_err(|e| e.to_string());
            s.close().await;
            r
        }
        (_, Some(Err(e))) => Err(e.to_string()),
        _ => Err("no SSH credentials stored for this FortiGate".into()),
    };
    let (ok, message, output) = match raw {
        Err(e) => (false, e.clone(), e),
        Ok(ScriptRun { output: out, stopped }) => match forty_net::ssh::parse_api_key(&out) {
            Some(key) => {
                let redacted = redact(&out.replace(&key, "<API key stored in the vault>"));
                let key = Secret::new(key);
                let port = snapshot_of(app, dev.id).map(|s| s.system.admin_https_port).filter(|p| *p != 0);
                let stored = with_core(app, |c| {
                    c.vault.set_api_token(dev.id, key)?;
                    match port {
                        Some(p) if p != dev.api_port => c.vault.set_api_port(dev.id, p),
                        _ => Ok(()),
                    }
                });
                match stored {
                    Ok(()) => (true, format!("API user \"{API_USER}\" created and its key stored encrypted. Connecting over HTTPS now."), redacted),
                    Err(e) => (false, format!("The API user \"{API_USER}\" was created, but its key could not be stored ({e}). Run the setup again to get a new key."), redacted),
                }
            }
            None => {
                let errs = forty_net::ssh::detect_errors(&out);
                (false, redact(&stopped.unwrap_or_else(|| if errs.is_empty() { "FortiOS did not print a new API key.".into() } else { errs.join("; ") })), redact(&out))
            }
        },
    };
    let event = if ok { AuditEvent::Sent } else { AuditEvent::Failed };
    let note = log_result(app, event, &staged, format!("API user setup: {message}; output: {}", cut(&output)));
    let message = message + &note;
    Ok(ApiSetupOutcome { ok, message, output })
}

// ----- Configuration revisions ---------------------------------------------

pub fn revisions_list(app: &App, device_id: Uuid) -> CmdResult<Vec<forty_core::revisions::RevisionMeta>> {
    with_core(app, |c| c.revisions.list(device_id))
}

/// Object-level differences between two revisions (`from` older, `to` newer).
pub fn revision_diff(app: &App, device_id: Uuid, from: Uuid, to: Uuid) -> CmdResult<Vec<diff::SectionDiff>> {
    let (a, b) = with_core(app, |c| Ok((c.revisions.get(device_id, from)?, c.revisions.get(device_id, to)?)))?;
    let a = parse(&a).map_err(|e| e.to_string())?;
    let b = parse(&b).map_err(|e| e.to_string())?;
    Ok(diff::diff_docs(&a, &b))
}

/// The configuration text of a revision, with secrets masked.
pub fn revision_text(app: &App, device_id: Uuid, id: Uuid) -> CmdResult<String> {
    with_core(app, |c| c.revisions.get(device_id, id)).map(|t| redact(&t))
}

// ----- Connection test -------------------------------------------------------

fn pin_quiet(app: &App, device_id: Uuid, e: &NetError) -> Option<String> {
    let (channel, fp) = match e {
        NetError::UntrustedCert { fingerprint } => ("https", fingerprint.clone()),
        NetError::CertChanged { got, .. } => ("https", got.clone()),
        NetError::UntrustedHostKey { fingerprint } => ("ssh", fingerprint.clone()),
        NetError::HostKeyChanged { got, .. } => ("ssh", got.clone()),
        _ => return None,
    };
    device_trust(app, device_id, channel.into(), fp.clone()).ok()?;
    Some(fp)
}

/// Step-by-step SSH and REST check for one FortiGate. Read-only; passwords
/// and tokens never appear in the report.
pub async fn device_diagnose(app: &App, device_id: Uuid) -> CmdResult<String> {
    let (dev, label) = device_copy(app, device_id)?;
    let mut log = vec![format!("FortyCollect connection test · {label}"), format!("host {} · SSH port {} · HTTPS port {}", dev.host, dev.ssh_port, dev.api_port)];

    // DNS and TCP.
    match tokio::net::lookup_host((dev.host.trim_matches(['[', ']']), dev.ssh_port)).await {
        Ok(addrs) => log.push(format!("DNS: {}", addrs.map(|a| a.ip().to_string()).collect::<Vec<_>>().join(", "))),
        Err(e) => log.push(format!("DNS: FAILED {e}")),
    }
    for (name, port) in [("SSH", dev.ssh_port), ("HTTPS", dev.api_port)] {
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::net::TcpStream::connect((dev.host.trim_matches(['[', ']']), port))).await;
        log.push(match r {
            Ok(Ok(_)) => format!("TCP {name} {port}: open"),
            Ok(Err(e)) => format!("TCP {name} {port}: FAILED {e}"),
            Err(_) => format!("TCP {name} {port}: no answer in 5 s"),
        });
    }

    // SSH.
    log.push(String::new());
    let creds = &dev.credentials;
    log.push(format!(
        "SSH login: user {} · password {} · key {}",
        creds.ssh_username.as_deref().unwrap_or("(none)"),
        if creds.ssh_password.is_some() { "stored" } else { "none" },
        if creds.ssh_private_key.is_some() { "stored" } else { "none" }
    ));
    let mut ssh = ssh_for(&dev).await;
    if let Some(Err(e)) = &ssh {
        if let Some(fp) = pin_quiet(app, device_id, e) {
            log.push(format!("SSH host key {fp} pinned automatically"));
            let (d2, _) = device_copy(app, device_id)?;
            ssh = ssh_for(&d2).await;
        }
    }
    match ssh {
        None => log.push("SSH: skipped (no username with a password or key)".into()),
        Some(Err(e)) => log.push(format!("SSH: FAILED {e}")),
        Some(Ok(s)) => {
            log.push("SSH: connected and logged in".into());
            log.push(s.probe().await);
            s.close().await;
        }
    }

    // REST.
    log.push(String::new());
    let mut rest = rest_for(&dev);
    if rest.is_none() {
        log.push("REST: skipped (no API token stored)".into());
    }
    for attempt in 0..2 {
        let Some(Ok(r)) = &rest else {
            if let Some(Err(e)) = &rest {
                log.push(format!("REST: FAILED {e}"));
            }
            break;
        };
        match r.get("/api/v2/monitor/system/status").await {
            Ok(v) => {
                let ver = v.get("version").and_then(|x| x.as_str()).unwrap_or("?");
                let build = v.get("build").map(|x| x.to_string()).unwrap_or_default();
                log.push(format!("REST status: OK · FortiOS {ver} build {build}"));
                let post_first = FosVersion::find(ver).map(|x| x.at_least(7, 6)).unwrap_or(false);
                match r.backup_config(post_first).await {
                    Ok(t) => log.push(format!("REST config backup ({}): OK, {} lines", if post_first { "POST first" } else { "GET first" }, t.lines().count())),
                    Err(e) => log.push(format!("REST config backup: FAILED {e}")),
                }
                for p in ["/api/v2/monitor/firewall/sessions?ip_version=ipv4&start=0&count=1", "/api/v2/monitor/firewall/session?ip_version=ipv4&start=0&count=1", "/api/v2/monitor/user/device/query", "/api/v2/monitor/wifi/client", "/api/v2/monitor/switch-controller/managed-switch/status"] {
                    let short = p.split('?').next().unwrap_or(p);
                    log.push(match r.get(p).await {
                        Ok(_) => format!("GET {short}: OK"),
                        Err(e) => format!("GET {short}: FAILED {e}"),
                    });
                }
                break;
            }
            Err(e) if attempt == 0 => {
                if let Some(fp) = pin_quiet(app, device_id, &e) {
                    log.push(format!("HTTPS certificate {fp} pinned automatically"));
                    let (d2, _) = device_copy(app, device_id)?;
                    rest = rest_for(&d2);
                    continue;
                }
                log.push(format!("REST status: FAILED {e}"));
                break;
            }
            Err(e) => {
                log.push(format!("REST status: FAILED {e}"));
                break;
            }
        }
    }
    Ok(log.join("\n"))
}

// ----- Quick connect ---------------------------------------------------------

/// The whole setup form: one address, one login.
#[derive(Deserialize)]
pub struct QuickInput {
    /// `10.0.0.1`, `fw.example.com:8443` or `https://10.0.0.1/`.
    address: String,
    username: Option<String>,
    password: Option<Secret>,
    private_key: Option<Secret>,
    api_token: Option<Secret>,
    customer: Option<String>,
    site: Option<String>,
    ssh_port: Option<u16>,
    vdom: Option<String>,
}

pub const DEFAULT_CUSTOMER: &str = "My FortiGates";
pub const DEFAULT_SITE: &str = "Main site";
/// HTTPS ports administrators commonly use, tried in this order.
const ADMIN_PORTS: &[u16] = &[443, 8443, 10443, 4443];

/// Split what people paste into host and HTTPS port.
pub fn parse_address(text: &str) -> CmdResult<(String, Option<u16>)> {
    let t = text.trim();
    if t.to_ascii_lowercase().starts_with("http://") {
        return Err("use the https address: FortyCollect never sends a login without encryption".into());
    }
    let t = t.strip_prefix("https://").or_else(|| t.strip_prefix("HTTPS://")).or_else(|| t.strip_prefix("ssh://")).unwrap_or(t);
    let t = t.split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("");
    let bad = || "enter the FortiGate's IP address or name, for example 10.0.0.1 or fw.example.com:8443".to_string();
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(bad);
    let (h, p) = if let Some(rest) = t.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').ok_or_else(bad)?;
        (h, tail.strip_prefix(':').map(port).transpose()?)
    } else if t.matches(':').count() == 1 {
        let (h, p) = t.split_once(':').unwrap();
        (h, Some(port(p)?))
    } else {
        (t, None)
    };
    if h.is_empty() {
        return Err(bad());
    }
    Ok((h.to_string(), p))
}

/// Store a FortiGate from the short form. The UI then collects from it; name
/// and version are learned from the device itself.
pub async fn quick_connect(app: &App, input: QuickInput) -> CmdResult<Uuid> {
    let (host, port) = parse_address(&input.address)?;
    let some = |s: Option<Secret>| s.filter(|x| !x.is_empty());
    let (token, pw, key) = (some(input.api_token), some(input.password), some(input.private_key));
    let user = input.username.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
    if token.is_none() && (user.is_none() || (pw.is_none() && key.is_none())) {
        return Err("enter a username and password, or an API token".into());
    }
    // The login over SSH reads the real admin port from the configuration.
    // With only an API token, look for a port that answers.
    let api_port = match port {
        Some(p) => Some(p),
        None if token.is_some() => {
            let probes = ADMIN_PORTS.iter().map(|p| {
                let h = host.clone();
                async move { tokio::time::timeout(std::time::Duration::from_secs(4), tokio::net::TcpStream::connect((h.as_str(), *p))).await.is_ok_and(|r| r.is_ok()).then_some(*p) }
            });
            futures::future::join_all(probes).await.into_iter().flatten().next()
        }
        None => None,
    };
    let name = |s: Option<String>, d: &str| s.map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).unwrap_or_else(|| d.to_string());
    let customer = name(input.customer, DEFAULT_CUSTOMER);
    let site = name(input.site, DEFAULT_SITE);
    let dev = DeviceInput { host, api_port, ssh_port: input.ssh_port, vdom: input.vdom, ssh_username: user, api_token: token, ssh_password: pw, ssh_private_key: key, ..Default::default() };
    with_core(app, |c| c.vault.quick_add(&customer, &site, dev))
}

// ----- Path check and health ----------------------------------------------------

fn snapshot_of(app: &App, id: Uuid) -> Option<Arc<Snapshot>> {
    app.snaps.0.lock().unwrap().get(&id.to_string()).map(|s| s.snapshot.clone())
}

/// Ask the FortiGate which route and policy a connection would use.
pub async fn path_check(app: &App, device_id: Uuid, mut query: PathQuery) -> CmdResult<Fetched<PathReport>> {
    let (dev, _) = device_copy(app, device_id)?;
    let snap = snapshot_of(app, device_id);
    if snap.as_ref().is_some_and(|s| s.system.vdom_mode) {
        if query.vdom.as_deref().unwrap_or("").is_empty() {
            query.vdom = dev.vdom.clone().or(Some("root".into()));
        }
    } else {
        query.vdom = None;
    }
    let q = match pathcheck::check(&query) {
        Ok(q) => q,
        Err(message) => return Ok(Fetched::Failed { message }),
    };
    let mut first: Option<PathReport> = None;
    let mut rest_err = None;
    match rest_for(&dev) {
        Some(Ok(r)) => match pathcheck::over_rest(&r, &q, snap.as_deref()).await {
            Ok(rep) if rep.verdict != "unknown" => return Ok(Fetched::Ok { data: rep }),
            Ok(rep) => first = Some(rep),
            Err(e @ (NetError::UntrustedCert { .. } | NetError::CertChanged { .. })) => return Ok(fetched_err(e, "https")),
            Err(e) => rest_err = Some(e.to_string()),
        },
        Some(Err(e)) => return Ok(fetched_err(e, "https")),
        None => {}
    }
    // The CLI lookup is the second opinion when the API gives no clear answer.
    match ssh_for(&dev).await {
        Some(Ok(s)) => {
            let r = pathcheck::over_ssh(&s, &q, snap.as_deref()).await;
            s.close().await;
            match (r, first) {
                (Ok(rep), _) => Ok(Fetched::Ok { data: rep }),
                (Err(_), Some(rep)) => Ok(Fetched::Ok { data: rep }),
                (Err(e), None) => Ok(Fetched::Failed { message: format!("{}SSH: {e}", rest_err.map(|r| format!("REST: {r}. ")).unwrap_or_default()) }),
            }
        }
        Some(Err(e)) if first.is_none() => Ok(fetched_err(e, "ssh")),
        _ => Ok(match first {
            Some(rep) => Fetched::Ok { data: rep },
            None => Fetched::Failed { message: rest_err.unwrap_or_else(|| "the path check needs a REST API token or SSH login for this FortiGate".into()) },
        }),
    }
}

/// Licences, certificates, SD-WAN, HA sync, routing neighbours, sensors.
pub async fn health_fetch(app: &App, device_id: Uuid) -> CmdResult<Fetched<HealthReport>> {
    let (dev, _) = device_copy(app, device_id)?;
    let snap = snapshot_of(app, device_id);
    let rest = match need_rest(&dev, "Live health") {
        Ok(r) => r,
        Err(f) => return Ok(f),
    };
    let s = snap.unwrap_or_default();
    let want = health::Want {
        multi_vdom: s.system.vdom_mode,
        sdwan: s.sdwan.as_ref().is_some_and(|x| x.enabled),
        ha: s.ha.is_some(),
        bgp: s.routing.bgp_as.is_some(),
        ospf: !s.routing.ospf_areas.is_empty(),
        wifi: !s.aps.is_empty(),
    };
    Ok(match health::fetch(&rest, &want).await {
        Ok(mut r) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            let ssids: Vec<String> = s.ssids.iter().map(|x| x.ssid.clone()).collect();
            r.hints = health::hints(&r, now, &ssids);
            Fetched::Ok { data: r }
        }
        Err(e) => fetched_err(e, "https"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn understands_pasted_addresses() {
        let ok = |t: &str| parse_address(t).unwrap();
        assert_eq!(ok(" 10.0.0.1 "), ("10.0.0.1".into(), None));
        assert_eq!(ok("https://fw.example.com:8443/login?x=1"), ("fw.example.com".into(), Some(8443)));
        assert_eq!(ok("fd00::1"), ("fd00::1".into(), None));
        assert_eq!(ok("https://[fd00::1]:444/"), ("fd00::1".into(), Some(444)));
        for bad in ["", "https://", "10.0.0.1:99999", "http://10.0.0.1", "[fd00::1"] {
            assert!(parse_address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn api_setup_follows_the_release_and_stays_read_only() {
        let has = |v: Option<FosVersion>, x: &str| api_setup_lines(false, &[], v).iter().any(|l| l.contains(x));
        assert!(!has(Some(FosVersion::new(7, 4, 1)), "cli-get"));
        assert!(has(Some(FosVersion::new(7, 4, 2)), "cli-get"));
        assert!(has(None, "cli-get"));
        for l in api_setup_lines(true, &["a".into()], None) {
            assert!(!l.contains("read-write"), "{l}");
        }
        assert!(setup_may_fail("        set wanoptgrp read") && setup_may_fail("        set cli-get enable"));
        assert!(!setup_may_fail("        set accprofile \"fortycollect_ro\"") && !setup_may_fail("    next"));
    }

    /// Editing the FortiGate while the pop-up is open must stop the write.
    #[tokio::test]
    async fn a_changed_target_is_never_sent_to() {
        let dir = tempfile::tempdir().unwrap();
        let core = crate::Core::open(dir.path(), forty_core::crypto::RootSecret::generate());
        let app = App::new(core, "test", "desktop", std::sync::Arc::new(|_, _| {}));
        let input = |host: &str, port: u16, user: &str| DeviceInput {
            name: "fw".into(),
            host: host.into(),
            // Nothing listens on this port, so an allowed write fails to connect.
            ssh_port: Some(port),
            ssh_username: Some(user.into()),
            ssh_password: Some(Secret::new("pw")),
            ..Default::default()
        };
        let id = with_core(&app, |c| c.vault.quick_add("Acme", "HQ", input("127.0.0.1", 1, "admin"))).unwrap();
        crate::commands::guard_arm(&app, 5).unwrap();
        let stage = || crate::commands::write_stage(&app, id, WriteAction::Cli { lines: vec!["config system global".into()], hold_secs: 0 }, String::new()).unwrap();
        for changed in [input("127.0.0.2", 1, "admin"), input("127.0.0.1", 2, "admin"), input("127.0.0.1", 1, "other")] {
            let s = stage();
            crate::commands::device_update(&app, id, changed).unwrap();
            let e = confirm_and_send(&app, s.id, s.digest).await.err().expect("refused");
            assert!(e.contains("nothing was sent"), "{e}");
            crate::commands::device_update(&app, id, input("127.0.0.1", 1, "admin")).unwrap();
        }
        // Same for the API user setup, and the learned HTTPS port counts too.
        let s = api_setup_stage(&app, id).unwrap();
        with_core(&app, |c| c.vault.set_api_port(id, 8443)).unwrap();
        assert!(api_setup_confirm(&app, s.id, s.digest).await.is_err());
        // Unchanged: it is released and tried.
        let s = stage();
        let out = confirm_and_send(&app, s.id, s.digest).await.unwrap();
        assert!(!out.sent, "{}", out.message);
        let log = crate::commands::audit_read(&app).unwrap();
        assert_eq!(log.entries.iter().filter(|e| e.event == AuditEvent::Rejected).count(), 4);
        assert_eq!(log.entries.iter().filter(|e| e.event == AuditEvent::Confirmed).count(), 1);
        assert!(log.intact, "{:?}", log.problems);
        // The vault remembers the newest entry.
        let (known, newest) = with_core(&app, |c| Ok((c.vault.audit_head().cloned(), c.audit.head()))).unwrap();
        assert!(known.is_some() && known == newest);
    }
}
