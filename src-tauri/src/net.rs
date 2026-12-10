//! Commands that talk to FortiGates or analyse configurations.
//!
//! The vault lock is never held across network I/O: device details are
//! copied out, the lock is released, and results are stored afterwards.

use std::collections::HashMap;
use std::sync::Mutex;

use forty_core::audit::{AuditEvent, NewEntry};
use forty_core::fortios::analysis::{analyze, Report};
use forty_core::fortios::config::parse;
use forty_core::fortios::model::Snapshot;
use forty_core::guard::{classify_cli, CliClass, WriteAction};
use forty_core::vault::Device;
use forty_net::collect::collect_live;
use forty_net::rest::RestClient;
use forty_net::sessions::{self, SessionFilter, SessionReport};
use forty_net::ssh::{SshAuth, SshSession};
use forty_net::NetError;
use serde::Serialize;
use tauri::State;
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{with_core, AppState, CmdResult};

pub struct Stored {
    pub snapshot: Snapshot,
    pub report: Report,
    pub device_id: Option<Uuid>,
}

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

#[tauri::command]
pub fn snapshot_list(snaps: State<Snapshots>) -> Vec<SnapshotListItem> {
    let m = snaps.0.lock().unwrap();
    let mut v: Vec<_> = m.iter().map(|(k, s)| list_item(k, s)).collect();
    v.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    v
}

#[tauri::command]
pub fn snapshot_get(snaps: State<Snapshots>, id: String) -> CmdResult<serde_json::Value> {
    let m = snaps.0.lock().unwrap();
    let s = m.get(&id).ok_or("snapshot not found")?;
    serde_json::to_value(SnapshotView { id: &id, device_id: s.device_id, snapshot: &s.snapshot, report: &s.report }).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn snapshot_remove(snaps: State<Snapshots>, id: String) {
    snaps.0.lock().unwrap().remove(&id);
}

/// Open a FortiGate configuration file (backup or `show` output) and analyse
/// it offline. Nothing is sent anywhere; the file is not copied.
#[tauri::command]
pub async fn config_import(app: tauri::AppHandle, snaps: State<'_, Snapshots>) -> CmdResult<Option<String>> {
    let Some(path) = app
        .dialog()
        .file()
        .add_filter("FortiGate configuration", &["conf", "cfg", "txt"])
        .add_filter("All files", &["*"])
        .blocking_pick_file()
    else {
        return Ok(None);
    };
    let path = path.into_path().map_err(|e| e.to_string())?;
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if meta.len() > 200 * 1024 * 1024 {
        return Err("that file is larger than 200 MB; is it really a FortiGate config?".into());
    }
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    if !text.contains("config system") {
        return Err("this does not look like a FortiGate configuration (no `config system` blocks)".into());
    }
    let doc = parse(&text).map_err(|e| e.to_string())?;
    let label = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let snapshot = Snapshot::from_config(&doc, &label);
    let report = analyze(Some(&doc), &snapshot);
    let id = format!("file-{}", Uuid::new_v4());
    snaps.0.lock().unwrap().insert(id.clone(), Stored { snapshot, report, device_id: None });
    Ok(Some(id))
}

// ----- Live -----------------------------------------------------------------

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CollectOutcome {
    Ok { snapshot_id: String, warnings: Vec<String> },
    /// The device presented an identity that is not pinned yet: ask the user.
    TrustRequired { channel: String, fingerprint: String },
    /// The pinned identity changed: possible MITM. Never auto-accept.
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

fn device_copy(state: &State<AppState>, id: Uuid) -> CmdResult<(Device, String)> {
    with_core(state, |c| Ok((c.vault.device(id)?.clone(), c.vault.device_label(id)?)))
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

#[tauri::command]
pub async fn device_collect(state: State<'_, AppState>, snaps: State<'_, Snapshots>, device_id: Uuid) -> CmdResult<CollectOutcome> {
    let (dev, label) = device_copy(&state, device_id)?;

    let rest = match rest_for(&dev) {
        Some(Ok(r)) => Some(r),
        Some(Err(e)) => return Ok(outcome_from(e, "https")),
        None => None,
    };

    let (snapshot, doc, warnings) = if let Some(rest) = &rest {
        // SSH is only opened if the API cannot provide the config.
        match collect_live(rest, None, &label).await {
            Ok(c) if c.config.is_none() => {
                let mut c = c;
                if let Some(ssh) = ssh_for(&dev).await {
                    match ssh {
                        Ok(s) => {
                            c = match collect_live(rest, Some(&s), &label).await {
                                Ok(c) => c,
                                Err(e) => return Ok(outcome_from(e, "https")),
                            };
                            s.close().await;
                        }
                        Err(e @ (NetError::UntrustedHostKey { .. } | NetError::HostKeyChanged { .. })) => return Ok(outcome_from(e, "ssh")),
                        Err(e) => c.warnings.push(format!("SSH: {e}")),
                    }
                }
                (c.snapshot, c.config, c.warnings)
            }
            Ok(c) => (c.snapshot, c.config, c.warnings),
            Err(e) => return Ok(outcome_from(e, "https")),
        }
    } else {
        // SSH-only device: configuration analysis without live monitor data.
        match ssh_for(&dev).await {
            None => return Ok(CollectOutcome::Failed { message: "no API token or SSH credentials stored for this FortiGate".into() }),
            Some(Err(e)) => return Ok(outcome_from(e, "ssh")),
            Some(Ok(s)) => {
                let text = s.read("show").await;
                s.close().await;
                let text = match text {
                    Ok(t) => t,
                    Err(e) => return Ok(CollectOutcome::Failed { message: e.to_string() }),
                };
                let doc = parse(&text).map_err(|e| e.to_string())?;
                let mut snap = Snapshot::from_config(&doc, &label);
                snap.source.kind = "ssh".into();
                (snap, Some(doc), vec!["Collected over SSH only: add a REST API token for live switch, AP and session data.".into()])
            }
        }
    };
    let report = analyze(doc.as_ref(), &snapshot);
    let id = device_id.to_string();
    snaps.0.lock().unwrap().insert(id.clone(), Stored { snapshot, report, device_id: Some(device_id) });
    Ok(CollectOutcome::Ok { snapshot_id: id, warnings })
}

/// Pin a device identity the user has accepted in the trust dialog.
#[tauri::command]
pub fn device_trust(state: State<AppState>, device_id: Uuid, channel: String, fingerprint: String) -> CmdResult<()> {
    with_core(&state, |c| match channel.as_str() {
        "https" => c.vault.pin_identity(device_id, Some(fingerprint), None),
        "ssh" => c.vault.pin_identity(device_id, None, Some(fingerprint)),
        _ => Err(forty_core::Error::Invalid("unknown channel".into())),
    })
}

/// Forget a pinned identity (after the user confirmed a certificate change).
#[tauri::command]
pub fn device_untrust(state: State<AppState>, device_id: Uuid, channel: String) -> CmdResult<()> {
    with_core(&state, |c| match channel.as_str() {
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

#[tauri::command]
pub async fn sessions_fetch(state: State<'_, AppState>, snaps: State<'_, Snapshots>, device_id: Uuid, filter: SessionFilter) -> CmdResult<SessionsOutcome> {
    let (dev, _) = device_copy(&state, device_id)?;
    let rest = match rest_for(&dev) {
        Some(Ok(r)) => r,
        Some(Err(e)) => return Ok(SessionsOutcome::Failed { message: e.to_string() }),
        None => return Ok(SessionsOutcome::Failed { message: "the session view needs a REST API token for this FortiGate".into() }),
    };
    match sessions::fetch(&rest, &filter).await {
        Ok((list, total)) => {
            let snap = snaps.0.lock().unwrap().get(&device_id.to_string()).map(|s| s.snapshot.clone());
            Ok(SessionsOutcome::Ok { report: sessions::analyse(list, total, snap.as_ref()) })
        }
        Err(e) => Ok(match outcome_from(e, "https") {
            CollectOutcome::TrustRequired { channel, fingerprint } => SessionsOutcome::TrustRequired { channel, fingerprint },
            CollectOutcome::IdentityChanged { channel, expected, got } => SessionsOutcome::IdentityChanged { channel, expected, got },
            CollectOutcome::Failed { message } => SessionsOutcome::Failed { message },
            CollectOutcome::Ok { .. } => unreachable!(),
        }),
    }
}

/// Run a read-only CLI command over SSH (troubleshooting).
#[tauri::command]
pub async fn cli_read(state: State<'_, AppState>, device_id: Uuid, command: String) -> CmdResult<CollectOutcomeText> {
    if let CliClass::Write(why) = classify_cli(&command) {
        return Ok(CollectOutcomeText::NeedsConfirmation { why });
    }
    let (dev, _) = device_copy(&state, device_id)?;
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
    let r = s.read(&command).await;
    s.close().await;
    Ok(match r {
        Ok(output) => CollectOutcomeText::Ok { output },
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

/// Send a write that the guard has released. Called only from `write_confirm`.
pub async fn execute_write(dev: &Device, action: &WriteAction) -> Result<String, String> {
    match action {
        WriteAction::Api { method, path, body } => {
            let rest = rest_for(dev).ok_or("no API token stored for this FortiGate")?.map_err(|e| e.to_string())?;
            let v = rest.send_write(method, path, body.as_ref()).await.map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&v).unwrap_or_default())
        }
        WriteAction::Cli { lines, hold_secs } => {
            let s = ssh_for(dev).await.ok_or("no SSH credentials stored for this FortiGate")?.map_err(|e| e.to_string())?;
            let out = s.run_script(lines, *hold_secs).await.map_err(|e| e.to_string());
            s.close().await;
            out
        }
    }
}

/// Write mode confirmation: release from the guard, send, log the result.
pub async fn confirm_and_send(state: &State<'_, AppState>, id: Uuid, digest: String) -> CmdResult<crate::SendOutcome> {
    // 1. Release (under the lock), copy device, log Confirmed.
    let (staged, dev) = with_core(state, |c| {
        let s = match c.guard.confirm(id, &digest) {
            Ok(s) => s,
            Err(e) => {
                c.audit.append(NewEntry {
                    event: Some(AuditEvent::Rejected),
                    staged_id: Some(id),
                    digest: Some(digest.clone()),
                    detail: e.to_string(),
                    ..Default::default()
                })?;
                return Err(e);
            }
        };
        c.audit.append(NewEntry {
            event: Some(AuditEvent::Confirmed),
            device_id: Some(s.target.device_id),
            device_label: Some(s.target.label.clone()),
            staged_id: Some(s.id),
            rendered: Some(s.rendered.clone()),
            digest: Some(s.digest.clone()),
            detail: "confirmed by user in pop-up".into(),
        })?;
        let d = c.vault.device(s.target.device_id)?.clone();
        Ok((s, d))
    })?;

    // 2. Send without holding the lock.
    let result = execute_write(&dev, &staged.action).await;

    // 3. Log the outcome.
    let (event, detail, sent, output) = match &result {
        Ok(out) => (AuditEvent::Sent, format!("sent; response: {}", out.chars().take(2000).collect::<String>()), true, out.clone()),
        Err(e) => (AuditEvent::Failed, format!("send failed: {e}"), false, e.clone()),
    };
    with_core(state, |c| {
        c.audit.append(NewEntry {
            event: Some(event),
            device_id: Some(staged.target.device_id),
            device_label: Some(staged.target.label.clone()),
            staged_id: Some(staged.id),
            rendered: None,
            digest: Some(staged.digest.clone()),
            detail,
        })
    })?;
    let errors = if sent && matches!(staged.action, WriteAction::Cli { .. }) { forty_net::ssh::detect_errors(&output) } else { vec![] };
    let message = match (sent, errors.is_empty()) {
        (true, true) => "Sent. FortiOS reported no errors.".to_string(),
        (true, false) => format!("Sent, but FortiOS reported {} error(s). Lines before the error were applied.", errors.len()),
        (false, _) => output.clone(),
    };
    Ok(crate::SendOutcome { sent, message, output, errors })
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

#[tauri::command]
pub async fn clients_fetch(state: State<'_, AppState>, device_id: Uuid) -> CmdResult<Fetched<forty_net::clients::ClientsReport>> {
    let (dev, _) = device_copy(&state, device_id)?;
    let rest = match need_rest(&dev, "The clients view") {
        Ok(r) => r,
        Err(f) => return Ok(f),
    };
    let rep = forty_net::clients::fetch(&rest).await;
    // If every source failed on identity, surface the trust prompt.
    if rep.clients.is_empty() && !rep.errors.is_empty() {
        if let Err(e) = rest.get("/api/v2/monitor/system/status").await {
            return Ok(fetched_err(e, "https"));
        }
    }
    Ok(Fetched::Ok { data: rep })
}

#[tauri::command]
pub async fn logs_fetch(state: State<'_, AppState>, device_id: Uuid, query: forty_net::logs::LogQuery) -> CmdResult<Fetched<forty_net::logs::LogPage>> {
    let (dev, _) = device_copy(&state, device_id)?;
    let rest = match need_rest(&dev, "The log viewer") {
        Ok(r) => r,
        Err(f) => return Ok(f),
    };
    Ok(match forty_net::logs::fetch(&rest, &query).await {
        Ok(p) => Fetched::Ok { data: p },
        Err(e) => fetched_err(e, "https"),
    })
}

#[tauri::command]
pub async fn lldp_check(state: State<'_, AppState>, snaps: State<'_, Snapshots>, device_id: Uuid) -> CmdResult<Fetched<forty_net::lldp::LldpReport>> {
    let (dev, _) = device_copy(&state, device_id)?;
    let snap = match snaps.0.lock().unwrap().get(&device_id.to_string()).map(|s| s.snapshot.clone()) {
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

pub const API_USER: &str = "fortycollect";

/// The exact CLI that creates (or updates) the read-only API user and
/// generates its key. In multi-VDOM mode API users are global objects.
pub fn api_setup_lines(vdom_mode: bool, vdoms: &[String]) -> Vec<String> {
    let vd: Vec<String> = if vdoms.is_empty() { vec!["root".into()] } else { vdoms.to_vec() };
    let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    let mut body = vec![
        "config system api-user".to_string(),
        format!("    edit {}", q(API_USER)),
        "        set comments \"Read-only REST API user for FortyCollect\"".to_string(),
        "        set accprofile \"super_admin_readonly\"".to_string(),
    ];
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

/// Stage the API-user setup for a device that is reachable over SSH.
#[tauri::command]
pub fn api_setup_stage(state: State<AppState>, snaps: State<Snapshots>, device_id: Uuid) -> CmdResult<forty_core::guard::StagedWrite> {
    let snap = snaps.0.lock().unwrap().get(&device_id.to_string()).map(|s| s.snapshot.clone());
    with_core(&state, |c| {
        let d = c.vault.device(device_id)?;
        if d.credentials.ssh_username.is_none() || (d.credentials.ssh_password.is_none() && d.credentials.ssh_private_key.is_none()) {
            return Err(forty_core::Error::Invalid("SSH credentials are needed to create the API user".into()));
        }
        let (vdom_mode, vdoms) = match &snap {
            Some(s) if s.system.vdom_mode => (true, s.system.vdoms.clone()),
            _ => (false, vec![d.vdom.clone().unwrap_or_else(|| "root".into())]),
        };
        let target = forty_core::guard::Target {
            device_id,
            label: c.vault.device_label(device_id)?,
            host: d.host.clone(),
            api_port: d.api_port,
            ssh_port: d.ssh_port,
            ssh_username: d.credentials.ssh_username.clone(),
        };
        let action = WriteAction::Cli { lines: api_setup_lines(vdom_mode, &vdoms), hold_secs: 0 };
        let s = c.guard.stage_api_setup(target, action, "Create read-only REST API user for FortyCollect")?;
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
#[tauri::command]
pub async fn api_setup_confirm(state: State<'_, AppState>, id: Uuid, digest: String) -> CmdResult<ApiSetupOutcome> {
    let (staged, dev) = with_core(&state, |c| {
        let s = c.guard.confirm_purpose(id, &digest, forty_core::guard::Purpose::ApiUserSetup)?;
        c.audit.append(NewEntry {
            event: Some(AuditEvent::Confirmed),
            device_id: Some(s.target.device_id),
            device_label: Some(s.target.label.clone()),
            staged_id: Some(s.id),
            rendered: Some(s.rendered.clone()),
            digest: Some(s.digest.clone()),
            detail: "API user setup confirmed by user in pop-up".into(),
        })?;
        let d = c.vault.device(s.target.device_id)?.clone();
        Ok((s, d))
    })?;
    let raw = match (&staged.action, ssh_for(&dev).await) {
        (WriteAction::Cli { lines, .. }, Some(Ok(s))) => {
            let pw = dev.credentials.ssh_password.as_ref().map(|p| p.expose().to_string()).map(Zeroizing::new);
            let r = s.run_interactive(lines, pw.as_deref().map(|p| p.as_str())).await.map_err(|e| e.to_string());
            s.close().await;
            r
        }
        (_, Some(Err(e))) => Err(e.to_string()),
        _ => Err("no SSH credentials stored for this FortiGate".into()),
    };
    let (ok, message, output) = match raw {
        Err(e) => (false, e.clone(), e),
        Ok(out) => match forty_net::ssh::parse_api_key(&out) {
            Some(key) => {
                let redacted = out.replace(&key, "<API key stored in the vault>");
                let key = forty_core::vault::Secret::new(key);
                with_core(&state, |c| c.vault.set_api_token(dev.id, key))?;
                (true, format!("API user \"{API_USER}\" created and its key stored encrypted. Connecting over HTTPS now."), redacted)
            }
            None => {
                let errs = forty_net::ssh::detect_errors(&out);
                (false, if errs.is_empty() { "FortiOS did not print a new API key.".into() } else { errs.join("; ") }, out)
            }
        },
    };
    with_core(&state, |c| {
        c.audit.append(NewEntry {
            event: Some(if ok { AuditEvent::Sent } else { AuditEvent::Failed }),
            device_id: Some(dev.id),
            device_label: Some(staged.target.label.clone()),
            staged_id: Some(staged.id),
            rendered: None,
            digest: Some(staged.digest.clone()),
            detail: format!("API user setup: {message}; output: {}", output.chars().take(2000).collect::<String>()),
        })
    })?;
    Ok(ApiSetupOutcome { ok, message, output })
}
