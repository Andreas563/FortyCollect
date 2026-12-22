//! The read-only guard.
//!
//! FortyCollect is read-only by default. Anything that could change a
//! FortiGate goes through this module, which is the single choke point the
//! connectors use:
//!
//! 1. Reads are classified: REST `GET` and an allow-list of CLI commands
//!    (`get`, `show`, a few safe `diagnose`/`execute` commands) are reads.
//!    Everything else is a write.
//! 2. A write is first *staged*. Staging renders the exact HTTP request or CLI
//!    text that will be sent and its SHA-256 digest. The UI shows that text in
//!    a confirmation pop-up.
//! 3. The write is only released when write mode is armed (time-limited), the
//!    staged item has not expired, and the UI echoes back the digest of the
//!    text the user saw. The connector then sends the stored action itself, so
//!    nothing the UI does afterwards can change what is sent.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::crypto::sha256_hex;
use crate::error::{Error, Result};

/// How long a staged write stays valid.
pub const STAGE_TTL: Duration = Duration::minutes(5);
/// Longest time write mode can stay armed.
pub const MAX_ARM: Duration = Duration::hours(8);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl HttpMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WriteAction {
    Api {
        method: HttpMethod,
        /// Path starting with /api/v2/, including any query string.
        path: String,
        body: Option<serde_json::Value>,
    },
    Cli {
        /// One CLI line per entry, sent in order.
        lines: Vec<String>,
        /// Keep the SSH session open this many seconds after the last line
        /// (max 300) so debug output such as a flow trace can be captured.
        /// Closing the session also stops console debug output.
        #[serde(default)]
        hold_secs: u32,
    },
}

/// Where a staged write is going. Filled in from the vault, never from the UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub device_id: Uuid,
    pub label: String,
    pub host: String,
    pub api_port: u16,
    pub ssh_port: u16,
    pub ssh_username: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StagedWrite {
    pub id: Uuid,
    pub target: Target,
    pub action: WriteAction,
    /// Exactly what will be sent, as shown in the pop-up.
    pub rendered: String,
    /// SHA-256 of `rendered`; the UI must echo it back to confirm.
    pub digest: String,
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// What the write is for. Only the backend sets a purpose other than
    /// `Write`; the UI's staging command always stages plain writes.
    #[serde(default)]
    pub purpose: Purpose,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// A change the user prepared. Needs write mode.
    #[default]
    Write,
    /// Creating the read-only REST API user FortyCollect itself connects
    /// with. Offered right after an SSH connect, so it does not need write
    /// mode, but it is still staged, shown in full and confirmed by digest.
    ApiUserSetup,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Mode {
    ReadOnly,
    WriteArmed {
        #[serde(with = "time::serde::rfc3339")]
        until: OffsetDateTime,
    },
}

#[derive(Default)]
pub struct Guard {
    armed_until: Option<OffsetDateTime>,
    pending: HashMap<Uuid, StagedWrite>,
}

impl Guard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mode(&self) -> Mode {
        self.mode_at(OffsetDateTime::now_utc())
    }

    pub fn mode_at(&self, now: OffsetDateTime) -> Mode {
        match self.armed_until {
            Some(t) if t > now => Mode::WriteArmed { until: t },
            _ => Mode::ReadOnly,
        }
    }

    pub fn arm(&mut self, minutes: i64) -> Result<Mode> {
        self.arm_at(minutes, OffsetDateTime::now_utc())
    }

    pub fn arm_at(&mut self, minutes: i64, now: OffsetDateTime) -> Result<Mode> {
        let d = Duration::minutes(minutes);
        if d <= Duration::ZERO || d > MAX_ARM {
            return Err(Error::Invalid(format!(
                "write mode can be enabled for 1 to {} minutes",
                MAX_ARM.whole_minutes()
            )));
        }
        self.armed_until = Some(now + d);
        Ok(self.mode_at(now))
    }

    /// Back to read-only. Also drops every staged write.
    pub fn disarm(&mut self) -> Vec<StagedWrite> {
        self.armed_until = None;
        self.pending.drain().map(|(_, v)| v).collect()
    }

    pub fn pending(&self) -> Vec<StagedWrite> {
        let mut v: Vec<_> = self.pending.values().cloned().collect();
        v.sort_by_key(|s| s.created_at);
        v
    }

    pub fn stage(&mut self, target: Target, action: WriteAction, reason: &str) -> Result<StagedWrite> {
        self.stage_at(target, action, reason, OffsetDateTime::now_utc())
    }

    /// Stage the API-user setup script (see [`Purpose::ApiUserSetup`]).
    pub fn stage_api_setup(&mut self, target: Target, action: WriteAction, reason: &str) -> Result<StagedWrite> {
        let mut s = self.stage_at(target, action, reason, OffsetDateTime::now_utc())?;
        s.purpose = Purpose::ApiUserSetup;
        self.pending.insert(s.id, s.clone());
        Ok(s)
    }

    pub fn stage_at(
        &mut self,
        target: Target,
        action: WriteAction,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<StagedWrite> {
        validate_action(&action)?;
        self.pending.retain(|_, s| s.expires_at > now);
        let rendered = render(&target, &action);
        let staged = StagedWrite {
            id: Uuid::new_v4(),
            digest: sha256_hex(rendered.as_bytes()),
            rendered,
            target,
            action,
            reason: reason.to_string(),
            created_at: now,
            expires_at: now + STAGE_TTL,
            purpose: Purpose::Write,
        };
        self.pending.insert(staged.id, staged.clone());
        Ok(staged)
    }

    /// Release a staged write for sending. Removes it, so it can only be sent once.
    pub fn confirm(&mut self, id: Uuid, digest: &str) -> Result<StagedWrite> {
        self.confirm_at(id, digest, OffsetDateTime::now_utc())
    }

    pub fn confirm_at(&mut self, id: Uuid, digest: &str, now: OffsetDateTime) -> Result<StagedWrite> {
        self.confirm_purpose_at(id, digest, Purpose::Write, now)
    }

    /// Confirm a staged write of a given purpose. Plain writes need write mode.
    pub fn confirm_purpose(&mut self, id: Uuid, digest: &str, purpose: Purpose) -> Result<StagedWrite> {
        self.confirm_purpose_at(id, digest, purpose, OffsetDateTime::now_utc())
    }

    pub fn confirm_purpose_at(&mut self, id: Uuid, digest: &str, purpose: Purpose, now: OffsetDateTime) -> Result<StagedWrite> {
        if purpose == Purpose::Write && self.mode_at(now) == Mode::ReadOnly {
            return Err(Error::ReadOnly(
                "write mode is off. Enable write mode first, then confirm again".into(),
            ));
        }
        let staged = self
            .pending
            .get(&id)
            .ok_or_else(|| Error::NotFound("staged command (it may have expired)".into()))?;
        if staged.purpose != purpose {
            return Err(Error::ReadOnly("this staged command can't be confirmed here".into()));
        }
        if staged.expires_at <= now {
            self.pending.remove(&id);
            return Err(Error::ReadOnly("the staged command expired; stage it again".into()));
        }
        if !constant_time_eq(staged.digest.as_bytes(), digest.as_bytes()) {
            return Err(Error::ReadOnly(
                "the confirmed text does not match what was staged".into(),
            ));
        }
        Ok(self.pending.remove(&id).expect("checked above"))
    }

    pub fn cancel(&mut self, id: Uuid) -> Option<StagedWrite> {
        self.pending.remove(&id)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn validate_action(a: &WriteAction) -> Result<()> {
    match a {
        WriteAction::Api { method, path, .. } => {
            if *method == HttpMethod::Get {
                return Err(Error::Invalid("GET is a read and does not need staging".into()));
            }
            if !path.starts_with("/api/v2/") || path.contains("..") || path.chars().any(|c| c.is_control() || c == ' ') {
                return Err(Error::Invalid("API path must start with /api/v2/".into()));
            }
        }
        WriteAction::Cli { lines, hold_secs } => {
            if *hold_secs > 300 {
                return Err(Error::Invalid("hold time can be at most 300 seconds".into()));
            }
            if lines.is_empty() || lines.iter().all(|l| l.trim().is_empty()) {
                return Err(Error::Invalid("no CLI commands given".into()));
            }
            if lines.iter().any(|l| l.chars().any(|c| c.is_control() && c != '\t')) {
                return Err(Error::Invalid("CLI lines must not contain control characters".into()));
            }
            if let Some(l) = lines.iter().find(|l| l.contains('?')) {
                return Err(Error::Invalid(format!("{QUESTION_MARK}: {}", l.trim())));
            }
        }
    }
    Ok(())
}

/// FortiOS 7.4 and later ask for the administrator's password when an admin,
/// API user or admin profile is saved.
pub fn touches_admins(lines: &[String]) -> bool {
    lines.iter().any(|l| {
        let l = l.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        ["config system admin", "config system api-user", "config system accprofile", "execute api-user"].iter().any(|p| l.starts_with(p))
    })
}

/// Render the exact request. Secrets are never included: the token is shown as
/// a placeholder because it is added by the connector from the vault.
pub fn render(t: &Target, a: &WriteAction) -> String {
    match a {
        WriteAction::Api { method, path, body } => {
            let mut s = format!(
                "{} https://{}:{}{}\nAuthorization: Bearer <API token from vault>\n",
                method.as_str(),
                t.host,
                t.api_port,
                path
            );
            if let Some(b) = body {
                s.push_str("Content-Type: application/json\n\n");
                s.push_str(&serde_json::to_string_pretty(b).unwrap_or_default());
                s.push('\n');
            }
            s
        }
        WriteAction::Cli { lines, hold_secs } => {
            let mut s = format!(
                "# SSH {}@{}:{}\n",
                t.ssh_username.as_deref().unwrap_or("<user>"),
                t.host,
                t.ssh_port
            );
            for l in lines {
                s.push_str(l);
                s.push('\n');
            }
            if touches_admins(lines) {
                s.push_str("# (if FortiOS asks for the current administrator password, the stored SSH password is entered)\n");
            }
            if *hold_secs > 0 {
                s.push_str(&format!("# (session kept open {hold_secs} s to capture output, then closed)\n"));
            }
            s
        }
    }
}

// ----- Read classification --------------------------------------------------

/// `diagnose` / `execute` commands that only read state.
const SAFE_PREFIXES: &[&str] = &[
    "diagnose sys session list",
    "diagnose sys session stat",
    "diagnose sys session full-stat",
    "diagnose sys top",
    "diagnose sys top-summary",
    "diagnose sys ha status",
    "diagnose firewall auth list",
    "get wireless-controller wtp-status",
    "diagnose sys ha checksum show",
    "diagnose sys ha checksum cluster",
    "diagnose sys sdwan health-check",
    "diagnose sys sdwan member",
    "diagnose sys sdwan service",
    "diagnose sys sdwan intf-sla-log",
    "diagnose sys link-monitor status",
    "diagnose sys mpstat",
    "diagnose hardware deviceinfo",
    "diagnose hardware sysinfo",
    "diagnose netlink interface list",
    "diagnose netlink brctl list",
    "diagnose netlink brctl name host",
    "diagnose ip arp list",
    "diagnose ip address list",
    "diagnose ip route list",
    "diagnose firewall iprope lookup",
    "diagnose firewall proute list",
    "diagnose vpn tunnel list",
    "diagnose vpn ike gateway list",
    "diagnose vpn ike status",
    "diagnose switch-controller switch-info",
    "diagnose switch-controller mac-cache show",
    "diagnose wireless-controller wlac -c",
    "diagnose wireless-controller wlac -d",
    "diagnose user device list",
    "diagnose autoupdate versions",
    "diagnose debug crashlog read",
    "diagnose debug report",
    "execute ping ",
    "execute ping6 ",
    "execute traceroute ",
    "execute traceroute6 ",
    "execute switch-controller get-conn-status",
    "execute switch-controller get-physical-conn",
    "execute log display",
    "execute dhcp lease-list",
    "diagnose switch-controller switch-info lldp",
    "diagnose switch-controller switch-info mac-table",
    "diagnose switch-controller switch-info port-stats",
    "diagnose switch-controller switch-info poe",
    "diagnose switch-controller switch-info 802.1x",
    "diagnose wireless-controller wlac -d sta",
    "diagnose hardware sysinfo memory",
    "diagnose ips anomaly list",
];

/// Words that never belong in a read, wherever they appear in the line.
const DANGEROUS_WORDS: &[&str] = &[
    "clear", "kill", "delete", "del", "reset", "reboot", "shutdown", "restore", "factoryreset", "format", "recalculate", "set", "add", "enable", "disable", "flush",
    "start", "stop", "restart", "upgrade", "update", "erase", "purge", "generate-key",
];

/// `?` opens the FortiOS help the moment it is typed, also in the middle of a
/// line, so what FortiOS would run is not what the user saw.
const QUESTION_MARK: &str = "a `?` opens the FortiOS help instead of being sent as text, so the line would not run as shown. Leave it out";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "class", content = "why", rename_all = "snake_case")]
pub enum CliClass {
    Read,
    Write(String),
}

/// Decide whether one CLI line only reads state. Anything not positively
/// known to be a read is a write.
pub fn classify_cli(line: &str) -> CliClass {
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return CliClass::Write("contains control characters".into());
    }
    if line.contains('?') {
        return CliClass::Write(QUESTION_MARK.into());
    }
    let norm = line.split_whitespace().collect::<Vec<_>>().join(" ");
    if norm.is_empty() {
        return CliClass::Write("empty command".into());
    }
    // Allow an output filter `| grep ...` only.
    let (cmd, filter) = match norm.split_once('|') {
        Some((c, f)) => (c.trim().to_string(), Some(f.trim().to_string())),
        None => (norm.clone(), None),
    };
    if let Some(f) = &filter {
        if !f.starts_with("grep ") || f.contains('|') {
            return CliClass::Write("only `| grep` output filters are allowed".into());
        }
    }
    let lower = cmd.to_ascii_lowercase();
    if lower.contains(';') {
        return CliClass::Write("contains ';'".into());
    }
    // `sudo <global|vdom> <command>` runs a command in another context; it is
    // a read exactly when the wrapped command is.
    if let Some(rest) = lower.strip_prefix("sudo ") {
        let mut it = rest.splitn(2, ' ');
        let ctx = it.next().unwrap_or("");
        let inner = it.next().unwrap_or("");
        if ctx.is_empty() || !ctx.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
            return CliClass::Write("`sudo` needs a VDOM name or `global`".into());
        }
        let inner_full = match &filter {
            Some(f) => format!("{inner} | {f}"),
            None => inner.to_string(),
        };
        return classify_cli(&inner_full);
    }
    let first = lower.split(' ').next().unwrap_or("");
    match first {
        "get" | "show" => CliClass::Read,
        "diagnose" | "diag" | "execute" | "exec" => {
            let expanded = lower
                .replacen("diag ", "diagnose ", 1)
                .replacen("exec ", "execute ", 1);
            if SAFE_PREFIXES.iter().any(|p| expanded == p.trim_end() || expanded.starts_with(p)) {
                // `session list` is a read, but `session clear` must never slip
                // through on a prefix, so double-check dangerous verbs.
                if expanded.split(' ').any(|w| DANGEROUS_WORDS.contains(&w)) {
                    return CliClass::Write(format!("`{first}` command with a destructive verb"));
                }
                CliClass::Read
            } else {
                CliClass::Write(format!("`{first}` command not on the read-only allow-list"))
            }
        }
        _ => CliClass::Write(format!("`{first}` can change configuration or state")),
    }
}

/// REST reads: only `GET` under `/api/v2/`.
pub fn api_is_read(method: &HttpMethod, path: &str) -> bool {
    *method == HttpMethod::Get && path.starts_with("/api/v2/") && !path.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target {
            device_id: Uuid::new_v4(),
            label: "Acme / HQ / fw01".into(),
            host: "10.0.0.1".into(),
            api_port: 443,
            ssh_port: 22,
            ssh_username: Some("admin".into()),
        }
    }

    fn cli() -> WriteAction {
        WriteAction::Cli { lines: vec!["config system global".into(), "set admintimeout 10".into(), "end".into()], hold_secs: 0 }
    }

    #[test]
    fn classify() {
        for r in [
            "get system status",
            "show firewall policy",
            "show full-configuration | grep -f admin",
            "diag sys session list",
            "diagnose sys top 2 20",
            "execute ping 8.8.8.8",
            "diagnose wireless-controller wlac -c wtp",
            "diagnose sys ha checksum cluster",
            "diagnose netlink brctl name host root.b",
        ] {
            assert_eq!(classify_cli(r), CliClass::Read, "{r}");
        }
        for w in [
            "config system global",
            "set hostname x",
            "execute reboot",
            "diagnose sys session clear",
            "diagnose sys session list clear",
            "diagnose sys kill 9 123",
            "diagnose debug enable",
            "execute factoryreset",
            "get system status | tee",
            "get system status\nexecute reboot",
            "show x; execute reboot",
            "",
            "diagnose sys ha checksum recalculate",
            "diagnose netlink brctl add x",
            "diagnose netlink brctl",
            "execute ping 8.8.8.8 ?",
            "get system ?",
        ] {
            assert!(matches!(classify_cli(w), CliClass::Write(_)), "{w}");
        }
    }

    #[test]
    fn read_only_by_default() {
        let mut g = Guard::new();
        assert_eq!(g.mode(), Mode::ReadOnly);
        let s = g.stage(target(), cli(), "test").unwrap();
        assert!(matches!(g.confirm(s.id, &s.digest), Err(Error::ReadOnly(_))));
        // Still pending after a refused confirm.
        assert_eq!(g.pending().len(), 1);
    }

    #[test]
    fn confirm_requires_matching_digest_and_is_single_use() {
        let mut g = Guard::new();
        g.arm(5).unwrap();
        let s = g.stage(target(), cli(), "test").unwrap();
        assert!(s.rendered.contains("set admintimeout 10"));
        assert!(g.confirm(s.id, "deadbeef").is_err());
        let ok = g.confirm(s.id, &s.digest).unwrap();
        assert_eq!(ok.action, cli());
        assert!(g.confirm(s.id, &s.digest).is_err());
    }

    #[test]
    fn api_setup_needs_no_write_mode_but_cannot_pass_as_write() {
        let mut g = Guard::new();
        let s = g.stage_api_setup(target(), cli(), "api user").unwrap();
        // The normal write path refuses it, even when armed.
        g.arm(5).unwrap();
        assert!(g.confirm(s.id, &s.digest).is_err());
        g.disarm();
        let s = g.stage_api_setup(target(), cli(), "api user").unwrap();
        assert!(g.confirm_purpose(s.id, "bad", Purpose::ApiUserSetup).is_err());
        assert!(g.confirm_purpose(s.id, &s.digest, Purpose::ApiUserSetup).is_ok());
        // And a plain write can't be confirmed through the setup path.
        let w = g.stage(target(), cli(), "").unwrap();
        assert!(g.confirm_purpose(w.id, &w.digest, Purpose::ApiUserSetup).is_err());
    }

    #[test]
    fn sudo_wraps_reads_only() {
        assert_eq!(classify_cli("sudo root diagnose switch-controller switch-info lldp neighbors-summary S1"), CliClass::Read);
        assert_eq!(classify_cli("sudo global get system status"), CliClass::Read);
        assert!(matches!(classify_cli("sudo root execute reboot"), CliClass::Write(_)));
        assert!(matches!(classify_cli("sudo root config system global"), CliClass::Write(_)));
        assert!(matches!(classify_cli("sudo"), CliClass::Write(_)));
    }

    #[test]
    fn question_marks_are_refused_and_the_password_answer_is_shown() {
        let mut g = Guard::new();
        let a = |l: &str| WriteAction::Cli { lines: vec![l.into()], hold_secs: 0 };
        assert!(g.stage(target(), a("set comments \"why?\""), "").is_err());
        assert!(g.stage(target(), a("config system  admin"), "").unwrap().rendered.contains("stored SSH password is entered"));
        assert!(!g.stage(target(), a("config firewall policy"), "").unwrap().rendered.contains("SSH password"));
    }

    #[test]
    fn expiry() {
        let mut g = Guard::new();
        let t0 = OffsetDateTime::now_utc();
        g.arm_at(30, t0).unwrap();
        let s = g.stage_at(target(), cli(), "", t0).unwrap();
        assert!(g.confirm_at(s.id, &s.digest, t0 + Duration::minutes(6)).is_err());
        g.arm_at(1, t0).unwrap();
        assert_eq!(g.mode_at(t0 + Duration::minutes(2)), Mode::ReadOnly);
        assert!(g.arm_at(481, t0).is_err());
        assert!(g.arm_at(0, t0).is_err());
    }

    #[test]
    fn disarm_drops_pending() {
        let mut g = Guard::new();
        g.arm(5).unwrap();
        let s = g.stage(target(), cli(), "").unwrap();
        assert_eq!(g.disarm().len(), 1);
        assert!(g.confirm(s.id, &s.digest).is_err());
    }

    #[test]
    fn api_rendering_and_validation() {
        let mut g = Guard::new();
        let a = WriteAction::Api {
            method: HttpMethod::Put,
            path: "/api/v2/cmdb/system/global".into(),
            body: Some(serde_json::json!({"admintimeout": 10})),
        };
        let s = g.stage(target(), a, "").unwrap();
        assert!(s.rendered.starts_with("PUT https://10.0.0.1:443/api/v2/cmdb/system/global\n"));
        assert!(s.rendered.contains("\"admintimeout\": 10"));
        assert!(s.rendered.contains("<API token from vault>"));
        let get = WriteAction::Api { method: HttpMethod::Get, path: "/api/v2/monitor/x".into(), body: None };
        assert!(g.stage(target(), get, "").is_err());
        let bad = WriteAction::Api { method: HttpMethod::Post, path: "/etc/passwd".into(), body: None };
        assert!(g.stage(target(), bad, "").is_err());
        assert!(api_is_read(&HttpMethod::Get, "/api/v2/monitor/system/status"));
        assert!(!api_is_read(&HttpMethod::Post, "/api/v2/monitor/system/reboot"));
    }
}
