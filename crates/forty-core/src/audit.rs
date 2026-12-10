//! Encrypted, tamper-evident audit log of every write attempt.
//!
//! One line per entry: base64(AES-256-GCM(json)). Each entry carries the
//! SHA-256 of the previous entry's plaintext, so deleting or editing a line in
//! the middle breaks the chain and [`AuditLog::read_all`] reports it.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{sha256_hex, SymKey};
use crate::error::{Error, Result};

const AAD: &[u8] = b"FortyCollect-Audit/1";
const GENESIS: &str = "genesis";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEvent {
    WriteModeEnabled,
    WriteModeDisabled,
    Staged,
    Confirmed,
    Cancelled,
    Rejected,
    Sent,
    Failed,
    /// A device's TLS certificate or SSH host key was pinned automatically.
    IdentityPinned,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub event: AuditEvent,
    pub device_id: Option<Uuid>,
    pub device_label: Option<String>,
    pub staged_id: Option<Uuid>,
    /// The exact text that was (or would have been) sent.
    pub rendered: Option<String>,
    pub digest: Option<String>,
    pub detail: String,
    pub prev: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditReport {
    pub entries: Vec<AuditEntry>,
    /// False if any line was altered, removed or could not be decrypted.
    pub intact: bool,
    pub problems: Vec<String>,
}

pub struct AuditLog {
    path: PathBuf,
    key: SymKey,
    next_seq: u64,
    last_hash: String,
}

#[derive(Default)]
pub struct NewEntry {
    pub event: Option<AuditEvent>,
    pub device_id: Option<Uuid>,
    pub device_label: Option<String>,
    pub staged_id: Option<Uuid>,
    pub rendered: Option<String>,
    pub digest: Option<String>,
    pub detail: String,
}

impl AuditLog {
    pub fn open(path: impl Into<PathBuf>, key: SymKey) -> Result<Self> {
        let mut log = Self { path: path.into(), key, next_seq: 0, last_hash: GENESIS.into() };
        let report = log.read_all()?;
        if let Some(last) = report.entries.last() {
            log.next_seq = last.seq + 1;
            log.last_hash = sha256_hex(&serde_json::to_vec(last)?);
        }
        Ok(log)
    }

    pub fn append(&mut self, e: NewEntry) -> Result<AuditEntry> {
        let entry = AuditEntry {
            seq: self.next_seq,
            at: OffsetDateTime::now_utc(),
            event: e.event.ok_or_else(|| Error::Invalid("audit event missing".into()))?,
            device_id: e.device_id,
            device_label: e.device_label,
            staged_id: e.staged_id,
            rendered: e.rendered,
            digest: e.digest,
            detail: e.detail,
            prev: self.last_hash.clone(),
        };
        let plain = serde_json::to_vec(&entry)?;
        let line = STANDARD.encode(self.key.seal(&plain, AAD)?);
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(f, "{line}")?;
        f.sync_data()?;
        self.next_seq += 1;
        self.last_hash = sha256_hex(&plain);
        Ok(entry)
    }

    pub fn read_all(&self) -> Result<AuditReport> {
        let mut entries = Vec::new();
        let mut problems = Vec::new();
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        let mut prev = GENESIS.to_string();
        let mut expect_seq = 0u64;
        for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
            let decoded = STANDARD
                .decode(line.trim())
                .map_err(|_| ())
                .and_then(|b| self.key.open(&b, AAD).map_err(|_| ()));
            let plain = match decoded {
                Ok(p) => p,
                Err(()) => {
                    problems.push(format!("line {} cannot be decrypted (modified?)", i + 1));
                    continue;
                }
            };
            let entry: AuditEntry = match serde_json::from_slice(&plain) {
                Ok(e) => e,
                Err(_) => {
                    problems.push(format!("line {} is malformed", i + 1));
                    continue;
                }
            };
            if entry.prev != prev || entry.seq != expect_seq {
                problems.push(format!("chain broken before entry {} (entries removed or reordered)", entry.seq));
            }
            prev = sha256_hex(&plain);
            expect_seq = entry.seq + 1;
            entries.push(entry);
        }
        Ok(AuditReport { intact: problems.is_empty(), entries, problems })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(event: AuditEvent, detail: &str) -> NewEntry {
        NewEntry { event: Some(event), detail: detail.into(), ..Default::default() }
    }

    #[test]
    fn chain_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.log");
        let key = SymKey::generate();
        {
            let mut log = AuditLog::open(&p, key.clone()).unwrap();
            log.append(ev(AuditEvent::WriteModeEnabled, "a")).unwrap();
            log.append(ev(AuditEvent::Staged, "secret command text")).unwrap();
        }
        // Reopen continues the chain.
        let mut log = AuditLog::open(&p, key.clone()).unwrap();
        log.append(ev(AuditEvent::Sent, "c")).unwrap();
        let r = log.read_all().unwrap();
        assert!(r.intact, "{:?}", r.problems);
        assert_eq!(r.entries.len(), 3);
        assert!(!fs::read_to_string(&p).unwrap().contains("secret command"));

        // Remove the middle line.
        let lines: Vec<_> = fs::read_to_string(&p).unwrap().lines().map(String::from).collect();
        fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        let r = AuditLog::open(&p, key).unwrap().read_all().unwrap();
        assert!(!r.intact);
    }
}
