//! Encrypted, tamper-evident audit log of every write attempt.
//!
//! One line per entry: base64(AES-256-GCM(json)). Each entry carries the
//! SHA-256 of the previous entry's plaintext, so deleting or editing a line in
//! the middle breaks the chain and [`AuditLog::read_all`] reports it. The
//! vault remembers the newest entry ([`AuditHead`]), so removing entries from
//! the end, or the whole file, is reported too.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{sha256_hex, SymKey};
use crate::error::{Error, Result};
use crate::redact::redact;
use crate::vault::private;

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
    /// The text that was (or would have been) sent, with secrets masked.
    /// `digest` is of the exact text.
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

/// Position and hash of the newest entry.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditHead {
    pub seq: u64,
    pub hash: String,
}

/// Entries with the hash of each.
type Chain = Vec<(AuditEntry, String)>;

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
    /// `known` is the newest entry the vault remembers. The log may be ahead of
    /// it (the app stopped between the two writes) but never behind.
    pub fn open(path: impl Into<PathBuf>, key: SymKey, known: Option<&AuditHead>) -> Result<Self> {
        let mut log = Self { path: path.into(), key, next_seq: 0, last_hash: GENESIS.into() };
        let (entries, _) = log.parse()?;
        if let Some((last, hash)) = entries.last() {
            log.next_seq = last.seq + 1;
            log.last_hash = hash.clone();
        }
        if let Some(k) = known.filter(|k| !entries.iter().any(|(e, h)| e.seq == k.seq && *h == k.hash)) {
            // Entries are missing. Continue after the remembered one, so that
            // the gap stays visible for good.
            log.next_seq = k.seq + 1;
            log.last_hash = k.hash.clone();
        }
        Ok(log)
    }

    /// The newest entry, for the vault to remember.
    pub fn head(&self) -> Option<AuditHead> {
        self.next_seq.checked_sub(1).map(|seq| AuditHead { seq, hash: self.last_hash.clone() })
    }

    pub fn append(&mut self, e: NewEntry) -> Result<AuditEntry> {
        let entry = AuditEntry {
            seq: self.next_seq,
            at: OffsetDateTime::now_utc(),
            event: e.event.ok_or_else(|| Error::Invalid("audit event missing".into()))?,
            device_id: e.device_id,
            device_label: e.device_label,
            staged_id: e.staged_id,
            rendered: e.rendered.map(|r| redact(&r)),
            digest: e.digest,
            detail: redact(&e.detail),
            prev: self.last_hash.clone(),
        };
        let plain = serde_json::to_vec(&entry)?;
        let line = STANDARD.encode(self.key.seal(&plain, AAD)?);
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut f = private(OpenOptions::new().create(true).read(true).append(true)).open(&self.path)?;
        // A line cut short by a crash must not swallow this one.
        let mut last = *b"\n";
        if f.metadata()?.len() > 0 {
            f.seek(SeekFrom::End(-1))?;
            f.read_exact(&mut last)?;
        }
        let start = if last == *b"\n" { "" } else { "\n" };
        f.write_all(format!("{start}{line}\n").as_bytes())?;
        f.sync_data()?;
        self.next_seq += 1;
        self.last_hash = sha256_hex(&plain);
        Ok(entry)
    }

    pub fn read_all(&self) -> Result<AuditReport> {
        let (entries, mut problems) = self.parse()?;
        if entries.last().map_or(GENESIS, |(_, h)| h.as_str()) != self.last_hash {
            problems.push("the newest entries are missing".into());
        }
        Ok(AuditReport { intact: problems.is_empty(), entries: entries.into_iter().map(|(e, _)| e).collect(), problems })
    }

    /// Entries with their hashes, and what is wrong with the chain.
    fn parse(&self) -> Result<(Chain, Vec<String>)> {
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
            entries.push((entry, prev.clone()));
        }
        Ok((entries, problems))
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
            let mut log = AuditLog::open(&p, key.clone(), None).unwrap();
            log.append(ev(AuditEvent::WriteModeEnabled, "a")).unwrap();
            log.append(ev(AuditEvent::Staged, "secret command text")).unwrap();
        }
        // Reopen continues the chain.
        let mut log = AuditLog::open(&p, key.clone(), None).unwrap();
        log.append(ev(AuditEvent::Sent, "c")).unwrap();
        let r = log.read_all().unwrap();
        assert!(r.intact, "{:?}", r.problems);
        assert_eq!(r.entries.len(), 3);
        assert!(!fs::read_to_string(&p).unwrap().contains("secret command"));

        // Remove the middle line.
        let lines: Vec<_> = fs::read_to_string(&p).unwrap().lines().map(String::from).collect();
        fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        let r = AuditLog::open(&p, key, None).unwrap().read_all().unwrap();
        assert!(!r.intact);
    }

    #[test]
    fn a_log_cut_off_at_the_end_is_noticed_and_stays_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.log");
        let key = SymKey::generate();
        let mut log = AuditLog::open(&p, key.clone(), None).unwrap();
        assert!(log.head().is_none());
        for d in ["a", "b", "c"] {
            log.append(ev(AuditEvent::Sent, d)).unwrap();
        }
        let head = log.head().unwrap();
        let full = fs::read_to_string(&p).unwrap();
        let lines: Vec<_> = full.lines().collect();
        for cut in [format!("{}\n{}\n", lines[0], lines[1]), String::new()] {
            fs::write(&p, &cut).unwrap();
            assert!(!log.read_all().unwrap().intact, "while open");
            let mut again = AuditLog::open(&p, key.clone(), Some(&head)).unwrap();
            assert!(!again.read_all().unwrap().intact, "after a restart");
            again.append(ev(AuditEvent::Sent, "later")).unwrap();
            assert!(!AuditLog::open(&p, key.clone(), again.head().as_ref()).unwrap().read_all().unwrap().intact, "after more entries");
        }
        // The log may be one entry ahead of what the vault remembers.
        fs::write(&p, &full).unwrap();
        let older = AuditHead { seq: 1, hash: AuditLog::open(&p, key.clone(), None).unwrap().parse().unwrap().0[1].1.clone() };
        assert!(AuditLog::open(&p, key.clone(), Some(&older)).unwrap().read_all().unwrap().intact);
        // A torn last line costs that line only.
        fs::write(&p, &full[..full.len() - 20]).unwrap();
        let mut torn = AuditLog::open(&p, key, None).unwrap();
        torn.append(ev(AuditEvent::Sent, "after the crash")).unwrap();
        assert_eq!(torn.read_all().unwrap().entries.last().unwrap().detail, "after the crash");
    }

    #[test]
    fn secrets_are_masked() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(dir.path().join("a"), SymKey::generate(), None).unwrap();
        let e = log.append(NewEntry { rendered: Some("set psksecret hunter2\n".into()), ..ev(AuditEvent::Staged, "FGT # set password hunter2") }).unwrap();
        assert!(!serde_json::to_string(&e).unwrap().contains("hunter2"));
    }
}
