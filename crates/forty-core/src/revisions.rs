//! Encrypted configuration revisions per FortiGate.
//!
//! Each revision is the full configuration text, sealed with the same hybrid
//! X25519 + ML-KEM-768 / AES-256-GCM envelope as the vault. A new revision
//! is only written when the configuration actually changed.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{sha256_hex, RootSecret};
use crate::error::{Error, Result};
use crate::vault::{atomic_write, open_sealed, seal_to};

const MAX_REVISIONS: usize = 200;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevisionMeta {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// SHA-256 of the normalised configuration without encrypted values.
    pub sha256: String,
    pub size: usize,
    pub version: Option<String>,
    /// "rest", "ssh" or "after-push".
    pub source: String,
    pub note: String,
    /// Short summary of what changed against the previous revision.
    pub summary: Vec<String>,
}

pub struct RevisionStore {
    dir: PathBuf,
    root: RootSecret,
}

/// Drop volatile header lines and trailing spaces so that two downloads of
/// the same configuration hash the same.
pub fn normalise(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for l in text.lines() {
        if l.starts_with('#') {
            continue;
        }
        out.push_str(l.trim_end());
        out.push('\n');
    }
    out
}

/// The text that decides whether a configuration changed. FortiOS encrypts
/// stored secrets with a new salt for every export, so `ENC` values and
/// encrypted private keys differ each time and are left out.
fn comparable(norm: &str) -> String {
    let mut out = String::with_capacity(norm.len());
    let mut key = false;
    for l in norm.lines() {
        if key {
            key = !l.contains("-----END");
            continue;
        }
        if l.contains("-----BEGIN") && l.contains("PRIVATE KEY") {
            key = !l.contains("-----END");
            continue;
        }
        out.push_str(l.split(" ENC ").next().unwrap_or(l));
        out.push('\n');
    }
    out
}

impl RevisionStore {
    pub fn new(dir: impl Into<PathBuf>, root: RootSecret) -> Self {
        Self { dir: dir.into(), root }
    }

    fn device_dir(&self, device: Uuid) -> PathBuf {
        self.dir.join(device.to_string())
    }

    pub fn list(&self, device: Uuid) -> Result<Vec<RevisionMeta>> {
        let p = self.device_dir(device).join("index.fcr");
        if !p.exists() {
            return Ok(vec![]);
        }
        let plain = open_sealed(&fs::read(p)?, &self.root)?;
        Ok(serde_json::from_slice(&plain)?)
    }

    fn write_index(&self, device: Uuid, list: &[RevisionMeta]) -> Result<()> {
        let bytes = seal_to(&serde_json::to_vec(list)?, &self.root.identity().public())?;
        atomic_write(&self.device_dir(device).join("index.fcr"), &bytes)
    }

    pub fn get(&self, device: Uuid, id: Uuid) -> Result<String> {
        let p = self.device_dir(device).join(format!("{id}.fcr"));
        if !p.exists() {
            return Err(Error::NotFound("revision".into()));
        }
        let plain = open_sealed(&fs::read(p)?, &self.root)?;
        Ok(String::from_utf8_lossy(&plain).to_string())
    }

    /// Save `text` as a new revision unless it equals the latest one.
    /// `summarise(previous_text)` describes the change for the index.
    pub fn save_if_changed(
        &self,
        device: Uuid,
        text: &str,
        version: Option<String>,
        source: &str,
        note: &str,
        summarise: impl FnOnce(Option<&str>) -> Vec<String>,
    ) -> Result<Option<RevisionMeta>> {
        let norm = normalise(text);
        if !norm.contains("config ") {
            return Ok(None);
        }
        let hash = sha256_hex(comparable(&norm).as_bytes());
        let mut list = self.list(device)?;
        if list.last().map(|r| r.sha256 == hash).unwrap_or(false) {
            return Ok(None);
        }
        let prev = match list.last() {
            Some(r) => self.get(device, r.id).ok(),
            None => None,
        };
        // Revisions saved before 0.5 were hashed with the encrypted values.
        if prev.as_deref().is_some_and(|p| comparable(p) == comparable(&norm)) {
            return Ok(None);
        }
        let meta = RevisionMeta {
            id: Uuid::new_v4(),
            at: OffsetDateTime::now_utc(),
            sha256: hash,
            size: norm.len(),
            version,
            source: source.into(),
            note: note.into(),
            summary: summarise(prev.as_deref()),
        };
        let bytes = seal_to(norm.as_bytes(), &self.root.identity().public())?;
        atomic_write(&self.device_dir(device).join(format!("{}.fcr", meta.id)), &bytes)?;
        list.push(meta.clone());
        while list.len() > MAX_REVISIONS {
            let old = list.remove(0);
            let _ = fs::remove_file(self.device_dir(device).join(format!("{}.fcr", old.id)));
        }
        self.write_index(device, &list)?;
        Ok(Some(meta))
    }

    pub fn delete_device(&self, device: Uuid) -> Result<()> {
        let d = self.device_dir(device);
        if d.exists() {
            fs::remove_dir_all(d)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_only_changes_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = RevisionStore::new(dir.path(), RootSecret::generate());
        let dev = Uuid::new_v4();
        let a = "#config-version=FGT-7.4.1\nconfig system global\n    set hostname \"a\"\nend\n";
        let r1 = store.save_if_changed(dev, a, None, "rest", "", |_| vec![]).unwrap();
        assert!(r1.is_some());
        let a2 = a.replace("7.4.1", "7.4.2");
        assert!(store.save_if_changed(dev, &a2, None, "rest", "", |_| vec![]).unwrap().is_none());
        // New salts for the same secrets are not a change.
        let k1 = format!("{a}config system admin\n    edit \"x\"\n        set password ENC AAA\n        set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----\"\n    next\nend\n");
        let dev2 = Uuid::new_v4();
        assert!(store.save_if_changed(dev2, &k1, None, "rest", "", |_| vec![]).unwrap().is_some());
        assert!(store.save_if_changed(dev2, &k1.replace("AAA", "BBB").replace("abc", "xyz"), None, "rest", "", |_| vec![]).unwrap().is_none());
        let b = a.replace("\"a\"", "\"b\"");
        let r2 = store.save_if_changed(dev, &b, None, "ssh", "", |p| vec![format!("prev {}", p.is_some())]).unwrap().unwrap();
        assert_eq!(r2.summary, vec!["prev true"]);
        let list = store.list(dev).unwrap();
        assert_eq!(list.len(), 2);
        assert!(store.get(dev, r2.id).unwrap().contains("\"b\""));
        // On disk it is not plain text.
        let raw = std::fs::read(dir.path().join(dev.to_string()).join(format!("{}.fcr", r2.id))).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("hostname"));
    }
}
