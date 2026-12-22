//! Key store for places without an OS key store (the Docker version): the
//! root secret is wrapped with a passphrase.
//!
//! The file holds the root secret sealed with AES-256-GCM under a key derived
//! from the passphrase with Argon2id. The passphrase and the unwrapped root
//! secret exist in memory only. Symmetric cryptography at this strength is not
//! affected by known quantum attacks.

use std::fs;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

use crate::crypto::{b64, random_bytes, RootSecret, SymKey};
use crate::error::{Error, Result};
use crate::vault::atomic_write;

const FORMAT: &str = "FortyCollect-Key/1";
/// Shortest passphrase that is accepted when a new key is created.
pub const MIN_PASSPHRASE: usize = 12;
const M_KIB: u32 = 64 * 1024;
const T: u32 = 3;
const P: u32 = 1;

#[derive(Serialize, Deserialize)]
struct KeyFile {
    format: String,
    kdf: String,
    m_kib: u32,
    t: u32,
    p: u32,
    #[serde(with = "b64")]
    salt: Vec<u8>,
    #[serde(with = "b64")]
    sealed: Vec<u8>,
}

impl KeyFile {
    fn aad(&self) -> Vec<u8> {
        format!("{}|{}|{}|{}|{}", self.format, self.kdf, self.m_kib, self.t, self.p).into_bytes()
    }

    fn kek(&self, passphrase: &str) -> Result<SymKey> {
        // Refuse absurd parameters from a modified file before spending memory.
        if self.format != FORMAT || self.kdf != "argon2id" || !(19 * 1024..=1024 * 1024).contains(&self.m_kib) || !(1..=20).contains(&self.t) || !(1..=8).contains(&self.p) {
            return Err(Error::KeyStore("the key file has an unknown format".into()));
        }
        let params = Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|_| Error::Crypto("bad Argon2 parameters"))?;
        let mut out = zeroize::Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), &self.salt, out.as_mut())
            .map_err(|_| Error::Crypto("Argon2 failed"))?;
        Ok(SymKey::from_bytes(*out))
    }
}

pub struct PassphraseFile {
    path: PathBuf,
}

impl PassphraseFile {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create a new root secret protected by `passphrase`. Never overwrites.
    pub fn create(&self, passphrase: &str) -> Result<RootSecret> {
        if self.exists() {
            return Err(Error::Invalid("a passphrase is already set".into()));
        }
        let root = RootSecret::generate();
        self.write(&root, passphrase)?;
        Ok(root)
    }

    fn write(&self, root: &RootSecret, passphrase: &str) -> Result<()> {
        if passphrase.chars().count() < MIN_PASSPHRASE {
            return Err(Error::Invalid(format!("use a passphrase of at least {MIN_PASSPHRASE} characters")));
        }
        let mut f = KeyFile { format: FORMAT.into(), kdf: "argon2id".into(), m_kib: M_KIB, t: T, p: P, salt: random_bytes::<16>().to_vec(), sealed: vec![] };
        f.sealed = f.kek(passphrase)?.seal(root.as_bytes(), &f.aad())?;
        atomic_write(&self.path, &serde_json::to_vec_pretty(&f)?)
    }

    /// Unwrap the root secret. A wrong passphrase gives [`Error::Invalid`].
    pub fn unlock(&self, passphrase: &str) -> Result<RootSecret> {
        let f: KeyFile = serde_json::from_slice(&fs::read(&self.path)?)?;
        let raw = f.kek(passphrase)?.open(&f.sealed, &f.aad()).map_err(|_| Error::Invalid("wrong passphrase".into()))?;
        let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::Crypto("bad key length"))?;
        Ok(RootSecret::from_bytes(arr))
    }

    /// Protect the same root secret with a new passphrase.
    pub fn change(&self, old: &str, new: &str) -> Result<()> {
        let root = self.unlock(old)?;
        self.write(&root, new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_unlock_change_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let k = PassphraseFile::new(dir.path().join("key.fck"));
        assert!(k.create("too short").is_err());
        let root = k.create("correct horse battery").unwrap();
        assert!(k.create("correct horse battery").is_err(), "never overwritten");
        assert_eq!(k.unlock("correct horse battery").unwrap().as_bytes(), root.as_bytes());
        assert!(matches!(k.unlock("wrong horse battery"), Err(Error::Invalid(_))));
        // The secret is not in the file in any readable form.
        let raw = fs::read(k.path()).unwrap();
        assert!(!raw.windows(32).any(|w| w == root.as_bytes()));
        assert!(k.change("nope", "a new long passphrase").is_err());
        k.change("correct horse battery", "a new long passphrase").unwrap();
        assert!(k.unlock("correct horse battery").is_err());
        assert_eq!(k.unlock("a new long passphrase").unwrap().as_bytes(), root.as_bytes());
        // Changed parameters are refused.
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(k.path()).unwrap()).unwrap();
        v["t"] = 2.into();
        fs::write(k.path(), serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(k.unlock("a new long passphrase").is_err());
    }
}
