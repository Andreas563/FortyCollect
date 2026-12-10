//! Abstraction over the operating system's secret store.
//!
//! The desktop app implements this with Windows Credential Manager (DPAPI,
//! bound to the signed-in Windows user) and the macOS login Keychain. Tests use
//! [`MemoryKeyStore`].

use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::crypto::RootSecret;
use crate::error::{Error, Result};

pub trait KeyStore: Send + Sync {
    /// Return the stored secret, or `None` if there is none yet.
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Store (or replace) the secret.
    fn store(&self, secret: &[u8]) -> Result<()>;
}

/// Load the root secret, creating and storing a new one on first run.
///
/// `allow_create` must be false when a vault file already exists: if the key
/// store has lost its entry we must not silently create a new key, because the
/// old vault would then be unreadable and could be overwritten.
pub fn load_or_create_root(ks: &dyn KeyStore, allow_create: bool) -> Result<RootSecret> {
    match ks.load()? {
        Some(bytes) => {
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::KeyStore("stored root secret has the wrong length".into()))?;
            Ok(RootSecret::from_bytes(arr))
        }
        None if allow_create => {
            let root = RootSecret::generate();
            ks.store(root.as_bytes())?;
            // Read back to make sure the OS really persisted it.
            match ks.load()? {
                Some(b) if b.as_slice() == root.as_bytes() => Ok(root),
                _ => Err(Error::KeyStore("the OS key store did not keep the new key".into())),
            }
        }
        None => Err(Error::KeyStore(
            "a vault exists but its key is missing from the OS key store; restore it from a backup"
                .into(),
        )),
    }
}

#[derive(Default)]
pub struct MemoryKeyStore(Mutex<Option<Vec<u8>>>);

impl KeyStore for MemoryKeyStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.0.lock().unwrap().clone().map(Zeroizing::new))
    }
    fn store(&self, secret: &[u8]) -> Result<()> {
        *self.0.lock().unwrap() = Some(secret.to_vec());
        Ok(())
    }
}
