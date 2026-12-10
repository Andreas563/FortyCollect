//! OS key store backed by the `keyring` crate.
//!
//! * Windows: Credential Manager. The secret is encrypted with DPAPI and bound
//!   to the signed-in Windows user, so no master password is needed and other
//!   users on the PC cannot read it.
//! * macOS: the user's login Keychain.
//! * Linux (development only): Secret Service.

use forty_core::keystore::KeyStore;
use forty_core::{Error, Result};
use zeroize::Zeroizing;

const SERVICE: &str = "FortyCollect";
const ACCOUNT: &str = "vault-root-key-v1";

pub struct OsKeyStore;

impl OsKeyStore {
    fn entry() -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, ACCOUNT).map_err(|e| Error::KeyStore(e.to_string()))
    }
}

impl KeyStore for OsKeyStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match Self::entry()?.get_secret() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Error::KeyStore(e.to_string())),
        }
    }

    fn store(&self, secret: &[u8]) -> Result<()> {
        Self::entry()?.set_secret(secret).map_err(|e| Error::KeyStore(e.to_string()))
    }
}
