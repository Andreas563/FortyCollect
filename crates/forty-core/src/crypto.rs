//! Cryptographic building blocks.
//!
//! * Bulk data: AES-256-GCM with random 96-bit nonces.
//! * Key wrapping: hybrid X25519 + ML-KEM-768 (FIPS 203). The key-encryption key
//!   is derived with HKDF-SHA256 from *both* shared secrets, so an attacker has to
//!   break both the classical and the post-quantum KEM to unwrap a data key.
//! * Device identity: everything is derived from one 256-bit root secret that is
//!   held by the operating system key store (Windows Credential Manager / DPAPI,
//!   macOS Keychain). The root secret itself never touches the disk in clear.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, KeyExport, MlKem768, TryKeyInit};
use ml_kem::{FromSeed, Seed};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

/// Name of the hybrid scheme, written into every envelope so that it can be
/// rotated later without guessing.
pub const HYBRID_SUITE: &str = "X25519+ML-KEM-768/HKDF-SHA256/AES-256-GCM";
const KEK_INFO: &[u8] = b"FortyCollect hybrid KEK v1";

/// Fill a fresh buffer with OS randomness.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// A 256-bit symmetric key that wipes itself from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymKey([u8; 32]);

impl SymKey {
    pub fn generate() -> Self {
        Self(random_bytes())
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encrypt with AES-256-GCM. Output = nonce (12) || ciphertext+tag.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(&self.0).map_err(|_| Error::Crypto("bad key"))?;
        let nonce_bytes: [u8; 12] = random_bytes();
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad })
            .map_err(|_| Error::Crypto("encryption failed"))?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Inverse of [`SymKey::seal`]. Fails if the data or AAD were tampered with.
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < 12 + 16 {
            return Err(Error::Crypto("ciphertext too short"));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.0).map_err(|_| Error::Crypto("bad key"))?;
        let (nonce, ct) = sealed.split_at(12);
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
            .map(Zeroizing::new)
            .map_err(|_| Error::Crypto("decryption failed: wrong key or data was modified"))
    }
}

/// Root secret of this installation. Lives in the OS key store.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RootSecret([u8; 32]);

impl RootSecret {
    pub fn generate() -> Self {
        Self(random_bytes())
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn derive<const N: usize>(&self, label: &[u8]) -> Zeroizing<[u8; N]> {
        let hk = Hkdf::<Sha256>::new(Some(b"FortyCollect root v1"), &self.0);
        let mut out = Zeroizing::new([0u8; N]);
        hk.expand(label, out.as_mut()).expect("HKDF output length is valid");
        out
    }

    /// Hybrid key pair used to wrap vault data keys and receive backups.
    pub fn identity(&self) -> HybridSecretKey {
        let x = self.derive::<32>(b"identity/x25519");
        let seed_bytes = self.derive::<64>(b"identity/ml-kem-768");
        let seed: Seed = (*seed_bytes).into();
        let (dk, ek) = MlKem768::from_seed(&seed);
        HybridSecretKey { x25519: StaticSecret::from(*x), mlkem_dk: dk, mlkem_ek: ek }
    }

    /// Key used to encrypt the audit log.
    pub fn audit_key(&self) -> SymKey {
        SymKey::from_bytes(*self.derive::<32>(b"audit-log"))
    }
}

/// Public half of a hybrid key pair. Safe to show and share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    #[serde(with = "b64")]
    pub x25519: Vec<u8>,
    #[serde(with = "b64")]
    pub mlkem768: Vec<u8>,
}

impl HybridPublicKey {
    /// Short, human-comparable fingerprint (SHA-256, first 16 bytes, grouped).
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"FortyCollect pk v1");
        h.update(&self.x25519);
        h.update(&self.mlkem768);
        let d = h.finalize();
        d[..16]
            .chunks(2)
            .map(hex::encode)
            .collect::<Vec<_>>()
            .join(":")
            .to_uppercase()
    }
}

pub struct HybridSecretKey {
    x25519: StaticSecret,
    mlkem_dk: DecapsulationKey,
    mlkem_ek: EncapsulationKey,
}

impl HybridSecretKey {
    pub fn public(&self) -> HybridPublicKey {
        HybridPublicKey {
            x25519: XPublic::from(&self.x25519).as_bytes().to_vec(),
            mlkem768: self.mlkem_ek.to_bytes().to_vec(),
        }
    }
}

/// A data key wrapped to a hybrid public key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WrappedKey {
    pub suite: String,
    /// Ephemeral X25519 public key.
    #[serde(with = "b64")]
    pub x25519_eph: Vec<u8>,
    /// ML-KEM-768 ciphertext.
    #[serde(with = "b64")]
    pub mlkem_ct: Vec<u8>,
    /// AES-256-GCM sealed data key.
    #[serde(with = "b64")]
    pub sealed_key: Vec<u8>,
}

fn kek(
    ss_mlkem: &[u8],
    ss_x: &[u8],
    eph: &[u8],
    recipient_x: &[u8],
    ct: &[u8],
) -> SymKey {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(ss_x);
    let mut info = Vec::with_capacity(KEK_INFO.len() + 64 + ct.len());
    info.extend_from_slice(KEK_INFO);
    info.extend_from_slice(eph);
    info.extend_from_slice(recipient_x);
    info.extend_from_slice(ct);
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).expect("HKDF output length is valid");
    let k = SymKey::from_bytes(out);
    out.zeroize();
    k
}

/// Wrap `key` so that only the holder of `recipient`'s secret key can unwrap it.
pub fn wrap_key(key: &SymKey, recipient: &HybridPublicKey) -> Result<WrappedKey> {
    let rx: [u8; 32] = recipient
        .x25519
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("bad X25519 public key"))?;
    let rx = XPublic::from(rx);
    let ek = EncapsulationKey::new_from_slice(&recipient.mlkem768)
        .map_err(|_| Error::Crypto("bad ML-KEM public key"))?;

    let eph = StaticSecret::from(random_bytes::<32>());
    let eph_pub = XPublic::from(&eph);
    let ss_x = eph.diffie_hellman(&rx);
    if !ss_x.was_contributory() {
        return Err(Error::Crypto("degenerate X25519 key"));
    }
    let (ct, ss_m) = ek.encapsulate();
    let k = kek(&ss_m, ss_x.as_bytes(), eph_pub.as_bytes(), rx.as_bytes(), &ct);
    let sealed_key = k.seal(key.as_bytes(), HYBRID_SUITE.as_bytes())?;
    Ok(WrappedKey {
        suite: HYBRID_SUITE.into(),
        x25519_eph: eph_pub.as_bytes().to_vec(),
        mlkem_ct: ct.to_vec(),
        sealed_key,
    })
}

/// Unwrap a key produced by [`wrap_key`].
pub fn unwrap_key(w: &WrappedKey, sk: &HybridSecretKey) -> Result<SymKey> {
    if w.suite != HYBRID_SUITE {
        return Err(Error::Crypto("unsupported key-wrap suite"));
    }
    let eph: [u8; 32] = w
        .x25519_eph
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("bad ephemeral key"))?;
    let eph = XPublic::from(eph);
    let ss_x = sk.x25519.diffie_hellman(&eph);
    if !ss_x.was_contributory() {
        return Err(Error::Crypto("degenerate X25519 key"));
    }
    let ss_m = sk
        .mlkem_dk
        .decapsulate_slice(&w.mlkem_ct)
        .map_err(|_| Error::Crypto("bad ML-KEM ciphertext"))?;
    let rx = XPublic::from(&sk.x25519);
    let k = kek(&ss_m, ss_x.as_bytes(), eph.as_bytes(), rx.as_bytes(), &w.mlkem_ct);
    let raw = k.open(&w.sealed_key, HYBRID_SUITE.as_bytes())?;
    let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::Crypto("bad key length"))?;
    Ok(SymKey::from_bytes(arr))
}

/// SHA-256 as lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub(crate) mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_tamper() {
        let k = SymKey::generate();
        let ct = k.seal(b"hello", b"aad").unwrap();
        assert_eq!(&*k.open(&ct, b"aad").unwrap(), b"hello");
        assert!(k.open(&ct, b"other").is_err());
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(k.open(&bad, b"aad").is_err());
    }

    #[test]
    fn identity_is_deterministic() {
        let root = RootSecret::from_bytes([7; 32]);
        assert_eq!(root.identity().public(), root.identity().public());
        let other = RootSecret::from_bytes([8; 32]);
        assert_ne!(root.identity().public(), other.identity().public());
        assert_eq!(root.identity().public().mlkem768.len(), 1184);
    }

    #[test]
    fn hybrid_wrap_roundtrip() {
        let root = RootSecret::generate();
        let id = root.identity();
        let dek = SymKey::generate();
        let w = wrap_key(&dek, &id.public()).unwrap();
        assert_eq!(w.mlkem_ct.len(), 1088);
        let back = unwrap_key(&w, &id).unwrap();
        assert_eq!(back.as_bytes(), dek.as_bytes());

        // Someone else cannot unwrap.
        let other = RootSecret::generate().identity();
        assert!(unwrap_key(&w, &other).is_err());

        // Tampering with the post-quantum half breaks unwrap too.
        let mut t = w.clone();
        t.mlkem_ct[0] ^= 1;
        assert!(unwrap_key(&t, &id).is_err());
    }
}
