//! Encrypted credential vault: customers → sites → FortiGates.
//!
//! On disk the vault is a single JSON envelope:
//!
//! ```text
//! { format, suite, wrapped_dek, data }
//! ```
//!
//! `data` is the AES-256-GCM sealed JSON of [`VaultData`]. The data key (DEK) is
//! wrapped with the hybrid X25519 + ML-KEM-768 identity of this installation,
//! whose root secret is held by the OS key store. A fresh DEK is used on every
//! save. Writes are atomic (temp file + rename).
//!
//! Secrets never leave this module towards the UI: listing returns
//! [`DeviceSummary`] with "has_*" flags only.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::audit::AuditHead;
use crate::crypto::{self, b64, HybridPublicKey, RootSecret, SymKey, WrappedKey};
use crate::error::{Error, Result};
use crate::guard::{is_hidden, Target};

const FORMAT: &str = "FortyCollect-Vault/1";
const DATA_AAD: &[u8] = b"FortyCollect-Vault/1 data";

/// A secret string. Wiped on drop, never printed in Debug output.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Credentials {
    /// REST API token of a read-only (or, if you choose, read-write) API admin.
    pub api_token: Option<Secret>,
    pub ssh_username: Option<String>,
    pub ssh_password: Option<Secret>,
    /// OpenSSH private key (PEM).
    pub ssh_private_key: Option<Secret>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    /// Hostname or IP of the management interface.
    pub host: String,
    pub api_port: u16,
    pub ssh_port: u16,
    /// Pinned SHA-256 fingerprint of the HTTPS certificate (trust on first use).
    pub tls_fingerprint: Option<String>,
    /// Pinned SSH host key fingerprint (trust on first use).
    pub ssh_host_key: Option<String>,
    pub vdom: Option<String>,
    pub notes: String,
    pub credentials: Credentials,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Site {
    pub id: Uuid,
    pub name: String,
    pub notes: String,
    pub devices: Vec<Device>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Customer {
    pub id: Uuid,
    pub name: String,
    pub notes: String,
    pub sites: Vec<Site>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VaultData {
    pub customers: Vec<Customer>,
    /// Saved, unsent changes. Stored encrypted with the rest of the vault.
    #[serde(default)]
    pub drafts: Vec<Draft>,
    /// The newest audit entry of this installation, so that a log cut off at
    /// the end is noticed. Not taken over from a backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_head: Option<AuditHead>,
}

/// A change the user prepared but has not pushed. It holds only CLI text,
/// never credentials.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Draft {
    pub id: String,
    /// The vault device it targets, or None for an offline config file.
    pub device_id: Option<Uuid>,
    /// Snapshot label, so drafts for config files can still be shown.
    pub device_label: String,
    /// Groups edits of the same object (e.g. "policy:root:12").
    pub key: String,
    pub title: String,
    pub lines: Vec<String>,
    pub created_at: String,
    /// Seconds to keep the session open to capture debug output.
    #[serde(default)]
    pub hold_secs: u32,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    suite: String,
    #[serde(with = "time::serde::rfc3339")]
    saved_at: OffsetDateTime,
    wrapped_dek: WrappedKey,
    #[serde(with = "b64")]
    data: Vec<u8>,
}

// ----- What the UI is allowed to see ---------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceSummary {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    pub api_port: u16,
    pub ssh_port: u16,
    pub vdom: Option<String>,
    pub notes: String,
    pub ssh_username: Option<String>,
    pub has_api_token: bool,
    pub has_ssh_password: bool,
    pub has_ssh_key: bool,
    pub tls_fingerprint: Option<String>,
    pub ssh_host_key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SiteSummary {
    pub id: Uuid,
    pub name: String,
    pub notes: String,
    pub devices: Vec<DeviceSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustomerSummary {
    pub id: Uuid,
    pub name: String,
    pub notes: String,
    pub sites: Vec<SiteSummary>,
}

impl From<&Device> for DeviceSummary {
    fn from(d: &Device) -> Self {
        let nonempty = |s: &Option<Secret>| s.as_ref().is_some_and(|s| !s.is_empty());
        Self {
            id: d.id,
            name: d.name.clone(),
            host: d.host.clone(),
            api_port: d.api_port,
            ssh_port: d.ssh_port,
            vdom: d.vdom.clone(),
            notes: d.notes.clone(),
            ssh_username: d.credentials.ssh_username.clone(),
            has_api_token: nonempty(&d.credentials.api_token),
            has_ssh_password: nonempty(&d.credentials.ssh_password),
            has_ssh_key: nonempty(&d.credentials.ssh_private_key),
            tls_fingerprint: d.tls_fingerprint.clone(),
            ssh_host_key: d.ssh_host_key.clone(),
        }
    }
}

/// Input from the UI when creating or editing a device. `None` secret fields
/// mean "keep the stored value"; `Some("")` means "remove it".
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeviceInput {
    pub name: String,
    pub host: String,
    pub api_port: Option<u16>,
    pub ssh_port: Option<u16>,
    pub vdom: Option<String>,
    pub notes: Option<String>,
    pub ssh_username: Option<String>,
    pub api_token: Option<Secret>,
    pub ssh_password: Option<Secret>,
    pub ssh_private_key: Option<Secret>,
}

fn validate_name(what: &str, s: &str) -> Result<String> {
    let t = s.trim();
    if t.is_empty() || t.len() > 128 || t.chars().any(is_hidden) {
        return Err(Error::Invalid(format!("{what} must be 1-128 printable characters")));
    }
    Ok(t.to_string())
}

fn validate_host(s: &str) -> Result<String> {
    let t = s.trim();
    let ok = !t.is_empty()
        && t.len() <= 253
        && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if !ok {
        return Err(Error::Invalid("host must be a hostname, IPv4 or IPv6 address".into()));
    }
    // `010.0.0.1` or `10.1` would be read as another address than it looks like.
    let last = t.rsplit('.').next().unwrap_or("");
    let numeric = last.chars().all(|c| c.is_ascii_digit()) || last.to_ascii_lowercase().starts_with("0x");
    let odd = if t.contains([':', '[', ']']) {
        let bare = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(t);
        bare.parse::<std::net::Ipv6Addr>().is_err()
    } else {
        numeric && t.parse::<std::net::Ipv4Addr>().is_err()
    };
    if odd {
        return Err(Error::Invalid("that is not a complete IP address".into()));
    }
    Ok(t.to_string())
}

fn apply_secret(slot: &mut Option<Secret>, input: Option<Secret>) {
    match input {
        None => {}
        Some(s) if s.is_empty() => *slot = None,
        Some(s) => *slot = Some(s),
    }
}

// ----- The vault -----------------------------------------------------------

pub struct Vault {
    path: PathBuf,
    root: RootSecret,
    data: VaultData,
}

impl Vault {
    /// Open the vault at `path`, or create an empty one in memory if the file
    /// does not exist yet (it is written on the first save).
    pub fn open(path: impl Into<PathBuf>, root: RootSecret) -> Result<Self> {
        let path = path.into();
        let data = if path.exists() {
            let raw = fs::read(&path)?;
            let env: Envelope = serde_json::from_slice(&raw)?;
            if env.format != FORMAT {
                return Err(Error::Invalid(format!("unknown vault format {}", env.format)));
            }
            let dek = crypto::unwrap_key(&env.wrapped_dek, &root.identity())?;
            let plain = dek.open(&env.data, DATA_AAD)?;
            serde_json::from_slice(&plain)?
        } else {
            VaultData::default()
        };
        Ok(Self { path, root, data })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn public_key(&self) -> HybridPublicKey {
        self.root.identity().public()
    }

    /// Change the vault: `f` works on a copy, which replaces the open vault
    /// only after it was written to disk. An error leaves everything as it was.
    fn change<T>(&mut self, f: impl FnOnce(&mut VaultData) -> Result<T>) -> Result<T> {
        let mut data = self.data.clone();
        let out = f(&mut data)?;
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(&data)?);
        atomic_write(&self.path, &seal_to(&plain, &self.public_key())?)?;
        self.data = data;
        Ok(out)
    }

    pub fn audit_head(&self) -> Option<&AuditHead> {
        self.data.audit_head.as_ref()
    }

    pub fn set_audit_head(&mut self, head: AuditHead) -> Result<()> {
        self.change(|d| {
            d.audit_head = Some(head);
            Ok(())
        })
    }

    pub fn drafts(&self) -> &[Draft] {
        &self.data.drafts
    }

    /// Replace all saved drafts and write the vault.
    pub fn set_drafts(&mut self, drafts: Vec<Draft>) -> Result<()> {
        if drafts.len() > 10_000 {
            return Err(Error::Invalid("too many drafts".into()));
        }
        self.change(|v| {
            v.drafts = drafts;
            Ok(())
        })
    }

    pub fn summary(&self) -> Vec<CustomerSummary> {
        self.data
            .customers
            .iter()
            .map(|c| CustomerSummary {
                id: c.id,
                name: c.name.clone(),
                notes: c.notes.clone(),
                sites: c
                    .sites
                    .iter()
                    .map(|s| SiteSummary {
                        id: s.id,
                        name: s.name.clone(),
                        notes: s.notes.clone(),
                        devices: s.devices.iter().map(DeviceSummary::from).collect(),
                    })
                    .collect(),
            })
            .collect()
    }

    pub fn add_customer(&mut self, name: &str, notes: &str) -> Result<Uuid> {
        let name = validate_name("Customer name", name)?;
        self.change(|v| Ok(v.push_customer(name, notes)))
    }

    pub fn rename_customer(&mut self, id: Uuid, name: &str, notes: &str) -> Result<()> {
        let name = validate_name("Customer name", name)?;
        self.change(|v| {
            let c = v.customer_mut(id)?;
            c.name = name;
            c.notes = notes.to_string();
            Ok(())
        })
    }

    pub fn delete_customer(&mut self, id: Uuid) -> Result<()> {
        self.change(|v| {
            v.customer_mut(id)?;
            v.customers.retain(|c| c.id != id);
            Ok(())
        })
    }

    pub fn add_site(&mut self, customer: Uuid, name: &str, notes: &str) -> Result<Uuid> {
        let name = validate_name("Site name", name)?;
        self.change(|v| Ok(v.customer_mut(customer)?.push_site(name, notes)))
    }

    pub fn rename_site(&mut self, id: Uuid, name: &str, notes: &str) -> Result<()> {
        let name = validate_name("Site name", name)?;
        self.change(|v| {
            let s = v.site_mut(id)?;
            s.name = name;
            s.notes = notes.to_string();
            Ok(())
        })
    }

    pub fn delete_site(&mut self, id: Uuid) -> Result<()> {
        self.change(|v| {
            v.site_mut(id)?;
            v.customers.iter_mut().for_each(|c| c.sites.retain(|s| s.id != id));
            Ok(())
        })
    }

    pub fn add_device(&mut self, site: Uuid, input: DeviceInput) -> Result<Uuid> {
        self.change(|v| v.site_mut(site)?.push_device(input))
    }

    pub fn update_device(&mut self, id: Uuid, input: DeviceInput) -> Result<()> {
        self.change(|v| v.device_mut(id)?.update(input))
    }

    /// Store a REST API token created on the device (API-user auto-setup).
    pub fn set_api_token(&mut self, id: Uuid, token: Secret) -> Result<()> {
        if token.is_empty() {
            return Err(Error::Invalid("empty API token".into()));
        }
        self.change(|v| {
            v.device_mut(id)?.credentials.api_token = Some(token);
            Ok(())
        })
    }

    /// Correct the HTTPS admin port (learned from the device's `admin-sport`).
    pub fn set_api_port(&mut self, id: Uuid, port: u16) -> Result<()> {
        self.change(|v| {
            v.device_mut(id)?.api_port = port;
            Ok(())
        })
    }

    /// Add a device with one call, or update the one that already has this
    /// address, so that trying again never makes a second copy. The customer
    /// and site are found by name or created. Nothing is saved when the input
    /// is invalid.
    pub fn quick_add(&mut self, customer: &str, site: &str, mut input: DeviceInput) -> Result<Uuid> {
        let cname = validate_name("Customer name", customer)?;
        let sname = validate_name("Site name", site)?;
        let host = validate_host(&input.host)?;
        let same = |a: &str, b: &str| a.trim().eq_ignore_ascii_case(b.trim());
        self.change(|v| {
            let cid = match v.customers.iter().find(|c| same(&c.name, &cname)) {
                Some(c) => c.id,
                None => v.push_customer(cname, ""),
            };
            let customer = v.customer_mut(cid)?;
            let sid = match customer.sites.iter().find(|s| same(&s.name, &sname)) {
                Some(s) => s.id,
                None => customer.push_site(sname, ""),
            };
            let site = v.site_mut(sid)?;
            if let Some(d) = site.devices.iter_mut().find(|d| same(&d.host, &host) && input.ssh_port.is_none_or(|p| p == d.ssh_port)) {
                input.name = d.name.clone();
                input.vdom = input.vdom.or_else(|| d.vdom.clone());
                d.update(input)?;
                return Ok(d.id);
            }
            if input.name.trim().is_empty() {
                input.name = host;
            }
            site.push_device(input)
        })
    }

    /// Use the FortiGate's own hostname while the device is still named after
    /// its address (added with one click).
    pub fn name_from_hostname(&mut self, id: Uuid, hostname: &str) -> Result<bool> {
        let name = validate_name("Device name", hostname)?;
        let d = self.device(id)?;
        if d.name != d.host || d.name == name {
            return Ok(false);
        }
        self.change(|v| {
            v.device_mut(id)?.name = name;
            Ok(true)
        })
    }

    pub fn delete_device(&mut self, id: Uuid) -> Result<()> {
        self.change(|v| {
            v.device_mut(id)?;
            v.customers.iter_mut().flat_map(|c| &mut c.sites).for_each(|s| s.devices.retain(|d| d.id != id));
            Ok(())
        })
    }

    /// Full device record including secrets. Only for the Rust connectors;
    /// never send this to the UI.
    pub fn device(&self, id: Uuid) -> Result<&Device> {
        self.data
            .customers
            .iter()
            .flat_map(|c| &c.sites)
            .flat_map(|s| &s.devices)
            .find(|d| d.id == id)
            .ok_or_else(|| Error::NotFound("device".into()))
    }

    /// Human label "Customer / Site / Device" for pop-ups and the audit log.
    pub fn device_label(&self, id: Uuid) -> Result<String> {
        for c in &self.data.customers {
            for s in &c.sites {
                if let Some(d) = s.devices.iter().find(|d| d.id == id) {
                    return Ok(format!("{} / {} / {} ({})", c.name, s.name, d.name, d.host));
                }
            }
        }
        Err(Error::NotFound("device".into()))
    }

    /// Where a write to this device goes, for the pop-up.
    pub fn target(&self, id: Uuid) -> Result<Target> {
        let d = self.device(id)?;
        Ok(Target {
            device_id: id,
            label: self.device_label(id)?,
            host: d.host.clone(),
            api_port: d.api_port,
            ssh_port: d.ssh_port,
            ssh_username: d.credentials.ssh_username.clone(),
        })
    }

    pub fn pin_identity(&mut self, id: Uuid, tls: Option<String>, ssh: Option<String>) -> Result<()> {
        self.change(|v| {
            let d = v.device_mut(id)?;
            d.tls_fingerprint = tls.or(d.tls_fingerprint.take());
            d.ssh_host_key = ssh.or(d.ssh_host_key.take());
            Ok(())
        })
    }

    /// Forget a pinned identity so it is asked for again on next connect.
    pub fn clear_pin(&mut self, id: Uuid, tls: bool, ssh: bool) -> Result<()> {
        self.change(|v| {
            let d = v.device_mut(id)?;
            if tls {
                d.tls_fingerprint = None;
            }
            if ssh {
                d.ssh_host_key = None;
            }
            Ok(())
        })
    }

    /// Produce an encrypted backup that only `recipient` can open.
    pub fn export_backup(&self, recipient: &HybridPublicKey) -> Result<Vec<u8>> {
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(&self.data)?);
        seal_to(&plain, recipient)
    }

    /// Replace the vault contents with a backup made for this installation.
    /// The vault it replaces is kept, still encrypted, as `<vault>.before-import`.
    pub fn import_backup(&mut self, bytes: &[u8]) -> Result<()> {
        let env: Envelope = serde_json::from_slice(bytes)?;
        if env.format != FORMAT {
            return Err(Error::Invalid("not a FortyCollect backup".into()));
        }
        let dek = crypto::unwrap_key(&env.wrapped_dek, &self.root.identity())
            .map_err(|_| Error::Invalid("this backup was made for a different installation".into()))?;
        let plain = dek.open(&env.data, DATA_AAD)?;
        let data: VaultData = serde_json::from_slice(&plain)?;
        if self.path.exists() {
            let mut old = self.path.clone().into_os_string();
            old.push(".before-import");
            atomic_write(Path::new(&old), &fs::read(&self.path)?)?;
        }
        self.change(|v| {
            let head = v.audit_head.take();
            *v = VaultData { audit_head: head, ..data };
            Ok(())
        })
    }
}

impl VaultData {
    fn push_customer(&mut self, name: String, notes: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.customers.push(Customer { id, name, notes: notes.to_string(), sites: vec![] });
        id
    }

    fn customer_mut(&mut self, id: Uuid) -> Result<&mut Customer> {
        self.customers
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| Error::NotFound("customer".into()))
    }

    fn site_mut(&mut self, id: Uuid) -> Result<&mut Site> {
        self.customers
            .iter_mut()
            .flat_map(|c| &mut c.sites)
            .find(|s| s.id == id)
            .ok_or_else(|| Error::NotFound("site".into()))
    }

    fn device_mut(&mut self, id: Uuid) -> Result<&mut Device> {
        self.customers
            .iter_mut()
            .flat_map(|c| &mut c.sites)
            .flat_map(|s| &mut s.devices)
            .find(|d| d.id == id)
            .ok_or_else(|| Error::NotFound("device".into()))
    }
}

impl Customer {
    fn push_site(&mut self, name: String, notes: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.sites.push(Site { id, name, notes: notes.to_string(), devices: vec![] });
        id
    }
}

impl Site {
    fn push_device(&mut self, input: DeviceInput) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let mut d = Device {
            id,
            name: String::new(),
            host: String::new(),
            api_port: 443,
            ssh_port: 22,
            tls_fingerprint: None,
            ssh_host_key: None,
            vdom: None,
            notes: String::new(),
            credentials: Credentials::default(),
        };
        apply_device_input(&mut d, input)?;
        self.devices.push(d);
        Ok(id)
    }
}

impl Device {
    fn update(&mut self, input: DeviceInput) -> Result<()> {
        let old_host = self.host.clone();
        apply_device_input(self, input)?;
        if self.host != old_host {
            // A new address means the pinned identities no longer apply.
            self.tls_fingerprint = None;
            self.ssh_host_key = None;
        }
        Ok(())
    }
}

fn apply_device_input(d: &mut Device, i: DeviceInput) -> Result<()> {
    d.name = validate_name("Device name", &i.name)?;
    d.host = validate_host(&i.host)?;
    if let Some(p) = i.api_port {
        d.api_port = if p == 0 { 443 } else { p };
    }
    if let Some(p) = i.ssh_port {
        d.ssh_port = if p == 0 { 22 } else { p };
    }
    d.vdom = i.vdom.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    if let Some(n) = i.notes {
        d.notes = n;
    }
    if let Some(u) = i.ssh_username {
        let u = u.trim().to_string();
        if u.len() > 128 || u.chars().any(is_hidden) {
            return Err(Error::Invalid("the SSH username must be printable characters".into()));
        }
        d.credentials.ssh_username = if u.is_empty() { None } else { Some(u) };
    }
    apply_secret(&mut d.credentials.api_token, i.api_token);
    apply_secret(&mut d.credentials.ssh_password, i.ssh_password);
    apply_secret(&mut d.credentials.ssh_private_key, i.ssh_private_key);
    Ok(())
}

pub(crate) fn seal_to(plain: &[u8], recipient: &HybridPublicKey) -> Result<Vec<u8>> {
    let dek = SymKey::generate();
    let env = Envelope {
        format: FORMAT.into(),
        suite: crypto::HYBRID_SUITE.into(),
        saved_at: OffsetDateTime::now_utc(),
        wrapped_dek: crypto::wrap_key(&dek, recipient)?,
        data: dek.seal(plain, DATA_AAD)?,
    };
    Ok(serde_json::to_vec_pretty(&env)?)
}

/// Open bytes written by [`seal_to`] with the root identity.
pub(crate) fn open_sealed(raw: &[u8], root: &RootSecret) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let env: Envelope = serde_json::from_slice(raw)?;
    if env.format != FORMAT {
        return Err(Error::Invalid(format!("unknown format {}", env.format)));
    }
    let dek = crypto::unwrap_key(&env.wrapped_dek, &root.identity())?;
    dek.open(&env.data, DATA_AAD)
}

/// Write via a temp file in the same directory, fsync, then rename.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or_else(|| Error::Invalid("bad vault path".into()))?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("vault"),
        Uuid::new_v4()
    ));
    let write = || -> std::io::Result<()> {
        let mut f = private(fs::OpenOptions::new().write(true).create_new(true)).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        // The rename itself must also survive a power cut.
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.into()
    })
}

/// New files are readable by this user only, from the first byte. On Windows
/// they are in the user's %APPDATA%, which its ACL already limits.
pub(crate) fn private(o: &mut fs::OpenOptions) -> &mut fs::OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(o, 0o600);
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(name: &str) -> DeviceInput {
        DeviceInput {
            name: name.into(),
            host: "10.0.0.1".into(),
            api_token: Some(Secret::new("tok-SECRET-123")),
            ssh_username: Some("admin".into()),
            ..Default::default()
        }
    }

    #[test]
    fn roundtrip_and_no_plaintext_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let root = RootSecret::generate();
        let mut v = Vault::open(&path, root.clone()).unwrap();
        let c = v.add_customer("Acme", "").unwrap();
        let s = v.add_site(c, "HQ", "").unwrap();
        let d = v.add_device(s, input("fw01")).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("tok-SECRET-123"));
        assert!(!raw.contains("Acme"));
        assert!(raw.contains("ML-KEM-768"));

        let v2 = Vault::open(&path, root).unwrap();
        assert_eq!(v2.device(d).unwrap().credentials.api_token.as_ref().unwrap().expose(), "tok-SECRET-123");
        let sum = v2.summary();
        assert!(sum[0].sites[0].devices[0].has_api_token);
        assert!(!serde_json::to_string(&sum).unwrap().contains("tok-SECRET"));

        // Wrong key cannot open it.
        assert!(Vault::open(&path, RootSecret::generate()).is_err());
    }

    #[test]
    fn secret_edit_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(dir.path().join("v.json"), RootSecret::generate()).unwrap();
        let c = v.add_customer("A", "").unwrap();
        let s = v.add_site(c, "S", "").unwrap();
        let d = v.add_device(s, input("fw")).unwrap();
        // None keeps the token.
        v.update_device(d, DeviceInput { name: "fw".into(), host: "10.0.0.1".into(), ..Default::default() }).unwrap();
        assert!(v.device(d).unwrap().credentials.api_token.is_some());
        // Empty removes it.
        v.update_device(
            d,
            DeviceInput { name: "fw".into(), host: "10.0.0.1".into(), api_token: Some(Secret::new("")), ..Default::default() },
        )
        .unwrap();
        assert!(v.device(d).unwrap().credentials.api_token.is_none());
    }

    #[test]
    fn host_change_clears_pins() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(dir.path().join("v.json"), RootSecret::generate()).unwrap();
        let c = v.add_customer("A", "").unwrap();
        let s = v.add_site(c, "S", "").unwrap();
        let d = v.add_device(s, input("fw")).unwrap();
        v.pin_identity(d, Some("AA".into()), Some("BB".into())).unwrap();
        v.update_device(d, DeviceInput { name: "fw".into(), host: "10.0.0.2".into(), ..Default::default() }).unwrap();
        assert!(v.device(d).unwrap().tls_fingerprint.is_none());
    }

    #[test]
    fn backup_to_other_installation() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = Vault::open(dir.path().join("a.json"), RootSecret::generate()).unwrap();
        a.add_customer("Acme", "").unwrap();
        let mut b = Vault::open(dir.path().join("b.json"), RootSecret::generate()).unwrap();
        let blob = a.export_backup(&b.public_key()).unwrap();
        // a itself cannot import a backup addressed to b.
        assert!(a.import_backup(&blob).is_err());
        b.import_backup(&blob).unwrap();
        assert_eq!(b.summary()[0].name, "Acme");
    }

    #[test]
    fn import_keeps_the_replaced_vault_and_the_audit_position() {
        let dir = tempfile::tempdir().unwrap();
        let root = RootSecret::generate();
        let mut v = Vault::open(dir.path().join("v.json"), root.clone()).unwrap();
        v.add_customer("Old", "").unwrap();
        let backup = v.export_backup(&v.public_key()).unwrap();
        v.add_customer("New", "").unwrap();
        v.set_audit_head(AuditHead { seq: 7, hash: "h".into() }).unwrap();
        v.import_backup(&backup).unwrap();
        assert_eq!(v.summary().len(), 1);
        assert_eq!(v.audit_head().unwrap().seq, 7);
        let kept = Vault::open(dir.path().join("v.json.before-import"), root).unwrap();
        assert_eq!(kept.summary().len(), 2);
    }

    #[test]
    fn a_failed_change_leaves_the_open_vault_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(dir.path().join("sub/v.json"), RootSecret::generate()).unwrap();
        let c = v.add_customer("A", "").unwrap();
        let s = v.add_site(c, "S", "").unwrap();
        let d = v.add_device(s, input("fw")).unwrap();
        // A valid name with a bad address must not change the name either.
        assert!(v.update_device(d, DeviceInput { name: "other".into(), host: "bad host".into(), ..Default::default() }).is_err());
        assert_eq!(v.device(d).unwrap().name, "fw");
        // The disk refuses: the open vault must match what is stored.
        fs::remove_dir_all(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("sub"), "x").unwrap();
        assert!(v.add_customer("B", "").is_err() && v.delete_device(d).is_err());
        assert_eq!(v.summary().len(), 1);
        assert!(v.device(d).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        atomic_write(&dir.path().join("x"), b"1").unwrap();
        assert_eq!(fs::metadata(dir.path().join("x")).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn rejects_bad_input() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(dir.path().join("v.json"), RootSecret::generate()).unwrap();
        assert!(v.add_customer("  ", "").is_err());
        let c = v.add_customer("A", "").unwrap();
        let s = v.add_site(c, "S", "").unwrap();
        let mut i = input("fw");
        i.host = "10.0.0.1; rm -rf".into();
        assert!(v.add_device(s, i).is_err());
        for h in ["010.0.0.1", "10.1", "0x7f.1", "1.2.3.4.5", "10.0.0.1:443", "[fd00::1", "a:b"] {
            assert!(v.add_device(s, DeviceInput { host: h.into(), ..input("fw") }).is_err(), "{h}");
        }
        for h in ["fw.example.com", "fw-1", "10.0.0.1", "fd00::1", "[fd00::1]"] {
            assert!(v.add_device(s, DeviceInput { host: h.into(), ..input("fw") }).is_ok(), "{h}");
        }
        assert!(v.add_device(s, DeviceInput { ssh_username: Some("adm\u{202e}in".into()), ..input("fw") }).is_err());
    }

    #[test]
    fn quick_add_creates_reuses_and_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(dir.path().join("v.fcv"), RootSecret::generate()).unwrap();
        let input = |host: &str, pw: &str| DeviceInput { host: host.into(), ssh_username: Some("admin".into()), ssh_password: Some(Secret::new(pw)), ..Default::default() };
        let a = v.quick_add("Acme", "HQ", input("10.0.0.1", "one")).unwrap();
        // The same address again updates the login instead of adding a copy.
        assert_eq!(v.quick_add("acme ", "hq", input("10.0.0.1", "two")).unwrap(), a);
        assert_eq!(v.device(a).unwrap().credentials.ssh_password.as_ref().unwrap().expose(), "two");
        assert_ne!(v.quick_add("Other", "HQ", input("10.0.0.1", "x")).unwrap(), a, "overlapping addresses at another customer are separate");
        assert!(v.quick_add("New", "S", input("bad host!", "x")).is_err());
        assert_eq!(v.summary().len(), 2, "a refused input leaves nothing behind");
        assert!(v.name_from_hostname(a, "fw-hq").unwrap());
        assert!(!v.name_from_hostname(a, "again").unwrap());
        assert_eq!(v.device(a).unwrap().name, "fw-hq");
    }
}
