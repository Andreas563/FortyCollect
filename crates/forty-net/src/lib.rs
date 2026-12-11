//! Network connectors for FortiGate: REST API (HTTPS) and SSH.
//!
//! Both pin the device identity on first use and refuse to talk to a device
//! whose certificate or host key changed. Reads and writes are separated: the
//! read paths reject anything the guard does not classify as a read, and the
//! write paths are only called with actions released by the guard.

pub mod clients;
pub mod collect;
pub mod lldp;
pub mod logs;
pub mod rest;
pub mod sessions;
pub mod ssh;

use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error, Serialize, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetError {
    #[error("the FortiGate presented a certificate that is not trusted yet (SHA-256 {fingerprint})")]
    UntrustedCert { fingerprint: String },
    #[error("the FortiGate's certificate CHANGED. Expected {expected}, got {got}. This can mean a man-in-the-middle attack or a replaced certificate.")]
    CertChanged { expected: String, got: String },
    #[error("the SSH host key is not trusted yet ({fingerprint})")]
    UntrustedHostKey { fingerprint: String },
    #[error("the SSH host key CHANGED. Expected {expected}, got {got}.")]
    HostKeyChanged { expected: String, got: String },
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("cannot connect: {0}")]
    Connect(String),
    #[error("timed out")]
    Timeout,
    #[error("{path} returned 404 (not found): the endpoint may not exist on this FortiOS version, or the VDOM does not match")]
    NotFound { path: String },
    #[error("HTTP {status}: {body}")]
    Http { status: u16, body: String },
    #[error("{0}")]
    Other(String),
}

/// Progress callback: short human-readable step descriptions for the UI.
pub type Progress = std::sync::Arc<dyn Fn(String) + Send + Sync>;
