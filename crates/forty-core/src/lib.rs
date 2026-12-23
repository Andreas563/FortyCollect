//! FortyCollect core: crypto, encrypted vault, read-only guard and audit log.
//!
//! This crate has no GUI or OS dependencies so it can be unit-tested on any
//! platform. The Tauri app in `src-tauri` wires it to the OS key store and UI.

pub mod audit;
pub mod crypto;
pub mod error;
pub mod fortios;
pub mod guard;
pub mod keystore;
pub mod passphrase;
pub mod redact;
pub mod report;
pub mod revisions;
pub mod vault;

pub use error::{Error, Result};
