use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("crypto error: {0}")]
    Crypto(&'static str),
    #[error("key store error: {0}")]
    KeyStore(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("data format error: {0}")]
    Format(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("blocked by read-only guard: {0}")]
    ReadOnly(String),
}

pub type Result<T> = std::result::Result<T, Error>;
