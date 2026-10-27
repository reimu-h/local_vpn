//! Error type shared by the whole crate and exported to Kotlin/Swift.

use thiserror::Error;

/// Errors surfaced to the platform layers.
///
/// Exported as a flat error: Kotlin sees `LanVpnException` subclasses whose `message` is the
/// human-readable text below, and Swift sees a `LanVpnError` enum with a `message` payload.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum LanVpnError {
    #[error("I/O error: {msg}")]
    Io { msg: String },
    #[error("{msg}")]
    InvalidArgument { msg: String },
    #[error("{msg}")]
    NotFound { msg: String },
    #[error("{msg}")]
    InvalidState { msg: String },
    #[error("pairing failed: {msg}")]
    Pairing { msg: String },
    #[error("the gateway rejected the pairing request")]
    Rejected,
    #[error("the operation timed out")]
    Timeout,
    #[error("pairing was cancelled")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, LanVpnError>;

impl LanVpnError {
    pub fn io(msg: impl Into<String>) -> Self {
        Self::Io { msg: msg.into() }
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::InvalidArgument { msg: msg.into() }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound { msg: msg.into() }
    }

    pub fn state(msg: impl Into<String>) -> Self {
        Self::InvalidState { msg: msg.into() }
    }

    pub fn pairing(msg: impl Into<String>) -> Self {
        Self::Pairing { msg: msg.into() }
    }
}

impl From<std::io::Error> for LanVpnError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::TimedOut {
            return Self::Timeout;
        }
        Self::io(e.to_string())
    }
}

impl From<serde_json::Error> for LanVpnError {
    fn from(e: serde_json::Error) -> Self {
        Self::io(format!("JSON: {e}"))
    }
}

impl From<snow::Error> for LanVpnError {
    fn from(e: snow::Error) -> Self {
        Self::pairing(format!("noise: {e}"))
    }
}

impl From<tokio::time::error::Elapsed> for LanVpnError {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        Self::Timeout
    }
}
