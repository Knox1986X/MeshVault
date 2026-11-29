use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("crypto error: {0}")]
    Crypto(#[from] meshvault_crypto::CryptoError),

    #[error("vault error: {0}")]
    Vault(#[from] meshvault_vault::VaultError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("object not found: {0}")]
    NotFound(String),

    #[error("authentication expired or invalid for backend '{0}': {1}")]
    Unauthorized(String, String),

    #[error("rate limited by backend '{0}' (retry after {1:?}s)")]
    RateLimited(String, Option<u64>),

    #[error("backend error ({0}): {1}")]
    Backend(String, String),

    #[error("replication quorum not met: needed {needed}, got {achieved} ({details})")]
    QuorumFailed {
        needed: usize,
        achieved: usize,
        details: String,
    },
}

pub type Result<T> = std::result::Result<T, SyncError>;
