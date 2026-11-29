use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("crypto error: {0}")]
    Crypto(#[from] meshvault_crypto::CryptoError),

    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("vault is locked")]
    Locked,

    #[error("item not found: {0}")]
    NotFound(String),

    #[error("invalid TOTP secret or URI: {0}")]
    InvalidTotp(String),

    #[error("invalid password or recovery key")]
    BadCredentials,

    #[error("integrity violation: {0}")]
    Integrity(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;
