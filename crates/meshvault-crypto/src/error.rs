use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("CSPRNG entropy generation failed: {0}")]
    RandomFailure(String),

    #[error("Argon2id key derivation failed: {0}")]
    KdfFailed(String),

    #[error("HKDF expansion failed: invalid output length")]
    HkdfInvalidLength,

    #[error("AEAD encryption failed")]
    EncryptFailed,

    #[error("AEAD authentication/decryption failed (wrong key or tampered data)")]
    AuthFailed,

    #[error("Malformed envelope: {0}")]
    MalformedEnvelope(String),

    #[error("Invalid Ed25519 signature or key")]
    SignatureInvalid,

    #[error("Invalid recovery key format")]
    InvalidRecoveryKey,
}

pub type Result<T> = std::result::Result<T, CryptoError>;
