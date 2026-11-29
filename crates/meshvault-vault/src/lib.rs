pub mod audit;
pub mod crdt;
pub mod error;
pub mod hlc;
pub mod store;
pub mod totp;

pub use audit::{audit_vault, estimate_password_entropy, AuditFinding, AuditSeverity, VaultAuditReport};
pub use crdt::{
    ChunkSpan, CrdtOp, LwwField, MediaKind, MediaMetadata, MoveOp, SecretEntry, SecretItemKind,
    UriMatchMode, UriRule, VaultCrdtState, VaultNode,
};
pub use error::{Result, VaultError};
pub use hlc::{HlcClock, HlcTimestamp};
pub use store::{EnrolledDevice, LocalVaultConfig, SignedSnapshot, VaultHeader, VaultSession};
pub use totp::{generate_totp, TotpAlgorithm, TotpCode, TotpConfig};
