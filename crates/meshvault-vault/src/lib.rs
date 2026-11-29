pub mod audit;
pub mod browser_bridge;
pub mod crdt;
pub mod error;
pub mod gallery;
pub mod hlc;
pub mod import;
pub mod passkey;
pub mod store;
pub mod totp;

pub use audit::{
    AuditFinding, AuditSeverity, VaultAuditReport, audit_vault, estimate_password_entropy,
};
pub use crdt::{
    ChunkSpan, CrdtOp, LwwField, MediaKind, MediaMetadata, MoveOp, SecretEntry, SecretItemKind,
    UriMatchMode, UriRule, VaultCrdtState, VaultNode,
};
pub use error::{Result, VaultError};
pub use gallery::GalleryNodeSummary;
pub use hlc::{HlcClock, HlcTimestamp};
pub use import::{CsvImportReport, parse_totp_input};
pub use passkey::{
    MatchedLoginSummary, base_registrable_domain, extract_url_host, uri_rule_matches_page,
};
pub use store::{EnrolledDevice, LocalVaultConfig, SignedSnapshot, VaultHeader, VaultSession};
pub use totp::{TotpAlgorithm, TotpCode, TotpConfig, generate_totp};
