pub mod aead;
pub mod chunker;
pub mod error;
pub mod keys;
pub mod p2p_handshake;
pub mod pack;
pub mod signing;

pub use aead::{open_chunk, open_record, padded_chunk_len, seal_chunk, seal_record};
pub use chunker::{ChunkSlice, chunk_bytes, chunk_id_keyed, should_skip_compression};
pub use error::{CryptoError, Result};
pub use keys::{
    Argon2Params, KeyEnvelope, MasterKek, RecoveryKey, VaultRootKey, VaultSubkeys,
    derive_master_kek, generate_secure_password, random_bytes,
};
pub use p2p_handshake::{
    P2pInitiatorFinish, P2pInitiatorHello, P2pInitiatorState, P2pResponderHello,
    P2pResponderPending, P2pSessionKeys, compute_sas_digits,
};
pub use pack::{PackEntry, PackEntryKind, open_pack, padded_pack_len, seal_pack};
pub use signing::{DeviceSigningKey, snapshot_signing_message, verify_strict};
