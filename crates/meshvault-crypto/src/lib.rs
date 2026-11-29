pub mod aead;
pub mod chunker;
pub mod error;
pub mod keys;
pub mod p2p_handshake;
pub mod pack;
pub mod signing;

pub use aead::{open_chunk, open_record, padded_chunk_len, seal_chunk, seal_record};
pub use chunker::{chunk_bytes, chunk_id_keyed, should_skip_compression, ChunkSlice};
pub use error::{CryptoError, Result};
pub use keys::{
    derive_master_kek, generate_secure_password, random_bytes, Argon2Params, KeyEnvelope,
    MasterKek, RecoveryKey, VaultRootKey, VaultSubkeys,
};
pub use p2p_handshake::{
    compute_sas_digits, P2pInitiatorFinish, P2pInitiatorHello, P2pInitiatorState,
    P2pResponderHello, P2pResponderPending, P2pSessionKeys,
};
pub use pack::{open_pack, padded_pack_len, seal_pack, PackEntry, PackEntryKind};
pub use signing::{snapshot_signing_message, verify_strict, DeviceSigningKey};
