use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::{
    error::{CryptoError, Result},
    keys::random_bytes,
};

pub const SNAPSHOT_SIGN_DOMAIN: &[u8; 7] = b"MVSNAP\x01";

#[derive(Clone)]
pub struct DeviceSigningKey(SigningKey);

impl DeviceSigningKey {
    pub fn generate() -> Result<Self> {
        let seed = random_bytes::<32>()?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    pub fn to_seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

/// Verify Ed25519 signature strictly (rejects malleable / non-canonical signatures).
pub fn verify_strict(
    verifying_key_bytes: &[u8; 32],
    message: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<()> {
    let vk =
        VerifyingKey::from_bytes(verifying_key_bytes).map_err(|_| CryptoError::SignatureInvalid)?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::SignatureInvalid)
}

/// Canonical byte sequence signed for every `mvsnap` commit (`docs/CRYPTO_SPEC.md` Section 5).
#[allow(clippy::too_many_arguments)]
pub fn snapshot_signing_message(
    vault_id: &[u8; 16],
    device_id: &[u8; 16],
    seq_no: u64,
    hlc_wall_ms: u64,
    hlc_logical: u32,
    hlc_node_id: u64,
    prev_heads: &[[u8; 32]],
    encrypted_ops: &[u8],
) -> Vec<u8> {
    let mut sorted_heads = prev_heads.to_vec();
    sorted_heads.sort_unstable();

    let mut heads_hasher = blake3::Hasher::new();
    for h in &sorted_heads {
        heads_hasher.update(h);
    }
    let prev_hash = heads_hasher.finalize();
    let ops_hash = blake3::hash(encrypted_ops);

    let mut out = Vec::with_capacity(7 + 16 + 16 + 8 + 20 + 32 + 32);
    out.extend_from_slice(SNAPSHOT_SIGN_DOMAIN);
    out.extend_from_slice(vault_id);
    out.extend_from_slice(device_id);
    out.extend_from_slice(&seq_no.to_le_bytes());
    out.extend_from_slice(&hlc_wall_ms.to_le_bytes());
    out.extend_from_slice(&hlc_logical.to_le_bytes());
    out.extend_from_slice(&hlc_node_id.to_le_bytes());
    out.extend_from_slice(prev_hash.as_bytes());
    out.extend_from_slice(ops_hash.as_bytes());
    out
}
