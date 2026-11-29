use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use zeroize::Zeroizing;

use crate::{
    error::{CryptoError, Result},
    keys::random_bytes,
};

pub const CHUNK_MAGIC: &[u8; 4] = b"MVCH";
pub const CHUNK_VERSION: u8 = 1;
pub const CHUNK_HEADER_LEN: usize = 40;
pub const AEAD_TAG_LEN: usize = 16;

/// Size-bucket padding helper matching `docs/CRYPTO_SPEC.md` Section 4.1.
pub const fn padded_chunk_len(plain_len: usize) -> usize {
    if plain_len == 0 {
        256
    } else if plain_len <= 4096 {
        plain_len.div_ceil(512) * 512
    } else {
        plain_len.div_ceil(4096) * 4096
    }
}

pub fn build_chunk_aad(
    vault_id: &[u8; 16],
    chunk_id: &[u8; 32],
    flags: u8,
    plain_len: u32,
    pad_len: u32,
) -> [u8; 64] {
    let mut aad = [0u8; 64];
    aad[0..4].copy_from_slice(CHUNK_MAGIC);
    aad[4] = CHUNK_VERSION;
    aad[5] = flags;
    // aad[6..8] reserved = 0x0000
    aad[8..24].copy_from_slice(vault_id);
    aad[24..56].copy_from_slice(chunk_id);
    aad[56..60].copy_from_slice(&plain_len.to_le_bytes());
    aad[60..64].copy_from_slice(&pad_len.to_le_bytes());
    aad
}

/// Seal plaintext chunk into `MVCH` v1 envelope with a fresh CSPRNG nonce.
pub fn seal_chunk(
    key: &[u8; 32],
    vault_id: &[u8; 16],
    chunk_id: &[u8; 32],
    plaintext: &[u8],
    flags: u8,
) -> Result<Vec<u8>> {
    let nonce = random_bytes::<24>()?;
    seal_chunk_with_nonce(key, vault_id, chunk_id, plaintext, &nonce, flags)
}

/// Deterministic `MVCH` sealing (used with random nonce in production or fixed nonce in KAT vectors).
pub fn seal_chunk_with_nonce(
    key: &[u8; 32],
    vault_id: &[u8; 16],
    chunk_id: &[u8; 32],
    plaintext: &[u8],
    nonce: &[u8; 24],
    flags: u8,
) -> Result<Vec<u8>> {
    let plain_len: u32 = plaintext
        .len()
        .try_into()
        .map_err(|_| CryptoError::MalformedEnvelope("chunk exceeds u32 max".into()))?;
    let target = padded_chunk_len(plaintext.len());
    let pad_len: u32 = (target - plaintext.len())
        .try_into()
        .map_err(|_| CryptoError::MalformedEnvelope("pad length overflow".into()))?;

    let mut padded = Zeroizing::new(Vec::with_capacity(target));
    padded.extend_from_slice(plaintext);
    padded.resize(target, 0u8);

    let aad = build_chunk_aad(vault_id, chunk_id, flags, plain_len, pad_len);
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::EncryptFailed)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(CHUNK_MAGIC);
    out.push(CHUNK_VERSION);
    out.push(flags);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&plain_len.to_le_bytes());
    out.extend_from_slice(&pad_len.to_le_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open and authenticate an `MVCH` v1 envelope, returning zeroizing plaintext bytes.
pub fn open_chunk(
    key: &[u8; 32],
    vault_id: &[u8; 16],
    chunk_id: &[u8; 32],
    envelope: &[u8],
) -> Result<(u8, Zeroizing<Vec<u8>>)> {
    if envelope.len() < CHUNK_HEADER_LEN + AEAD_TAG_LEN {
        return Err(CryptoError::MalformedEnvelope("MVCH envelope truncated".into()));
    }
    if &envelope[0..4] != CHUNK_MAGIC || envelope[4] != CHUNK_VERSION {
        return Err(CryptoError::MalformedEnvelope(
            "Invalid MVCH magic or version".into(),
        ));
    }
    let flags = envelope[5];
    if envelope[6] != 0 || envelope[7] != 0 {
        return Err(CryptoError::MalformedEnvelope(
            "Non-zero reserved MVCH header bytes".into(),
        ));
    }
    let plain_len = u32::from_le_bytes(envelope[8..12].try_into().unwrap()) as usize;
    let pad_len = u32::from_le_bytes(envelope[12..16].try_into().unwrap()) as usize;
    let nonce = &envelope[16..40];
    let ciphertext = &envelope[40..];

    let aad = build_chunk_aad(
        vault_id,
        chunk_id,
        flags,
        plain_len as u32,
        pad_len as u32,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::AuthFailed)?;
    let mut decrypted = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthFailed)?,
    );

    if decrypted.len() != plain_len + pad_len {
        return Err(CryptoError::MalformedEnvelope(
            "Decrypted chunk size mismatch".into(),
        ));
    }
    if !decrypted[plain_len..].iter().all(|&b| b == 0) {
        return Err(CryptoError::MalformedEnvelope(
            "Non-zero MVCH padding bytes".into(),
        ));
    }
    decrypted.truncate(plain_len);
    Ok((flags, decrypted))
}

/// Generic authenticated encryption helper for vault JSON records / snapshots.
pub fn seal_record(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_bytes::<24>()?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::EncryptFailed)?;
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_record(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < 24 + AEAD_TAG_LEN {
        return Err(CryptoError::MalformedEnvelope("sealed record truncated".into()));
    }
    let (nonce, ct) = sealed.split_at(24);
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::AuthFailed)?;
    let pt = cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| CryptoError::AuthFailed)?;
    Ok(Zeroizing::new(pt))
}
