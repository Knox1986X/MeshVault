use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    aead::AEAD_TAG_LEN,
    error::{CryptoError, Result},
    keys::random_bytes,
};

pub const PACK_MAGIC: &[u8; 4] = b"MVPK";
pub const PACK_VERSION: u8 = 1;
pub const PACK_HEADER_LEN: usize = 36;
pub const PACK_TOC_ENTRY_LEN: usize = 44;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum PackEntryKind {
    Chunk = 0,
    ThumbMicro = 1,
    ThumbPreview = 2,
    Metadata = 3,
}

impl TryFrom<u8> for PackEntryKind {
    type Error = CryptoError;

    fn try_from(val: u8) -> Result<Self> {
        match val {
            0 => Ok(Self::Chunk),
            1 => Ok(Self::ThumbMicro),
            2 => Ok(Self::ThumbPreview),
            3 => Ok(Self::Metadata),
            _ => Err(CryptoError::MalformedEnvelope(format!(
                "unknown MVPK entry kind {val}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackEntry {
    pub entry_id: [u8; 32],
    pub kind: PackEntryKind,
    pub data: Vec<u8>,
}

pub const fn padded_pack_len(body_len: usize) -> usize {
    if body_len == 0 {
        65_536
    } else {
        body_len.div_ceil(65_536) * 65_536
    }
}

fn build_pack_aad(vault_id: &[u8; 16], pack_id: &[u8; 32], bucket_len: u32) -> [u8; 60] {
    let mut aad = [0u8; 60];
    aad[0..4].copy_from_slice(PACK_MAGIC);
    aad[4] = PACK_VERSION;
    // aad[5..8] = 0
    aad[8..24].copy_from_slice(vault_id);
    aad[24..56].copy_from_slice(pack_id);
    aad[56..60].copy_from_slice(&bucket_len.to_le_bytes());
    aad
}

pub fn seal_pack(
    k_pack_index: &[u8; 32],
    vault_id: &[u8; 16],
    pack_id: &[u8; 32],
    entries: &[PackEntry],
) -> Result<Vec<u8>> {
    let nonce = random_bytes::<24>()?;
    seal_pack_with_nonce(k_pack_index, vault_id, pack_id, entries, &nonce)
}

pub fn seal_pack_with_nonce(
    k_pack_index: &[u8; 32],
    vault_id: &[u8; 16],
    pack_id: &[u8; 32],
    entries: &[PackEntry],
    nonce: &[u8; 24],
) -> Result<Vec<u8>> {
    let count: u32 = entries
        .len()
        .try_into()
        .map_err(|_| CryptoError::MalformedEnvelope("too many pack entries".into()))?;

    let total_data: usize = entries.iter().map(|e| e.data.len()).sum();
    let unpadded_len = 4 + entries.len() * PACK_TOC_ENTRY_LEN + total_data;
    let bucket_len = padded_pack_len(unpadded_len);
    let bucket_u32: u32 = bucket_len
        .try_into()
        .map_err(|_| CryptoError::MalformedEnvelope("pack exceeds u32".into()))?;

    let mut body = Zeroizing::new(Vec::with_capacity(bucket_len));
    body.extend_from_slice(&count.to_le_bytes());

    let mut data_offset: u32 = 0;
    for entry in entries {
        let len_u32: u32 = entry
            .data
            .len()
            .try_into()
            .map_err(|_| CryptoError::MalformedEnvelope("entry exceeds u32".into()))?;
        body.extend_from_slice(&entry.entry_id);
        body.extend_from_slice(&data_offset.to_le_bytes());
        body.extend_from_slice(&len_u32.to_le_bytes());
        body.push(entry.kind as u8);
        body.extend_from_slice(&[0u8; 3]);
        data_offset = data_offset
            .checked_add(len_u32)
            .ok_or_else(|| CryptoError::MalformedEnvelope("pack offset overflow".into()))?;
    }
    for entry in entries {
        body.extend_from_slice(&entry.data);
    }
    body.resize(bucket_len, 0u8);

    let aad = build_pack_aad(vault_id, pack_id, bucket_u32);
    let cipher =
        XChaCha20Poly1305::new_from_slice(k_pack_index).map_err(|_| CryptoError::EncryptFailed)?;
    let ct = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &body,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let mut out = Vec::with_capacity(PACK_HEADER_LEN + ct.len());
    out.extend_from_slice(PACK_MAGIC);
    out.push(PACK_VERSION);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&bucket_u32.to_le_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_pack(
    k_pack_index: &[u8; 32],
    vault_id: &[u8; 16],
    pack_id: &[u8; 32],
    envelope: &[u8],
) -> Result<Vec<PackEntry>> {
    if envelope.len() < PACK_HEADER_LEN + AEAD_TAG_LEN {
        return Err(CryptoError::MalformedEnvelope(
            "MVPK envelope truncated".into(),
        ));
    }
    if &envelope[0..4] != PACK_MAGIC || envelope[4] != PACK_VERSION || envelope[5..8] != [0, 0, 0] {
        return Err(CryptoError::MalformedEnvelope("Invalid MVPK header".into()));
    }
    let bucket_len = u32::from_le_bytes(envelope[8..12].try_into().unwrap());
    let nonce = &envelope[12..36];
    let ct = &envelope[36..];

    let aad = build_pack_aad(vault_id, pack_id, bucket_len);
    let cipher =
        XChaCha20Poly1305::new_from_slice(k_pack_index).map_err(|_| CryptoError::AuthFailed)?;
    let body = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map_err(|_| CryptoError::AuthFailed)?,
    );

    if body.len() != bucket_len as usize || body.len() < 4 {
        return Err(CryptoError::MalformedEnvelope(
            "MVPK decrypted bucket length mismatch".into(),
        ));
    }

    let count = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
    let toc_end = 4usize
        .checked_add(
            count
                .checked_mul(PACK_TOC_ENTRY_LEN)
                .ok_or_else(|| CryptoError::MalformedEnvelope("MVPK TOC overflow".into()))?,
        )
        .ok_or_else(|| CryptoError::MalformedEnvelope("MVPK TOC overflow".into()))?;
    if toc_end > body.len() {
        return Err(CryptoError::MalformedEnvelope(
            "MVPK TOC exceeds bucket length".into(),
        ));
    }

    let data_slice = &body[toc_end..];
    let mut entries = Vec::with_capacity(count);
    for idx in 0..count {
        let rec = &body[4 + idx * PACK_TOC_ENTRY_LEN..4 + (idx + 1) * PACK_TOC_ENTRY_LEN];
        let mut entry_id = [0u8; 32];
        entry_id.copy_from_slice(&rec[0..32]);
        let offset = u32::from_le_bytes(rec[32..36].try_into().unwrap()) as usize;
        let length = u32::from_le_bytes(rec[36..40].try_into().unwrap()) as usize;
        let kind = PackEntryKind::try_from(rec[40])?;
        let end = offset
            .checked_add(length)
            .ok_or_else(|| CryptoError::MalformedEnvelope("MVPK entry span overflow".into()))?;
        if end > data_slice.len() {
            return Err(CryptoError::MalformedEnvelope(
                "MVPK entry out of bounds".into(),
            ));
        }
        entries.push(PackEntry {
            entry_id,
            kind,
            data: data_slice[offset..end].to_vec(),
        });
    }
    Ok(entries)
}
