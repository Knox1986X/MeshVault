use fastcdc::v2020::{FastCDC, Normalization};

/// Default FastCDC chunking boundaries matching `docs/CRYPTO_SPEC.md` Section 3.
pub const DEFAULT_MIN_CHUNK: usize = 262_144; // 256 KiB
pub const DEFAULT_AVG_CHUNK: usize = 1_048_576; // 1 MiB
pub const DEFAULT_MAX_CHUNK: usize = 4_194_304; // 4 MiB

/// Derive Vault-Scoped Keyed BLAKE3 chunk ID (`BLAKE3_keyed(k_dedup, plaintext)`).
/// Allows intra-vault deduplication while preventing cross-user confirmation attacks.
pub fn chunk_id_keyed(k_dedup: &[u8; 32], plaintext: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(k_dedup, plaintext).as_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkSlice {
    pub offset: usize,
    pub length: usize,
    pub chunk_id: [u8; 32],
}

/// Partition an in-memory buffer using vault-seeded FastCDC v2020.
pub fn chunk_bytes(data: &[u8], k_dedup: &[u8; 32], cdc_seed: u64) -> Vec<ChunkSlice> {
    if data.is_empty() {
        return vec![ChunkSlice {
            offset: 0,
            length: 0,
            chunk_id: chunk_id_keyed(k_dedup, &[]),
        }];
    }
    if data.len() <= DEFAULT_MIN_CHUNK {
        return vec![ChunkSlice {
            offset: 0,
            length: data.len(),
            chunk_id: chunk_id_keyed(k_dedup, data),
        }];
    }

    let chunker = FastCDC::with_level_and_seed(
        data,
        DEFAULT_MIN_CHUNK,
        DEFAULT_AVG_CHUNK,
        DEFAULT_MAX_CHUNK,
        Normalization::Level2,
        cdc_seed,
    );

    chunker
        .map(|chunk| {
            let slice = &data[chunk.offset..chunk.offset + chunk.length];
            ChunkSlice {
                offset: chunk.offset,
                length: chunk.length,
                chunk_id: chunk_id_keyed(k_dedup, slice),
            }
        })
        .collect()
}

/// Returns `true` if a file extension represents an already-compressed media/archive format
/// that should bypass compression to save CPU and avoid compression side-channels.
pub fn should_skip_compression(ext_or_name: &str) -> bool {
    let ext = ext_or_name
        .rsplit('.')
        .next()
        .unwrap_or(ext_or_name)
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "webp"
            | "avif"
            | "heic"
            | "heif"
            | "gif"
            | "mp4"
            | "m4v"
            | "mov"
            | "mkv"
            | "webm"
            | "mp3"
            | "aac"
            | "opus"
            | "ogg"
            | "flac"
            | "zip"
            | "zst"
            | "gz"
            | "xz"
            | "7z"
    )
}
