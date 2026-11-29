use std::path::PathBuf;

use meshvault_crypto::{
    CryptoError,
    aead::{AEAD_TAG_LEN, CHUNK_HEADER_LEN, open_chunk, padded_chunk_len, seal_chunk_with_nonce},
    chunker::{chunk_bytes, chunk_id_keyed, should_skip_compression},
    keys::{Argon2Params, KeyEnvelope, RecoveryKey, VaultRootKey, derive_master_kek},
    p2p_handshake::compute_sas_digits,
    pack::{PackEntry, PackEntryKind, open_pack, seal_pack_with_nonce},
    signing::{DeviceSigningKey, snapshot_signing_message, verify_strict},
};
use serde::Deserialize;

#[derive(Deserialize)]
struct GoldenVectors {
    spec_version: String,
    kdf_argon2id: KdfVec,
    hkdf_subkeys: HkdfVec,
    chunk_envelope: ChunkVec,
    pack_container: PackVec,
    snapshot_signature: SnapVec,
    p2p_sas_v1: SasVec,
}

#[derive(Deserialize)]
struct SasVec {
    vault_id_str: String,
    vk_hex_a: String,
    vk_hex_b: String,
    sas_digits: String,
}

#[derive(Deserialize)]
struct KdfVec {
    password_utf8: String,
    salt_hex: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    master_kek_hex: String,
}

#[derive(Deserialize)]
struct HkdfVec {
    vault_id_hex: String,
    vault_root_key_hex: String,
    subkeys_hex: std::collections::HashMap<String, String>,
    asset_id_hex: String,
    file_key_hex: String,
}

#[derive(Deserialize)]
struct ChunkVec {
    plaintext_utf8: String,
    chunk_id_hex: String,
    nonce_hex: String,
    padded_total_len: usize,
    envelope_hex: String,
}

#[derive(Deserialize)]
struct PackVec {
    pack_id_hex: String,
    nonce_hex: String,
    thumb_id_hex: String,
    thumb_hex: String,
    envelope_len: usize,
    envelope_blake3_hex: String,
    envelope_hex: String,
}

#[derive(Deserialize)]
struct SnapVec {
    device_id_hex: String,
    signing_seed_hex: String,
    verifying_key_hex: String,
    seq_no: u64,
    hlc_wall_ms: u64,
    hlc_logical: u32,
    hlc_node_id_hex: String,
    prev_heads_hex: Vec<String>,
    encrypted_ops_hex: String,
    canonical_message_hex: String,
    ed25519_signature_hex: String,
}

fn decode_arr<const N: usize>(hex_str: &str) -> [u8; N] {
    let raw = hex::decode(hex_str).expect("valid hex");
    raw.try_into().expect("exact byte length")
}

fn load_vectors() -> GoldenVectors {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("..")
        .join("..")
        .join("spec")
        .join("test-vectors")
        .join("v1_golden_vectors.json");
    let content = std::fs::read_to_string(path).expect("read v1_golden_vectors.json");
    serde_json::from_str(&content).expect("parse v1_golden_vectors.json")
}

#[test]
fn golden_vectors_match_byte_for_byte() {
    let v = load_vectors();
    assert_eq!(v.spec_version, "mv-v1");

    // 1. Argon2id
    let salt = hex::decode(&v.kdf_argon2id.salt_hex).unwrap();
    let kek = derive_master_kek(
        v.kdf_argon2id.password_utf8.as_bytes(),
        &salt,
        None,
        Argon2Params {
            memory_kib: v.kdf_argon2id.memory_kib,
            iterations: v.kdf_argon2id.iterations,
            parallelism: v.kdf_argon2id.parallelism,
        },
    )
    .unwrap();
    assert_eq!(hex::encode(kek.as_bytes()), v.kdf_argon2id.master_kek_hex);

    // 2. HKDF-SHA512 subkeys + per-file key
    let vault_id: [u8; 16] = decode_arr(&v.hkdf_subkeys.vault_id_hex);
    let root_bytes: [u8; 32] = decode_arr(&v.hkdf_subkeys.vault_root_key_hex);
    let vrk = VaultRootKey::from_bytes(root_bytes);
    let subkeys = vrk.derive_subkeys(&vault_id).unwrap();

    assert_eq!(
        hex::encode(subkeys.k_vault_db),
        v.hkdf_subkeys.subkeys_hex["k_vault_db"]
    );
    assert_eq!(
        hex::encode(subkeys.k_media_master),
        v.hkdf_subkeys.subkeys_hex["k_media_master"]
    );
    assert_eq!(
        hex::encode(subkeys.k_dedup),
        v.hkdf_subkeys.subkeys_hex["k_dedup"]
    );
    assert_eq!(
        hex::encode(subkeys.k_cdc_seed),
        v.hkdf_subkeys.subkeys_hex["k_cdc_seed"]
    );
    assert_eq!(
        hex::encode(subkeys.k_pack_index),
        v.hkdf_subkeys.subkeys_hex["k_pack_index"]
    );
    assert_eq!(
        hex::encode(subkeys.k_snapshot),
        v.hkdf_subkeys.subkeys_hex["k_snapshot"]
    );
    assert_eq!(
        hex::encode(subkeys.k_cloud_escrow),
        v.hkdf_subkeys.subkeys_hex["k_cloud_escrow"]
    );
    assert_eq!(
        hex::encode(subkeys.k_p2p_psk),
        v.hkdf_subkeys.subkeys_hex["k_p2p_psk"]
    );

    let asset_id: [u8; 16] = decode_arr(&v.hkdf_subkeys.asset_id_hex);
    let file_key = subkeys.derive_file_key(&asset_id).unwrap();
    assert_eq!(hex::encode(*file_key), v.hkdf_subkeys.file_key_hex);

    // 3. MVCH Chunk Envelope
    let pt = v.chunk_envelope.plaintext_utf8.as_bytes();
    let cid = chunk_id_keyed(&subkeys.k_dedup, pt);
    assert_eq!(hex::encode(cid), v.chunk_envelope.chunk_id_hex);

    let chunk_nonce: [u8; 24] = decode_arr(&v.chunk_envelope.nonce_hex);
    let sealed_chunk =
        seal_chunk_with_nonce(&file_key, &vault_id, &cid, pt, &chunk_nonce, 0).unwrap();
    assert_eq!(
        padded_chunk_len(pt.len()),
        v.chunk_envelope.padded_total_len
    );
    assert_eq!(
        sealed_chunk.len(),
        CHUNK_HEADER_LEN + v.chunk_envelope.padded_total_len + AEAD_TAG_LEN
    );
    assert_eq!(hex::encode(&sealed_chunk), v.chunk_envelope.envelope_hex);

    let (flags, opened_pt) = open_chunk(&file_key, &vault_id, &cid, &sealed_chunk).unwrap();
    assert_eq!(flags, 0);
    assert_eq!(&*opened_pt, pt);

    // Tampered AAD / vault_id / tag must fail
    let mut bad_cid = cid;
    bad_cid[0] ^= 0xff;
    assert!(matches!(
        open_chunk(&file_key, &vault_id, &bad_cid, &sealed_chunk),
        Err(CryptoError::AuthFailed)
    ));
    assert!(matches!(
        open_chunk(&file_key, &[0u8; 16], &cid, &sealed_chunk),
        Err(CryptoError::AuthFailed)
    ));

    // 4. MVPK Pack Container
    let pack_id: [u8; 32] = decode_arr(&v.pack_container.pack_id_hex);
    let pack_nonce: [u8; 24] = decode_arr(&v.pack_container.nonce_hex);
    let thumb_id: [u8; 32] = decode_arr(&v.pack_container.thumb_id_hex);
    let thumb_bytes = hex::decode(&v.pack_container.thumb_hex).unwrap();

    let sealed_pack = seal_pack_with_nonce(
        &subkeys.k_pack_index,
        &vault_id,
        &pack_id,
        &[
            PackEntry {
                entry_id: cid,
                kind: PackEntryKind::Chunk,
                data: sealed_chunk.clone(),
            },
            PackEntry {
                entry_id: thumb_id,
                kind: PackEntryKind::ThumbMicro,
                data: thumb_bytes.clone(),
            },
        ],
        &pack_nonce,
    )
    .unwrap();
    assert_eq!(sealed_pack.len(), v.pack_container.envelope_len);
    assert_eq!(
        blake3::hash(&sealed_pack).to_hex().as_str(),
        v.pack_container.envelope_blake3_hex
    );
    assert_eq!(hex::encode(&sealed_pack), v.pack_container.envelope_hex);

    let opened_pack = open_pack(&subkeys.k_pack_index, &vault_id, &pack_id, &sealed_pack).unwrap();
    assert_eq!(opened_pack.len(), 2);
    assert_eq!(opened_pack[0].data, sealed_chunk);
    assert_eq!(opened_pack[1].data, thumb_bytes);

    // 5. Ed25519 Snapshot Signature
    let device_id: [u8; 16] = decode_arr(&v.snapshot_signature.device_id_hex);
    let seed: [u8; 32] = decode_arr(&v.snapshot_signature.signing_seed_hex);
    let sk = DeviceSigningKey::from_seed(&seed);
    assert_eq!(
        hex::encode(sk.verifying_key_bytes()),
        v.snapshot_signature.verifying_key_hex
    );
    let hlc_node = u64::from_str_radix(&v.snapshot_signature.hlc_node_id_hex, 16).unwrap();
    let prev_heads: Vec<[u8; 32]> = v
        .snapshot_signature
        .prev_heads_hex
        .iter()
        .map(|h| decode_arr::<32>(h))
        .collect();
    let enc_ops = hex::decode(&v.snapshot_signature.encrypted_ops_hex).unwrap();

    let msg = snapshot_signing_message(
        &vault_id,
        &device_id,
        v.snapshot_signature.seq_no,
        v.snapshot_signature.hlc_wall_ms,
        v.snapshot_signature.hlc_logical,
        hlc_node,
        &prev_heads,
        &enc_ops,
    );
    assert_eq!(
        hex::encode(&msg),
        v.snapshot_signature.canonical_message_hex
    );
    let sig = sk.sign(&msg);
    assert_eq!(hex::encode(sig), v.snapshot_signature.ed25519_signature_hex);

    let vk: [u8; 32] = decode_arr(&v.snapshot_signature.verifying_key_hex);
    verify_strict(&vk, &msg, &sig).unwrap();

    // 6. P2P SAS symmetric code vector
    assert_eq!(
        compute_sas_digits(
            &v.p2p_sas_v1.vault_id_str,
            &v.p2p_sas_v1.vk_hex_a,
            &v.p2p_sas_v1.vk_hex_b
        ),
        v.p2p_sas_v1.sas_digits
    );
}

#[test]
fn recovery_key_and_envelopes_round_trip() {
    let vault_id = [0x5Au8; 16];
    let root = VaultRootKey::generate().unwrap();
    let rk = RecoveryKey::generate().unwrap();
    let code = rk.to_recovery_code();
    assert!(code.starts_with("MV1-"));

    let parsed = RecoveryKey::from_recovery_code(&code).unwrap();
    assert_eq!(parsed.as_bytes(), rk.as_bytes());

    let env = KeyEnvelope::wrap(rk.as_bytes(), &vault_id, "recovery", &root).unwrap();
    let unwrapped = env.unwrap(parsed.as_bytes(), &vault_id).unwrap();
    assert_eq!(unwrapped.as_bytes(), root.as_bytes());

    // Corrupted checksum must fail
    let mut bad_code = code.clone();
    bad_code.pop();
    bad_code.push(if code.ends_with('Z') { 'A' } else { 'Z' });
    assert!(RecoveryKey::from_recovery_code(&bad_code).is_err());
}

#[test]
fn fastcdc_and_compression_policy() {
    let mut data = vec![0u8; 5_000_000];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for b in data.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state >> 56) as u8;
    }
    let k_dedup = [0x11u8; 32];
    let chunks_a = chunk_bytes(&data, &k_dedup, 0xCAFE_BABE_DEAD_BEEF);
    let chunks_b = chunk_bytes(&data, &k_dedup, 0xCAFE_BABE_DEAD_BEEF);
    assert_eq!(chunks_a, chunks_b);
    assert!(chunks_a.len() >= 2);
    assert_eq!(chunks_a.iter().map(|c| c.length).sum::<usize>(), data.len());

    assert!(should_skip_compression("IMG_2026.HEIC"));
    assert!(should_skip_compression("clip_4k.MP4"));
    assert!(!should_skip_compression("notes.md"));
}
