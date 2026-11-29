# MeshVault Cryptographic Specification (v1)

Status: **Draft v1.0** — Matched byte-for-byte by `crates/meshvault-crypto` and `tools/verify_spec.py` (`spec/test-vectors/v1_golden_vectors.json`).

## 1. Design Goals & Threat Model

MeshVault protects user secrets (passwords, TOTP seeds, passkeys, SSH keys) and private media (photos, 4K videos, documents) under a **Zero-Knowledge Untrusted Cloud** threat model:

1. **Untrusted storage providers** (Google Drive, Dropbox, TeraBox, S3, WebDAV) may be curious, compromised, subpoenaed, or attempt **rollback/fork/reorder attacks**.
2. **Metadata leakage minimization**:
   - Original filenames, directory hierarchy, EXIF/GPS tags, timestamps, and password entry titles never appear in plaintext on cloud storage.
   - Small blobs, password deltas, and thumbnails are packed and padded into fixed/bucketed **Pack Blobs (`MVPK`)** so cloud APIs cannot distinguish adding a password from adding a thumbnail or infer exact plaintext sizes.
3. **Intra-vault deduplication without cross-user confirmation leaks**:
   - Chunk IDs are derived using **Vault-Scoped Keyed BLAKE3** (`BLAKE3_keyed(k_dedup, plaintext)`), never unkeyed hashes.
   - An adversary watching two users' cloud drives cannot tell if both users own the same file.
4. **Master password rotation without re-encrypting terabytes of media**:
   - The Master Password derives a Key Encryption Key (`KEK`) that wraps an independent 256-bit `VaultRootKey`.
   - A 24-word **Recovery Key** wraps the same `VaultRootKey` independently.
5. **Memory hygiene**:
   - All key buffers use `Zeroizing<[u8; 32]>` / `ZeroizeOnDrop` in Rust.
   - Desktop Tauri WebView never receives `VaultRootKey`, `KEK`, or raw private signing keys.

---

## 2. Key Hierarchy

### 2.1 Master Key Derivation (Argon2id)
- Algorithm: **Argon2id (v0x13)**
- Default Desktop/Balanced profile:
  - `m = 65536` KiB (64 MiB)
  - `t = 3` iterations
  - `p = 4` lanes
- Mobile/Low-RAM profile (still strong):
  - `m = 32768` KiB (32 MiB), `t = 4`, `p = 2`
- Salt: 32 random bytes (`vault_salt`, stored in `vault_header.json`)
- Optional Hardware Binding:
  - If a FIDO2 `hmac-secret` or local Keyfile is enabled:
    `pwd_ikm = BLAKE3_keyed(domain="mv:v1:ikm", password_utf8 || 0x00 || optional_keyfile_hash)`
  - Output: `MasterKek` (32 bytes)

### 2.2 Vault Root Key & Wrapping (`KeyEnvelope`)
- `VaultRootKey`: 32 cryptographically random bytes generated at vault initialization.
- Wrapped twice (at minimum):
  1. By `MasterKek` (`XChaCha20-Poly1305` with AAD = `"MVKE\x01" || vault_id(16) || "master"`)
  2. By `RecoveryKey` (256-bit random key encoded as 24 BIP-39 / mnemonic words, AAD = `"MVKE\x01" || vault_id(16) || "recovery"`)
  3. Optionally by Device Biometric/StrongBox Key (Android) or TPM2/Keyring Unlock Key (CachyOS).

### 2.3 Domain-Separated Subkeys (HKDF-SHA512)
Given `VaultRootKey` (32 bytes) and `salt = vault_id` (16 bytes):

```
PRK = HKDF-SHA512-Extract(salt = vault_id, ikm = VaultRootKey)
```

Expand 32-byte keys with exact ASCII domain labels:

| Key Name | HKDF `info` | Purpose |
|---|---|---|
| `k_vault_db` | `b"mv:v1:vault_db"` | Encrypts CRDT items (logins, TOTP, notes, SSH keys) & local SQLite encrypted payloads |
| `k_media_master` | `b"mv:v1:media_master"` | Root key for deriving per-asset `FileKey` |
| `k_dedup` | `b"mv:v1:dedup_hash"` | Key for `BLAKE3_keyed` deterministic intra-vault chunk IDs |
| `k_cdc_seed` | `b"mv:v1:cdc_seed"` | First 8 bytes (`u64_le`) seed FastCDC Gear table against boundary fingerprinting |
| `k_pack_index` | `b"mv:v1:pack_index"` | Encrypts `MVPK` pack-file headers & directory tables |
| `k_snapshot` | `b"mv:v1:snapshot_aead"` | Encrypts `mvsnap` CRDT delta payloads |
| `k_cloud_escrow` | `b"mv:v1:cloud_escrow"` | Encrypts synced OAuth backend descriptors (optional) |
| `k_p2p_psk` | `b"mv:v1:p2p_psk"` | Vault-bound pre-shared authentication key for `MVP2P1` LAN/Hotspot P2P sync |

---

## 3. Content-Defined Chunking & Keyed CAS Addressing

1. **Chunking (FastCDC v2020)**:
   - Parameters: `min_size = 262_144` (256 KiB), `avg_size = 1_048_576` (1 MiB), `max_size = 4_194_304` (4 MiB).
   - Gear table seeded with `u64_le(k_cdc_seed[0..8])`.
   - Files smaller than `min_size` form a single chunk.
2. **Compression policy (anti-CRIME & CPU saving)**:
   - Already-compressed media/archives (`jpg`, `jpeg`, `heic`, `webp`, `avif`, `png`, `mp4`, `mkv`, `mov`, `webm`, `zip`, `zst`, `7z`) bypass compression (`compression = None`).
   - Plaintext documents/DB blobs (`txt`, `json`, `md`, `csv`, `sql`, `svg`, `pem`) may use Zstd (`level = 3`) only when beneficial, never mixed with secrets from untrusted origins.
3. **Chunk ID**:
   - `chunk_id = BLAKE3::keyed_hash(k_dedup, raw_plaintext_chunk)` (32 bytes -> 64 hex chars).
   - Notice: `chunk_id` depends on the unpadded plaintext chunk *with* `k_dedup`, enabling exact deduplication inside the user's vault across devices while staying indistinguishable from random bytes to any outsider.

---

## 4. Binary Envelopes

### 4.1 Padding Rule (Size-Bucket Alignment)
For small chunks / pack payloads, length `L` is padded to a bucket boundary to resist traffic & size analysis:
- `L == 0`: bucket `256` bytes.
- `L <= 4096`: round up to next multiple of `512` bytes.
- `4096 < L <= 65536`: round up to next multiple of `4096` bytes.
- `L > 65536`: for standalone media chunks above 64 KiB, round up to next multiple of `4096` bytes (minimal overhead < 0.4% on 1 MiB chunks while hiding exact byte length!).
- Padding format: `[plaintext (plain_len bytes)] || [0x00 * pad_len]`, where `plain_len` and `pad_len` are authenticated in the AEAD AAD!

### 4.2 Chunk Envelope (`MVCH` v1)
All multi-byte integers are **little-endian**.

```
Offset  Size  Field
0       4     Magic: b"MVCH"
4       1     Version: 0x01
5       1     Flags: bit 0..1 compression (0=None, 1=Zstd), bits 2..7 reserved (0)
6       2     Reserved: 0x0000
8       4     plain_len (u32 LE)
12      4     pad_len   (u32 LE)
16      24    nonce     (24-byte random XChaCha20-Poly1305 nonce)
40      N+16  ciphertext || Poly1305 tag (where N = plain_len + pad_len)
```

Total header size: **40 bytes**.

**AAD (Additional Authenticated Data)** (60 bytes):
```
b"MVCH\x01" (5 bytes)
|| flags (1 byte)
|| reserved (2 bytes = 0x0000)
|| vault_id (16 bytes)
|| chunk_id (32 bytes)
|| plain_len (4 bytes LE)
|| pad_len (4 bytes LE)
```
 Wait — total AAD length = `5 + 1 + 2 + 16 + 32 + 4 + 4 = 64 bytes`.
Because `vault_id`, `chunk_id`, `plain_len`, `pad_len`, `flags`, and version are bound into AAD, an attacker cannot:
- transplant a chunk from another vault,
- swap chunk positions or rename a chunk ID without failing tag verification,
- truncate or manipulate padding length.

### 4.3 Pack-File Container (`MVPK` v1)
To prevent API rate limits and filename/size leakage on Google Drive / Dropbox when syncing thousands of small items or thumbnails, entries are bundled into Pack Blobs (`packs/<pack_id_hex>.mvpk`, target 2–4 MiB, padded to 64 KiB boundary).

```
[4 bytes]  Magic: b"MVPK"
[1 byte]   Version: 0x01
[1 byte]   Flags: 0x00
[2 bytes]  Reserved: 0x0000
[4 bytes]  Payload bucket len (u32 LE)
[24 bytes] Nonce (24-byte XNonce)
[M + 16]   AEAD Ciphertext (under k_pack_index) of PackBody
```
Where `AAD = b"MVPK\x01\x00\x00\x00" || vault_id(16) || pack_id(32) || bucket_len(4 LE)`.
Inside decrypted `PackBody`:
```
[4 bytes] entry_count (u32 LE)
For each entry:
  [32 bytes] entry_id (chunk_id or thumb_id)
  [4 bytes]  offset_in_data (u32 LE)
  [4 bytes]  length (u32 LE)
  [1 byte]   entry_kind (0=Chunk, 1=ThumbMicro, 2=ThumbPreview, 3=Metadata)
  [3 bytes]  reserved
[Concatenated entry payloads...]
[Zero padding to bucket_len]
```

---

## 5. Anti-Rollback Signed Snapshot DAG (`mvsnap`)

Each device maintains an **Ed25519 signing keypair** `(sk_device, pk_device)`.
The root device signs a `DeviceCertificate` authorizing each enrolled device's `pk_device`.

A snapshot commit contains:
- `snapshot_id`: `BLAKE3(canonical_payload_bytes)`
- `vault_id`: UUID (16 bytes)
- `device_id`: UUID (16 bytes)
- `seq_no`: strictly monotonic `u64` per device (`1, 2, 3, ...`)
- `hlc`: `HybridLogicalClock { wall_ms: u64, logical: u32, node_id: u64 }`
- `prev_heads`: sorted list of parent `snapshot_id`s known by this device at commit time
- `encrypted_ops`: `XChaCha20-Poly1305` encrypted CRDT delta operations (under `k_snapshot`, AAD = `vault_id || device_id || seq_no_le`)
- `signature`: Ed25519 signature over canonical commit header (`"MVSNAP\x01" || vault_id || device_id || seq_no_le || hlc_bytes || prev_heads_hash || encrypted_ops_blake3`)

**Anti-Rollback Verification Rules:**
1. Reject any snapshot whose `signature` fails strict Ed25519 verification (`verify_strict`) against a trusted `pk_device`.
2. For each `device_id`, track `highest_seen_seq[device_id]`. If a cloud backend returns a head claiming to be the latest snapshot for `device_id` with `seq_no < highest_seen_seq[device_id]` (or a conflicting payload hash for the same `(device_id, seq_no)`), **halt and alert user to potential rollback/equivocation attack**.

---

## 6. Seekable Encrypted Media Streaming

For any media asset `A`:
- `FileKey = HKDF-SHA512(ikm = k_media_master, salt = asset_id(16), info = b"mv:v1:file_key")`
- Asset manifest stores ordered spans: `[(chunk_id, plain_offset, plain_len, cipher_pack_ref)]`.
- To read byte range `[start, end)` of a 2 GB encrypted 4K video:
  1. Binary search `spans` for the chunks intersecting `[start, end)` (`O(log N)`).
  2. Download only those chunk byte ranges (from local LRU cache, FUSE cache, or cloud `get_range`).
  3. Decrypt & verify Poly1305 tag in `MVCH` envelope.
  4. Slice `[local_start..local_end]` and feed directly into `Media3 ExoPlayer` (`VaultMediaDataSource`) or Tauri `mvmedia://` HTTP 206 Partial Content response.

No full-file download and no unencrypted temporary file ever touch disk.

---

## 7. Direct P2P LAN / Hotspot Sync Protocol (`MVP2P1`) & SAS Verification

When CachyOS and Android synchronize directly over local Wi-Fi or a mobile hotspot without any cloud intermediary:

1. **Out-of-Band Pairing (`mvpair://v1`) & 6-Digit SAS**:
   - Peer QR / URI encodes `vault`, `dev`, `name`, `vk` (32-byte Ed25519 verifying key in hex), and `ep` (`ip:port`).
   - Both devices compute an identical 6-digit Short Authentication String (SAS) to defeat MITM:
     ```
     (first, second) = sort_lex(vk_hex_a.lower(), vk_hex_b.lower())
     digest = SHA-256("MVP2P-SAS-V1:" || vault_uuid_lower || ":" || first || ":" || second)
     sas_int = (u32_be(digest[0..4]) & 0x7FFFFFFF) % 1_000_000
     SAS = format("{:03} {:03}", sas_int / 1000, sas_int % 1000)
     ```
2. **Mutual Ephemeral Key Exchange & Vault PSK Binding (`MVP2P1`)**:
   - Both sides generate ephemeral X25519 keys (`StaticSecret` / `PublicKey`) and 32-byte nonces.
   - `InitiatorHello` includes a constant-time verified `BLAKE3_keyed(k_p2p_psk, ...)` tag + Ed25519 signature so unauthenticated LAN scanners are rejected before transcript key agreement.
   - `ResponderHello` & `InitiatorFinish` mutually sign the BLAKE3 transcript hash `H(vault_id || dev_i || eph_i || nonce_i || dev_r || eph_r || nonce_r)` and verify `shared_ecdh.was_contributory()`.
   - Directional session keys `k_i2r`, `k_r2i` are derived via `HKDF-SHA512(salt = transcript_hash, ikm = ecdh_shared || k_p2p_psk, info = b"mv:v1:p2p:i2r" | b"mv:v1:p2p:r2i")`.
3. **Anti-Replay Framed Transport**:
   - Every control message (`0x01`) and binary `MVCH` chunk frame (`0x02`) is encrypted with `XChaCha20-Poly1305`, nonce `[tx_seq_le(8) || random(16)]`, AAD = `b"MVP2P1" || seq_le(8)`, rejecting any out-of-order or replayed sequence number.

