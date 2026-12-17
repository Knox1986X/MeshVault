# VaultX Backup Format — `.vxbackup` v1

Design goal (brief §11): **decryptable without a working VaultX server or app** — a documented, self-contained format a future you (or a migration script) can read with only the spec + a crypto library.

## 1. Container layout

A `.vxbackup` file is a binary container:

```
[ 4 magic bytes "VXB1" ][ uint32 LE header length ][ header JSON (UTF-8) ]
[ chunk 0 ciphertext ][ chunk 1 ciphertext ] ... [ chunk N-1 ciphertext ]
[ 32-byte SHA-256 of all bytes above (integrity trailer) ]
```

### Header JSON (plaintext, non-secret metadata only)

```json
{
  "format": "vxbackup",
  "version": 1,
  "createdAt": "2026-12-17T12:00:00.000Z",
  "generator": "VaultX 0.1.0",
  "vaultId": "b64url(16B)",
  "backupType": "full | incremental",
  "baseBackupId": "sha256 of previous full backup header (incremental only)",
  "kdf": { "alg": "scrypt", "salt": "b64url", "N": 16384, "r": 8, "p": 1, "keyLen": 32 },
  "chunking": { "size": 4194304, "count": 12, "plainSizes": [4194304, 4194304, 3145728] },
  "payloadSha256": "b64url — hash of concatenated plaintext payload (pre-encryption)",
  "included": ["vault", "files", "settings", "automation", "notes"]
}
```

- Header contains **no plaintext content** — only KDF parameters, sizes, hashes.
- `payloadSha256` lets a restorer verify full reconstruction even before decrypting chunks.

### Key derivation (independent of the live app)

```
KEK = scrypt(password, kdf.salt, N, r, p, keyLen=32)     # RFC 7914
fileKey = HKDF-SHA256(KEK, salt="vxbackup:v1:" || vaultId, info="chunk-key", 32)
```

### Chunk encryption

- Payload = canonical JSON stream: `{"vault":<vaultDoc>},{"files":[...]}...` serialized once, split into `chunking.size` byte pieces.
- Each chunk `i` encrypted with **AES-256-GCM**, key `fileKey`, nonce = `b64url(random 12B)` stored in header as `nonces[i]`, AAD = `ascii("VXB1") || uint32(i) || uint32(totalChunks)` — binds position, prevents reordering/truncation/splicing.
- All nonces are generated before writing (uniqueness under one key guaranteed).

### Trailer

`SHA-256(entire file minus last 32 bytes)` → detects truncation/corruption of the container itself (redundant with GCM tags but gives a pre-decryption integrity signal).

## 2. Incremental backups

- `backupType: "incremental"` stores only chunks whose plaintext SHA-256 differs from `baseBackupId`'s manifest (content-addressed diff). Header carries `diffManifest: [{path, sha256, chunkIdx}]`.
- Restore of incremental = load base full → apply diff. A broken base chain fails with explicit error (no silent partial restore).

## 3. Restore procedure (pseudocode — portable to any language)

```python
data = read(file)
assert data[:4] == b"VXB1"
hlen = u32le(data[4:8]); header = json(data[8:8+hlen])
assert sha256(data[:-32]) == data[-32:]
body = data[8+hlen:-32]
KEK = scrypt(password, b64url_dec(header.kdf.salt), header.kdf.N, header.kdf.r, header.kdf.p, 32)
key = hkdf_sha256(KEK, info=b"vxbackup:v1:" + b64url_dec(header.vaultId), L=32)
plain = b""
for i in range(header.chunking.count):
    iv = b64url_dec(header.nonces[i])
    aad = b"VXB1" + u32le(i) + u32le(header.chunking.count)
    plain += aes_256_gcm_decrypt(key, iv, body[i*chunk : (i+1)*chunk], aad)
assert sha256(plain) == b64url_dec(header.payloadSha256)
payload = json.loads(plain)   # then migrate per schemaVersion
```

## 4. Migration & portability

- Payload JSON includes `schemaVersion`. Importers must accept older versions and run registered migrations (in `@vaultx/vault`).
- **Export audit** (idea #34): VaultX reports which item types are lossy in CSV (cards, identities, SSH keys, custom fields) and recommends `.vxbackup`/`.vxexport` for full fidelity.
- Cross-app migration: provide Bitwarden-compatible JSON export (interoperable with Vaultwarden/Bitwarden import) — tested.

## 5. Security notes

- Backup password is independent of master password (recommended different); KDF params are stored in header — attacker gets salt+params (standard; strength rests on password entropy + memory-hard KDF).
- Backups are **not** authenticated against a malicious *creator* — verify `generator` and compare `payloadSha256` out-of-band if receiving a backup from someone else.
- Never store the backup password inside the backup or in plaintext settings.
