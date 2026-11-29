# MeshVault

**Zero-knowledge Password Manager + Encrypted Seekable Media Gallery + FUSE3 Drive + Multi-Cloud CRDT Mesh**

MeshVault is engineered from first principles in **Rust (core)** + **Tauri v2 / React (CachyOS Desktop)** + **Kotlin / Jetpack Compose (Android)** so security engineers and power users don't have to compromise between **Bitwarden**, **Cryptomator**, and **encrypted photo galleries**.

---

## Why MeshVault Beats Bitwarden, Cryptomator & SyncGallery

1. **Unified Zero-Knowledge Root of Trust (`meshvault-crypto`)**:
   - **Argon2id** (`64 MiB` desktop / `32 MiB` mobile) + optional **FIDO2 `hmac-secret` / keyfile** -> wraps an independent 256-bit `VaultRootKey` (allowing instant master password rotation without re-encrypting terabytes of photos).
   - **256-bit Checksummed Recovery Key** (`MV1-...`).
   - **HKDF-SHA512** domain-separated subkeys (`k_vault_db`, `k_media_master`, `k_dedup`, `k_cdc_seed`, `k_pack_index`, `k_snapshot`, `k_cloud_escrow`).
   - **Memory safety**: zero GC copies of keys in core; secrets wrapped in `Zeroizing` and never stored in Tauri WebView state.

2. **Solves Cryptomator's Metadata Leakage & Sync Races**:
   - **FastCDC (vault-seeded Gear tables)** + **Vault-Scoped Keyed BLAKE3** chunk IDs: full intra-vault deduplication across CachyOS and Android without leaking file existence across users.
   - **Size-Bucket Padding + `MVPK` Pack Containers**: bundles small files, password deltas, and thumbnails into 64 KiB-aligned encrypted packs so Google Drive / Dropbox don't see 50,000 tiny `.c9r` files or hit API rate limits.
   - **Ed25519 Signed Immutable Snapshot DAG (`mvsnap`)**: every device signs commits with monotonic `seq_no` and `HlcTimestamp` — detecting and rejecting cloud rollback or equivocation attacks.

3. **Solves Bitwarden's Server Dependency & Whole-Item Overwrites**:
   - **Serverless Multi-Cloud Mesh**: sync seamlessly across **Google Drive**, **Dropbox**, **WebDAV** (Nextcloud, Yandex.Disk, Koofr, Hetzner), **S3** (Backblaze B2, Cloudflare R2, MinIO), **Local/Syncthing**, and **TeraBox** (WebDAV bridge or experimental direct adapter).
   - **Tiered Replication Policy**: replicate **Hot** data (passwords, `mvsnap` deltas, micro-thumbnails) across Google Drive + Dropbox while offloading **Cold** 4K video chunks to TeraBox 1TB / Backblaze B2 / local NAS.
   - **Field-Level HLC LWW-CRDT + Kleppmann Tree-Move CRDT**: concurrent offline edits on CachyOS and Android merge per-field without losing TOTP/notes or creating cyclic folders.

4. **Solves Encrypted Gallery Buffering (`mvmedia://` & `Media3 ExoPlayer`)**:
   - Inline encrypted micro-thumbnails render galleries immediately offline.
   - `O(log N)` chunk span resolution downloads & decrypts **only the intersecting 1 MiB `MVCH` chunks** when scrubbing inside a 2 GB encrypted 4K video.

5. **First-Class CachyOS & Android Integration**:
   - **Direct P2P LAN / Hotspot Sync (`MVP2P1`)**: zero-cloud Wi-Fi sync between CachyOS and Android using mDNS discovery (`_meshvault._tcp.`), `mvpair://v1` QR pairing with 6-digit SAS anti-MITM confirmation, ephemeral X25519 forward secrecy, Ed25519 mutual verification, and vault PSK binding — syncing both passwords and encrypted media chunks directly.
   - **CachyOS**: Native **FUSE3** encrypted drive (`meshvault mount`), **Wayland `wl-copy --sensitive`** with 25-second auto-clear, native **SSH Agent (`SSH_AUTH_SOCK`)**, OAuth2 PKCE helper, offline password/phishing auditor, Arch `PKGBUILD` + `systemd --user` unit.
   - **Android**: **Jetpack Compose (Material 3)**, **StrongBox `BiometricPrompt`**, **Inline Anti-Phishing `AutofillService`** (eTLD+1, HTTP downgrade & Punycode checks, auto-2FA clipboard), **Android 14+ `CredentialProviderService`** passkey integration, **Chrome Custom Tabs OAuth2 PKCE**, **`WorkManager` photo+video backup** with quorum-verified **Smart Free-Up-Space**, **`Media3 ExoPlayer`** encrypted range streaming + LRU thumbnail cache, `FLAG_SECURE` + `IS_SENSITIVE` clipboard.

---

## Repository Layout

- [`docs/CRYPTO_SPEC.md`](docs/CRYPTO_SPEC.md) — Formal binary envelopes (`MVCH`, `MVPK`, `MVSNAP`) & KDF spec
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Threat model, CRDTs & comparison matrix
- [`docs/CACHYOS_AND_ANDROID_SETUP.md`](docs/CACHYOS_AND_ANDROID_SETUP.md) — Build & packaging instructions
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — Пошаговая шпаргалка запуска (CachyOS CLI/FUSE3/SSH + Android Passkeys/Autofill/P2P)
- [`spec/test-vectors/v1_golden_vectors.json`](spec/test-vectors/v1_golden_vectors.json) — Golden KAT vectors
- [`tools/verify_spec.py`](tools/verify_spec.py) — Independent Python reference crypto verifier
- [`crates/meshvault-crypto`](crates/meshvault-crypto) — Argon2id, HKDF-SHA512, XChaCha20-Poly1305, FastCDC, Keyed BLAKE3, MVPK, Ed25519
- [`crates/meshvault-vault`](crates/meshvault-vault) — HLC, Field-level & Tree-Move CRDT, RFC 6238 TOTP, Offline Security Audit, SQLite store
- [`crates/meshvault-sync`](crates/meshvault-sync) — Storage backends (Local, GDrive, Dropbox, WebDAV, S3, TeraBox) & `MeshRouter`
- [`crates/meshvault-ffi`](crates/meshvault-ffi) — UniFFI proc-macro bindings for Android
- [`crates/meshvault-fuse`](crates/meshvault-fuse) — Linux FUSE3 virtual drive
- [`crates/meshvault-cli`](crates/meshvault-cli) — CLI tool (`init`, `pw`, `audit`, `import`, `sync`, `mount`)
- [`apps/desktop`](apps/desktop) — Tauri v2 + React/TypeScript CachyOS desktop app
- [`apps/android`](apps/android) — Kotlin + Jetpack Compose Android app
- [`packaging/cachyos`](packaging/cachyos) — Arch/CachyOS `PKGBUILD`, `.desktop`, `systemd` unit
