# MeshVault Architecture

**MeshVault** combines a zero-knowledge **Password & Secrets Manager**, an **Encrypted Media Gallery & Virtual Filesystem**, and a **Multi-Cloud Mesh Sync Engine** into one unified Rust core with native frontends for **CachyOS (Linux)** and **Android**.

---

## 1. Why MeshVault Surpasses Bitwarden, Cryptomator & Encrypted Galleries

| Capability | Bitwarden | Cryptomator | SyncGallery / Ente | **MeshVault** |
|---|---|---|---|---|
| **Password & TOTP / Passkeys / SSH Agent** | Passwords + TOTP (paid/self-host) | None | None | **Full vault + live TOTP + Passkey store + Linux `SSH_AUTH_SOCK` agent + D-Bus Secret Service** |
| **Encrypted File Drive / FUSE Mount** | Attachments only (size-capped) | WebDAV / FUSE | None | **Native Linux FUSE3 (`meshvault-fuse`) + Android document provider** |
| **Encrypted Photo & 4K Video Gallery** | No | Slow folder browse, no thumbs | Photo/video only, single backend | **Inline encrypted micro-thumbs + O(log N) range-seekable 4K video streaming** |
| **Cloud Backend Freedom** | Central Bitwarden / Vaultwarden server required | Single cloud folder per vault | Proprietary server or single S3 | **Serverless multi-cloud mesh: Google Drive + Dropbox + WebDAV + S3 + Local/Syncthing + TeraBox adapter** |
| **Multi-Cloud Redundancy / Tiering** | Manual export | External sync tool needed | Backend-locked | **Policy router: Mirror hot vault/thumbs on Drive + Dropbox; offload cold 4K video to TeraBox/B2/NAS** |
| **Conflict Resolution** | Last-save-wins per item (server) | Cloud `.c9r` conflicted copies | Server-arbitrated | **Field-level HLC LWW-CRDT + Kleppmann Tree-Move CRDT + immutable `mvsnap` DAG** |
| **Metadata & Rate-Limit Protection** | Unencrypted org/folder/size hints | Leaks dir fan-out & file counts (`d/XX/.../*.c9r`), hits Drive/Dropbox rate limits | Varies | **Pack-files (`MVPK`) + size-bucket padding + FastCDC with vault-seeded Gear + Keyed BLAKE3 dedup** |
| **Anti-Rollback Security** | Trusts server state | No signed commit chain | Server-trusted | **Per-device Ed25519 signed monotonic snapshot chain rejects cloud rollback/fork attacks** |
| **Memory Hygiene** | JS/TS/C# managed GC heaps | Java JVM heap (GC copies) | Dart/JS/Go GC | **Rust core with `Zeroizing`, zero secrets in Tauri WebView DOM** |

---

## 2. Workspace Topology

```
crates/
├── meshvault-crypto   # Pure crypto primitives, MVCH/MVPK envelopes, FastCDC, Keyed BLAKE3, Ed25519
├── meshvault-vault    # HLC, Field-level & Tree-Move CRDTs, TOTP, Offline Auditor, Encrypted SQLite store
├── meshvault-sync     # StorageBackend trait, GDrive/Dropbox/WebDAV/S3/Local/TeraBox, Multi-cloud router, DAG sync
├── meshvault-ffi      # UniFFI proc-macro bridge for Android Kotlin
├── meshvault-fuse     # Linux FUSE3 mount for CachyOS
└── meshvault-cli      # CLI, SSH Agent daemon, Wayland wl-copy auto-clear, Secret Service bridge

apps/
├── desktop/           # Tauri v2 (Rust backend + React/TypeScript UI) for CachyOS/Linux
└── android/           # Kotlin + Jetpack Compose + AutofillService + WorkManager + Media3 ExoPlayer

packaging/
└── cachyos/           # Arch/CachyOS PKGBUILD, .desktop, systemd --user daemon
```

---

## 3. Sync & Multi-Cloud Mesh Flow

### 3.1 Write Path (Zero Overwrite Races)
1. User adds a password on CachyOS or takes a photo on Android.
2. `meshvault-vault` creates field-level CRDT operations stamped with `HlcTimestamp`.
3. Media assets are chunked via **FastCDC** (vault-seeded) -> deduplicated via `BLAKE3_keyed(k_dedup)` -> encrypted into `MVCH` envelopes -> small assets & thumbnails bundled into padded `MVPK` pack-files.
4. `meshvault-sync` uploads **immutable packs/chunks first** according to the configured `ReplicationPolicy`:
   - `Hot` tier (snapshots, passwords, micro-thumbnails, preview thumbs): mirrored to **Google Drive + Dropbox**.
   - `Cold` tier (raw 4K video & large archive chunks): replicated to **TeraBox / Backblaze B2 / Local NAS** (and optionally also Drive/Dropbox if `MirrorAll` is selected).
5. Only after chunk/pack durability checks pass does the device publish an immutable, Ed25519-signed `mvsnap` file under `snapshots/<device_id>/<seq_padded>_<id>.mvsnap`.

### 3.2 Read / Merge Path (Conflict-Free Offline Editing)
1. Device lists `snapshots/` prefix on any reachable healthy backend.
2. Downloads unseen `.mvsnap` files, verifies:
   - Ed25519 signature against enrolled device certificate,
   - `seq_no` monotonicity (detects rollback or equivocation!).
3. Decrypts `encrypted_ops` and merges CRDT operations:
   - **Passwords/Secrets**: If Android updated `totp_secret` while CachyOS updated `notes` offline, both field updates merge seamlessly without losing either field!
   - **Virtual Filesystem / Albums**: Kleppmann Tree-Move CRDT guarantees two concurrent `mv dirA dirB` / `mv dirB dirA` operations never create cycles or orphan files.

---

## 4. Security Boundaries

- **Desktop (CachyOS + Tauri v2)**:
  - `VaultRootKey` and all derived keys live exclusively inside Rust `Arc<RwLock<Option<UnlockedVault>>>`.
  - Tauri `tauri.conf.json` enforces `freezePrototype: true` and strict `CSP` blocking all external HTTP connections from the WebView.
  - Media streaming goes through `mvmedia://` custom protocol in Rust with HTTP Range (`206 Partial Content`) support — zero plaintext files are written to `/tmp`.
  - Clipboard copies on Wayland invoke `wl-copy` (or fallback) and automatically clear clipboard contents after configurable timeout (default 25s) only if clipboard hash still matches the copied secret.
- **Android (Kotlin + Compose + UniFFI)**:
  - `BiometricPrompt` unlocks an Android Keystore (`StrongBox` preferred) key wrapping a local fast-unlock envelope.
  - `MeshVaultAutofillService` matches domains strictly via public suffix / eTLD+1 and flags HTTP downgrades or punycode homographs.
  - `MediaBackupWorker` (`WorkManager`) deduplicates camera roll photos via `BLAKE3_keyed` *before* upload, and only deletes local originals in "Free Up Space" mode once the required cloud replication quorum has been verified.
