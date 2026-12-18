# VaultX — Architecture

## 1. Design principles

1. **Zero-knowledge / local-first**: all content is encrypted client-side before it touches any storage or sync target. The app is fully usable offline. No server is required for the core product.
2. **Modular monolith, not a big ball of mud**: independent packages with explicit interfaces (`crypto` → `vault` → `services` → `web`). Nothing in `crypto` knows about items; nothing in `vault` knows about React.
3. **Real functionality only** (user rule §16): every feature ships as either `implemented + tested`, or it is explicitly marked `planned` with its limitation. No decorative UI.
4. **Fail closed**: tampered/truncated/wrong-version envelopes are rejected with clear recovery messaging. Never silently downgrade KDF parameters (floor enforcement client-side).
5. **Pluggable where standards exist** (KDF, storage providers, importers) and **self-contained where they don't** (backup format).

## 2. Repository layout

```
MeshVault/
├── docs/                    # research, architecture, roadmap, specs (this folder)
├── packages/
│   ├── crypto/              # @vaultx/crypto   — KDF, AEAD, key hierarchy, TOTP, generators, breach check
│   ├── vault/               # @vaultx/vault    — data model, CRUD, history, trash, audit, import/export
│   └── services/            # @vaultx/services — search index, automation engine, backup, 3-way sync merge, file store
└── apps/
    └── web/                 # @vaultx/web      — React + Vite PWA (the product UI)
```

Dependency rule (enforced by review): `web → services → vault → crypto`. No reverse imports, no cycles.

## 3. Cryptographic design

```
master password ─┐
device key (opt) ─┤→ KDF(salt, params) ─→ KEK ─┐
                                                 ├─ AES-256-GCM wrap ─→ wrappedDEK (stored)
random 256-bit DEK ─────────────────────────────┘        │
        │                                                │
        ├─ HKDF("vault-items:v1")  → item key           │
        ├─ HKDF("files:v1")        → file key           │
        ├─ HKDF("search-index:v1") → index key          │
        └─ HKDF("backup:v1")       → backup key
```

- **KDF registry**: `scrypt` (pure TS, RFC 7914, default — memory-hard, benchmarked to ~0.5–1.5 s unlock) and `pbkdf2-sha256` (Web Crypto native, ≥600k iterations). Registry allows adding `argon2id` (WASM) without a format bump. KDF floor: scrypt N≥2^14, PBKDF2≥600,000 — client rejects weaker params even if present in a stored envelope.
- **AEAD**: AES-256-GCM, fresh random 96-bit nonce per encryption, AAD binds `formatVersion | vaultId | objectId | revision` so ciphertext cannot be moved/renumbered/replayed within a vault.
- **Key separation**: distinct HKDF-derived keys per purpose; item ciphertext never re-used under the file key.
- **Envelope format v1** (all stored blobs):
  ```json
  { "v":1, "alg":"A256GCM", "kid":"<base64url key-derivation salt-id>",
    "iv":"<base64url 12B>", "aad":"<base64url>", "ct":"<base64url>" }
  ```
- **Master password change** = re-wrap DEK (32 bytes) under new KEK. Items untouched.
- **Vault audit** verifies: KDF params ≥ floor, envelope consistency, nonce uniqueness in stored metadata, weak/reused password health (computed, not claimed).

## 4. Data model (vault package)

- **Vault** = named safe (`Personal`, `Work`, `AI`, `Finance`, `Projects`, custom) → items.
- **Item types**: `login`, `note`, `card`, `identity`, `totp`, `api_key`, `ssh_key`, `certificate`, `backup_codes`, `passkey` (metadata store), `custom` (user-defined field schema).
- Every item: `id`, `rev`, `updatedAt`, `tags[]`, `favorite`, `fields[]` (typed: password/secret/text/url/date/hidden), `history[]` (ring buffer of previous encrypted-field snapshots), `deletedAt` (tombstone for sync/trash).
- Custom types = item type + user field template; templates = preset field sets.
- All of the above live inside one **encrypted vault document** (items are encrypted individually under the item key so sync can move single items later; v1 stores the document as one envelope, item-level envelopes reserved in format v2 — documented honestly).

## 5. Services layer

| Service | Responsibility | Key design |
|---|---|---|
| `search` | Global search over decrypted-in-memory objects | Inverted index (bigram+token), field weights, filters (type/date/size/tag), saved queries, history; rebuilt from ciphertext after unlock; **never persisted in plaintext** |
| `automation` | IF condition → THEN action | Pure rule evaluator; triggers: `item.created/updated/deleted`, `file.uploaded`, `tag.added`, `vault.unlocked`, `schedule.tick`; actions: add tag, notify, create backup, suggest category, re-run sync, block; execution log with error capture; rules stored in encrypted vault doc |
| `backup` | `.vxbackup` container (see `06-backup-format.md`) | Independent format, decryptable by a standalone script; incremental chains + full snapshots; SHA-256 manifest verification + restore-test |
| `sync` | Merge local/remote/base states | 3-way merge: added/edited/deleted per UUID, tombstones propagate, concurrent edits → newer primary + flagged **conflict copy** (never silent data loss); optimistic concurrency via `rev` |
| `files` | Content-addressed encrypted file store | Chunked (4 MiB) AES-GCM under file key; local dedup by SHA-256 of plaintext (local index only — never leaves device unencrypted); versions = new chunk set; trash with retention |

## 6. Web app (presentation)

- React 19 + Vite + TypeScript, hand-rolled design system (CSS custom properties; dark/light/system themes; accent palettes).
- State: tiny external store (`useSyncExternalStore`) — no heavy state lib.
- Storage: **IndexedDB** (vault envelope, file blobs, settings, security log). Memory-only session keys; nothing sensitive in `localStorage`.
- Global UX: Ctrl/Cmd-K command palette, keyboard shortcuts, context menus, skeleton loading, optimistic updates, clipboard auto-clear timer, auto-lock idle timer.
- PWA: manifest + service worker (app shell only; vault data never cached by SW beyond IndexedDB the app owns).

## 7. Technology stack & rationale

| Choice | Why | Rejected alternative |
|---|---|---|
| TypeScript, ESM, npm workspaces | one language across core+UI; zero extra tooling | monorepo tools (turbo/nx) — overkill now |
| Web Crypto (global in Node 22 + browsers) | native AES-GCM/HKDF/PBKDF2/HMAC; audited by platform | node-only `crypto` — not portable to browser |
| scrypt pure TS + PBKDF2 native | memory-hard default without WASM supply-chain; both validated by RFC test vectors | WASM Argon2id — added later (P2) as pluggable KDF |
| `node:test` for unit tests | zero dev-dependency, runs TS directly (Node ≥22.18 type stripping) | jest/vitest — weight without payoff for pure logic |
| React + Vite, hand-written CSS | premium control over UX, small dependency surface | Tailwind/Next.js — more deps, SSR unnecessary for local-first app |
| IndexedDB | structured encrypted persistence + large blobs | localStorage (size, sync API) |

## 8. Platform strategy (brief §13)

- **P1**: Web app + PWA (works desktop/mobile browsers, installable).
- **P2**: Tauri desktop shells (Win/macOS/Linux — tiny footprint, same TS core), browser extensions (content-script autofill + vault port via native messaging), WebDAV/S3/Drive/Dropbox/MEGA sync providers.
- **P3**: Capacitor mobile shells, CXP passkey import, MCP/agent integration for AI vault, WebAuthn passkey creation (platform authenticator).

## 9. Security posture (summary — full: `07-threat-model.md`)

Protected against: stolen device-at-rest storage, stolen sync envelope, offline brute force (memory-hard KDF + optional device key), ciphertext tampering/moving (AAD), passive server, sync rollback *to devices that have seen newer state*.
Explicitly **not** protected against: malicious JS served by a compromised origin (inherent to web apps), runtime compromise of an unlocked session, evil-maid with live unlocked browser profile. Mitigations and honest limits are documented, not hidden.
