# VaultX — Market Research (2026)

> Sources are cited inline. Research informs architecture decisions in `02-architecture.md`.
> Products listed in the brief were studied plus additional ones identified during research.

## 1. Password managers

| Product | Price (annual) | Standout features | Weaknesses VaultX can exploit |
|---|---|---|---|
| **1Password** | $35.88 individual | Secret Key (128-bit entropy device secret) + master password; best passkey UX (sync <6 s); Watchtower (reused/weak/breached audit); Travel Mode; Emergency Kit; 1 GB attachments | Closed source; no free tier; no self-hosting; no TOTP in base tier |
| **Bitwarden Premium** | $10 individual | Open source (GPL-3.0), self-hostable (Vaultwarden); AES-256-CBC + PBKDF2/Argon2id (configurable to 2M iterations); built-in TOTP; vault-health reports; 5 GB encrypted storage; emergency access (View/Takeover) | UI less polished; passkey create/use not in web vault; CSV export silently drops item types |
| **Proton Pass Plus** | $29.88 | Unlimited hide-my-email aliases (SimpleLogin); E2EE everywhere; open source + audits; 3 vaults free / unlimited paid; TOTP free (3 items) | Newer; aliasing is its only real moat; limited file storage |
| **KeePassXC** | free | Fully local, KeePass format, YubiKey challenge-response | Desktop-only, weak sync story, dated UX |
| **Dashlane / NordPass** | $30–60 | VPN bundling, dark-web monitoring, password changers | Proprietary, subscriptions, no local-first option |

**Key takeaways (from research [1][3][4][5]):**
- Passkeys crossed the tipping point in late 2025 — a modern vault **must** be a passkey manager (P2 for VaultX: WebAuthn API is implementable, but cross-device sync of passkey private keys needs platform authenticator APIs; status honestly tracked).
- The Credential Exchange Protocol (CXP, iOS 26+/Android 14+) lets passkeys move between managers — VaultX import path should reserve a slot for it (P3).
- 1Password's Secret Key model (device secret layered on master password) is worth adopting: **VaultX device key** — a random 256-bit secret generated at vault creation, stored only on device, mixed into KDF (defense against offline brute-force of stolen *server* envelopes). Optional on first device, required when sync is enabled.
- Watchtower-style audit is expected baseline: weak/reused/breached detection must be **real computation**, not decoration (user rule §16).
- Export asymmetry is an industry-wide pain: CSV drops types, passkeys don't export. VaultX needs a **lossless encrypted export + documented open format** (see `06-backup-format.md`).

## 2. Notes / knowledge bases

| Product | Strengths | Gaps |
|---|---|---|
| **Obsidian** | Local plain Markdown, `[[wikilinks]]`, backlinks panel with context, graph view, canvas, 9,500+ plugins, Dataview queries | Sync paid; graph unusable past ~500 notes without filters; no encryption by default |
| **Notion** | Databases w/ table/board/calendar views, relational links, infinite nesting, templates | Cloud-only (no local-first), no graph, no E2EE, AI costs extra |
| **Anytype** | Object types + relations, E2EE P2P sync, graph with filters, local-first | Complexity; sync now partly paid; mobile lacks graph |
| **Standard Notes** | E2EE, extensible editors, long-term stability | Plain by default, weak interlinking vs Obsidian |
| **Joplin** | Markdown + E2EE sync, cheap | Sync is bolt-on; no graph |

**Takeaways [6][7]:** Obsidian's backlinks-with-context and filterable graph are the bar. Notion's DB views (kanban/calendar/table) are the bar for structure. VaultX knowledge base = Markdown-first + `[[links]]` + backlinks panel + **filterable** graph + lightweight DB views (kanban via note status property) — all client-side indexed, encrypted at rest.

## 3. Photos & files

| Product | Strengths | Gaps |
|---|---|---|
| **Immich** (108K★) | CLIP semantic search, face recognition (InsightFace), OCR, map, RAW, workflows/automation triggers, HLS transcoding, mobile background backup | **Not E2EE** — server reads everything; needs 6–8 GB RAM host |
| **Ente Photos** | Zero-knowledge E2EE (Argon2id + XChaCha20-Poly1305), on-device MobileCLIP + MobileFaceNet, audits by Cure53/Fallible | Hosted plans only 10 GB free; smaller feature surface than Immich |
| **Google Drive / Dropbox / MEGA** | Polished sync, versions, sharing, previews | No E2EE (Dropbox/Drive), per-file versioning limited, siloed |
| **Eagle** | Best-in-class local asset manager: tags, smart folders, duplicates, color labels, bulk edit | Local-only, no sync, paid |
| **Raindrop.io / Pocket** | Clipping, collections, full-text search, browser extensions | Siloed, not private |

**Takeaways [8][9]:**
- E2EE photo libraries are viable (Ente proves it): on-device ML, encrypted blobs server-side. VaultX photos: E2EE by construction; **local** face/OCR/CLIP are P3 (needs WASM models, large downloads) — P1 delivers gallery/albums/timeline/duplicates/metadata search with real functionality.
- Immich "Workflows" (trigger→filter→action) validate the Automation Engine design in §8 of the brief.
- Eagle's smart folders + bulk operations + duplicate detection are the bar for the Ultra File Manager.

## 4. Cloud, sync, security architecture

**Takeaways [10][11][12][13][14]:**
- Consensus zero-knowledge pattern: **master password → KDF (Argon2id/PBKDF2) → KEK → wraps random 256-bit DEK**; changing master password re-wraps 32 bytes, never re-encrypts items.
- AES-256-GCM with unique 96-bit nonce per write, AAD binding (format version, vault ID, item ID, revision) — reject tampered/truncated envelopes (fail closed).
- KDF: Argon2id preferred industry-wide but needs WASM in browser; pure-JS PBKDF2/scrypt trade-offs documented in [13]: **native PBKDF2 runs as compiled code; pure-JS Argon2 does fewer iterations/s than PBKDF2 at equal wall-clock**. VaultX decision: default **scrypt (pure TS, RFC 7914, memory-hard)** with benchmarked params + native **PBKDF2-SHA256 (Web Crypto)** alternative; pluggable KDF registry so WASM Argon2id drops in later without format change (P2).
- Sync safety: optimistic concurrency (revision/MD5), tombstones, 3-way merge, conflict copies never silently clobber [14].
- Signed manifests catch server-side hide/alter/rollback attacks [12]; replay of *older complete state* to a fresh device remains a known limit — document it honestly.
- Zero-knowledge caveat that must be documented, not hidden: **a compromised server can serve malicious JS**. Mitigations: strict CSP, no third-party scripts, reproducible builds (P2), native desktop client long-term.

## 5. Automation / search / launcher

- **Raycast/Alfred**: command palette as the primary interface — VaultX global Ctrl/Cmd-K palette with actions across all modules is P1.
- **Syncthing/Nextcloud**: peer/sync reliability patterns — VaultX sync is envelope-based (E2EE blob + 3-way merge), providers pluggable (WebDAV first, then S3/B2/Drive/Dropbox/MEGA via OAuth — P2, requires registered OAuth clients, cost: none for dev tier).
- **Tailscale**: out of scope for v1, but WebDAV provider allows pointing VaultX at a self-hosted Nextcloud behind Tailscale — document as recommended private-sync topology.

## 6. Additional products researched (beyond the brief)

- **Vaultwarden** (Rust Bitwarden server): reference for self-hosting footprint.
- **Kopia / restic / Borg**: backup design — content-addressed chunks, encrypted manifests, restore verification → shaped `06-backup-format.md`.
- **Picocrypt / Cryptomator**: simple audited formats; Cryptomator's per-file random names inspire VaultX file-ID randomization.
- **HIBP k-anonymity**: breach checking must send only a 5-char SHA-1 prefix; VaultX implements it client-side with **explicit consent** and an offline hash-set import alternative (no network dependency).

## 7. Pricing gap VaultX targets

Replacing: 1Password ($36/yr) + Proton Pass ($30/yr) + Obsidian Sync ($50/yr? $4/mo) + Ente/Immich hosting + Raindrop Pro ($28/yr) + Pocket Premium ($50/yr) ≈ **$150–250/yr** of subscriptions for a single-user, self-controlled vault.

---
Sources:
1. https://buyingnerd.com/password-managers-after-lastpass-fallout-2026/
2. https://pandromeda.com/security/bitwarden-vs-1password-vs-proton-pass-prices-and-features-compared
3. https://www.itechguides.com/8-best-password-managers-2025-tested-and-reviewed/
4. https://www.zdnet.com/tech/1password-password-manager-alternatives-proton-pass-bitwarden-switching/
5. https://workifylab.com/best-password-managers-2026/
6. https://listicler.com/best/note-taking-apps-bidirectional-linking
7. https://brndle.com/free-note-apps/
8. https://contabo.com/blog/immich-vs-photoprism-ente/
9. https://ente.com/compare/ente-vs-immich/
10. https://github.com/Akitha-Chanupama/Aegis-Vault
11. https://github.com/nikola93kg/pass-manager
12. https://github.com/aditya-pavale/Zero-Knowledge-Password-Management-System-with-Symmetric-Encryption-RSA-Sharing-and-Signatures
13. https://github.com/zeerooz/SecureVault
14. https://github.com/adhes14/secrets
