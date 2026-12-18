# VaultX — Personal Digital Safe

**One encrypted home for passwords, files, photos, notes, knowledge, AI configs and backups.**
Zero-knowledge · local-first · modular · open formats.

> Status: **foundation release (M0–M6)** — see the honest [feature matrix](docs/04-feature-matrix.md).
> Every claim below maps to tested code or is explicitly marked as planned.

## What works today

| Module | Highlights |
|---|---|
| 🔐 **Password vault** | 11 item types (logins, TOTP, API/SSH keys, cards, identities, backup codes, passkeys-metadata, custom) · safes (Personal/Work/AI/Finance/Projects) · tags · favorites · revision history · trash · generators (password/passphrase 1,244-word list/PIN/username) · live RFC-6238 TOTP · real weak/reused/old audit · k-anonymity breach check with consent · Bitwarden/1Password/CSV import · Bitwarden JSON + encrypted `.vxexport` export |
| 📁 **Files & photos** | unlimited folder depth · albums · drag & drop · 4 MiB encrypted parts (AES-256-GCM, position-bound AAD) · SHA-256 dedup · versions · 30-day trash · bulk move/tag/trash · list/grid/gallery views · image/video/audio/text/PDF preview · duplicate groups |
| 📝 **Notes & wiki** | Markdown · `[[wikilinks]]` · backlinks with context · interactive knowledge graph · templates · history/restore · pin/favorite/archive |
| 🤖 **AI vault** | providers · API keys as encrypted items (never logged) · prompt library with `{{variables}}` and version history · environment profiles · model catalog · request builder (honest draft mode) |
| ⚡ **Automation** | IF trigger + conditions → actions · starter rules · per-rule test · execution log |
| 🔍 **Global search** | client-side inverted index over all modules · prefix + Cyrillic · kind/tag/date/size filters · saved queries · history · ⌘K command palette |
| 🛡️ **Security center** | real audit score (no fake ratings) · KDF/encryption status · consent-gated breach check · security log · change master password · `.vxbackup` encrypted backup with pre-decrypt integrity verification |
| 🎨 **Premium UX** | dark/light/system · 6 accents · responsive · skeletons · toasts · auto-lock · clipboard auto-clear · PWA manifest + shell service worker |

## Architecture

```
apps/web (React 19 + Vite PWA)
   └── packages/services   search · automation · .vxbackup · 3-way sync merge · file store
         └── packages/vault   data model · CRUD/history/trash · audit · import/export · notes graph
               └── packages/crypto  scrypt/PBKDF2 → KEK → DEK → HKDF · AES-256-GCM · TOTP · generators
```

**Crypto design** (details: [docs/02-architecture.md](docs/02-architecture.md), [docs/07-threat-model.md](docs/07-threat-model.md)):

```
master password (+ optional 256-bit device key, local-only)
   → scrypt N=2^15, r=8, p=1 (RFC 7914, floor-enforced: N≥2^14)  → KEK
   → wraps random 256-bit DEK (AES-256-GCM, AAD-bound)
   → HKDF subkeys: items | files | search-index | backup   (domain separation)
```

- Every stored blob is an envelope `{v, alg, iv, aad, ct}` — tamper, truncation, relocation and rollback-under-mismatched-revision all fail closed.
- Changing the master password re-wraps 32 bytes; items are never re-encrypted.
- Backup container `.vxbackup` is documented in [docs/06-backup-format.md](docs/06-backup-format.md) and decryptable **without VaultX**.

## Quick start

```bash
npm install          # workspace deps (react/vite only — core packages are dependency-free)
npm test             # 77 unit tests across crypto/vault/services
npm run build        # production build of the web app
npm run dev          # http://localhost:5173
```

Requirements: Node ≥ 22.18 (native TS type-stripping for tests). No server, no account, no network needed — data lives encrypted in your browser's IndexedDB.

## Run as a native app

**Linux / Zorin** — Rust/Tauri `.deb`/`.AppImage` from CI artifacts, or `python3 apps/desktop/launch.py` (pywebview) (pywebview window around the same build; see [apps/desktop/README.md](apps/desktop/README.md) for .desktop entry and Electron AppImage option).

Every push to the working branch also runs **GitHub Actions** (`.github/workflows/build.yml`): tests → debug APK → Tauri `.deb`/`.AppImage`, downloadable as artifacts from the Actions tab (14-day retention).

**Android** — Capacitor project in `apps/web/android` (`allowBackup=false`, HTTPS scheme so WebCrypto works). Build the APK on your machine (needs Android SDK):

```bash
npm run build -w @vaultx/web && npx cap sync android
cd apps/web/android && ./gradlew assembleDebug
# → app/build/outputs/apk/debug/app-debug.apk
```

Or open `apps/web/android` in Android Studio and press Run. On-device build was not possible in the dev sandbox (no Android SDK) — see the honest status in docs/04.

## Repository docs

| Doc | Contents |
|---|---|
| [docs/01-research.md](docs/01-research.md) | competitive research: 1Password, Bitwarden, Proton, Obsidian, Notion, Immich, Ente, Eagle… with sources |
| [docs/02-architecture.md](docs/02-architecture.md) | modules, key hierarchy, stack rationale, platform strategy |
| [docs/03-roadmap.md](docs/03-roadmap.md) | milestones M0–M8 with priorities P0–P3 and dependencies |
| [docs/04-feature-matrix.md](docs/04-feature-matrix.md) | **honest per-feature status**: tests, limitations, external APIs, costs |
| [docs/05-extra-ideas.md](docs/05-extra-ideas.md) | 34 additional ideas scored (usefulness/complexity/security/cost/priority) |
| [docs/06-backup-format.md](docs/06-backup-format.md) | `.vxbackup` v1 spec + restore pseudocode (standalone decryption) |
| [docs/07-threat-model.md](docs/07-threat-model.md) | adversaries, invariants (test-enforced), residual risks stated openly |

## Testing philosophy

- **Crypto** is validated against RFC 7914 / RFC 6238 vectors and Node's OpenSSL oracles — never against itself.
- **Audit numbers** come from actual scans; a failing breach API yields *no result*, not a fabricated one.
- **Merges** are proven by scenario tests: tombstones propagate, concurrent edits produce conflict copies, nothing is silently lost.
- The web UI currently has type-check + build coverage but **no E2E suite** — stated openly in the matrix.

## Honest limitations (short list)

Web delivery cannot defend against a compromised origin serving malicious JS (inherent to web apps — mitigations documented) · AI Playground execution needs a desktop shell (CORS) · cloud providers (Drive/Dropbox/MEGA) need registered OAuth clients (P2) · face/OCR/CLIP search are P3 (on-device ML, opt-in) · no post-quantum claims.

## License

Repository content © VaultX project. Research citations belong to their sources (docs/01).
