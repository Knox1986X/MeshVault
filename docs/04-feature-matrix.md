# VaultX — Feature Matrix (honest status)

> Rule §16: every feature states **status**, **tests**, **limitations**, **external APIs**, **costs**.
> Legend: ✅ implemented & covered by tests · 🟡 implemented, partially tested / limited ·❌ not implemented (planned stage)
> Last updated: 2026-12-17 (M0–M6 of `03-roadmap.md`).

## Test totals
| Package | Tests | Status |
|---|---|---|
| @vaultx/crypto | 43 | ✅ all green |
| @vaultx/vault | 18 | ✅ all green (incl. schema-versioning) |
| @vaultx/services | 26 | ✅ all green (incl. ZIP writer) |
| @vaultx/web (UI) | 0 automated | 🟡 `tsc --noEmit` 0 errors + `vite build` green + HTTP smoke; **no E2E suite yet** |

Run: `npm test` (root) — **87 tests total** · `npm run build` (root) · `npx tsc --noEmit` (apps/web)

## P0 — Security & workability
| Feature | Status | Tests | Limitations / notes | Ext. API | Cost |
|---|---|---|---|---|---|
| Key hierarchy (password→KEK→DEK→HKDF subkeys) | ✅ | ✅ create/unlock/wrong-pw/device-key | — | no | free |
| scrypt KDF (RFC 7914, pure TS) | ✅ | ✅ RFC vector + OpenSSL oracle + perf | N=2^15 default (~1s unlock); OWASP would prefer 2^17 — documented tradeoff | no | free |
| PBKDF2-SHA256 alternative KDF | ✅ | ✅ floor test + roundtrip | native Web Crypto | no | free |
| Argon2id (WASM) | ❌ P2 | — | pluggable KDF registry ready; needs audited WASM dep | npm | free |
| AES-256-GCM envelopes + AAD binding | ✅ | ✅ tamper/relocate/truncate/wrong-key | item-level envelopes deferred to schema v2 | no | free |
| KDF floor enforcement (client-side) | ✅ | ✅ weak params rejected | — | no | free |
| Device key (1P-style Secret Key analog) | ✅ | ✅ required-on-unlock + wrong key | stored locally, never synced | no | free |
| Master password change (re-wrap DEK) | ✅ | ✅ preserves DEK | — | no | free |
| Auto-lock / lock-on-blur / activity timer | ✅ | ❌ UI not e2e-tested | — | no | free |
| Clipboard auto-clear | ✅ | ❌ | browser permission dependent | no | free |
| Encrypted persistence (IndexedDB) | ✅ | ✅ envelope logic; storage via app | no localStorage secrets | no | free |
| Threat model + backup spec docs | ✅ | — | docs/06, docs/07 | no | free |

## P1 — Password Manager Pro Max
| Feature | Status | Tests | Limitations | Ext. API | Cost |
|---|---|---|---|---|---|
| Item types: login/note/card/identity/totp/api_key/ssh_key/cert/backup_codes/passkey/custom | ✅ | ✅ CRUD tests | passkey = metadata only (see P2) | no | free |
| Safes (Personal/Work/AI/Finance/Projects/custom) | ✅ | ✅ guards | — | no | free |
| Tags, favorites, search all fields | ✅ | ✅ + search tests | — | no | free |
| Revision history (ring buffer 25) | ✅ | ✅ | stored inside encrypted doc | no | free |
| Trash + restore + purge | ✅ | ✅ | — | no | free |
| Generators: password/passphrase/PIN/username | ✅ | ✅ RFC-grade randomness tests | 1,244-word list (~10.3 bits/word) | no | free |
| Strength meter (entropy + dictionaries) | ✅ | ✅ weak/strong discrimination | no zxcvbn dependency — custom estimator | no | free |
| Reused / weak / old / empty-secret audit | ✅ | ✅ real computation | “old” uses item.updatedAt as proxy (documented) | no | free |
| Breach check k-anonymity (HIBP-style) | ✅ | ✅ with mock fetcher; prefix-only verified | **live call needs network + consent; not exercised in CI** | pwnedpasswords.com | free |
| Offline breach hash-set import | ✅ (module) | ✅ local-set test | UI import not wired yet | no | free |
| TOTP live codes (RFC 6238) | ✅ | ✅ RFC vectors | QR code rendering not implemented (manual base32 entry) | no | free |
| Import: Bitwarden JSON / CSV / 1Password CSV | ✅ | ✅ roundtrip | exotic field types may map generically | no | free |
| Export: Bitwarden JSON / CSV (with risk warning) | ✅ | ✅ + warning const | CSV lossy — warned | no | free |
| Encrypted .vxexport (own password) | ✅ | ✅ roundtrip + no-plaintext-leak test | — | no | free |
| Passkeys (WebAuthn create/store) | ❌ P2 | — | platform authenticator APIs needed | WebAuthn | free |
| Browser extension autofill (Chrome/FF/Edge) | ❌ P2 | — | separate extension package; Safari needs macOS | — | free |
| Emergency access / sharing | ❌ P2/P3 | — | needs key-exchange design (see threat model) | — | — |

## P1 — Ultra File Manager & Photos
| Feature | Status | Tests | Limitations | Ext. API | Cost |
|---|---|---|---|---|---|
| Folder tree (unlimited depth) + colors + albums | ✅ | ✅ cascade delete | — | no | free |
| Upload: chunked AES-GCM parts (4 MiB), integrity | ✅ | ✅ tamper/reorder/wrong-id rejected | single-device local store | no | free |
| SHA-256 dedup (local index) | ✅ | ✅ skip-on-identical + dup groups | hash never leaves device | no | free |
| Versions + restore | ✅ (meta) | ✅ addFileVersion path | version *content* kept as blob sets | no | free |
| Trash with 30-day retention + purge | ✅ | ✅ purgeExpired | — | no | free |
| Views: list / grid / gallery | ✅ | 🟡 list verified on device (TECNO Spark Go 2024); grid/gallery build+tsc only | table view = list mode | no | free |
| Bulk select, move, tag, trash | ✅ | ❌ UI | — | no | free |
| Preview: image/video/audio/text/pdf | ✅ | ❌ UI | decrypts to object URL in memory | no | free |
| Download (decrypt → save) | ✅ | ❌ UI | — | no | free |
| Drag & drop upload | ✅ | ❌ UI | — | no | free |
| Photos: gallery, albums, favorites, timeline sort | ✅ | ❌ device UI | calendar & map views ❌ P2/P3 | no | free |
| Gallery v2: date-group timeline + full-screen lightbox (swipe/←→/Esc, videos) | ✅ v0.2.3 | ❌ device UI | LRU decrypt cache (48 object URLs), 4-way concurrent decrypt; no face/place grouping | no | free |
| Folder export → ZIP (recursive: subfolders + files) | ✅ v0.2.3 | ✅ 5 ZIP unit tests (CRC-32 vector, roundtrip, unicode paths, guards) | **plaintext by design** — modal warns + requires ack checkbox; store-only (no deflate), no ZIP64 (>65 535 entries / >4 GiB throws) | no | free |
| Similar-image search (pHash) | ❌ P3 | — | needs perceptual hash impl | no | free |
| Face recognition / OCR / CLIP search | ❌ P3 | — | on-device WASM ML + model downloads; opt-in only | model CDN | free |
| EXIF metadata editor | ❌ P2 | — | EXIF read partial (dimensions/lastModified) | no | free |
| Archive/unarchive (zip) | 🟡 export only | ✅ ZIP writer tests | import-from-zip ❌; writer is store-only (no deflate) | no | free |
| Resume interrupted uploads | 🟡 partial | — | per-part queue persists until page close; cross-reload resume ❌ | no | free |

## P1 — Knowledge base
| Feature | Status | Tests | Limitations | Ext. API | Cost |
|---|---|---|---|---|---|
| Markdown editor + [[wikilinks]] | ✅ | ✅ link extraction | plain textarea (no WYSIWYG/block editor yet) | no | free |
| Backlinks with context | ✅ | ✅ | title-based resolution | no | free |
| Graph view (filterable, canvas) | ✅ | ✅ edges computation; render ❌ e2e | force layout is lightweight | no | free |
| Note history + restore | ✅ | ✅ | — | no | free |
| Templates (meeting/decision/runbook) | ✅ | ✅ stored in doc | template *picker* in UI: basic | no | free |
| Export Markdown/HTML | 🟡 | — | copy body manually; file export ❌ | no | free |
| Full-text search of notes | ✅ | ✅ via global search | — | no | free |
| WYSIWYG / block editor / canvas / kanban | ❌ P2 | — | large editor dependency decision pending | no | free |
| Import Evernote (ENEX) / Notion | ❌ P2 | — | parsers not written | no | free |
| PDF export | ❌ P2 | — | print-to-PDF works today (browser) | no | free |

## P1 — AI Vault
| Feature | Status | Tests | Limitations | Ext. API | Cost |
|---|---|---|---|---|---|
| Provider manager (endpoints, docs) | ✅ | ❌ UI | — | no | free |
| API key vault (encrypted items, never logged) | ✅ | ✅ item encryption | — | no | free |
| Prompt library + categories + variables | ✅ | ❌ UI | `{{var}}` auto-detect | no | free |
| Prompt versioning (50-deep) | ✅ | ❌ UI | — | no | free |
| Environment profiles (per-project params) | ✅ | ❌ UI | — | no | free |
| Model catalog | ✅ | ❌ UI | — | no | free |
| Request builder (payload preview, copy) | ✅ | ❌ | **draft mode — no request is sent** | — | free |
| Connection tester (HEAD no-cors) | 🟡 | — | opaque result only; real status codes need desktop shell | target API | free |
| API Playground execution | ❌ P2 | — | browser CORS blocks provider APIs; desktop shell will enable | AI providers | pay-per-use |
| Usage/cost tracker | ❌ P2 | — | needs provider usage APIs | provider APIs | free |
| MCP config manager | ❌ P3 | — | — | — | — |

## P1 — Cloud unification, sync, backup
| Feature | Status | Tests | Limitations | Ext. API | Cost |
|---|---|---|---|---|---|
| 3-way merge (tombstones, conflict copies) | ✅ | ✅ 6 scenarios | engine only — no network transport yet | no | free |
| .vxbackup container (own password, chunked, AAD) | ✅ | ✅ roundtrip/tamper/truncate/4MB+ | **incremental backups ❌ (full only)** | no | free |
| Backup restore verification (pre-decrypt integrity) | ✅ | ✅ | — | no | free |
| Standalone decrypt spec (no VaultX needed) | ✅ | docs/06 | reference pseudocode, not a separate tool yet | no | free |
| Encrypted export .vxexport | ✅ | ✅ | — | no | free |
| Local-folder sync provider | ❌ P2 | — | File System Access API planned | browser FS API | free |
| WebDAV / S3 / B2 / Nextcloud providers | ❌ P2 | — | recommended via Tailscale topology | self-hosted | free |
| Google Drive / Dropbox / MEGA | ❌ P2 | — | **requires registered OAuth clients + review** | OAuth | free tier ok |
| Storage Health Monitor (quota/availability) | ❌ P2 | — | — | provider APIs | free |
| Scheduled automatic backups | ❌ P2 | — | needs backup password caching policy decision | — | — |

## P1 — Automation, search, security center, UX
| Feature | Status | Tests | Limitations | Ext. API | Cost |
|---|---|---|---|---|---|
| Automation engine (triggers/conditions/actions) | ✅ | ✅ 7 tests incl. starter rules | actions are advisory where secrets needed (backup) | no | free |
| Rule editor UI + enable/disable + test + log | ✅ | ❌ UI | visual flow editor = card-based, not node graph | no | free |
| Global search (all modules, client-side index) | ✅ | ✅ incl. Cyrillic + prefix | index memory-only while unlocked | no | free |
| Filters: kind/tag/date/size | ✅ | ✅ | — | no | free |
| Saved queries + history | ✅ | ✅ history; save in UI | — | no | free |
| Command palette (⌘K) + shortcuts (⌘1-4, ⌘L) | ✅ | ❌ UI | — | no | free |
| Security Center: encryption/KDF/audit/log/session | ✅ | ✅ audit + log logic | sessions = this browser only (local-first; no server sessions) | no | free |
| Real security score (no fake rating) | ✅ | ✅ | computed from actual issues | no | free |
| Change master password UI | ✅ | ✅ core | — | no | free |
| Backup create UI (Security Center) | ✅ | ✅ engine | file blobs included as metadata+doc (blob export in container: partial — see note below) | no | free |
| Dark/light/system themes + 6 accents | ✅ | ❌ UI | — | no | free |
| Responsive/mobile layout | 🟡 | ❌ | sidebar drawer pattern; not device-tested | no | free |
| Skeletons, toasts, animations | ✅ | ❌ UI | — | no | free |
| PWA (manifest + shell SW) | ✅ | ❌ | SW registers in prod builds only; offline = app shell (data already local) | no | free |

**Backup blob honesty note:** the current `.vxbackup` container includes the full vault document (items, notes, file *metadata*, automation, AI vault) and supports file blobs in its payload format, but the Security Center button exports doc-only today; exporting all decrypted file blobs into one container is wired in the format, UI wiring for "include files" is P2.

## Updates & versioning
| Feature | Status | Tests | Limitations | Ext. API | Cost |
|---|---|---|---|---|---|
| Data schema versioning (`loadVaultDoc`) | ✅ | 5 tests: newer-build data **fails closed** with a clear message, damaged containers repaired, garbage rejected | deep per-field validation not performed (container-level only) | no | free |
| Semver compare for release tags | ✅ | 3 tests (incl. `v` prefix, prerelease suffix, junk input) | — | no | free |
| PWA auto-update (download → banner → user-accepted reload) | ✅ | logic reviewed; **not e2e-tested** (no browser runner available) | production builds only; hourly update check | no | free |
| Update check in Settings (GitHub Releases, all platforms) | 🟡 implemented | UI paths type-checked; **live network call not exercised in CI** | needs network; 60 req/h unauthenticated per IP | api.github.com | free |
| Signed Tauri updater (AppImage self-update, latest.json) | 🟡 code + CI ready | Rust compile validated by CI; signing activates when `TAURI_SIGNING_PRIVATE_KEY` secret exists (sandbox token got HTTP 403 writing secrets — see UPDATER-SETUP.txt) | unsigned builds until secret is set; deb package not self-updating (AppImage only) | GitHub Releases | free |
| Android update guidance | 🟡 | — | sideloaded APKs cannot silent-install (Android security) — app detects releases and opens the download page | api.github.com | free |
| Stable APK signing key | 🟡 ready | CI decodes PKCS12 from `ANDROID_KEYSTORE_B64` secret, `apksigner verify` step added | **secret not set yet** (sandbox token has HTTP 403 on secrets) — until then each CI APK has an ephemeral key and cannot update a previous install; setup: UPDATER-SETUP.txt | GitHub secrets | free |

## Platform shells
| Target | Status | Tests | Limitations | Ext. API | Cost |
|---|---|---|---|---|---|
| Web PWA (installable) | ✅ | build + tsc + HTTP smoke | SW registers in prod builds | no | free |
| Android app (Capacitor 8) | ✅ built by CI | GitHub Actions green (gradle + `apksigner verify` + SHA-256 annotation per build); APK artifact uploaded | **installed & running on a real device — user-verified on TECNO Spark Go 2024 (HiOS, Android 14) with screenshots**; in-place *updates* still need the stable signing secret; signed **release** build when `ANDROID_KEYSTORE_B64` secret exists, ephemeral debug otherwise; `allowBackup=false`, HTTPS scheme; local build: `npm run android:apk -w @vaultx/web` | Android SDK on CI (preinstalled) | free |
| Linux desktop — Rust/Tauri v2 (`apps/desktop-tauri`) | ✅ built by CI | GitHub Actions job green: `.deb` + `.AppImage` artifacts | **binaries not run on a target machine yet**; no plugins (core:default only), strict CSP; source is ~40 lines of Rust around the tested web build | none | free |
| Linux desktop — pywebview (`apps/desktop/launch.py`) | 🟡 delivered | syntax-checked; pywebview resolvable from PyPI; window not opened in sandbox (no display) | needs GTK WebKit (`gir1.2-webkit2-4.1`) or Qt backend | none | free |
| CI (`.github/workflows/build.yml`) | ✅ | test job (87 tests incl. version-consistency guard) + APK + Tauri bundles all green on push | artifacts retained 14 days; runs only on the working branch + manual dispatch | GitHub Actions | free tier |
| iOS app | ❌ P3 | — | needs macOS + Xcode (Tauri icons pre-generated) | — | — |

## P2/P3 — Not implemented (explicitly)
Passkey creation · browser extensions · desktop (Tauri) · mobile shells · Google/Dropbox/MEGA/OneDrive/iCloud sync · WebDAV provider · incremental backups · Emergency access · Travel Mode · encrypted sharing links · face/OCR/CLIP · map view · calendar view · kanban/canvas DB views · ENEX/Notion import · i18n (RU/EN) · usage tracker · MCP manager · reproducible builds · independent audit.

## Costs summary
- **Runtime costs: $0.** No paid APIs required for any implemented feature.
- Breach check: free HIBP range API (network required, consent-gated).
- Future AI playground: pay-per-use to chosen providers (user's own keys).
- Future OAuth sync: free tiers sufficient (Google 15 GB, Dropbox 2 GB, MEGA 20 GB).
