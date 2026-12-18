# VaultX — Roadmap

Priorities: **P0** = security/workability fundamentals · **P1** = first full release · **P2** = premium advanced · **P3** = experimental.
Status legend is maintained in `04-feature-matrix.md` (updated honestly at each milestone).

## M0 — Foundations (P0) ✅ target: this iteration
- [x] Repo modular architecture (`crypto → vault → services → web`)
- [x] Key hierarchy: KDF (scrypt/PBKDF2) → KEK → DEK → HKDF subkeys, envelope format v1, floor enforcement
- [x] AES-256-GCM AEAD with AAD binding; tamper rejection
- [x] Unit tests: RFC vectors (scrypt, HMAC/TOTP), envelope roundtrips, tamper cases
- [ ] Threat model + backup format specs published (`docs/06,07`)

## M1 — Password Manager Pro Max core (P0/P1)
- [x] Item model: logins, notes, cards, identities, TOTP, API/SSH keys, backup codes, custom types, families/safes, tags, favorites, templates
- [x] CRUD + revision history + trash/restore
- [x] Generators: password / passphrase / PIN / unique login + strength meter (entropy + dictionaries)
- [x] Breach check: local k-anonymity module (explicit consent) + offline hash-set import
- [x] Reused/weak password audit (real computation), security audit report
- [x] TOTP live codes (RFC 6238), clipboard auto-clear, auto-lock, quick copy
- [x] Import: Bitwarden JSON/CSV, 1Password CSV, generic CSV · Export: encrypted `.vxexport` + CSV (with risk warning)
- [ ] Passkeys (WebAuthn create/store) — P2, platform limits documented
- [ ] Browser extension autofill — P2 (separate extension package)

## M2 — Ultra File Manager + Photos (P1)
- [x] Folder tree (unlimited depth), colors, tags, favorites, collections, saved filters
- [x] Multi-select bulk move/rename/tag, context menu, list/grid/table/gallery views
- [x] Content-addressed storage: SHA-256 dedup, chunked encrypted blobs, integrity check
- [x] Versions + restore, trash with retention, resume-friendly uploads (chunk queue)
- [x] Preview: images, text, video, audio (browser-native)
- [ ] Duplicates UI grouping by hash — ✅ (implemented), similar-image search — P3 (perceptual hashing)
- [x] Photos: gallery view, albums, favorites, timeline/calendar grouping, metadata filters
- [ ] Map view, face recognition, OCR, CLIP search — P3 (on-device WASM ML, explicit opt-in)

## M3 — Knowledge Base (P1)
- [x] Markdown editor with `[[wikilinks]]`, backlinks panel, graph view (filterable)
- [x] Note history/versions, tags, favorites, pin, archive, templates
- [x] Full-text local search over notes; export Markdown/HTML
- [ ] DB views (kanban/calendar/table), canvas — P2
- [ ] Import Evernote/Notion — P2 (ENEX/Notion markdown export parsers)

## M4 — AI Vault (P1 storage / P2 network)
- [x] Provider manager, API key vault (field-level secrets), model catalog
- [x] Prompt library with versions, categories, variables, environment profiles
- [x] Usage/rotation reminders, config export/import (JSON)
- [ ] API Playground network calls — P2 (browser CORS; desktop shell enables it) — **status: local draft-mode only, clearly marked**
- [ ] MCP config manager — P3

## M5 — Cloud unification + Sync (P1 local / P2 providers)
- [x] Provider abstraction + 3-way merge engine with tombstones & conflict copies (tested)
- [x] Local-folder provider (File System Access API) — browser-permission dependent
- [ ] WebDAV / S3 / B2 providers — P2 (works against Nextcloud/Tailscale topology)
- [ ] Google Drive / Dropbox / MEGA OAuth — P2 (requires registered OAuth clients)
- [ ] Storage Health Monitor (quota, availability, integrity probe) — P2

## M6 — Automation + Global Search + Security Center (P1)
- [x] Automation engine: triggers/conditions/actions, schedules, enable/disable, manual run, execution log
- [x] Global search + Command Palette (Ctrl/Cmd-K) across all modules, filters, saved queries, history
- [x] Security Center: encryption status, KDF params, audit results, sessions, security log, auto-lock/clipboard settings, backup status — all from real checks
- [x] Backup: `.vxbackup` export/import/verify + restore test (independent decrypt doc)

## M7 — Premium UX polish (P1)
- [x] Dark/light/system themes, accent colors, responsive layout, skeletons, animations
- [x] Customizable dashboard widgets, sidebar collapse
- [ ] PWA install + offline SW hardening — partial (manifest + shell SW)
- [ ] i18n (RU/EN) — P2

## M8 — Platforms & ecosystem (P2/P3)
- Tauri desktop apps · browser extensions (Chrome/Firefox/Edge; Safari needs macOS build tooling) · Capacitor mobile · sync server (optional, E2EE relay) · CXP passkey exchange · reproducible builds · independent security audit

## Dependencies
```
M0 ─┬─> M1 ─┬─> M3
    ├─> M2 ─┤        (M2/M3/M4 independent after M0/M1 model exists)
    ├─> M4 ─┤
    └─> M5 ─┴─> M6 ─> M7 ─> M8
```
Testing gate: every milestone merges only with its unit tests green (`npm test`) and `04-feature-matrix.md` updated.
