# VaultX — 34 Extra Feature Ideas (beyond the brief)

Scoring 1–5: **U** usefulness · **C** complexity (5=hard) · **S** security risk (5=risky) · **$** support cost · **P** priority (5=top).

| # | Idea | U | C | S | $ | P | Notes / disposition |
|---|---|---|---|---|---|---|---|
| 1 | **Breach-check k-anonymity** (HIBP-style, prefix-only) + offline hash-set import | 5 | 2 | 2 | 1 | 5 | ✅ in M1 |
| 2 | **Password age / rotation reminders** with per-site policy | 4 | 2 | 1 | 2 | 4 | ✅ in audit |
| 3 | **Emergency access** (trusted contact + waiting period, sealed envelope under their key) | 5 | 4 | 5 | 3 | 4 | P2 — design in threat model |
| 4 | **Travel Mode**: pre-decoy vault profile that hides selected safes | 4 | 3 | 3 | 2 | 3 | P2 |
| 5 | **One-time secret sharing** with link self-destruct + view counter (local relay needed) | 5 | 4 | 5 | 4 | 3 | P2 (needs relay) |
| 6 | **Breach monitoring schedule** (opt-in, rate-limited, consent-gated) | 4 | 3 | 4 | 3 | 3 | P2 — consent + rate limit |
| 7 | **Digital will / dead-man switch** (proof-of-life check-ins) | 5 | 5 | 5 | 4 | 3 | P3 |
| 8 | **Passkey manager** (WebAuthn create/store/sync) | 5 | 5 | 3 | 4 | 4 | P2 — platform limits |
| 9 | **Credential rotation runner** (site-by-site guided change) | 4 | 4 | 2 | 3 | 3 | P2 |
| 10 | **SSH agent / key usage CLI** for desktop shell | 4 | 5 | 4 | 4 | 3 | P3 (Tauri phase) |
| 11 | **Git-style diff for note history** | 3 | 2 | 1 | 1 | 3 | ✅ cheap — history view |
| 12 | **Perceptual-hash similar-image search** (aHash/pHash) | 4 | 3 | 1 | 2 | 3 | P3 |
| 13 | **Receipt/OCR inbox** (photo → extracted merchant/amount → auto-tag) | 5 | 5 | 3 | 3 | 3 | P3 (on-device OCR) |
| 14 | **Subscription/asset tracker** (renewal dates, spend dashboard) | 5 | 3 | 2 | 2 | 4 | **add to roadmap M7** — high value, low risk |
| 15 | **Personal data inventory** ("what do they know about me" export aggregator) | 4 | 4 | 1 | 2 | 3 | P2 |
| 16 | **GDPR/CCPA data-request letter generator** from vault data | 3 | 2 | 1 | 1 | 3 | P2 |
| 17 | **Secure local SSO** for LAN services (short-lived token issuance) | 3 | 5 | 5 | 4 | 2 | P3 |
| 18 | **Clipboard history** (encrypted, TTL) | 4 | 3 | 4 | 2 | 3 | P2 |
| 19 | **Anti-phishing**: domain fingerprint per login + warning on lookalike origins | 5 | 3 | 1 | 2 | 5 | **add to M1 audit** |
| 20 | **Usage analytics of own vault** (most used items, stale items, orphaned files) | 3 | 2 | 1 | 1 | 3 | ✅ dashboard widget |
| 21 | **Encrypted Markdown publish** (expiring public read-only link via relay) | 4 | 5 | 4 | 4 | 2 | P3 |
| 22 | **Note-taking quick capture** (global shortcut → plain text → inbox note) | 4 | 2 | 1 | 1 | 4 | PWA shortcut ✅ partial |
| 23 | **PKM spaced-repetition** flashcards from notes | 3 | 3 | 1 | 2 | 2 | P3 |
| 24 | **Local LLM hooks** (Ollama endpoint profiles in AI vault) | 4 | 3 | 2 | 2 | 3 | P2 — fits provider manager |
| 25 | **Prompt eval playground** (compare outputs across models, side-by-side) | 4 | 4 | 2 | 3 | 3 | P3 |
| 26 | **Cost dashboard** for AI providers (parse usage APIs when offered) | 4 | 3 | 3 | 3 | 3 | P2 |
| 27 | **Webhook/automation outbound** (rule → POST to user's endpoint) | 4 | 2 | 4 | 2 | 3 | P2, allowlist domains |
| 28 | **Local file watcher sync** (Syncthing-style folder pairing) | 5 | 5 | 3 | 4 | 3 | P3 (desktop shell) |
| 29 | **Storage quota predictor** (growth trend → backup capacity warning) | 3 | 2 | 1 | 1 | 3 | ✅ storage health |
| 30 | **Encrypted Diaries / mood journal** as a note type | 3 | 2 | 1 | 1 | 3 | P2 |
| 31 | **Address-book of people** linked to logins/notes (relations like Anytype) | 4 | 3 | 2 | 2 | 3 | P2 |
| 32 | **Browser session/cookie vault** (store session cookies E2EE) | 3 | 5 | 5 | 4 | 2 | P3 |
| 33 | **Offline map tiles + geo search** for photos | 4 | 5 | 2 | 4 | 3 | P3 |
| 34 | **Vault portability score** ("can I leave? export completeness" checker) | 4 | 2 | 1 | 1 | 4 | ✅ export audit |

**Selected into roadmap:** #1, #2, #11, #14, #19, #20, #22, #29, #34 (this iteration) · #3, #8, #15, #16, #24, #26, #31 (P2) · rest parked with scores above.
