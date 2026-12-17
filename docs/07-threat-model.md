# VaultX — Threat Model

## 1. Assets

| Asset | Sensitivity |
|---|---|
| Master password / KEK / DEK | critical |
| Vault items (logins, TOTP seeds, API keys, SSH keys, notes) | critical |
| File/photo content, EXIF, album names | high |
| Prompts, AI configs, provider endpoints | high |
| Search index, automation rules, security log | medium (derived/operational) |
| Metadata: item counts, sizes, timestamps, sync envelopes | low–medium (leak = fingerprinting) |

## 2. Adversaries & outcomes

| Adversary | Capability | VaultX defense | Residual risk (honest) |
|---|---|---|---|
| **Thief with device at rest** | reads disk/IndexedDB offline | everything encrypted at rest; memory-hard KDF (scrypt floor enforced); optional device key in KDF | weak master password eventually falls to GPU farm — mitigate with passphrase guidance + device key |
| **Passive network / sync provider** | reads stored envelopes | AES-256-GCM envelopes only; random file IDs; no plaintext filenames/metadata in envelopes | traffic analysis (sizes/timing) possible |
| **Active malicious server/relay** | modify, delete, replay stored data | AAD binding (can't move/reorder ciphertexts), GCM auth (can't alter), per-device monotonic rev counters detect rollback *on devices that have seen newer state*, signed manifest (P2) | **fresh device can be shown an old-but-valid complete state** — documented limit; mitigated by out-of-band recovery kit + manifest signing (P2) |
| **Malicious JS from compromised origin** | capture master password in memory | strict CSP, zero third-party scripts, no CDN, reproducible builds (P2), desktop shell (P2) reduces exposure | **inherent to web delivery** — no web app escapes this; stated openly (research §4) |
| **XSS in app** | read memory/IndexedDB | React escaping, no `dangerouslySetInnerHTML` for untrusted content (markdown rendered via sanitizer), session keys memory-only, auto-lock | sanitizer bypass = critical; keep markdown allowlist tight, add sanitizer tests |
| **Shoulder surfing / casual access** | look at unlocked screen | auto-lock idle timer, lock on blur option, obscured password fields, clipboard auto-clear | user can disable — logged in security log |
| **Malicious importer file** | crafted CSV/JSON exploit | strict parsers, size limits, schema validation, no code paths from import | parser bugs — fuzz target (P2) |
| **Coercion / border search** | demand unlock | (P2) Travel Mode hides safes; decoy profile idea #4 | physical coercion out of scope for software |
| **Supply chain (npm)** | trojaned dep | tiny dependency surface (runtime deps ≈ 0 in packages; React/Vite in app), lockfile, audit in CI | build-time compromise still possible — reproducible builds P2 |

## 3. Security invariants (enforced by tests)

1. Ciphertext never leaves `crypto` layer without envelope + AAD.
2. KDF parameters below floor are rejected on read **and** write.
3. Nonce reuse under a key is impossible by construction (CSPRNG per encryption; envelope carries its nonce).
4. DEK is never persisted in plaintext; master password never persisted at all; session keys are memory-only.
5. Tampered/truncated envelope → hard failure (exception), never partial plaintext.
6. Audit report numbers come from actual scans (reused = password equality across items; weak = entropy/dictionary checks; breach = hash-prefix lookup or imported set).
7. No secrets in logs, analytics, or error messages (error paths tested for redaction).

## 4. Key rotation & recovery

- **Master password change**: re-wrap DEK under new KEK (fast path). Optional "re-encrypt everything" deep rotation (P2) for suspected DEK exposure.
- **Device key**: rotate = regenerate + re-wrap DEK + invalidate old envelopes on other devices (requires re-sync).
- **Recovery**: Emergency Kit PDF (vault ID + recovery code = high-entropy secret that wraps DEK under a separate salt) — printed/stored offline; P2 implements the PDF generator; format reserved in envelope `kdf.alg: "recovery-code"`.
- **Honest limit**: forgotten master password without recovery kit = unrecoverable by design (zero-knowledge). UI states this at vault creation.

## 5. What VaultX does NOT claim

- No protection against a compromised OS/kernel while unlocked.
- No anonymity (timestamps, sizes visible to storage provider).
- No post-quantum security (AES-256/scrypt posture is standard; PQ migration = P3 research: hybrid KEM for key exchange if sync multi-device auth is added).
- Not a substitute for independent audit — before any production/sensitive use, external review recommended (stated, not hidden).
