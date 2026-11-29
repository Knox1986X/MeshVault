# CachyOS (Arch Linux) & Android Build Guide

## 1. CachyOS / Arch Linux (Rust Core + FUSE3 + CLI + Tauri v2 Desktop)

### Install system dependencies
```bash
sudo pacman -S --needed rustup base-devel pkgconf fuse3 webkit2gtk-4.1 gtk3 libayatana-appindicator librsvg wl-clipboard nodejs npm
rustup default stable
```

### Verify cryptographic core & tests
```bash
# Optional: cross-verify golden vectors with Python reference suite
python -m venv .venv && .venv/bin/pip install argon2-cffi cryptography pynacl blake3
.venv/bin/python tools/verify_spec.py

# Run Rust workspace tests (crypto KATs, field-level CRDT, Tree-Move CRDT, multi-cloud router)
cargo test --workspace
```

### Run CLI & FUSE3 Virtual Drive
```bash
# Initialize encrypted vault & print 256-bit MV1 recovery code
cargo run -p meshvault-cli -- init --password "your-strong-passphrase" --device-name "CachyOS"

# Add login + TOTP, audit offline, or copy password with Wayland auto-clear
cargo run -p meshvault-cli -- pw add --password "..." --title "GitHub" --username "knox" --secret "..." --totp "JBSWY3DPEHPK3PXP"
cargo run -p meshvault-cli -- audit --password "..."
cargo run -p meshvault-cli -- mount --password "..." ~/MeshVault

# Direct encrypted P2P LAN sync with Android (QR/URI + 6-digit SAS verification)
cargo run -p meshvault-cli -- p2p listen --password "..." --advertise-ip 192.168.1.50
cargo run -p meshvault-cli -- p2p pair --password "..." --uri "mvpair://v1?..."

# Native CachyOS SSH Agent (`SSH_AUTH_SOCK`) + RFC 7636 OAuth2 PKCE
cargo run -p meshvault-cli -- ssh generate --password "..." --title "GitHub-CachyOS"
cargo run -p meshvault-cli -- ssh serve --password "..." --socket "$XDG_RUNTIME_DIR/meshvault-ssh.sock"
cargo run -p meshvault-cli -- oauth-pkce --provider google-drive --client-id "<YOUR_CLIENT_ID>"
```

### Run or Package Tauri v2 Desktop App
```bash
cd apps/desktop
npm install
npm run test
npx @tauri-apps/cli dev     # live development window
npx @tauri-apps/cli build   # production binary + AppImage

# Or build native Arch/CachyOS package:
cd ../../packaging/cachyos
makepkg -si
```

---

## 2. Android (Kotlin + Jetpack Compose + UniFFI + Media3 + AutofillService)

### Prerequisites
- Android SDK (API 35) & NDK (`r27+`)
- Rust Android targets + `cargo-ndk`:
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
```

### Build Rust FFI & Kotlin UniFFI Bindings
```bash
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
bash apps/android/scripts/build-rust-ffi.sh
```

### Build Android APK
Open `apps/android` in Android Studio (Ladybug / Meerkat+) or run Gradle:
```bash
cd apps/android
gradle assembleDebug
```
Then on your Android device:
1. Enable **MeshVault Zero-Knowledge Autofill** in `System Settings → Passwords & accounts → Autofill service`.
2. Grant media permissions so `MediaBackupWorker` incrementally deduplicates and encrypts photos/videos over Wi-Fi.
3. Configure your Google Drive / Dropbox OAuth2 client IDs or TeraBox WebDAV bridge in the Mesh tab.
