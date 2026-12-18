# VaultX Desktop (Linux / Zorin OS)

Two ways to run VaultX as a native desktop app. Both wrap the **same tested web build**
(`apps/web/dist`) — no data ever leaves the machine.

## Option 1 — pywebview window (recommended, no heavy deps)

```bash
# from repo root, once:
npm run build -w @vaultx/web          # build the web UI
pip install -r apps/desktop/requirements.txt

# every start:
python3 apps/desktop/launch.py
```

- Serves the UI on a random `127.0.0.1` port (secure context → WebCrypto works)
  and opens it in a native window (GTK/WebKit on Zorin).
- Sends strict security headers (CSP, nosniff, no-referrer).
- If the window backend is missing on Debian/Zorin:
  `sudo apt install python3-gi gir1.2-webkit2-4.1`

**Install as an app menu entry** (optional): create `~/.local/share/applications/vaultx.desktop`:

```ini
[Desktop Entry]
Type=Application
Name=VaultX
Comment=Zero-knowledge personal digital safe
Exec=python3 /ABSOLUTE/PATH/MeshVault/apps/desktop/launch.py
Icon=security-high
Terminal=false
Categories=Utility;Security;
```

## Option 2 — prebuilt native packages (CI)

Every push to the working branch triggers GitHub Actions (`.github/workflows/build.yml`):

- **`vaultx-linux` artifact** — `.deb` + `.AppImage` built from the Rust/Tauri shell
  (`apps/desktop-tauri`, no plugins, strict CSP);
- **`vaultx-android-debug-apk` artifact** — debug APK from the Capacitor project.

Download from the Actions tab of the repository and install (Zorin: `dpkg -i *.deb`
or chmod +x the AppImage).

## Option 3 — PWA (zero setup)

Serve or host `apps/web/dist` (or use the dev URL) in Chromium and use
*Install VaultX…* from the address bar — gets an app-menu entry + standalone window.
