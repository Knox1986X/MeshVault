# Шпаргалка по запуску и настройке MeshVault (CachyOS + Android)

Практическое руководство для запуска, сборки и ежедневного использования **MeshVault** на **CachyOS (Arch Linux)** и **Android 14+**.

---

## 0. Быстрая установка готовых сборок с GitHub (без компиляции)

Из раздела **GitHub Releases (`preview-latest`)** или **Actions → Artifacts** можно скачать готовые файлы:
- **CachyOS / Linux Desktop**: `MeshVault-linux-x86_64.AppImage` (`chmod +x MeshVault-linux-x86_64.AppImage && ./MeshVault-linux-x86_64.AppImage`)
- **CachyOS CLI**: `meshvault-linux-x86_64` (`install -Dm755 meshvault-linux-x86_64 ~/.local/bin/meshvault`)
- **Android 14+**: `MeshVault-android-release-preview.apk` (или `MeshVault-android-debug.apk`)
- **Браузерное расширение (MV3)**: `meshvault-browser-extension-chromium.zip` (Chrome / Chromium / Brave / Vivaldi) и `meshvault-browser-extension-firefox.zip` (Firefox / LibreWolf)

---

## 1. CachyOS / Arch Linux

### 1.1 Установка зависимостей
```bash
sudo pacman -S --needed \
  rustup base-devel pkgconf fuse3 \
  webkit2gtk-4.1 gtk3 libayatana-appindicator librsvg \
  wl-clipboard nodejs npm
rustup default stable
```

### 1.2 Сборка и проверка криптоядра
```bash
# Независимая проверка криптовекторов на Python (опционально)
python -m venv .venv && .venv/bin/pip install argon2-cffi cryptography pynacl blake3
.venv/bin/python tools/verify_spec.py

# Сборка и тесты всего Rust workspace
cargo test --workspace
```

### 1.3 Установка нативного пакета в систему (Arch / CachyOS)
```bash
cd packaging/cachyos
makepkg -si
```
После установки в системе доступны:
- `/usr/bin/meshvault` — CLI, FUSE3-диск, P2P-демон и SSH-агент;
- `/usr/bin/meshvault-desktop` — Tauri v2 десктопное приложение (ярлык в меню рабочего стола);
- пользовательский systemd-юнит `meshvault-mount.service`.

Для запуска Tauri-интерфейса в режиме разработки:
```bash
cd apps/desktop
npm ci
npx @tauri-apps/cli dev
```

### 1.4 Ежедневные команды CLI (`meshvault`)
Задайте путь к базе и локальному кэшу чанков в `~/.config/environment.d/meshvault.conf` или через переменные окружения:
```bash
export MESHVAULT_DB="$HOME/.local/share/meshvault/meshvault.db"
export MESHVAULT_LOCAL_MIRROR="$HOME/.local/share/meshvault/mirror"
mkdir -p "$HOME/.local/share/meshvault"
```

Основные команды:
```bash
# 1. Инициализация сейфа (сохраните одноразовый MV1-... Recovery Key!)
meshvault init --password "ВАШ_МАСТЕР_ПАРОЛЬ" --device-name "CachyOS"

# 2. Добавление логина с TOTP и копирование в Wayland-буфер с автоочисткой через 25с
meshvault pw add --password "..." --title "GitHub" --username "user" --secret "..." --uri "https://github.com" --totp "BASE32SECRET"
meshvault pw list --password "..."
meshvault pw clip --password "..." <UUID_ЗАПИСИ> --clear-after-secs 25

# 3. Офлайн-аудит слабых/повторно используемых паролей и отсутствующей 2FA
meshvault audit --password "..."

# 4. Шифрование и импорт фото/видео в FastCDC-чанки
meshvault import --password "..." ~/Pictures/photo.jpg

# 5. Монтирование расшифрованного виртуального диска через FUSE3
mkdir -p ~/MeshVault
meshvault mount --password "..." ~/MeshVault
# Размонтирование: fusermount3 -u ~/MeshVault

# 6. Встроенный Ed25519 SSH-агент (SSH_AUTH_SOCK)
meshvault ssh generate --password "..." --title "GitHub-CachyOS" --username "git"
meshvault ssh serve --password "..." --socket "$XDG_RUNTIME_DIR/meshvault-ssh.sock"
# В ~/.zshrc или ~/.bashrc:
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/meshvault-ssh.sock"

# 7. Ротация мастер-пароля без перешифровки медиа-чанков
meshvault rotate-password --password "СТАРЫЙ" --new-password "НОВЫЙ"
```

### 1.5 Браузерная интеграция (Chrome / Chromium / Brave / Firefox + WebAuthn Passkeys)
1. **Загрузите расширение MV3** (`apps/browser-extension/` или `.zip` из GitHub):
   - **Chrome / Chromium / Brave / Vivaldi**: откройте `chrome://extensions` → включите **Режим разработчика** → **Загрузить распакованное расширение** (укажите папку `apps/browser-extension` или распакованный `meshvault-browser-extension-chromium.zip`) → нажмите значок MeshVault и скопируйте **Extension ID**.
   - **Firefox / LibreWolf**: откройте `about:debugging#/runtime/this-firefox` → **Загрузить временное дополнение** → выберите `apps/browser-extension/manifest.firefox.json` (или `meshvault-browser-extension-firefox.zip`; ID уже зафиксирован как `meshvault@meshvault.ai`).
2. **Установите Native Messaging Host** одним из способов:
   - Через **MeshVault Desktop** (работает даже из `.AppImage` без отдельной установки CLI): откройте вкладку **Browser & Passkeys**, вставьте ID расширения Chromium (или оставьте ID Firefox) и нажмите **Install Browser Native Messaging Hosts**.
   - Или через CLI:
     ```bash
     meshvault browser install --chrome-id "<EXTENSION_ID_ИЗ_POPUP>"
     ```
3. **Использование**: пока `MeshVault Desktop` (или headless `meshvault browser serve --password "..."`) разблокирован, расширение безопасно подставляет логины/пароли/TOTP строго по совпадению домена и обрабатывает `navigator.credentials.create` / `.get` для аппаратно-совместимых **Passkeys (`ES256`)** прямо из вашего зашифрованного CRDT-сейфа.

---

## 2. Android (APK, Passkeys, Autofill, Media3)

### 2.1 Подготовка среды сборки
Требуется Android SDK (`API 35`), Android NDK (`27.2.12479018`), Gradle `8.11+` и Rust-таргеты под Android:
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --locked
```

### 2.2 Сборка нативного Rust UniFFI-слоя и APK
```bash
export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/27.2.12479018"
bash apps/android/scripts/build-rust-ffi.sh

cd apps/android
gradle testDebugUnitTest assembleDebug --no-daemon
```
Готовый APK будет лежать в:
`apps/android/app/build/outputs/apk/debug/app-debug.apk`

Установка по ADB:
```bash
adb install -r apps/android/app/build/outputs/apk/debug/app-debug.apk
```

### 2.3 Активация системных функций на телефоне (Android 14+)
1. **Автозаполнение (Autofill + антифишинг + авто-2FA)**:
   `Настройки → Пароли и аккаунты → Служба автозаполнения → MeshVault Zero-Knowledge Autofill`.
2. **Passkeys (`WebAuthn ES256`) и системный Credential Manager**:
   `Настройки → Пароли, ключи доступа и аккаунты → Предпочитаемый сервис → MeshVault Passkey & Password Provider`.
3. **Биометрия / StrongBox**:
   при первом создании или разблокировке сейфа подтвердите привязку мастер-ключа через `BiometricPrompt`.
4. **Фоновый бэкап галереи**:
   выдайте разрешения на чтение фото/видео — `MediaBackupWorker` будет шифровать новые медиа по FastCDC без загрузки метаданных и удалять локальные копии только после кворумного подтверждения от облаков (`Smart Free-Up-Space`).

---

## 3. Прямая P2P-синхронизация между CachyOS и Android (без облака)

Убедитесь, что оба устройства находятся в одной Wi-Fi сети или точке доступа (порт по умолчанию: `47890/tcp`).

1. **На CachyOS** запустите P2P-слушатель (укажите ваш LAN IP из `ip -4 addr`):
   ```bash
   meshvault p2p listen --password "..." --port 47890 --advertise-ip 192.168.1.50
   ```
   Команда выведет `mvpair://v1?...` URI и 6-значный **SAS-код**.
2. **На Android** откройте вкладку **Mesh & P2P** -> отсканируйте или вставьте `mvpair://v1?...` URI, **сверьте 6-значный SAS-код** (защита от MITM) и нажмите **Pair & Sync**.
3. После первого сопряжения устройства могут синхронизироваться в обе стороны напрямую через TCP (`MVP2P1`: X25519 + Ed25519 + PSK) с докачкой недостающих криптоснимков CRDT и `MVCH`-чанков:
   ```bash
   meshvault p2p sync --password "..." --host 192.168.1.77 --port 47890 --verifying-key "<HEX_КЛЮЧА_СМАРТФОНА>"
   ```

> Важно: на обоих устройствах должен использоваться **один и тот же Vault** (скопированный `meshvault.db` или восстановленный через тот же `MV1-...` Recovery Key), чтобы совпадали `vault_id` и `k_p2p_psk`.

---

## 4. Настройка облачных хранилищ (Multi-Cloud Mesh)

MeshVault шифрует все данные локально и распределяет чанки по **Hot** (пароли, CRDT-снимки, микро-превью) и **Cold** (крупные фото и 4K-видео) уровням:

- **Google Drive / Dropbox (OAuth2 PKCE)**:
  - **На Android** в Google Cloud Console / Dropbox App Console зарегистрируйте redirect URI `ai.meshvault://oauth2/callback` и подключайте облако прямо во вкладке **Mesh** (через Chrome Custom Tabs).
  - **На CachyOS (CLI)** зарегистрируйте loopback redirect URI (`http://127.0.0.1` — RFC 8252, порт подбирается автоматически) и получите refresh token:
  ```bash
  meshvault oauth-pkce --provider google-drive --client-id "<ВАШ_CLIENT_ID>"
  meshvault oauth-pkce --provider dropbox --client-id "<ВАШ_APP_KEY>"
  ```
- **WebDAV (Nextcloud, Koofr, Hetzner Storage Box, Yandex.Disk)** и **S3 (Backblaze B2, Cloudflare R2, MinIO)**:
  Указывайте URL, бакет/путь и ключи напрямую во вкладке **Mesh** (на CachyOS и Android).
- **TeraBox (Cold 1 TB+)**:
  Рекомендуемый стабильный режим — через **TeraBox WebDAV bridge**. Прямой режим (`ndus` / `jsToken`) помечен как `experimental`, так как у TeraBox нет официального стабильного публичного API.
