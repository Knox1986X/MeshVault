import { invoke } from "@tauri-apps/api/core";
import {
  estimateEntropyBits,
  generatePassphraseWords,
  generateTotpBase32,
  parseCsvLoginRows,
  parseTotpUriOrSecret,
} from "../crypto/clientHelpers";
import type {
  AuditFinding,
  BackendHealth,
  BrowserBridgeStatusDto,
  BrowserEventDto,
  BrowserHostInstallReport,
  CsvImportReportDto,
  GitHubUpdateDto,
  MediaDto,
  P2pPairingInfoDto,
  P2pSyncReportDto,
  RegisterBackendReq,
  SecretDto,
  SyncReport,
  UpsertLoginReq,
  VaultAuditReport,
  VaultStatusDto,
} from "../types/vault";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

interface DemoSecretRecord {
  id: string;
  kind: string;
  title: string;
  username: string;
  password: string;
  uris: string[];
  totp_secret: string | null;
  ssh_public_openssh: string | null;
  passkey_rp_id: string | null;
  passkey_credential_id: string | null;
  passkey_sign_count: number | null;
  notes: string;
  tags: string[];
  favorite: boolean;
  updated_at_ms: number;
}

function makeThumbSvg(label: string, c1: string, c2: string): string {
  const svg = `<svg xmlns='http://www.w3.org/2000/svg' width='320' height='220' viewBox='0 0 320 220'><defs><linearGradient id='g' x1='0' y1='0' x2='1' y2='1'><stop offset='0%' stop-color='${c1}'/><stop offset='100%' stop-color='${c2}'/></linearGradient></defs><rect width='320' height='220' rx='14' fill='url(#g)'/><circle cx='248' cy='62' r='36' fill='rgba(255,255,255,0.14)'/><path d='M0 175 L92 108 L170 156 L236 96 L320 165 L320 220 L0 220 Z' fill='rgba(9,13,22,0.52)'/><text x='18' y='202' fill='rgba(255,255,255,0.88)' font-family='monospace' font-size='13'>${label}</text></svg>`;
  return `data:image/svg+xml;base64,${btoa(svg)}`;
}

class BrowserPreviewState {
  unlocked = false;
  vaultId = "7b9c1f2e-3a4b-5c6d-8e9f-0a1b2c3d4e5f";
  deviceName = "CachyOS-Workstation";
  masterPassword = "demo";
  browserBridgeEnabled = true;
  browserEvents: BrowserEventDto[] = [
    {
      timestamp_ms: Date.now() - 45_000,
      action: "passkey_get",
      origin: "https://github.com",
      ok: true,
      detail: "ES256 WebAuthn assertion signed (signCount=2)",
    },
    {
      timestamp_ms: Date.now() - 120_000,
      action: "fill_credentials",
      origin: "https://account.proton.me",
      ok: true,
      detail: "Filled login + live TOTP",
    },
  ];
  secrets: DemoSecretRecord[] = [
    {
      id: "e1a2b3c4-1111-4444-8888-000000000001",
      kind: "Login",
      title: "GitHub — Knox1986X",
      username: "knox@meshvault.dev",
      password: "K9#mP!vR8xLq2@zW7nB4cX",
      uris: ["https://github.com"],
      totp_secret: "JBSWY3DPEHPK3PXP",
      ssh_public_openssh: null,
      passkey_rp_id: null,
      passkey_credential_id: null,
      passkey_sign_count: null,
      notes: "Hardware FIDO2 + TOTP backup; SSH Ed25519 agent linked",
      tags: ["dev", "2fa"],
      favorite: true,
      updated_at_ms: Date.now() - 180_000,
    },
    {
      id: "e1a2b3c4-1111-4444-8888-000000000005",
      kind: "Passkey",
      title: "GitHub",
      username: "knox@meshvault.dev",
      password: "",
      uris: ["https://github.com"],
      totp_secret: null,
      ssh_public_openssh: null,
      passkey_rp_id: "github.com",
      passkey_credential_id: "MVPK_9xKp2mN8qR4vW7zL1cB5tY",
      passkey_sign_count: 2,
      notes: "WebAuthn ES256 Passkey (COSE P-256, cross-synced via CRDT)",
      tags: ["passkey", "webauthn"],
      favorite: true,
      updated_at_ms: Date.now() - 90_000,
    },
    {
      id: "e1a2b3c4-1111-4444-8888-000000000002",
      kind: "Login",
      title: "Proton Mail",
      username: "knox1986x@proton.me",
      password: "V7$tQ9!nM3@pZ6kL2#wR8b",
      uris: ["https://account.proton.me"],
      totp_secret: "GEZDGNBVGY3TQOJQ",
      ssh_public_openssh: null,
      passkey_rp_id: null,
      passkey_credential_id: null,
      passkey_sign_count: null,
      notes: "Recovery phrase stored in cold pack",
      tags: ["email", "2fa"],
      favorite: true,
      updated_at_ms: Date.now() - 720_000,
    },
    {
      id: "e1a2b3c4-1111-4444-8888-000000000003",
      kind: "SshKey",
      title: "CachyOS Production Homelab",
      username: "root@10.8.0.1",
      password: "ssh-ed25519-in-memory-key",
      uris: ["ssh://homelab.local:22"],
      totp_secret: null,
      ssh_public_openssh:
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMeshVaultDemoCachyOSEd25519PubKey01 Homelab",
      passkey_rp_id: null,
      passkey_credential_id: null,
      passkey_sign_count: null,
      notes: "Served directly via SSH_AUTH_SOCK without ~/.ssh plaintext key",
      tags: ["ssh", "linux"],
      favorite: false,
      updated_at_ms: Date.now() - 3_600_000,
    },
    {
      id: "e1a2b3c4-1111-4444-8888-000000000004",
      kind: "Login",
      title: "Legacy Router Admin",
      username: "admin",
      password: "password1234",
      uris: ["http://192.168.1.1"],
      totp_secret: null,
      ssh_public_openssh: null,
      passkey_rp_id: null,
      passkey_credential_id: null,
      passkey_sign_count: null,
      notes: "Flagged by offline auditor for weak password + HTTP URI",
      tags: ["network"],
      favorite: false,
      updated_at_ms: Date.now() - 8_600_000,
    },
  ];

  media: MediaDto[] = [
    {
      id: "a1000000-0000-4000-8000-000000000099",
      name: "Frankfurt & Alps",
      kind: "Folder",
      parent_id: null,
      folder_path: "",
      mime_type: "inode/directory",
      total_bytes: 0,
      chunk_count: 0,
      micro_thumb_b64: null,
      cover_thumb_b64: makeThumbSvg("HEIC • 9 FastCDC chunks", "#0f766e", "#1d4ed8"),
      cover_asset_id: "a1000000-0000-4000-8000-000000000001",
      cover_stream_url: null,
      child_count: 2,
      media_count: 2,
      subfolder_count: 0,
      albums: [],
      stream_url: "",
      created_at_ms: Date.now() - 30_000,
    },
    {
      id: "a1000000-0000-4000-8000-000000000001",
      name: "IMG_20261128_Frankfurt_Night.heic",
      kind: "Photo",
      parent_id: "a1000000-0000-4000-8000-000000000099",
      folder_path: "Frankfurt & Alps",
      mime_type: "image/heic",
      total_bytes: 8_420_112,
      chunk_count: 9,
      micro_thumb_b64: makeThumbSvg("HEIC • 9 FastCDC chunks", "#0f766e", "#1d4ed8"),
      albums: ["Camera Roll", "Frankfurt"],
      stream_url: "",
      tier: "Hot",
      dedup_saved_bytes: 1_120_000,
    },
    {
      id: "a1000000-0000-4000-8000-000000000002",
      name: "VID_4K60_Alps_Drone.mp4",
      kind: "Video",
      parent_id: "a1000000-0000-4000-8000-000000000099",
      folder_path: "Frankfurt & Alps",
      mime_type: "video/mp4",
      total_bytes: 1_840_220_000,
      chunk_count: 1756,
      micro_thumb_b64: makeThumbSvg("4K60 MP4 • Seekable 1 MiB MVCH", "#1e1b4b", "#0e7490"),
      albums: ["Trips", "4K Video"],
      stream_url: "",
      tier: "Cold",
      dedup_saved_bytes: 42_600_000,
    },
    {
      id: "a1000000-0000-4000-8000-000000000003",
      name: "CachyOS_Btrfs_Recovery_Key.pdf",
      kind: "Document",
      parent_id: null,
      folder_path: "",
      mime_type: "application/pdf",
      total_bytes: 620_400,
      chunk_count: 1,
      micro_thumb_b64: makeThumbSvg("PDF • MVPK Padded Pack", "#312e81", "#065f46"),
      albums: ["Documents"],
      stream_url: "",
      tier: "Hot",
      dedup_saved_bytes: 0,
    },
    {
      id: "a1000000-0000-4000-8000-000000000004",
      name: "Android_Pixel_Raw_0442.dng",
      kind: "Photo",
      parent_id: null,
      folder_path: "",
      mime_type: "image/x-adobe-dng",
      total_bytes: 34_112_800,
      chunk_count: 33,
      micro_thumb_b64: makeThumbSvg("RAW DNG • EXIF Encrypted", "#064e3b", "#0369a1"),
      albums: ["Camera Roll"],
      stream_url: "",
      tier: "Cold",
      dedup_saved_bytes: 0,
    },
  ];

  backends: BackendHealth[] = [
    {
      backend_id: "gdrive_primary",
      provider: "GoogleDrive",
      ok: true,
      latency_ms: 48,
      free_bytes: 12_400_000_000,
      message: "OAuth2 PKCE + appDataFolder • Hot Snapshots & Thumbs",
      tier: "Hot",
    },
    {
      backend_id: "dropbox_mirror",
      provider: "Dropbox",
      ok: true,
      latency_ms: 61,
      free_bytes: 45_000_000_000,
      message: "API v2 Range Streaming • Hot Mirror + Cold Quorum",
      tier: "Hot + Cold",
    },
    {
      backend_id: "terabox_cold",
      provider: "TeraBox",
      ok: true,
      latency_ms: 112,
      free_bytes: 940_000_000_000,
      message: "WebDAV Bridge • Cold 4K Media Offload (1 TB pool)",
      tier: "Cold",
    },
    {
      backend_id: "cachyos_local_nas",
      provider: "LocalFs",
      ok: true,
      latency_ms: 2,
      free_bytes: 1_800_000_000_000,
      message: "Atomic fsync mirror at ~/Sync/MeshVault",
      tier: "Hot + Cold",
    },
  ];
}

const preview = new BrowserPreviewState();

export const vaultBridge = {
  async status(): Promise<VaultStatusDto> {
    if (isTauriRuntime()) {
      return invoke<VaultStatusDto>("vault_status");
    }
    return {
      unlocked: preview.unlocked,
      vault_id: preview.unlocked ? preview.vaultId : null,
      device_name: preview.unlocked ? preview.deviceName : null,
      secret_count: preview.unlocked ? preview.secrets.length : 0,
      media_count: preview.unlocked ? preview.media.length : 0,
      backends: preview.backends.map((b) => b.backend_id),
    };
  },

  async createVault(masterPassword: string, deviceName: string): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("create_vault", { masterPassword, deviceName });
    }
    preview.masterPassword = masterPassword;
    preview.deviceName = deviceName;
    preview.unlocked = true;
    return "MV1-7X9KP-Q4M2N-W8R5T-J3V6Z-L9H2D-C4B7F-G5Y8P-A2S9E-K6U3M-X8W4Q-92R";
  },

  async unlockVault(masterPassword: string): Promise<VaultStatusDto> {
    if (isTauriRuntime()) {
      return invoke<VaultStatusDto>("unlock_vault", { masterPassword });
    }
    if (!masterPassword.trim()) {
      throw new Error("Master password cannot be empty");
    }
    preview.unlocked = true;
    return this.status();
  },

  async lockVault(): Promise<void> {
    if (isTauriRuntime()) {
      return invoke<void>("lock_vault");
    }
    preview.unlocked = false;
  },

  async listSecrets(): Promise<SecretDto[]> {
    if (isTauriRuntime()) {
      return invoke<SecretDto[]>("list_secrets");
    }
    const now = Math.floor(Date.now() / 1000);
    return Promise.all(
      preview.secrets.map(async (s) => {
        const totp = s.totp_secret ? await generateTotpBase32(s.totp_secret, now) : null;
        return {
          id: s.id,
          kind: s.kind,
          title: s.title,
          username: s.username,
          has_password: Boolean(s.password),
          uris: s.uris,
          has_totp: Boolean(s.totp_secret),
          totp_code: totp?.code ?? null,
          totp_remaining: totp?.remaining ?? null,
          ssh_public_openssh: s.ssh_public_openssh,
          passkey_rp_id: s.passkey_rp_id,
          passkey_credential_id: s.passkey_credential_id,
          passkey_sign_count: s.passkey_sign_count,
          notes: s.notes,
          tags: s.tags,
          favorite: s.favorite,
          updated_at_ms: s.updated_at_ms,
        };
      })
    );
  },

  async revealPassword(entryId: string): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("reveal_password", { entryId });
    }
    const found = preview.secrets.find((s) => s.id === entryId);
    return found?.password ?? "";
  },

  async copySecretWithAutoClear(entryId: string, clearAfterSecs = 25): Promise<void> {
    if (isTauriRuntime()) {
      return invoke<void>("copy_secret_wayland", { entryId, clearAfterSecs });
    }
    const pw = await this.revealPassword(entryId);
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(pw);
    }
  },

  async upsertLogin(req: UpsertLoginReq): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("upsert_login", { req });
    }
    const id = req.id ?? crypto.randomUUID();
    const existing = preview.secrets.find((s) => s.id === id);
    const parsedTotp = req.totp_secret ? parseTotpUriOrSecret(req.totp_secret) : null;
    const rec: DemoSecretRecord = {
      id,
      kind: req.kind ?? "Login",
      title: req.title,
      username: req.username,
      password: req.password || existing?.password || "",
      uris: req.uri ? [req.uri] : [],
      totp_secret: parsedTotp?.secretBase32 ?? existing?.totp_secret ?? null,
      ssh_public_openssh: req.ssh_public_key ?? existing?.ssh_public_openssh ?? null,
      passkey_rp_id: req.passkey_rp_id ?? existing?.passkey_rp_id ?? null,
      passkey_credential_id: existing?.passkey_credential_id ?? null,
      passkey_sign_count: existing?.passkey_sign_count ?? null,
      notes: req.notes,
      tags: req.tags,
      favorite: req.favorite,
      updated_at_ms: Date.now(),
    };
    const idx = preview.secrets.findIndex((s) => s.id === id);
    if (idx >= 0) {
      preview.secrets[idx] = rec;
    } else {
      preview.secrets.unshift(rec);
    }
    return id;
  },

  async deleteSecret(entryId: string): Promise<void> {
    if (isTauriRuntime()) {
      return invoke<void>("delete_secret", { entryId });
    }
    preview.secrets = preview.secrets.filter((s) => s.id !== entryId);
  },

  async generateSshKey(title: string, username: string): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("generate_ssh_key", { title, username });
    }
    const pub = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${btoa(title).replace(/=/g, "")} ${title}`;
    preview.secrets.unshift({
      id: crypto.randomUUID(),
      kind: "SshKey",
      title,
      username,
      password: "",
      uris: [],
      totp_secret: null,
      ssh_public_openssh: pub,
      passkey_rp_id: null,
      passkey_credential_id: null,
      passkey_sign_count: null,
      notes: "Ed25519 SSH key served by MeshVault SSH_AUTH_SOCK",
      tags: ["ssh"],
      favorite: false,
      updated_at_ms: Date.now(),
    });
    return pub;
  },

  async createPasskey(rpId: string, rpName: string, username: string): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("create_passkey_cmd", { rpId, rpName, username });
    }
    const id = crypto.randomUUID();
    const credId = `MVPK_${crypto.randomUUID().replace(/-/g, "").slice(0, 22)}`;
    preview.secrets.unshift({
      id,
      kind: "Passkey",
      title: rpName || rpId,
      username,
      password: "",
      uris: [`https://${rpId}`],
      totp_secret: null,
      ssh_public_openssh: null,
      passkey_rp_id: rpId.toLowerCase(),
      passkey_credential_id: credId,
      passkey_sign_count: 0,
      notes: "WebAuthn ES256 Passkey (COSE P-256)",
      tags: ["passkey", "webauthn"],
      favorite: true,
      updated_at_ms: Date.now(),
    });
    return id;
  },

  async testPasskeyAssertion(secretId: string): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("test_passkey_assertion_cmd", { secretId });
    }
    const found = preview.secrets.find((s) => s.id === secretId && s.kind === "Passkey");
    if (!found) throw new Error("Passkey not found");
    found.passkey_sign_count = (found.passkey_sign_count ?? 0) + 1;
    preview.browserEvents.unshift({
      timestamp_ms: Date.now(),
      action: "passkey_get",
      origin: `https://${found.passkey_rp_id}`,
      ok: true,
      detail: `ES256 signature verified (signCount=${found.passkey_sign_count})`,
    });
    return JSON.stringify({
      id: found.passkey_credential_id,
      type: "public-key",
      response: { signCount: found.passkey_sign_count },
    });
  },

  async browserBridgeStatus(): Promise<BrowserBridgeStatusDto> {
    if (isTauriRuntime()) {
      return invoke<BrowserBridgeStatusDto>("browser_bridge_status");
    }
    return {
      enabled: preview.browserBridgeEnabled,
      socket_path: "/run/user/1000/meshvault-browser.sock",
      socket_active: true,
      recent_events: preview.browserEvents,
    };
  },

  async setBrowserBridgeEnabled(enabled: boolean): Promise<BrowserBridgeStatusDto> {
    if (isTauriRuntime()) {
      return invoke<BrowserBridgeStatusDto>("set_browser_bridge_enabled", { enabled });
    }
    preview.browserBridgeEnabled = enabled;
    return this.browserBridgeStatus();
  },

  async installBrowserHosts(
    chromiumExtensionIds: string[],
    firefoxExtensionId: string | null
  ): Promise<BrowserHostInstallReport> {
    if (isTauriRuntime()) {
      return invoke<BrowserHostInstallReport>("install_browser_hosts", {
        chromiumExtensionIds,
        firefoxExtensionId,
      });
    }
    return {
      wrapper_script: "~/.local/share/meshvault/meshvault-nm-host",
      installed_manifests: [
        "~/.config/google-chrome/NativeMessagingHosts/ai.meshvault.host.json",
        "~/.config/chromium/NativeMessagingHosts/ai.meshvault.host.json",
        "~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/ai.meshvault.host.json",
        "~/.mozilla/native-messaging-hosts/ai.meshvault.host.json",
      ],
    };
  },

  async ensureMediaFolder(
    parentId: string | null,
    pathSegments: string[]
  ): Promise<string | null> {
    if (isTauriRuntime()) {
      return invoke<string | null>("ensure_media_folder", { parentId, pathSegments });
    }
    let cur = parentId;
    for (const seg of pathSegments.map((s) => s.trim()).filter(Boolean)) {
      const existing = preview.media.find(
        (m) => m.kind === "Folder" && (m.parent_id ?? null) === cur && m.name === seg
      );
      if (existing) {
        cur = existing.id;
      } else {
        const id = crypto.randomUUID();
        preview.media.unshift({
          id,
          name: seg,
          kind: "Folder",
          parent_id: cur,
          folder_path: "",
          mime_type: "inode/directory",
          total_bytes: 0,
          chunk_count: 0,
          micro_thumb_b64: null,
          cover_thumb_b64: null,
          child_count: 0,
          media_count: 0,
          subfolder_count: 0,
          albums: [],
          stream_url: "",
          created_at_ms: Date.now(),
        });
        cur = id;
      }
    }
    return cur;
  },

  async deleteMediaNode(nodeId: string): Promise<number> {
    if (isTauriRuntime()) {
      return invoke<number>("delete_media_node", { nodeId });
    }
    const queue = [nodeId];
    const del = new Set<string>();
    while (queue.length > 0) {
      const cur = queue.shift()!;
      del.add(cur);
      for (const m of preview.media) {
        if (m.parent_id === cur && !del.has(m.id)) {
          queue.push(m.id);
        }
      }
    }
    preview.media = preview.media.filter((m) => !del.has(m.id));
    return del.size;
  },

  async ingestMediaBytes(
    name: string,
    mimeType: string,
    bytesB64: string,
    album = "Imported",
    parentId: string | null = null,
    microThumbB64: string | null = null
  ): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("ingest_media_bytes", {
        name,
        mimeType,
        bytesB64,
        album,
        parentId,
        microThumbB64,
      });
    }
    const id = crypto.randomUUID();
    const thumb = microThumbB64 || makeThumbSvg(`${name.slice(0, 16)} • FastCDC`, "#0f766e", "#1e3a8a");
    preview.media.unshift({
      id,
      name,
      kind: mimeType.startsWith("video/")
        ? "Video"
        : mimeType.startsWith("image/")
          ? "Photo"
          : "Document",
      parent_id: parentId,
      folder_path: "",
      mime_type: mimeType || "application/octet-stream",
      total_bytes: Math.floor((bytesB64.length * 3) / 4),
      chunk_count: 1,
      micro_thumb_b64: thumb,
      albums: [album],
      stream_url: "",
      tier: "Hot",
      dedup_saved_bytes: 0,
    });
    if (parentId) {
      const folder = preview.media.find((m) => m.id === parentId);
      if (folder) {
        folder.media_count = (folder.media_count ?? 0) + 1;
        folder.child_count = (folder.child_count ?? 0) + 1;
        if (!folder.cover_thumb_b64) {
          folder.cover_thumb_b64 = thumb;
        }
      }
    }
    return id;
  },

  async checkGithubUpdate(): Promise<GitHubUpdateDto> {
    if (isTauriRuntime()) {
      return invoke<GitHubUpdateDto>("check_github_update");
    }
    return {
      current_version: "0.2.0",
      release_tag: "preview-latest",
      latest_commit: "latest",
      release_url: "https://github.com/Knox1986X/MeshVault/releases/tag/preview-latest",
      appimage_url:
        "https://github.com/Knox1986X/MeshVault/releases/download/preview-latest/MeshVault-linux-x86_64.AppImage",
      appimage_size: 16_488_952,
      updated_at: null,
    };
  },

  async detectLocalIps(): Promise<string[]> {
    if (isTauriRuntime()) {
      return invoke<string[]>("detect_local_ips");
    }
    return ["192.168.1.50"];
  },

  async registerBackend(req: RegisterBackendReq): Promise<void> {
    if (isTauriRuntime()) {
      return invoke<void>("register_backend", { req });
    }
    preview.backends.push({
      backend_id: req.id,
      provider: req.provider === "TeraBoxWebDav" ? "TeraBox" : req.provider,
      ok: true,
      latency_ms: 42,
      free_bytes: 100_000_000_000,
      message: `Connected ${req.provider}`,
      tier: req.provider === "TeraBoxWebDav" ? "Cold" : "Hot + Cold",
    });
  },

  async runAudit(): Promise<VaultAuditReport> {
    if (isTauriRuntime()) {
      return invoke<VaultAuditReport>("run_audit");
    }
    const logins = preview.secrets.filter((s) => s.kind === "Login");
    const findings: AuditFinding[] = [];
    let sumEntropy = 0;
    let weak = 0;
    let missingTotp = 0;
    let insecureUri = 0;
    const pwMap = new Map<string, DemoSecretRecord[]>();

    for (const s of logins) {
      const bits = estimateEntropyBits(s.password);
      sumEntropy += bits;
      if (bits < 45) {
        weak++;
        findings.push({
          entry_id: s.id,
          title: s.title,
          severity: "Critical",
          code: "WEAK_PASSWORD",
          message: `Estimated entropy ${bits} bits (< 45 bits threshold)`,
        });
      }
      if (!s.totp_secret) {
        missingTotp++;
        findings.push({
          entry_id: s.id,
          title: s.title,
          severity: "Info",
          code: "NO_TOTP",
          message: "No 2FA/TOTP authenticator configured",
        });
      }
      for (const uri of s.uris) {
        if (uri.toLowerCase().startsWith("http://")) {
          insecureUri++;
          findings.push({
            entry_id: s.id,
            title: s.title,
            severity: "Warning",
            code: "INSECURE_HTTP_URI",
            message: `Cleartext HTTP URI detected: ${uri}`,
          });
        }
      }
      const grp = pwMap.get(s.password) ?? [];
      grp.push(s);
      pwMap.set(s.password, grp);
    }

    let reused = 0;
    for (const grp of pwMap.values()) {
      if (grp.length > 1) {
        reused++;
        for (const s of grp) {
          findings.push({
            entry_id: s.id,
            title: s.title,
            severity: "Critical",
            code: "REUSED_PASSWORD",
            message: `Password shared across ${grp.length} accounts`,
          });
        }
      }
    }

    const penalty = weak * 15 + reused * 18 + insecureUri * 6 + missingTotp * 2;
    return {
      total_logins: logins.length,
      average_entropy_bits: logins.length ? sumEntropy / logins.length : 0,
      reused_groups: reused,
      weak_count: weak,
      missing_totp_count: missingTotp,
      insecure_uri_count: insecureUri,
      score: Math.max(0, Math.min(100, 100 - penalty)),
      findings,
    };
  },

  async listMedia(): Promise<MediaDto[]> {
    if (isTauriRuntime()) {
      return invoke<MediaDto[]>("list_media");
    }
    return preview.media;
  },

  async backendHealth(): Promise<BackendHealth[]> {
    if (isTauriRuntime()) {
      return invoke<BackendHealth[]>("backend_health");
    }
    return preview.backends;
  },

  async syncMesh(): Promise<SyncReport> {
    if (isTauriRuntime()) {
      return invoke<SyncReport>("sync_mesh");
    }
    return {
      uploaded_snapshots: 1,
      applied_remote_snapshots: 1,
      merged_ops: 3,
      backend_errors: [],
    };
  },

  async rotateMasterPassword(newPassword: string): Promise<void> {
    if (isTauriRuntime()) {
      return invoke<void>("rotate_master_password", { newPassword });
    }
    preview.masterPassword = newPassword;
  },

  async generatePassphrase(wordCount = 5, separator = "-"): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("generate_passphrase_cmd", { wordCount, separator });
    }
    return generatePassphraseWords(wordCount, separator);
  },

  async importPasswordsCsv(csvContent: string): Promise<CsvImportReportDto> {
    if (isTauriRuntime()) {
      return invoke<CsvImportReportDto>("import_passwords_csv", { csvContent });
    }
    const rows = parseCsvLoginRows(csvContent);
    const seen = new Set(
      preview.secrets.map(
        (s) =>
          `${s.title.toLowerCase()}::${s.username.toLowerCase()}::${(s.uris[0] ?? "").toLowerCase()}`
      )
    );
    let importedCount = 0;
    let skippedCount = 0;
    for (const r of rows) {
      const key = `${r.title.toLowerCase()}::${r.username.toLowerCase()}::${r.url.toLowerCase()}`;
      if (seen.has(key)) {
        skippedCount++;
        continue;
      }
      seen.add(key);
      preview.secrets.unshift({
        id: crypto.randomUUID(),
        kind: "Login",
        title: r.title,
        username: r.username,
        password: r.password,
        uris: r.url ? [r.url] : [],
        totp_secret: r.totp,
        ssh_public_openssh: null,
        passkey_rp_id: null,
        passkey_credential_id: null,
        passkey_sign_count: null,
        notes: r.notes,
        tags: ["imported"],
        favorite: false,
        updated_at_ms: Date.now(),
      });
      importedCount++;
    }
    return { imported_count: importedCount, skipped_count: skippedCount };
  },

  async exportEncryptedBackup(destPath: string | null = null): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("export_encrypted_backup", { destPath });
    }
    const payload = JSON.stringify(
      {
        note: "MeshVault Web Preview Backup Snapshot (native desktop exports SQLite VACUUM INTO .db)",
        vault_id: preview.vaultId,
        exported_at: new Date().toISOString(),
        secret_count: preview.secrets.length,
        media_count: preview.media.length,
      },
      null,
      2
    );
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "meshvault-preview-backup.json";
    a.click();
    URL.revokeObjectURL(url);
    return "Downloaded meshvault-preview-backup.json";
  },

  async moveMediaNode(
    nodeId: string,
    newParentId: string | null,
    newName: string | null
  ): Promise<void> {
    if (isTauriRuntime()) {
      return invoke<void>("move_media_node", { nodeId, newParentId, newName });
    }
    const target = preview.media.find((m) => m.id === nodeId);
    if (!target) throw new Error("Media node not found");
    if (newName?.trim()) {
      target.name = newName.trim();
    }
    const oldParentId = target.parent_id ?? null;
    if (newParentId !== oldParentId) {
      if (newParentId === nodeId) throw new Error("Cannot move folder into itself");
      target.parent_id = newParentId;
    }
  },

  async p2pPairingInfo(advertiseIp = "192.168.1.50"): Promise<P2pPairingInfoDto> {
    if (isTauriRuntime()) {
      return invoke<P2pPairingInfoDto>("p2p_pairing_info", { advertiseIp });
    }
    const vk = "c1".repeat(32);
    return {
      vault_id: preview.vaultId,
      device_id: "cachyos-desktop-01",
      device_name: preview.deviceName,
      verifying_key_hex: vk,
      pairing_uri: `mvpair://v1?vault=${preview.vaultId}&dev=cachyos-desktop-01&name=${encodeURIComponent(preview.deviceName)}&vk=${vk}&ep=${advertiseIp}:47890`,
      listening_port: 47890,
    };
  },

  async startP2pListener(port = 47890): Promise<number> {
    if (isTauriRuntime()) {
      return invoke<number>("start_p2p_listener_cmd", { port });
    }
    return port;
  },

  async stopP2pListener(): Promise<void> {
    if (isTauriRuntime()) {
      return invoke<void>("stop_p2p_listener_cmd");
    }
  },

  async computeP2pSas(peerVerifyingKeyHex: string): Promise<string> {
    if (isTauriRuntime()) {
      return invoke<string>("compute_p2p_sas_cmd", { peerVerifyingKeyHex });
    }
    const info = await this.p2pPairingInfo();
    const a = info.verifying_key_hex.toLowerCase();
    const b = peerVerifyingKeyHex.toLowerCase();
    const [first, second] = a <= b ? [a, b] : [b, a];
    const msg = new TextEncoder().encode(`MVP2P-SAS-V1:${info.vault_id.toLowerCase()}:${first}:${second}`);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", msg));
    const num = ((digest[0] & 0x7f) << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3];
    const six = String(num % 1_000_000).padStart(6, "0");
    return `${six.slice(0, 3)} ${six.slice(3)}`;
  },

  async enrollAndSyncP2pPeer(req: {
    deviceId: string;
    deviceName: string;
    verifyingKeyHex: string;
    host: string;
    port: number;
  }): Promise<P2pSyncReportDto> {
    if (isTauriRuntime()) {
      return invoke<P2pSyncReportDto>("enroll_and_sync_p2p_peer", req);
    }
    return {
      sent_snapshots: 2,
      applied_remote_snapshots: 1,
      transferred_chunks: 4,
    };
  },
};
