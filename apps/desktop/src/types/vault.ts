export interface VaultStatusDto {
  unlocked: boolean;
  vault_id: string | null;
  device_name: string | null;
  secret_count: number;
  media_count: number;
  backends: string[];
  p2p_port?: number | null;
}

export interface P2pPairingInfoDto {
  vault_id: string;
  device_id: string;
  device_name: string;
  verifying_key_hex: string;
  pairing_uri: string;
  listening_port: number | null;
}

export interface P2pSyncReportDto {
  sent_snapshots: number;
  applied_remote_snapshots: number;
  transferred_chunks: number;
}

export interface SecretDto {
  id: string;
  kind: "Login" | "SecureNote" | "Passkey" | "SshKey" | "Card" | "Identity" | string;
  title: string;
  username: string;
  has_password: boolean;
  uris: string[];
  has_totp: boolean;
  totp_code: string | null;
  totp_remaining: number | null;
  ssh_public_openssh?: string | null;
  passkey_rp_id?: string | null;
  passkey_credential_id?: string | null;
  passkey_sign_count?: number | null;
  notes: string;
  tags: string[];
  favorite: boolean;
  updated_at_ms: number;
}

export interface MediaDto {
  id: string;
  name: string;
  kind: "Photo" | "Video" | "Document" | "Folder" | string;
  parent_id?: string | null;
  folder_path?: string;
  mime_type: string;
  total_bytes: number;
  chunk_count: number;
  micro_thumb_b64: string | null;
  cover_thumb_b64?: string | null;
  cover_asset_id?: string | null;
  cover_stream_url?: string | null;
  child_count?: number;
  media_count?: number;
  subfolder_count?: number;
  albums: string[];
  stream_url: string;
  created_at_ms?: number;
  tier?: "Hot" | "Cold";
  dedup_saved_bytes?: number;
}

export interface GitHubUpdateDto {
  current_version: string;
  release_tag: string;
  latest_commit: string;
  release_url: string;
  appimage_url: string | null;
  appimage_size: number | null;
  updated_at: string | null;
}

export interface AuditFinding {
  entry_id: string;
  title: string;
  severity: "Critical" | "Warning" | "Info";
  code: string;
  message: string;
}

export interface VaultAuditReport {
  total_logins: number;
  average_entropy_bits: number;
  reused_groups: number;
  weak_count: number;
  missing_totp_count: number;
  insecure_uri_count: number;
  score: number;
  findings: AuditFinding[];
}

export interface BackendHealth {
  backend_id: string;
  provider: "LocalFs" | "GoogleDrive" | "Dropbox" | "WebDav" | "S3" | "TeraBox";
  ok: boolean;
  latency_ms: number;
  free_bytes: number | null;
  message: string;
  tier?: "Hot" | "Cold" | "Hot + Cold";
}

export interface SyncReport {
  uploaded_snapshots: number;
  applied_remote_snapshots: number;
  merged_ops: number;
  backend_errors: string[];
}

export interface CsvImportReportDto {
  imported_count: number;
  skipped_count: number;
}

export interface UpsertLoginReq {
  id: string | null;
  kind?: "Login" | "SshKey" | "Passkey" | "SecureNote";
  title: string;
  username: string;
  password: string;
  uri: string | null;
  totp_secret: string | null;
  ssh_public_key?: string | null;
  passkey_rp_id?: string | null;
  notes: string;
  tags: string[];
  favorite: boolean;
}

export interface BrowserEventDto {
  timestamp_ms: number;
  action: string;
  origin: string;
  ok: boolean;
  detail: string;
}

export interface BrowserBridgeStatusDto {
  enabled: boolean;
  socket_path: string;
  socket_active: boolean;
  recent_events: BrowserEventDto[];
}

export interface BrowserHostInstallReport {
  wrapper_script: string;
  installed_manifests: string[];
}

export type RegisterBackendReq =
  | { provider: "LocalFs"; id: string; root_dir: string }
  | {
      provider: "GoogleDrive";
      id: string;
      client_id: string;
      refresh_token: string;
      use_app_data_folder: boolean;
    }
  | {
      provider: "Dropbox";
      id: string;
      client_id: string;
      refresh_token: string;
      base_path: string;
    }
  | {
      provider: "WebDav";
      id: string;
      base_url: string;
      username: string;
      password: string;
      root_path: string;
    }
  | {
      provider: "S3";
      id: string;
      endpoint: string;
      region: string;
      bucket: string;
      prefix: string;
      access_key_id: string;
      secret_access_key: string;
    }
  | {
      provider: "TeraBoxWebDav";
      id: string;
      base_url: string;
      username: string;
      password: string;
      root_path: string;
    };
