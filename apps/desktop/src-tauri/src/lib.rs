pub mod browser_bridge;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex, atomic::Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
pub use browser_bridge::run_browser_stdio_host;
use browser_bridge::{
    BrowserBridgeState, BrowserBridgeStatusDto, resolve_browser_host_executable,
    spawn_desktop_browser_socket,
};
use meshvault_crypto::{
    keys::{Argon2Params, generate_passphrase, generate_secure_password},
    p2p_handshake::compute_sas_digits,
};
use meshvault_sync::{
    BackendHealth, DropboxBackend, DropboxConfig, GoogleDriveBackend, GoogleDriveConfig,
    LocalFsBackend, MeshRouter, P2pListenerHandle, P2pSyncReport, ReplicationPolicy, S3Backend,
    S3Config, StorageTier, SyncReport, TeraBoxBackend, TeraBoxConfig, TeraBoxMode, WebDavBackend,
    WebDavConfig, start_p2p_listener, sync_with_p2p_peer,
};
use meshvault_vault::{
    audit::VaultAuditReport,
    browser_bridge::{BrowserHostInstallReport, install_native_messaging_hosts},
    crdt::{LwwField, MediaKind, SecretEntry, SecretItemKind, UriMatchMode, UriRule, VaultNode},
    parse_totp_input,
    store::{EnrolledDevice, VaultSession},
};
use serde::{Deserialize, Serialize};
use tauri::{
    Manager, State,
    http::{Response, StatusCode, header::*},
};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use uuid::Uuid;
use zeroize::Zeroizing;

pub struct AppState {
    pub session: Arc<AsyncMutex<Option<VaultSession>>>,
    pub router: Arc<RwLock<MeshRouter>>,
    pub data_dir: PathBuf,
    pub clipboard_guard: Arc<StdMutex<u64>>,
    pub p2p_listener: Arc<StdMutex<Option<P2pListenerHandle>>>,
    pub browser_bridge: Arc<BrowserBridgeState>,
}

#[derive(Debug, Serialize)]
pub struct VaultStatusDto {
    pub unlocked: bool,
    pub vault_id: Option<String>,
    pub device_name: Option<String>,
    pub secret_count: usize,
    pub media_count: usize,
    pub backends: Vec<String>,
    pub p2p_port: Option<u16>,
}

#[derive(Debug, Serialize)]
pub struct SecretDto {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub has_password: bool,
    pub uris: Vec<String>,
    pub has_totp: bool,
    pub totp_code: Option<String>,
    pub totp_remaining: Option<u64>,
    pub ssh_public_openssh: Option<String>,
    pub passkey_rp_id: Option<String>,
    pub passkey_credential_id: Option<String>,
    pub passkey_sign_count: Option<u32>,
    pub notes: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub updated_at_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct MediaDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub parent_id: Option<String>,
    pub folder_path: String,
    pub mime_type: String,
    pub total_bytes: u64,
    pub chunk_count: usize,
    pub micro_thumb_b64: Option<String>,
    pub cover_thumb_b64: Option<String>,
    pub cover_asset_id: Option<String>,
    pub cover_stream_url: Option<String>,
    pub child_count: u32,
    pub media_count: u32,
    pub subfolder_count: u32,
    pub albums: Vec<String>,
    pub stream_url: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Serialize)]
pub struct GitHubUpdateDto {
    pub current_version: String,
    pub release_tag: String,
    pub latest_commit: String,
    pub release_url: String,
    pub appimage_url: Option<String>,
    pub appimage_size: Option<u64>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct P2pPairingInfoDto {
    pub vault_id: String,
    pub device_id: String,
    pub device_name: String,
    pub verifying_key_hex: String,
    pub pairing_uri: String,
    pub listening_port: Option<u16>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertLoginReq {
    pub id: Option<String>,
    pub kind: Option<String>,
    pub title: String,
    pub username: String,
    pub password: String,
    pub uri: Option<String>,
    pub totp_secret: Option<String>,
    pub ssh_public_key: Option<String>,
    pub passkey_rp_id: Option<String>,
    pub notes: String,
    pub tags: Vec<String>,
    pub favorite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "provider")]
pub enum RegisterBackendReq {
    LocalFs {
        id: String,
        root_dir: String,
    },
    GoogleDrive {
        id: String,
        client_id: String,
        refresh_token: String,
        use_app_data_folder: bool,
    },
    Dropbox {
        id: String,
        client_id: String,
        refresh_token: String,
        base_path: String,
    },
    WebDav {
        id: String,
        base_url: String,
        username: String,
        password: String,
        root_path: String,
    },
    S3 {
        id: String,
        endpoint: String,
        region: String,
        bucket: String,
        prefix: String,
        access_key_id: String,
        secret_access_key: String,
    },
    TeraBoxWebDav {
        id: String,
        base_url: String,
        username: String,
        password: String,
        root_path: String,
    },
}

#[tauri::command]
async fn create_vault(
    state: State<'_, AppState>,
    master_password: String,
    device_name: String,
) -> Result<String, String> {
    std::fs::create_dir_all(&state.data_dir).map_err(|e| e.to_string())?;
    let db_path = state.data_dir.join("meshvault.db");
    let pw = Zeroizing::new(master_password.into_bytes());
    let (sess, recovery) =
        VaultSession::create(db_path, &pw, device_name, Argon2Params::desktop_default())
            .map_err(|e| e.to_string())?;
    *state.session.lock().await = Some(sess);
    Ok(recovery)
}

#[tauri::command]
async fn unlock_vault(
    state: State<'_, AppState>,
    master_password: String,
) -> Result<VaultStatusDto, String> {
    let db_path = state.data_dir.join("meshvault.db");
    let pw = Zeroizing::new(master_password.into_bytes());
    let sess = VaultSession::open_with_password(db_path, &pw).map_err(|e| e.to_string())?;
    *state.session.lock().await = Some(sess);
    vault_status(state).await
}

#[tauri::command]
async fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    if let Some(mut handle) = state.p2p_listener.lock().unwrap().take() {
        handle.stop();
    }
    *state.session.lock().await = None;
    Ok(())
}

#[tauri::command]
async fn vault_status(state: State<'_, AppState>) -> Result<VaultStatusDto, String> {
    let guard = state.session.lock().await;
    let backends = state.router.read().await.backend_ids();
    let p2p_port = state.p2p_listener.lock().unwrap().as_ref().map(|h| h.port);
    match guard.as_ref() {
        Some(sess) => Ok(VaultStatusDto {
            unlocked: true,
            vault_id: Some(sess.header.vault_id.to_string()),
            device_name: Some(sess.local_device.device_name.clone()),
            secret_count: sess.state.active_secrets().len(),
            media_count: sess
                .state
                .active_nodes()
                .into_iter()
                .filter(|n| n.media.value.is_some())
                .count(),
            backends,
            p2p_port,
        }),
        None => Ok(VaultStatusDto {
            unlocked: false,
            vault_id: None,
            device_name: None,
            secret_count: 0,
            media_count: 0,
            backends,
            p2p_port: None,
        }),
    }
}

#[tauri::command]
async fn generate_password_cmd(length: u32, include_symbols: bool) -> Result<String, String> {
    generate_secure_password(length as usize, include_symbols).map_err(|e| e.to_string())
}

#[tauri::command]
async fn generate_passphrase_cmd(
    word_count: u32,
    separator: Option<String>,
) -> Result<String, String> {
    let sep = separator.unwrap_or_else(|| "-".into());
    generate_passphrase(word_count as usize, &sep).map_err(|e| e.to_string())
}

#[derive(Debug, Serialize)]
pub struct CsvImportReportDto {
    pub imported_count: usize,
    pub skipped_count: usize,
}

#[tauri::command]
async fn import_passwords_csv(
    state: State<'_, AppState>,
    csv_content: String,
) -> Result<CsvImportReportDto, String> {
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    let rep = sess
        .import_passwords_csv(&csv_content)
        .map_err(|e| e.to_string())?;
    Ok(CsvImportReportDto {
        imported_count: rep.imported_count,
        skipped_count: rep.skipped_count,
    })
}

#[tauri::command]
async fn export_encrypted_backup(
    state: State<'_, AppState>,
    dest_path: Option<String>,
) -> Result<String, String> {
    let guard = state.session.lock().await;
    let sess = guard.as_ref().ok_or("Vault is locked")?;
    let target = match dest_path.filter(|p| !p.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let fname = format!("meshvault-backup-{secs}.db");
            state.data_dir.join(fname)
        }
    };
    sess.export_encrypted_backup(Path::new(&target))
        .map_err(|e| e.to_string())?;
    Ok(target.to_string_lossy().into_owned())
}

#[tauri::command]
async fn rotate_master_password(
    state: State<'_, AppState>,
    new_password: String,
) -> Result<(), String> {
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    sess.rotate_master_password(new_password.as_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_secrets(state: State<'_, AppState>) -> Result<Vec<SecretDto>, String> {
    let guard = state.session.lock().await;
    let sess = guard.as_ref().ok_or("Vault is locked")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let out = sess
        .state
        .active_secrets()
        .into_iter()
        .map(|s| {
            let totp = s
                .totp
                .value
                .as_ref()
                .and_then(|_| sess.compute_totp(s.id, now).ok());
            SecretDto {
                id: s.id.to_string(),
                kind: format!("{:?}", s.kind),
                title: s.title.value.clone(),
                username: s.username.value.clone(),
                has_password: !s.password.value.is_empty(),
                uris: s.uris.value.iter().map(|u| u.uri.clone()).collect(),
                has_totp: s.totp.value.is_some(),
                totp_code: totp.as_ref().map(|t| t.code.clone()),
                totp_remaining: totp.map(|t| t.remaining_seconds),
                ssh_public_openssh: s.ssh_public_openssh.value.clone(),
                passkey_rp_id: s.passkey_rp_id.value.clone(),
                passkey_credential_id: s.passkey_credential_id.value.clone(),
                passkey_sign_count: if s.kind == SecretItemKind::Passkey {
                    Some(s.passkey_sign_count.value)
                } else {
                    None
                },
                notes: s.notes.value.clone(),
                tags: s.tags.value.clone(),
                favorite: s.favorite.value,
                updated_at_ms: s.password.ts.wall_ms.max(s.notes.ts.wall_ms),
            }
        })
        .collect();
    Ok(out)
}

#[tauri::command]
async fn reveal_password(state: State<'_, AppState>, entry_id: String) -> Result<String, String> {
    let guard = state.session.lock().await;
    let sess = guard.as_ref().ok_or("Vault is locked")?;
    let uuid = Uuid::parse_str(&entry_id).map_err(|e| e.to_string())?;
    let entry = sess
        .state
        .secrets
        .get(&uuid)
        .ok_or_else(|| "Entry not found".to_string())?;
    Ok(entry.password.value.clone())
}

#[tauri::command]
async fn copy_secret_wayland(
    state: State<'_, AppState>,
    entry_id: String,
    clear_after_secs: u64,
) -> Result<(), String> {
    let secret = {
        let guard = state.session.lock().await;
        let sess = guard.as_ref().ok_or("Vault is locked")?;
        let uuid = Uuid::parse_str(&entry_id).map_err(|e| e.to_string())?;
        let entry = sess
            .state
            .secrets
            .get(&uuid)
            .ok_or_else(|| "Entry not found".to_string())?;
        Zeroizing::new(entry.password.value.clone())
    };

    let mut child = Command::new("wl-copy")
        .arg("--sensitive")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to invoke wl-copy: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin
            .write_all(secret.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    child.wait().map_err(|e| e.to_string())?;

    let token = {
        let mut g = state.clipboard_guard.lock().unwrap();
        *g = g.wrapping_add(1);
        *g
    };
    let guard_arc = Arc::clone(&state.clipboard_guard);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(clear_after_secs)).await;
        if *guard_arc.lock().unwrap() == token {
            let _ = Command::new("wl-copy").arg("--clear").status();
        }
    });
    Ok(())
}

#[tauri::command]
async fn upsert_login(state: State<'_, AppState>, req: UpsertLoginReq) -> Result<String, String> {
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    let id = match req.id {
        Some(s) => Uuid::parse_str(&s).map_err(|e| e.to_string())?,
        None => Uuid::new_v4(),
    };
    let ts = sess.next_timestamp();
    let uris = req
        .uri
        .filter(|u| !u.trim().is_empty())
        .map(|u| {
            vec![UriRule {
                uri: u,
                match_mode: UriMatchMode::BaseDomain,
            }]
        })
        .unwrap_or_default();

    let mut entry = SecretEntry::new_login(id, req.title, req.username, req.password, uris, ts);
    entry.kind = match req.kind.as_deref() {
        Some("SshKey") => SecretItemKind::SshKey,
        Some("Passkey") => SecretItemKind::Passkey,
        Some("SecureNote") => SecretItemKind::SecureNote,
        _ => SecretItemKind::Login,
    };
    entry.notes = LwwField::new(req.notes, ts);
    entry.tags = LwwField::new(req.tags, ts);
    entry.favorite = LwwField::new(req.favorite, ts);
    if let Some(sec) = req.totp_secret.filter(|s| !s.trim().is_empty()) {
        let parsed = parse_totp_input(&sec);
        let err = "Invalid TOTP secret or otpauth URI".to_string();
        let (cfg, _, _) = parsed.ok_or(err)?;
        entry.totp = LwwField::new(Some(cfg), ts);
    }
    if let Some(pk) = req.ssh_public_key.filter(|s| !s.trim().is_empty()) {
        entry.ssh_public_openssh = LwwField::new(Some(pk), ts);
    }
    if let Some(rp) = req.passkey_rp_id.filter(|s| !s.trim().is_empty()) {
        entry.passkey_rp_id = LwwField::new(Some(rp), ts);
    }
    sess.upsert_secret(entry).map_err(|e| e.to_string())?;
    Ok(id.to_string())
}

#[tauri::command]
async fn run_audit(state: State<'_, AppState>) -> Result<VaultAuditReport, String> {
    let guard = state.session.lock().await;
    let sess = guard.as_ref().ok_or("Vault is locked")?;
    Ok(sess.run_audit())
}

fn format_asset_stream_url(id: Uuid) -> String {
    format!("mvmedia://localhost/asset/{id}")
}

#[tauri::command]
async fn list_media(state: State<'_, AppState>) -> Result<Vec<MediaDto>, String> {
    let guard = state.session.lock().await;
    let sess = guard.as_ref().ok_or("Vault is locked")?;
    Ok(sess
        .list_gallery_nodes()
        .into_iter()
        .map(|g| {
            let cover_stream_url = g.cover_asset_id.map(format_asset_stream_url);
            MediaDto {
                id: g.id.to_string(),
                name: g.name,
                kind: format!("{:?}", g.kind),
                parent_id: g.parent_id.map(|u| u.to_string()),
                folder_path: g.folder_path,
                mime_type: g.mime_type,
                total_bytes: g.total_bytes,
                chunk_count: g.chunk_count as usize,
                micro_thumb_b64: g.micro_thumb_b64,
                cover_thumb_b64: g.cover_thumb_b64,
                cover_asset_id: g.cover_asset_id.map(|u| u.to_string()),
                cover_stream_url,
                child_count: g.child_count,
                media_count: g.media_count,
                subfolder_count: g.subfolder_count,
                albums: g.albums,
                stream_url: format!("mvmedia://localhost/asset/{}", g.id),
                created_at_ms: g.created_at_ms,
            }
        })
        .collect())
}

#[tauri::command]
async fn ensure_media_folder(
    state: State<'_, AppState>,
    parent_id: Option<String>,
    path_segments: Vec<String>,
) -> Result<Option<String>, String> {
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    let base = match parent_id.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(Uuid::parse_str(s).map_err(|e| e.to_string())?),
        None => None,
    };
    let leaf = sess
        .ensure_media_folder(base, &path_segments)
        .map_err(|e| e.to_string())?;
    Ok(leaf.map(|u| u.to_string()))
}

#[tauri::command]
async fn delete_media_node(state: State<'_, AppState>, node_id: String) -> Result<u32, String> {
    let uuid = Uuid::parse_str(&node_id).map_err(|e| e.to_string())?;
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    let n = sess
        .delete_media_node_recursive(uuid)
        .map_err(|e| e.to_string())?;
    Ok(n as u32)
}

#[tauri::command]
async fn move_media_node(
    state: State<'_, AppState>,
    node_id: String,
    new_parent_id: Option<String>,
    new_name: Option<String>,
) -> Result<(), String> {
    let uuid = Uuid::parse_str(&node_id).map_err(|e| e.to_string())?;
    let parent_uuid = match new_parent_id.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(Uuid::parse_str(s).map_err(|e| e.to_string())?),
        None => None,
    };
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    sess.move_media_node(uuid, parent_uuid, new_name)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn ingest_media_file(
    state: State<'_, AppState>,
    path: String,
    album: String,
) -> Result<String, String> {
    let bytes = tokio::fs::read(&path).await.map_err(|e| e.to_string())?;
    let name = std::path::Path::new(&path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "asset.bin".into());
    let lower = name.to_ascii_lowercase();
    let mime = if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".webm") {
        "video/webm"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else {
        "application/octet-stream"
    };

    let mut sess_guard = state.session.lock().await;
    let sess = sess_guard.as_mut().ok_or("Vault is locked")?;
    let router = state.router.read().await;
    let asset_id = Uuid::new_v4();
    let tier = if bytes.len() > 512 * 1024 {
        StorageTier::Cold
    } else {
        StorageTier::Hot
    };
    let meta = router
        .ingest_media(sess, asset_id, mime, &bytes, None, tier)
        .await
        .map_err(|e| e.to_string())?;
    let ts = sess.next_timestamp();
    let kind = if mime.starts_with("video/") {
        MediaKind::Video
    } else if mime.starts_with("image/") {
        MediaKind::Photo
    } else {
        MediaKind::Document
    };
    sess.upsert_node(VaultNode {
        id: asset_id,
        kind,
        name: LwwField::new(name, ts),
        parent_id: None,
        parent_ts: ts,
        albums: LwwField::new(vec![album], ts),
        media: LwwField::new(Some(meta), ts),
        deleted: LwwField::new(false, ts),
    })
    .map_err(|e| e.to_string())?;
    Ok(asset_id.to_string())
}

#[tauri::command]
async fn ingest_media_bytes(
    state: State<'_, AppState>,
    name: String,
    mime_type: String,
    bytes_b64: String,
    album: String,
    parent_id: Option<String>,
    micro_thumb_b64: Option<String>,
) -> Result<String, String> {
    let bytes = STANDARD
        .decode(bytes_b64.trim())
        .map_err(|e| format!("invalid base64 payload: {e}"))?;
    let mime = if mime_type.trim().is_empty() {
        "application/octet-stream".to_string()
    } else {
        mime_type
    };
    let parent_uuid = match parent_id.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(Uuid::parse_str(s).map_err(|e| e.to_string())?),
        None => None,
    };
    let mut sess_guard = state.session.lock().await;
    let sess = sess_guard.as_mut().ok_or("Vault is locked")?;
    let router = state.router.read().await;
    let asset_id = Uuid::new_v4();
    let tier = if bytes.len() > 512 * 1024 {
        StorageTier::Cold
    } else {
        StorageTier::Hot
    };
    let meta = router
        .ingest_media(sess, asset_id, &mime, &bytes, micro_thumb_b64, tier)
        .await
        .map_err(|e| e.to_string())?;
    let ts = sess.next_timestamp();
    let kind = if mime.starts_with("video/") {
        MediaKind::Video
    } else if mime.starts_with("image/") {
        MediaKind::Photo
    } else {
        MediaKind::Document
    };
    sess.upsert_node(VaultNode {
        id: asset_id,
        kind,
        name: LwwField::new(name, ts),
        parent_id: parent_uuid,
        parent_ts: ts,
        albums: LwwField::new(vec![album], ts),
        media: LwwField::new(Some(meta), ts),
        deleted: LwwField::new(false, ts),
    })
    .map_err(|e| e.to_string())?;
    Ok(asset_id.to_string())
}

fn is_appimage_asset(a: &serde_json::Value) -> bool {
    let Some(n) = a["name"].as_str() else {
        return false;
    };
    n.ends_with(".AppImage")
}

#[tauri::command]
async fn check_github_update() -> Result<GitHubUpdateDto, String> {
    let client = reqwest::Client::builder()
        .user_agent("MeshVault-Desktop/0.2")
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get("https://api.github.com/repos/Knox1986X/MeshVault/releases/tags/preview-latest")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("GitHub API HTTP {}", resp.status()));
    }
    let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let assets = json["assets"].as_array().cloned().unwrap_or_default();
    let appimg = assets.iter().find(|a| is_appimage_asset(a));
    let appimage_url = appimg.and_then(|a| a["browser_download_url"].as_str());
    let updated_at = appimg.and_then(|a| a["updated_at"].as_str());
    let release_tag = json["tag_name"].as_str().unwrap_or("preview-latest");
    let raw_sha = json["target_commitish"].as_str().unwrap_or_default();
    let latest_commit: String = raw_sha.chars().take(8).collect();
    let default_url = "https://github.com/Knox1986X/MeshVault/releases/tag/preview-latest";
    let release_url = json["html_url"].as_str().unwrap_or(default_url);
    Ok(GitHubUpdateDto {
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        release_tag: release_tag.to_string(),
        latest_commit,
        release_url: release_url.to_string(),
        appimage_url: appimage_url.map(ToString::to_string),
        appimage_size: appimg.and_then(|a| a["size"].as_u64()),
        updated_at: updated_at.map(ToString::to_string),
    })
}

#[tauri::command]
async fn delete_secret(state: State<'_, AppState>, entry_id: String) -> Result<(), String> {
    let uuid = Uuid::parse_str(&entry_id).map_err(|e| e.to_string())?;
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    sess.delete_secret(uuid).map_err(|e| e.to_string())
}

#[tauri::command]
async fn generate_ssh_key(
    state: State<'_, AppState>,
    title: String,
    username: String,
) -> Result<String, String> {
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    let (_, pubkey) = sess
        .generate_and_save_ssh_key(title, username)
        .map_err(|e| e.to_string())?;
    Ok(pubkey)
}

#[tauri::command]
async fn create_passkey_cmd(
    state: State<'_, AppState>,
    rp_id: String,
    rp_name: String,
    username: String,
) -> Result<String, String> {
    let clean_rp = rp_id.trim().to_ascii_lowercase();
    if clean_rp.is_empty() {
        return Err("rp_id is required".into());
    }
    let origin = format!("https://{clean_rp}");
    let challenge_bytes =
        meshvault_crypto::keys::random_bytes::<32>().map_err(|e| e.to_string())?;
    let challenge = URL_SAFE_NO_PAD.encode(challenge_bytes);
    let user_id_bytes = meshvault_crypto::keys::random_bytes::<16>().map_err(|e| e.to_string())?;
    let user_id = URL_SAFE_NO_PAD.encode(user_id_bytes);
    let display_rp = if rp_name.trim().is_empty() {
        clean_rp.clone()
    } else {
        rp_name
    };
    let req_json = serde_json::json!({
        "rp": { "id": clean_rp, "name": display_rp },
        "user": { "id": user_id, "name": username, "displayName": username },
        "challenge": challenge,
        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
    })
    .to_string();

    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    let (id, _) = sess
        .register_webauthn_passkey(&req_json, &origin, None)
        .map_err(|e| e.to_string())?;
    Ok(id.to_string())
}

#[tauri::command]
async fn test_passkey_assertion_cmd(
    state: State<'_, AppState>,
    secret_id: String,
) -> Result<String, String> {
    let uuid = Uuid::parse_str(&secret_id).map_err(|e| e.to_string())?;
    let mut guard = state.session.lock().await;
    let sess = guard.as_mut().ok_or("Vault is locked")?;
    let rp_id = sess
        .state
        .secrets
        .get(&uuid)
        .and_then(|s| s.passkey_rp_id.value.clone())
        .ok_or_else(|| "Passkey missing RP ID".to_string())?;
    let origin = format!("https://{rp_id}");
    let challenge_bytes =
        meshvault_crypto::keys::random_bytes::<32>().map_err(|e| e.to_string())?;
    let challenge = URL_SAFE_NO_PAD.encode(challenge_bytes);
    let req_json = serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
    })
    .to_string();
    let (_, auth_json) = sess
        .authenticate_webauthn_passkey(Some(uuid), &req_json, &origin, None)
        .map_err(|e| e.to_string())?;
    Ok(auth_json)
}

#[tauri::command]
async fn browser_bridge_status(
    state: State<'_, AppState>,
) -> Result<BrowserBridgeStatusDto, String> {
    Ok(state.browser_bridge.snapshot())
}

#[tauri::command]
async fn set_browser_bridge_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<BrowserBridgeStatusDto, String> {
    state
        .browser_bridge
        .enabled
        .store(enabled, Ordering::Relaxed);
    Ok(state.browser_bridge.snapshot())
}

#[tauri::command]
async fn install_browser_hosts(
    chromium_extension_ids: Vec<String>,
    firefox_extension_id: Option<String>,
) -> Result<BrowserHostInstallReport, String> {
    let exe = resolve_browser_host_executable();
    install_native_messaging_hosts(
        &exe,
        &chromium_extension_ids,
        firefox_extension_id.as_deref(),
        None,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn detect_local_ips() -> Result<Vec<String>, String> {
    let mut ips = Vec::new();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.0.2.1:80").is_ok()
        && let Ok(addr) = sock.local_addr()
        && !addr.ip().is_loopback()
    {
        ips.push(addr.ip().to_string());
    }
    if let Ok(out) = Command::new("hostname").arg("-I").output()
        && out.status.success()
    {
        for tok in String::from_utf8_lossy(&out.stdout).split_whitespace() {
            if tok.contains('.') && !tok.starts_with("127.") && !ips.iter().any(|x| x == tok) {
                ips.push(tok.to_string());
            }
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".into());
    }
    Ok(ips)
}

#[tauri::command]
async fn register_backend(
    state: State<'_, AppState>,
    req: RegisterBackendReq,
) -> Result<(), String> {
    let mut router = state.router.write().await;
    match req {
        RegisterBackendReq::LocalFs { id, root_dir } => {
            let b = LocalFsBackend::new(id, root_dir).map_err(|e| e.to_string())?;
            router.add_backend(Arc::new(b));
        }
        RegisterBackendReq::GoogleDrive {
            id,
            client_id,
            refresh_token,
            use_app_data_folder,
        } => {
            let b = GoogleDriveBackend::new(GoogleDriveConfig {
                id,
                client_id,
                client_secret: None,
                refresh_token,
                use_app_data_folder,
                root_folder_name: "MeshVault".into(),
            })
            .map_err(|e| e.to_string())?;
            router.add_backend(Arc::new(b));
        }
        RegisterBackendReq::Dropbox {
            id,
            client_id,
            refresh_token,
            base_path,
        } => {
            let b = DropboxBackend::new(DropboxConfig {
                id,
                client_id,
                refresh_token,
                base_path,
            })
            .map_err(|e| e.to_string())?;
            router.add_backend(Arc::new(b));
        }
        RegisterBackendReq::WebDav {
            id,
            base_url,
            username,
            password,
            root_path,
        } => {
            let b = WebDavBackend::new(WebDavConfig {
                id,
                base_url,
                username,
                password,
                root_path,
            })
            .map_err(|e| e.to_string())?;
            router.add_backend(Arc::new(b));
        }
        RegisterBackendReq::S3 {
            id,
            endpoint,
            region,
            bucket,
            prefix,
            access_key_id,
            secret_access_key,
        } => {
            let b = S3Backend::new(S3Config {
                id,
                endpoint,
                region,
                bucket,
                prefix,
                access_key_id,
                secret_access_key,
                force_path_style: true,
            })
            .map_err(|e| e.to_string())?;
            router.add_backend(Arc::new(b));
        }
        RegisterBackendReq::TeraBoxWebDav {
            id,
            base_url,
            username,
            password,
            root_path,
        } => {
            let b = TeraBoxBackend::new(TeraBoxConfig {
                id,
                mode: TeraBoxMode::WebDavBridge {
                    base_url,
                    username,
                    password,
                    root_path,
                },
            })
            .map_err(|e| e.to_string())?;
            router.add_backend(Arc::new(b));
        }
    }
    Ok(())
}

#[tauri::command]
async fn sync_mesh(state: State<'_, AppState>) -> Result<SyncReport, String> {
    let mut sess_guard = state.session.lock().await;
    let sess = sess_guard.as_mut().ok_or("Vault is locked")?;
    let router = state.router.read().await;
    router.sync_vault(sess).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn backend_health(state: State<'_, AppState>) -> Result<Vec<BackendHealth>, String> {
    let router = state.router.read().await;
    Ok(router.health_all().await)
}

#[tauri::command]
async fn p2p_pairing_info(
    state: State<'_, AppState>,
    advertise_ip: Option<String>,
) -> Result<P2pPairingInfoDto, String> {
    let guard = state.session.lock().await;
    let sess = guard.as_ref().ok_or("Vault is locked")?;
    let port = state.p2p_listener.lock().unwrap().as_ref().map(|h| h.port);
    let ip = advertise_ip.unwrap_or_else(|| "127.0.0.1".into());
    let vk_hex = hex::encode(sess.signing_key().verifying_key_bytes());
    let vault_id = sess.header.vault_id.to_string();
    let device_id = sess.local_device.device_id.to_string();
    let device_name = sess.local_device.device_name.clone();
    let p = port.unwrap_or(47890);
    let pairing_uri = format!(
        "mvpair://v1?vault={}&dev={}&name={}&vk={}&ep={}:{}",
        urlencoding::encode(&vault_id),
        urlencoding::encode(&device_id),
        urlencoding::encode(&device_name),
        vk_hex,
        ip,
        p
    );
    Ok(P2pPairingInfoDto {
        vault_id,
        device_id,
        device_name,
        verifying_key_hex: vk_hex,
        pairing_uri,
        listening_port: port,
    })
}

#[tauri::command]
async fn start_p2p_listener_cmd(state: State<'_, AppState>, port: u16) -> Result<u16, String> {
    if state.session.lock().await.is_none() {
        return Err("Vault is locked".into());
    }
    if let Some(existing) = state.p2p_listener.lock().unwrap().as_ref() {
        return Ok(existing.port);
    }
    let handle = start_p2p_listener(
        &format!("0.0.0.0:{port}"),
        state.session.clone(),
        state.router.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let actual_port = handle.port;
    *state.p2p_listener.lock().unwrap() = Some(handle);
    Ok(actual_port)
}

#[tauri::command]
async fn stop_p2p_listener_cmd(state: State<'_, AppState>) -> Result<(), String> {
    if let Some(mut handle) = state.p2p_listener.lock().unwrap().take() {
        handle.stop();
    }
    Ok(())
}

#[tauri::command]
async fn compute_p2p_sas_cmd(
    state: State<'_, AppState>,
    peer_verifying_key_hex: String,
) -> Result<String, String> {
    let guard = state.session.lock().await;
    let sess = guard.as_ref().ok_or("Vault is locked")?;
    let local_vk = hex::encode(sess.signing_key().verifying_key_bytes());
    Ok(compute_sas_digits(
        &sess.header.vault_id.to_string(),
        &local_vk,
        &peer_verifying_key_hex,
    ))
}

#[tauri::command]
async fn enroll_and_sync_p2p_peer(
    state: State<'_, AppState>,
    device_id: String,
    device_name: String,
    verifying_key_hex: String,
    host: String,
    port: u16,
) -> Result<P2pSyncReport, String> {
    let dev_uuid = Uuid::parse_str(&device_id).map_err(|e| e.to_string())?;
    {
        let mut guard = state.session.lock().await;
        let sess = guard.as_mut().ok_or("Vault is locked")?;
        sess.enroll_device(EnrolledDevice {
            device_id: dev_uuid,
            name: device_name,
            verifying_key_hex: verifying_key_hex.trim().to_ascii_lowercase(),
            added_at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        })
        .map_err(|e| e.to_string())?;
    }
    sync_with_p2p_peer(
        &host,
        port,
        &verifying_key_hex,
        state.session.clone(),
        state.router.clone(),
    )
    .await
    .map_err(|e| e.to_string())
}

fn parse_range_header(header_val: &str, total: u64) -> Option<(u64, u64)> {
    let spec = header_val.strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    let start: u64 = start_s.parse().ok()?;
    let end: u64 = if end_s.is_empty() {
        (start + 1_048_575).min(total.saturating_sub(1))
    } else {
        end_s.parse::<u64>().ok()?.min(total.saturating_sub(1))
    };
    if start <= end && end < total {
        Some((start, end))
    } else {
        None
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let session_arc: Arc<AsyncMutex<Option<VaultSession>>> = Arc::new(AsyncMutex::new(None));
    let router_arc: Arc<RwLock<MeshRouter>> =
        Arc::new(RwLock::new(MeshRouter::new(ReplicationPolicy::MirrorAll)));

    let browser_bridge_arc = Arc::new(BrowserBridgeState::new());
    let stream_session = Arc::clone(&session_arc);
    let stream_router = Arc::clone(&router_arc);
    let setup_session = Arc::clone(&session_arc);
    let setup_bridge = Arc::clone(&browser_bridge_arc);

    tauri::Builder::default()
        .setup(move |app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| PathBuf::from("./meshvault_data"));
            let mirror_dir = data_dir.join("local_mirror");
            if let Ok(local) = LocalFsBackend::new("local_mirror", mirror_dir) {
                let r = Arc::clone(&router_arc);
                tauri::async_runtime::block_on(async move {
                    r.write().await.add_backend(Arc::new(local));
                });
            }
            spawn_desktop_browser_socket(setup_session, Arc::clone(&setup_bridge));
            app.manage(AppState {
                session: Arc::clone(&session_arc),
                router: Arc::clone(&router_arc),
                data_dir,
                clipboard_guard: Arc::new(StdMutex::new(0)),
                p2p_listener: Arc::new(StdMutex::new(None)),
                browser_bridge: setup_bridge,
            });
            Ok(())
        })
        .register_asynchronous_uri_scheme_protocol("mvmedia", move |_ctx, request, responder| {
            let sess_arc = Arc::clone(&stream_session);
            let rtr_arc = Arc::clone(&stream_router);
            tauri::async_runtime::spawn(async move {
                let path = request.uri().path();
                let asset_id_str = path.trim_start_matches("/asset/");
                let Ok(asset_id) = Uuid::parse_str(asset_id_str) else {
                    responder.respond(
                        Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Vec::new())
                            .unwrap(),
                    );
                    return;
                };

                let sess_guard = sess_arc.lock().await;
                let Some(sess) = sess_guard.as_ref() else {
                    responder.respond(
                        Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(Vec::new())
                            .unwrap(),
                    );
                    return;
                };
                let Some(media) = sess
                    .state
                    .nodes
                    .get(&asset_id)
                    .and_then(|n| n.media.value.clone())
                else {
                    responder.respond(
                        Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Vec::new())
                            .unwrap(),
                    );
                    return;
                };

                let total = media.total_plain_bytes;
                let range_hdr = request
                    .headers()
                    .get("range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| parse_range_header(s, total));

                let (start, end, status) = match range_hdr {
                    Some((s, e)) => (s, e, StatusCode::PARTIAL_CONTENT),
                    None => (
                        0,
                        total.saturating_sub(1).min(2 * 1024 * 1024),
                        StatusCode::OK,
                    ),
                };
                let len = if total == 0 { 0 } else { end - start + 1 };

                let rtr = rtr_arc.read().await;
                match rtr
                    .read_media_range(sess, asset_id, &media, start, len)
                    .await
                {
                    Ok(bytes) => {
                        let mut builder = Response::builder()
                            .status(status)
                            .header(CONTENT_TYPE, media.mime_type.as_str())
                            .header(ACCEPT_RANGES, "bytes")
                            .header(CONTENT_LENGTH, bytes.len().to_string());
                        if status == StatusCode::PARTIAL_CONTENT {
                            builder = builder
                                .header(CONTENT_RANGE, format!("bytes {start}-{end}/{total}"));
                        }
                        responder.respond(builder.body(bytes).unwrap());
                    }
                    Err(_) => {
                        responder.respond(
                            Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .body(Vec::new())
                                .unwrap(),
                        );
                    }
                }
            });
        })
        .invoke_handler(tauri::generate_handler![
            create_vault,
            unlock_vault,
            lock_vault,
            vault_status,
            generate_password_cmd,
            generate_passphrase_cmd,
            import_passwords_csv,
            export_encrypted_backup,
            rotate_master_password,
            list_secrets,
            reveal_password,
            copy_secret_wayland,
            upsert_login,
            delete_secret,
            generate_ssh_key,
            create_passkey_cmd,
            test_passkey_assertion_cmd,
            run_audit,
            list_media,
            ensure_media_folder,
            move_media_node,
            delete_media_node,
            ingest_media_file,
            ingest_media_bytes,
            check_github_update,
            register_backend,
            sync_mesh,
            backend_health,
            p2p_pairing_info,
            start_p2p_listener_cmd,
            stop_p2p_listener_cmd,
            compute_p2p_sas_cmd,
            enroll_and_sync_p2p_peer,
            browser_bridge_status,
            set_browser_bridge_enabled,
            install_browser_hosts,
            detect_local_ips,
        ])
        .run(tauri::generate_context!())
        .expect("error while running MeshVault Tauri desktop application");
}
