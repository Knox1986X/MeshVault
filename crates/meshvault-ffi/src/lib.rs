use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};

use meshvault_crypto::keys::{Argon2Params, generate_passphrase, generate_secure_password};
use meshvault_sync::{
    DropboxBackend, DropboxConfig, GoogleDriveBackend, GoogleDriveConfig, LocalFsBackend,
    MeshRouter, P2pListenerHandle, ReplicationPolicy, S3Backend, S3Config, StorageTier,
    TeraBoxBackend, TeraBoxConfig, TeraBoxMode, WebDavBackend, WebDavConfig, start_p2p_listener,
    sync_with_p2p_peer,
};
use meshvault_vault::{
    crdt::{LwwField, MediaKind, SecretEntry, SecretItemKind, UriMatchMode, UriRule, VaultNode},
    estimate_password_entropy, parse_totp_input,
    store::{EnrolledDevice, VaultSession},
};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use uuid::Uuid;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("Vault is locked")]
    Locked,
    #[error("Invalid credentials or recovery key")]
    BadCredentials,
    #[error("Storage or sync error: {msg}")]
    SyncFailed { msg: String },
    #[error("Invalid input: {msg}")]
    InvalidInput { msg: String },
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSecretItem {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub primary_uri: Option<String>,
    pub has_totp: bool,
    pub totp_secret: Option<String>,
    pub ssh_public_openssh: Option<String>,
    pub passkey_rp_id: Option<String>,
    pub passkey_credential_id: Option<String>,
    pub notes: String,
    pub favorite: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeyCreateResult {
    pub secret_id: String,
    pub registration_response_json: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeyAssertResult {
    pub secret_id: String,
    pub authentication_response_json: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTotpResult {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMediaItem {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub parent_id: Option<String>,
    pub folder_path: String,
    pub mime_type: String,
    pub total_bytes: u64,
    pub micro_thumb_b64: Option<String>,
    pub cover_thumb_b64: Option<String>,
    pub cover_asset_id: Option<String>,
    pub child_count: u32,
    pub media_count: u32,
    pub subfolder_count: u32,
    pub chunk_count: u32,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAuditSummary {
    pub score: u8,
    pub total_logins: u32,
    pub weak_count: u32,
    pub reused_groups: u32,
    pub missing_totp_count: u32,
    pub finding_messages: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBackendHealth {
    pub backend_id: String,
    pub provider: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPairingInfo {
    pub vault_id: String,
    pub device_id: String,
    pub device_name: String,
    pub verifying_key_hex: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCreateResult {
    pub handle: Arc<MeshVaultHandle>,
    pub recovery_code: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSyncReport {
    pub uploaded_snapshots: u32,
    pub applied_remote_snapshots: u32,
    pub merged_ops: u32,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiP2pSyncReport {
    pub sent_snapshots: u32,
    pub applied_remote_snapshots: u32,
    pub transferred_chunks: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCsvImportReport {
    pub imported_count: u32,
    pub skipped_count: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTotpParsed {
    pub secret_base32: String,
    pub period: u64,
    pub digits: u32,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

#[derive(uniffi::Object)]
pub struct MeshVaultHandle {
    runtime: tokio::runtime::Runtime,
    session: Arc<AsyncMutex<Option<VaultSession>>>,
    router: Arc<RwLock<MeshRouter>>,
    p2p_listener: StdMutex<Option<P2pListenerHandle>>,
}

impl std::fmt::Debug for MeshVaultHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshVaultHandle").finish_non_exhaustive()
    }
}

#[uniffi::export]
pub fn create_mobile_vault(
    db_path: String,
    master_password: String,
    device_name: String,
) -> Result<FfiCreateResult, FfiError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;

    let (session, recovery_code) = VaultSession::create(
        &db_path,
        master_password.as_bytes(),
        device_name,
        Argon2Params::mobile_default(),
    )
    .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;

    let handle = Arc::new(MeshVaultHandle {
        runtime,
        session: Arc::new(AsyncMutex::new(Some(session))),
        router: Arc::new(RwLock::new(MeshRouter::new(ReplicationPolicy::MirrorAll))),
        p2p_listener: StdMutex::new(None),
    });
    Ok(FfiCreateResult {
        handle,
        recovery_code,
    })
}

#[uniffi::export]
pub fn open_vault_password(
    db_path: String,
    master_password: String,
) -> Result<Arc<MeshVaultHandle>, FfiError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;

    let session = VaultSession::open_with_password(&db_path, master_password.as_bytes())
        .map_err(|_| FfiError::BadCredentials)?;

    Ok(Arc::new(MeshVaultHandle {
        runtime,
        session: Arc::new(AsyncMutex::new(Some(session))),
        router: Arc::new(RwLock::new(MeshRouter::new(ReplicationPolicy::MirrorAll))),
        p2p_listener: StdMutex::new(None),
    }))
}

#[uniffi::export]
pub fn open_vault_recovery(
    db_path: String,
    recovery_code: String,
) -> Result<Arc<MeshVaultHandle>, FfiError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;

    let session = VaultSession::open_with_recovery_code(&db_path, &recovery_code)
        .map_err(|_| FfiError::BadCredentials)?;

    Ok(Arc::new(MeshVaultHandle {
        runtime,
        session: Arc::new(AsyncMutex::new(Some(session))),
        router: Arc::new(RwLock::new(MeshRouter::new(ReplicationPolicy::MirrorAll))),
        p2p_listener: StdMutex::new(None),
    }))
}

#[uniffi::export]
pub fn generate_password(length: u32, include_symbols: bool) -> String {
    generate_secure_password(length as usize, include_symbols).unwrap_or_default()
}

#[uniffi::export]
pub fn generate_passphrase_words(word_count: u32, separator: String) -> String {
    let sep = if separator.is_empty() {
        "-"
    } else {
        separator.as_str()
    };
    generate_passphrase(word_count as usize, sep).unwrap_or_default()
}

#[uniffi::export]
pub fn estimate_password_strength(password: String) -> f64 {
    estimate_password_entropy(&password)
}

#[uniffi::export]
pub fn parse_totp_uri(raw: String) -> Option<FfiTotpParsed> {
    parse_totp_input(&raw).map(|(cfg, issuer, account)| FfiTotpParsed {
        secret_base32: cfg.secret_base32,
        period: cfg.period,
        digits: cfg.digits,
        issuer,
        account,
    })
}

fn secret_kind_str(kind: &SecretItemKind) -> String {
    match kind {
        SecretItemKind::Login => "Login".into(),
        SecretItemKind::SecureNote => "SecureNote".into(),
        SecretItemKind::Passkey => "Passkey".into(),
        SecretItemKind::SshKey => "SshKey".into(),
        SecretItemKind::Card => "Card".into(),
        SecretItemKind::Identity => "Identity".into(),
    }
}

fn parse_secret_kind(kind: &str) -> SecretItemKind {
    match kind {
        "SshKey" => SecretItemKind::SshKey,
        "Passkey" => SecretItemKind::Passkey,
        "SecureNote" => SecretItemKind::SecureNote,
        "Card" => SecretItemKind::Card,
        "Identity" => SecretItemKind::Identity,
        _ => SecretItemKind::Login,
    }
}

fn default_gallery_albums() -> Vec<String> {
    vec!["Encrypted Gallery".into()]
}

#[uniffi::export]
impl MeshVaultHandle {
    pub fn lock_vault(&self) {
        self.stop_p2p_listener();
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            *guard = None;
        });
    }

    pub fn is_unlocked(&self) -> bool {
        self.runtime
            .block_on(async { self.session.lock().await.is_some() })
    }

    pub fn list_secrets(&self) -> Result<Vec<FfiSecretItem>, FfiError> {
        self.runtime.block_on(async {
            let guard = self.session.lock().await;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            Ok(sess
                .state
                .active_secrets()
                .into_iter()
                .map(|s| {
                    let latest_ms = [
                        s.title.ts.wall_ms,
                        s.username.ts.wall_ms,
                        s.password.ts.wall_ms,
                        s.notes.ts.wall_ms,
                    ]
                    .into_iter()
                    .max()
                    .unwrap_or(s.created_at_ms);
                    FfiSecretItem {
                        id: s.id.to_string(),
                        kind: secret_kind_str(&s.kind),
                        title: s.title.value.clone(),
                        username: s.username.value.clone(),
                        password: s.password.value.clone(),
                        primary_uri: s.uris.value.first().map(|u| u.uri.clone()),
                        has_totp: s.totp.value.is_some(),
                        totp_secret: s.totp.value.as_ref().map(|t| t.secret_base32.clone()),
                        ssh_public_openssh: s.ssh_public_openssh.value.clone(),
                        passkey_rp_id: s.passkey_rp_id.value.clone(),
                        passkey_credential_id: s.passkey_credential_id.value.clone(),
                        notes: s.notes.value.clone(),
                        favorite: s.favorite.value,
                        updated_at_ms: latest_ms as i64,
                    }
                })
                .collect())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_login(
        &self,
        id: Option<String>,
        title: String,
        username: String,
        password: String,
        uri: Option<String>,
        totp_secret: Option<String>,
        notes: String,
    ) -> Result<String, FfiError> {
        self.upsert_secret_full(
            id,
            "Login".into(),
            title,
            username,
            password,
            uri,
            totp_secret,
            None,
            None,
            None,
            notes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_secret_full(
        &self,
        id: Option<String>,
        kind: String,
        title: String,
        username: String,
        password: String,
        uri: Option<String>,
        totp_secret: Option<String>,
        ssh_public_key: Option<String>,
        ssh_private_key: Option<String>,
        passkey_rp_id: Option<String>,
        notes: String,
    ) -> Result<String, FfiError> {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let item_id = match id {
                Some(s) => Uuid::parse_str(&s)
                    .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?,
                None => Uuid::new_v4(),
            };
            let ts = sess.next_timestamp();
            let uris = uri
                .filter(|u| !u.trim().is_empty())
                .map(|u| {
                    vec![UriRule {
                        uri: u,
                        match_mode: UriMatchMode::BaseDomain,
                    }]
                })
                .unwrap_or_default();

            let mut entry = if let Some(existing) = sess.state.secrets.get(&item_id).cloned() {
                let mut e = existing;
                e.kind = parse_secret_kind(&kind);
                e.title = LwwField::new(title, ts);
                e.username = LwwField::new(username, ts);
                e.password = LwwField::new(password, ts);
                e.uris = LwwField::new(uris, ts);
                e.notes = LwwField::new(notes, ts);
                e
            } else {
                let mut e = SecretEntry::new_login(item_id, title, username, password, uris, ts);
                e.kind = parse_secret_kind(&kind);
                e.notes = LwwField::new(notes, ts);
                e
            };
            if let Some(sec) = totp_secret.filter(|s| !s.trim().is_empty()) {
                let (cfg, _, _) = parse_totp_input(&sec).ok_or_else(|| FfiError::InvalidInput {
                    msg: "Invalid TOTP Base32 secret or otpauth URI".into(),
                })?;
                entry.totp = LwwField::new(Some(cfg), ts);
            }
            if let Some(pk) = ssh_public_key.filter(|s| !s.trim().is_empty()) {
                entry.ssh_public_openssh = LwwField::new(Some(pk), ts);
            }
            if let Some(sk) = ssh_private_key.filter(|s| !s.trim().is_empty()) {
                entry.ssh_private_pem = LwwField::new(Some(sk), ts);
            }
            if let Some(rp) = passkey_rp_id.filter(|s| !s.trim().is_empty()) {
                entry.passkey_rp_id = LwwField::new(Some(rp), ts);
            }

            sess.upsert_secret(entry)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(item_id.to_string())
        })
    }

    pub fn delete_secret(&self, secret_id: String) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let uuid = Uuid::parse_str(&secret_id)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            sess.delete_secret(uuid)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })
        })
    }

    pub fn generate_ssh_key(&self, title: String, username: String) -> Result<String, FfiError> {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let (id, _) = sess
                .generate_and_save_ssh_key(title, username)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(id.to_string())
        })
    }

    pub fn compute_totp(
        &self,
        entry_id: String,
        unix_seconds: u64,
    ) -> Result<FfiTotpResult, FfiError> {
        self.runtime.block_on(async {
            let guard = self.session.lock().await;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            let uuid = Uuid::parse_str(&entry_id)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            let res = sess
                .compute_totp(uuid, unix_seconds)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(FfiTotpResult {
                code: res.code,
                remaining_seconds: res.remaining_seconds,
                period: res.period,
            })
        })
    }

    pub fn run_audit(&self) -> Result<FfiAuditSummary, FfiError> {
        self.runtime.block_on(async {
            let guard = self.session.lock().await;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            let r = sess.run_audit();
            Ok(FfiAuditSummary {
                score: r.score,
                total_logins: r.total_logins as u32,
                weak_count: r.weak_count as u32,
                reused_groups: r.reused_groups as u32,
                missing_totp_count: r.missing_totp_count as u32,
                finding_messages: r
                    .findings
                    .into_iter()
                    .map(|f| format!("[{}] {}: {}", f.code, f.title, f.message))
                    .collect(),
            })
        })
    }

    pub fn list_media(&self) -> Result<Vec<FfiMediaItem>, FfiError> {
        self.runtime.block_on(async {
            let guard = self.session.lock().await;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            Ok(sess
                .list_gallery_nodes()
                .into_iter()
                .map(|g| FfiMediaItem {
                    id: g.id.to_string(),
                    name: g.name,
                    kind: format!("{:?}", g.kind),
                    parent_id: g.parent_id.map(|u| u.to_string()),
                    folder_path: g.folder_path,
                    mime_type: g.mime_type,
                    total_bytes: g.total_bytes,
                    micro_thumb_b64: g.micro_thumb_b64,
                    cover_thumb_b64: g.cover_thumb_b64,
                    cover_asset_id: g.cover_asset_id.map(|u| u.to_string()),
                    child_count: g.child_count,
                    media_count: g.media_count,
                    subfolder_count: g.subfolder_count,
                    chunk_count: g.chunk_count,
                    created_at_ms: g.created_at_ms,
                })
                .collect())
        })
    }

    pub fn ensure_media_folder(
        &self,
        parent_id: Option<String>,
        path_segments: Vec<String>,
    ) -> Result<Option<String>, FfiError> {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let base = match parent_id.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => Some(
                    Uuid::parse_str(s)
                        .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?,
                ),
                None => None,
            };
            let leaf = sess
                .ensure_media_folder(base, &path_segments)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(leaf.map(|u| u.to_string()))
        })
    }

    pub fn delete_media_node(&self, node_id: String) -> Result<u32, FfiError> {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let uuid = Uuid::parse_str(&node_id)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            let count = sess
                .delete_media_node_recursive(uuid)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(count as u32)
        })
    }

    pub fn move_media_node(
        &self,
        node_id: String,
        new_parent_id: Option<String>,
        new_name: Option<String>,
    ) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let uuid = Uuid::parse_str(&node_id)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            let parent_uuid = match new_parent_id.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => Some(
                    Uuid::parse_str(s)
                        .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?,
                ),
                None => None,
            };
            sess.move_media_node(uuid, parent_uuid, new_name)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })
        })
    }

    pub fn get_media_total_bytes(&self, asset_id: String) -> Result<Option<u64>, FfiError> {
        self.runtime.block_on(async {
            let guard = self.session.lock().await;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            let uuid = Uuid::parse_str(&asset_id)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(sess
                .state
                .nodes
                .get(&uuid)
                .and_then(|n| n.media.value.as_ref())
                .map(|m| m.total_plain_bytes))
        })
    }

    pub fn verify_media_quorum_backed_up(&self, asset_id: String) -> Result<bool, FfiError> {
        self.runtime.block_on(async {
            let media_opt = {
                let guard = self.session.lock().await;
                let sess = guard.as_ref().ok_or(FfiError::Locked)?;
                let uuid = Uuid::parse_str(&asset_id)
                    .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
                sess.state
                    .nodes
                    .get(&uuid)
                    .and_then(|n| n.media.value.as_ref())
                    .cloned()
            };
            let Some(media) = media_opt else {
                return Ok(false);
            };
            let tier = if media.total_plain_bytes > 512 * 1024 {
                StorageTier::Cold
            } else {
                StorageTier::Hot
            };
            let rtr = self.router.read().await;
            Ok(rtr.verify_media_quorum(&media, tier).await)
        })
    }

    pub fn add_local_backend(&self, id: String, root_dir: String) -> Result<(), FfiError> {
        let b = LocalFsBackend::new(id, root_dir)
            .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        self.runtime.block_on(async {
            self.router.write().await.add_backend(Arc::new(b));
        });
        Ok(())
    }

    pub fn add_google_drive_backend(
        &self,
        id: String,
        client_id: String,
        refresh_token: String,
    ) -> Result<(), FfiError> {
        let b = GoogleDriveBackend::new(GoogleDriveConfig {
            id,
            client_id,
            client_secret: None,
            refresh_token,
            use_app_data_folder: false,
            root_folder_name: "MeshVault".into(),
        })
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        self.runtime.block_on(async {
            self.router.write().await.add_backend(Arc::new(b));
        });
        Ok(())
    }

    pub fn add_dropbox_backend(
        &self,
        id: String,
        client_id: String,
        refresh_token: String,
    ) -> Result<(), FfiError> {
        let b = DropboxBackend::new(DropboxConfig {
            id,
            client_id,
            refresh_token,
            base_path: "/MeshVault".into(),
        })
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        self.runtime.block_on(async {
            self.router.write().await.add_backend(Arc::new(b));
        });
        Ok(())
    }

    pub fn add_webdav_backend(
        &self,
        id: String,
        base_url: String,
        username: String,
        password: String,
        root_path: String,
    ) -> Result<(), FfiError> {
        let b = WebDavBackend::new(WebDavConfig {
            id,
            base_url,
            username,
            password,
            root_path,
        })
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        self.runtime.block_on(async {
            self.router.write().await.add_backend(Arc::new(b));
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_s3_backend(
        &self,
        id: String,
        endpoint: String,
        region: String,
        bucket: String,
        prefix: String,
        access_key_id: String,
        secret_access_key: String,
    ) -> Result<(), FfiError> {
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
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        self.runtime.block_on(async {
            self.router.write().await.add_backend(Arc::new(b));
        });
        Ok(())
    }

    pub fn add_terabox_webdav_backend(
        &self,
        id: String,
        base_url: String,
        username: String,
        password: String,
    ) -> Result<(), FfiError> {
        let b = TeraBoxBackend::new(TeraBoxConfig {
            id,
            mode: TeraBoxMode::WebDavBridge {
                base_url,
                username,
                password,
                root_path: "/MeshVault".into(),
            },
        })
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        self.runtime.block_on(async {
            self.router.write().await.add_backend(Arc::new(b));
        });
        Ok(())
    }

    pub fn add_terabox_direct_backend(
        &self,
        id: String,
        ndus_cookie: String,
        js_token: String,
        remote_dir: String,
    ) -> Result<(), FfiError> {
        let b = TeraBoxBackend::new(TeraBoxConfig {
            id,
            mode: TeraBoxMode::ExperimentalDirect {
                ndus_cookie,
                js_token,
                remote_dir,
            },
        })
        .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        self.runtime.block_on(async {
            self.router.write().await.add_backend(Arc::new(b));
        });
        Ok(())
    }

    pub fn set_tiered_replication_policy(
        &self,
        hot_targets: Vec<String>,
        cold_targets: Vec<String>,
        min_hot_acks: u32,
        min_cold_acks: u32,
    ) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            self.router
                .write()
                .await
                .set_policy(ReplicationPolicy::Tiered {
                    hot_targets,
                    cold_targets,
                    min_hot_acks: (min_hot_acks as usize).max(1),
                    min_cold_acks: (min_cold_acks as usize).max(1),
                });
        });
        Ok(())
    }

    pub fn backend_health(&self) -> Result<Vec<FfiBackendHealth>, FfiError> {
        let list = self
            .runtime
            .block_on(async { self.router.read().await.health_all().await });
        Ok(list
            .into_iter()
            .map(|h| FfiBackendHealth {
                backend_id: h.backend_id,
                provider: format!("{:?}", h.provider),
                ok: h.ok,
                latency_ms: h.latency_ms,
                message: h.message,
            })
            .collect())
    }

    pub fn ingest_media_bytes(
        &self,
        name: String,
        mime_type: String,
        data: Vec<u8>,
        micro_thumb_b64: Option<String>,
    ) -> Result<String, FfiError> {
        self.ingest_media_into_folder(name, mime_type, data, micro_thumb_b64, None)
    }

    pub fn ingest_media_into_folder(
        &self,
        name: String,
        mime_type: String,
        data: Vec<u8>,
        micro_thumb_b64: Option<String>,
        parent_id: Option<String>,
    ) -> Result<String, FfiError> {
        self.runtime.block_on(async {
            let mut sess_guard = self.session.lock().await;
            let sess = sess_guard.as_mut().ok_or(FfiError::Locked)?;
            let parent_uuid = match parent_id.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => Some(
                    Uuid::parse_str(s)
                        .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?,
                ),
                None => None,
            };
            let asset_id = Uuid::new_v4();
            let tier = if data.len() > 512 * 1024 {
                StorageTier::Cold
            } else {
                StorageTier::Hot
            };
            let rtr = self.router.read().await;
            let meta = rtr
                .ingest_media(sess, asset_id, &mime_type, &data, micro_thumb_b64, tier)
                .await
                .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
            let ts = sess.next_timestamp();
            let kind = if mime_type.starts_with("video/") {
                MediaKind::Video
            } else if mime_type.starts_with("image/") {
                MediaKind::Photo
            } else {
                MediaKind::Document
            };
            let parent_album = parent_uuid
                .and_then(|pid| sess.state.nodes.get(&pid))
                .map(|n| vec![n.name.value.clone()]);
            let albums = parent_album.unwrap_or_else(default_gallery_albums);
            sess.upsert_node(VaultNode {
                id: asset_id,
                kind,
                name: LwwField::new(name, ts),
                parent_id: parent_uuid,
                parent_ts: ts,
                albums: LwwField::new(albums, ts),
                media: LwwField::new(Some(meta), ts),
                deleted: LwwField::new(false, ts),
            })
            .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(asset_id.to_string())
        })
    }

    /// Reads file contents directly on the Rust side to avoid passing large ByteArrays across JNI/JNA.
    pub fn ingest_media_from_file(
        &self,
        name: String,
        mime_type: String,
        file_path: String,
        micro_thumb_b64: Option<String>,
        parent_id: Option<String>,
    ) -> Result<String, FfiError> {
        let read_res = std::fs::read(&file_path);
        let data = match read_res {
            Ok(bytes) => bytes,
            Err(e) => {
                let msg = e.to_string();
                return Err(FfiError::InvalidInput { msg });
            }
        };
        self.ingest_media_into_folder(name, mime_type, data, micro_thumb_b64, parent_id)
    }

    /// Range-seekable decrypted media reader for Android `Media3 ExoPlayer` (`VaultMediaDataSource`).
    pub fn read_media_range(
        &self,
        asset_id: String,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, FfiError> {
        self.runtime.block_on(async {
            let sess_guard = self.session.lock().await;
            let sess = sess_guard.as_ref().ok_or(FfiError::Locked)?;
            let uuid = Uuid::parse_str(&asset_id)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            let node = sess
                .state
                .nodes
                .get(&uuid)
                .ok_or_else(|| FfiError::InvalidInput {
                    msg: "media node not found".into(),
                })?;
            let media = node
                .media
                .value
                .as_ref()
                .ok_or_else(|| FfiError::InvalidInput {
                    msg: "node has no media".into(),
                })?;
            let rtr = self.router.read().await;
            rtr.read_media_range(sess, uuid, media, offset, len)
                .await
                .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })
        })
    }

    pub fn sync_now(&self) -> Result<FfiSyncReport, FfiError> {
        self.runtime.block_on(async {
            let mut sess_guard = self.session.lock().await;
            let sess = sess_guard.as_mut().ok_or(FfiError::Locked)?;
            let rtr = self.router.read().await;
            let rep = rtr
                .sync_vault(sess)
                .await
                .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
            Ok(FfiSyncReport {
                uploaded_snapshots: rep.uploaded_snapshots as u32,
                applied_remote_snapshots: rep.applied_remote_snapshots as u32,
                merged_ops: rep.merged_ops as u32,
                errors: rep.backend_errors,
            })
        })
    }

    pub fn export_encrypted_backup(&self, dest_path: String) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let guard = self.session.lock().await;
            let sess = guard.as_ref().ok_or(FfiError::Locked)?;
            let path = Path::new(&dest_path);
            sess.export_encrypted_backup(path)
                .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })
        })
    }

    pub fn import_passwords_csv(
        &self,
        csv_content: String,
    ) -> Result<FfiCsvImportReport, FfiError> {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let rep = sess
                .import_passwords_csv(&csv_content)
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(FfiCsvImportReport {
                imported_count: rep.imported_count as u32,
                skipped_count: rep.skipped_count as u32,
            })
        })
    }

    pub fn rotate_master_password(&self, new_password: String) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let mut sess_guard = self.session.lock().await;
            let sess = sess_guard.as_mut().ok_or(FfiError::Locked)?;
            sess.rotate_master_password(new_password.as_bytes())
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })
        })
    }

    pub fn local_pairing_info(&self) -> Result<FfiPairingInfo, FfiError> {
        self.runtime.block_on(async {
            let sess_guard = self.session.lock().await;
            let sess = sess_guard.as_ref().ok_or(FfiError::Locked)?;
            Ok(FfiPairingInfo {
                vault_id: sess.header.vault_id.to_string(),
                device_id: sess.local_device.device_id.to_string(),
                device_name: sess.local_device.device_name.clone(),
                verifying_key_hex: hex::encode(sess.signing_key().verifying_key_bytes()),
            })
        })
    }

    pub fn enroll_trusted_device(
        &self,
        device_id: String,
        device_name: String,
        verifying_key_hex: String,
    ) -> Result<(), FfiError> {
        let dev_uuid = Uuid::parse_str(&device_id)
            .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
        let vk_clean = verifying_key_hex.trim().to_ascii_lowercase();
        let vk_bytes = hex::decode(&vk_clean).map_err(|e| FfiError::InvalidInput {
            msg: format!("bad verifying key hex: {e}"),
        })?;
        if vk_bytes.len() != 32 {
            return Err(FfiError::InvalidInput {
                msg: "verifying key must be 32 bytes".into(),
            });
        }
        self.runtime.block_on(async {
            let mut sess_guard = self.session.lock().await;
            let sess = sess_guard.as_mut().ok_or(FfiError::Locked)?;
            sess.enroll_device(EnrolledDevice {
                device_id: dev_uuid,
                name: device_name,
                verifying_key_hex: vk_clean,
                added_at_ms: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
            })
            .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })
        })
    }

    pub fn start_p2p_listener(&self, port: u16) -> Result<u16, FfiError> {
        if !self.is_unlocked() {
            return Err(FfiError::Locked);
        }
        let mut p2p_guard = self.p2p_listener.lock().unwrap();
        if let Some(existing) = p2p_guard.as_ref() {
            return Ok(existing.port);
        }
        let bind_addr = format!("0.0.0.0:{port}");
        let sess = self.session.clone();
        let rtr = self.router.clone();
        let handle = self
            .runtime
            .block_on(start_p2p_listener(&bind_addr, sess, rtr))
            .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        let actual_port = handle.port;
        *p2p_guard = Some(handle);
        Ok(actual_port)
    }

    pub fn stop_p2p_listener(&self) {
        let mut p2p_guard = self.p2p_listener.lock().unwrap();
        if let Some(mut handle) = p2p_guard.take() {
            handle.stop();
        }
    }

    pub fn sync_with_p2p_peer(
        &self,
        host: String,
        port: u16,
        expected_verifying_key_hex: String,
    ) -> Result<FfiP2pSyncReport, FfiError> {
        if !self.is_unlocked() {
            return Err(FfiError::Locked);
        }
        let sess = self.session.clone();
        let rtr = self.router.clone();
        let rep = self
            .runtime
            .block_on(sync_with_p2p_peer(
                &host,
                port,
                &expected_verifying_key_hex,
                sess,
                rtr,
            ))
            .map_err(|e| FfiError::SyncFailed { msg: e.to_string() })?;
        Ok(FfiP2pSyncReport {
            sent_snapshots: rep.sent_snapshots,
            applied_remote_snapshots: rep.applied_remote_snapshots,
            transferred_chunks: rep.transferred_chunks,
        })
    }

    pub fn create_webauthn_passkey(
        &self,
        request_json: String,
        origin: String,
        client_data_hash: Option<Vec<u8>>,
    ) -> Result<FfiPasskeyCreateResult, FfiError> {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let (secret_id, registration_response_json) = sess
                .register_webauthn_passkey(&request_json, &origin, client_data_hash.as_deref())
                .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
            Ok(FfiPasskeyCreateResult {
                secret_id: secret_id.to_string(),
                registration_response_json,
            })
        })
    }

    pub fn sign_webauthn_assertion(
        &self,
        secret_id: String,
        request_json: String,
        origin: String,
        client_data_hash: Option<Vec<u8>>,
    ) -> Result<FfiPasskeyAssertResult, FfiError> {
        let uuid = Uuid::parse_str(&secret_id)
            .map_err(|e| FfiError::InvalidInput { msg: e.to_string() })?;
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let sess = guard.as_mut().ok_or(FfiError::Locked)?;
            let (_, authentication_response_json) = sess
                .authenticate_webauthn_passkey(
                    Some(uuid),
                    &request_json,
                    &origin,
                    client_data_hash.as_deref(),
                )
                .map_err(|e| match e {
                    meshvault_vault::VaultError::Crypto(
                        meshvault_crypto::CryptoError::AuthFailed,
                    ) => FfiError::BadCredentials,
                    other => FfiError::InvalidInput {
                        msg: other.to_string(),
                    },
                })?;

            Ok(FfiPasskeyAssertResult {
                secret_id,
                authentication_response_json,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshvault_crypto::passkey::verify_passkey_assertion;
    use tempfile::tempdir;

    #[test]
    fn ffi_webauthn_passkey_create_persist_and_assert() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("mobile.db");
        let created_vault = create_mobile_vault(
            db.to_string_lossy().into_owned(),
            "AndroidTest!Pass99".into(),
            "Pixel-9".into(),
        )
        .unwrap();
        let handle = created_vault.handle;

        let create_req = serde_json::json!({
            "rp": { "id": "example.org", "name": "Example Corp" },
            "user": { "id": "dXNlcjQy", "name": "alice@example.org", "displayName": "Alice" },
            "challenge": "Y2hhbGxlbmdlLTAx",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
        })
        .to_string();

        let reg = handle
            .create_webauthn_passkey(create_req.clone(), "https://example.org".into(), None)
            .unwrap();
        let reg_json: serde_json::Value =
            serde_json::from_str(&reg.registration_response_json).unwrap();
        let cred_id = reg_json["id"].as_str().unwrap().to_string();
        let spki = reg_json["response"]["publicKey"]
            .as_str()
            .unwrap()
            .to_string();

        let secrets = handle.list_secrets().unwrap();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].kind, "Passkey");
        assert_eq!(secrets[0].passkey_rp_id.as_deref(), Some("example.org"));
        assert_eq!(
            secrets[0].passkey_credential_id.as_deref(),
            Some(cred_id.as_str())
        );

        // Duplicate exclusion check
        let dup_req = serde_json::json!({
            "rp": { "id": "example.org", "name": "Example Corp" },
            "user": { "id": "dXNlcjQy", "name": "alice@example.org" },
            "challenge": "Y2hhbGxlbmdlLTAy",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "excludeCredentials": [{ "type": "public-key", "id": cred_id }]
        })
        .to_string();
        assert!(
            handle
                .create_webauthn_passkey(dup_req, "https://example.org".into(), None)
                .is_err()
        );

        // Lock & reopen to prove encrypted SQLite CRDT persistence of passkey private key
        handle.lock_vault();
        let reopened = open_vault_password(
            db.to_string_lossy().into_owned(),
            "AndroidTest!Pass99".into(),
        )
        .unwrap();

        let get_req = serde_json::json!({
            "challenge": "YXNzZXJ0LTAx",
            "rpId": "example.org",
            "allowCredentials": [{ "type": "public-key", "id": cred_id }]
        })
        .to_string();
        let prehash = vec![0x7Au8; 32];
        let assertion = reopened
            .sign_webauthn_assertion(
                reg.secret_id,
                get_req,
                "https://example.org".into(),
                Some(prehash.clone()),
            )
            .unwrap();
        let auth_json: serde_json::Value =
            serde_json::from_str(&assertion.authentication_response_json).unwrap();
        verify_passkey_assertion(
            &spki,
            auth_json["response"]["authenticatorData"].as_str().unwrap(),
            &prehash,
            true,
            auth_json["response"]["signature"].as_str().unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn ffi_gallery_folders_cover_thumbs_and_secret_ops() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("gallery_ffi.db");
        let created = create_mobile_vault(
            db.to_string_lossy().into_owned(),
            "GalleryFfi!Pass99".into(),
            "Pixel-9".into(),
        )
        .unwrap();
        let handle = created.handle;
        let media_dir = dir.path().join("media");
        handle
            .add_local_backend("local".into(), media_dir.to_string_lossy().into_owned())
            .unwrap();

        let leaf_folder = handle
            .ensure_media_folder(None, vec!["Vacation".into(), "Italy".into()])
            .unwrap()
            .unwrap();
        let photo_id = handle
            .ingest_media_into_folder(
                "rome.jpg".into(),
                "image/jpeg".into(),
                b"fake-jpeg-bytes-for-test".to_vec(),
                Some("data:image/webp;base64,ROME".into()),
                Some(leaf_folder.clone()),
            )
            .unwrap();

        let tmp_file = dir.path().join("notes.txt");
        let write_res = std::fs::write(&tmp_file, b"hello test");
        write_res.unwrap();
        let file_path_str = tmp_file.to_string_lossy().into_owned();
        let doc_id = handle
            .ingest_media_from_file(
                "notes.txt".into(),
                "text/plain".into(),
                file_path_str,
                None,
                Some(leaf_folder),
            )
            .unwrap();
        assert!(!doc_id.is_empty());

        let items = handle.list_media().unwrap();
        assert_eq!(items.len(), 4);
        let vacation = items.iter().find(|i| i.name == "Vacation").unwrap();
        assert_eq!(vacation.kind, "Folder");
        let expected_thumb = Some("data:image/webp;base64,ROME");
        let expected_id = Some(photo_id.as_str());
        assert_eq!(vacation.cover_thumb_b64.as_deref(), expected_thumb);
        assert_eq!(vacation.cover_asset_id.as_deref(), expected_id);
        assert_eq!(vacation.media_count, 2);

        let res = handle.generate_ssh_key("Homelab".into(), "root".into());
        let ssh_id = res.unwrap();
        assert_eq!(handle.list_secrets().unwrap().len(), 1);
        handle.delete_secret(ssh_id).unwrap();
        assert!(handle.list_secrets().unwrap().is_empty());

        let deleted = handle.delete_media_node(vacation.id.clone()).unwrap();
        assert_eq!(deleted, 4);
        assert!(handle.list_media().unwrap().is_empty());
    }

    #[test]
    fn ffi_csv_import_totp_passphrase_and_backup() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("src.db");
        let backup = dir.path().join("backup.db");
        let pw = "FfiCsv!Pass99";
        let db_str = db.to_string_lossy().into_owned();
        let created = create_mobile_vault(db_str, pw.into(), "Pixel".into()).unwrap();
        let handle = created.handle;

        let phrase = generate_passphrase_words(5, "-".into());
        assert!(phrase.split('-').count() >= 6);
        assert!(estimate_password_strength(phrase.clone()) > 40.0);

        let raw_uri = "otpauth://totp/Cloud:alice?secret=JBSWY3DPEHPK3PXP&issuer=Cloud";
        let uri = raw_uri.to_string();
        let parsed = parse_totp_uri(uri).unwrap();
        assert_eq!(parsed.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.issuer.as_deref(), Some("Cloud"));

        let csv = "name,url,username,password,note\nForum,https://forum.org,knox,Sup3r!Pass9,ok\n";
        let rep = handle.import_passwords_csv(csv.into()).unwrap();
        assert_eq!(rep.imported_count, 1);

        let b_str = backup.to_string_lossy().into_owned();
        handle.export_encrypted_backup(b_str.clone()).unwrap();
        let reopened = open_vault_password(b_str, pw.into()).unwrap();
        assert_eq!(reopened.list_secrets().unwrap().len(), 1);
    }
}
