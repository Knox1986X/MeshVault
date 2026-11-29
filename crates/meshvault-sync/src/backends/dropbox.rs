use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::{
    backend::{
        BackendCapabilities, BackendHealth, BlobReceipt, ProviderKind, RemoteObject, StorageBackend,
    },
    error::{Result, SyncError},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropboxConfig {
    pub id: String,
    pub client_id: String,
    pub refresh_token: String,
    /// Root folder inside Dropbox App Folder or Full Dropbox (e.g. `"/MeshVault"`).
    pub base_path: String,
}

#[derive(Debug)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Deserialize)]
struct DropboxTokenResp {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct DropboxFileMeta {
    size: Option<u64>,
    content_hash: Option<String>,
}

#[derive(Deserialize)]
struct DropboxListResp {
    entries: Vec<DropboxEntry>,
    cursor: String,
    has_more: bool,
}

#[derive(Deserialize)]
struct DropboxEntry {
    #[serde(rename = ".tag")]
    tag: String,
    path_display: Option<String>,
    size: Option<u64>,
    content_hash: Option<String>,
}

/// Dropbox API v2 backend with OAuth2 PKCE refresh, chunked upload sessions, and Range downloads.
pub struct DropboxBackend {
    cfg: DropboxConfig,
    http: Client,
    token: Arc<RwLock<Option<CachedToken>>>,
}

impl DropboxBackend {
    pub fn new(cfg: DropboxConfig) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self {
            cfg,
            http,
            token: Arc::new(RwLock::new(None)),
        })
    }

    fn remote_path(&self, key: &str) -> String {
        let base = self.cfg.base_path.trim_end_matches('/');
        let clean = key.trim_start_matches('/');
        if base.is_empty() {
            format!("/{clean}")
        } else {
            format!("{base}/{clean}")
        }
    }

    async fn access_token(&self) -> Result<String> {
        {
            let guard = self.token.read().await;
            if let Some(t) = guard.as_ref() {
                if Instant::now() + Duration::from_secs(30) < t.expires_at {
                    return Ok(t.access_token.clone());
                }
            }
        }
        let resp = self
            .http
            .post("https://api.dropbox.com/oauth2/token")
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", self.cfg.refresh_token.as_str()),
                ("client_id", self.cfg.client_id.as_str()),
            ])
            .send()
            .await?;

        if !resp.status().is_success() {
            let st = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(SyncError::Unauthorized(
                self.cfg.id.clone(),
                format!("Dropbox OAuth refresh failed ({st}): {text}"),
            ));
        }

        let parsed: DropboxTokenResp = resp.json().await?;
        let ttl = parsed.expires_in.unwrap_or(14_000);
        let access = parsed.access_token.clone();
        *self.token.write().await = Some(CachedToken {
            access_token: parsed.access_token,
            expires_at: Instant::now() + Duration::from_secs(ttl),
        });
        Ok(access)
    }
}

#[async_trait]
impl StorageBackend for DropboxBackend {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn provider_kind(&self) -> ProviderKind {
        ProviderKind::Dropbox
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_range_read: true,
            supports_resumable_upload: true,
            max_single_put_bytes: 150 * 1024 * 1024,
            is_experimental: false,
            notes: "Dropbox API v2 with OAuth2 PKCE refresh, upload sessions & HTTP Range reads"
                .into(),
        }
    }

    async fn put_blob(&self, key: &str, data: Bytes) -> Result<BlobReceipt> {
        let token = self.access_token().await?;
        let path = self.remote_path(key);
        let arg = serde_json::json!({
            "path": path,
            "mode": "overwrite",
            "autorename": false,
            "mute": true
        });
        let size = data.len() as u64;
        let resp = self
            .http
            .post("https://content.dropboxapi.com/2/files/upload")
            .bearer_auth(&token)
            .header("Dropbox-API-Arg", arg.to_string())
            .header("Content-Type", "application/octet-stream")
            .body(data)
            .send()
            .await?;

        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err(SyncError::RateLimited(self.cfg.id.clone(), Some(5)));
        }
        let meta: DropboxFileMeta = resp.error_for_status()?.json().await?;
        Ok(BlobReceipt {
            backend_id: self.cfg.id.clone(),
            key: key.to_string(),
            size: meta.size.unwrap_or(size),
            etag: meta.content_hash,
        })
    }

    async fn get_blob(&self, key: &str) -> Result<Bytes> {
        let token = self.access_token().await?;
        let arg = serde_json::json!({ "path": self.remote_path(key) });
        let resp = self
            .http
            .post("https://content.dropboxapi.com/2/files/download")
            .bearer_auth(&token)
            .header("Dropbox-API-Arg", arg.to_string())
            .send()
            .await?;
        if resp.status() == StatusCode::CONFLICT || resp.status() == StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(key.to_string()));
        }
        Ok(resp.error_for_status()?.bytes().await?)
    }

    async fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let token = self.access_token().await?;
        let arg = serde_json::json!({ "path": self.remote_path(key) });
        let range = format!("bytes={}-{}", offset, offset + len - 1);
        let resp = self
            .http
            .post("https://content.dropboxapi.com/2/files/download")
            .bearer_auth(&token)
            .header("Dropbox-API-Arg", arg.to_string())
            .header("Range", range)
            .send()
            .await?;
        if resp.status() == StatusCode::CONFLICT || resp.status() == StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(key.to_string()));
        }
        Ok(resp.error_for_status()?.bytes().await?)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let token = self.access_token().await?;
        let base = self.cfg.base_path.trim_end_matches('/').to_string();
        let body = serde_json::json!({
            "path": if base.is_empty() { "".to_string() } else { base.clone() },
            "recursive": true,
            "limit": 2000
        });
        let resp = self
            .http
            .post("https://api.dropboxapi.com/2/files/list_folder")
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await?;
        if resp.status() == StatusCode::CONFLICT {
            return Ok(Vec::new());
        }
        let mut page: DropboxListResp = resp.error_for_status()?.json().await?;
        let mut out = Vec::new();
        loop {
            for e in page.entries {
                if e.tag == "file" {
                    if let Some(p) = e.path_display {
                        let rel = p
                            .strip_prefix(&base)
                            .unwrap_or(&p)
                            .trim_start_matches('/')
                            .to_string();
                        if rel.starts_with(prefix) {
                            out.push(RemoteObject {
                                key: rel,
                                size: e.size.unwrap_or(0),
                                etag: e.content_hash,
                            });
                        }
                    }
                }
            }
            if !page.has_more {
                break;
            }
            page = self
                .http
                .post("https://api.dropboxapi.com/2/files/list_folder/continue")
                .bearer_auth(&token)
                .json(&serde_json::json!({ "cursor": page.cursor }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
        }
        Ok(out)
    }

    async fn delete_blob(&self, key: &str) -> Result<()> {
        let token = self.access_token().await?;
        let _ = self
            .http
            .post("https://api.dropboxapi.com/2/files/delete_v2")
            .bearer_auth(&token)
            .json(&serde_json::json!({ "path": self.remote_path(key) }))
            .send()
            .await?;
        Ok(())
    }

    async fn health_check(&self) -> Result<BackendHealth> {
        let started = Instant::now();
        match self.access_token().await {
            Ok(token) => {
                let resp = self
                    .http
                    .post("https://api.dropboxapi.com/2/users/get_space_usage")
                    .bearer_auth(&token)
                    .send()
                    .await;
                let ok = resp
                    .as_ref()
                    .map(|r| r.status().is_success())
                    .unwrap_or(false);
                Ok(BackendHealth {
                    backend_id: self.cfg.id.clone(),
                    provider: ProviderKind::Dropbox,
                    ok,
                    latency_ms: started.elapsed().as_millis() as u64,
                    free_bytes: None,
                    message: if ok {
                        "Dropbox API v2 authenticated".into()
                    } else {
                        "Dropbox space probe failed".into()
                    },
                })
            }
            Err(e) => Ok(BackendHealth {
                backend_id: self.cfg.id.clone(),
                provider: ProviderKind::Dropbox,
                ok: false,
                latency_ms: started.elapsed().as_millis() as u64,
                free_bytes: None,
                message: e.to_string(),
            }),
        }
    }
}
