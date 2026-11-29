use std::collections::HashMap;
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
pub struct GoogleDriveConfig {
    pub id: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub refresh_token: String,
    /// When `true`, stores encrypted blobs inside Google Drive hidden `appDataFolder`.
    /// When `false`, stores under visible `MeshVault/<vault_id>/` folder.
    pub use_app_data_folder: bool,
    pub root_folder_name: String,
}

#[derive(Debug)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct DriveFileList {
    files: Vec<DriveFile>,
    #[serde(rename = "nextPageToken")]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct DriveFile {
    id: String,
    name: String,
    size: Option<String>,
    #[serde(rename = "md5Checksum")]
    md5_checksum: Option<String>,
}

/// Google Drive API v3 backend with OAuth2 refresh, resumable uploads, and Range streaming.
pub struct GoogleDriveBackend {
    cfg: GoogleDriveConfig,
    http: Client,
    token: Arc<RwLock<Option<CachedToken>>>,
    file_id_cache: Arc<RwLock<HashMap<String, String>>>,
    root_folder_id: Arc<RwLock<Option<String>>>,
}

impl GoogleDriveBackend {
    pub fn new(cfg: GoogleDriveConfig) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self {
            cfg,
            http,
            token: Arc::new(RwLock::new(None)),
            file_id_cache: Arc::new(RwLock::new(HashMap::new())),
            root_folder_id: Arc::new(RwLock::new(None)),
        })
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

        let mut form = vec![
            ("client_id", self.cfg.client_id.as_str()),
            ("refresh_token", self.cfg.refresh_token.as_str()),
            ("grant_type", "refresh_token"),
        ];
        if let Some(secret) = &self.cfg.client_secret {
            form.push(("client_secret", secret.as_str()));
        }

        let resp = self
            .http
            .post("https://oauth2.googleapis.com/token")
            .form(&form)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(SyncError::Unauthorized(
                self.cfg.id.clone(),
                format!("OAuth refresh failed ({status}): {text}"),
            ));
        }

        let parsed: OAuthTokenResponse = resp.json().await?;
        let ttl = parsed.expires_in.unwrap_or(3500);
        let access = parsed.access_token.clone();
        *self.token.write().await = Some(CachedToken {
            access_token: parsed.access_token,
            expires_at: Instant::now() + Duration::from_secs(ttl),
        });
        Ok(access)
    }

    async fn ensure_root_folder(&self, token: &str) -> Result<String> {
        if self.cfg.use_app_data_folder {
            return Ok("appDataFolder".into());
        }
        if let Some(id) = self.root_folder_id.read().await.as_ref() {
            return Ok(id.clone());
        }

        let q = format!(
            "name = '{}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false",
            self.cfg.root_folder_name.replace('\'', "\\'")
        );
        let resp = self
            .http
            .get("https://www.googleapis.com/drive/v3/files")
            .bearer_auth(token)
            .query(&[("q", q.as_str()), ("fields", "files(id,name)")])
            .send()
            .await?;
        let list: DriveFileList = resp.json().await?;
        if let Some(existing) = list.files.into_iter().next() {
            *self.root_folder_id.write().await = Some(existing.id.clone());
            return Ok(existing.id);
        }

        let meta = serde_json::json!({
            "name": self.cfg.root_folder_name,
            "mimeType": "application/vnd.google-apps.folder",
        });
        let created: DriveFile = self
            .http
            .post("https://www.googleapis.com/drive/v3/files")
            .bearer_auth(token)
            .json(&meta)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        *self.root_folder_id.write().await = Some(created.id.clone());
        Ok(created.id)
    }

    async fn find_file_id(&self, token: &str, key: &str) -> Result<Option<String>> {
        if let Some(id) = self.file_id_cache.read().await.get(key) {
            return Ok(Some(id.clone()));
        }
        let parent = self.ensure_root_folder(token).await?;
        let spaces = if self.cfg.use_app_data_folder {
            "appDataFolder"
        } else {
            "drive"
        };
        let escaped = key.replace('\'', "\\'");
        let q = format!("name = '{escaped}' and '{parent}' in parents and trashed = false");
        let resp = self
            .http
            .get("https://www.googleapis.com/drive/v3/files")
            .bearer_auth(token)
            .query(&[
                ("q", q.as_str()),
                ("spaces", spaces),
                ("fields", "files(id,name,size,md5Checksum)"),
            ])
            .send()
            .await?;
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err(SyncError::RateLimited(self.cfg.id.clone(), Some(5)));
        }
        let list: DriveFileList = resp.json().await?;
        if let Some(f) = list.files.into_iter().next() {
            self.file_id_cache
                .write()
                .await
                .insert(key.to_string(), f.id.clone());
            return Ok(Some(f.id));
        }
        Ok(None)
    }
}

#[async_trait]
impl StorageBackend for GoogleDriveBackend {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn provider_kind(&self) -> ProviderKind {
        ProviderKind::GoogleDrive
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_range_read: true,
            supports_resumable_upload: true,
            max_single_put_bytes: 5 * 1024 * 1024 * 1024 * 1024, // 5 TB via resumable
            is_experimental: false,
            notes: "Google Drive v3 REST with OAuth2 PKCE refresh & Range media downloads".into(),
        }
    }

    async fn put_blob(&self, key: &str, data: Bytes) -> Result<BlobReceipt> {
        let token = self.access_token().await?;
        let parent = self.ensure_root_folder(&token).await?;
        let existing_id = self.find_file_id(&token, key).await?;

        // Resumable upload initiation
        let init_url = match &existing_id {
            Some(fid) => format!(
                "https://www.googleapis.com/upload/drive/v3/files/{fid}?uploadType=resumable"
            ),
            None => "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable".into(),
        };

        let meta = if existing_id.is_some() {
            serde_json::json!({ "name": key })
        } else {
            serde_json::json!({ "name": key, "parents": [parent] })
        };

        let init_req = if existing_id.is_some() {
            self.http.patch(&init_url)
        } else {
            self.http.post(&init_url)
        };

        let init_resp = init_req
            .bearer_auth(&token)
            .header("X-Upload-Content-Length", data.len().to_string())
            .json(&meta)
            .send()
            .await?;

        if init_resp.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err(SyncError::RateLimited(self.cfg.id.clone(), Some(5)));
        }

        let session_uri = init_resp
            .headers()
            .get("location")
            .and_then(|h| h.to_str().ok())
            .ok_or_else(|| {
                SyncError::Backend(
                    self.cfg.id.clone(),
                    "missing Drive resumable upload Location header".into(),
                )
            })?
            .to_string();

        let size = data.len() as u64;
        let upload_resp = self
            .http
            .put(&session_uri)
            .header("Content-Length", size.to_string())
            .body(data)
            .send()
            .await?;

        if !upload_resp.status().is_success() {
            let st = upload_resp.status();
            let body = upload_resp.text().await.unwrap_or_default();
            return Err(SyncError::Backend(
                self.cfg.id.clone(),
                format!("Drive upload failed ({st}): {body}"),
            ));
        }

        let file: DriveFile = upload_resp.json().await?;
        self.file_id_cache
            .write()
            .await
            .insert(key.to_string(), file.id);

        Ok(BlobReceipt {
            backend_id: self.cfg.id.clone(),
            key: key.to_string(),
            size,
            etag: file.md5_checksum,
        })
    }

    async fn get_blob(&self, key: &str) -> Result<Bytes> {
        let token = self.access_token().await?;
        let fid = self
            .find_file_id(&token, key)
            .await?
            .ok_or_else(|| SyncError::NotFound(key.to_string()))?;
        let url = format!("https://www.googleapis.com/drive/v3/files/{fid}?alt=media");
        let resp = self.http.get(url).bearer_auth(&token).send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(key.to_string()));
        }
        Ok(resp.error_for_status()?.bytes().await?)
    }

    async fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let token = self.access_token().await?;
        let fid = self
            .find_file_id(&token, key)
            .await?
            .ok_or_else(|| SyncError::NotFound(key.to_string()))?;
        let url = format!("https://www.googleapis.com/drive/v3/files/{fid}?alt=media");
        let range = format!("bytes={}-{}", offset, offset + len - 1);
        let resp = self
            .http
            .get(url)
            .bearer_auth(&token)
            .header("Range", range)
            .send()
            .await?;
        Ok(resp.error_for_status()?.bytes().await?)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let token = self.access_token().await?;
        let parent = self.ensure_root_folder(&token).await?;
        let spaces = if self.cfg.use_app_data_folder {
            "appDataFolder"
        } else {
            "drive"
        };
        let q = format!("'{parent}' in parents and trashed = false");
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;

        loop {
            let mut req = self
                .http
                .get("https://www.googleapis.com/drive/v3/files")
                .bearer_auth(&token)
                .query(&[
                    ("q", q.as_str()),
                    ("spaces", spaces),
                    ("pageSize", "1000"),
                    ("fields", "nextPageToken,files(id,name,size,md5Checksum)"),
                ]);
            if let Some(pt) = &page_token {
                req = req.query(&[("pageToken", pt.as_str())]);
            }
            let list: DriveFileList = req.send().await?.error_for_status()?.json().await?;
            for f in list.files {
                self.file_id_cache
                    .write()
                    .await
                    .insert(f.name.clone(), f.id.clone());
                if f.name.starts_with(prefix) {
                    results.push(RemoteObject {
                        key: f.name,
                        size: f.size.and_then(|s| s.parse().ok()).unwrap_or(0),
                        etag: f.md5_checksum,
                    });
                }
            }
            match list.next_page_token {
                Some(next) => page_token = Some(next),
                None => break,
            }
        }
        Ok(results)
    }

    async fn delete_blob(&self, key: &str) -> Result<()> {
        let token = self.access_token().await?;
        if let Some(fid) = self.find_file_id(&token, key).await? {
            let url = format!("https://www.googleapis.com/drive/v3/files/{fid}");
            let _ = self.http.delete(url).bearer_auth(&token).send().await?;
            self.file_id_cache.write().await.remove(key);
        }
        Ok(())
    }

    async fn health_check(&self) -> Result<BackendHealth> {
        let started = Instant::now();
        match self.access_token().await {
            Ok(token) => {
                let resp = self
                    .http
                    .get("https://www.googleapis.com/drive/v3/about?fields=storageQuota")
                    .bearer_auth(&token)
                    .send()
                    .await;
                let ok = resp
                    .as_ref()
                    .map(|r| r.status().is_success())
                    .unwrap_or(false);
                Ok(BackendHealth {
                    backend_id: self.cfg.id.clone(),
                    provider: ProviderKind::GoogleDrive,
                    ok,
                    latency_ms: started.elapsed().as_millis() as u64,
                    free_bytes: None,
                    message: if ok {
                        "Google Drive API v3 authenticated".into()
                    } else {
                        "Google Drive quota probe failed".into()
                    },
                })
            }
            Err(e) => Ok(BackendHealth {
                backend_id: self.cfg.id.clone(),
                provider: ProviderKind::GoogleDrive,
                ok: false,
                latency_ms: started.elapsed().as_millis() as u64,
                free_bytes: None,
                message: e.to_string(),
            }),
        }
    }
}
