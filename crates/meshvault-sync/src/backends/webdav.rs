use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::{
    backend::{
        BackendCapabilities, BackendHealth, BlobReceipt, ProviderKind, RemoteObject, StorageBackend,
    },
    error::{Result, SyncError},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebDavConfig {
    pub id: String,
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub root_path: String,
}

/// Standard WebDAV backend (Nextcloud, Yandex.Disk WebDAV, Koofr, pCloud, Hetzner Storage Box).
pub struct WebDavBackend {
    cfg: WebDavConfig,
    http: Client,
}

impl WebDavBackend {
    pub fn new(cfg: WebDavConfig) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self { cfg, http })
    }

    fn url_for(&self, key: &str) -> String {
        let base = self.cfg.base_url.trim_end_matches('/');
        let root = self.cfg.root_path.trim_matches('/');
        let k = key.trim_start_matches('/');
        if root.is_empty() {
            format!("{base}/{k}")
        } else {
            format!("{base}/{root}/{k}")
        }
    }

    async fn ensure_parent_dirs(&self, key: &str) -> Result<()> {
        let parts: Vec<&str> = key.trim_start_matches('/').split('/').collect();
        if parts.len() <= 1 {
            return Ok(());
        }
        let mut acc = String::new();
        for seg in &parts[..parts.len() - 1] {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            let url = self.url_for(&acc);
            let _ = self
                .http
                .request(Method::from_bytes(b"MKCOL").unwrap(), url)
                .basic_auth(&self.cfg.username, Some(&self.cfg.password))
                .send()
                .await;
        }
        Ok(())
    }
}

#[async_trait]
impl StorageBackend for WebDavBackend {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn provider_kind(&self) -> ProviderKind {
        ProviderKind::WebDav
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_range_read: true,
            supports_resumable_upload: false,
            max_single_put_bytes: 512 * 1024 * 1024,
            is_experimental: false,
            notes: "WebDAV RFC 4918 backend (Nextcloud, Yandex.Disk, Koofr, Hetzner Storage Box)"
                .into(),
        }
    }

    async fn put_blob(&self, key: &str, data: Bytes) -> Result<BlobReceipt> {
        self.ensure_parent_dirs(key).await?;
        let size = data.len() as u64;
        let resp = self
            .http
            .put(self.url_for(key))
            .basic_auth(&self.cfg.username, Some(&self.cfg.password))
            .body(data)
            .send()
            .await?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            return Err(SyncError::Unauthorized(
                self.cfg.id.clone(),
                "HTTP 401".into(),
            ));
        }
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        resp.error_for_status()?;
        Ok(BlobReceipt {
            backend_id: self.cfg.id.clone(),
            key: key.to_string(),
            size,
            etag,
        })
    }

    async fn get_blob(&self, key: &str) -> Result<Bytes> {
        let resp = self
            .http
            .get(self.url_for(key))
            .basic_auth(&self.cfg.username, Some(&self.cfg.password))
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(key.to_string()));
        }
        Ok(resp.error_for_status()?.bytes().await?)
    }

    async fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let range = format!("bytes={}-{}", offset, offset + len - 1);
        let resp = self
            .http
            .get(self.url_for(key))
            .basic_auth(&self.cfg.username, Some(&self.cfg.password))
            .header("Range", range)
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(key.to_string()));
        }
        Ok(resp.error_for_status()?.bytes().await?)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let clean = prefix.trim_end_matches('/');
        let propfind = Method::from_bytes(b"PROPFIND").unwrap();
        let resp = self
            .http
            .request(propfind, self.url_for(clean))
            .basic_auth(&self.cfg.username, Some(&self.cfg.password))
            .header("Depth", "infinity")
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        let xml = resp.error_for_status()?.text().await?;
        let mut out = Vec::new();
        for chunk in xml.split("<d:href>").chain(xml.split("<D:href>")).skip(1) {
            if let Some(href) = chunk.split("</").next() {
                let decoded = urlencoding::decode(href).unwrap_or_else(|_| href.into());
                if !decoded.ends_with('/') {
                    let root = self.cfg.root_path.trim_matches('/');
                    let trimmed = decoded
                        .split(root)
                        .last()
                        .unwrap_or(&decoded)
                        .trim_start_matches('/')
                        .to_string();
                    if trimmed.starts_with(prefix)
                        && !out.iter().any(|o: &RemoteObject| o.key == trimmed)
                    {
                        out.push(RemoteObject {
                            key: trimmed,
                            size: 0,
                            etag: None,
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    async fn delete_blob(&self, key: &str) -> Result<()> {
        let resp = self
            .http
            .delete(self.url_for(key))
            .basic_auth(&self.cfg.username, Some(&self.cfg.password))
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        resp.error_for_status()?;
        Ok(())
    }

    async fn health_check(&self) -> Result<BackendHealth> {
        let started = Instant::now();
        let resp = self
            .http
            .request(Method::from_bytes(b"OPTIONS").unwrap(), &self.cfg.base_url)
            .basic_auth(&self.cfg.username, Some(&self.cfg.password))
            .send()
            .await;
        let ok = resp
            .as_ref()
            .map(|r| r.status().is_success())
            .unwrap_or(false);
        Ok(BackendHealth {
            backend_id: self.cfg.id.clone(),
            provider: ProviderKind::WebDav,
            ok,
            latency_ms: started.elapsed().as_millis() as u64,
            free_bytes: None,
            message: if ok {
                "WebDAV endpoint reachable".into()
            } else {
                "WebDAV probe failed".into()
            },
        })
    }
}
