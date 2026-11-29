use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::{
    backend::{
        BackendCapabilities, BackendHealth, BlobReceipt, ProviderKind, RemoteObject,
        StorageBackend,
    },
    backends::webdav::{WebDavBackend, WebDavConfig},
    error::{Result, SyncError},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode")]
pub enum TeraBoxMode {
    /// Recommended: connect via local/self-hosted WebDAV bridge (e.g. rclone serve webdav or alist).
    WebDavBridge {
        base_url: String,
        username: String,
        password: String,
        root_path: String,
    },
    /// Experimental direct adapter using session `ndus` cookie & `jsToken`.
    /// Marked experimental because TeraBox has no stable public developer API and may rate-limit/captcha.
    ExperimentalDirect {
        ndus_cookie: String,
        js_token: String,
        remote_dir: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeraBoxConfig {
    pub id: String,
    pub mode: TeraBoxMode,
}

/// Isolated TeraBox adapter (ideal for Cold-Tier encrypted 4K video archival when paired with Drive/Dropbox Hot-Tier).
pub struct TeraBoxBackend {
    id: String,
    mode: TeraBoxMode,
    bridge: Option<WebDavBackend>,
    http: Client,
}

#[derive(Deserialize)]
struct TeraBoxListResp {
    errno: Option<i64>,
    list: Option<Vec<TeraBoxFileItem>>,
}

#[derive(Deserialize)]
struct TeraBoxFileItem {
    path: String,
    size: Option<u64>,
    isdir: Option<u8>,
    fs_id: Option<u64>,
}

#[derive(Deserialize)]
struct TeraBoxMetaResp {
    errno: Option<i64>,
    info: Option<Vec<TeraBoxDownloadMeta>>,
}

#[derive(Deserialize)]
struct TeraBoxDownloadMeta {
    dlink: Option<String>,
}

impl TeraBoxBackend {
    pub fn new(cfg: TeraBoxConfig) -> Result<Self> {
        let bridge = match &cfg.mode {
            TeraBoxMode::WebDavBridge {
                base_url,
                username,
                password,
                root_path,
            } => Some(WebDavBackend::new(WebDavConfig {
                id: cfg.id.clone(),
                base_url: base_url.clone(),
                username: username.clone(),
                password: password.clone(),
                root_path: root_path.clone(),
            })?),
            TeraBoxMode::ExperimentalDirect { .. } => None,
        };
        let http = Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent("Mozilla/5.0 (X11; Linux x86_64) MeshVault/0.1")
            .build()?;
        Ok(Self {
            id: cfg.id,
            mode: cfg.mode,
            bridge,
            http,
        })
    }

    fn remote_path(dir: &str, key: &str) -> String {
        let d = dir.trim_end_matches('/');
        let k = key.trim_start_matches('/');
        format!("{d}/{k}")
    }
}

#[async_trait]
impl StorageBackend for TeraBoxBackend {
    fn id(&self) -> &str {
        &self.id
    }

    fn provider_kind(&self) -> ProviderKind {
        ProviderKind::TeraBox
    }

    fn capabilities(&self) -> BackendCapabilities {
        let experimental = matches!(self.mode, TeraBoxMode::ExperimentalDirect { .. });
        BackendCapabilities {
            supports_range_read: true,
            supports_resumable_upload: false,
            max_single_put_bytes: 4 * 1024 * 1024 * 1024,
            is_experimental: experimental,
            notes: if experimental {
                "Experimental TeraBox direct adapter (cookie/jsToken; pair with Hot mirror for zero-risk durability)".into()
            } else {
                "TeraBox via WebDAV bridge (recommended for cold 4K media backups)".into()
            },
        }
    }

    async fn put_blob(&self, key: &str, data: Bytes) -> Result<BlobReceipt> {
        if let Some(b) = &self.bridge {
            return b.put_blob(key, data).await;
        }
        let TeraBoxMode::ExperimentalDirect {
            ndus_cookie,
            js_token,
            remote_dir,
        } = &self.mode
        else {
            unreachable!()
        };

        let remote_path = Self::remote_path(remote_dir, key);
        let size = data.len() as u64;
        // Step 1: Precreate file slot with MD5 block list
        let precreate_url = format!(
            "https://www.terabox.com/api/precreate?app_id=250528&web=1&channel=dubox&jsToken={}",
            urlencoding::encode(js_token)
        );
        let pre = self
            .http
            .post(&precreate_url)
            .header("Cookie", format!("ndus={ndus_cookie}"))
            .form(&[
                ("path", remote_path.as_str()),
                ("autoinit", "1"),
                ("size", &size.to_string()),
                ("block_list", "[\"5910a591dd8fc18c32a8f3df4fdc1761\"]"),
            ])
            .send()
            .await?;
        let pre_json: serde_json::Value = pre.json().await?;
        let uploadid = pre_json["uploadid"].as_str().ok_or_else(|| {
            SyncError::Backend(
                self.id.clone(),
                format!("TeraBox precreate failed (cookie expired or anti-bot): {pre_json}"),
            )
        })?;

        // Step 2: Upload encrypted payload block
        let upload_url = format!(
            "https://c-jp.terabox.com/rest/2.0/pcs/superfile2?method=upload&app_id=250528&path={}&uploadid={}&partseq=0",
            urlencoding::encode(&remote_path),
            urlencoding::encode(uploadid)
        );
        let up_resp = self
            .http
            .post(&upload_url)
            .header("Cookie", format!("ndus={ndus_cookie}"))
            .body(data)
            .send()
            .await?;
        let up_json: serde_json::Value = up_resp.json().await?;
        let md5 = up_json["md5"].as_str().ok_or_else(|| {
            SyncError::Backend(self.id.clone(), format!("TeraBox upload error: {up_json}"))
        })?;

        // Step 3: Commit file entry
        let create_url = format!(
            "https://www.terabox.com/api/create?isdir=0&rtype=1&app_id=250528&jsToken={}",
            urlencoding::encode(js_token)
        );
        let block_list = serde_json::json!([md5]).to_string();
        let create_resp = self
            .http
            .post(&create_url)
            .header("Cookie", format!("ndus={ndus_cookie}"))
            .form(&[
                ("path", remote_path.as_str()),
                ("size", &size.to_string()),
                ("uploadid", uploadid),
                ("block_list", &block_list),
            ])
            .send()
            .await?;
        let create_json: serde_json::Value = create_resp.json().await?;
        if create_json["errno"].as_i64().unwrap_or(-1) != 0 {
            return Err(SyncError::Backend(
                self.id.clone(),
                format!("TeraBox create failed: {create_json}"),
            ));
        }

        Ok(BlobReceipt {
            backend_id: self.id.clone(),
            key: key.to_string(),
            size,
            etag: Some(md5.to_string()),
        })
    }

    async fn get_blob(&self, key: &str) -> Result<Bytes> {
        if let Some(b) = &self.bridge {
            return b.get_blob(key).await;
        }
        self.get_range(key, 0, u64::MAX).await
    }

    async fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Bytes> {
        if let Some(b) = &self.bridge {
            return b.get_range(key, offset, len).await;
        }
        let TeraBoxMode::ExperimentalDirect {
            ndus_cookie,
            js_token,
            remote_dir,
        } = &self.mode
        else {
            unreachable!()
        };

        let remote_path = Self::remote_path(remote_dir, key);
        let list_url = format!(
            "https://www.terabox.com/api/list?app_id=250528&web=1&jsToken={}&dir={}",
            urlencoding::encode(js_token),
            urlencoding::encode(remote_dir)
        );
        let list: TeraBoxListResp = self
            .http
            .get(&list_url)
            .header("Cookie", format!("ndus={ndus_cookie}"))
            .send()
            .await?
            .json()
            .await?;
        let fs_id = list
            .list
            .unwrap_or_default()
            .into_iter()
            .find(|i| i.path == remote_path)
            .and_then(|i| i.fs_id)
            .ok_or_else(|| SyncError::NotFound(key.to_string()))?;

        let meta_url = format!(
            "https://www.terabox.com/api/filemetas?app_id=250528&dlink=1&fsids=[{}]",
            fs_id
        );
        let meta: TeraBoxMetaResp = self
            .http
            .get(&meta_url)
            .header("Cookie", format!("ndus={ndus_cookie}"))
            .send()
            .await?
            .json()
            .await?;
        if meta.errno.unwrap_or(0) != 0 {
            return Err(SyncError::Backend(
                self.id.clone(),
                format!("TeraBox filemetas errno={:?}", meta.errno),
            ));
        }
        let dlink = meta
            .info
            .unwrap_or_default()
            .into_iter()
            .next()
            .and_then(|m| m.dlink)
            .ok_or_else(|| SyncError::Backend(self.id.clone(), "missing TeraBox dlink".into()))?;

        let mut req = self
            .http
            .get(&dlink)
            .header("Cookie", format!("ndus={ndus_cookie}"));
        if len != u64::MAX && len > 0 {
            req = req.header("Range", format!("bytes={}-{}", offset, offset + len - 1));
        }
        Ok(req.send().await?.error_for_status()?.bytes().await?)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        if let Some(b) = &self.bridge {
            return b.list_prefix(prefix).await;
        }
        let TeraBoxMode::ExperimentalDirect {
            ndus_cookie,
            js_token,
            remote_dir,
        } = &self.mode
        else {
            unreachable!()
        };
        let list_url = format!(
            "https://www.terabox.com/api/list?app_id=250528&web=1&jsToken={}&dir={}",
            urlencoding::encode(js_token),
            urlencoding::encode(remote_dir)
        );
        let resp: TeraBoxListResp = self
            .http
            .get(&list_url)
            .header("Cookie", format!("ndus={ndus_cookie}"))
            .send()
            .await?
            .json()
            .await?;
        if resp.errno.unwrap_or(0) != 0 {
            return Err(SyncError::Unauthorized(
                self.id.clone(),
                format!("TeraBox errno {:?}", resp.errno),
            ));
        }
        let d = remote_dir.trim_end_matches('/');
        let out = resp
            .list
            .unwrap_or_default()
            .into_iter()
            .filter(|i| i.isdir.unwrap_or(0) == 0)
            .filter_map(|i| {
                let rel = i.path.strip_prefix(d)?.trim_start_matches('/').to_string();
                if rel.starts_with(prefix) {
                    Some(RemoteObject {
                        key: rel,
                        size: i.size.unwrap_or(0),
                        etag: None,
                    })
                } else {
                    None
                }
            })
            .collect();
        Ok(out)
    }

    async fn delete_blob(&self, key: &str) -> Result<()> {
        if let Some(b) = &self.bridge {
            return b.delete_blob(key).await;
        }
        let TeraBoxMode::ExperimentalDirect {
            ndus_cookie,
            js_token,
            remote_dir,
        } = &self.mode
        else {
            unreachable!()
        };
        let remote_path = Self::remote_path(remote_dir, key);
        let url = format!(
            "https://www.terabox.com/api/filemanager?opera=delete&async=0&onnest=fail&app_id=250528&jsToken={}",
            urlencoding::encode(js_token)
        );
        let filelist = serde_json::json!([remote_path]).to_string();
        let _ = self
            .http
            .post(&url)
            .header("Cookie", format!("ndus={ndus_cookie}"))
            .form(&[("filelist", filelist.as_str())])
            .send()
            .await?;
        Ok(())
    }

    async fn health_check(&self) -> Result<BackendHealth> {
        let started = Instant::now();
        if let Some(b) = &self.bridge {
            let mut h = b.health_check().await?;
            h.provider = ProviderKind::TeraBox;
            return Ok(h);
        }
        let ok = self.list_prefix("").await.is_ok();
        Ok(BackendHealth {
            backend_id: self.id.clone(),
            provider: ProviderKind::TeraBox,
            ok,
            latency_ms: started.elapsed().as_millis() as u64,
            free_bytes: None,
            message: if ok {
                "TeraBox session active (Experimental Direct)".into()
            } else {
                "TeraBox cookie/jsToken needs refresh".into()
            },
        })
    }
}
