use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::error::Result;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProviderKind {
    LocalFs,
    GoogleDrive,
    Dropbox,
    WebDav,
    S3,
    TeraBox,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub supports_range_read: bool,
    pub supports_resumable_upload: bool,
    pub max_single_put_bytes: u64,
    pub is_experimental: bool,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteObject {
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobReceipt {
    pub backend_id: String,
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendHealth {
    pub backend_id: String,
    pub provider: ProviderKind,
    pub ok: bool,
    pub latency_ms: u64,
    pub free_bytes: Option<u64>,
    pub message: String,
}

#[async_trait]
pub trait StorageBackend: Send + Sync {
    fn id(&self) -> &str;
    fn provider_kind(&self) -> ProviderKind;
    fn capabilities(&self) -> BackendCapabilities;

    async fn put_blob(&self, key: &str, data: Bytes) -> Result<BlobReceipt>;
    async fn get_blob(&self, key: &str) -> Result<Bytes>;
    async fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Bytes>;
    async fn list_prefix(&self, prefix: &str) -> Result<Vec<RemoteObject>>;
    async fn delete_blob(&self, key: &str) -> Result<()>;
    async fn health_check(&self) -> Result<BackendHealth>;
}
