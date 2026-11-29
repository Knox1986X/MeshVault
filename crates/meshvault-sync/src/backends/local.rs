use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::{
    backend::{
        BackendCapabilities, BackendHealth, BlobReceipt, ProviderKind, RemoteObject, StorageBackend,
    },
    error::{Result, SyncError},
};

/// Atomic local filesystem backend (local vault mirror, Syncthing folder, NAS mount, USB cold backup).
pub struct LocalFsBackend {
    id: String,
    root: PathBuf,
}

impl LocalFsBackend {
    pub fn new(id: impl Into<String>, root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        Ok(Self {
            id: id.into(),
            root,
        })
    }

    fn resolve_key(&self, key: &str) -> Result<PathBuf> {
        let rel = Path::new(key);
        let mut clean = self.root.clone();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => clean.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(SyncError::Backend(
                        self.id.clone(),
                        format!("unsafe storage key rejected: {key}"),
                    ));
                }
            }
        }
        Ok(clean)
    }

    fn collect_prefix(
        base: &Path,
        dir: &Path,
        prefix: &str,
        out: &mut Vec<RemoteObject>,
    ) -> std::io::Result<()> {
        if !dir.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                Self::collect_prefix(base, &path, prefix, out)?;
            } else if path.is_file() {
                if let Ok(rel) = path.strip_prefix(base) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if rel_str.starts_with(prefix) && !rel_str.ends_with(".tmp") {
                        let meta = entry.metadata()?;
                        out.push(RemoteObject {
                            key: rel_str,
                            size: meta.len(),
                            etag: None,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl StorageBackend for LocalFsBackend {
    fn id(&self) -> &str {
        &self.id
    }

    fn provider_kind(&self) -> ProviderKind {
        ProviderKind::LocalFs
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_range_read: true,
            supports_resumable_upload: false,
            max_single_put_bytes: u64::MAX,
            is_experimental: false,
            notes: "Atomic write+fsync+rename local/NAS/Syncthing storage".into(),
        }
    }

    async fn put_blob(&self, key: &str, data: Bytes) -> Result<BlobReceipt> {
        let dest = self.resolve_key(key)?;
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = dest.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        {
            let mut file = tokio::fs::File::create(&tmp).await?;
            file.write_all(&data).await?;
            file.sync_all().await?;
        }
        tokio::fs::rename(&tmp, &dest).await?;
        Ok(BlobReceipt {
            backend_id: self.id.clone(),
            key: key.to_string(),
            size: data.len() as u64,
            etag: Some(blake3::hash(&data).to_hex().to_string()),
        })
    }

    async fn get_blob(&self, key: &str) -> Result<Bytes> {
        let path = self.resolve_key(key)?;
        match tokio::fs::read(&path).await {
            Ok(bytes) => Ok(Bytes::from(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(SyncError::NotFound(key.to_string()))
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Bytes> {
        let path = self.resolve_key(key)?;
        let mut file = match tokio::fs::File::open(&path).await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SyncError::NotFound(key.to_string()));
            }
            Err(e) => return Err(e.into()),
        };
        file.seek(std::io::SeekFrom::Start(offset)).await?;
        let mut buf = vec![0u8; len as usize];
        let mut read_total = 0usize;
        while read_total < len as usize {
            let n = file.read(&mut buf[read_total..]).await?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        buf.truncate(read_total);
        Ok(Bytes::from(buf))
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let root = self.root.clone();
        let prefix = prefix.to_string();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            Self::collect_prefix(&root, &root, &prefix, &mut out)?;
            out.sort_by(|a, b| a.key.cmp(&b.key));
            Ok::<_, std::io::Error>(out)
        })
        .await
        .map_err(|e| SyncError::Backend(self.id.clone(), e.to_string()))?
        .map_err(Into::into)
    }

    async fn delete_blob(&self, key: &str) -> Result<()> {
        let path = self.resolve_key(key)?;
        match tokio::fs::remove_file(path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn health_check(&self) -> Result<BackendHealth> {
        let started = Instant::now();
        let writable = tokio::fs::create_dir_all(&self.root).await.is_ok();
        Ok(BackendHealth {
            backend_id: self.id.clone(),
            provider: ProviderKind::LocalFs,
            ok: writable,
            latency_ms: started.elapsed().as_millis() as u64,
            free_bytes: None,
            message: if writable {
                format!("Mounted at {}", self.root.display())
            } else {
                "Directory unreachable".into()
            },
        })
    }
}
