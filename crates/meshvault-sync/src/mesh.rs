use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use meshvault_crypto::{
    aead::{open_chunk, seal_chunk},
    chunker::chunk_bytes,
};
use meshvault_vault::{
    crdt::{ChunkSpan, MediaMetadata},
    store::{SignedSnapshot, VaultSession},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    backend::{BackendHealth, BlobReceipt, ProviderKind, StorageBackend},
    error::{Result, SyncError},
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum StorageTier {
    /// Vault headers, Ed25519 signed CRDT snapshots, passwords, micro-thumbnails.
    Hot,
    /// Large photos, 4K video chunks, archives.
    Cold,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ReplicationPolicy {
    /// Replicate every blob to every registered backend.
    MirrorAll,
    /// Require at least `min_acks` healthy backend writes for any blob.
    Quorum { min_acks: usize },
    /// Tiered mesh: e.g. Hot snapshots/passwords on Google Drive + Dropbox;
    /// Cold 4K videos mirrored to TeraBox / Backblaze B2 / Local NAS.
    Tiered {
        hot_targets: Vec<String>,
        cold_targets: Vec<String>,
        min_hot_acks: usize,
        min_cold_acks: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncReport {
    pub uploaded_snapshots: usize,
    pub applied_remote_snapshots: usize,
    pub merged_ops: usize,
    pub receipts: Vec<BlobReceipt>,
    pub backend_errors: Vec<String>,
}

struct ChunkCache {
    cap: usize,
    order: VecDeque<String>,
    map: HashMap<String, Bytes>,
}

impl ChunkCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::with_capacity(cap),
            map: HashMap::with_capacity(cap),
        }
    }

    fn get(&self, key: &str) -> Option<Bytes> {
        self.map.get(key).cloned()
    }

    fn insert(&mut self, key: String, val: Bytes) {
        if let Some(slot) = self.map.get_mut(&key) {
            *slot = val;
            return;
        }
        if self.order.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, val);
    }
}

/// Multi-Cloud Mesh Router handling tiered replication, failover downloads,
/// anti-rollback snapshot sync, and range-seekable encrypted media streaming.
pub struct MeshRouter {
    backends: HashMap<String, Arc<dyn StorageBackend>>,
    policy: ReplicationPolicy,
    decrypted_cache: Mutex<ChunkCache>,
}

impl MeshRouter {
    pub fn new(policy: ReplicationPolicy) -> Self {
        Self {
            backends: HashMap::new(),
            policy,
            decrypted_cache: Mutex::new(ChunkCache::new(64)),
        }
    }

    pub fn add_backend(&mut self, backend: Arc<dyn StorageBackend>) {
        self.backends.insert(backend.id().to_string(), backend);
    }

    pub fn set_policy(&mut self, policy: ReplicationPolicy) {
        self.policy = policy;
    }

    pub fn all_backends(&self) -> Vec<Arc<dyn StorageBackend>> {
        self.backends.values().cloned().collect()
    }

    pub fn backend_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.backends.keys().cloned().collect();
        ids.sort();
        ids
    }

    fn targets_for(&self, tier: StorageTier) -> (Vec<Arc<dyn StorageBackend>>, usize) {
        match &self.policy {
            ReplicationPolicy::MirrorAll => {
                let all: Vec<_> = self.backends.values().cloned().collect();
                let n = all.len().max(1);
                (all, n)
            }
            ReplicationPolicy::Quorum { min_acks } => {
                let all: Vec<_> = self.backends.values().cloned().collect();
                (all, (*min_acks).max(1))
            }
            ReplicationPolicy::Tiered {
                hot_targets,
                cold_targets,
                min_hot_acks,
                min_cold_acks,
            } => {
                let names = match tier {
                    StorageTier::Hot => hot_targets,
                    StorageTier::Cold => cold_targets,
                };
                let min_acks = match tier {
                    StorageTier::Hot => *min_hot_acks,
                    StorageTier::Cold => *min_cold_acks,
                };
                let selected: Vec<_> = names
                    .iter()
                    .filter_map(|id| self.backends.get(id).cloned())
                    .collect();
                (selected, min_acks.max(1))
            }
        }
    }

    pub async fn put_with_policy(
        &self,
        tier: StorageTier,
        key: &str,
        data: Bytes,
    ) -> Result<Vec<BlobReceipt>> {
        let (targets, needed) = self.targets_for(tier);
        if targets.is_empty() {
            return Err(SyncError::QuorumFailed {
                needed,
                achieved: 0,
                details: "no backends configured for tier".into(),
            });
        }

        let mut join_set = tokio::task::JoinSet::new();
        for b in targets {
            let k = key.to_string();
            let d = data.clone();
            join_set.spawn(async move {
                let id = b.id().to_string();
                match b.put_blob(&k, d).await {
                    Ok(r) => Ok(r),
                    Err(e) => Err(format!("{id}: {e}")),
                }
            });
        }

        let mut receipts = Vec::new();
        let mut errors = Vec::new();
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(r)) => receipts.push(r),
                Ok(Err(err)) => errors.push(err),
                Err(join_err) => errors.push(format!("task join error: {join_err}")),
            }
        }

        if receipts.len() < needed {
            return Err(SyncError::QuorumFailed {
                needed,
                achieved: receipts.len(),
                details: errors.join("; "),
            });
        }
        Ok(receipts)
    }

    /// Fetch a blob with automatic failover across all backends (tier-preferred order first).
    pub async fn get_failover(&self, tier: StorageTier, key: &str) -> Result<Bytes> {
        let (preferred, _) = self.targets_for(tier);
        let mut tried = HashSet::new();

        for b in preferred {
            tried.insert(b.id().to_string());
            if let Ok(bytes) = b.get_blob(key).await {
                return Ok(bytes);
            }
        }
        for (id, b) in &self.backends {
            if tried.contains(id) {
                continue;
            }
            if let Ok(bytes) = b.get_blob(key).await {
                return Ok(bytes);
            }
        }
        Err(SyncError::NotFound(key.to_string()))
    }

    pub async fn health_all(&self) -> Vec<BackendHealth> {
        let mut out = Vec::with_capacity(self.backends.len());
        for b in self.backends.values() {
            match b.health_check().await {
                Ok(h) => out.push(h),
                Err(e) => out.push(BackendHealth {
                    backend_id: b.id().to_string(),
                    provider: b.provider_kind(),
                    ok: false,
                    latency_ms: 0,
                    free_bytes: None,
                    message: e.to_string(),
                }),
            }
        }
        out.sort_by(|a, b| a.backend_id.cmp(&b.backend_id));
        out
    }

    /// Confirms every `MVCH` chunk of `media` is safely stored across at least the tier's
    /// required quorum AND at least one non-LocalFs cloud/NAS backend (safe for "Free Up Space").
    pub async fn verify_media_quorum(&self, media: &MediaMetadata, tier: StorageTier) -> bool {
        if media.chunks.is_empty() {
            return false;
        }
        let (targets, needed) = self.targets_for(tier);
        if targets.is_empty() {
            return false;
        }

        let mut backend_keys: Vec<(bool, HashSet<String>)> = Vec::with_capacity(targets.len());
        for b in targets {
            let is_remote = b.provider_kind() != ProviderKind::LocalFs;
            if let Ok(objs) = b.list_prefix("chunks/").await {
                let set = objs.into_iter().map(|o| o.key).collect();
                backend_keys.push((is_remote, set));
            }
        }

        for span in &media.chunks {
            let key = format!(
                "chunks/{}/{}.mvch",
                &span.chunk_id_hex[..2],
                span.chunk_id_hex
            );
            let mut total_acks = 0usize;
            let mut remote_acks = 0usize;
            for (is_remote, keys) in &backend_keys {
                if keys.contains(&key) {
                    total_acks += 1;
                    if *is_remote {
                        remote_acks += 1;
                    }
                }
            }
            if total_acks < needed || remote_acks == 0 {
                return false;
            }
        }
        true
    }

    /// List all chunk keys present across any configured backend (used during P2P delta sync).
    pub async fn list_all_chunk_keys(&self) -> HashSet<String> {
        let mut all = HashSet::new();
        for b in self.backends.values() {
            if let Ok(objs) = b.list_prefix("chunks/").await {
                for obj in objs {
                    all.insert(obj.key);
                }
            }
        }
        all
    }

    /// Store an incoming encrypted `MVCH` chunk received over P2P LAN into local/cold targets.
    pub async fn store_incoming_chunk_blob(&self, key: &str, data: Bytes) -> Result<()> {
        let mut stored = 0usize;
        for b in self.backends.values() {
            if b.provider_kind() == ProviderKind::LocalFs
                && b.put_blob(key, data.clone()).await.is_ok()
            {
                stored += 1;
            }
        }
        if stored == 0 {
            self.put_with_policy(StorageTier::Cold, key, data).await?;
        }
        Ok(())
    }

    /// Chunk, deduplicate via keyed BLAKE3, encrypt (`MVCH`), and upload a media asset
    /// to Cold (large media) or Hot tier, returning `MediaMetadata` ready for seekable playback.
    pub async fn ingest_media(
        &self,
        vault: &VaultSession,
        asset_id: Uuid,
        mime_type: impl Into<String>,
        plain_bytes: &[u8],
        micro_thumb_b64: Option<String>,
        tier: StorageTier,
    ) -> Result<MediaMetadata> {
        let subkeys = vault.subkeys();
        let file_key = subkeys.derive_file_key(asset_id.as_bytes())?;
        let vault_id = *vault.header.vault_id.as_bytes();
        let slices = chunk_bytes(plain_bytes, &subkeys.k_dedup, subkeys.cdc_seed_u64());

        let mut spans = Vec::with_capacity(slices.len());
        let mut uploaded_ids = HashSet::new();

        for sl in slices {
            let chunk_hex = hex::encode(sl.chunk_id);
            let blob_key = format!("chunks/{}/{chunk_hex}.mvch", &chunk_hex[..2]);
            let plain_slice = &plain_bytes[sl.offset..sl.offset + sl.length];
            let sealed = seal_chunk(&file_key, &vault_id, &sl.chunk_id, plain_slice, 0)?;
            let enc_len = sealed.len() as u32;

            if uploaded_ids.insert(chunk_hex.clone()) {
                self.put_with_policy(tier, &blob_key, Bytes::from(sealed))
                    .await?;
            }

            spans.push(ChunkSpan {
                chunk_id_hex: chunk_hex,
                plain_offset: sl.offset as u64,
                plain_len: sl.length as u32,
                pack_id_hex: None,
                encrypted_len: enc_len,
            });
        }

        Ok(MediaMetadata {
            mime_type: mime_type.into(),
            total_plain_bytes: plain_bytes.len() as u64,
            width: None,
            height: None,
            duration_ms: None,
            taken_at_ms: None,
            camera_model: None,
            exif_stripped: true,
            micro_thumb_b64,
            preview_chunk_hex: None,
            chunks: spans,
        })
    }

    /// Read an arbitrary decrypted byte range `[offset, offset + len)` from an encrypted asset.
    /// Downloads & decrypts ONLY the intersecting FastCDC chunk(s), using LRU cache & multi-cloud failover.
    pub async fn read_media_range(
        &self,
        vault: &VaultSession,
        asset_id: Uuid,
        media: &MediaMetadata,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>> {
        let spans = media.resolve_byte_range(offset, len);
        if spans.is_empty() {
            return Ok(Vec::new());
        }
        let file_key = vault.subkeys().derive_file_key(asset_id.as_bytes())?;
        let vault_id = *vault.header.vault_id.as_bytes();
        let mut out = Vec::with_capacity(len.min(media.total_plain_bytes) as usize);

        for (span, local_start, take_len) in spans {
            let cache_key = format!("{}:{}", asset_id, span.chunk_id_hex);
            let plain_chunk = if let Some(cached) =
                self.decrypted_cache.lock().unwrap().get(&cache_key)
            {
                cached
            } else {
                let blob_key = format!(
                    "chunks/{}/{}.mvch",
                    &span.chunk_id_hex[..2],
                    span.chunk_id_hex
                );
                let enc_bytes = self.get_failover(StorageTier::Cold, &blob_key).await?;
                let cid_bytes: [u8; 32] = hex::decode(&span.chunk_id_hex)
                    .map_err(|e| SyncError::Backend("mesh".into(), e.to_string()))?
                    .try_into()
                    .map_err(|_| SyncError::Backend("mesh".into(), "bad chunk hex len".into()))?;
                let (_flags, pt) = open_chunk(&file_key, &vault_id, &cid_bytes, &enc_bytes)?;
                let shared = Bytes::from(pt.to_vec());
                self.decrypted_cache
                    .lock()
                    .unwrap()
                    .insert(cache_key, shared.clone());
                shared
            };

            let start_idx = local_start as usize;
            let end_idx = (start_idx + take_len).min(plain_chunk.len());
            out.extend_from_slice(&plain_chunk[start_idx..end_idx]);
        }
        Ok(out)
    }

    /// Synchronize CRDT snapshots with Hot-tier clouds:
    /// 1. Seal & publish local signed delta snapshot (with Ed25519 anti-rollback seq_no).
    /// 2. Discover, verify & merge remote snapshots from all healthy Hot backends.
    pub async fn sync_vault(&self, vault: &mut VaultSession) -> Result<SyncReport> {
        let mut report = SyncReport {
            uploaded_snapshots: 0,
            applied_remote_snapshots: 0,
            merged_ops: 0,
            receipts: Vec::new(),
            backend_errors: Vec::new(),
        };

        if let Some(snap) = vault.seal_pending_snapshot()? {
            let key = format!(
                "snapshots/{}/{:012}_{}.mvsnap",
                snap.device_id, snap.seq_no, snap.snapshot_id_hex
            );
            let payload = serde_json::to_vec(&snap)
                .map_err(|e| SyncError::Backend("mesh".into(), e.to_string()))?;
            let receipts = self
                .put_with_policy(StorageTier::Hot, &key, Bytes::from(payload))
                .await?;
            report.uploaded_snapshots = 1;
            report.receipts.extend(receipts);
        }

        let (hot_backends, _) = self.targets_for(StorageTier::Hot);
        let mut seen_keys = HashSet::new();
        let mut remote_snaps: Vec<SignedSnapshot> = Vec::new();

        for backend in hot_backends {
            match backend.list_prefix("snapshots/").await {
                Ok(objs) => {
                    for obj in objs {
                        if !obj.key.ends_with(".mvsnap") || !seen_keys.insert(obj.key.clone()) {
                            continue;
                        }
                        match backend.get_blob(&obj.key).await {
                            Ok(bytes) => {
                                if let Ok(snap) = serde_json::from_slice::<SignedSnapshot>(&bytes) {
                                    remote_snaps.push(snap);
                                }
                            }
                            Err(e) => report.backend_errors.push(format!("{}: {e}", backend.id())),
                        }
                    }
                }
                Err(e) => report.backend_errors.push(format!("{}: {e}", backend.id())),
            }
        }

        // Apply in causal / sequence order
        remote_snaps.sort_by(|a, b| a.seq_no.cmp(&b.seq_no).then_with(|| a.hlc.cmp(&b.hlc)));
        for snap in remote_snaps {
            match vault.apply_remote_snapshot(&snap) {
                Ok(n) if n > 0 => {
                    report.applied_remote_snapshots += 1;
                    report.merged_ops += n;
                }
                Ok(_) => {}
                Err(e) => report
                    .backend_errors
                    .push(format!("snapshot {} rejected: {e}", snap.snapshot_id_hex)),
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::LocalFsBackend;
    use meshvault_crypto::keys::Argon2Params;
    use tempfile::tempdir;

    #[tokio::test]
    async fn tiered_multicloud_media_ingest_and_seekable_range_read() {
        let dir = tempdir().unwrap();
        let gdrive_sim =
            Arc::new(LocalFsBackend::new("gdrive", dir.path().join("gdrive")).unwrap());
        let dropbox_sim =
            Arc::new(LocalFsBackend::new("dropbox", dir.path().join("dropbox")).unwrap());
        let terabox_sim =
            Arc::new(LocalFsBackend::new("terabox", dir.path().join("terabox")).unwrap());

        let mut router = MeshRouter::new(ReplicationPolicy::Tiered {
            hot_targets: vec!["gdrive".into(), "dropbox".into()],
            cold_targets: vec!["terabox".into(), "dropbox".into()],
            min_hot_acks: 2,
            min_cold_acks: 1,
        });
        router.add_backend(gdrive_sim.clone());
        router.add_backend(dropbox_sim.clone());
        router.add_backend(terabox_sim.clone());

        let (vault, _) = VaultSession::create(
            dir.path().join("vault.db"),
            b"strong-test-pw",
            "CachyOS",
            Argon2Params::fast_test(),
        )
        .unwrap();

        let mut raw_video = vec![0u8; 5_000_000];
        let mut state: u64 = 0x517C_C1B7_2722_0A95;
        for b in raw_video.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 56) as u8;
        }
        let asset_id = Uuid::new_v4();
        let meta = router
            .ingest_media(
                &vault,
                asset_id,
                "video/mp4",
                &raw_video,
                None,
                StorageTier::Cold,
            )
            .await
            .unwrap();

        assert!(meta.chunks.len() >= 2);
        // Cold chunks replicated to terabox & dropbox, NOT gdrive (saved Drive quota!)
        assert!(!terabox_sim.list_prefix("chunks/").await.unwrap().is_empty());
        assert!(gdrive_sim.list_prefix("chunks/").await.unwrap().is_empty());

        // Range-seek into middle of encrypted video without reading entire file
        let slice = router
            .read_media_range(&vault, asset_id, &meta, 2_310_000, 12_345)
            .await
            .unwrap();
        assert_eq!(slice.as_slice(), &raw_video[2_310_000..2_322_345]);
    }
}
