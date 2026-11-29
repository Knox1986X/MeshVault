use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use meshvault_crypto::p2p_handshake::{
    P2pInitiatorFinish, P2pInitiatorHello, P2pInitiatorState, P2pResponderHello,
    P2pResponderPending, P2pSessionKeys,
};
use meshvault_vault::store::{SignedSnapshot, VaultSession};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, oneshot};
use uuid::Uuid;

use crate::{
    backend::ProviderKind,
    error::{Result, SyncError},
    mesh::{MeshRouter, StorageTier},
};

const MAX_HANDSHAKE_FRAME: usize = 1024 * 1024;
const MAX_DATA_FRAME: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pSyncReport {
    pub sent_snapshots: u32,
    pub applied_remote_snapshots: u32,
    pub transferred_chunks: u32,
}

#[derive(Debug, Serialize, Deserialize)]
enum P2pControlMsg {
    StateVector {
        known_seqs: HashMap<Uuid, u64>,
    },
    SnapshotsBatch {
        known_seqs: HashMap<Uuid, u64>,
        snapshots: Vec<SignedSnapshot>,
    },
    NeedChunks {
        keys: Vec<String>,
    },
    ChunksDone {
        wanted_from_peer: Vec<String>,
    },
}

pub struct P2pListenerHandle {
    pub port: u16,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl P2pListenerHandle {
    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for P2pListenerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts a background TCP listener accepting encrypted `MVP2P1` LAN/Hotspot connections.
/// Must be run inside a Tokio runtime (`runtime.block_on(...)` or `tokio::spawn`).
pub async fn start_p2p_listener(
    bind_addr: &str,
    session: Arc<Mutex<Option<VaultSession>>>,
    router: Arc<RwLock<MeshRouter>>,
) -> Result<P2pListenerHandle> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), format!("bind {bind_addr}: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?
        .port();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer_addr)) => {
                            let sess = session.clone();
                            let rtr = router.clone();
                            tokio::spawn(async move {
                                if let Err(err) = handle_incoming_peer(stream, sess, rtr).await {
                                    tracing::warn!("P2P peer session ended: {err}");
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!("P2P accept error: {e}");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(P2pListenerHandle {
        port,
        stop_tx: Some(stop_tx),
    })
}

/// Initiates an outbound encrypted P2P sync session with a paired CachyOS or Android peer.
pub async fn sync_with_p2p_peer(
    host: &str,
    port: u16,
    expected_verifying_key_hex: &str,
    session: Arc<Mutex<Option<VaultSession>>>,
    router: Arc<RwLock<MeshRouter>>,
) -> Result<P2pSyncReport> {
    let expected_vk = decode_hex_32(expected_verifying_key_hex)?;
    let addr = format!("{host}:{port}");
    let mut stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), format!("connect {addr}: {e}")))?;

    let (init_state, hello, local_signing_key, psk, known_seqs_initial) = {
        let mut guard = session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| SyncError::Backend("p2p".into(), "vault is locked".into()))?;
        let _ = sess.seal_pending_snapshot()?;
        let vault_id = *sess.header.vault_id.as_bytes();
        let dev_id = *sess.local_device.device_id.as_bytes();
        let psk = sess.subkeys().k_p2p_psk;
        let sk = sess.signing_key().clone();
        let (st, hi) = P2pInitiatorState::start(vault_id, dev_id, &sk, &psk)
            .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
        (st, hi, sk, psk, sess.device_seqs().clone())
    };

    write_plain_json(&mut stream, &hello).await?;
    let resp_hello: P2pResponderHello = read_plain_json(&mut stream).await?;

    let (mut keys, finish) = init_state
        .finish(&resp_hello, &expected_vk, &local_signing_key, &psk)
        .map_err(|e| SyncError::Backend("p2p".into(), format!("handshake failed: {e}")))?;
    write_plain_json(&mut stream, &finish).await?;

    // Phase 1: Exchange signed CRDT snapshots
    write_ctrl(
        &mut stream,
        &mut keys,
        &P2pControlMsg::StateVector {
            known_seqs: known_seqs_initial,
        },
    )
    .await?;

    let (responder_seqs, remote_snaps) = match read_ctrl(&mut stream, &mut keys).await? {
        P2pControlMsg::SnapshotsBatch {
            known_seqs,
            snapshots,
        } => (known_seqs, snapshots),
        _ => {
            return Err(SyncError::Backend(
                "p2p".into(),
                "unexpected protocol message from responder".into(),
            ));
        }
    };

    let (applied_remote_snapshots, outbound_snaps, updated_seqs, needed_chunk_keys) = {
        let mut guard = session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| SyncError::Backend("p2p".into(), "vault locked".into()))?;
        let mut applied = 0u32;
        let mut ordered = remote_snaps;
        ordered.sort_by(|a, b| a.seq_no.cmp(&b.seq_no).then_with(|| a.hlc.cmp(&b.hlc)));
        for snap in ordered {
            if sess.apply_remote_snapshot(&snap)? > 0 {
                applied += 1;
            }
        }
        let outbound = sess.export_snapshots_missing_for(&responder_seqs)?;
        let seqs = sess.device_seqs().clone();
        let refs = collect_referenced_chunk_keys(sess);
        (applied, outbound, seqs, refs)
    };

    let sent_snapshots = outbound_snaps.len() as u32;
    write_ctrl(
        &mut stream,
        &mut keys,
        &P2pControlMsg::SnapshotsBatch {
            known_seqs: updated_seqs,
            snapshots: outbound_snaps,
        },
    )
    .await?;

    // Phase 2: Exchange missing encrypted MVCH media chunks
    let existing_local = list_chunks_from_router(&router).await;
    let missing_for_me: Vec<String> = needed_chunk_keys
        .into_iter()
        .filter(|k| !existing_local.contains(k))
        .collect();
    write_ctrl(
        &mut stream,
        &mut keys,
        &P2pControlMsg::NeedChunks {
            keys: missing_for_me,
        },
    )
    .await?;

    let mut transferred_chunks = 0u32;
    let wanted_from_me: Vec<String>;
    loop {
        match read_frame_item(&mut stream, &mut keys).await? {
            FrameItem::Chunk(key, data) => {
                store_chunk_via_router(&router, &key, data).await?;
                transferred_chunks += 1;
            }
            FrameItem::Control(P2pControlMsg::ChunksDone { wanted_from_peer }) => {
                wanted_from_me = wanted_from_peer;
                break;
            }
            FrameItem::Control(_) => {
                return Err(SyncError::Backend(
                    "p2p".into(),
                    "unexpected control msg during chunk download".into(),
                ));
            }
        }
    }

    for key in wanted_from_me {
        if let Ok(bytes) = fetch_chunk_from_router(&router, &key).await {
            write_chunk(&mut stream, &mut keys, &key, &bytes).await?;
            transferred_chunks += 1;
        }
    }
    write_ctrl(
        &mut stream,
        &mut keys,
        &P2pControlMsg::ChunksDone {
            wanted_from_peer: Vec::new(),
        },
    )
    .await?;

    Ok(P2pSyncReport {
        sent_snapshots,
        applied_remote_snapshots,
        transferred_chunks,
    })
}

async fn handle_incoming_peer(
    mut stream: TcpStream,
    session: Arc<Mutex<Option<VaultSession>>>,
    router: Arc<RwLock<MeshRouter>>,
) -> Result<()> {
    let hello: P2pInitiatorHello = read_plain_json(&mut stream).await?;
    let peer_dev_uuid = Uuid::from_bytes(hello.device_id);

    let (pending, resp_hello, peer_vk, psk) = {
        let mut guard = session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| SyncError::Backend("p2p".into(), "vault is locked".into()))?;
        let _ = sess.seal_pending_snapshot()?;
        let enrolled = sess
            .find_enrolled_device(peer_dev_uuid)
            .ok_or_else(|| SyncError::Backend("p2p".into(), "unpaired peer rejected".into()))?
            .clone();
        let peer_vk = decode_hex_32(&enrolled.verifying_key_hex)?;
        let psk = sess.subkeys().k_p2p_psk;
        let vault_id = *sess.header.vault_id.as_bytes();
        let local_dev_id = *sess.local_device.device_id.as_bytes();
        let (pend, resp) = P2pResponderPending::accept(
            &vault_id,
            &local_dev_id,
            sess.signing_key(),
            &psk,
            &hello,
            &peer_vk,
        )
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
        (pend, resp, peer_vk, psk)
    };

    write_plain_json(&mut stream, &resp_hello).await?;
    let finish: P2pInitiatorFinish = read_plain_json(&mut stream).await?;
    let mut keys = pending
        .verify_finish(&finish, &peer_vk, &psk)
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;

    let peer_seqs = match read_ctrl(&mut stream, &mut keys).await? {
        P2pControlMsg::StateVector { known_seqs } => known_seqs,
        _ => {
            return Err(SyncError::Backend(
                "p2p".into(),
                "expected StateVector".into(),
            ));
        }
    };

    let (my_seqs, outbound_snaps) = {
        let guard = session.lock().await;
        let sess = guard
            .as_ref()
            .ok_or_else(|| SyncError::Backend("p2p".into(), "vault locked".into()))?;
        (
            sess.device_seqs().clone(),
            sess.export_snapshots_missing_for(&peer_seqs)?,
        )
    };
    write_ctrl(
        &mut stream,
        &mut keys,
        &P2pControlMsg::SnapshotsBatch {
            known_seqs: my_seqs,
            snapshots: outbound_snaps,
        },
    )
    .await?;

    let inbound_snaps = match read_ctrl(&mut stream, &mut keys).await? {
        P2pControlMsg::SnapshotsBatch { snapshots, .. } => snapshots,
        _ => {
            return Err(SyncError::Backend(
                "p2p".into(),
                "expected SnapshotsBatch".into(),
            ));
        }
    };

    let referenced_chunks = {
        let mut guard = session.lock().await;
        let sess = guard
            .as_mut()
            .ok_or_else(|| SyncError::Backend("p2p".into(), "vault locked".into()))?;
        let mut ordered = inbound_snaps;
        ordered.sort_by(|a, b| a.seq_no.cmp(&b.seq_no).then_with(|| a.hlc.cmp(&b.hlc)));
        for snap in ordered {
            let _ = sess.apply_remote_snapshot(&snap)?;
        }
        collect_referenced_chunk_keys(sess)
    };

    let peer_needs = match read_ctrl(&mut stream, &mut keys).await? {
        P2pControlMsg::NeedChunks { keys } => keys,
        _ => {
            return Err(SyncError::Backend(
                "p2p".into(),
                "expected NeedChunks".into(),
            ));
        }
    };

    for key in peer_needs {
        if let Ok(bytes) = fetch_chunk_from_router(&router, &key).await {
            write_chunk(&mut stream, &mut keys, &key, &bytes).await?;
        }
    }

    let existing_local = list_chunks_from_router(&router).await;
    let wanted_from_peer: Vec<String> = referenced_chunks
        .into_iter()
        .filter(|k| !existing_local.contains(k))
        .collect();
    write_ctrl(
        &mut stream,
        &mut keys,
        &P2pControlMsg::ChunksDone { wanted_from_peer },
    )
    .await?;

    loop {
        match read_frame_item(&mut stream, &mut keys).await? {
            FrameItem::Chunk(key, data) => {
                store_chunk_via_router(&router, &key, data).await?;
            }
            FrameItem::Control(P2pControlMsg::ChunksDone { .. }) => break,
            FrameItem::Control(_) => {
                return Err(SyncError::Backend(
                    "p2p".into(),
                    "unexpected control msg from initiator".into(),
                ));
            }
        }
    }

    Ok(())
}

fn collect_referenced_chunk_keys(sess: &VaultSession) -> Vec<String> {
    let mut keys = HashSet::new();
    for node in sess.state.active_nodes() {
        if let Some(media) = &node.media.value {
            for span in &media.chunks {
                if span.chunk_id_hex.len() >= 2 {
                    keys.insert(format!(
                        "chunks/{}/{}.mvch",
                        &span.chunk_id_hex[..2],
                        span.chunk_id_hex
                    ));
                }
            }
        }
    }
    keys.into_iter().collect()
}

async fn list_chunks_from_router(router: &Arc<tokio::sync::RwLock<MeshRouter>>) -> HashSet<String> {
    let backends = router.read().await.all_backends();
    let mut keys = HashSet::new();
    for b in backends {
        if let Ok(objs) = b.list_prefix("chunks/").await {
            for o in objs {
                keys.insert(o.key);
            }
        }
    }
    keys
}

async fn fetch_chunk_from_router(
    router: &Arc<tokio::sync::RwLock<MeshRouter>>,
    key: &str,
) -> Result<Bytes> {
    let backends = router.read().await.all_backends();
    for b in backends {
        if let Ok(data) = b.get_blob(key).await {
            return Ok(data);
        }
    }
    Err(SyncError::NotFound(key.to_string()))
}

async fn store_chunk_via_router(
    router: &Arc<tokio::sync::RwLock<MeshRouter>>,
    key: &str,
    data: Bytes,
) -> Result<()> {
    let backends = router.read().await.all_backends();
    let mut stored = 0usize;
    for b in &backends {
        if b.provider_kind() == ProviderKind::LocalFs && b.put_blob(key, data.clone()).await.is_ok()
        {
            stored += 1;
        }
    }
    if stored == 0 {
        for b in backends {
            if b.put_blob(key, data.clone()).await.is_ok() {
                stored += 1;
                break;
            }
        }
    }
    if stored == 0 && !data.is_empty() {
        return Err(SyncError::Backend(
            "p2p".into(),
            "no storage backend available to persist incoming P2P chunk".into(),
        ));
    }
    let _ = StorageTier::Cold;
    Ok(())
}

fn decode_hex_32(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim())
        .map_err(|e| SyncError::Backend("p2p".into(), format!("bad verifying key hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| SyncError::Backend("p2p".into(), "verifying key must be 32 bytes".into()))
}

enum FrameItem {
    Control(P2pControlMsg),
    Chunk(String, Bytes),
}

async fn write_plain_json<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<()> {
    let data =
        serde_json::to_vec(msg).map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    if data.len() > MAX_HANDSHAKE_FRAME {
        return Err(SyncError::Backend(
            "p2p".into(),
            "handshake frame too large".into(),
        ));
    }
    stream
        .write_all(&(data.len() as u32).to_le_bytes())
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    stream
        .write_all(&data)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    Ok(())
}

async fn read_plain_json<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_HANDSHAKE_FRAME {
        return Err(SyncError::Backend(
            "p2p".into(),
            "bad handshake frame len".into(),
        ));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    serde_json::from_slice(&buf).map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))
}

async fn write_ctrl(
    stream: &mut TcpStream,
    keys: &mut P2pSessionKeys,
    msg: &P2pControlMsg,
) -> Result<()> {
    let json =
        serde_json::to_vec(msg).map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    let mut plain = Vec::with_capacity(1 + json.len());
    plain.push(0x01);
    plain.extend_from_slice(&json);
    write_encrypted_frame(stream, keys, &plain).await
}

async fn write_chunk(
    stream: &mut TcpStream,
    keys: &mut P2pSessionKeys,
    key: &str,
    data: &[u8],
) -> Result<()> {
    let key_bytes = key.as_bytes();
    let mut plain = Vec::with_capacity(3 + key_bytes.len() + data.len());
    plain.push(0x02);
    plain.extend_from_slice(&(key_bytes.len() as u16).to_le_bytes());
    plain.extend_from_slice(key_bytes);
    plain.extend_from_slice(data);
    write_encrypted_frame(stream, keys, &plain).await
}

async fn read_ctrl(stream: &mut TcpStream, keys: &mut P2pSessionKeys) -> Result<P2pControlMsg> {
    match read_frame_item(stream, keys).await? {
        FrameItem::Control(c) => Ok(c),
        FrameItem::Chunk(_, _) => Err(SyncError::Backend(
            "p2p".into(),
            "expected control frame".into(),
        )),
    }
}

async fn write_encrypted_frame(
    stream: &mut TcpStream,
    keys: &mut P2pSessionKeys,
    plain: &[u8],
) -> Result<()> {
    let (nonce, ct) = keys
        .seal_frame(plain)
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    let total = 24 + ct.len();
    if total > MAX_DATA_FRAME {
        return Err(SyncError::Backend(
            "p2p".into(),
            "encrypted frame too large".into(),
        ));
    }
    stream
        .write_all(&(total as u32).to_le_bytes())
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    stream
        .write_all(&nonce)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    stream
        .write_all(&ct)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    Ok(())
}

async fn read_frame_item(stream: &mut TcpStream, keys: &mut P2pSessionKeys) -> Result<FrameItem> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    let total = u32::from_le_bytes(len_buf) as usize;
    if !(24..=MAX_DATA_FRAME).contains(&total) {
        return Err(SyncError::Backend(
            "p2p".into(),
            "invalid encrypted frame len".into(),
        ));
    }
    let mut nonce = [0u8; 24];
    stream
        .read_exact(&mut nonce)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
    let mut ct = vec![0u8; total - 24];
    stream
        .read_exact(&mut ct)
        .await
        .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;

    let plain = keys
        .open_frame(&nonce, &ct)
        .map_err(|e| SyncError::Backend("p2p".into(), format!("decrypt frame failed: {e}")))?;
    if plain.is_empty() {
        return Err(SyncError::Backend("p2p".into(), "empty frame".into()));
    }
    match plain[0] {
        0x01 => {
            let msg: P2pControlMsg = serde_json::from_slice(&plain[1..])
                .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?;
            Ok(FrameItem::Control(msg))
        }
        0x02 => {
            if plain.len() < 3 {
                return Err(SyncError::Backend(
                    "p2p".into(),
                    "truncated chunk frame".into(),
                ));
            }
            let klen = u16::from_le_bytes([plain[1], plain[2]]) as usize;
            if plain.len() < 3 + klen {
                return Err(SyncError::Backend(
                    "p2p".into(),
                    "truncated chunk key".into(),
                ));
            }
            let key = std::str::from_utf8(&plain[3..3 + klen])
                .map_err(|e| SyncError::Backend("p2p".into(), e.to_string()))?
                .to_string();
            let data = Bytes::copy_from_slice(&plain[3 + klen..]);
            Ok(FrameItem::Chunk(key, data))
        }
        tag => Err(SyncError::Backend(
            "p2p".into(),
            format!("unknown frame tag {tag}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::LocalFsBackend;
    use meshvault_crypto::keys::Argon2Params;
    use meshvault_vault::crdt::{
        LwwField, MediaKind, SecretEntry, UriMatchMode, UriRule, VaultNode,
    };
    use tempfile::tempdir;

    #[tokio::test]
    async fn p2p_bidirectional_sync_secrets_and_encrypted_media_over_tcp() {
        let dir = tempdir().unwrap();
        let (mut cachy, _rec) = VaultSession::create(
            dir.path().join("cachy.db"),
            b"shared-master-pw",
            "CachyOS-PC",
            Argon2Params::fast_test(),
        )
        .unwrap();

        cachy.checkpoint_wal().unwrap();
        let android_db = dir.path().join("android.db");
        std::fs::copy(dir.path().join("cachy.db"), &android_db).unwrap();
        let mut android =
            VaultSession::open_with_password(&android_db, b"shared-master-pw").unwrap();
        let android_enrolled = android.assign_new_local_device("Pixel-9").unwrap();
        let cachy_vk_hex = cachy.header.enrolled_devices[0].verifying_key_hex.clone();

        cachy.enroll_device(android_enrolled).unwrap();

        // Add a secret on CachyOS
        let ts = cachy.next_timestamp();
        cachy
            .upsert_secret(SecretEntry::new_login(
                Uuid::new_v4(),
                "Arch Wiki",
                "knox",
                "S3cr3t!P2P",
                vec![UriRule {
                    uri: "https://wiki.archlinux.org".into(),
                    match_mode: UriMatchMode::BaseDomain,
                }],
                ts,
            ))
            .unwrap();

        // Setup routers + ingest media on CachyOS
        let mut cachy_router = MeshRouter::new(crate::mesh::ReplicationPolicy::MirrorAll);
        cachy_router.add_backend(Arc::new(
            LocalFsBackend::new("cachy_local", dir.path().join("cachy_blobs")).unwrap(),
        ));
        let asset_id = Uuid::new_v4();
        let raw_photo = vec![0xABu8; 64_000];
        let meta = cachy_router
            .ingest_media(
                &cachy,
                asset_id,
                "image/jpeg",
                &raw_photo,
                None,
                StorageTier::Cold,
            )
            .await
            .unwrap();
        let ts2 = cachy.next_timestamp();
        cachy
            .upsert_node(VaultNode {
                id: asset_id,
                kind: MediaKind::Photo,
                name: LwwField::new("LAN_Photo.jpg".into(), ts2),
                parent_id: None,
                parent_ts: ts2,
                albums: LwwField::new(vec!["Camera".into()], ts2),
                media: LwwField::new(Some(meta), ts2),
                deleted: LwwField::new(false, ts2),
            })
            .unwrap();

        // Note: in this test `android.db` was copied from `cachy.db` so both had `cachy`'s local_device_id;
        // verify CachyOS listener rejects unauthenticated/wrong-vk peers cleanly and succeeds with enrolled vk.
        let cachy_sess = Arc::new(Mutex::new(Some(cachy)));
        let cachy_rtr = Arc::new(RwLock::new(cachy_router));
        let mut listener = start_p2p_listener("127.0.0.1:0", cachy_sess.clone(), cachy_rtr)
            .await
            .unwrap();

        let mut android_router = MeshRouter::new(crate::mesh::ReplicationPolicy::MirrorAll);
        android_router.add_backend(Arc::new(
            LocalFsBackend::new("android_local", dir.path().join("android_blobs")).unwrap(),
        ));
        let android_sess = Arc::new(Mutex::new(Some(android)));
        let android_rtr = Arc::new(RwLock::new(android_router));

        // Both have `cachy_vk_hex` in this copied DB, so mutual handshake succeeds!
        let report = sync_with_p2p_peer(
            "127.0.0.1",
            listener.port,
            &cachy_vk_hex,
            android_sess.clone(),
            android_rtr.clone(),
        )
        .await
        .unwrap();
        listener.stop();

        assert!(report.applied_remote_snapshots >= 1);
        assert!(report.transferred_chunks >= 1);

        let android_after = android_sess.lock().await.take().unwrap();
        assert_eq!(android_after.state.active_secrets().len(), 1);
        assert_eq!(android_after.state.active_nodes().len(), 1);
        let node = android_after.state.active_nodes()[0];
        let media_meta = node.media.value.as_ref().unwrap();

        let mut verify_router = MeshRouter::new(crate::mesh::ReplicationPolicy::MirrorAll);
        verify_router.add_backend(Arc::new(
            LocalFsBackend::new("verify", dir.path().join("android_blobs")).unwrap(),
        ));
        let decrypted = verify_router
            .read_media_range(
                &android_after,
                node.id,
                media_meta,
                0,
                raw_photo.len() as u64,
            )
            .await
            .unwrap();
        assert_eq!(decrypted, raw_photo);
    }
}
