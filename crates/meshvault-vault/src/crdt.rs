use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{hlc::HlcTimestamp, totp::TotpConfig};

/// Per-field Last-Write-Wins Register stamped with HLC.
/// Ensures concurrent edits to different fields of the same entry (e.g. TOTP on Android + notes on CachyOS)
/// merge cleanly without clobbering each other.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LwwField<T> {
    pub value: T,
    pub ts: HlcTimestamp,
}

impl<T> LwwField<T> {
    pub fn new(value: T, ts: HlcTimestamp) -> Self {
        Self { value, ts }
    }

    pub fn merge(&mut self, incoming: LwwField<T>) -> bool {
        if incoming.ts > self.ts {
            self.value = incoming.value;
            self.ts = incoming.ts;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum UriMatchMode {
    Host,
    BaseDomain,
    StartsWith,
    Exact,
    Never,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UriRule {
    pub uri: String,
    pub match_mode: UriMatchMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SecretItemKind {
    Login,
    SecureNote,
    Passkey,
    SshKey,
    Card,
    Identity,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    pub hidden: bool,
}

fn default_lww_opt_string() -> LwwField<Option<String>> {
    LwwField::new(
        None,
        HlcTimestamp {
            wall_ms: 0,
            logical: 0,
            node_id: 0,
        },
    )
}

fn default_lww_u32() -> LwwField<u32> {
    LwwField::new(
        0,
        HlcTimestamp {
            wall_ms: 0,
            logical: 0,
            node_id: 0,
        },
    )
}

/// Password / Secret vault item where every mutable field is an independent CRDT register.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntry {
    pub id: Uuid,
    pub kind: SecretItemKind,
    pub title: LwwField<String>,
    pub username: LwwField<String>,
    pub password: LwwField<String>,
    pub uris: LwwField<Vec<UriRule>>,
    pub totp: LwwField<Option<TotpConfig>>,
    pub notes: LwwField<String>,
    pub ssh_private_pem: LwwField<Option<String>>,
    pub ssh_public_openssh: LwwField<Option<String>>,
    pub passkey_rp_id: LwwField<Option<String>>,
    pub passkey_credential_id: LwwField<Option<String>>,
    #[serde(default = "default_lww_opt_string")]
    pub passkey_user_handle: LwwField<Option<String>>,
    #[serde(default = "default_lww_opt_string")]
    pub passkey_private_key_hex: LwwField<Option<String>>,
    #[serde(default = "default_lww_u32")]
    pub passkey_sign_count: LwwField<u32>,
    pub custom_fields: LwwField<Vec<CustomField>>,
    pub tags: LwwField<Vec<String>>,
    pub favorite: LwwField<bool>,
    pub deleted: LwwField<bool>,
    pub created_at_ms: u64,
}

impl SecretEntry {
    pub fn new_login(
        id: Uuid,
        title: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        uris: Vec<UriRule>,
        ts: HlcTimestamp,
    ) -> Self {
        Self {
            id,
            kind: SecretItemKind::Login,
            title: LwwField::new(title.into(), ts),
            username: LwwField::new(username.into(), ts),
            password: LwwField::new(password.into(), ts),
            uris: LwwField::new(uris, ts),
            totp: LwwField::new(None, ts),
            notes: LwwField::new(String::new(), ts),
            ssh_private_pem: LwwField::new(None, ts),
            ssh_public_openssh: LwwField::new(None, ts),
            passkey_rp_id: LwwField::new(None, ts),
            passkey_credential_id: LwwField::new(None, ts),
            passkey_user_handle: LwwField::new(None, ts),
            passkey_private_key_hex: LwwField::new(None, ts),
            passkey_sign_count: LwwField::new(0, ts),
            custom_fields: LwwField::new(Vec::new(), ts),
            tags: LwwField::new(Vec::new(), ts),
            favorite: LwwField::new(false, ts),
            deleted: LwwField::new(false, ts),
            created_at_ms: ts.wall_ms,
        }
    }

    pub fn merge(&mut self, other: SecretEntry) {
        self.title.merge(other.title);
        self.username.merge(other.username);
        self.password.merge(other.password);
        self.uris.merge(other.uris);
        self.totp.merge(other.totp);
        self.notes.merge(other.notes);
        self.ssh_private_pem.merge(other.ssh_private_pem);
        self.ssh_public_openssh.merge(other.ssh_public_openssh);
        self.passkey_rp_id.merge(other.passkey_rp_id);
        self.passkey_credential_id
            .merge(other.passkey_credential_id);
        self.passkey_user_handle.merge(other.passkey_user_handle);
        self.passkey_private_key_hex
            .merge(other.passkey_private_key_hex);
        let max_sc = self
            .passkey_sign_count
            .value
            .max(other.passkey_sign_count.value);
        self.passkey_sign_count.merge(other.passkey_sign_count);
        self.passkey_sign_count.value = max_sc;
        self.custom_fields.merge(other.custom_fields);
        self.tags.merge(other.tags);
        self.favorite.merge(other.favorite);
        self.deleted.merge(other.deleted);
    }
}

/// Reference to an encrypted `MVCH` chunk inside a `MVPK` pack or standalone CAS blob.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkSpan {
    pub chunk_id_hex: String,
    pub plain_offset: u64,
    pub plain_len: u32,
    pub pack_id_hex: Option<String>,
    pub encrypted_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MediaKind {
    Photo,
    Video,
    Document,
    Folder,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaMetadata {
    pub mime_type: String,
    pub total_plain_bytes: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    pub taken_at_ms: Option<u64>,
    pub camera_model: Option<String>,
    pub exif_stripped: bool,
    /// Inline encrypted/decoded micro-thumbnail bytes (WebP ~1-2 KiB) for instant offline grid rendering.
    pub micro_thumb_b64: Option<String>,
    pub preview_chunk_hex: Option<String>,
    pub chunks: Vec<ChunkSpan>,
}

impl MediaMetadata {
    /// Locate all chunk spans intersecting `[start, start + len)` in O(log N) via binary search.
    /// Powers instant range-seekable 4K encrypted video playback on Desktop & Android Media3.
    pub fn resolve_byte_range(&self, start: u64, len: u64) -> Vec<(&ChunkSpan, u64, usize)> {
        if len == 0 || self.chunks.is_empty() || start >= self.total_plain_bytes {
            return Vec::new();
        }
        let end = start.saturating_add(len).min(self.total_plain_bytes);
        let idx = self
            .chunks
            .partition_point(|c| c.plain_offset + u64::from(c.plain_len) <= start);

        let mut result = Vec::new();
        for span in &self.chunks[idx..] {
            if span.plain_offset >= end {
                break;
            }
            let chunk_end = span.plain_offset + u64::from(span.plain_len);
            let slice_start = start.saturating_sub(span.plain_offset);
            let slice_end = end.min(chunk_end) - span.plain_offset;
            let take_len = (slice_end - slice_start) as usize;
            if take_len > 0 {
                result.push((span, slice_start, take_len));
            }
        }
        result
    }
}

/// Encrypted gallery / filesystem node with Kleppmann Tree-Move CRDT semantics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultNode {
    pub id: Uuid,
    pub kind: MediaKind,
    pub name: LwwField<String>,
    pub parent_id: Option<Uuid>,
    pub parent_ts: HlcTimestamp,
    pub albums: LwwField<Vec<String>>,
    pub media: LwwField<Option<MediaMetadata>>,
    pub deleted: LwwField<bool>,
}

/// Kleppmann-style Tree-Move operation that is strictly ordered by HLC and rejects cycles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MoveOp {
    pub ts: HlcTimestamp,
    pub child_id: Uuid,
    pub new_parent_id: Option<Uuid>,
    pub new_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CrdtOp {
    UpsertSecret(Box<SecretEntry>),
    UpsertNode(Box<VaultNode>),
    MoveNode(MoveOp),
}

/// Full replicated CRDT state for a MeshVault workspace.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultCrdtState {
    pub secrets: BTreeMap<Uuid, SecretEntry>,
    pub nodes: BTreeMap<Uuid, VaultNode>,
    /// Log of Tree-Move ops ordered by HLC timestamp (guarantees identical cycle-free tree across devices).
    pub move_log: Vec<MoveOp>,
}

impl VaultCrdtState {
    pub fn apply_op(&mut self, op: CrdtOp) {
        match op {
            CrdtOp::UpsertSecret(entry) => {
                if let Some(existing) = self.secrets.get_mut(&entry.id) {
                    existing.merge(*entry);
                } else {
                    self.secrets.insert(entry.id, *entry);
                }
            }
            CrdtOp::UpsertNode(node) => {
                let id = node.id;
                let move_op = MoveOp {
                    ts: node.parent_ts,
                    child_id: id,
                    new_parent_id: node.parent_id,
                    new_name: node.name.value.clone(),
                };
                if let Some(existing) = self.nodes.get_mut(&id) {
                    existing.name.merge(node.name);
                    existing.albums.merge(node.albums);
                    existing.media.merge(node.media);
                    existing.deleted.merge(node.deleted);
                } else {
                    self.nodes.insert(id, *node);
                }
                self.record_and_recompute_moves(move_op);
            }
            CrdtOp::MoveNode(mv) => {
                self.record_and_recompute_moves(mv);
            }
        }
    }

    fn record_and_recompute_moves(&mut self, op: MoveOp) {
        if !self.move_log.contains(&op) {
            self.move_log.push(op);
            self.move_log.sort_by_key(|m| m.ts);
        }
        self.recompute_tree_parents();
    }

    /// Re-evaluates all Tree-Move operations in canonical HLC order, skipping any move
    /// that would introduce a cycle (`child == ancestor`), ensuring strong eventual consistency.
    fn recompute_tree_parents(&mut self) {
        let mut parent_map: HashMap<Uuid, Option<Uuid>> = HashMap::new();
        let mut name_map: HashMap<Uuid, (String, HlcTimestamp)> = HashMap::new();

        for mv in &self.move_log {
            let creates_cycle = match mv.new_parent_id {
                None => false,
                Some(p) if p == mv.child_id => true,
                Some(mut cur) => {
                    let mut seen = HashSet::new();
                    let mut cycle = false;
                    while seen.insert(cur) {
                        if cur == mv.child_id {
                            cycle = true;
                            break;
                        }
                        match parent_map.get(&cur).copied().flatten() {
                            Some(next) => cur = next,
                            None => break,
                        }
                    }
                    cycle
                }
            };

            if !creates_cycle {
                parent_map.insert(mv.child_id, mv.new_parent_id);
                name_map.insert(mv.child_id, (mv.new_name.clone(), mv.ts));
            }
        }

        for (id, node) in &mut self.nodes {
            if let Some(parent) = parent_map.get(id) {
                node.parent_id = *parent;
            }
            if let Some((nm, ts)) = name_map.get(id) {
                node.name.merge(LwwField::new(nm.clone(), *ts));
            }
        }
    }

    pub fn active_secrets(&self) -> Vec<&SecretEntry> {
        self.secrets.values().filter(|s| !s.deleted.value).collect()
    }

    pub fn active_nodes(&self) -> Vec<&VaultNode> {
        self.nodes.values().filter(|n| !n.deleted.value).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_level_crdt_preserves_independent_offline_edits() {
        let id = Uuid::new_v4();
        let t0 = HlcTimestamp {
            wall_ms: 100,
            logical: 0,
            node_id: 1,
        };
        let mut pc = SecretEntry::new_login(id, "GitHub", "knox", "pw1", vec![], t0);
        let mut phone = pc.clone();

        // Offline on CachyOS: edit notes
        let t_pc = HlcTimestamp {
            wall_ms: 200,
            logical: 0,
            node_id: 1,
        };
        pc.notes = LwwField::new("SSH + backup token".into(), t_pc);

        // Offline on Android: add TOTP
        let t_ph = HlcTimestamp {
            wall_ms: 180,
            logical: 0,
            node_id: 2,
        };
        phone.totp = LwwField::new(
            Some(TotpConfig {
                secret_base32: "JBSWY3DPEHPK3PXP".into(),
                ..Default::default()
            }),
            t_ph,
        );

        let mut merged = pc.clone();
        merged.merge(phone);
        assert_eq!(merged.notes.value, "SSH + backup token");
        assert!(merged.totp.value.is_some());
    }

    #[test]
    fn kleppmann_tree_move_prevents_concurrent_cycles() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let t0 = HlcTimestamp {
            wall_ms: 10,
            logical: 0,
            node_id: 1,
        };
        let t1 = HlcTimestamp {
            wall_ms: 20,
            logical: 0,
            node_id: 1,
        };
        let t2 = HlcTimestamp {
            wall_ms: 30,
            logical: 0,
            node_id: 2,
        };

        let mk_dir = |id, name: &str| VaultNode {
            id,
            kind: MediaKind::Folder,
            name: LwwField::new(name.into(), t0),
            parent_id: None,
            parent_ts: t0,
            albums: LwwField::new(vec![], t0),
            media: LwwField::new(None, t0),
            deleted: LwwField::new(false, t0),
        };

        let mut s1 = VaultCrdtState::default();
        s1.apply_op(CrdtOp::UpsertNode(Box::new(mk_dir(a, "Photos"))));
        s1.apply_op(CrdtOp::UpsertNode(Box::new(mk_dir(b, "Trips"))));
        let mut s2 = s1.clone();

        let mv_a_into_b = CrdtOp::MoveNode(MoveOp {
            ts: t1,
            child_id: a,
            new_parent_id: Some(b),
            new_name: "Photos".into(),
        });
        let mv_b_into_a = CrdtOp::MoveNode(MoveOp {
            ts: t2,
            child_id: b,
            new_parent_id: Some(a),
            new_name: "Trips".into(),
        });

        // Apply in opposite order on two devices
        s1.apply_op(mv_a_into_b.clone());
        s1.apply_op(mv_b_into_a.clone());

        s2.apply_op(mv_b_into_a);
        s2.apply_op(mv_a_into_b);

        // Both devices converge cleanly with NO cycle (a is under b, b stays at root)
        assert_eq!(s1.nodes[&a].parent_id, Some(b));
        assert_eq!(s1.nodes[&b].parent_id, None);
        assert_eq!(s2.nodes[&a].parent_id, s1.nodes[&a].parent_id);
        assert_eq!(s2.nodes[&b].parent_id, s1.nodes[&b].parent_id);
    }

    #[test]
    fn binary_search_chunk_range_seeking() {
        let meta = MediaMetadata {
            mime_type: "video/mp4".into(),
            total_plain_bytes: 2500,
            width: Some(3840),
            height: Some(2160),
            duration_ms: Some(120_000),
            taken_at_ms: None,
            camera_model: None,
            exif_stripped: true,
            micro_thumb_b64: None,
            preview_chunk_hex: None,
            chunks: vec![
                ChunkSpan {
                    chunk_id_hex: "c0".into(),
                    plain_offset: 0,
                    plain_len: 1000,
                    pack_id_hex: None,
                    encrypted_len: 1060,
                },
                ChunkSpan {
                    chunk_id_hex: "c1".into(),
                    plain_offset: 1000,
                    plain_len: 1000,
                    pack_id_hex: None,
                    encrypted_len: 1060,
                },
                ChunkSpan {
                    chunk_id_hex: "c2".into(),
                    plain_offset: 2000,
                    plain_len: 500,
                    pack_id_hex: None,
                    encrypted_len: 560,
                },
            ],
        };
        let spans = meta.resolve_byte_range(900, 1200);
        assert_eq!(spans.len(), 3);
        assert_eq!(spans[0].0.chunk_id_hex, "c0");
        assert_eq!((spans[0].1, spans[0].2), (900, 100));
        assert_eq!(spans[1].0.chunk_id_hex, "c1");
        assert_eq!((spans[1].1, spans[1].2), (0, 1000));
        assert_eq!(spans[2].0.chunk_id_hex, "c2");
        assert_eq!((spans[2].1, spans[2].2), (0, 100));
    }
}
