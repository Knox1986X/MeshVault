use std::collections::{HashMap, HashSet, VecDeque};

use uuid::Uuid;

use crate::{
    crdt::{LwwField, MediaKind, VaultNode},
    error::{Result, VaultError},
    store::VaultSession,
};

/// Enriched CRDT gallery node summary shared by Android FFI and Desktop UI.
#[derive(Debug, Clone)]
pub struct GalleryNodeSummary {
    pub id: Uuid,
    pub name: String,
    pub kind: MediaKind,
    pub parent_id: Option<Uuid>,
    pub folder_path: String,
    pub mime_type: String,
    pub total_bytes: u64,
    pub chunk_count: u32,
    pub micro_thumb_b64: Option<String>,
    pub cover_thumb_b64: Option<String>,
    pub cover_asset_id: Option<Uuid>,
    pub child_count: u32,
    pub media_count: u32,
    pub subfolder_count: u32,
    pub albums: Vec<String>,
    pub created_at_ms: i64,
}

fn sanitize_segment(raw: &str) -> Option<String> {
    let clean = raw.trim().replace('/', "_").replace('\\', "_");
    if clean.is_empty() || clean == "." || clean == ".." {
        None
    } else {
        Some(clean)
    }
}

fn cmp_vault_nodes(a: &VaultNode, b: &VaultNode) -> std::cmp::Ordering {
    let an = a.name.value.to_ascii_lowercase();
    let bn = b.name.value.to_ascii_lowercase();
    an.cmp(&bn).then_with(|| a.id.cmp(&b.id))
}

struct FolderCoverStats {
    cover_thumb_b64: Option<String>,
    cover_asset_id: Option<Uuid>,
    media_count: u32,
    subfolder_count: u32,
}

fn should_replace_cover(
    current: Option<&(Option<String>, Uuid)>,
    candidate_thumb: Option<&String>,
) -> bool {
    match current {
        None => true,
        Some((prev_thumb, _)) => prev_thumb.is_none() && candidate_thumb.is_some(),
    }
}

fn resolve_folder_cover(
    folder_id: Uuid,
    children_map: &HashMap<Option<Uuid>, Vec<&VaultNode>>,
) -> FolderCoverStats {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(folder_id);
    queue.push_back(folder_id);

    let mut media_count: u32 = 0;
    let mut subfolder_count: u32 = 0;
    let mut best_photo: Option<(Option<String>, Uuid)> = None;
    let mut best_video: Option<(Option<String>, Uuid)> = None;

    while let Some(cur) = queue.pop_front() {
        let Some(children) = children_map.get(&Some(cur)) else {
            continue;
        };
        let mut sorted: Vec<&VaultNode> = children.clone();
        sorted.sort_by(|a, b| cmp_vault_nodes(a, b));

        for child in sorted {
            match child.kind {
                MediaKind::Folder => {
                    if cur == folder_id {
                        subfolder_count = subfolder_count.saturating_add(1);
                    }
                    if visited.insert(child.id) {
                        queue.push_back(child.id);
                    }
                }
                MediaKind::Photo => {
                    media_count = media_count.saturating_add(1);
                    let media_ref = child.media.value.as_ref();
                    let thumb = media_ref.and_then(|m| m.micro_thumb_b64.clone());
                    if should_replace_cover(best_photo.as_ref(), thumb.as_ref()) {
                        best_photo = Some((thumb, child.id));
                    }
                }
                MediaKind::Video | MediaKind::Document => {
                    media_count = media_count.saturating_add(1);
                    let media_ref = child.media.value.as_ref();
                    let thumb = media_ref.and_then(|m| m.micro_thumb_b64.clone());
                    if should_replace_cover(best_video.as_ref(), thumb.as_ref()) {
                        best_video = Some((thumb, child.id));
                    }
                }
            }
        }
    }

    let chosen = best_photo.or(best_video);
    match chosen {
        Some((thumb, aid)) => FolderCoverStats {
            cover_thumb_b64: thumb,
            cover_asset_id: Some(aid),
            media_count,
            subfolder_count,
        },
        None => FolderCoverStats {
            cover_thumb_b64: None,
            cover_asset_id: None,
            media_count,
            subfolder_count,
        },
    }
}

fn cmp_gallery_summary(a: &GalleryNodeSummary, b: &GalleryNodeSummary) -> std::cmp::Ordering {
    let a_dir = a.kind == MediaKind::Folder;
    let b_dir = b.kind == MediaKind::Folder;
    let by_kind = b_dir.cmp(&a_dir);
    let by_time = b.created_at_ms.cmp(&a.created_at_ms);
    let a_name = a.name.to_ascii_lowercase();
    let b_name = b.name.to_ascii_lowercase();
    by_kind.then(by_time).then_with(|| a_name.cmp(&b_name))
}

fn build_folder_path(node: &VaultNode, nodes_by_id: &HashMap<Uuid, &VaultNode>) -> String {
    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = node.parent_id;
    while let Some(pid) = cur {
        if !seen.insert(pid) {
            break;
        }
        let Some(parent) = nodes_by_id.get(&pid) else {
            break;
        };
        if !parent.deleted.value {
            parts.push(parent.name.value.clone());
        }
        cur = parent.parent_id;
    }
    parts.reverse();
    parts.join("/")
}

fn is_active_node(node: &VaultNode) -> bool {
    !node.deleted.value
}

fn is_active_folder(node: &VaultNode) -> bool {
    !node.deleted.value && node.kind == MediaKind::Folder
}

fn is_folder_named(node: &VaultNode, parent_id: Option<Uuid>, name: &str) -> bool {
    node.kind == MediaKind::Folder && node.parent_id == parent_id && node.name.value == name
}

impl VaultSession {
    /// Ensure nested encrypted folders exist under `base_parent_id`.
    pub fn ensure_media_folder(
        &mut self,
        base_parent_id: Option<Uuid>,
        path_segments: &[String],
    ) -> Result<Option<Uuid>> {
        if let Some(pid) = base_parent_id {
            let valid = self.state.nodes.get(&pid).is_some_and(is_active_folder);
            if !valid {
                return Err(VaultError::NotFound(format!("parent folder {pid}")));
            }
        }

        let mut current = base_parent_id;
        for raw_seg in path_segments {
            let Some(seg) = sanitize_segment(raw_seg) else {
                continue;
            };
            let active = self.state.active_nodes();
            let existing_id = active
                .into_iter()
                .find(|n| is_folder_named(n, current, &seg))
                .map(|n| n.id);

            if let Some(id) = existing_id {
                current = Some(id);
            } else {
                let id = Uuid::new_v4();
                let ts = self.next_timestamp();
                self.upsert_node(VaultNode {
                    id,
                    kind: MediaKind::Folder,
                    name: LwwField::new(seg, ts),
                    parent_id: current,
                    parent_ts: ts,
                    albums: LwwField::new(Vec::new(), ts),
                    media: LwwField::new(None, ts),
                    deleted: LwwField::new(false, ts),
                })?;
                current = Some(id);
            }
        }
        Ok(current)
    }

    /// Tombstone a gallery node (and any nested descendants if `node_id` is a folder).
    pub fn delete_media_node_recursive(&mut self, node_id: Uuid) -> Result<usize> {
        let exists = self.state.nodes.get(&node_id).is_some_and(is_active_node);
        if !exists {
            return Err(VaultError::NotFound(node_id.to_string()));
        }

        let mut to_delete = Vec::new();
        let mut queue = VecDeque::new();
        let mut seen = HashSet::new();
        seen.insert(node_id);
        queue.push_back(node_id);

        while let Some(cur) = queue.pop_front() {
            to_delete.push(cur);
            for n in self.state.active_nodes() {
                if n.parent_id == Some(cur) && seen.insert(n.id) {
                    queue.push_back(n.id);
                }
            }
        }

        let count = to_delete.len();
        for id in to_delete {
            if let Some(mut node) = self.state.nodes.get(&id).cloned() {
                let ts = self.next_timestamp();
                node.deleted = LwwField::new(true, ts);
                self.upsert_node(node)?;
            }
        }
        Ok(count)
    }

    /// Move or rename a gallery item/folder using Kleppmann HLC Tree-Move ordering.
    pub fn move_media_node(
        &mut self,
        node_id: Uuid,
        new_parent_id: Option<Uuid>,
        new_name: Option<String>,
    ) -> Result<()> {
        if let Some(pid) = new_parent_id {
            let valid_parent = self.state.nodes.get(&pid).is_some_and(is_active_folder);
            if !valid_parent {
                return Err(VaultError::NotFound(format!("destination folder {pid}")));
            }
        }
        let found = self.state.nodes.get(&node_id).cloned();
        let mut node = match found {
            Some(n) if !n.deleted.value => n,
            _ => return Err(VaultError::NotFound(node_id.to_string())),
        };

        let ts = self.next_timestamp();
        node.parent_id = new_parent_id;
        node.parent_ts = ts;
        if let Some(nm) = new_name.and_then(|s| sanitize_segment(&s)) {
            node.name = LwwField::new(nm, ts);
        }
        self.upsert_node(node)
    }

    /// List all active encrypted gallery folders and media items with folder cover previews.
    pub fn list_gallery_nodes(&self) -> Vec<GalleryNodeSummary> {
        let active = self.state.active_nodes();
        let nodes_by_id: HashMap<Uuid, &VaultNode> = active.iter().map(|n| (n.id, *n)).collect();
        let mut children_map: HashMap<Option<Uuid>, Vec<&VaultNode>> = HashMap::new();
        for &node in &active {
            children_map.entry(node.parent_id).or_default().push(node);
        }

        let mut out = Vec::with_capacity(active.len());
        for &node in &active {
            let folder_path = build_folder_path(node, &nodes_by_id);
            match node.kind {
                MediaKind::Folder => {
                    let stats = resolve_folder_cover(node.id, &children_map);
                    let direct_count = children_map.get(&Some(node.id)).map_or(0, Vec::len) as u32;
                    out.push(GalleryNodeSummary {
                        id: node.id,
                        name: node.name.value.clone(),
                        kind: MediaKind::Folder,
                        parent_id: node.parent_id,
                        folder_path,
                        mime_type: "inode/directory".into(),
                        total_bytes: 0,
                        chunk_count: 0,
                        micro_thumb_b64: None,
                        cover_thumb_b64: stats.cover_thumb_b64,
                        cover_asset_id: stats.cover_asset_id,
                        child_count: direct_count,
                        media_count: stats.media_count,
                        subfolder_count: stats.subfolder_count,
                        albums: node.albums.value.clone(),
                        created_at_ms: node.name.ts.wall_ms as i64,
                    });
                }
                _ => {
                    let Some(meta) = node.media.value.as_ref() else {
                        continue;
                    };
                    out.push(GalleryNodeSummary {
                        id: node.id,
                        name: node.name.value.clone(),
                        kind: node.kind.clone(),
                        parent_id: node.parent_id,
                        folder_path,
                        mime_type: meta.mime_type.clone(),
                        total_bytes: meta.total_plain_bytes,
                        chunk_count: meta.chunks.len() as u32,
                        micro_thumb_b64: meta.micro_thumb_b64.clone(),
                        cover_thumb_b64: None,
                        cover_asset_id: None,
                        child_count: 0,
                        media_count: 0,
                        subfolder_count: 0,
                        albums: node.albums.value.clone(),
                        created_at_ms: node.name.ts.wall_ms as i64,
                    });
                }
            }
        }

        out.sort_by(cmp_gallery_summary);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crdt::{ChunkSpan, MediaMetadata};
    use meshvault_crypto::keys::Argon2Params;
    use tempfile::tempdir;

    #[test]
    fn nested_folder_inherits_first_photo_cover_and_deletes_recursively() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("gallery.db");
        let (mut sess, _) = VaultSession::create(
            &db,
            b"Master!Gallery9",
            "Pixel-9",
            Argon2Params::fast_test(),
        )
        .unwrap();

        let created_dir = sess.ensure_media_folder(None, &["Trip".into(), "Day1".into()]);
        let root_folder = created_dir.unwrap().unwrap();
        // Idempotent lookup returns the exact same leaf folder ID
        let same_dir = sess.ensure_media_folder(None, &["Trip".into(), "Day1".into()]);
        assert_eq!(same_dir.unwrap(), Some(root_folder));

        let ts = sess.next_timestamp();
        let photo_id = Uuid::new_v4();
        let meta = MediaMetadata {
            mime_type: "image/jpeg".into(),
            total_plain_bytes: 1234,
            width: Some(100),
            height: Some(100),
            duration_ms: None,
            taken_at_ms: None,
            camera_model: None,
            exif_stripped: true,
            micro_thumb_b64: Some("data:image/webp;base64,AAAA".into()),
            preview_chunk_hex: None,
            chunks: vec![ChunkSpan {
                chunk_id_hex: "aa".into(),
                plain_offset: 0,
                plain_len: 1234,
                pack_id_hex: None,
                encrypted_len: 1280,
            }],
        };
        sess.upsert_node(VaultNode {
            id: photo_id,
            kind: MediaKind::Photo,
            name: LwwField::new("beach.jpg".into(), ts),
            parent_id: Some(root_folder),
            parent_ts: ts,
            albums: LwwField::new(vec!["Trip".into()], ts),
            media: LwwField::new(Some(meta), ts),
            deleted: LwwField::new(false, ts),
        })
        .unwrap();

        let items = sess.list_gallery_nodes();
        assert_eq!(items.len(), 3);
        let trip = items.iter().find(|i| i.name == "Trip").unwrap();
        assert_eq!(trip.kind, MediaKind::Folder);
        let expected_thumb = Some("data:image/webp;base64,AAAA");
        assert_eq!(trip.cover_thumb_b64.as_deref(), expected_thumb);
        assert_eq!(trip.cover_asset_id, Some(photo_id));
        assert_eq!(trip.media_count, 1);
        assert_eq!(trip.subfolder_count, 1);

        let deleted_count = sess.delete_media_node_recursive(trip.id).unwrap();
        assert_eq!(deleted_count, 3);
        assert!(sess.list_gallery_nodes().is_empty());
    }
}
