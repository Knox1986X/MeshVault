#[cfg(target_os = "linux")]
mod linux_fuse {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, UNIX_EPOCH};

    use fuser::{
        Config, Errno, FileAttr, FileHandle, FileType, Filesystem, Generation, INodeNo, LockOwner,
        MountOption, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry, Request,
    };
    use meshvault_sync::MeshRouter;
    use meshvault_vault::{
        crdt::{MediaKind, VaultNode},
        store::VaultSession,
    };
    use uuid::Uuid;

    const TTL: Duration = Duration::from_secs(2);

    pub struct MeshVaultFuse {
        runtime: tokio::runtime::Runtime,
        vault: Arc<Mutex<VaultSession>>,
        router: Arc<MeshRouter>,
        ino_to_uuid: HashMap<u64, Uuid>,
        uuid_to_ino: HashMap<Uuid, u64>,
        uid: u32,
        gid: u32,
    }

    impl MeshVaultFuse {
        pub fn new(
            vault: Arc<Mutex<VaultSession>>,
            router: Arc<MeshRouter>,
            uid: u32,
            gid: u32,
        ) -> Self {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let mut ino_to_uuid = HashMap::new();
            let mut uuid_to_ino = HashMap::new();
            {
                let guard = vault.lock().unwrap();
                for (idx, node) in guard.state.active_nodes().into_iter().enumerate() {
                    let ino = (idx as u64) + 2;
                    ino_to_uuid.insert(ino, node.id);
                    uuid_to_ino.insert(node.id, ino);
                }
            }
            Self {
                runtime,
                vault,
                router,
                ino_to_uuid,
                uuid_to_ino,
                uid,
                gid,
            }
        }

        fn root_attr(&self) -> FileAttr {
            FileAttr {
                ino: INodeNo::ROOT,
                size: 0,
                blocks: 0,
                atime: UNIX_EPOCH,
                mtime: UNIX_EPOCH,
                ctime: UNIX_EPOCH,
                crtime: UNIX_EPOCH,
                kind: FileType::Directory,
                perm: 0o550,
                nlink: 2,
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                flags: 0,
                blksize: 4096,
            }
        }

        fn node_attr(&self, ino: u64, node: &VaultNode) -> FileAttr {
            let is_dir = node.kind == MediaKind::Folder;
            let size = node
                .media
                .value
                .as_ref()
                .map(|m| m.total_plain_bytes)
                .unwrap_or(0);
            FileAttr {
                ino: INodeNo(ino),
                size,
                blocks: size.div_ceil(512),
                atime: UNIX_EPOCH,
                mtime: UNIX_EPOCH,
                ctime: UNIX_EPOCH,
                crtime: UNIX_EPOCH,
                kind: if is_dir {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                },
                perm: if is_dir { 0o550 } else { 0o440 },
                nlink: if is_dir { 2 } else { 1 },
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                flags: 0,
                blksize: 4096,
            }
        }
    }

    impl Filesystem for MeshVaultFuse {
        fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
            let Some(name_str) = name.to_str() else {
                reply.error(Errno::ENOENT);
                return;
            };
            let parent_uuid = if u64::from(parent) == 1 {
                None
            } else if let Some(u) = self.ino_to_uuid.get(&u64::from(parent)) {
                Some(*u)
            } else {
                reply.error(Errno::ENOENT);
                return;
            };

            let guard = self.vault.lock().unwrap();
            for node in guard.state.active_nodes() {
                if node.parent_id == parent_uuid && node.name.value == name_str {
                    if let Some(&ino) = self.uuid_to_ino.get(&node.id) {
                        let attr = self.node_attr(ino, node);
                        reply.entry(&TTL, &attr, Generation(0));
                        return;
                    }
                }
            }
            reply.error(Errno::ENOENT);
        }

        fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
            let raw = u64::from(ino);
            if raw == 1 {
                reply.attr(&TTL, &self.root_attr());
                return;
            }
            let Some(uuid) = self.ino_to_uuid.get(&raw) else {
                reply.error(Errno::ENOENT);
                return;
            };
            let guard = self.vault.lock().unwrap();
            if let Some(node) = guard.state.nodes.get(uuid).filter(|n| !n.deleted.value) {
                reply.attr(&TTL, &self.node_attr(raw, node));
            } else {
                reply.error(Errno::ENOENT);
            }
        }

        fn read(
            &self,
            _req: &Request,
            ino: INodeNo,
            _fh: FileHandle,
            offset: u64,
            size: u32,
            _flags: OpenFlags,
            _lock_owner: Option<LockOwner>,
            reply: ReplyData,
        ) {
            let raw = u64::from(ino);
            let Some(&uuid) = self.ino_to_uuid.get(&raw) else {
                reply.error(Errno::ENOENT);
                return;
            };
            let (media_meta, bytes_res) = {
                let guard = self.vault.lock().unwrap();
                let Some(node) = guard.state.nodes.get(&uuid) else {
                    reply.error(Errno::ENOENT);
                    return;
                };
                let Some(meta) = node.media.value.clone() else {
                    reply.error(Errno::EISDIR);
                    return;
                };
                let res = self.runtime.block_on(self.router.read_media_range(
                    &guard,
                    uuid,
                    &meta,
                    offset,
                    u64::from(size),
                ));
                (meta, res)
            };
            let _ = media_meta;
            match bytes_res {
                Ok(data) => reply.data(&data),
                Err(_) => reply.error(Errno::EIO),
            }
        }

        fn readdir(
            &self,
            _req: &Request,
            ino: INodeNo,
            _fh: FileHandle,
            offset: u64,
            mut reply: ReplyDirectory,
        ) {
            let raw = u64::from(ino);
            let parent_uuid = if raw == 1 {
                None
            } else if let Some(u) = self.ino_to_uuid.get(&raw) {
                Some(*u)
            } else {
                reply.error(Errno::ENOENT);
                return;
            };

            let mut entries: Vec<(u64, FileType, String)> = vec![
                (raw, FileType::Directory, ".".into()),
                (1, FileType::Directory, "..".into()),
            ];

            {
                let guard = self.vault.lock().unwrap();
                for node in guard.state.active_nodes() {
                    if node.parent_id == parent_uuid {
                        if let Some(&child_ino) = self.uuid_to_ino.get(&node.id) {
                            let kind = if node.kind == MediaKind::Folder {
                                FileType::Directory
                            } else {
                                FileType::RegularFile
                            };
                            entries.push((child_ino, kind, node.name.value.clone()));
                        }
                    }
                }
            }

            for (idx, (child_ino, kind, name)) in
                entries.into_iter().enumerate().skip(offset as usize)
            {
                if reply.add(INodeNo(child_ino), (idx + 1) as u64, kind, name) {
                    break;
                }
            }
            reply.ok();
        }
    }

    pub fn mount_readonly(
        mount_point: &Path,
        vault: Arc<Mutex<VaultSession>>,
        router: Arc<MeshRouter>,
        uid: u32,
        gid: u32,
    ) -> std::io::Result<()> {
        let mut cfg = Config::default();
        cfg.mount_options.extend([
            MountOption::RO,
            MountOption::FSName("meshvault".to_string()),
            MountOption::NoDev,
            MountOption::NoSuid,
        ]);
        let fs = MeshVaultFuse::new(vault, router, uid, gid);
        fuser::mount(fs, mount_point, &cfg)
    }
}

#[cfg(target_os = "linux")]
pub use linux_fuse::mount_readonly;

#[cfg(not(target_os = "linux"))]
pub fn mount_readonly(
    _mount_point: &std::path::Path,
    _vault: std::sync::Arc<std::sync::Mutex<meshvault_vault::store::VaultSession>>,
    _router: std::sync::Arc<meshvault_sync::MeshRouter>,
    _uid: u32,
    _gid: u32,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "FUSE3 virtual drive mount is supported on Linux (CachyOS)",
    ))
}
