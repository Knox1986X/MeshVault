use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use meshvault_crypto::{
    aead::{open_record, seal_record},
    keys::{
        Argon2Params, KeyEnvelope, RecoveryKey, VaultRootKey, VaultSubkeys, derive_master_kek,
        random_bytes,
    },
    signing::{DeviceSigningKey, snapshot_signing_message, verify_strict},
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    audit::{VaultAuditReport, audit_vault},
    crdt::{CrdtOp, SecretEntry, VaultCrdtState, VaultNode},
    error::{Result, VaultError},
    hlc::{HlcClock, HlcTimestamp},
    totp::{TotpCode, generate_totp},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolledDevice {
    pub device_id: Uuid,
    pub name: String,
    pub verifying_key_hex: String,
    pub added_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u8,
    pub vault_id: Uuid,
    pub salt_hex: String,
    pub argon2_params: Argon2Params,
    pub envelopes: Vec<KeyEnvelope>,
    pub enrolled_devices: Vec<EnrolledDevice>,
}

/// Encrypted, Ed25519-signed immutable snapshot delta published to cloud backends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedSnapshot {
    pub snapshot_id_hex: String,
    pub vault_id: Uuid,
    pub device_id: Uuid,
    pub seq_no: u64,
    pub hlc: HlcTimestamp,
    pub prev_heads_hex: Vec<String>,
    pub encrypted_ops_b64: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalVaultConfig {
    pub device_id: Uuid,
    pub device_name: String,
    pub signing_seed_hex: String,
}

pub struct VaultSession {
    pub header: VaultHeader,
    pub local_device: LocalVaultConfig,
    signing_key: DeviceSigningKey,
    subkeys: VaultSubkeys,
    root_key: VaultRootKey,
    clock: HlcClock,
    pub state: VaultCrdtState,
    pending_ops: Vec<CrdtOp>,
    known_heads: Vec<[u8; 32]>,
    highest_seq_by_device: HashMap<Uuid, u64>,
    db: Mutex<Connection>,
}

impl VaultSession {
    /// Initialize a brand-new encrypted MeshVault database on disk and return the one-time Recovery Code.
    pub fn create(
        db_path: impl AsRef<Path>,
        master_password: &[u8],
        device_name: impl Into<String>,
        argon2_params: Argon2Params,
    ) -> Result<(Self, String)> {
        let db = Connection::open(db_path)?;
        Self::init_schema(&db)?;

        let vault_id = Uuid::new_v4();
        let vault_id_bytes = *vault_id.as_bytes();
        let salt = random_bytes::<32>()?;
        let root_key = VaultRootKey::generate()?;
        let recovery_key = RecoveryKey::generate()?;
        let recovery_code = recovery_key.to_recovery_code();

        let master_kek = derive_master_kek(master_password, &salt, None, argon2_params)?;
        let env_master =
            KeyEnvelope::wrap(master_kek.as_bytes(), &vault_id_bytes, "master", &root_key)?;
        let env_recovery = KeyEnvelope::wrap(
            recovery_key.as_bytes(),
            &vault_id_bytes,
            "recovery",
            &root_key,
        )?;

        let device_id = Uuid::new_v4();
        let signing_key = DeviceSigningKey::generate()?;
        let device_name = device_name.into();
        let now_ms = crate::hlc::now_unix_ms();

        let header = VaultHeader {
            version: 1,
            vault_id,
            salt_hex: hex::encode(salt),
            argon2_params,
            envelopes: vec![env_master, env_recovery],
            enrolled_devices: vec![EnrolledDevice {
                device_id,
                name: device_name.clone(),
                verifying_key_hex: hex::encode(signing_key.verifying_key_bytes()),
                added_at_ms: now_ms,
            }],
        };

        let local_device = LocalVaultConfig {
            device_id,
            device_name,
            signing_seed_hex: hex::encode(signing_key.to_seed()),
        };

        let subkeys = root_key.derive_subkeys(&vault_id_bytes)?;
        let node_id = u64::from_le_bytes(device_id.as_bytes()[0..8].try_into().unwrap());
        let clock = HlcClock::new(node_id);

        Self::persist_metadata(&db, &header, &local_device, &subkeys)?;

        let session = Self {
            header,
            local_device,
            signing_key,
            subkeys,
            root_key,
            clock,
            state: VaultCrdtState::default(),
            pending_ops: Vec::new(),
            known_heads: Vec::new(),
            highest_seq_by_device: HashMap::new(),
            db: Mutex::new(db),
        };
        Ok((session, recovery_code))
    }

    pub fn open_with_password(db_path: impl AsRef<Path>, master_password: &[u8]) -> Result<Self> {
        let db = Connection::open(db_path)?;
        Self::init_schema(&db)?;
        let header: VaultHeader = Self::load_meta_json(&db, "vault_header")?;
        let salt = hex::decode(&header.salt_hex)
            .map_err(|e| VaultError::Integrity(format!("bad salt hex: {e}")))?;
        let kek = derive_master_kek(master_password, &salt, None, header.argon2_params)?;
        let env = header
            .envelopes
            .iter()
            .find(|e| e.label == "master")
            .ok_or_else(|| VaultError::Integrity("missing master key envelope".into()))?;
        let root_key = env
            .unwrap(kek.as_bytes(), header.vault_id.as_bytes())
            .map_err(|_| VaultError::BadCredentials)?;
        Self::finish_open(db, header, root_key)
    }

    pub fn open_with_recovery_code(db_path: impl AsRef<Path>, recovery_code: &str) -> Result<Self> {
        let db = Connection::open(db_path)?;
        Self::init_schema(&db)?;
        let header: VaultHeader = Self::load_meta_json(&db, "vault_header")?;
        let rk = RecoveryKey::from_recovery_code(recovery_code)?;
        let env = header
            .envelopes
            .iter()
            .find(|e| e.label == "recovery")
            .ok_or_else(|| VaultError::Integrity("missing recovery envelope".into()))?;
        let root_key = env
            .unwrap(rk.as_bytes(), header.vault_id.as_bytes())
            .map_err(|_| VaultError::BadCredentials)?;
        Self::finish_open(db, header, root_key)
    }

    fn finish_open(db: Connection, header: VaultHeader, root_key: VaultRootKey) -> Result<Self> {
        let subkeys = root_key.derive_subkeys(header.vault_id.as_bytes())?;
        let local_enc: Vec<u8> = db.query_row(
            "SELECT val FROM vault_meta WHERE key = 'local_device_enc'",
            [],
            |r| r.get(0),
        )?;
        let local_raw = open_record(&subkeys.k_vault_db, b"mv:v1:local_device", &local_enc)?;
        let local_device: LocalVaultConfig = serde_json::from_slice(&local_raw)?;
        let seed_bytes = hex::decode(&local_device.signing_seed_hex)
            .map_err(|e| VaultError::Integrity(format!("bad signing seed: {e}")))?;
        let seed_arr: [u8; 32] = seed_bytes
            .try_into()
            .map_err(|_| VaultError::Integrity("bad signing seed len".into()))?;
        let signing_key = DeviceSigningKey::from_seed(&seed_arr);

        let node_id =
            u64::from_le_bytes(local_device.device_id.as_bytes()[0..8].try_into().unwrap());
        let mut session = Self {
            header,
            local_device,
            signing_key,
            subkeys,
            root_key,
            clock: HlcClock::new(node_id),
            state: VaultCrdtState::default(),
            pending_ops: Vec::new(),
            known_heads: Vec::new(),
            highest_seq_by_device: HashMap::new(),
            db: Mutex::new(db),
        };
        session.load_encrypted_state()?;
        Ok(session)
    }

    fn init_schema(db: &Connection) -> Result<()> {
        db.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            CREATE TABLE IF NOT EXISTS vault_meta (
                key TEXT PRIMARY KEY,
                val BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS encrypted_secrets (
                id TEXT PRIMARY KEY,
                ciphertext BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS encrypted_nodes (
                id TEXT PRIMARY KEY,
                ciphertext BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshot_history (
                snapshot_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                seq_no INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshot_blobs (
                snapshot_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                seq_no INTEGER NOT NULL,
                json_data BLOB NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    fn persist_metadata(
        db: &Connection,
        header: &VaultHeader,
        local_device: &LocalVaultConfig,
        subkeys: &VaultSubkeys,
    ) -> Result<()> {
        let header_json = serde_json::to_vec(header)?;
        db.execute(
            "INSERT OR REPLACE INTO vault_meta (key, val) VALUES ('vault_header', ?1)",
            params![header_json],
        )?;
        let local_json = serde_json::to_vec(local_device)?;
        let local_enc = seal_record(&subkeys.k_vault_db, b"mv:v1:local_device", &local_json)?;
        db.execute(
            "INSERT OR REPLACE INTO vault_meta (key, val) VALUES ('local_device_enc', ?1)",
            params![local_enc],
        )?;
        Ok(())
    }

    fn load_meta_json<T: for<'de> Deserialize<'de>>(db: &Connection, key: &str) -> Result<T> {
        let raw: Vec<u8> = db.query_row(
            "SELECT val FROM vault_meta WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )?;
        Ok(serde_json::from_slice(&raw)?)
    }

    fn load_encrypted_state(&mut self) -> Result<()> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare("SELECT id, ciphertext FROM encrypted_secrets")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (id_str, ct) = row?;
            let aad = format!("mv:v1:secret:{id_str}");
            let pt = open_record(&self.subkeys.k_vault_db, aad.as_bytes(), &ct)?;
            let entry: SecretEntry = serde_json::from_slice(&pt)?;
            self.state.secrets.insert(entry.id, entry);
        }

        let mut stmt_n = db.prepare("SELECT id, ciphertext FROM encrypted_nodes")?;
        let rows_n = stmt_n.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows_n {
            let (id_str, ct) = row?;
            let aad = format!("mv:v1:node:{id_str}");
            let pt = open_record(&self.subkeys.k_vault_db, aad.as_bytes(), &ct)?;
            let node: VaultNode = serde_json::from_slice(&pt)?;
            self.state.move_log.push(crate::crdt::MoveOp {
                ts: node.parent_ts,
                child_id: node.id,
                new_parent_id: node.parent_id,
                new_name: node.name.value.clone(),
            });
            self.state.nodes.insert(node.id, node);
        }
        self.state.move_log.sort_by_key(|m| m.ts);

        let mut stmt_s =
            db.prepare("SELECT snapshot_id, device_id, seq_no FROM snapshot_history")?;
        let rows_s = stmt_s.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows_s {
            let (snap_hex, dev_str, seq_i) = row?;
            if let Ok(dev_id) = Uuid::parse_str(&dev_str) {
                let seq = seq_i.max(0) as u64;
                let entry = self.highest_seq_by_device.entry(dev_id).or_insert(0);
                *entry = (*entry).max(seq);
            }
            if let Ok(bytes) = hex::decode(&snap_hex) {
                if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                    self.known_heads.push(arr);
                }
            }
        }
        Ok(())
    }

    pub fn next_timestamp(&mut self) -> HlcTimestamp {
        self.clock.tick()
    }

    pub fn subkeys(&self) -> &VaultSubkeys {
        &self.subkeys
    }

    pub fn root_key(&self) -> &VaultRootKey {
        &self.root_key
    }

    pub fn signing_key(&self) -> &DeviceSigningKey {
        &self.signing_key
    }

    pub fn device_seqs(&self) -> &HashMap<Uuid, u64> {
        &self.highest_seq_by_device
    }

    pub fn find_enrolled_device(&self, device_id: Uuid) -> Option<&EnrolledDevice> {
        self.header
            .enrolled_devices
            .iter()
            .find(|d| d.device_id == device_id)
    }

    pub fn export_snapshots_missing_for(
        &self,
        peer_seqs: &HashMap<Uuid, u64>,
    ) -> Result<Vec<SignedSnapshot>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare("SELECT json_data FROM snapshot_blobs ORDER BY seq_no ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row?;
            if let Ok(snap) = serde_json::from_slice::<SignedSnapshot>(&raw) {
                let peer_has = peer_seqs.get(&snap.device_id).copied().unwrap_or(0);
                if snap.seq_no > peer_has {
                    out.push(snap);
                }
            }
        }
        Ok(out)
    }

    pub fn upsert_secret(&mut self, entry: SecretEntry) -> Result<()> {
        let id = entry.id;
        let op = CrdtOp::UpsertSecret(Box::new(entry));
        self.state.apply_op(op.clone());
        self.pending_ops.push(op);
        if let Some(stored) = self.state.secrets.get(&id) {
            let pt = serde_json::to_vec(stored)?;
            let aad = format!("mv:v1:secret:{id}");
            let ct = seal_record(&self.subkeys.k_vault_db, aad.as_bytes(), &pt)?;
            self.db.lock().unwrap().execute(
                "INSERT OR REPLACE INTO encrypted_secrets (id, ciphertext) VALUES (?1, ?2)",
                params![id.to_string(), ct],
            )?;
        }
        Ok(())
    }

    pub fn upsert_node(&mut self, node: VaultNode) -> Result<()> {
        let id = node.id;
        let op = CrdtOp::UpsertNode(Box::new(node));
        self.state.apply_op(op.clone());
        self.pending_ops.push(op);
        if let Some(stored) = self.state.nodes.get(&id) {
            let pt = serde_json::to_vec(stored)?;
            let aad = format!("mv:v1:node:{id}");
            let ct = seal_record(&self.subkeys.k_vault_db, aad.as_bytes(), &pt)?;
            self.db.lock().unwrap().execute(
                "INSERT OR REPLACE INTO encrypted_nodes (id, ciphertext) VALUES (?1, ?2)",
                params![id.to_string(), ct],
            )?;
        }
        Ok(())
    }

    /// Seal pending CRDT deltas into an Ed25519-signed immutable snapshot ready for cloud sync.
    pub fn seal_pending_snapshot(&mut self) -> Result<Option<SignedSnapshot>> {
        if self.pending_ops.is_empty() {
            return Ok(None);
        }
        let dev_id = self.local_device.device_id;
        let next_seq = self
            .highest_seq_by_device
            .get(&dev_id)
            .copied()
            .unwrap_or(0)
            + 1;
        let ts = self.clock.tick();

        let ops_json = serde_json::to_vec(&self.pending_ops)?;
        let mut aad = Vec::with_capacity(40);
        aad.extend_from_slice(self.header.vault_id.as_bytes());
        aad.extend_from_slice(dev_id.as_bytes());
        aad.extend_from_slice(&next_seq.to_le_bytes());

        let encrypted_ops = seal_record(&self.subkeys.k_snapshot, &aad, &ops_json)?;
        let sign_msg = snapshot_signing_message(
            self.header.vault_id.as_bytes(),
            dev_id.as_bytes(),
            next_seq,
            ts.wall_ms,
            ts.logical,
            ts.node_id,
            &self.known_heads,
            &encrypted_ops,
        );
        let sig = self.signing_key.sign(&sign_msg);
        let snap_id = *blake3::hash(&sign_msg).as_bytes();
        let snap_id_hex = hex::encode(snap_id);

        let snap = SignedSnapshot {
            snapshot_id_hex: snap_id_hex.clone(),
            vault_id: self.header.vault_id,
            device_id: dev_id,
            seq_no: next_seq,
            hlc: ts,
            prev_heads_hex: self.known_heads.iter().map(hex::encode).collect(),
            encrypted_ops_b64: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &encrypted_ops,
            ),
            signature_hex: hex::encode(sig),
        };

        self.highest_seq_by_device.insert(dev_id, next_seq);
        self.known_heads = vec![snap_id];
        self.pending_ops.clear();
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO snapshot_history (snapshot_id, device_id, seq_no) VALUES (?1, ?2, ?3)",
            params![snap_id_hex, dev_id.to_string(), next_seq as i64],
        )?;
        let snap_json = serde_json::to_vec(&snap)?;
        db.execute(
            "INSERT OR REPLACE INTO snapshot_blobs (snapshot_id, device_id, seq_no, json_data) VALUES (?1, ?2, ?3, ?4)",
            params![snap_id_hex, dev_id.to_string(), next_seq as i64, snap_json],
        )?;
        Ok(Some(snap))
    }

    /// Verify Ed25519 signature, check monotonic sequence (anti-rollback), decrypt & merge remote snapshot.
    pub fn apply_remote_snapshot(&mut self, snap: &SignedSnapshot) -> Result<usize> {
        if snap.vault_id != self.header.vault_id {
            return Err(VaultError::Integrity(
                "snapshot belongs to different vault".into(),
            ));
        }
        let dev = self
            .header
            .enrolled_devices
            .iter()
            .find(|d| d.device_id == snap.device_id)
            .ok_or_else(|| VaultError::Integrity(format!("untrusted device {}", snap.device_id)))?;

        let vk_bytes: [u8; 32] = hex::decode(&dev.verifying_key_hex)
            .map_err(|_| VaultError::Integrity("bad verifying key hex".into()))?
            .try_into()
            .map_err(|_| VaultError::Integrity("bad verifying key len".into()))?;
        let sig_bytes: [u8; 64] = hex::decode(&snap.signature_hex)
            .map_err(|_| VaultError::Integrity("bad signature hex".into()))?
            .try_into()
            .map_err(|_| VaultError::Integrity("bad signature len".into()))?;

        let encrypted_ops = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &snap.encrypted_ops_b64,
        )
        .map_err(|e| VaultError::Integrity(format!("bad encrypted_ops base64: {e}")))?;

        let mut prev_heads = Vec::with_capacity(snap.prev_heads_hex.len());
        for h in &snap.prev_heads_hex {
            let arr: [u8; 32] = hex::decode(h)
                .map_err(|_| VaultError::Integrity("bad head hex".into()))?
                .try_into()
                .map_err(|_| VaultError::Integrity("bad head len".into()))?;
            prev_heads.push(arr);
        }

        let sign_msg = snapshot_signing_message(
            snap.vault_id.as_bytes(),
            snap.device_id.as_bytes(),
            snap.seq_no,
            snap.hlc.wall_ms,
            snap.hlc.logical,
            snap.hlc.node_id,
            &prev_heads,
            &encrypted_ops,
        );
        verify_strict(&vk_bytes, &sign_msg, &sig_bytes)?;

        let expected_hash = *blake3::hash(&sign_msg).as_bytes();
        let expected_id = hex::encode(expected_hash);
        if expected_id != snap.snapshot_id_hex {
            return Err(VaultError::Integrity("snapshot_id mismatch".into()));
        }

        let prev_seq = self
            .highest_seq_by_device
            .get(&snap.device_id)
            .copied()
            .unwrap_or(0);
        if snap.seq_no <= prev_seq {
            // Already applied or potential rollback if IDs conflict
            return Ok(0);
        }

        let mut aad = Vec::with_capacity(40);
        aad.extend_from_slice(snap.vault_id.as_bytes());
        aad.extend_from_slice(snap.device_id.as_bytes());
        aad.extend_from_slice(&snap.seq_no.to_le_bytes());

        let ops_plain = open_record(&self.subkeys.k_snapshot, &aad, &encrypted_ops)?;
        let ops: Vec<CrdtOp> = serde_json::from_slice(&ops_plain)?;
        let count = ops.len();
        self.clock.receive(snap.hlc);

        for op in ops {
            self.state.apply_op(op);
        }

        // Persist merged state to SQLite
        let db = self.db.lock().unwrap();
        for (id, entry) in &self.state.secrets {
            let pt = serde_json::to_vec(entry)?;
            let aad_s = format!("mv:v1:secret:{id}");
            let ct = seal_record(&self.subkeys.k_vault_db, aad_s.as_bytes(), &pt)?;
            db.execute(
                "INSERT OR REPLACE INTO encrypted_secrets (id, ciphertext) VALUES (?1, ?2)",
                params![id.to_string(), ct],
            )?;
        }
        for (id, node) in &self.state.nodes {
            let pt = serde_json::to_vec(node)?;
            let aad_n = format!("mv:v1:node:{id}");
            let ct = seal_record(&self.subkeys.k_vault_db, aad_n.as_bytes(), &pt)?;
            db.execute(
                "INSERT OR REPLACE INTO encrypted_nodes (id, ciphertext) VALUES (?1, ?2)",
                params![id.to_string(), ct],
            )?;
        }

        self.highest_seq_by_device
            .insert(snap.device_id, snap.seq_no);
        self.known_heads.retain(|h| !prev_heads.contains(h));
        if !self.known_heads.contains(&expected_hash) {
            self.known_heads.push(expected_hash);
        }
        db.execute(
            "INSERT OR REPLACE INTO snapshot_history (snapshot_id, device_id, seq_no) VALUES (?1, ?2, ?3)",
            params![snap.snapshot_id_hex, snap.device_id.to_string(), snap.seq_no as i64],
        )?;
        let snap_json = serde_json::to_vec(snap)?;
        db.execute(
            "INSERT OR REPLACE INTO snapshot_blobs (snapshot_id, device_id, seq_no, json_data) VALUES (?1, ?2, ?3, ?4)",
            params![snap.snapshot_id_hex, snap.device_id.to_string(), snap.seq_no as i64, snap_json],
        )?;
        Ok(count)
    }

    pub fn compute_totp(&self, entry_id: Uuid, unix_seconds: u64) -> Result<TotpCode> {
        let entry = self
            .state
            .secrets
            .get(&entry_id)
            .ok_or_else(|| VaultError::NotFound(entry_id.to_string()))?;
        let cfg = entry
            .totp
            .value
            .as_ref()
            .ok_or_else(|| VaultError::InvalidTotp("entry has no TOTP".into()))?;
        generate_totp(cfg, unix_seconds)
    }

    pub fn run_audit(&self) -> VaultAuditReport {
        let active = self.state.active_secrets();
        audit_vault(&active)
    }

    /// Flush WAL frames into the main SQLite database file so a clean file copy contains all state.
    pub fn checkpoint_wal(&self) -> Result<()> {
        let db = self.db.lock().unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Enroll another device's Ed25519 verifying key into the trusted mesh.
    pub fn enroll_device(&mut self, device: EnrolledDevice) -> Result<()> {
        if !self
            .header
            .enrolled_devices
            .iter()
            .any(|d| d.device_id == device.device_id)
        {
            self.header.enrolled_devices.push(device);
            let db = self.db.lock().unwrap();
            Self::persist_metadata(&db, &self.header, &self.local_device, &self.subkeys)?;
        }
        Ok(())
    }

    /// Rotate Master Password without re-encrypting any files, media chunks, or vault records.
    pub fn rotate_master_password(&mut self, new_password: &[u8]) -> Result<()> {
        let new_salt = random_bytes::<32>()?;
        let new_kek = derive_master_kek(new_password, &new_salt, None, self.header.argon2_params)?;
        let new_env = KeyEnvelope::wrap(
            new_kek.as_bytes(),
            self.header.vault_id.as_bytes(),
            "master",
            &self.root_key,
        )?;
        self.header.salt_hex = hex::encode(new_salt);
        self.header.envelopes.retain(|e| e.label != "master");
        self.header.envelopes.push(new_env);
        let db = self.db.lock().unwrap();
        Self::persist_metadata(&db, &self.header, &self.local_device, &self.subkeys)?;
        Ok(())
    }

    /// Assign a fresh local device UUID + Ed25519 keypair (used when provisioning a secondary device).
    pub fn assign_new_local_device(
        &mut self,
        device_name: impl Into<String>,
    ) -> Result<EnrolledDevice> {
        let device_id = Uuid::new_v4();
        let signing_key = DeviceSigningKey::generate()?;
        let name = device_name.into();
        let enrolled = EnrolledDevice {
            device_id,
            name: name.clone(),
            verifying_key_hex: hex::encode(signing_key.verifying_key_bytes()),
            added_at_ms: crate::hlc::now_unix_ms(),
        };
        let node_id = u64::from_le_bytes(device_id.as_bytes()[0..8].try_into().unwrap());
        self.local_device = LocalVaultConfig {
            device_id,
            device_name: name,
            signing_seed_hex: hex::encode(signing_key.to_seed()),
        };
        self.signing_key = signing_key;
        self.clock = HlcClock::new(node_id);
        self.header.enrolled_devices.push(enrolled.clone());
        let db = self.db.lock().unwrap();
        Self::persist_metadata(&db, &self.header, &self.local_device, &self.subkeys)?;
        Ok(enrolled)
    }

    /// Create an atomic, WAL-consistent, encrypted single-file SQLite backup at `dest`.
    pub fn export_encrypted_backup(&self, dest: &Path) -> Result<()> {
        if dest.exists() {
            let _ = std::fs::remove_file(dest);
        }
        let dest_str = dest
            .to_str()
            .ok_or_else(|| VaultError::Integrity("invalid UTF-8 backup path".into()))?;
        let db = self.db.lock().unwrap();
        db.execute("VACUUM INTO ?1", params![dest_str])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crdt::{UriMatchMode, UriRule};
    use tempfile::tempdir;

    #[test]
    fn create_unlock_persist_and_snapshot_sync() {
        let dir = tempdir().unwrap();
        let db1 = dir.path().join("cachyos.db");
        let (mut v1, recovery_code) = VaultSession::create(
            &db1,
            b"ultra-strong-cachyos-pw",
            "CachyOS-Desktop",
            Argon2Params::fast_test(),
        )
        .unwrap();

        let ts = v1.next_timestamp();
        let login = SecretEntry::new_login(
            Uuid::new_v4(),
            "Proton Mail",
            "knox@proton.me",
            "R!9vQ$mP#2kLx8zW",
            vec![UriRule {
                uri: "https://account.proton.me".into(),
                match_mode: UriMatchMode::BaseDomain,
            }],
            ts,
        );
        v1.upsert_secret(login).unwrap();
        let snap = v1
            .seal_pending_snapshot()
            .unwrap()
            .expect("snapshot created");
        assert_eq!(snap.seq_no, 1);

        // Reopen with password AND with recovery code
        drop(v1);
        let reopened = VaultSession::open_with_password(&db1, b"ultra-strong-cachyos-pw").unwrap();
        assert_eq!(reopened.state.active_secrets().len(), 1);
        assert_eq!(
            reopened.state.active_secrets()[0].title.value,
            "Proton Mail"
        );

        let by_recovery = VaultSession::open_with_recovery_code(&db1, &recovery_code).unwrap();
        assert_eq!(by_recovery.state.active_secrets().len(), 1);

        // Tamper snapshot signature -> must reject
        let mut bad_snap = snap.clone();
        bad_snap.seq_no = 2;
        let mut reopened_mut = reopened;
        assert!(reopened_mut.apply_remote_snapshot(&bad_snap).is_err());
    }
}
