import { useEffect, useMemo, useState } from "react";
import {
  Cloud,
  Copy,
  Eye,
  EyeOff,
  HardDrive,
  Image as ImageIcon,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wand2,
} from "lucide-react";
import { isTauriRuntime, vaultBridge } from "./bridge/vaultBridge";
import {
  estimateEntropyBits,
  formatBytes,
  generateSecurePassword,
} from "./crypto/clientHelpers";
import type {
  BackendHealth,
  MediaDto,
  P2pPairingInfoDto,
  SecretDto,
  VaultAuditReport,
  VaultStatusDto,
} from "./types/vault";

type Tab = "passwords" | "gallery" | "mesh" | "audit";

export function App() {
  const [status, setStatus] = useState<VaultStatusDto | null>(null);
  const [tab, setTab] = useState<Tab>("passwords");
  const [masterPw, setMasterPw] = useState("");
  const [deviceName, setDeviceName] = useState("CachyOS-Desktop");
  const [createMode, setCreateMode] = useState(false);
  const [recoveryBanner, setRecoveryBanner] = useState<string | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  const [secrets, setSecrets] = useState<SecretDto[]>([]);
  const [media, setMedia] = useState<MediaDto[]>([]);
  const [backends, setBackends] = useState<BackendHealth[]>([]);
  const [audit, setAudit] = useState<VaultAuditReport | null>(null);
  const [query, setQuery] = useState("");
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [toast, setToast] = useState<string | null>(null);
  const [selectedMedia, setSelectedMedia] = useState<MediaDto | null>(null);
  const [seekOffsetMb, setSeekOffsetMb] = useState(0);

  const [showAddLogin, setShowAddLogin] = useState(false);
  const [newKind, setNewKind] = useState<"Login" | "SshKey" | "Passkey" | "SecureNote">("Login");
  const [newTitle, setNewTitle] = useState("");
  const [newUser, setNewUser] = useState("");
  const [newPass, setNewPass] = useState(() => generateSecurePassword(22, true));
  const [newUri, setNewUri] = useState("");
  const [newTotp, setNewTotp] = useState("");
  const [newNotes, setNewNotes] = useState("");

  const [p2pInfo, setP2pInfo] = useState<P2pPairingInfoDto | null>(null);
  const [p2pListening, setP2pListening] = useState(false);
  const [peerUriInput, setPeerUriInput] = useState("");
  const [peerSasCode, setPeerSasCode] = useState<string | null>(null);
  const [rotatePwInput, setRotatePwInput] = useState("");

  const notify = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(null), 4000);
  };

  const refreshAll = async () => {
    const st = await vaultBridge.status();
    setStatus(st);
    if (st.unlocked) {
      const [sec, med, bhs, aud, p2p] = await Promise.all([
        vaultBridge.listSecrets(),
        vaultBridge.listMedia(),
        vaultBridge.backendHealth(),
        vaultBridge.runAudit(),
        vaultBridge.p2pPairingInfo(),
      ]);
      setSecrets(sec);
      setMedia(med);
      setBackends(bhs);
      setAudit(aud);
      setP2pInfo(p2p);
      setP2pListening(Boolean(st.p2p_port));
    }
  };

  useEffect(() => {
    void refreshAll();
  }, []);

  // Refresh live TOTP codes every 2 seconds while unlocked
  useEffect(() => {
    if (!status?.unlocked) return;
    const id = window.setInterval(async () => {
      const sec = await vaultBridge.listSecrets();
      setSecrets(sec);
    }, 2000);
    return () => window.clearInterval(id);
  }, [status?.unlocked]);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      if (createMode) {
        const rec = await vaultBridge.createVault(masterPw, deviceName);
        setRecoveryBanner(rec);
        setMasterPw("");
        await refreshAll();
      } else {
        await vaultBridge.unlockVault(masterPw);
        setMasterPw("");
        await refreshAll();
      }
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleReveal = async (id: string) => {
    if (revealed[id]) {
      const next = { ...revealed };
      delete next[id];
      setRevealed(next);
      return;
    }
    const pw = await vaultBridge.revealPassword(id);
    setRevealed((prev) => ({ ...prev, [id]: pw }));
  };

  const handleCopySecret = async (id: string, title: string) => {
    await vaultBridge.copySecretWithAutoClear(id, 25);
    notify(
      isTauriRuntime()
        ? `Copied '${title}' via wl-copy --sensitive (auto-clear in 25s)`
        : `Copied '${title}' (Wayland wl-copy auto-clear runs in native desktop)`
    );
  };

  const handleSaveLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    await vaultBridge.upsertLogin({
      id: null,
      kind: newKind,
      title: newTitle,
      username: newUser,
      password: newPass,
      uri: newUri || null,
      totp_secret: newTotp || null,
      notes: newNotes,
      tags: [newKind.toLowerCase()],
      favorite: false,
    });
    setShowAddLogin(false);
    setNewKind("Login");
    setNewTitle("");
    setNewUser("");
    setNewPass(generateSecurePassword(22, true));
    setNewUri("");
    setNewTotp("");
    setNewNotes("");
    await refreshAll();
    notify(`Saved CRDT-merged ${newKind} & updated encrypted snapshot queue`);
  };

  const handleToggleP2p = async () => {
    if (p2pListening) {
      await vaultBridge.stopP2pListener();
      setP2pListening(false);
      notify("Stopped encrypted P2P LAN listener");
    } else {
      const port = await vaultBridge.startP2pListener(47890);
      setP2pListening(true);
      const info = await vaultBridge.p2pPairingInfo();
      setP2pInfo(info);
      notify(`P2P LAN listener active on 0.0.0.0:${port} (X25519 + Ed25519 + XChaCha20)`);
    }
  };

  const handleComputePeerSas = async () => {
    try {
      const u = new URL(peerUriInput.trim().replace(/^mvpair:\/\/v1/, "http://v1"));
      const vk = u.searchParams.get("vk");
      if (!vk) throw new Error("Missing vk param in mvpair://v1 URI");
      const sas = await vaultBridge.computeP2pSas(vk);
      setPeerSasCode(sas);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Invalid mvpair://v1 URI");
    }
  };

  const handlePairAndSyncPeer = async () => {
    try {
      const u = new URL(peerUriInput.trim().replace(/^mvpair:\/\/v1/, "http://v1"));
      const devId = u.searchParams.get("dev");
      const devName = u.searchParams.get("name") || "Android Peer";
      const vk = u.searchParams.get("vk");
      const ep = u.searchParams.get("ep");
      if (!devId || !vk || !ep || !ep.includes(":")) {
        throw new Error("Incomplete mvpair://v1 URI");
      }
      const [host, portStr] = ep.split(":");
      const rep = await vaultBridge.enrollAndSyncP2pPeer({
        deviceId: devId,
        deviceName: devName,
        verifyingKeyHex: vk,
        host,
        port: Number(portStr),
      });
      setPeerSasCode(null);
      setPeerUriInput("");
      await refreshAll();
      notify(
        `P2P Sync w/ ${devName}: sent=${rep.sent_snapshots}, merged=${rep.applied_remote_snapshots}, chunks=${rep.transferred_chunks}`
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : "P2P sync failed");
    }
  };

  const handleSync = async () => {
    const rep = await vaultBridge.syncMesh();
    await refreshAll();
    notify(
      `Mesh sync OK: ${rep.uploaded_snapshots} uploaded, ${rep.applied_remote_snapshots} remote merged (${rep.merged_ops} ops)`
    );
  };

  const filteredSecrets = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return secrets;
    return secrets.filter(
      (s) =>
        s.title.toLowerCase().includes(q) ||
        s.username.toLowerCase().includes(q) ||
        s.uris.some((u) => u.toLowerCase().includes(q)) ||
        s.tags.some((t) => t.toLowerCase().includes(q))
    );
  }, [secrets, query]);

  const filteredMedia = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return media;
    return media.filter(
      (m) =>
        m.name.toLowerCase().includes(q) ||
        m.albums.some((a) => a.toLowerCase().includes(q))
    );
  }, [media, query]);

  if (!status?.unlocked) {
    return (
      <div className="unlock-screen">
        <form className="unlock-box" onSubmit={handleAuthSubmit}>
          <div className="brand" style={{ padding: 0 }}>
            <div className="brand-mark">MV</div>
            <div>
              <div style={{ fontWeight: 700, fontSize: 18 }}>MeshVault</div>
              <div style={{ fontSize: 12, color: "var(--muted)" }}>
                Argon2id + XChaCha20-Poly1305 + Keyed BLAKE3 Mesh
              </div>
            </div>
          </div>

          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="button"
              className={`btn ${!createMode ? "primary" : ""}`}
              style={{ flex: 1, justifyContent: "center" }}
              onClick={() => setCreateMode(false)}
            >
              Unlock Vault
            </button>
            <button
              type="button"
              className={`btn ${createMode ? "primary" : ""}`}
              style={{ flex: 1, justifyContent: "center" }}
              onClick={() => setCreateMode(true)}
            >
              Create New Vault
            </button>
          </div>

          {createMode && (
            <div className="field">
              <label>Device Name (enrolled in Ed25519 snapshot chain)</label>
              <input
                value={deviceName}
                onChange={(e) => setDeviceName(e.target.value)}
                required
              />
            </div>
          )}

          <div className="field">
            <label>Master Password (or click Unlock in Web Preview)</label>
            <input
              type="password"
              value={masterPw}
              onChange={(e) => setMasterPw(e.target.value)}
              placeholder={isTauriRuntime() ? "Enter Argon2id master password" : "e.g. demo"}
              required
            />
          </div>

          {authError && (
            <div className="badge danger" style={{ padding: "8px 12px" }}>
              {authError}
            </div>
          )}

          <button className="btn primary" style={{ justifyContent: "center", padding: "11px" }}>
            <Lock size={16} />
            {createMode ? "Generate VaultRootKey & Initialize" : "Unlock Encrypted Vault"}
          </button>

          <div style={{ fontSize: 12, color: "var(--muted)", lineHeight: 1.5 }}>
            {isTauriRuntime()
              ? "Tauri v2 Hardened Runtime: Secrets remain inside zeroized Rust memory."
              : "Browser Preview Mode: Interactive UI & WebCrypto TOTP/Audit preview. Compile with Cargo/Tauri on CachyOS for native FUSE3, Argon2id & wl-copy."}
          </div>
        </form>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">MV</div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15 }}>MeshVault</div>
            <div className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
              {status.device_name}
            </div>
          </div>
        </div>

        <nav className="nav-list">
          <button
            className={`nav-btn ${tab === "passwords" ? "active" : ""}`}
            onClick={() => setTab("passwords")}
          >
            <span className="nav-btn-left">
              <KeyRound size={17} /> Passwords & Keys
            </span>
            <span className="badge">{secrets.length}</span>
          </button>

          <button
            className={`nav-btn ${tab === "gallery" ? "active" : ""}`}
            onClick={() => setTab("gallery")}
          >
            <span className="nav-btn-left">
              <ImageIcon size={17} /> Encrypted Gallery
            </span>
            <span className="badge">{media.length}</span>
          </button>

          <button
            className={`nav-btn ${tab === "mesh" ? "active" : ""}`}
            onClick={() => setTab("mesh")}
          >
            <span className="nav-btn-left">
              <Cloud size={17} /> Multi-Cloud Mesh
            </span>
            <span className="badge ok">{backends.filter((b) => b.ok).length} online</span>
          </button>

          <button
            className={`nav-btn ${tab === "audit" ? "active" : ""}`}
            onClick={() => setTab("audit")}
          >
            <span className="nav-btn-left">
              <ShieldCheck size={17} /> Security Audit
            </span>
            <span
              className={`badge ${
                (audit?.score ?? 100) >= 85
                  ? "ok"
                  : (audit?.score ?? 100) >= 60
                    ? "warn"
                    : "danger"
              }`}
            >
              {audit?.score ?? 100}/100
            </span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="card" style={{ padding: 12, fontSize: 12 }}>
            <div style={{ color: "var(--muted)", marginBottom: 4 }}>Crypto Envelope</div>
            <div className="mono" style={{ fontSize: 11 }}>
              Argon2id → HKDF-512
              <br />
              XChaCha20-Poly1305
              <br />
              FastCDC + Keyed BLAKE3
            </div>
          </div>
          <button
            className="btn"
            style={{ justifyContent: "center" }}
            onClick={async () => {
              await vaultBridge.lockVault();
              setRevealed({});
              await refreshAll();
            }}
          >
            <Lock size={15} /> Lock & Zeroize RAM
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="search-box">
            <Search size={16} color="var(--muted)" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search passwords, SSH keys, albums, URIs (100% local)..."
            />
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span className={`badge ${isTauriRuntime() ? "ok" : "warn"}`}>
              {isTauriRuntime() ? "Rust Native IPC" : "Web Preview Mode"}
            </span>
            <button className="btn" onClick={handleSync}>
              <RefreshCw size={14} /> Sync Mesh
            </button>
            <button className="btn primary" onClick={() => setShowAddLogin(true)}>
              <Plus size={15} /> New Login
            </button>
          </div>
        </header>

        <main className="content">
          {recoveryBanner && (
            <div
              className="card"
              style={{
                marginBottom: 18,
                borderColor: "rgba(245, 158, 11, 0.55)",
                background: "rgba(245, 158, 11, 0.08)",
              }}
            >
              <div style={{ fontWeight: 700, marginBottom: 6 }}>
                Save Your 256-Bit Recovery Key Offline
              </div>
              <div className="mono" style={{ fontSize: 13, wordBreak: "break-all" }}>
                {recoveryBanner}
              </div>
            </div>
          )}

          {tab === "passwords" && (
            <>
              <div className="stat-strip">
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Vault Items</div>
                  <div className="stat-val">{secrets.length}</div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>2FA / TOTP Enabled</div>
                  <div className="stat-val">{secrets.filter((s) => s.has_totp).length}</div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>CRDT Resolution</div>
                  <div className="stat-val" style={{ fontSize: 16, marginTop: 10 }}>
                    Per-Field HLC LWW
                  </div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Wayland Clipboard</div>
                  <div className="stat-val" style={{ fontSize: 16, marginTop: 10 }}>
                    wl-copy (25s wipe)
                  </div>
                </div>
              </div>

              <div className="card-grid">
                {filteredSecrets.map((s) => (
                  <div key={s.id} className="card secret-row">
                    <div className="row-head">
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 15, display: "flex", gap: 6, alignItems: "center" }}>
                          {s.kind === "SshKey" && <Terminal size={14} color="var(--cyan)" />}
                          {s.title}
                        </div>
                        <div style={{ fontSize: 13, color: "var(--muted)", marginTop: 2 }}>
                          {s.username}
                        </div>
                      </div>
                      <span className="badge">{s.kind}</span>
                    </div>

                    {s.uris.length > 0 && (
                      <div className="mono" style={{ fontSize: 12, color: "var(--muted)" }}>
                        {s.uris[0]}
                      </div>
                    )}

                    {s.totp_code && (
                      <div>
                        <span className="totp-pill mono">
                          {s.totp_code.slice(0, 3)} {s.totp_code.slice(3)}
                          <span style={{ fontSize: 11, opacity: 0.8 }}>{s.totp_remaining}s</span>
                        </span>
                      </div>
                    )}

                    {revealed[s.id] && (
                      <div
                        className="mono"
                        style={{
                          padding: "8px 10px",
                          background: "var(--bg)",
                          borderRadius: 8,
                          border: "1px solid var(--border)",
                          fontSize: 13,
                          wordBreak: "break-all",
                        }}
                      >
                        {revealed[s.id]}
                      </div>
                    )}

                    {s.notes && (
                      <div style={{ fontSize: 12, color: "var(--muted)" }}>{s.notes}</div>
                    )}

                    <div style={{ display: "flex", gap: 8, marginTop: "auto" }}>
                      <button
                        className="btn"
                        style={{ flex: 1, justifyContent: "center" }}
                        onClick={() => handleCopySecret(s.id, s.title)}
                      >
                        <Copy size={14} /> Copy Secret
                      </button>
                      <button className="btn" onClick={() => handleReveal(s.id)}>
                        {revealed[s.id] ? <EyeOff size={14} /> : <Eye size={14} />}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {tab === "gallery" && (
            <>
              <div className="stat-strip">
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Encrypted Assets</div>
                  <div className="stat-val">{media.length}</div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>FastCDC Chunks</div>
                  <div className="stat-val">
                    {media.reduce((acc, m) => acc + m.chunk_count, 0)}
                  </div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Dedup Saved</div>
                  <div className="stat-val" style={{ color: "var(--accent)" }}>
                    {formatBytes(
                      media.reduce((acc, m) => acc + (m.dedup_saved_bytes ?? 0), 0)
                    )}
                  </div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>FUSE3 Mount</div>
                  <div className="stat-val" style={{ fontSize: 15, marginTop: 10 }}>
                    ~/MeshVault (RO/Stream)
                  </div>
                </div>
              </div>

              <div className="media-grid">
                {filteredMedia.map((m) => (
                  <div
                    key={m.id}
                    className="media-card"
                    onClick={() => {
                      setSelectedMedia(m);
                      setSeekOffsetMb(0);
                    }}
                  >
                    {m.micro_thumb_b64 ? (
                      <img src={m.micro_thumb_b64} alt={m.name} className="media-thumb" />
                    ) : (
                      <div className="media-thumb" />
                    )}
                    <div style={{ padding: 12 }}>
                      <div
                        style={{
                          fontWeight: 600,
                          fontSize: 13,
                          whiteSpace: "nowrap",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                        }}
                      >
                        {m.name}
                      </div>
                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          fontSize: 12,
                          color: "var(--muted)",
                          marginTop: 6,
                        }}
                      >
                        <span>{formatBytes(m.total_bytes)}</span>
                        <span className="badge">{m.tier ?? "Cold"}</span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {tab === "mesh" && (
            <>
              <div className="card" style={{ marginBottom: 18 }}>
                <div className="row-head" style={{ marginBottom: 8 }}>
                  <div>
                    <div style={{ fontWeight: 600 }}>Direct Encrypted P2P LAN Sync (Android ↔ CachyOS)</div>
                    <div style={{ fontSize: 12, color: "var(--muted)" }}>
                      X25519 Forward Secrecy + Ed25519 + Vault PSK (`MVP2P1`) over local Wi-Fi / Hotspot
                    </div>
                  </div>
                  <button className={`btn ${p2pListening ? "primary" : ""}`} onClick={handleToggleP2p}>
                    {p2pListening ? "P2P Listener Active (:47890)" : "Start P2P LAN Listener"}
                  </button>
                </div>

                {p2pInfo && (
                  <div
                    className="mono"
                    style={{
                      fontSize: 11,
                      padding: "8px 10px",
                      background: "var(--bg)",
                      borderRadius: 8,
                      border: "1px solid var(--border)",
                      wordBreak: "break-all",
                      marginBottom: 10,
                    }}
                  >
                    Local Pairing URI: {p2pInfo.pairing_uri}
                  </div>
                )}

                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input
                    className="mono"
                    style={{ flex: 1, minWidth: 260 }}
                    placeholder="Paste Android mvpair://v1?... URI"
                    value={peerUriInput}
                    onChange={(e) => {
                      setPeerUriInput(e.target.value);
                      setPeerSasCode(null);
                    }}
                  />
                  <button className="btn" type="button" onClick={handleComputePeerSas}>
                    Check 6-Digit SAS
                  </button>
                  {peerSasCode && (
                    <button className="btn primary" type="button" onClick={handlePairAndSyncPeer}>
                      Trust SAS [{peerSasCode}] & Sync
                    </button>
                  )}
                </div>
              </div>

              <div className="card" style={{ marginBottom: 18 }}>
                <div style={{ fontWeight: 600, marginBottom: 6 }}>
                  Tiered Multi-Cloud Replication Policy
                </div>
                <div style={{ fontSize: 13, color: "var(--muted)", lineHeight: 1.55 }}>
                  <b>Hot Tier</b> (Ed25519 signed <code>mvsnap</code> deltas, passwords, inline
                  micro-thumbs): mirrored across <b>Google Drive + Dropbox + Local NAS</b>.{" "}
                  <b>Cold Tier</b> (4K encrypted <code>MVCH</code> video chunks): replicated to{" "}
                  <b>TeraBox 1TB + Dropbox + Local NAS</b> so Drive quota stays clean while keeping
                  zero-knowledge durability.
                </div>
              </div>

              <div className="card-grid">
                {backends.map((b) => (
                  <div key={b.backend_id} className="card">
                    <div className="row-head">
                      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        <HardDrive size={18} color="var(--cyan)" />
                        <div>
                          <div style={{ fontWeight: 600 }}>{b.backend_id}</div>
                          <div style={{ fontSize: 12, color: "var(--muted)" }}>{b.provider}</div>
                        </div>
                      </div>
                      <span className={`badge ${b.ok ? "ok" : "danger"}`}>
                        {b.ok ? `${b.latency_ms} ms` : "Offline"}
                      </span>
                    </div>

                    <div style={{ fontSize: 13, color: "var(--muted)", marginTop: 12 }}>
                      {b.message}
                    </div>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        marginTop: 12,
                        fontSize: 12,
                      }}
                    >
                      <span className="badge">{b.tier ?? "Mirror"}</span>
                      {b.free_bytes != null && (
                        <span style={{ color: "var(--muted)" }}>
                          Free: {formatBytes(b.free_bytes)}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {tab === "audit" && audit && (
            <>
              <div className="stat-strip">
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Vault Health Score</div>
                  <div className="stat-val" style={{ color: "var(--accent)" }}>
                    {audit.score}/100
                  </div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Avg Entropy</div>
                  <div className="stat-val">{audit.average_entropy_bits.toFixed(1)} bits</div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Weak / Reused</div>
                  <div className="stat-val" style={{ color: "var(--danger)" }}>
                    {audit.weak_count} / {audit.reused_groups}
                  </div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Insecure HTTP URIs</div>
                  <div className="stat-val" style={{ color: "var(--warn)" }}>
                    {audit.insecure_uri_count}
                  </div>
                </div>
              </div>

              <div className="card" style={{ marginBottom: 16 }}>
                <div style={{ fontWeight: 600, marginBottom: 8 }}>
                  Rotate Master Password (Zero Media Re-Encryption)
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    type="password"
                    style={{ flex: 1 }}
                    placeholder="New Master Password (>= 8 chars)"
                    value={rotatePwInput}
                    onChange={(e) => setRotatePwInput(e.target.value)}
                  />
                  <button
                    className="btn primary"
                    type="button"
                    disabled={rotatePwInput.length < 8}
                    onClick={async () => {
                      await vaultBridge.rotateMasterPassword(rotatePwInput);
                      setRotatePwInput("");
                      notify("Master Password rotated cleanly (VaultRootKey re-wrapped)");
                    }}
                  >
                    Rotate Master Key
                  </button>
                </div>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {audit.findings.map((f, idx) => (
                  <div
                    key={`${f.entry_id}-${f.code}-${idx}`}
                    className="card"
                    style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
                  >
                    <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
                      <ShieldAlert
                        size={18}
                        color={
                          f.severity === "Critical"
                            ? "var(--danger)"
                            : f.severity === "Warning"
                              ? "var(--warn)"
                              : "var(--cyan)"
                        }
                      />
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 14 }}>{f.title}</div>
                        <div style={{ fontSize: 13, color: "var(--muted)" }}>{f.message}</div>
                      </div>
                    </div>
                    <span
                      className={`badge ${
                        f.severity === "Critical"
                          ? "danger"
                          : f.severity === "Warning"
                            ? "warn"
                            : ""
                      }`}
                    >
                      {f.code}
                    </span>
                  </div>
                ))}
              </div>
            </>
          )}
        </main>
      </div>

      {showAddLogin && (
        <div className="modal-backdrop" onClick={() => setShowAddLogin(false)}>
          <form
            className="modal-card"
            onClick={(e) => e.stopPropagation()}
            onSubmit={handleSaveLogin}
          >
            <div style={{ fontWeight: 700, fontSize: 16 }}>Add Encrypted Vault Entry</div>
            <div className="field">
              <label>Entry Type</label>
              <div style={{ display: "flex", gap: 6 }}>
                {(["Login", "SshKey", "Passkey", "SecureNote"] as const).map((k) => (
                  <button
                    key={k}
                    type="button"
                    className={`btn ${newKind === k ? "primary" : ""}`}
                    onClick={() => setNewKind(k)}
                  >
                    {k}
                  </button>
                ))}
              </div>
            </div>
            <div className="field">
              <label>Title</label>
              <input value={newTitle} onChange={(e) => setNewTitle(e.target.value)} required />
            </div>
            <div className="field">
              <label>Username / Email</label>
              <input value={newUser} onChange={(e) => setNewUser(e.target.value)} required />
            </div>
            <div className="field">
              <label>
                Password (Entropy: {estimateEntropyBits(newPass)} bits)
              </label>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  className="mono"
                  style={{ flex: 1 }}
                  value={newPass}
                  onChange={(e) => setNewPass(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="btn"
                  onClick={() => setNewPass(generateSecurePassword(24, true))}
                >
                  <Wand2 size={14} /> Regenerate
                </button>
              </div>
            </div>
            <div className="field">
              <label>URI (optional)</label>
              <input
                value={newUri}
                onChange={(e) => setNewUri(e.target.value)}
                placeholder="https://example.com"
              />
            </div>
            <div className="field">
              <label>TOTP Base32 Secret (optional)</label>
              <input
                className="mono"
                value={newTotp}
                onChange={(e) => setNewTotp(e.target.value)}
                placeholder="JBSWY3DPEHPK3PXP"
              />
            </div>
            <div className="field">
              <label>Notes</label>
              <textarea rows={2} value={newNotes} onChange={(e) => setNewNotes(e.target.value)} />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setShowAddLogin(false)}>
                Cancel
              </button>
              <button className="btn primary">Save & Queue Snapshot</button>
            </div>
          </form>
        </div>
      )}

      {selectedMedia && (
        <div className="modal-backdrop" onClick={() => setSelectedMedia(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div style={{ fontWeight: 700, fontSize: 16 }}>{selectedMedia.name}</div>
            {selectedMedia.micro_thumb_b64 && (
              <img
                src={selectedMedia.micro_thumb_b64}
                alt={selectedMedia.name}
                style={{ width: "100%", height: 220, objectFit: "cover", borderRadius: 10 }}
              />
            )}
            <div className="mono" style={{ fontSize: 12, color: "var(--muted)", lineHeight: 1.6 }}>
              Size: {formatBytes(selectedMedia.total_bytes)} | FastCDC Chunks:{" "}
              {selectedMedia.chunk_count} | Tier: {selectedMedia.tier ?? "Cold"}
              <br />
              Protocol:{" "}
              {isTauriRuntime()
                ? selectedMedia.stream_url
                : `mvmedia://localhost/asset/${selectedMedia.id} (HTTP 206 Range)`}
            </div>
            <div className="field">
              <label>
                Range Seek Probe: Byte Offset {seekOffsetMb} MiB (decrypts only 1–2 intersecting
                MVCH chunks via O(log N) span index)
              </label>
              <input
                type="range"
                min={0}
                max={Math.max(1, Math.floor(selectedMedia.total_bytes / (1024 * 1024)))}
                value={seekOffsetMb}
                onChange={(e) => setSeekOffsetMb(Number(e.target.value))}
              />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <button className="btn primary" onClick={() => setSelectedMedia(null)}>
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}

      {toast && <div className="toast-bar">{toast}</div>}
    </div>
  );
}
