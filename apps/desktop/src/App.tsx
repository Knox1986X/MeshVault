import { useEffect, useMemo, useRef, useState } from "react";
import QRCode from "qrcode";
import {
  Cloud,
  Copy,
  Download,
  Edit3,
  Fingerprint,
  Folder,
  FolderPlus,
  FolderUp,
  Globe,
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
  Trash2,
  Upload,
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
  BrowserBridgeStatusDto,
  GitHubUpdateDto,
  MediaDto,
  P2pPairingInfoDto,
  RegisterBackendReq,
  SecretDto,
  VaultAuditReport,
  VaultStatusDto,
} from "./types/vault";

type Tab = "passwords" | "browser" | "gallery" | "mesh" | "audit";
type SecretFilter = "All" | "Login" | "Passkey" | "SshKey" | "SecureNote";

export function App() {
  const [status, setStatus] = useState<VaultStatusDto | null>(null);
  const [tab, setTab] = useState<Tab>("passwords");
  const [secretFilter, setSecretFilter] = useState<SecretFilter>("All");
  const [masterPw, setMasterPw] = useState("");
  const [deviceName, setDeviceName] = useState("CachyOS-Desktop");
  const [createMode, setCreateMode] = useState(false);
  const [recoveryBanner, setRecoveryBanner] = useState<string | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  const [secrets, setSecrets] = useState<SecretDto[]>([]);
  const [media, setMedia] = useState<MediaDto[]>([]);
  const [backends, setBackends] = useState<BackendHealth[]>([]);
  const [audit, setAudit] = useState<VaultAuditReport | null>(null);
  const [browserStatus, setBrowserStatus] = useState<BrowserBridgeStatusDto | null>(null);
  const [query, setQuery] = useState("");
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [toast, setToast] = useState<string | null>(null);
  const [selectedMedia, setSelectedMedia] = useState<MediaDto | null>(null);
  const [currentFolderId, setCurrentFolderId] = useState<string | null>(null);
  const [seekOffsetMb, setSeekOffsetMb] = useState(0);
  const [githubUpdate, setGithubUpdate] = useState<GitHubUpdateDto | null>(null);

  // Add / Edit Secret modal state
  const [showAddLogin, setShowAddLogin] = useState(false);
  const [editId, setEditId] = useState<string | null>(null);
  const [newKind, setNewKind] = useState<"Login" | "SshKey" | "Passkey" | "SecureNote">("Login");
  const [newTitle, setNewTitle] = useState("");
  const [newUser, setNewUser] = useState("");
  const [newPass, setNewPass] = useState(() => generateSecurePassword(22, true));
  const [newUri, setNewUri] = useState("");
  const [newTotp, setNewTotp] = useState("");
  const [newNotes, setNewNotes] = useState("");

  // Quick SSH Key modal
  const [showSshModal, setShowSshModal] = useState(false);
  const [sshTitle, setSshTitle] = useState("CachyOS-GitHub");
  const [sshUser, setSshUser] = useState("git");

  // Browser Host Installer & Passkey Studio
  const [chromeExtIds, setChromeExtIds] = useState("");
  const [firefoxExtId, setFirefoxExtId] = useState("meshvault@meshvault.ai");
  const [installedPaths, setInstalledPaths] = useState<string[]>([]);
  const [pkRpId, setPkRpId] = useState("webauthn.io");
  const [pkRpName, setPkRpName] = useState("WebAuthn Demo");
  const [pkUser, setPkUser] = useState("knox@meshvault.ai");

  // P2P & Cloud
  const [localIps, setLocalIps] = useState<string[]>(["192.168.1.50"]);
  const [selectedIp, setSelectedIp] = useState("192.168.1.50");
  const [p2pInfo, setP2pInfo] = useState<P2pPairingInfoDto | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>("");
  const [p2pListening, setP2pListening] = useState(false);
  const [peerUriInput, setPeerUriInput] = useState("");
  const [peerSasCode, setPeerSasCode] = useState<string | null>(null);
  const [rotatePwInput, setRotatePwInput] = useState("");
  const [backupSavedPath, setBackupSavedPath] = useState<string | null>(null);

  // Move / Rename Media Node modal
  const [moveNodeTarget, setMoveNodeTarget] = useState<MediaDto | null>(null);
  const [moveNodeName, setMoveNodeName] = useState("");
  const [moveNodeParentId, setMoveNodeParentId] = useState<string>("");

  const [showCloudModal, setShowCloudModal] = useState(false);
  const [cloudProvider, setCloudProvider] = useState<
    "GoogleDrive" | "Dropbox" | "WebDav" | "S3" | "TeraBoxWebDav" | "LocalFs"
  >("WebDav");
  const [cloudId, setCloudId] = useState("nextcloud_primary");
  const [cloudUrl, setCloudUrl] = useState("https://cloud.example.com/remote.php/dav/files/user");
  const [cloudUser, setCloudUser] = useState("");
  const [cloudSecret, setCloudSecret] = useState("");
  const [cloudBucket, setCloudBucket] = useState("meshvault");
  const [cloudRegion, setCloudRegion] = useState("us-east-1");
  const [cloudPath, setCloudPath] = useState("/MeshVault");

  const mediaInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const csvInputRef = useRef<HTMLInputElement | null>(null);

  const notify = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(null), 4200);
  };

  const refreshAll = async (ipOverride?: string) => {
    const st = await vaultBridge.status();
    setStatus(st);
    if (st.unlocked) {
      const ips = await vaultBridge.detectLocalIps();
      setLocalIps(ips);
      const activeIp = ipOverride ?? (ips.includes(selectedIp) ? selectedIp : ips[0]);
      setSelectedIp(activeIp);

      const [sec, med, bhs, aud, p2p, bstat] = await Promise.all([
        vaultBridge.listSecrets(),
        vaultBridge.listMedia(),
        vaultBridge.backendHealth(),
        vaultBridge.runAudit(),
        vaultBridge.p2pPairingInfo(activeIp),
        vaultBridge.browserBridgeStatus(),
      ]);
      setSecrets(sec);
      setMedia(med);
      setBackends(bhs);
      setAudit(aud);
      setP2pInfo(p2p);
      setP2pListening(Boolean(st.p2p_port));
      setBrowserStatus(bstat);
    }
  };

  useEffect(() => {
    void refreshAll();
  }, []);

  // Render scannable QR code whenever P2P pairing URI changes
  useEffect(() => {
    if (!p2pInfo?.pairing_uri) {
      setQrDataUrl("");
      return;
    }
    let cancelled = false;
    void QRCode.toDataURL(p2pInfo.pairing_uri, {
      width: 184,
      margin: 1,
      color: { dark: "#090d14", light: "#ffffff" },
    }).then((url) => {
      if (!cancelled) setQrDataUrl(url);
    });
    return () => {
      cancelled = true;
    };
  }, [p2pInfo?.pairing_uri]);

  // Refresh live TOTP codes & browser telemetry every 2 seconds while unlocked
  useEffect(() => {
    if (!status?.unlocked) return;
    const id = window.setInterval(async () => {
      const [sec, bstat] = await Promise.all([
        vaultBridge.listSecrets(),
        vaultBridge.browserBridgeStatus(),
      ]);
      setSecrets(sec);
      setBrowserStatus(bstat);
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

  const handleCopyText = async (text: string, label: string) => {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(text);
    }
    notify(`Copied ${label} to clipboard`);
  };

  const handleCopySecret = async (id: string, title: string) => {
    await vaultBridge.copySecretWithAutoClear(id, 25);
    notify(
      isTauriRuntime()
        ? `Copied '${title}' via wl-copy --sensitive (auto-clear in 25s)`
        : `Copied '${title}' (Wayland wl-copy auto-clear runs in native desktop)`
    );
  };

  const openEditModal = async (item: SecretDto) => {
    const pw = item.has_password ? await vaultBridge.revealPassword(item.id) : "";
    setEditId(item.id);
    setNewKind(
      item.kind === "SshKey" || item.kind === "Passkey" || item.kind === "SecureNote"
        ? item.kind
        : "Login"
    );
    setNewTitle(item.title);
    setNewUser(item.username);
    setNewPass(pw);
    setNewUri(item.uris[0] ?? "");
    setNewTotp("");
    setNewNotes(item.notes);
    setShowAddLogin(true);
  };

  const openNewModal = () => {
    setEditId(null);
    setNewKind("Login");
    setNewTitle("");
    setNewUser("");
    setNewPass(generateSecurePassword(22, true));
    setNewUri("");
    setNewTotp("");
    setNewNotes("");
    setShowAddLogin(true);
  };

  const handleSaveLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    await vaultBridge.upsertLogin({
      id: editId,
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
    setEditId(null);
    await refreshAll();
    notify(`Saved CRDT-merged ${newKind} & updated encrypted snapshot queue`);
  };

  const handleDeleteSecret = async (item: SecretDto) => {
    await vaultBridge.deleteSecret(item.id);
    await refreshAll();
    notify(`Tombstoned '${item.title}' via CRDT`);
  };

  const handleGenerateSshKey = async (e: React.FormEvent) => {
    e.preventDefault();
    const pub = await vaultBridge.generateSshKey(sshTitle, sshUser);
    setShowSshModal(false);
    await refreshAll();
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(pub);
    }
    notify(`Generated Ed25519 SSH key '${sshTitle}' & copied public key`);
  };

  const handleCreatePasskey = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await vaultBridge.createPasskey(pkRpId, pkRpName, pkUser);
      await refreshAll();
      notify(`Created ES256 WebAuthn Passkey for ${pkRpId}`);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err));
    }
  };

  const handleTestPasskeyAssert = async (item: SecretDto) => {
    try {
      await vaultBridge.testPasskeyAssertion(item.id);
      await refreshAll();
      notify(`Signed ES256 WebAuthn assertion for ${item.passkey_rp_id} (+signCount)`);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err));
    }
  };

  const handleInstallBrowserHosts = async (e: React.FormEvent) => {
    e.preventDefault();
    const ids = chromeExtIds
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const rep = await vaultBridge.installBrowserHosts(ids, firefoxExtId || null);
    setInstalledPaths(rep.installed_manifests);
    notify(`Installed ${rep.installed_manifests.length} Browser Native Messaging manifests`);
  };

  const createThumbDataUrl = async (file: File): Promise<string | null> => {
    if (!file.type.startsWith("image/")) return null;
    return new Promise((resolve) => {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => {
        try {
          const maxDim = 220;
          const scale = Math.min(maxDim / img.width, maxDim / img.height, 1);
          const canvas = document.createElement("canvas");
          canvas.width = Math.max(1, Math.round(img.width * scale));
          canvas.height = Math.max(1, Math.round(img.height * scale));
          const ctx = canvas.getContext("2d");
          ctx?.drawImage(img, 0, 0, canvas.width, canvas.height);
          URL.revokeObjectURL(url);
          resolve(canvas.toDataURL("image/webp", 0.72));
        } catch {
          URL.revokeObjectURL(url);
          resolve(null);
        }
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        resolve(null);
      };
      img.src = url;
    });
  };

  const fileToBase64 = async (file: File): Promise<string> => {
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
  };

  const handleMediaFilePicked = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;
    try {
      for (const file of Array.from(files)) {
        const b64 = await fileToBase64(file);
        const thumb = await createThumbDataUrl(file);
        await vaultBridge.ingestMediaBytes(
          file.name,
          file.type || "application/octet-stream",
          b64,
          "Desktop Import",
          currentFolderId,
          thumb
        );
      }
      await refreshAll();
      notify(`Encrypted & chunked ${files.length} file(s) via FastCDC`);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Media import failed");
    } finally {
      e.target.value = "";
    }
  };

  const handleFolderPicked = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;
    const folderCache = new Map<string, string | null>();
    let imported = 0;
    try {
      for (const file of Array.from(files)) {
        const rel =
          (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
        const parts = rel.split("/").filter(Boolean);
        const dirSegments = parts.length > 1 ? parts.slice(0, -1) : [];
        const cacheKey = `${currentFolderId ?? "root"}::${dirSegments.join("/")}`;
        let targetFolderId = folderCache.get(cacheKey);
        if (targetFolderId === undefined) {
          targetFolderId =
            dirSegments.length > 0
              ? await vaultBridge.ensureMediaFolder(currentFolderId, dirSegments)
              : currentFolderId;
          folderCache.set(cacheKey, targetFolderId);
        }
        const b64 = await fileToBase64(file);
        const thumb = await createThumbDataUrl(file);
        await vaultBridge.ingestMediaBytes(
          file.name,
          file.type || "application/octet-stream",
          b64,
          dirSegments[dirSegments.length - 1] || "Folder Import",
          targetFolderId ?? null,
          thumb
        );
        imported++;
      }
      await refreshAll();
      notify(`Encrypted folder tree (${imported} files) inside MeshVault`);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Folder encryption failed");
    } finally {
      e.target.value = "";
    }
  };

  const handleCsvPicked = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const rep = await vaultBridge.importPasswordsCsv(text);
      await refreshAll();
      notify(`Imported ${rep.imported_count} login(s) (${rep.skipped_count} skipped)`);
    } catch (err) {
      notify(err instanceof Error ? err.message : "CSV import failed");
    } finally {
      e.target.value = "";
    }
  };

  const handleNewMediaFolder = async () => {
    const name = window.prompt("New encrypted folder name:");
    if (!name?.trim()) return;
    await vaultBridge.ensureMediaFolder(currentFolderId, [name.trim()]);
    await refreshAll();
    notify(`Created encrypted folder '${name.trim()}'`);
  };

  const openMoveMediaModal = (item: MediaDto, ev?: React.MouseEvent) => {
    ev?.stopPropagation();
    setMoveNodeTarget(item);
    setMoveNodeName(item.name);
    setMoveNodeParentId(item.parent_id ?? "");
  };

  const handleSaveMoveMedia = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!moveNodeTarget) return;
    try {
      await vaultBridge.moveMediaNode(
        moveNodeTarget.id,
        moveNodeParentId ? moveNodeParentId : null,
        moveNodeName.trim() || null
      );
      setMoveNodeTarget(null);
      setSelectedMedia(null);
      await refreshAll();
      notify(`Updated '${moveNodeName.trim() || moveNodeTarget.name}'`);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Move/rename failed");
    }
  };

  const validMoveDestinations = useMemo(() => {
    if (!moveNodeTarget) return [];
    const blocked = new Set<string>([moveNodeTarget.id]);
    let changed = true;
    while (changed) {
      changed = false;
      for (const m of media) {
        if (m.parent_id && blocked.has(m.parent_id) && !blocked.has(m.id)) {
          blocked.add(m.id);
          changed = true;
        }
      }
    }
    return media.filter((m) => m.kind === "Folder" && !blocked.has(m.id));
  }, [media, moveNodeTarget]);

  const handleDeleteMediaNode = async (item: MediaDto, ev: React.MouseEvent) => {
    ev.stopPropagation();
    const removed = await vaultBridge.deleteMediaNode(item.id);
    if (selectedMedia?.id === item.id) setSelectedMedia(null);
    await refreshAll();
    notify(`Tombstoned '${item.name}' (${removed} node(s))`);
  };

  const handleCheckGithubUpdate = async () => {
    try {
      const upd = await vaultBridge.checkGithubUpdate();
      setGithubUpdate(upd);
      notify(`Latest GitHub Release (${upd.release_tag}): commit ${upd.latest_commit}`);
    } catch (err) {
      notify(err instanceof Error ? err.message : "Update check failed");
    }
  };

  const handleRegisterBackend = async (e: React.FormEvent) => {
    e.preventDefault();
    let req: RegisterBackendReq;
    if (cloudProvider === "LocalFs") {
      req = { provider: "LocalFs", id: cloudId, root_dir: cloudPath };
    } else if (cloudProvider === "GoogleDrive") {
      req = {
        provider: "GoogleDrive",
        id: cloudId,
        client_id: cloudUser,
        refresh_token: cloudSecret,
        use_app_data_folder: true,
      };
    } else if (cloudProvider === "Dropbox") {
      req = {
        provider: "Dropbox",
        id: cloudId,
        client_id: cloudUser,
        refresh_token: cloudSecret,
        base_path: cloudPath || "/MeshVault",
      };
    } else if (cloudProvider === "S3") {
      req = {
        provider: "S3",
        id: cloudId,
        endpoint: cloudUrl,
        region: cloudRegion,
        bucket: cloudBucket,
        prefix: cloudPath.replace(/^\/+/, ""),
        access_key_id: cloudUser,
        secret_access_key: cloudSecret,
      };
    } else if (cloudProvider === "TeraBoxWebDav") {
      req = {
        provider: "TeraBoxWebDav",
        id: cloudId,
        base_url: cloudUrl,
        username: cloudUser,
        password: cloudSecret,
        root_path: cloudPath || "/MeshVault",
      };
    } else {
      req = {
        provider: "WebDav",
        id: cloudId,
        base_url: cloudUrl,
        username: cloudUser,
        password: cloudSecret,
        root_path: cloudPath || "/MeshVault",
      };
    }
    await vaultBridge.registerBackend(req);
    setShowCloudModal(false);
    await refreshAll();
    notify(`Connected storage backend '${cloudId}' (${cloudProvider})`);
  };

  const handleToggleP2p = async () => {
    if (p2pListening) {
      await vaultBridge.stopP2pListener();
      setP2pListening(false);
      notify("Stopped encrypted P2P LAN listener");
    } else {
      const port = await vaultBridge.startP2pListener(47890);
      setP2pListening(true);
      const info = await vaultBridge.p2pPairingInfo(selectedIp);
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

  const passkeys = useMemo(() => secrets.filter((s) => s.kind === "Passkey"), [secrets]);

  const filteredSecrets = useMemo(() => {
    const q = query.trim().toLowerCase();
    return secrets.filter((s) => {
      if (secretFilter !== "All" && s.kind !== secretFilter) return false;
      if (!q) return true;
      return (
        s.title.toLowerCase().includes(q) ||
        s.username.toLowerCase().includes(q) ||
        (s.passkey_rp_id ?? "").toLowerCase().includes(q) ||
        s.uris.some((u) => u.toLowerCase().includes(q)) ||
        s.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [secrets, query, secretFilter]);

  const folderBreadcrumbs = useMemo(() => {
    const byId = new Map(media.map((m) => [m.id, m]));
    const chain: MediaDto[] = [];
    const seen = new Set<string>();
    let curId = currentFolderId;
    while (curId && !seen.has(curId)) {
      seen.add(curId);
      const node = byId.get(curId);
      if (!node) break;
      chain.unshift(node);
      curId = node.parent_id ?? null;
    }
    return chain;
  }, [media, currentFolderId]);

  const filteredMedia = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (q) {
      return media.filter(
        (m) =>
          m.name.toLowerCase().includes(q) ||
          (m.folder_path ?? "").toLowerCase().includes(q) ||
          m.albums.some((a) => a.toLowerCase().includes(q))
      );
    }
    return media.filter((m) => (m.parent_id ?? null) === currentFolderId);
  }, [media, query, currentFolderId]);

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
              ? "Tauri v2 Hardened Runtime: Browser IPC bridge & Passkey ES256 signer arm on unlock."
              : "Browser Preview Mode: Interactive UI & WebCrypto TOTP/Audit preview. Install .AppImage or compile on CachyOS for native FUSE3, Browser Native Messaging & wl-copy."}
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
            className={`nav-btn ${tab === "browser" ? "active" : ""}`}
            onClick={() => setTab("browser")}
          >
            <span className="nav-btn-left">
              <Globe size={17} /> Browser & Passkeys
            </span>
            <span className={`badge ${browserStatus?.enabled ? "ok" : "warn"}`}>
              {passkeys.length} PK
            </span>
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
            <div style={{ color: "var(--muted)", marginBottom: 4 }}>Crypto & IPC</div>
            <div className="mono" style={{ fontSize: 11 }}>
              Argon2id → HKDF-512
              <br />
              XChaCha20-Poly1305
              <br />
              ES256 Passkeys + MVCH
            </div>
          </div>
          <button
            className="btn"
            style={{ justifyContent: "center" }}
            onClick={handleCheckGithubUpdate}
          >
            <Download size={14} /> Check GitHub Updates
          </button>
          {githubUpdate && (
            <a
              href={githubUpdate.appimage_url || githubUpdate.release_url}
              target="_blank"
              rel="noreferrer"
              style={{ fontSize: 11, color: "var(--cyan)", textAlign: "center" }}
            >
              {githubUpdate.release_tag} ({githubUpdate.latest_commit || "latest"}) ↗
            </a>
          )}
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
              placeholder="Search passwords, passkeys, SSH keys, albums..."
            />
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span className={`badge ${isTauriRuntime() ? "ok" : "warn"}`}>
              {isTauriRuntime() ? "Rust Native IPC" : "Web Preview Mode"}
            </span>
            <button className="btn" onClick={() => setShowSshModal(true)}>
              <Terminal size={14} /> New SSH Key
            </button>
            <button className="btn" onClick={handleSync}>
              <RefreshCw size={14} /> Sync Mesh
            </button>
            <button className="btn primary" onClick={openNewModal}>
              <Plus size={15} /> New Entry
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
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>WebAuthn Passkeys</div>
                  <div className="stat-val" style={{ color: "var(--cyan)" }}>
                    {passkeys.length}
                  </div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>2FA / TOTP Enabled</div>
                  <div className="stat-val">{secrets.filter((s) => s.has_totp).length}</div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Wayland Clipboard</div>
                  <div className="stat-val" style={{ fontSize: 16, marginTop: 10 }}>
                    wl-copy (25s wipe)
                  </div>
                </div>
              </div>

              <div className="chip-row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {(["All", "Login", "Passkey", "SshKey", "SecureNote"] as SecretFilter[]).map(
                    (f) => (
                      <button
                        key={f}
                        type="button"
                        className={`btn ${secretFilter === f ? "primary" : ""}`}
                        onClick={() => setSecretFilter(f)}
                      >
                        {f === "All" ? `All (${secrets.length})` : f}
                      </button>
                    )
                  )}
                </div>
                <div>
                  <input
                    ref={csvInputRef}
                    type="file"
                    accept=".csv,text/csv"
                    style={{ display: "none" }}
                    onChange={handleCsvPicked}
                  />
                  <button
                    type="button"
                    className="btn"
                    onClick={() => csvInputRef.current?.click()}
                  >
                    <Upload size={14} /> Import CSV (Chrome / Firefox / Bitwarden)
                  </button>
                </div>
              </div>

              <div className="card-grid">
                {filteredSecrets.map((s) => (
                  <div key={s.id} className="card secret-row">
                    <div className="row-head">
                      <div>
                        <div
                          style={{
                            fontWeight: 600,
                            fontSize: 15,
                            display: "flex",
                            gap: 6,
                            alignItems: "center",
                          }}
                        >
                          {s.kind === "SshKey" && <Terminal size={14} color="var(--cyan)" />}
                          {s.kind === "Passkey" && <Fingerprint size={14} color="var(--accent)" />}
                          {s.title}
                        </div>
                        <div style={{ fontSize: 13, color: "var(--muted)", marginTop: 2 }}>
                          {s.username}
                        </div>
                      </div>
                      <span className={`badge ${s.kind === "Passkey" ? "ok" : ""}`}>{s.kind}</span>
                    </div>

                    {s.uris.length > 0 && (
                      <div className="mono" style={{ fontSize: 12, color: "var(--muted)" }}>
                        {s.uris[0]}
                      </div>
                    )}

                    {s.kind === "Passkey" && s.passkey_rp_id && (
                      <div
                        className="mono"
                        style={{
                          fontSize: 11,
                          padding: "6px 8px",
                          background: "var(--bg)",
                          borderRadius: 8,
                          border: "1px solid var(--border)",
                        }}
                      >
                        RP: {s.passkey_rp_id} | signCount: {s.passkey_sign_count ?? 0}
                        <br />
                        Cred: {(s.passkey_credential_id ?? "").slice(0, 26)}...
                      </div>
                    )}

                    {s.ssh_public_openssh && (
                      <div
                        className="mono"
                        style={{
                          fontSize: 11,
                          padding: "6px 8px",
                          background: "var(--bg)",
                          borderRadius: 8,
                          border: "1px solid var(--border)",
                          wordBreak: "break-all",
                        }}
                      >
                        {s.ssh_public_openssh.slice(0, 64)}...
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

                    <div style={{ display: "flex", gap: 6, marginTop: "auto" }}>
                      {s.kind === "SshKey" && s.ssh_public_openssh ? (
                        <button
                          className="btn"
                          style={{ flex: 1, justifyContent: "center" }}
                          onClick={() =>
                            handleCopyText(s.ssh_public_openssh!, `SSH pubkey (${s.title})`)
                          }
                        >
                          <Copy size={14} /> Copy Public Key
                        </button>
                      ) : s.kind === "Passkey" ? (
                        <button
                          className="btn"
                          style={{ flex: 1, justifyContent: "center" }}
                          onClick={() => handleTestPasskeyAssert(s)}
                        >
                          <Fingerprint size={14} /> Sign Test Assertion
                        </button>
                      ) : (
                        <button
                          className="btn"
                          style={{ flex: 1, justifyContent: "center" }}
                          onClick={() => handleCopySecret(s.id, s.title)}
                        >
                          <Copy size={14} /> Copy Secret
                        </button>
                      )}
                      {s.has_password && (
                        <button className="btn" onClick={() => handleReveal(s.id)} title="Reveal">
                          {revealed[s.id] ? "Hide" : "Show"}
                        </button>
                      )}
                      <button className="btn" onClick={() => openEditModal(s)} title="Edit">
                        <Edit3 size={14} />
                      </button>
                      <button
                        className="btn danger"
                        onClick={() => handleDeleteSecret(s)}
                        title="Delete (CRDT tombstone)"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {tab === "browser" && (
            <>
              <div className="card" style={{ marginBottom: 16 }}>
                <div className="row-head">
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 15 }}>
                      Browser Native Messaging & WebAuthn Bridge (Chrome / Brave / Firefox)
                    </div>
                    <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
                      Socket:{" "}
                      <span className="mono">{browserStatus?.socket_path ?? "..."}</span>{" "}
                      ({browserStatus?.socket_active ? "Listening (0600, peer-UID verified)" : "Offline"})
                    </div>
                  </div>
                  <button
                    className={`btn ${browserStatus?.enabled ? "primary" : ""}`}
                    onClick={async () => {
                      const next = await vaultBridge.setBrowserBridgeEnabled(
                        !(browserStatus?.enabled ?? true)
                      );
                      setBrowserStatus(next);
                      notify(
                        next.enabled
                          ? "Browser autofill & Passkeys bridge enabled"
                          : "Browser bridge paused"
                      );
                    }}
                  >
                    {browserStatus?.enabled ? "Bridge Active" : "Bridge Paused"}
                  </button>
                </div>

                <form
                  onSubmit={handleInstallBrowserHosts}
                  style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 14 }}
                >
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                    <div className="field">
                      <label>
                        Chromium/Chrome/Brave Extension ID(s) (comma-separated, copy from extension popup)
                      </label>
                      <input
                        className="mono"
                        value={chromeExtIds}
                        onChange={(e) => setChromeExtIds(e.target.value)}
                        placeholder="e.g. abcdefghijklmnopqrstuvwxyzabcdef"
                      />
                    </div>
                    <div className="field">
                      <label>Firefox / LibreWolf Add-on ID</label>
                      <input
                        className="mono"
                        value={firefoxExtId}
                        onChange={(e) => setFirefoxExtId(e.target.value)}
                      />
                    </div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                    <button className="btn primary" type="submit">
                      Install Browser Native Messaging Hosts
                    </button>
                    <span style={{ fontSize: 12, color: "var(--muted)" }}>
                      Load extension unpacked from <code>apps/browser-extension/</code> or GitHub release ZIP.
                    </span>
                  </div>
                </form>

                {installedPaths.length > 0 && (
                  <div
                    className="mono"
                    style={{
                      marginTop: 10,
                      padding: 10,
                      background: "var(--bg)",
                      borderRadius: 8,
                      border: "1px solid var(--border)",
                      fontSize: 11,
                    }}
                  >
                    {installedPaths.map((p) => (
                      <div key={p}>OK: {p}</div>
                    ))}
                  </div>
                )}
              </div>

              <div className="card" style={{ marginBottom: 16 }}>
                <div style={{ fontWeight: 600, marginBottom: 10 }}>
                  WebAuthn ES256 Passkey Studio ({passkeys.length} stored)
                </div>
                <form
                  onSubmit={handleCreatePasskey}
                  style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 14 }}
                >
                  <input
                    style={{ flex: 1, minWidth: 160 }}
                    placeholder="RP ID (e.g. github.com)"
                    value={pkRpId}
                    onChange={(e) => setPkRpId(e.target.value)}
                    required
                  />
                  <input
                    style={{ flex: 1, minWidth: 160 }}
                    placeholder="RP Name"
                    value={pkRpName}
                    onChange={(e) => setPkRpName(e.target.value)}
                  />
                  <input
                    style={{ flex: 1, minWidth: 180 }}
                    placeholder="Username / Email"
                    value={pkUser}
                    onChange={(e) => setPkUser(e.target.value)}
                    required
                  />
                  <button className="btn primary" type="submit">
                    <Fingerprint size={14} /> Generate ES256 Passkey
                  </button>
                </form>

                <div className="card-grid">
                  {passkeys.map((pk) => (
                    <div key={pk.id} className="card" style={{ background: "var(--bg)" }}>
                      <div className="row-head">
                        <div>
                          <div style={{ fontWeight: 600 }}>{pk.title}</div>
                          <div style={{ fontSize: 12, color: "var(--muted)" }}>{pk.username}</div>
                        </div>
                        <span className="badge ok">signCount: {pk.passkey_sign_count ?? 0}</span>
                      </div>
                      <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginTop: 8 }}>
                        rpId: {pk.passkey_rp_id}
                        <br />
                        id: {pk.passkey_credential_id}
                      </div>
                      <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                        <button
                          className="btn"
                          style={{ flex: 1, justifyContent: "center" }}
                          onClick={() => handleTestPasskeyAssert(pk)}
                        >
                          <Fingerprint size={14} /> Sign Test Assertion
                        </button>
                        <button
                          className="btn danger"
                          onClick={() => handleDeleteSecret(pk)}
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="card">
                <div style={{ fontWeight: 600, marginBottom: 8 }}>
                  Live Browser IPC Activity Feed
                </div>
                {(browserStatus?.recent_events ?? []).length === 0 ? (
                  <div style={{ fontSize: 13, color: "var(--muted)" }}>
                    No browser requests captured yet.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    {(browserStatus?.recent_events ?? []).map((ev, idx) => (
                      <div
                        key={`${ev.timestamp_ms}-${idx}`}
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          padding: "8px 10px",
                          background: "var(--bg)",
                          borderRadius: 8,
                          border: "1px solid var(--border)",
                          fontSize: 12,
                        }}
                      >
                        <div>
                          <span className="mono" style={{ fontWeight: 600 }}>
                            {ev.action}
                          </span>{" "}
                          <span style={{ color: "var(--muted)" }}>• {ev.origin}</span>
                          <div style={{ color: "var(--muted)", fontSize: 11 }}>{ev.detail}</div>
                        </div>
                        <span className={`badge ${ev.ok ? "ok" : "danger"}`}>
                          {ev.ok ? "OK" : "Blocked"}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}

          {tab === "gallery" && (
            <>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <button
                    className={`btn ${currentFolderId === null ? "primary" : ""}`}
                    onClick={() => setCurrentFolderId(null)}
                  >
                    <Folder size={14} /> Gallery Root
                  </button>
                  {folderBreadcrumbs.map((crumb) => (
                    <button
                      key={crumb.id}
                      className={`btn ${currentFolderId === crumb.id ? "primary" : ""}`}
                      onClick={() => setCurrentFolderId(crumb.id)}
                    >
                      / {crumb.name}
                    </button>
                  ))}
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input
                    ref={mediaInputRef}
                    type="file"
                    multiple
                    accept="image/*,video/*,.pdf"
                    style={{ display: "none" }}
                    onChange={handleMediaFilePicked}
                  />
                  <input
                    ref={(el) => {
                      folderInputRef.current = el;
                      if (el) el.setAttribute("webkitdirectory", "");
                    }}
                    type="file"
                    multiple
                    style={{ display: "none" }}
                    onChange={handleFolderPicked}
                  />
                  <button className="btn" onClick={handleNewMediaFolder}>
                    <FolderPlus size={14} /> New Folder
                  </button>
                  <button
                    className="btn"
                    onClick={() => folderInputRef.current?.click()}
                  >
                    <FolderUp size={14} /> Encrypt Folder Tree
                  </button>
                  <button
                    className="btn primary"
                    onClick={() => mediaInputRef.current?.click()}
                  >
                    <Upload size={14} /> Encrypt Files
                  </button>
                </div>
              </div>

              <div className="stat-strip">
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Encrypted Files</div>
                  <div className="stat-val">
                    {media.filter((m) => m.kind !== "Folder").length}
                  </div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>Encrypted Folders</div>
                  <div className="stat-val">
                    {media.filter((m) => m.kind === "Folder").length}
                  </div>
                </div>
                <div className="stat-box">
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>FastCDC Chunks</div>
                  <div className="stat-val">
                    {media.reduce((acc, m) => acc + m.chunk_count, 0)}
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
                {filteredMedia.map((m) =>
                  m.kind === "Folder" ? (
                    <div
                      key={m.id}
                      className="folder-card"
                      onClick={() => setCurrentFolderId(m.id)}
                    >
                      <div className="folder-tab" />
                      <div className="folder-cover-wrap">
                        {m.cover_thumb_b64 ? (
                          <img src={m.cover_thumb_b64} alt={m.name} className="media-thumb" />
                        ) : isTauriRuntime() && m.cover_stream_url ? (
                          <img src={m.cover_stream_url} alt={m.name} className="media-thumb" />
                        ) : (
                          <div
                            className="media-thumb"
                            style={{ display: "grid", placeItems: "center" }}
                          >
                            <Folder size={44} color="var(--cyan)" />
                          </div>
                        )}
                        <div className="folder-badge-overlay">
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontWeight: 600 }}>
                            <Folder size={13} color="var(--cyan)" /> FOLDER
                          </span>
                          <span>
                            {m.media_count ?? 0} files
                            {(m.subfolder_count ?? 0) > 0 ? ` • ${m.subfolder_count} dirs` : ""}
                          </span>
                        </div>
                      </div>
                      <div style={{ padding: 12, display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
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
                        <div style={{ display: "flex", gap: 4 }}>
                          <button
                            className="btn"
                            style={{ padding: "4px 7px" }}
                            onClick={(ev) => openMoveMediaModal(m, ev)}
                            title="Rename or move folder"
                          >
                            <Edit3 size={12} />
                          </button>
                          <button
                            className="btn danger"
                            style={{ padding: "4px 7px" }}
                            onClick={(ev) => handleDeleteMediaNode(m, ev)}
                            title="Delete folder & nested media"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </div>
                    </div>
                  ) : (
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
                      ) : isTauriRuntime() && m.mime_type.startsWith("image/") ? (
                        <img src={m.stream_url} alt={m.name} className="media-thumb" />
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
                            alignItems: "center",
                            fontSize: 12,
                            color: "var(--muted)",
                            marginTop: 6,
                          }}
                        >
                          <span>{formatBytes(m.total_bytes)}</span>
                          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                            <span className="badge">{m.tier ?? "Cold"}</span>
                            <button
                              className="btn danger"
                              style={{ padding: "3px 6px" }}
                              onClick={(ev) => handleDeleteMediaNode(m, ev)}
                            >
                              <Trash2 size={11} />
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  )
                )}
              </div>
            </>
          )}

          {tab === "mesh" && (
            <>
              <div className="card" style={{ marginBottom: 18 }}>
                <div className="row-head" style={{ marginBottom: 10 }}>
                  <div>
                    <div style={{ fontWeight: 600 }}>
                      Direct Encrypted P2P LAN Sync (Android ↔ CachyOS)
                    </div>
                    <div style={{ fontSize: 12, color: "var(--muted)" }}>
                      X25519 Forward Secrecy + Ed25519 + Vault PSK (`MVP2P1`) over local Wi-Fi / Hotspot
                    </div>
                  </div>
                  <button
                    className={`btn ${p2pListening ? "primary" : ""}`}
                    onClick={handleToggleP2p}
                  >
                    {p2pListening ? "P2P Listener Active (:47890)" : "Start P2P LAN Listener"}
                  </button>
                </div>

                <div style={{ display: "flex", gap: 16, flexWrap: "wrap", alignItems: "center", marginBottom: 12 }}>
                  {qrDataUrl && (
                    <div className="qr-frame">
                      <img src={qrDataUrl} alt="P2P Pairing QR" width={164} height={164} />
                    </div>
                  )}
                  <div style={{ flex: 1, minWidth: 260, display: "flex", flexDirection: "column", gap: 8 }}>
                    <div className="field">
                      <label>Advertised LAN IPv4 Address (for Android QR scan)</label>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        {localIps.map((ip) => (
                          <button
                            key={ip}
                            type="button"
                            className={`btn ${selectedIp === ip ? "primary" : ""}`}
                            onClick={async () => {
                              setSelectedIp(ip);
                              const info = await vaultBridge.p2pPairingInfo(ip);
                              setP2pInfo(info);
                            }}
                          >
                            {ip}
                          </button>
                        ))}
                      </div>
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
                        }}
                      >
                        {p2pInfo.pairing_uri}
                      </div>
                    )}
                  </div>
                </div>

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
                <div className="row-head">
                  <div>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>
                      Tiered Multi-Cloud Replication Policy
                    </div>
                    <div style={{ fontSize: 13, color: "var(--muted)", lineHeight: 1.55 }}>
                      <b>Hot Tier</b> (Ed25519 signed <code>mvsnap</code> deltas, passwords, passkeys,
                      thumbs) + <b>Cold Tier</b> (4K encrypted <code>MVCH</code> chunks).
                    </div>
                  </div>
                  <button className="btn primary" onClick={() => setShowCloudModal(true)}>
                    <Plus size={14} /> Add Cloud Backend
                  </button>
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

              <div className="card" style={{ marginBottom: 16 }}>
                <div className="row-head">
                  <div>
                    <div style={{ fontWeight: 600 }}>
                      Encrypted Single-File Vault Backup (.db)
                    </div>
                    <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
                      Atomic SQLite <code>VACUUM INTO</code> snapshot encrypted with Argon2id + XChaCha20-Poly1305.
                    </div>
                  </div>
                  <button
                    className="btn"
                    type="button"
                    onClick={async () => {
                      const saved = await vaultBridge.exportEncryptedBackup();
                      setBackupSavedPath(saved);
                      notify(`Encrypted backup saved: ${saved}`);
                    }}
                  >
                    <Download size={14} /> Export Encrypted .db
                  </button>
                </div>
                {backupSavedPath && (
                  <div className="mono" style={{ fontSize: 12, marginTop: 8, color: "var(--accent)" }}>
                    Saved: {backupSavedPath}
                  </div>
                )}
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {audit.findings.map((f, idx) => (
                  <div
                    key={`${f.entry_id}-${f.code}-${idx}`}
                    className="card"
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                    }}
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
            <div style={{ fontWeight: 700, fontSize: 16 }}>
              {editId ? "Edit Encrypted Entry" : "Add Encrypted Vault Entry"}
            </div>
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
              <label>Password (Entropy: {estimateEntropyBits(newPass)} bits)</label>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  className="mono"
                  style={{ flex: 1 }}
                  value={newPass}
                  onChange={(e) => setNewPass(e.target.value)}
                  required={newKind === "Login"}
                />
                <button
                  type="button"
                  className="btn"
                  onClick={() => setNewPass(generateSecurePassword(24, true))}
                >
                  <Wand2 size={14} /> Random
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={async () => setNewPass(await vaultBridge.generatePassphrase(5, "-"))}
                >
                  Words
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
              <label>TOTP Base32 Secret or otpauth:// URI (optional)</label>
              <input
                className="mono"
                value={newTotp}
                onChange={(e) => setNewTotp(e.target.value)}
                placeholder="JBSWY3DPEHPK3PXP or otpauth://totp/..."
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

      {showSshModal && (
        <div className="modal-backdrop" onClick={() => setShowSshModal(false)}>
          <form
            className="modal-card"
            onClick={(e) => e.stopPropagation()}
            onSubmit={handleGenerateSshKey}
          >
            <div style={{ fontWeight: 700, fontSize: 16 }}>
              Generate Ed25519 SSH Keypair (In-Vault)
            </div>
            <div className="field">
              <label>Key Title / Host</label>
              <input value={sshTitle} onChange={(e) => setSshTitle(e.target.value)} required />
            </div>
            <div className="field">
              <label>SSH Username</label>
              <input value={sshUser} onChange={(e) => setSshUser(e.target.value)} required />
            </div>
            <div style={{ fontSize: 12, color: "var(--muted)" }}>
              Served over <code>meshvault ssh serve --socket $XDG_RUNTIME_DIR/meshvault-ssh.sock</code>{" "}
              without storing plaintext keys in <code>~/.ssh</code>.
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setShowSshModal(false)}>
                Cancel
              </button>
              <button className="btn primary">Generate & Copy Public Key</button>
            </div>
          </form>
        </div>
      )}

      {showCloudModal && (
        <div className="modal-backdrop" onClick={() => setShowCloudModal(false)}>
          <form
            className="modal-card"
            onClick={(e) => e.stopPropagation()}
            onSubmit={handleRegisterBackend}
          >
            <div style={{ fontWeight: 700, fontSize: 16 }}>Connect Cloud / Local Backend</div>
            <div className="field">
              <label>Provider</label>
              <select
                value={cloudProvider}
                onChange={(e) =>
                  setCloudProvider(
                    e.target.value as
                      | "GoogleDrive"
                      | "Dropbox"
                      | "WebDav"
                      | "S3"
                      | "TeraBoxWebDav"
                      | "LocalFs"
                  )
                }
              >
                <option value="WebDav">WebDAV (Nextcloud / Koofr / Hetzner)</option>
                <option value="S3">S3 Compatible (Backblaze B2 / Cloudflare R2 / MinIO)</option>
                <option value="GoogleDrive">Google Drive (OAuth2 PKCE Refresh Token)</option>
                <option value="Dropbox">Dropbox (OAuth2 PKCE Refresh Token)</option>
                <option value="TeraBoxWebDav">TeraBox (WebDAV Bridge)</option>
                <option value="LocalFs">Local / NAS Directory</option>
              </select>
            </div>
            <div className="field">
              <label>Backend ID</label>
              <input value={cloudId} onChange={(e) => setCloudId(e.target.value)} required />
            </div>
            {(cloudProvider === "WebDav" ||
              cloudProvider === "S3" ||
              cloudProvider === "TeraBoxWebDav") && (
              <div className="field">
                <label>Endpoint / Base URL</label>
                <input value={cloudUrl} onChange={(e) => setCloudUrl(e.target.value)} required />
              </div>
            )}
            {cloudProvider === "S3" && (
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                <div className="field">
                  <label>Bucket</label>
                  <input
                    value={cloudBucket}
                    onChange={(e) => setCloudBucket(e.target.value)}
                    required
                  />
                </div>
                <div className="field">
                  <label>Region</label>
                  <input
                    value={cloudRegion}
                    onChange={(e) => setCloudRegion(e.target.value)}
                    required
                  />
                </div>
              </div>
            )}
            {cloudProvider !== "LocalFs" && (
              <>
                <div className="field">
                  <label>
                    {cloudProvider === "GoogleDrive" || cloudProvider === "Dropbox"
                      ? "OAuth2 Client ID / App Key"
                      : cloudProvider === "S3"
                        ? "Access Key ID"
                        : "Username"}
                  </label>
                  <input
                    value={cloudUser}
                    onChange={(e) => setCloudUser(e.target.value)}
                    required
                  />
                </div>
                <div className="field">
                  <label>
                    {cloudProvider === "GoogleDrive" || cloudProvider === "Dropbox"
                      ? "OAuth2 Refresh Token"
                      : cloudProvider === "S3"
                        ? "Secret Access Key"
                        : "Password"}
                  </label>
                  <input
                    type="password"
                    value={cloudSecret}
                    onChange={(e) => setCloudSecret(e.target.value)}
                    required
                  />
                </div>
              </>
            )}
            <div className="field">
              <label>{cloudProvider === "LocalFs" ? "Local Directory" : "Remote Prefix / Root Path"}</label>
              <input value={cloudPath} onChange={(e) => setCloudPath(e.target.value)} required />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setShowCloudModal(false)}>
                Cancel
              </button>
              <button className="btn primary">Register & Enable Sync</button>
            </div>
          </form>
        </div>
      )}

      {selectedMedia && (
        <div className="modal-backdrop" onClick={() => setSelectedMedia(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div style={{ fontWeight: 700, fontSize: 16 }}>{selectedMedia.name}</div>
            {isTauriRuntime() && selectedMedia.mime_type.startsWith("video/") ? (
              <video
                src={selectedMedia.stream_url}
                controls
                style={{ width: "100%", maxHeight: 280, borderRadius: 10, background: "#000" }}
              />
            ) : isTauriRuntime() && selectedMedia.mime_type.startsWith("image/") ? (
              <img
                src={selectedMedia.stream_url}
                alt={selectedMedia.name}
                style={{ width: "100%", maxHeight: 280, objectFit: "contain", borderRadius: 10 }}
              />
            ) : (
              selectedMedia.micro_thumb_b64 && (
                <img
                  src={selectedMedia.micro_thumb_b64}
                  alt={selectedMedia.name}
                  style={{ width: "100%", height: 220, objectFit: "cover", borderRadius: 10 }}
                />
              )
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
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <button
                type="button"
                className="btn"
                onClick={() => openMoveMediaModal(selectedMedia)}
              >
                <Edit3 size={14} /> Rename / Move
              </button>
              <button className="btn primary" onClick={() => setSelectedMedia(null)}>
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}

      {moveNodeTarget && (
        <div className="modal-backdrop" onClick={() => setMoveNodeTarget(null)}>
          <form
            className="modal-card"
            onClick={(e) => e.stopPropagation()}
            onSubmit={handleSaveMoveMedia}
          >
            <div style={{ fontWeight: 700, fontSize: 16 }}>
              Rename / Move {moveNodeTarget.kind === "Folder" ? "Folder" : "File"}
            </div>
            <div className="field">
              <label>Name</label>
              <input
                value={moveNodeName}
                onChange={(e) => setMoveNodeName(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label>Destination Folder</label>
              <select
                value={moveNodeParentId}
                onChange={(e) => setMoveNodeParentId(e.target.value)}
              >
                <option value="">/ Gallery Root</option>
                {validMoveDestinations.map((f) => (
                  <option key={f.id} value={f.id}>
                    /{f.folder_path ? `${f.folder_path}/` : ""}{f.name}
                  </option>
                ))}
              </select>
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setMoveNodeTarget(null)}>
                Cancel
              </button>
              <button className="btn primary">Save via CRDT Tree Move</button>
            </div>
          </form>
        </div>
      )}

      {toast && <div className="toast-bar">{toast}</div>}
    </div>
  );
}
