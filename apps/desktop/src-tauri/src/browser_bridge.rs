use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

use meshvault_vault::{
    VaultSession,
    browser_bridge::{
        BrowserBridgeRequest, BrowserBridgeResponse, default_browser_socket_path,
        handle_browser_request,
    },
};
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex as AsyncMutex;

const MAX_NATIVE_MSG_BYTES: usize = 8 * 1024 * 1024;
const MAX_EVENT_LOG: usize = 30;

#[derive(Debug, Clone, Serialize)]
pub struct BrowserEventDto {
    pub timestamp_ms: u64,
    pub action: String,
    pub origin: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserBridgeStatusDto {
    pub enabled: bool,
    pub socket_path: String,
    pub socket_active: bool,
    pub recent_events: Vec<BrowserEventDto>,
}

pub struct BrowserBridgeState {
    pub enabled: Arc<AtomicBool>,
    pub socket_path: PathBuf,
    pub socket_active: Arc<AtomicBool>,
    pub events: Arc<StdMutex<VecDeque<BrowserEventDto>>>,
}

impl Default for BrowserBridgeState {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserBridgeState {
    pub fn new() -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(true)),
            socket_path: default_browser_socket_path(),
            socket_active: Arc::new(AtomicBool::new(false)),
            events: Arc::new(StdMutex::new(VecDeque::with_capacity(MAX_EVENT_LOG))),
        }
    }

    pub fn snapshot(&self) -> BrowserBridgeStatusDto {
        let events = self.events.lock().unwrap().iter().cloned().collect();
        BrowserBridgeStatusDto {
            enabled: self.enabled.load(Ordering::Relaxed),
            socket_path: self.socket_path.to_string_lossy().into_owned(),
            socket_active: self.socket_active.load(Ordering::Relaxed),
            recent_events: events,
        }
    }

    fn record(&self, action: &str, origin: &str, ok: bool, detail: &str) {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut q = self.events.lock().unwrap();
        if q.len() >= MAX_EVENT_LOG {
            q.pop_back();
        }
        q.push_front(BrowserEventDto {
            timestamp_ms,
            action: action.to_string(),
            origin: origin.to_string(),
            ok,
            detail: detail.to_string(),
        });
    }
}

fn describe_req(req: &BrowserBridgeRequest) -> (&'static str, String) {
    match req {
        BrowserBridgeRequest::Status => ("status", "extension".into()),
        BrowserBridgeRequest::GetMatches { url } => ("get_matches", url.clone()),
        BrowserBridgeRequest::FillCredentials { url, .. } => ("fill_credentials", url.clone()),
        BrowserBridgeRequest::SaveLogin { url, .. } => ("save_login", url.clone()),
        BrowserBridgeRequest::GeneratePassword { .. } => ("generate_password", "extension".into()),
        BrowserBridgeRequest::PasskeyList { origin, .. } => ("passkey_list", origin.clone()),
        BrowserBridgeRequest::PasskeyCreate { origin, .. } => ("passkey_create", origin.clone()),
        BrowserBridgeRequest::PasskeyGet { origin, .. } => ("passkey_get", origin.clone()),
        BrowserBridgeRequest::Lock => ("lock", "extension".into()),
    }
}

/// Resolve the best executable path to register in Browser Native Messaging manifests.
pub fn resolve_browser_host_executable() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("meshvault"));
    if let Some(dir) = exe.parent() {
        let sibling_cli = dir.join("meshvault");
        if sibling_cli.is_file() {
            return sibling_cli;
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("meshvault");
            if cand.is_file() {
                return cand;
            }
        }
    }
    for system_cand in ["/usr/bin/meshvault", "/usr/local/bin/meshvault"] {
        let p = PathBuf::from(system_cand);
        if p.is_file() {
            return p;
        }
    }
    if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|s| !s.is_empty()) {
        return PathBuf::from(appimage);
    }
    exe
}

/// Spawn the Unix domain socket bridge allowing Browser Native Messaging hosts to talk to unlocked Desktop.
pub fn spawn_desktop_browser_socket(
    session: Arc<AsyncMutex<Option<VaultSession>>>,
    bridge: Arc<BrowserBridgeState>,
) {
    #[cfg(unix)]
    {
        tauri::async_runtime::spawn(async move {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            use tokio::net::UnixListener;

            let sock_path = bridge.socket_path.clone();
            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }
            if let Some(parent) = sock_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }

            let Ok(listener) = UnixListener::bind(&sock_path) else {
                bridge.socket_active.store(false, Ordering::Relaxed);
                return;
            };
            let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
            let expected_uid = std::fs::metadata(&sock_path).map(|m| m.uid()).ok();
            bridge.socket_active.store(true, Ordering::Relaxed);

            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                if let Some(uid) = expected_uid
                    && let Ok(cred) = stream.peer_cred()
                    && cred.uid() != uid
                {
                    continue;
                }
                let sess_ref = Arc::clone(&session);
                let br_ref = Arc::clone(&bridge);
                tauri::async_runtime::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut line = String::new();
                    if let Ok(n) = reader.read_line(&mut line).await
                        && n > 0
                    {
                        let resp = match serde_json::from_str::<BrowserBridgeRequest>(&line) {
                            Ok(req) => {
                                let (act, orig) = describe_req(&req);
                                if !br_ref.enabled.load(Ordering::Relaxed)
                                    && !matches!(req, BrowserBridgeRequest::Status)
                                {
                                    br_ref.record(
                                        act,
                                        &orig,
                                        false,
                                        "Blocked: browser bridge paused in Desktop",
                                    );
                                    BrowserBridgeResponse::err(
                                        sess_ref.lock().await.is_some(),
                                        "Browser integration paused in MeshVault Desktop",
                                    )
                                } else {
                                    let mut guard = sess_ref.lock().await;
                                    let out = handle_browser_request(&mut guard, req);
                                    if act != "status" {
                                        let detail = out.error.as_deref().unwrap_or("allowed");
                                        br_ref.record(act, &orig, out.ok, detail);
                                    }
                                    out
                                }
                            }
                            Err(e) => BrowserBridgeResponse::err(false, format!("bad JSON: {e}")),
                        };
                        if let Ok(mut out) = serde_json::to_string(&resp) {
                            out.push('\n');
                            let _ = write_half.write_all(out.as_bytes()).await;
                        }
                    }
                });
            }
            bridge.socket_active.store(false, Ordering::Relaxed);
        });
    }
    #[cfg(not(unix))]
    {
        let _ = (session, bridge);
    }
}

/// Built-in stdio Native Messaging entrypoint so even standalone `.AppImage` works without separate CLI binary.
pub fn run_browser_stdio_host() -> io::Result<()> {
    #[cfg(not(unix))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native messaging socket bridge requires Linux/macOS",
        ))
    }
    #[cfg(unix)]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let sock = default_browser_socket_path();
            let mut stdin = io::stdin().lock();
            let mut stdout = io::stdout().lock();

            loop {
                let mut len_buf = [0u8; 4];
                match stdin.read_exact(&mut len_buf) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e),
                }
                let len = u32::from_le_bytes(len_buf) as usize;
                if len == 0 || len > MAX_NATIVE_MSG_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid native messaging frame",
                    ));
                }
                let mut body = vec![0u8; len];
                stdin.read_exact(&mut body)?;

                let resp = match serde_json::from_slice::<BrowserBridgeRequest>(&body) {
                    Ok(req) => forward_one_unix(&sock, &req).await,
                    Err(e) => BrowserBridgeResponse::err(false, format!("invalid JSON: {e}")),
                };
                let encoded = serde_json::to_vec(&resp).map_err(io::Error::other)?;
                let out_len = u32::try_from(encoded.len()).map_err(io::Error::other)?;
                stdout.write_all(&out_len.to_le_bytes())?;
                stdout.write_all(&encoded)?;
                stdout.flush()?;
            }
            Ok(())
        })
    }
}

#[cfg(unix)]
async fn forward_one_unix(
    socket_path: &std::path::Path,
    req: &BrowserBridgeRequest,
) -> BrowserBridgeResponse {
    use tokio::net::UnixStream;

    let Ok(Ok(stream)) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        UnixStream::connect(socket_path),
    )
    .await
    else {
        return BrowserBridgeResponse::err(
            false,
            "DESKTOP_NOT_RUNNING: Open and unlock MeshVault Desktop",
        );
    };
    let Ok(mut line) = serde_json::to_string(req) else {
        return BrowserBridgeResponse::err(false, "serialize failed");
    };
    line.push('\n');
    let (r, mut w) = stream.into_split();
    if w.write_all(line.as_bytes()).await.is_err() || w.shutdown().await.is_err() {
        return BrowserBridgeResponse::err(false, "socket write failed");
    }
    let mut reader = BufReader::new(r);
    let mut out = String::new();
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_line(&mut out),
    )
    .await
    {
        Ok(Ok(n)) if n > 0 => serde_json::from_str(&out)
            .unwrap_or_else(|e| BrowserBridgeResponse::err(false, e.to_string())),
        _ => BrowserBridgeResponse::err(false, "empty response from MeshVault Desktop"),
    }
}
