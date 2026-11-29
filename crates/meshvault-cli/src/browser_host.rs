use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use meshvault_vault::{
    VaultSession,
    browser_bridge::{
        BrowserBridgeRequest, BrowserBridgeResponse, default_browser_socket_path,
        handle_browser_request,
    },
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex as AsyncMutex;

const MAX_NATIVE_MSG_BYTES: usize = 8 * 1024 * 1024;

/// Read one Chrome/Firefox WebExtension Native Messaging frame (`u32 LE` + UTF-8 JSON).
pub fn read_native_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid native message frame size: {len}"),
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Write one Chrome/Firefox WebExtension Native Messaging frame (`u32 LE` + UTF-8 JSON).
pub fn write_native_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Forward one JSON request line to the local Desktop/daemon Unix socket (`$XDG_RUNTIME_DIR/meshvault-browser.sock`).
#[cfg(unix)]
async fn forward_to_socket(
    socket_path: &Path,
    req: &BrowserBridgeRequest,
) -> BrowserBridgeResponse {
    use tokio::net::UnixStream;

    let stream = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        UnixStream::connect(socket_path),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return BrowserBridgeResponse::err(
                false,
                format!(
                    "DESKTOP_NOT_RUNNING ({e}): Launch & unlock MeshVault Desktop or run 'meshvault browser serve'"
                ),
            );
        }
        Err(_) => {
            return BrowserBridgeResponse::err(
                false,
                "DESKTOP_TIMEOUT: Timed out connecting to MeshVault browser socket",
            );
        }
    };

    let mut line = match serde_json::to_string(req) {
        Ok(s) => s,
        Err(e) => return BrowserBridgeResponse::err(false, e.to_string()),
    };
    line.push('\n');

    let (read_half, mut write_half) = stream.into_split();
    if let Err(e) = write_half.write_all(line.as_bytes()).await {
        return BrowserBridgeResponse::err(false, format!("socket write failed: {e}"));
    }
    if let Err(e) = write_half.shutdown().await {
        return BrowserBridgeResponse::err(false, format!("socket shutdown failed: {e}"));
    }

    let mut reader = BufReader::new(read_half);
    let mut resp_line = String::new();
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_line(&mut resp_line),
    )
    .await
    {
        Ok(Ok(0)) => {
            BrowserBridgeResponse::err(false, "empty response from MeshVault browser socket")
        }
        Ok(Ok(_)) => serde_json::from_str(&resp_line)
            .unwrap_or_else(|e| BrowserBridgeResponse::err(false, format!("bad socket JSON: {e}"))),
        Ok(Err(e)) => BrowserBridgeResponse::err(false, format!("socket read failed: {e}")),
        Err(_) => BrowserBridgeResponse::err(false, "timed out waiting for MeshVault Desktop"),
    }
}

/// Run stdio Native Messaging Host loop invoked directly by Chromium/Brave/Firefox.
pub async fn run_stdio_native_host(socket_override: Option<&Path>) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = socket_override;
        anyhow::bail!("browser native messaging host requires a Unix domain socket on Linux/macOS");
    }

    #[cfg(unix)]
    {
        let sock = socket_override
            .map(Path::to_path_buf)
            .unwrap_or_else(default_browser_socket_path);
        let mut stdin = io::stdin().lock();
        let mut stdout = io::stdout().lock();

        while let Some(raw) = read_native_frame(&mut stdin)? {
            let resp = match serde_json::from_slice::<BrowserBridgeRequest>(&raw) {
                Ok(req) => forward_to_socket(&sock, &req).await,
                Err(e) => {
                    BrowserBridgeResponse::err(false, format!("invalid browser request: {e}"))
                }
            };
            let encoded = serde_json::to_vec(&resp)?;
            write_native_frame(&mut stdout, &encoded)?;
        }
        Ok(())
    }
}

/// Run a headless Unix socket daemon serving browser autofill & Passkeys directly from CLI.
#[cfg(unix)]
pub async fn serve_headless_browser_socket(
    socket_path: &Path,
    session: VaultSession,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tokio::net::UnixListener;

    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let listener = UnixListener::bind(socket_path).with_context(|| {
        format!(
            "failed to bind MeshVault browser socket at {}",
            socket_path.display()
        )
    })?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    let expected_uid = std::fs::metadata(socket_path)?.uid();
    let sess_arc = Arc::new(AsyncMutex::new(Some(session)));

    println!(
        "MeshVault Headless Browser Bridge listening on {}",
        socket_path.display()
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = std::fs::remove_file(socket_path);
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if let Ok(cred) = stream.peer_cred()
                    && cred.uid() != expected_uid
                {
                    continue;
                }
                let sess_ref = Arc::clone(&sess_arc);
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut line = String::new();
                    if let Ok(n) = reader.read_line(&mut line).await
                        && n > 0
                    {
                        let resp = match serde_json::from_str::<BrowserBridgeRequest>(&line) {
                            Ok(req) => {
                                let mut guard = sess_ref.lock().await;
                                handle_browser_request(&mut guard, req)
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
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub async fn serve_headless_browser_socket(
    _socket_path: &Path,
    _session: VaultSession,
) -> Result<()> {
    anyhow::bail!("headless browser Unix socket server requires Unix/Linux");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn native_messaging_frame_roundtrip() {
        let payload = br#"{"type":"status"}"#;
        let mut buf = Vec::new();
        write_native_frame(&mut buf, payload).unwrap();
        assert_eq!(&buf[..4], &(payload.len() as u32).to_le_bytes());

        let mut cursor = Cursor::new(buf);
        let decoded = read_native_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, payload);
        assert!(read_native_frame(&mut cursor).unwrap().is_none());
    }
}
