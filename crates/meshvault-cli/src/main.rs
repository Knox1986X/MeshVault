mod browser_host;
mod ssh_agent;

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::{Parser, Subcommand};
use meshvault_crypto::{
    keys::{Argon2Params, generate_secure_password, random_bytes},
    p2p_handshake::compute_sas_digits,
};
use meshvault_sync::{
    LocalFsBackend, MeshRouter, ReplicationPolicy, StorageTier, start_p2p_listener,
    sync_with_p2p_peer,
};
use meshvault_vault::{
    crdt::{LwwField, MediaKind, SecretEntry, UriMatchMode, UriRule, VaultNode},
    store::{EnrolledDevice, VaultSession},
    totp::TotpConfig,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "meshvault",
    version,
    about = "Zero-knowledge Password, Gallery, P2P & Multi-Cloud Mesh Vault"
)]
struct Cli {
    #[arg(long, env = "MESHVAULT_DB", default_value = "./meshvault.db")]
    db: PathBuf,

    #[arg(
        long,
        env = "MESHVAULT_LOCAL_MIRROR",
        default_value = "./meshvault_mirror"
    )]
    mirror: PathBuf,

    #[command(subcommand)]
    cmd: TopCmd,
}

#[derive(Subcommand)]
enum TopCmd {
    /// Initialize a new MeshVault database and print the one-time Recovery Key
    Init {
        #[arg(long)]
        password: String,
        #[arg(long, default_value = "CachyOS")]
        device_name: String,
    },
    /// Password & Secret operations
    Pw {
        #[command(subcommand)]
        sub: PwCmd,
    },
    /// Encrypted Ed25519 SSH Agent (`SSH_AUTH_SOCK`) for CachyOS
    Ssh {
        #[command(subcommand)]
        sub: SshCmd,
    },
    /// Direct encrypted P2P LAN/Hotspot sync with Android & other CachyOS PCs
    P2p {
        #[command(subcommand)]
        sub: P2pCmd,
    },
    /// Run RFC 7636 OAuth2 PKCE flow on CachyOS to link Google Drive or Dropbox
    OauthPkce {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        client_id: String,
    },
    /// Rotate Master Password without re-encrypting chunks or media
    RotatePassword {
        #[arg(long)]
        password: String,
        #[arg(long)]
        new_password: String,
    },
    /// Run 100% offline security hygiene audit
    Audit {
        #[arg(long)]
        password: String,
    },
    /// Generate a cryptographically random password
    Gen {
        #[arg(long, default_value_t = 24)]
        length: usize,
        #[arg(long, default_value_t = true)]
        symbols: bool,
    },
    /// Ingest & encrypt a file or media asset into the CAS mesh
    Import {
        #[arg(long)]
        password: String,
        file: PathBuf,
    },
    /// Check which local media assets satisfy cloud backup quorum
    FreeSpaceCheck {
        #[arg(long)]
        password: String,
    },
    /// Synchronize signed CRDT snapshots with local/cloud mesh
    Sync {
        #[arg(long)]
        password: String,
    },
    /// Mount MeshVault decrypted virtual drive on CachyOS via FUSE3
    Mount {
        #[arg(long)]
        password: String,
        mountpoint: PathBuf,
    },
    /// Browser Native Messaging host, headless daemon, and Chrome/Firefox manifest installer
    Browser {
        #[command(subcommand)]
        sub: BrowserCmd,
    },
}

#[derive(Subcommand)]
enum BrowserCmd {
    /// Run Chrome/Firefox WebExtension Native Messaging stdio host (invoked by browser)
    Host {
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Install Native Messaging host manifests for Chrome, Chromium, Brave, Vivaldi, Edge & Firefox
    Install {
        /// One or more Chrome/Chromium extension IDs from chrome://extensions
        #[arg(long = "chrome-id")]
        chrome_ids: Vec<String>,
        /// Firefox add-on ID (defaults to meshvault@meshvault.ai)
        #[arg(long)]
        firefox_id: Option<String>,
    },
    /// Serve browser autofill & Passkeys headlessly without Desktop GUI running
    Serve {
        #[arg(long)]
        password: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PwCmd {
    Add {
        #[arg(long)]
        password: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        secret: String,
        #[arg(long)]
        uri: Option<String>,
        #[arg(long)]
        totp: Option<String>,
    },
    List {
        #[arg(long)]
        password: String,
    },
    Totp {
        #[arg(long)]
        password: String,
        entry_id: String,
    },
    /// Copy secret to Wayland clipboard via wl-copy and auto-clear after N seconds
    Clip {
        #[arg(long)]
        password: String,
        entry_id: String,
        #[arg(long, default_value_t = 25)]
        clear_after_secs: u64,
    },
}

#[derive(Subcommand)]
enum SshCmd {
    /// Generate a fresh Ed25519 SSH keypair inside the encrypted vault
    Generate {
        #[arg(long)]
        password: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "git")]
        username: String,
    },
    /// List stored OpenSSH public keys
    List {
        #[arg(long)]
        password: String,
    },
    /// Run a native SSH_AUTH_SOCK Unix domain socket agent serving vault Ed25519 keys
    Serve {
        #[arg(long)]
        password: String,
        #[arg(long, default_value = "/tmp/meshvault-ssh.sock")]
        socket: PathBuf,
    },
}

#[derive(Subcommand)]
enum P2pCmd {
    /// Listen for encrypted P2P LAN/Hotspot sync connections and print `mvpair://v1` URI
    Listen {
        #[arg(long)]
        password: String,
        #[arg(long, default_value_t = 47890)]
        port: u16,
        #[arg(long, default_value = "127.0.0.1")]
        advertise_ip: String,
    },
    /// Pair with an Android or CachyOS peer via `mvpair://v1?...` URI with 6-digit SAS check
    Pair {
        #[arg(long)]
        password: String,
        #[arg(long)]
        uri: String,
        #[arg(long, default_value_t = false)]
        yes: bool,
        #[arg(long, default_value_t = true)]
        sync_immediately: bool,
    },
    /// Run direct encrypted P2P sync with an already-paired peer
    Sync {
        #[arg(long)]
        password: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 47890)]
        port: u16,
        #[arg(long)]
        verifying_key: String,
    },
}

fn build_default_router(mirror: &PathBuf) -> Result<MeshRouter> {
    let mut router = MeshRouter::new(ReplicationPolicy::MirrorAll);
    let local = LocalFsBackend::new("local_mirror", mirror)?;
    router.add_backend(Arc::new(local));
    Ok(router)
}

fn copy_wayland_with_autoclear(secret: &str, secs: u64) -> Result<()> {
    let mut child = Command::new("wl-copy")
        .arg("--sensitive")
        .stdin(Stdio::piped())
        .spawn()
        .context("failed to invoke wl-copy (install wl-clipboard on CachyOS)")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(secret.as_bytes())?;
    }
    child.wait()?;
    println!("Copied secret to Wayland clipboard; clearing in {secs}s...");
    std::thread::sleep(std::time::Duration::from_secs(secs));
    let _ = Command::new("wl-copy").arg("--clear").status();
    println!("Wayland clipboard cleared.");
    Ok(())
}

struct ParsedPairUri {
    vault_id: String,
    device_id: Uuid,
    device_name: String,
    verifying_key_hex: String,
    host: String,
    port: u16,
}

fn parse_mvpair_uri(raw: &str) -> Result<ParsedPairUri> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("mvpair://v1?")
        .context("pairing URI must start with mvpair://v1?")?;
    let mut params = HashMap::new();
    for pair in rest.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(
                urlencoding::decode(k)?.into_owned(),
                urlencoding::decode(v)?.into_owned(),
            );
        }
    }
    let vault_id = params.get("vault").cloned().context("missing vault")?;
    let dev_str = params.get("dev").context("missing dev")?;
    let device_id = Uuid::parse_str(dev_str)?;
    let device_name = params
        .get("name")
        .cloned()
        .unwrap_or_else(|| "MeshVault Peer".into());
    let vk = params
        .get("vk")
        .map(|s| s.to_ascii_lowercase())
        .context("missing vk")?;
    if vk.len() != 64 || hex::decode(&vk).is_err() {
        bail!("invalid verifying key hex");
    }
    let ep = params.get("ep").context("missing ep")?;
    let (host, port_str) = ep.rsplit_once(':').context("endpoint must be host:port")?;
    let port: u16 = port_str.parse()?;
    Ok(ParsedPairUri {
        vault_id,
        device_id,
        device_name,
        verifying_key_hex: vk,
        host: host.to_string(),
        port,
    })
}

async fn run_oauth_pkce_cli(provider: &str, client_id: &str) -> Result<()> {
    let verifier_bytes = random_bytes::<48>()?;
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge_digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(challenge_digest);
    let state = hex::encode(random_bytes::<16>()?);

    let (auth_ep, token_ep, scope) = match provider.to_ascii_lowercase().as_str() {
        "google" | "google-drive" | "gdrive" => (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            "https://www.googleapis.com/auth/drive.appdata",
        ),
        "dropbox" => (
            "https://www.dropbox.com/oauth2/authorize",
            "https://api.dropboxapi.com/oauth2/token",
            "files.content.write files.content.read files.metadata.read",
        ),
        other => bail!("unsupported provider '{other}' (use google-drive or dropbox)"),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let mut auth_url = format!(
        "{auth_ep}?response_type=code&client_id={}&redirect_uri={}&scope={}&code_challenge={}&code_challenge_method=S256&state={}",
        urlencoding::encode(client_id),
        urlencoding::encode(&redirect_uri),
        urlencoding::encode(scope),
        urlencoding::encode(&code_challenge),
        urlencoding::encode(&state),
    );
    if provider.contains("google") {
        auth_url.push_str("&access_type=offline&prompt=consent");
    } else {
        auth_url.push_str("&token_access_type=offline");
    }

    println!("Open this URL to authorize MeshVault:\n  {auth_url}");
    let _ = Command::new("xdg-open").arg(&auth_url).spawn();

    let (mut stream, _) = listener.accept().await?;
    let mut buf = vec![0u8; 8192];
    let n = stream.read(&mut buf).await?;
    let req_line = String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let path_q = req_line.split_whitespace().nth(1).unwrap_or("");
    let query = path_q.split_once('?').map(|x| x.1).unwrap_or("");

    let mut code = None;
    let mut got_state = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let val = urlencoding::decode(v)?.into_owned();
            if k == "code" {
                code = Some(val);
            } else if k == "state" {
                got_state = Some(val);
            }
        }
    }

    let ok_html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h3>MeshVault authorized. You may close this tab.</h3>";
    stream.write_all(ok_html.as_bytes()).await?;

    if got_state.as_deref() != Some(state.as_str()) {
        bail!("OAuth2 state mismatch — CSRF check failed");
    }
    let auth_code = code.context("missing authorization code in OAuth2 callback")?;

    let client = reqwest::Client::new();
    let resp: serde_json::Value = client
        .post(token_ep)
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", auth_code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", code_verifier.as_str()),
        ])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    if let Some(rt) = resp.get("refresh_token").and_then(|v| v.as_str()) {
        println!("OAuth2 PKCE Success! Refresh token:\n  {rt}");
    } else {
        println!("Token response: {resp}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.cmd {
        TopCmd::Init {
            password,
            device_name,
        } => {
            let pw = Zeroizing::new(password.into_bytes());
            let (vault, recovery) =
                VaultSession::create(&cli.db, &pw, device_name, Argon2Params::desktop_default())?;
            println!("Initialized MeshVault {}", vault.header.vault_id);
            println!("Database: {}", cli.db.display());
            println!("SAVE THIS 256-BIT RECOVERY CODE OFFLINE:");
            println!("  {recovery}");
        }
        TopCmd::Gen { length, symbols } => {
            println!("{}", generate_secure_password(length.max(12), symbols)?);
        }
        TopCmd::RotatePassword {
            password,
            new_password,
        } => {
            let pw = Zeroizing::new(password.into_bytes());
            let new_pw = Zeroizing::new(new_password.into_bytes());
            let mut vault = VaultSession::open_with_password(&cli.db, &pw)?;
            vault.rotate_master_password(&new_pw)?;
            println!("Master Password rotated cleanly (zero media re-encryption needed).");
        }
        TopCmd::OauthPkce {
            provider,
            client_id,
        } => {
            run_oauth_pkce_cli(&provider, &client_id).await?;
        }
        TopCmd::Audit { password } => {
            let pw = Zeroizing::new(password.into_bytes());
            let vault = VaultSession::open_with_password(&cli.db, &pw)?;
            let report = vault.run_audit();
            println!(
                "Vault Security Score: {}/100 ({} logins, avg entropy {:.1} bits)",
                report.score, report.total_logins, report.average_entropy_bits
            );
            println!(
                "Weak: {} | Reused groups: {} | Missing TOTP: {} | Insecure HTTP: {}",
                report.weak_count,
                report.reused_groups,
                report.missing_totp_count,
                report.insecure_uri_count
            );
            for f in report.findings {
                println!(
                    "  - [{:?}] {} ({}): {}",
                    f.severity, f.title, f.code, f.message
                );
            }
        }
        TopCmd::Import { password, file } => {
            let pw = Zeroizing::new(password.into_bytes());
            let mut vault = VaultSession::open_with_password(&cli.db, &pw)?;
            let router = build_default_router(&cli.mirror)?;
            let bytes = std::fs::read(&file)?;
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file.bin".into());
            let mime = if name.to_ascii_lowercase().ends_with(".mp4") {
                "video/mp4"
            } else if name.to_ascii_lowercase().ends_with(".jpg")
                || name.to_ascii_lowercase().ends_with(".jpeg")
            {
                "image/jpeg"
            } else {
                "application/octet-stream"
            };
            let asset_id = Uuid::new_v4();
            let tier = if bytes.len() > 512 * 1024 {
                StorageTier::Cold
            } else {
                StorageTier::Hot
            };
            let meta = router
                .ingest_media(&vault, asset_id, mime, &bytes, None, tier)
                .await?;
            let ts = vault.next_timestamp();
            let chunk_count = meta.chunks.len();
            vault.upsert_node(VaultNode {
                id: asset_id,
                kind: if mime.starts_with("video/") {
                    MediaKind::Video
                } else if mime.starts_with("image/") {
                    MediaKind::Photo
                } else {
                    MediaKind::Document
                },
                name: LwwField::new(name.clone(), ts),
                parent_id: None,
                parent_ts: ts,
                albums: LwwField::new(vec!["Imported".into()], ts),
                media: LwwField::new(Some(meta), ts),
                deleted: LwwField::new(false, ts),
            })?;
            println!(
                "Encrypted & chunked '{name}' ({} bytes across {chunk_count} FastCDC chunks) -> {asset_id}",
                bytes.len()
            );
        }
        TopCmd::FreeSpaceCheck { password } => {
            let pw = Zeroizing::new(password.into_bytes());
            let vault = VaultSession::open_with_password(&cli.db, &pw)?;
            let router = build_default_router(&cli.mirror)?;
            for node in vault.state.active_nodes() {
                if let Some(media) = &node.media.value {
                    let tier = if media.total_plain_bytes > 512 * 1024 {
                        StorageTier::Cold
                    } else {
                        StorageTier::Hot
                    };
                    let ok = router.verify_media_quorum(media, tier).await;
                    println!(
                        "{} ({} B) -> remote quorum backed up: {}",
                        node.name.value, media.total_plain_bytes, ok
                    );
                }
            }
        }
        TopCmd::Sync { password } => {
            let pw = Zeroizing::new(password.into_bytes());
            let mut vault = VaultSession::open_with_password(&cli.db, &pw)?;
            let router = build_default_router(&cli.mirror)?;
            let report = router.sync_vault(&mut vault).await?;
            println!(
                "Sync complete: uploaded={}, applied_remote={}, merged_ops={}, errors={}",
                report.uploaded_snapshots,
                report.applied_remote_snapshots,
                report.merged_ops,
                report.backend_errors.len()
            );
        }
        TopCmd::Mount {
            password,
            mountpoint,
        } => {
            let pw = Zeroizing::new(password.into_bytes());
            let vault = VaultSession::open_with_password(&cli.db, &pw)?;
            let router = Arc::new(build_default_router(&cli.mirror)?);
            std::fs::create_dir_all(&mountpoint)?;
            println!(
                "Mounting MeshVault FUSE drive at {} (Ctrl+C to unmount)...",
                mountpoint.display()
            );
            meshvault_fuse::mount_readonly(
                &mountpoint,
                Arc::new(Mutex::new(vault)),
                router,
                1000,
                1000,
            )?;
        }
        TopCmd::Browser { sub } => match sub {
            BrowserCmd::Host { socket } => {
                browser_host::run_stdio_native_host(socket.as_deref()).await?;
            }
            BrowserCmd::Install {
                chrome_ids,
                firefox_id,
            } => {
                let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("meshvault"));
                let rep = meshvault_vault::browser_bridge::install_native_messaging_hosts(
                    &exe,
                    &chrome_ids,
                    firefox_id.as_deref(),
                    None,
                )?;
                println!("Installed Native Messaging wrapper: {}", rep.wrapper_script);
                for path in rep.installed_manifests {
                    println!("  -> {path}");
                }
            }
            BrowserCmd::Serve { password, socket } => {
                let pw = Zeroizing::new(password.into_bytes());
                let vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let sock = socket
                    .unwrap_or_else(meshvault_vault::browser_bridge::default_browser_socket_path);
                browser_host::serve_headless_browser_socket(&sock, vault).await?;
            }
        },
        TopCmd::Ssh { sub } => match sub {
            SshCmd::Generate {
                password,
                title,
                username,
            } => {
                let pw = Zeroizing::new(password.into_bytes());
                let mut vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let ts = vault.next_timestamp();
                let entry = ssh_agent::generate_ed25519_ssh_secret(title, username, ts)?;
                let pub_key = entry.ssh_public_openssh.value.clone().unwrap_or_default();
                let id = entry.id;
                vault.upsert_secret(entry)?;
                println!("Generated encrypted Ed25519 SSH key {id}:\n  {pub_key}");
            }
            SshCmd::List { password } => {
                let pw = Zeroizing::new(password.into_bytes());
                let vault = VaultSession::open_with_password(&cli.db, &pw)?;
                for s in vault.state.active_secrets() {
                    if let Some(pk) = &s.ssh_public_openssh.value {
                        println!("{} | {} | {}", s.id, s.title.value, pk);
                    }
                }
            }
            SshCmd::Serve { password, socket } => {
                let pw = Zeroizing::new(password.into_bytes());
                let vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let active = vault.state.active_secrets();
                let loaded = ssh_agent::load_ssh_keys(&active);
                println!("Loaded {} encrypted Ed25519 SSH key(s)", loaded.len());
                ssh_agent::serve_ssh_agent(&socket, loaded).await?;
            }
        },
        TopCmd::P2p { sub } => match sub {
            P2pCmd::Listen {
                password,
                port,
                advertise_ip,
            } => {
                let pw = Zeroizing::new(password.into_bytes());
                let vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let router = Arc::new(tokio::sync::RwLock::new(build_default_router(&cli.mirror)?));
                let vk_hex = hex::encode(vault.signing_key().verifying_key_bytes());
                let vault_id = vault.header.vault_id.to_string();
                let dev_id = vault.local_device.device_id.to_string();
                let dev_name = vault.local_device.device_name.clone();
                let sess = Arc::new(tokio::sync::Mutex::new(Some(vault)));

                let mut listener =
                    start_p2p_listener(&format!("0.0.0.0:{port}"), sess, router).await?;
                let pair_uri = format!(
                    "mvpair://v1?vault={}&dev={}&name={}&vk={}&ep={}:{}",
                    urlencoding::encode(&vault_id),
                    urlencoding::encode(&dev_id),
                    urlencoding::encode(&dev_name),
                    vk_hex,
                    advertise_ip,
                    listener.port
                );
                println!(
                    "MeshVault Encrypted P2P LAN Listener on 0.0.0.0:{}",
                    listener.port
                );
                println!("Pairing URI for Android:\n  {pair_uri}");
                println!("Press Ctrl+C to stop listener.");
                tokio::signal::ctrl_c().await?;
                listener.stop();
            }
            P2pCmd::Pair {
                password,
                uri,
                yes,
                sync_immediately,
            } => {
                let pw = Zeroizing::new(password.into_bytes());
                let mut vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let parsed = parse_mvpair_uri(&uri)?;
                let local_vk_hex = hex::encode(vault.signing_key().verifying_key_bytes());
                let sas = compute_sas_digits(
                    &vault.header.vault_id.to_string(),
                    &local_vk_hex,
                    &parsed.verifying_key_hex,
                );
                println!("Peer: {} ({})", parsed.device_name, parsed.device_id);
                println!("SAS 6-Digit Verification Code: {sas}");
                if !yes {
                    print!("Does Android show exact code '{sas}'? [y/N]: ");
                    io::stdout().flush()?;
                    let mut ans = String::new();
                    io::stdin().read_line(&mut ans)?;
                    if !ans.trim().eq_ignore_ascii_case("y") {
                        bail!("SAS verification aborted by user");
                    }
                }
                if !parsed
                    .vault_id
                    .eq_ignore_ascii_case(&vault.header.vault_id.to_string())
                {
                    println!(
                        "Warning: remote URI reported vault {}, local is {}",
                        parsed.vault_id, vault.header.vault_id
                    );
                }
                vault.enroll_device(EnrolledDevice {
                    device_id: parsed.device_id,
                    name: parsed.device_name.clone(),
                    verifying_key_hex: parsed.verifying_key_hex.clone(),
                    added_at_ms: SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64,
                })?;
                println!("Enrolled peer '{}' cleanly.", parsed.device_name);

                if sync_immediately {
                    let router =
                        Arc::new(tokio::sync::RwLock::new(build_default_router(&cli.mirror)?));
                    let sess = Arc::new(tokio::sync::Mutex::new(Some(vault)));
                    let rep = sync_with_p2p_peer(
                        &parsed.host,
                        parsed.port,
                        &parsed.verifying_key_hex,
                        sess,
                        router,
                    )
                    .await?;
                    println!(
                        "P2P Sync done: sent_snaps={}, applied_snaps={}, chunks={}",
                        rep.sent_snapshots, rep.applied_remote_snapshots, rep.transferred_chunks
                    );
                }
            }
            P2pCmd::Sync {
                password,
                host,
                port,
                verifying_key,
            } => {
                let pw = Zeroizing::new(password.into_bytes());
                let vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let router = Arc::new(tokio::sync::RwLock::new(build_default_router(&cli.mirror)?));
                let sess = Arc::new(tokio::sync::Mutex::new(Some(vault)));
                let rep = sync_with_p2p_peer(&host, port, &verifying_key, sess, router).await?;
                println!(
                    "P2P Sync done: sent_snaps={}, applied_snaps={}, chunks={}",
                    rep.sent_snapshots, rep.applied_remote_snapshots, rep.transferred_chunks
                );
            }
        },
        TopCmd::Pw { sub } => match sub {
            PwCmd::Add {
                password,
                title,
                username,
                secret,
                uri,
                totp,
            } => {
                let pw = Zeroizing::new(password.into_bytes());
                let mut vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let ts = vault.next_timestamp();
                let uris = uri
                    .map(|u| {
                        vec![UriRule {
                            uri: u,
                            match_mode: UriMatchMode::BaseDomain,
                        }]
                    })
                    .unwrap_or_default();
                let id = Uuid::new_v4();
                let mut entry = SecretEntry::new_login(id, title, username, secret, uris, ts);
                if let Some(sec) = totp {
                    entry.totp = LwwField::new(
                        Some(TotpConfig {
                            secret_base32: sec,
                            ..Default::default()
                        }),
                        ts,
                    );
                }
                vault.upsert_secret(entry)?;
                println!("Saved login entry {id}");
            }
            PwCmd::List { password } => {
                let pw = Zeroizing::new(password.into_bytes());
                let vault = VaultSession::open_with_password(&cli.db, &pw)?;
                for s in vault.state.active_secrets() {
                    println!(
                        "{} | {:?} | {} | user={} | totp={}",
                        s.id,
                        s.kind,
                        s.title.value,
                        s.username.value,
                        s.totp.value.is_some()
                    );
                }
            }
            PwCmd::Totp { password, entry_id } => {
                let pw = Zeroizing::new(password.into_bytes());
                let vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let uuid = Uuid::parse_str(&entry_id)?;
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let code = vault.compute_totp(uuid, now)?;
                println!("{} (valid for {}s)", code.code, code.remaining_seconds);
            }
            PwCmd::Clip {
                password,
                entry_id,
                clear_after_secs,
            } => {
                let pw = Zeroizing::new(password.into_bytes());
                let vault = VaultSession::open_with_password(&cli.db, &pw)?;
                let uuid = Uuid::parse_str(&entry_id)?;
                let entry = vault.state.secrets.get(&uuid).context("entry not found")?;
                copy_wayland_with_autoclear(&entry.password.value, clear_after_secs)?;
            }
        },
    }

    Ok(())
}
