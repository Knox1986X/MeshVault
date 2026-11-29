use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use meshvault_crypto::signing::DeviceSigningKey;
use meshvault_vault::{
    crdt::{LwwField, SecretEntry, SecretItemKind},
    hlc::HlcTimestamp,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;
use zeroize::Zeroizing;

const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENT_FAILURE: u8 = 5;

#[derive(Clone)]
pub struct LoadedSshKey {
    pub comment: String,
    pub pubkey_blob: Vec<u8>,
    pub seed: Zeroizing<[u8; 32]>,
}

pub fn encode_ed25519_pubkey_blob(vk_bytes: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 11 + 4 + 32);
    push_ssh_string(&mut out, b"ssh-ed25519");
    push_ssh_string(&mut out, vk_bytes);
    out
}

pub fn generate_ed25519_ssh_secret(
    title: impl Into<String>,
    username: impl Into<String>,
    ts: HlcTimestamp,
) -> Result<SecretEntry> {
    let title = title.into();
    let key = DeviceSigningKey::generate()?;
    let vk = key.verifying_key_bytes();
    let blob = encode_ed25519_pubkey_blob(&vk);
    let openssh_pub = format!("ssh-ed25519 {} {}", STANDARD.encode(&blob), title);
    let priv_stored = format!("mvssh-ed25519-seed:{}", hex::encode(key.to_seed()));

    let mut entry =
        SecretEntry::new_login(Uuid::new_v4(), title, username, String::new(), vec![], ts);
    entry.kind = SecretItemKind::SshKey;
    entry.ssh_public_openssh = LwwField::new(Some(openssh_pub), ts);
    entry.ssh_private_pem = LwwField::new(Some(priv_stored), ts);
    Ok(entry)
}

pub fn load_ssh_keys(entries: &[&SecretEntry]) -> Vec<LoadedSshKey> {
    let mut out = Vec::new();
    for entry in entries {
        if entry.kind != SecretItemKind::SshKey {
            continue;
        }
        let Some(priv_str) = entry.ssh_private_pem.value.as_ref() else {
            continue;
        };
        let Some(seed_hex) = priv_str.strip_prefix("mvssh-ed25519-seed:") else {
            continue;
        };
        let Ok(seed_bytes) = hex::decode(seed_hex.trim()) else {
            continue;
        };
        let Ok(seed_arr) = <[u8; 32]>::try_from(seed_bytes) else {
            continue;
        };
        let dk = DeviceSigningKey::from_seed(&seed_arr);
        let pubkey_blob = encode_ed25519_pubkey_blob(&dk.verifying_key_bytes());
        out.push(LoadedSshKey {
            comment: entry.title.value.clone(),
            pubkey_blob,
            seed: Zeroizing::new(seed_arr),
        });
    }
    out
}

#[cfg(unix)]
pub async fn serve_ssh_agent(socket_path: &Path, keys: Vec<LoadedSshKey>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind SSH_AUTH_SOCK at {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;

    println!("MeshVault SSH Agent listening on {}", socket_path.display());
    println!("Run: export SSH_AUTH_SOCK={}", socket_path.display());

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = std::fs::remove_file(socket_path);
                break;
            }
            accepted = listener.accept() => {
                let (mut stream, _) = accepted?;
                let keys_ref = keys.clone();
                tokio::spawn(async move {
                    while let Ok(Some(req)) = read_agent_packet(&mut stream).await {
                        let resp = handle_agent_request(&req, &keys_ref);
                        if write_agent_packet(&mut stream, &resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub async fn serve_ssh_agent(_socket_path: &Path, _keys: Vec<LoadedSshKey>) -> Result<()> {
    bail!("SSH_AUTH_SOCK Unix socket agent is supported on Linux/CachyOS only")
}

pub fn handle_agent_request(req: &[u8], keys: &[LoadedSshKey]) -> Vec<u8> {
    if req.is_empty() {
        return vec![SSH_AGENT_FAILURE];
    }
    match req[0] {
        SSH2_AGENTC_REQUEST_IDENTITIES => {
            let mut out = Vec::new();
            out.push(SSH2_AGENT_IDENTITIES_ANSWER);
            out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
            for k in keys {
                push_ssh_string(&mut out, &k.pubkey_blob);
                push_ssh_string(&mut out, k.comment.as_bytes());
            }
            out
        }
        SSH2_AGENTC_SIGN_REQUEST => {
            let mut pos = 1usize;
            let Ok(blob) = take_ssh_string(req, &mut pos) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Ok(data) = take_ssh_string(req, &mut pos) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Some(matched) = keys.iter().find(|k| k.pubkey_blob.as_slice() == blob) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let dk = DeviceSigningKey::from_seed(&matched.seed);
            let sig = dk.sign(data);

            let mut sig_blob = Vec::with_capacity(4 + 11 + 4 + 64);
            push_ssh_string(&mut sig_blob, b"ssh-ed25519");
            push_ssh_string(&mut sig_blob, &sig);

            let mut out = Vec::with_capacity(1 + 4 + sig_blob.len());
            out.push(SSH2_AGENT_SIGN_RESPONSE);
            push_ssh_string(&mut out, &sig_blob);
            out
        }
        _ => vec![SSH_AGENT_FAILURE],
    }
}

async fn read_agent_packet<R: AsyncReadExt + Unpin>(stream: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 1024 * 1024 {
        bail!("invalid ssh-agent packet length");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

async fn write_agent_packet<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    payload: &[u8],
) -> Result<()> {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(payload).await?;
    Ok(())
}

fn push_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_ssh_string<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 4 > buf.len() {
        bail!("truncated ssh string length");
    }
    let len = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as usize;
    *pos += 4;
    if *pos + len > buf.len() {
        bail!("truncated ssh string payload");
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshvault_crypto::signing::verify_strict;
    use meshvault_vault::hlc::HlcTimestamp;

    #[test]
    fn ssh_agent_identities_and_ed25519_signature_protocol() {
        let entry = generate_ed25519_ssh_secret(
            "github-cachyos",
            "knox",
            HlcTimestamp {
                wall_ms: 1000,
                logical: 0,
                node_id: 1,
            },
        )
        .unwrap();
        let keys = load_ssh_keys(&[&entry]);
        assert_eq!(keys.len(), 1);

        let id_resp = handle_agent_request(&[SSH2_AGENTC_REQUEST_IDENTITIES], &keys);
        assert_eq!(id_resp[0], SSH2_AGENT_IDENTITIES_ANSWER);

        let challenge = b"SSH_USERAUTH_CHALLENGE_PAYLOAD";
        let mut sign_req = vec![SSH2_AGENTC_SIGN_REQUEST];
        push_ssh_string(&mut sign_req, &keys[0].pubkey_blob);
        push_ssh_string(&mut sign_req, challenge);
        sign_req.extend_from_slice(&0u32.to_be_bytes());

        let sign_resp = handle_agent_request(&sign_req, &keys);
        assert_eq!(sign_resp[0], SSH2_AGENT_SIGN_RESPONSE);

        let mut pos = 1usize;
        let sig_blob = take_ssh_string(&sign_resp, &mut pos).unwrap();
        let mut spos = 0usize;
        let algo = take_ssh_string(sig_blob, &mut spos).unwrap();
        let sig = take_ssh_string(sig_blob, &mut spos).unwrap();
        assert_eq!(algo, b"ssh-ed25519");

        let dk = DeviceSigningKey::from_seed(&keys[0].seed);
        verify_strict(
            &dk.verifying_key_bytes(),
            challenge,
            sig.try_into().unwrap(),
        )
        .unwrap();
    }
}
