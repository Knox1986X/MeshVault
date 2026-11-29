use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use meshvault_crypto::keys::generate_secure_password;
use meshvault_crypto::passkey::origin_matches_rp_id;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    crdt::{LwwField, SecretEntry, UriMatchMode, UriRule},
    passkey::{MatchedLoginSummary, extract_url_host, uri_rule_matches_page},
    store::VaultSession,
};

pub const NATIVE_HOST_NAME: &str = "ai.meshvault.host";
pub const DEFAULT_FIREFOX_EXT_ID: &str = "meshvault@meshvault.ai";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrowserBridgeRequest {
    Status,
    GetMatches {
        url: String,
    },
    FillCredentials {
        entry_id: String,
        url: String,
    },
    SaveLogin {
        url: String,
        title: Option<String>,
        username: String,
        password: String,
        totp_secret: Option<String>,
    },
    GeneratePassword {
        length: Option<usize>,
        symbols: Option<bool>,
    },
    PasskeyList {
        origin: String,
        rp_id: Option<String>,
        #[serde(default)]
        allow_credential_ids: Vec<String>,
    },
    PasskeyCreate {
        origin: String,
        request_json: String,
    },
    PasskeyGet {
        origin: String,
        request_json: String,
        secret_id: Option<String>,
    },
    Lock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserPasskeySummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub rp_id: String,
    pub credential_id: String,
    pub sign_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserFilledCredential {
    pub entry_id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
    pub totp_remaining: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserBridgeResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub unlocked: bool,
    pub vault_id: Option<String>,
    pub device_name: Option<String>,
    pub secret_count: Option<usize>,
    pub passkey_count: Option<usize>,
    pub matches: Vec<MatchedLoginSummary>,
    pub passkeys: Vec<BrowserPasskeySummary>,
    pub filled: Option<BrowserFilledCredential>,
    pub generated_password: Option<String>,
    pub saved_entry_id: Option<String>,
    pub webauthn_json: Option<String>,
}

impl BrowserBridgeResponse {
    fn base(ok: bool, unlocked: bool) -> Self {
        Self {
            ok,
            error: None,
            unlocked,
            vault_id: None,
            device_name: None,
            secret_count: None,
            passkey_count: None,
            matches: Vec::new(),
            passkeys: Vec::new(),
            filled: None,
            generated_password: None,
            saved_entry_id: None,
            webauthn_json: None,
        }
    }

    pub fn err(unlocked: bool, msg: impl Into<String>) -> Self {
        let mut r = Self::base(false, unlocked);
        r.error = Some(msg.into());
        r
    }
}

/// Resolve the per-user Unix domain socket path for Desktop <-> Browser Native Messaging IPC.
pub fn default_browser_socket_path() -> PathBuf {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(runtime_dir).join("meshvault-browser.sock");
    }
    let user = std::env::var("USER")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "user".into());
    std::env::temp_dir().join(format!("meshvault-{user}-browser.sock"))
}

/// Process a single Browser Native Messaging request against an optional unlocked `VaultSession`.
pub fn handle_browser_request(
    session: &mut Option<VaultSession>,
    req: BrowserBridgeRequest,
) -> BrowserBridgeResponse {
    match req {
        BrowserBridgeRequest::Status => match session.as_ref() {
            Some(sess) => {
                let active = sess.state.active_secrets();
                let passkeys = active
                    .iter()
                    .filter(|s| s.kind == crate::crdt::SecretItemKind::Passkey)
                    .count();
                let mut r = BrowserBridgeResponse::base(true, true);
                r.vault_id = Some(sess.header.vault_id.to_string());
                r.device_name = Some(sess.local_device.device_name.clone());
                r.secret_count = Some(active.len());
                r.passkey_count = Some(passkeys);
                r
            }
            None => BrowserBridgeResponse::base(true, false),
        },
        BrowserBridgeRequest::Lock => {
            *session = None;
            BrowserBridgeResponse::base(true, false)
        }
        BrowserBridgeRequest::GeneratePassword { length, symbols } => {
            let len = length.unwrap_or(24).clamp(8, 128);
            match generate_secure_password(len, symbols.unwrap_or(true)) {
                Ok(pw) => {
                    let mut r = BrowserBridgeResponse::base(true, session.is_some());
                    r.generated_password = Some(pw);
                    r
                }
                Err(e) => BrowserBridgeResponse::err(session.is_some(), e.to_string()),
            }
        }
        BrowserBridgeRequest::GetMatches { url } => {
            let Some(sess) = session.as_ref() else {
                return BrowserBridgeResponse::err(false, "VAULT_LOCKED");
            };
            let matches = sess.match_entries_for_url(&url);
            let passkeys = sess
                .list_matching_passkeys(&url, None, &[])
                .into_iter()
                .filter_map(|s| {
                    Some(BrowserPasskeySummary {
                        id: s.id.to_string(),
                        title: s.title.value.clone(),
                        username: s.username.value.clone(),
                        rp_id: s.passkey_rp_id.value.clone()?,
                        credential_id: s.passkey_credential_id.value.clone()?,
                        sign_count: s.passkey_sign_count.value,
                    })
                })
                .collect();
            let mut r = BrowserBridgeResponse::base(true, true);
            r.matches = matches;
            r.passkeys = passkeys;
            r
        }
        BrowserBridgeRequest::FillCredentials { entry_id, url } => {
            let Some(sess) = session.as_ref() else {
                return BrowserBridgeResponse::err(false, "VAULT_LOCKED");
            };
            let Ok(uuid) = Uuid::parse_str(&entry_id) else {
                return BrowserBridgeResponse::err(true, "invalid entry_id UUID");
            };
            let Some(entry) = sess.state.secrets.get(&uuid).filter(|s| !s.deleted.value) else {
                return BrowserBridgeResponse::err(true, "entry not found");
            };
            let domain_ok = entry
                .uris
                .value
                .iter()
                .any(|u| uri_rule_matches_page(u, &url));
            if !domain_ok {
                return BrowserBridgeResponse::err(
                    true,
                    "origin mismatch: blocked cross-domain credential autofill",
                );
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let totp = entry
                .totp
                .value
                .as_ref()
                .and_then(|_| sess.compute_totp(entry.id, now).ok());
            let mut r = BrowserBridgeResponse::base(true, true);
            r.filled = Some(BrowserFilledCredential {
                entry_id,
                title: entry.title.value.clone(),
                username: entry.username.value.clone(),
                password: entry.password.value.clone(),
                totp_code: totp.as_ref().map(|t| t.code.clone()),
                totp_remaining: totp.map(|t| t.remaining_seconds),
            });
            r
        }
        BrowserBridgeRequest::SaveLogin {
            url,
            title,
            username,
            password,
            totp_secret,
        } => {
            let Some(sess) = session.as_mut() else {
                return BrowserBridgeResponse::err(false, "VAULT_LOCKED");
            };
            let host = extract_url_host(&url);
            if host.is_empty() {
                return BrowserBridgeResponse::err(true, "invalid page URL");
            }
            let clean_title = title
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| host.clone());
            let ts = sess.next_timestamp();
            let id = Uuid::new_v4();
            let mut entry = SecretEntry::new_login(
                id,
                clean_title,
                username,
                password,
                vec![UriRule {
                    uri: url,
                    match_mode: UriMatchMode::BaseDomain,
                }],
                ts,
            );
            if let Some(sec) = totp_secret.filter(|s| !s.trim().is_empty()) {
                entry.totp = LwwField::new(
                    Some(crate::totp::TotpConfig {
                        secret_base32: sec,
                        ..Default::default()
                    }),
                    ts,
                );
            }
            match sess.upsert_secret(entry) {
                Ok(()) => {
                    let mut r = BrowserBridgeResponse::base(true, true);
                    r.saved_entry_id = Some(id.to_string());
                    r
                }
                Err(e) => BrowserBridgeResponse::err(true, e.to_string()),
            }
        }
        BrowserBridgeRequest::PasskeyList {
            origin,
            rp_id,
            allow_credential_ids,
        } => {
            let Some(sess) = session.as_ref() else {
                return BrowserBridgeResponse::err(false, "VAULT_LOCKED");
            };
            if let Some(rp) = rp_id.as_deref().filter(|s| !s.trim().is_empty())
                && !origin_matches_rp_id(&origin, rp)
            {
                return BrowserBridgeResponse::err(
                    true,
                    "origin does not match requested WebAuthn rpId",
                );
            }
            let passkeys = sess
                .list_matching_passkeys(&origin, rp_id.as_deref(), &allow_credential_ids)
                .into_iter()
                .filter_map(|s| {
                    Some(BrowserPasskeySummary {
                        id: s.id.to_string(),
                        title: s.title.value.clone(),
                        username: s.username.value.clone(),
                        rp_id: s.passkey_rp_id.value.clone()?,
                        credential_id: s.passkey_credential_id.value.clone()?,
                        sign_count: s.passkey_sign_count.value,
                    })
                })
                .collect();
            let mut r = BrowserBridgeResponse::base(true, true);
            r.passkeys = passkeys;
            r
        }
        BrowserBridgeRequest::PasskeyCreate {
            origin,
            request_json,
        } => {
            let Some(sess) = session.as_mut() else {
                return BrowserBridgeResponse::err(false, "VAULT_LOCKED");
            };
            match sess.register_webauthn_passkey(&request_json, &origin, None) {
                Ok((id, reg_json)) => {
                    let mut r = BrowserBridgeResponse::base(true, true);
                    r.saved_entry_id = Some(id.to_string());
                    r.webauthn_json = Some(reg_json);
                    r
                }
                Err(e) => BrowserBridgeResponse::err(true, e.to_string()),
            }
        }
        BrowserBridgeRequest::PasskeyGet {
            origin,
            request_json,
            secret_id,
        } => {
            let Some(sess) = session.as_mut() else {
                return BrowserBridgeResponse::err(false, "VAULT_LOCKED");
            };
            let parsed_id = match secret_id.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => match Uuid::parse_str(s) {
                    Ok(u) => Some(u),
                    Err(e) => return BrowserBridgeResponse::err(true, e.to_string()),
                },
                None => None,
            };
            match sess.authenticate_webauthn_passkey(parsed_id, &request_json, &origin, None) {
                Ok((id, auth_json)) => {
                    let mut r = BrowserBridgeResponse::base(true, true);
                    r.saved_entry_id = Some(id.to_string());
                    r.webauthn_json = Some(auth_json);
                    r
                }
                Err(e) => BrowserBridgeResponse::err(true, e.to_string()),
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserHostInstallReport {
    pub wrapper_script: String,
    pub installed_manifests: Vec<String>,
}

/// Write a Native Messaging wrapper script and browser host manifests for Chromium-family & Firefox.
pub fn install_native_messaging_hosts(
    cli_binary: &Path,
    chromium_extension_ids: &[String],
    firefox_extension_id: Option<&str>,
    home_override: Option<&Path>,
) -> std::io::Result<BrowserHostInstallReport> {
    let home = home_override
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|_| home_override.is_none())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"));
    let config_home = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|_| home_override.is_none())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));

    let wrapper_dir = data_home.join("meshvault");
    std::fs::create_dir_all(&wrapper_dir)?;
    let wrapper_path = wrapper_dir.join("meshvault-nm-host");
    let escaped_bin = cli_binary.to_string_lossy().replace('\'', "'\\''");
    let script = format!("#!/bin/sh\nexec '{escaped_bin}' browser host \"$@\"\n");
    std::fs::write(&wrapper_path, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper_path, std::fs::Permissions::from_mode(0o755))?;
    }

    let allowed_origins: Vec<String> = chromium_extension_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|id| {
            if id.starts_with("chrome-extension://") {
                if id.ends_with('/') {
                    id.to_string()
                } else {
                    format!("{id}/")
                }
            } else {
                format!("chrome-extension://{id}/")
            }
        })
        .collect();

    let mut installed = Vec::new();

    if !allowed_origins.is_empty() {
        let chromium_manifest = serde_json::json!({
            "name": NATIVE_HOST_NAME,
            "description": "MeshVault Zero-Knowledge Password, TOTP & Passkey Native Host",
            "path": wrapper_path.to_string_lossy(),
            "type": "stdio",
            "allowed_origins": allowed_origins,
        });
        let chromium_json = serde_json::to_string_pretty(&chromium_manifest)
            .map_err(std::io::Error::other)?;
        let dirs = [
            config_home.join("google-chrome/NativeMessagingHosts"),
            config_home.join("chromium/NativeMessagingHosts"),
            config_home.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
            config_home.join("vivaldi/NativeMessagingHosts"),
            config_home.join("microsoft-edge/NativeMessagingHosts"),
        ];
        for dir in dirs {
            std::fs::create_dir_all(&dir)?;
            let target = dir.join(format!("{NATIVE_HOST_NAME}.json"));
            std::fs::write(&target, &chromium_json)?;
            installed.push(target.to_string_lossy().into_owned());
        }
    }

    let ff_id = firefox_extension_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_FIREFOX_EXT_ID);
    let firefox_manifest = serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "MeshVault Zero-Knowledge Password, TOTP & Passkey Native Host",
        "path": wrapper_path.to_string_lossy(),
        "type": "stdio",
        "allowed_extensions": [ff_id],
    });
    let firefox_json =
        serde_json::to_string_pretty(&firefox_manifest).map_err(std::io::Error::other)?;
    for ff_dir in [
        home.join(".mozilla/native-messaging-hosts"),
        home.join(".librewolf/native-messaging-hosts"),
    ] {
        std::fs::create_dir_all(&ff_dir)?;
        let target = ff_dir.join(format!("{NATIVE_HOST_NAME}.json"));
        std::fs::write(&target, &firefox_json)?;
        installed.push(target.to_string_lossy().into_owned());
    }

    Ok(BrowserHostInstallReport {
        wrapper_script: wrapper_path.to_string_lossy().into_owned(),
        installed_manifests: installed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshvault_crypto::keys::Argon2Params;
    use tempfile::tempdir;

    #[test]
    fn browser_bridge_autofill_anti_phishing_and_passkey_flow() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let (sess, _) = VaultSession::create(
            &db,
            b"StrongPass!42",
            "CachyOS",
            Argon2Params::minimal_for_tests(),
        )
        .unwrap();

        let mut opt = None;
        let locked = handle_browser_request(
            &mut opt,
            BrowserBridgeRequest::GetMatches {
                url: "https://github.com/login".into(),
            },
        );
        assert!(!locked.ok);
        assert!(!locked.unlocked);

        opt = Some(sess);

        let saved = handle_browser_request(
            &mut opt,
            BrowserBridgeRequest::SaveLogin {
                url: "https://github.com/login".into(),
                title: Some("GitHub".into()),
                username: "knox".into(),
                password: "Secret!Password#99".into(),
                totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            },
        );
        assert!(saved.ok);
        let entry_id = saved.saved_entry_id.unwrap();

        // Legitimate subdomain gets match (without exposing plaintext password yet), phisher gets 0
        let ok_matches = handle_browser_request(
            &mut opt,
            BrowserBridgeRequest::GetMatches {
                url: "https://gist.github.com".into(),
            },
        );
        assert_eq!(ok_matches.matches.len(), 1);
        assert!(ok_matches.matches[0].totp_code.is_some());

        let phish_matches = handle_browser_request(
            &mut opt,
            BrowserBridgeRequest::GetMatches {
                url: "https://github-evil.com/login".into(),
            },
        );
        assert_eq!(phish_matches.matches.len(), 0);

        // Cross-origin FillCredentials rejected
        let blocked_fill = handle_browser_request(
            &mut opt,
            BrowserBridgeRequest::FillCredentials {
                entry_id: entry_id.clone(),
                url: "https://github-evil.com".into(),
            },
        );
        assert!(!blocked_fill.ok);

        let ok_fill = handle_browser_request(
            &mut opt,
            BrowserBridgeRequest::FillCredentials {
                entry_id,
                url: "https://github.com/settings".into(),
            },
        );
        assert!(ok_fill.ok);
        assert_eq!(ok_fill.filled.unwrap().password, "Secret!Password#99");

        // Manifest installation smoke check
        let home_dir = dir.path().join("home");
        let rep = install_native_messaging_hosts(
            Path::new("/usr/bin/meshvault"),
            &["abcdefghijklmnopqrstuvwxyzabcdef".into()],
            None,
            Some(&home_dir),
        )
        .unwrap();
        assert_eq!(rep.installed_manifests.len(), 7);
        assert!(Path::new(&rep.wrapper_script).exists());
    }
}
