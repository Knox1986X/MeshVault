use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use meshvault_crypto::{
    passkey::{
        create_passkey_registration, extract_excluded_credential_ids, extract_request_filter,
        origin_host, origin_matches_rp_id, sign_passkey_assertion,
    },
    signing::DeviceSigningKey,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    crdt::{LwwField, SecretEntry, SecretItemKind, UriMatchMode, UriRule},
    error::{Result, VaultError},
    store::VaultSession,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedLoginSummary {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub uris: Vec<String>,
    pub has_totp: bool,
    pub totp_code: Option<String>,
    pub totp_remaining: Option<u64>,
}

fn encode_ed25519_ssh_pubkey_blob(vk_bytes: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 11 + 4 + 32);
    out.extend_from_slice(&(11u32).to_be_bytes());
    out.extend_from_slice(b"ssh-ed25519");
    out.extend_from_slice(&(32u32).to_be_bytes());
    out.extend_from_slice(vk_bytes);
    out
}

/// Extract normalized hostname from a full HTTP/HTTPS/SSH URL or bare domain.
pub fn extract_url_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(after_scheme) = trimmed.split_once("://").map(|(_, rest)| rest) {
        origin_host(&format!("https://{after_scheme}"))
    } else {
        origin_host(trimmed)
    }
}

/// Base registrable domain heuristic (`sub.example.com` -> `example.com`).
/// Preserves multi-label public suffixes such as `.co.uk`, `.com.au`, `.org.uk`.
pub fn base_registrable_domain(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.parse::<std::net::IpAddr>().is_ok() {
        return clean;
    }
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() <= 2 {
        return clean;
    }
    let second_last = parts[parts.len() - 2];
    let last = parts[parts.len() - 1];
    let multi_suffix = last.len() == 2
        && matches!(
            second_last,
            "co" | "com" | "org" | "net" | "gov" | "edu" | "ac" | "or"
        );
    if multi_suffix && parts.len() >= 3 {
        parts[parts.len() - 3..].join(".")
    } else {
        parts[parts.len() - 2..].join(".")
    }
}

/// Anti-phishing URI matcher used by Browser Extension and Desktop autofill.
pub fn uri_rule_matches_page(rule: &UriRule, page_url: &str) -> bool {
    let page_host = extract_url_host(page_url);
    if page_host.is_empty() {
        return false;
    }
    let stored_host = extract_url_host(&rule.uri);
    if stored_host.is_empty() {
        return false;
    }

    match rule.match_mode {
        UriMatchMode::Never => false,
        UriMatchMode::Exact => {
            page_url.trim().trim_end_matches('/') == rule.uri.trim().trim_end_matches('/')
        }
        UriMatchMode::StartsWith => page_url.starts_with(rule.uri.trim()),
        UriMatchMode::Host => page_host == stored_host,
        UriMatchMode::BaseDomain => {
            if page_host == stored_host {
                return true;
            }
            if page_host.parse::<std::net::IpAddr>().is_ok()
                || stored_host.parse::<std::net::IpAddr>().is_ok()
            {
                return false;
            }
            base_registrable_domain(&page_host) == base_registrable_domain(&stored_host)
        }
    }
}

impl VaultSession {
    /// Generate & persist an `ES256` WebAuthn Passkey in encrypted CRDT state.
    pub fn register_webauthn_passkey(
        &mut self,
        request_json: &str,
        origin: &str,
        client_data_hash: Option<&[u8]>,
    ) -> Result<(Uuid, String)> {
        let excluded = extract_excluded_credential_ids(request_json)?;
        let created = create_passkey_registration(request_json, origin, client_data_hash)?;

        if !excluded.is_empty() {
            let conflict = self.state.active_secrets().into_iter().any(|s| {
                s.kind == SecretItemKind::Passkey
                    && s.passkey_rp_id
                        .value
                        .as_deref()
                        .is_some_and(|rp| rp.eq_ignore_ascii_case(&created.rp_id))
                    && s.passkey_credential_id
                        .value
                        .as_deref()
                        .is_some_and(|cid| excluded.iter().any(|ex| ex == cid))
            });
            if conflict {
                return Err(VaultError::Integrity(
                    "passkey already registered for this relying party".into(),
                ));
            }
        }

        let secret_id = Uuid::new_v4();
        let ts = self.next_timestamp();
        let uris = vec![UriRule {
            uri: format!("https://{}", created.rp_id),
            match_mode: UriMatchMode::BaseDomain,
        }];
        let mut entry = SecretEntry::new_login(
            secret_id,
            created.rp_name.clone(),
            created.username.clone(),
            String::new(),
            uris,
            ts,
        );
        entry.kind = SecretItemKind::Passkey;
        entry.passkey_rp_id = LwwField::new(Some(created.rp_id.clone()), ts);
        entry.passkey_credential_id = LwwField::new(Some(created.credential_id_b64u.clone()), ts);
        entry.passkey_user_handle = LwwField::new(Some(created.user_handle_b64u.clone()), ts);
        entry.passkey_private_key_hex = LwwField::new(Some(created.private_key_hex), ts);
        entry.passkey_sign_count = LwwField::new(0, ts);
        entry.notes = LwwField::new(
            format!(
                "WebAuthn ES256 Passkey (SPKI: {})",
                created.public_key_spki_b64u
            ),
            ts,
        );

        self.upsert_secret(entry)?;
        Ok((secret_id, created.registration_response_json))
    }

    /// List active Passkeys matching `origin`, optional `rp_id`, and optional `allowCredentials`.
    pub fn list_matching_passkeys(
        &self,
        origin: &str,
        rp_id: Option<&str>,
        allow_credential_ids: &[String],
    ) -> Vec<&SecretEntry> {
        let effective_rp = rp_id
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_ascii_lowercase());
        self.state
            .active_secrets()
            .into_iter()
            .filter(|s| s.kind == SecretItemKind::Passkey)
            .filter(|s| {
                let Some(stored_rp) = s.passkey_rp_id.value.as_deref() else {
                    return false;
                };
                if !origin_matches_rp_id(origin, stored_rp) {
                    return false;
                }
                if let Some(req_rp) = effective_rp.as_deref()
                    && !stored_rp.eq_ignore_ascii_case(req_rp)
                {
                    return false;
                }
                if !allow_credential_ids.is_empty() {
                    return s
                        .passkey_credential_id
                        .value
                        .as_deref()
                        .is_some_and(|cid| allow_credential_ids.iter().any(|a| a == cid));
                }
                true
            })
            .collect()
    }

    /// Sign a WebAuthn assertion with an active Passkey (updating monotonic `sign_count` in CRDT).
    pub fn authenticate_webauthn_passkey(
        &mut self,
        secret_id: Option<Uuid>,
        request_json: &str,
        origin: &str,
        client_data_hash: Option<&[u8]>,
    ) -> Result<(Uuid, String)> {
        let (req_rp, allow_ids) = extract_request_filter(request_json)?;
        let target_id = match secret_id {
            Some(id) => id,
            None => self
                .list_matching_passkeys(origin, req_rp.as_deref(), &allow_ids)
                .first()
                .map(|s| s.id)
                .ok_or_else(|| {
                    VaultError::NotFound("no matching WebAuthn passkey for origin".into())
                })?,
        };

        let existing = self
            .state
            .secrets
            .get(&target_id)
            .filter(|s| !s.deleted.value && s.kind == SecretItemKind::Passkey)
            .ok_or_else(|| VaultError::NotFound(target_id.to_string()))?
            .clone();

        let rp_id = existing
            .passkey_rp_id
            .value
            .as_deref()
            .ok_or_else(|| VaultError::Integrity("passkey missing RP ID".into()))?;
        let cred_id = existing
            .passkey_credential_id
            .value
            .as_deref()
            .ok_or_else(|| VaultError::Integrity("passkey missing credential ID".into()))?;
        let user_handle = existing.passkey_user_handle.value.as_deref().unwrap_or("");
        let priv_hex = existing
            .passkey_private_key_hex
            .value
            .as_deref()
            .ok_or_else(|| VaultError::Integrity("passkey missing P-256 private key".into()))?;

        let out = sign_passkey_assertion(
            request_json,
            origin,
            client_data_hash,
            rp_id,
            cred_id,
            user_handle,
            priv_hex,
            existing.passkey_sign_count.value,
        )?;

        let ts = self.next_timestamp();
        let mut updated = existing;
        updated.passkey_sign_count = LwwField::new(out.new_sign_count, ts);
        self.upsert_secret(updated)?;

        Ok((target_id, out.authentication_response_json))
    }

    /// Match non-deleted Login/Passkey summaries for a browser page URL (without returning secrets).
    pub fn match_entries_for_url(&self, page_url: &str) -> Vec<MatchedLoginSummary> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let host = extract_url_host(page_url);
        let mut out = Vec::new();
        for s in self.state.active_secrets() {
            let uri_match = s
                .uris
                .value
                .iter()
                .any(|u| uri_rule_matches_page(u, page_url));
            let passkey_match = s.kind == SecretItemKind::Passkey
                && s.passkey_rp_id
                    .value
                    .as_deref()
                    .is_some_and(|rp| !host.is_empty() && origin_matches_rp_id(page_url, rp));
            if !uri_match && !passkey_match {
                continue;
            }
            let totp = s
                .totp
                .value
                .as_ref()
                .and_then(|_| self.compute_totp(s.id, now).ok());
            out.push(MatchedLoginSummary {
                id: s.id.to_string(),
                kind: format!("{:?}", s.kind),
                title: s.title.value.clone(),
                username: s.username.value.clone(),
                uris: s.uris.value.iter().map(|u| u.uri.clone()).collect(),
                has_totp: s.totp.value.is_some(),
                totp_code: totp.as_ref().map(|t| t.code.clone()),
                totp_remaining: totp.map(|t| t.remaining_seconds),
            });
        }
        out
    }

    /// Tombstone a secret entry via CRDT `deleted = true`.
    pub fn delete_secret(&mut self, id: Uuid) -> Result<()> {
        let mut entry = self
            .state
            .secrets
            .get(&id)
            .filter(|s| !s.deleted.value)
            .cloned()
            .ok_or_else(|| VaultError::NotFound(id.to_string()))?;
        let ts = self.next_timestamp();
        entry.deleted = LwwField::new(true, ts);
        self.upsert_secret(entry)
    }

    /// Generate and store a fresh Ed25519 SSH keypair inside the vault and return `(id, openssh_pub)`.
    pub fn generate_and_save_ssh_key(
        &mut self,
        title: impl Into<String>,
        username: impl Into<String>,
    ) -> Result<(Uuid, String)> {
        let title_str = title.into();
        let ts = self.next_timestamp();
        let key = DeviceSigningKey::generate()?;
        let vk = key.verifying_key_bytes();
        let blob = encode_ed25519_ssh_pubkey_blob(&vk);
        let openssh_pub = format!("ssh-ed25519 {} {}", STANDARD.encode(&blob), title_str);
        let priv_stored = format!("mvssh-ed25519-seed:{}", hex::encode(key.to_seed()));

        let id = Uuid::new_v4();
        let mut entry =
            SecretEntry::new_login(id, title_str, username, String::new(), Vec::new(), ts);
        entry.kind = SecretItemKind::SshKey;
        entry.ssh_public_openssh = LwwField::new(Some(openssh_pub.clone()), ts);
        entry.ssh_private_pem = LwwField::new(Some(priv_stored), ts);
        self.upsert_secret(entry)?;
        Ok((id, openssh_pub))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshvault_crypto::{keys::Argon2Params, passkey::verify_passkey_assertion};
    use tempfile::tempdir;

    #[test]
    fn vault_passkey_autofill_ssh_and_tombstone() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("vault.db");
        let (mut sess, _) =
            VaultSession::create(&db, b"MasterPass!99", "CachyOS", Argon2Params::fast_test())
                .unwrap();

        let create_req = serde_json::json!({
            "rp": { "id": "github.com", "name": "GitHub" },
            "user": { "id": "dTE", "name": "knox@meshvault.ai", "displayName": "Knox" },
            "challenge": "Y2hhbGxlbmdlLTAx",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
        })
        .to_string();

        let (pk_id, reg_json) = sess
            .register_webauthn_passkey(&create_req, "https://github.com", None)
            .unwrap();
        let reg_val: serde_json::Value = serde_json::from_str(&reg_json).unwrap();
        let spki = reg_val["response"]["publicKey"].as_str().unwrap();

        // Subdomain match succeeds, phishing lookalike rejected
        assert_eq!(
            sess.list_matching_passkeys("https://gist.github.com", Some("github.com"), &[])
                .len(),
            1
        );
        assert_eq!(
            sess.list_matching_passkeys("https://githuh.com", None, &[])
                .len(),
            0
        );
        assert_eq!(
            sess.match_entries_for_url("https://gist.github.com/login")
                .len(),
            1
        );
        assert_eq!(
            sess.match_entries_for_url("https://evil-github.com/login")
                .len(),
            0
        );

        let get_req = serde_json::json!({
            "challenge": "YXNzZXJ0LTAx",
            "rpId": "github.com"
        })
        .to_string();
        let (_, auth_json) = sess
            .authenticate_webauthn_passkey(None, &get_req, "https://github.com", None)
            .unwrap();
        let auth_val: serde_json::Value = serde_json::from_str(&auth_json).unwrap();
        let cd_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(auth_val["response"]["clientDataJSON"].as_str().unwrap())
            .unwrap();
        verify_passkey_assertion(
            spki,
            auth_val["response"]["authenticatorData"].as_str().unwrap(),
            &cd_bytes,
            false,
            auth_val["response"]["signature"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            sess.state
                .secrets
                .get(&pk_id)
                .unwrap()
                .passkey_sign_count
                .value,
            1
        );

        // Ed25519 SSH key generation + tombstone delete
        let (ssh_id, ssh_pub) = sess.generate_and_save_ssh_key("Homelab", "git").unwrap();
        assert!(ssh_pub.starts_with("ssh-ed25519 "));
        sess.delete_secret(ssh_id).unwrap();
        assert!(sess.state.active_secrets().iter().all(|s| s.id != ssh_id));
    }
}
