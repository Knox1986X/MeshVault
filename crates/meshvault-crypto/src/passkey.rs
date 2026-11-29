use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::{
    ecdsa::{
        DerSignature, Signature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    error::{CryptoError, Result},
    keys::random_bytes,
};

/// Fixed 16-byte MeshVault Passkey AAGUID ("MVP1" namespace, RFC 4122 v4 bit layout).
pub const MESHVAULT_AAGUID: [u8; 16] = [
    0x4d, 0x56, 0x50, 0x4b, 0x31, 0x00, 0x40, 0x00, 0x80, 0x00, 0x4d, 0x65, 0x73, 0x68, 0x56, 0x01,
];

#[derive(Debug, Clone)]
pub struct PasskeyRegistrationOutput {
    pub rp_id: String,
    pub rp_name: String,
    pub username: String,
    pub user_handle_b64u: String,
    pub credential_id_b64u: String,
    pub private_key_hex: String,
    pub public_key_spki_b64u: String,
    pub registration_response_json: String,
}

#[derive(Debug, Clone)]
pub struct PasskeyAssertionOutput {
    pub authentication_response_json: String,
    pub new_sign_count: u32,
}

#[derive(Debug, Deserialize)]
struct RpDescriptor {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UserDescriptor {
    id: String,
    name: String,
    #[serde(rename = "displayName", default)]
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PubKeyCredParam {
    #[serde(rename = "type")]
    cred_type: String,
    alg: i64,
}

#[derive(Debug, Deserialize)]
pub struct CredentialDescriptorJson {
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Deserialize)]
struct CreationOptionsJson {
    rp: RpDescriptor,
    user: UserDescriptor,
    challenge: String,
    #[serde(rename = "pubKeyCredParams", default)]
    pub_key_cred_params: Vec<PubKeyCredParam>,
    #[serde(rename = "excludeCredentials", default)]
    exclude_credentials: Vec<CredentialDescriptorJson>,
}

#[derive(Debug, Deserialize)]
struct RequestOptionsJson {
    challenge: String,
    #[serde(rename = "rpId", default)]
    rp_id: Option<String>,
    #[serde(rename = "allowCredentials", default)]
    allow_credentials: Vec<CredentialDescriptorJson>,
}

#[derive(Debug, Serialize)]
struct CollectedClientData<'a> {
    #[serde(rename = "type")]
    typ: &'a str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

pub fn origin_host(origin: &str) -> String {
    let trimmed = origin.trim();
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = stripped.split(['/', '?', '#']).next().unwrap_or("");
    if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed
            .split(']')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    }
}

/// Enforce WebAuthn Relying Party ID scoping against caller origin.
/// Android `android:apk-key-hash:...` origins are already verified by OS Credential Manager.
pub fn origin_matches_rp_id(origin: &str, rp_id: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.starts_with("android:apk-key-hash:") && trimmed.len() > "android:apk-key-hash:".len()
    {
        return !rp_id.trim().is_empty();
    }

    let rp = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    if rp.is_empty() || rp.contains('/') || rp.contains(':') {
        return false;
    }

    let is_https = trimmed.starts_with("https://");
    let host = origin_host(trimmed).trim_end_matches('.').to_string();
    if host.is_empty() {
        return false;
    }
    let is_loopback_http =
        trimmed.starts_with("http://") && (host == "localhost" || host == "127.0.0.1");
    if !is_https && !is_loopback_http {
        return false;
    }

    if host == rp {
        return true;
    }

    // Subdomain matching only applies to DNS hostnames, never bare IPv4/IPv6 addresses.
    if host.parse::<std::net::IpAddr>().is_ok() || rp.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }

    host.ends_with(&format!(".{rp}"))
}

fn generate_p256_signing_key() -> Result<SigningKey> {
    loop {
        let raw = Zeroizing::new(random_bytes::<32>()?);
        if let Ok(sk) = SigningKey::from_slice(raw.as_slice()) {
            return Ok(sk);
        }
    }
}

fn encode_cbor_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len();
    if len < 24 {
        out.push(0x40 | (len as u8));
    } else if len <= 0xff {
        out.push(0x58);
        out.push(len as u8);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

/// Encode an EC2 P-256 public key in CTAP2 Canonical CBOR COSE_Key format (`alg = -7`).
fn encode_cose_es256_public_key(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(77);
    out.push(0xa5); // map(5) in canonical CBOR key order: 1, 3, -1, -2, -3
    out.extend_from_slice(&[0x01, 0x02]); // 1 (kty): 2 (EC2)
    out.extend_from_slice(&[0x03, 0x26]); // 3 (alg): -7 (ES256)
    out.extend_from_slice(&[0x20, 0x01]); // -1 (crv): 1 (P-256)
    out.push(0x21); // -2 (x coordinate)
    encode_cbor_bstr(&mut out, x);
    out.push(0x22); // -3 (y coordinate)
    encode_cbor_bstr(&mut out, y);
    out
}

/// Encode `{"fmt":"none","attStmt":{},"authData":<bstr>}` in CTAP2 canonical CBOR order.
fn encode_none_attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + auth_data.len());
    out.push(0xa3);
    // "fmt" (len 3) -> "none"
    out.extend_from_slice(&[0x63, b'f', b'm', b't']);
    out.extend_from_slice(&[0x64, b'n', b'o', b'n', b'e']);
    // "attStmt" (len 7) -> {}
    out.push(0x67);
    out.extend_from_slice(b"attStmt");
    out.push(0xa0);
    // "authData" (len 8) -> bstr
    out.push(0x68);
    out.extend_from_slice(b"authData");
    encode_cbor_bstr(&mut out, auth_data);
    out
}

/// Parse `excludeCredentials` IDs from `PublicKeyCredentialCreationOptionsJSON`.
pub fn extract_excluded_credential_ids(request_json: &str) -> Result<Vec<String>> {
    let opts: CreationOptionsJson = serde_json::from_str(request_json)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("invalid create JSON: {e}")))?;
    Ok(opts.exclude_credentials.into_iter().map(|c| c.id).collect())
}

/// Extract optional `rpId` and `allowCredentials` IDs from request JSON.
pub fn extract_request_filter(request_json: &str) -> Result<(Option<String>, Vec<String>)> {
    let opts: RequestOptionsJson = serde_json::from_str(request_json).map_err(|e| {
        CryptoError::MalformedEnvelope(format!("invalid assertion request JSON: {e}"))
    })?;
    let allow = opts.allow_credentials.into_iter().map(|c| c.id).collect();
    Ok((opts.rp_id, allow))
}

/// Create a W3C WebAuthn Passkey (`ES256` / NIST P-256) and build `RegistrationResponseJSON`.
pub fn create_passkey_registration(
    request_json: &str,
    origin: &str,
    client_data_hash: Option<&[u8]>,
) -> Result<PasskeyRegistrationOutput> {
    let opts: CreationOptionsJson = serde_json::from_str(request_json)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("invalid passkey create JSON: {e}")))?;

    if opts.challenge.trim().is_empty() {
        return Err(CryptoError::MalformedEnvelope(
            "missing WebAuthn challenge".into(),
        ));
    }
    if let Some(cdh) = client_data_hash
        && cdh.len() != 32
    {
        return Err(CryptoError::MalformedEnvelope(
            "clientDataHash must be 32 bytes".into(),
        ));
    }

    if !opts.pub_key_cred_params.is_empty()
        && !opts
            .pub_key_cred_params
            .iter()
            .any(|p| p.cred_type == "public-key" && p.alg == -7)
    {
        return Err(CryptoError::MalformedEnvelope(
            "RP does not allow ES256 (-7) passkeys".into(),
        ));
    }

    let rp_id = opts
        .rp
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| origin_host(origin))
        .to_ascii_lowercase();
    if rp_id.is_empty() || !origin_matches_rp_id(origin, &rp_id) {
        return Err(CryptoError::AuthFailed);
    }
    let rp_name = opts
        .rp
        .name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| rp_id.clone());

    let cred_id = random_bytes::<32>()?;
    let cred_id_b64u = URL_SAFE_NO_PAD.encode(cred_id);

    let signing_key = generate_p256_signing_key()?;
    let mut priv_bytes = Zeroizing::new([0u8; 32]);
    priv_bytes.copy_from_slice(signing_key.to_bytes().as_slice());
    let private_key_hex = hex::encode(*priv_bytes);

    let verifying_key = VerifyingKey::from(&signing_key);
    let encoded_pt = verifying_key.to_encoded_point(false);
    let x = encoded_pt
        .x()
        .ok_or_else(|| CryptoError::MalformedEnvelope("missing P-256 x coordinate".into()))?;
    let y = encoded_pt
        .y()
        .ok_or_else(|| CryptoError::MalformedEnvelope("missing P-256 y coordinate".into()))?;
    let cose_key = encode_cose_es256_public_key(x.as_slice(), y.as_slice());

    let spki_der = verifying_key
        .to_public_key_der()
        .map_err(|e| CryptoError::MalformedEnvelope(format!("SPKI encode failed: {e}")))?;
    let public_key_spki_b64u = URL_SAFE_NO_PAD.encode(spki_der.as_bytes());

    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37 + 16 + 2 + cred_id.len() + cose_key.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(0x5d); // UP | UV | BE | BS | AT
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&MESHVAULT_AAGUID);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_key);

    let att_obj = encode_none_attestation_object(&auth_data);
    let client_data_json = serde_json::to_vec(&CollectedClientData {
        typ: "webauthn.create",
        challenge: &opts.challenge,
        origin,
        cross_origin: false,
    })
    .map_err(|e| CryptoError::MalformedEnvelope(e.to_string()))?;

    let registration_response_json = serde_json::json!({
        "id": cred_id_b64u,
        "rawId": cred_id_b64u,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "clientExtensionResults": {},
        "response": {
            "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data_json),
            "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
            "transports": ["internal", "hybrid"],
            "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
            "publicKey": public_key_spki_b64u,
            "publicKeyAlgorithm": -7
        }
    })
    .to_string();

    let username = if !opts.user.name.trim().is_empty() {
        opts.user.name
    } else {
        opts.user.display_name.unwrap_or_else(|| rp_id.clone())
    };

    Ok(PasskeyRegistrationOutput {
        rp_id,
        rp_name,
        username,
        user_handle_b64u: opts.user.id,
        credential_id_b64u: cred_id_b64u,
        private_key_hex,
        public_key_spki_b64u,
        registration_response_json,
    })
}

/// Sign a W3C WebAuthn assertion (`ES256`) after verifying RP ID & allowCredentials scoping.
#[allow(clippy::too_many_arguments)]
pub fn sign_passkey_assertion(
    request_json: &str,
    origin: &str,
    client_data_hash: Option<&[u8]>,
    rp_id_stored: &str,
    credential_id_b64u: &str,
    user_handle_b64u: &str,
    private_key_hex: &str,
    current_sign_count: u32,
) -> Result<PasskeyAssertionOutput> {
    let opts: RequestOptionsJson = serde_json::from_str(request_json)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("invalid passkey get JSON: {e}")))?;
    if opts.challenge.trim().is_empty() {
        return Err(CryptoError::MalformedEnvelope(
            "missing WebAuthn challenge".into(),
        ));
    }

    if !origin_matches_rp_id(origin, rp_id_stored) {
        return Err(CryptoError::AuthFailed);
    }

    if let Some(req_rp_id) = opts.rp_id.as_deref().filter(|s| !s.trim().is_empty())
        && !req_rp_id.eq_ignore_ascii_case(rp_id_stored)
    {
        return Err(CryptoError::AuthFailed);
    }

    if !opts.allow_credentials.is_empty()
        && !opts
            .allow_credentials
            .iter()
            .any(|c| c.id == credential_id_b64u)
    {
        return Err(CryptoError::AuthFailed);
    }

    let priv_vec = Zeroizing::new(
        hex::decode(private_key_hex)
            .map_err(|_| CryptoError::MalformedEnvelope("invalid passkey key hex".into()))?,
    );
    let signing_key = SigningKey::from_slice(&priv_vec)
        .map_err(|_| CryptoError::MalformedEnvelope("invalid P-256 passkey key".into()))?;

    let client_data_json = serde_json::to_vec(&CollectedClientData {
        typ: "webauthn.get",
        challenge: &opts.challenge,
        origin,
        cross_origin: false,
    })
    .map_err(|e| CryptoError::MalformedEnvelope(e.to_string()))?;

    let cd_hash: [u8; 32] = match client_data_hash {
        Some(h) => {
            if h.len() != 32 {
                return Err(CryptoError::MalformedEnvelope(
                    "clientDataHash must be 32 bytes".into(),
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(h);
            arr
        }
        None => Sha256::digest(&client_data_json).into(),
    };

    let new_sign_count = current_sign_count.saturating_add(1);
    let rp_id_hash = Sha256::digest(rp_id_stored.to_ascii_lowercase().as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(0x1d); // UP | UV | BE | BS
    auth_data.extend_from_slice(&new_sign_count.to_be_bytes());

    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(&cd_hash);

    let sig: Signature = signing_key.sign(&signed_msg);
    let der: DerSignature = sig.to_der();

    let authentication_response_json = serde_json::json!({
        "id": credential_id_b64u,
        "rawId": credential_id_b64u,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "clientExtensionResults": {},
        "response": {
            "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data_json),
            "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
            "signature": URL_SAFE_NO_PAD.encode(der.as_bytes()),
            "userHandle": user_handle_b64u
        }
    })
    .to_string();

    Ok(PasskeyAssertionOutput {
        authentication_response_json,
        new_sign_count,
    })
}

/// Verify an `ES256` WebAuthn assertion response against a SubjectPublicKeyInfo public key.
pub fn verify_passkey_assertion(
    public_key_spki_b64u: &str,
    authenticator_data_b64u: &str,
    client_data_json_or_hash: &[u8],
    is_prehashed_client_data: bool,
    der_sig_b64u: &str,
) -> Result<()> {
    let spki_bytes = URL_SAFE_NO_PAD
        .decode(public_key_spki_b64u)
        .map_err(|_| CryptoError::AuthFailed)?;
    let vk = VerifyingKey::from_public_key_der(&spki_bytes).map_err(|_| CryptoError::AuthFailed)?;
    let auth_data = URL_SAFE_NO_PAD
        .decode(authenticator_data_b64u)
        .map_err(|_| CryptoError::AuthFailed)?;
    let der_bytes = URL_SAFE_NO_PAD
        .decode(der_sig_b64u)
        .map_err(|_| CryptoError::AuthFailed)?;
    let sig = Signature::from_der(&der_bytes).map_err(|_| CryptoError::AuthFailed)?;

    let cd_hash: [u8; 32] = if is_prehashed_client_data {
        if client_data_json_or_hash.len() != 32 {
            return Err(CryptoError::AuthFailed);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(client_data_json_or_hash);
        arr
    } else {
        Sha256::digest(client_data_json_or_hash).into()
    };

    let mut msg = Vec::with_capacity(auth_data.len() + 32);
    msg.extend_from_slice(&auth_data);
    msg.extend_from_slice(&cd_hash);

    vk.verify(&msg, &sig).map_err(|_| CryptoError::AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webauthn_es256_create_sign_and_rp_verify_round_trip() {
        let create_req = serde_json::json!({
            "rp": { "id": "github.com", "name": "GitHub" },
            "user": { "id": "dXNlcjEyMw", "name": "knox@meshvault.local", "displayName": "Knox" },
            "challenge": "Y2hhbGxlbmdlLWNyZWF0ZS0wMQ",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
        })
        .to_string();

        let created = create_passkey_registration(&create_req, "https://github.com", None).unwrap();
        assert_eq!(created.rp_id, "github.com");
        let reg_val: serde_json::Value =
            serde_json::from_str(&created.registration_response_json).unwrap();
        assert_eq!(reg_val["id"], created.credential_id_b64u);
        assert_eq!(reg_val["response"]["publicKeyAlgorithm"], -7);

        // Native WebAuthn assertion (provider computes SHA-256 of clientDataJSON)
        let get_req = serde_json::json!({
            "challenge": "Y2hhbGxlbmdlLWdldC0wMQ",
            "rpId": "github.com",
            "allowCredentials": [{ "type": "public-key", "id": created.credential_id_b64u }]
        })
        .to_string();
        let asserted = sign_passkey_assertion(
            &get_req,
            "https://github.com",
            None,
            &created.rp_id,
            &created.credential_id_b64u,
            &created.user_handle_b64u,
            &created.private_key_hex,
            0,
        )
        .unwrap();
        assert_eq!(asserted.new_sign_count, 1);

        let auth_val: serde_json::Value =
            serde_json::from_str(&asserted.authentication_response_json).unwrap();
        let cd_bytes = URL_SAFE_NO_PAD
            .decode(auth_val["response"]["clientDataJSON"].as_str().unwrap())
            .unwrap();
        verify_passkey_assertion(
            &created.public_key_spki_b64u,
            auth_val["response"]["authenticatorData"].as_str().unwrap(),
            &cd_bytes,
            false,
            auth_val["response"]["signature"].as_str().unwrap(),
        )
        .unwrap();

        // Chrome/Privileged Android clientDataHash override flow
        let prehash = [0x42u8; 32];
        let asserted_cdh = sign_passkey_assertion(
            &get_req,
            "https://github.com",
            Some(&prehash),
            &created.rp_id,
            &created.credential_id_b64u,
            &created.user_handle_b64u,
            &created.private_key_hex,
            1,
        )
        .unwrap();
        assert_eq!(asserted_cdh.new_sign_count, 2);
        let auth_cdh: serde_json::Value =
            serde_json::from_str(&asserted_cdh.authentication_response_json).unwrap();
        verify_passkey_assertion(
            &created.public_key_spki_b64u,
            auth_cdh["response"]["authenticatorData"].as_str().unwrap(),
            &prehash,
            true,
            auth_cdh["response"]["signature"].as_str().unwrap(),
        )
        .unwrap();

        // Anti-phishing: reject mismatched RP ID even when credential ID is known
        let phish_req = serde_json::json!({
            "challenge": "Y2hhbGxlbmdlLWdldC0wMQ",
            "rpId": "githuh.com"
        })
        .to_string();
        assert!(
            sign_passkey_assertion(
                &phish_req,
                "https://githuh.com",
                None,
                &created.rp_id,
                &created.credential_id_b64u,
                &created.user_handle_b64u,
                &created.private_key_hex,
                2,
            )
            .is_err()
        );

        // Anti-phishing: reject spoofed origin claiming legitimate rpId
        assert!(
            sign_passkey_assertion(
                &get_req,
                "https://evil-phish.com",
                None,
                &created.rp_id,
                &created.credential_id_b64u,
                &created.user_handle_b64u,
                &created.private_key_hex,
                2,
            )
            .is_err()
        );

        // Subdomain binding: https://gist.github.com may authenticate rpId = github.com
        let sub_assert = sign_passkey_assertion(
            &get_req,
            "https://gist.github.com",
            None,
            &created.rp_id,
            &created.credential_id_b64u,
            &created.user_handle_b64u,
            &created.private_key_hex,
            2,
        )
        .unwrap();
        assert_eq!(sub_assert.new_sign_count, 3);
    }
}
