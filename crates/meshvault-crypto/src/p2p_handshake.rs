use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    error::{CryptoError, Result},
    keys::random_bytes,
    signing::{DeviceSigningKey, verify_strict},
};

pub const P2P_PROTOCOL_MAGIC: &[u8; 6] = b"MVP2P1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pInitiatorHello {
    pub vault_id: [u8; 16],
    pub device_id: [u8; 16],
    pub eph_pub: [u8; 32],
    pub nonce: [u8; 32],
    pub psk_tag: [u8; 32],
    pub ed25519_sig: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pResponderHello {
    pub device_id: [u8; 16],
    pub eph_pub: [u8; 32],
    pub nonce: [u8; 32],
    pub psk_tag: [u8; 32],
    pub ed25519_sig: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pInitiatorFinish {
    pub psk_tag: [u8; 32],
    pub ed25519_sig: Vec<u8>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct P2pSessionKeys {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_seq: u64,
    rx_seq: u64,
}

pub struct P2pInitiatorState {
    vault_id: [u8; 16],
    device_id: [u8; 16],
    eph_secret: StaticSecret,
    eph_pub: [u8; 32],
    nonce: [u8; 32],
}

impl P2pInitiatorState {
    pub fn start(
        vault_id: [u8; 16],
        device_id: [u8; 16],
        signing_key: &DeviceSigningKey,
        k_p2p_psk: &[u8; 32],
    ) -> Result<(Self, P2pInitiatorHello)> {
        let eph_raw = Zeroizing::new(random_bytes::<32>()?);
        let eph_secret = StaticSecret::from(*eph_raw);
        let eph_pub = *PublicKey::from(&eph_secret).as_bytes();
        let nonce = random_bytes::<32>()?;

        let hello_msg = initiator_hello_bytes(&vault_id, &device_id, &eph_pub, &nonce);
        let psk_tag = *blake3::keyed_hash(k_p2p_psk, &hello_msg).as_bytes();
        let ed25519_sig = signing_key.sign(&hello_msg).to_vec();

        let hello = P2pInitiatorHello {
            vault_id,
            device_id,
            eph_pub,
            nonce,
            psk_tag,
            ed25519_sig,
        };
        Ok((
            Self {
                vault_id,
                device_id,
                eph_secret,
                eph_pub,
                nonce,
            },
            hello,
        ))
    }

    pub fn finish(
        self,
        resp: &P2pResponderHello,
        peer_vk: &[u8; 32],
        local_signing_key: &DeviceSigningKey,
        k_p2p_psk: &[u8; 32],
    ) -> Result<(P2pSessionKeys, P2pInitiatorFinish)> {
        let transcript = transcript_hash(
            &self.vault_id,
            &self.device_id,
            &self.eph_pub,
            &self.nonce,
            &resp.device_id,
            &resp.eph_pub,
            &resp.nonce,
        );

        let expected_psk_r =
            *blake3::keyed_hash(k_p2p_psk, &transcript_tag_input(b"R", &transcript)).as_bytes();
        if resp.psk_tag.ct_eq(&expected_psk_r).unwrap_u8() != 1 {
            return Err(CryptoError::AuthFailed);
        }

        let sig_arr: [u8; 64] = resp
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        verify_strict(peer_vk, &transcript_tag_input(b"R", &transcript), &sig_arr)?;

        let peer_eph = PublicKey::from(resp.eph_pub);
        let shared = self.eph_secret.diffie_hellman(&peer_eph);
        if !shared.was_contributory() {
            return Err(CryptoError::AuthFailed);
        }

        let (k_i2r, k_r2i) = derive_session_keys(shared.as_bytes(), k_p2p_psk, &transcript)?;
        let finish_input = transcript_tag_input(b"I", &transcript);
        let psk_tag = *blake3::keyed_hash(k_p2p_psk, &finish_input).as_bytes();
        let ed25519_sig = local_signing_key.sign(&finish_input).to_vec();

        Ok((
            P2pSessionKeys {
                tx_key: k_i2r,
                rx_key: k_r2i,
                tx_seq: 0,
                rx_seq: 0,
            },
            P2pInitiatorFinish {
                psk_tag,
                ed25519_sig,
            },
        ))
    }
}

pub struct P2pResponderPending {
    transcript: [u8; 32],
    tx_key: [u8; 32],
    rx_key: [u8; 32],
}

impl P2pResponderPending {
    pub fn accept(
        local_vault_id: &[u8; 16],
        local_device_id: &[u8; 16],
        local_signing_key: &DeviceSigningKey,
        k_p2p_psk: &[u8; 32],
        hello: &P2pInitiatorHello,
        peer_vk: &[u8; 32],
    ) -> Result<(Self, P2pResponderHello)> {
        if hello.vault_id != *local_vault_id {
            return Err(CryptoError::AuthFailed);
        }
        let hello_msg = initiator_hello_bytes(
            &hello.vault_id,
            &hello.device_id,
            &hello.eph_pub,
            &hello.nonce,
        );
        let expected_psk = *blake3::keyed_hash(k_p2p_psk, &hello_msg).as_bytes();
        if hello.psk_tag.ct_eq(&expected_psk).unwrap_u8() != 1 {
            return Err(CryptoError::AuthFailed);
        }
        let sig_arr: [u8; 64] = hello
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        verify_strict(peer_vk, &hello_msg, &sig_arr)?;

        let eph_raw = Zeroizing::new(random_bytes::<32>()?);
        let eph_secret = StaticSecret::from(*eph_raw);
        let eph_pub = *PublicKey::from(&eph_secret).as_bytes();
        let nonce = random_bytes::<32>()?;

        let peer_eph = PublicKey::from(hello.eph_pub);
        let shared = eph_secret.diffie_hellman(&peer_eph);
        if !shared.was_contributory() {
            return Err(CryptoError::AuthFailed);
        }

        let transcript = transcript_hash(
            &hello.vault_id,
            &hello.device_id,
            &hello.eph_pub,
            &hello.nonce,
            local_device_id,
            &eph_pub,
            &nonce,
        );
        let (k_i2r, k_r2i) = derive_session_keys(shared.as_bytes(), k_p2p_psk, &transcript)?;

        let resp_input = transcript_tag_input(b"R", &transcript);
        let psk_tag = *blake3::keyed_hash(k_p2p_psk, &resp_input).as_bytes();
        let ed25519_sig = local_signing_key.sign(&resp_input).to_vec();

        Ok((
            Self {
                transcript,
                tx_key: k_r2i,
                rx_key: k_i2r,
            },
            P2pResponderHello {
                device_id: *local_device_id,
                eph_pub,
                nonce,
                psk_tag,
                ed25519_sig,
            },
        ))
    }

    pub fn verify_finish(
        self,
        finish: &P2pInitiatorFinish,
        peer_vk: &[u8; 32],
        k_p2p_psk: &[u8; 32],
    ) -> Result<P2pSessionKeys> {
        let input = transcript_tag_input(b"I", &self.transcript);
        let expected_psk = *blake3::keyed_hash(k_p2p_psk, &input).as_bytes();
        if finish.psk_tag.ct_eq(&expected_psk).unwrap_u8() != 1 {
            return Err(CryptoError::AuthFailed);
        }
        let sig_arr: [u8; 64] = finish
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        verify_strict(peer_vk, &input, &sig_arr)?;

        Ok(P2pSessionKeys {
            tx_key: self.tx_key,
            rx_key: self.rx_key,
            tx_seq: 0,
            rx_seq: 0,
        })
    }
}

impl P2pSessionKeys {
    /// Encrypt an authenticated P2P transport frame bound to monotonic `tx_seq`.
    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<([u8; 24], Vec<u8>)> {
        let seq = self.tx_seq;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or(CryptoError::EncryptFailed)?;

        let mut nonce = [0u8; 24];
        nonce[0..8].copy_from_slice(&seq.to_le_bytes());
        let rand_tail = random_bytes::<16>()?;
        nonce[8..24].copy_from_slice(&rand_tail);

        let mut aad = [0u8; 14];
        aad[0..6].copy_from_slice(P2P_PROTOCOL_MAGIC);
        aad[6..14].copy_from_slice(&seq.to_le_bytes());

        let cipher = XChaCha20Poly1305::new_from_slice(&self.tx_key)
            .map_err(|_| CryptoError::EncryptFailed)?;
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;
        Ok((nonce, ct))
    }

    /// Decrypt and verify anti-replay sequence number of an incoming P2P frame.
    pub fn open_frame(
        &mut self,
        nonce: &[u8; 24],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let expected_seq = self.rx_seq;
        let msg_seq = u64::from_le_bytes(nonce[0..8].try_into().unwrap());
        if msg_seq != expected_seq {
            return Err(CryptoError::AuthFailed);
        }
        self.rx_seq = self.rx_seq.checked_add(1).ok_or(CryptoError::AuthFailed)?;

        let mut aad = [0u8; 14];
        aad[0..6].copy_from_slice(P2P_PROTOCOL_MAGIC);
        aad[6..14].copy_from_slice(&expected_seq.to_le_bytes());

        let cipher =
            XChaCha20Poly1305::new_from_slice(&self.rx_key).map_err(|_| CryptoError::AuthFailed)?;
        let pt = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthFailed)?;
        Ok(Zeroizing::new(pt))
    }
}

/// Deterministic 6-digit Short Authentication String (SAS) shared across CachyOS & Android UI.
/// Matches `ai.meshvault.p2p.P2pPairingCodec.computeSasDigits`.
pub fn compute_sas_digits(vault_id_str: &str, vk_hex_a: &str, vk_hex_b: &str) -> String {
    let a = vk_hex_a.to_ascii_lowercase();
    let b = vk_hex_b.to_ascii_lowercase();
    let (first, second) = if a <= b { (a, b) } else { (b, a) };

    let mut hasher = Sha256::new();
    hasher.update(b"MVP2P-SAS-V1:");
    hasher.update(vault_id_str.to_ascii_lowercase().as_bytes());
    hasher.update(b":");
    hasher.update(first.as_bytes());
    hasher.update(b":");
    hasher.update(second.as_bytes());
    let digest = hasher.finalize();

    let num = ((u32::from(digest[0]) & 0x7F) << 24)
        | (u32::from(digest[1]) << 16)
        | (u32::from(digest[2]) << 8)
        | u32::from(digest[3]);
    let six = num % 1_000_000;
    format!("{:03} {:03}", six / 1000, six % 1000)
}

fn initiator_hello_bytes(
    vault_id: &[u8; 16],
    device_id: &[u8; 16],
    eph_pub: &[u8; 32],
    nonce: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 7 + 16 + 16 + 32 + 32);
    out.extend_from_slice(P2P_PROTOCOL_MAGIC);
    out.extend_from_slice(b":HELLO:");
    out.extend_from_slice(vault_id);
    out.extend_from_slice(device_id);
    out.extend_from_slice(eph_pub);
    out.extend_from_slice(nonce);
    out
}

fn transcript_hash(
    vault_id: &[u8; 16],
    dev_i: &[u8; 16],
    eph_i: &[u8; 32],
    nonce_i: &[u8; 32],
    dev_r: &[u8; 16],
    eph_r: &[u8; 32],
    nonce_r: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(P2P_PROTOCOL_MAGIC);
    h.update(b":TRANSCRIPT:");
    h.update(vault_id);
    h.update(dev_i);
    h.update(eph_i);
    h.update(nonce_i);
    h.update(dev_r);
    h.update(eph_r);
    h.update(nonce_r);
    *h.finalize().as_bytes()
}

fn transcript_tag_input(role: &[u8], transcript: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(role.len() + 1 + 32);
    out.extend_from_slice(role);
    out.push(b':');
    out.extend_from_slice(transcript);
    out
}

fn derive_session_keys(
    ecdh_secret: &[u8; 32],
    k_p2p_psk: &[u8; 32],
    transcript: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[0..32].copy_from_slice(ecdh_secret);
    ikm[32..64].copy_from_slice(k_p2p_psk);

    let hk = Hkdf::<Sha512>::new(Some(transcript), ikm.as_ref());
    let mut k_i2r = [0u8; 32];
    let mut k_r2i = [0u8; 32];
    hk.expand(b"mv:v1:p2p:i2r", &mut k_i2r)
        .map_err(|_| CryptoError::HkdfInvalidLength)?;
    hk.expand(b"mv:v1:p2p:r2i", &mut k_r2i)
        .map_err(|_| CryptoError::HkdfInvalidLength)?;
    Ok((k_i2r, k_r2i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_ed25519_psk_p2p_handshake_and_anti_replay() {
        let vault_id = [0x42u8; 16];
        let dev_a = [0x01u8; 16];
        let dev_b = [0x02u8; 16];
        let key_a = DeviceSigningKey::generate().unwrap();
        let key_b = DeviceSigningKey::generate().unwrap();
        let psk = [0x99u8; 32];

        let (init_state, hello) = P2pInitiatorState::start(vault_id, dev_a, &key_a, &psk).unwrap();
        let (resp_pending, resp_hello) = P2pResponderPending::accept(
            &vault_id,
            &dev_b,
            &key_b,
            &psk,
            &hello,
            &key_a.verifying_key_bytes(),
        )
        .unwrap();

        let (mut sess_a, finish) = init_state
            .finish(&resp_hello, &key_b.verifying_key_bytes(), &key_a, &psk)
            .unwrap();
        let mut sess_b = resp_pending
            .verify_finish(&finish, &key_a.verifying_key_bytes(), &psk)
            .unwrap();

        let (nonce, ct) = sess_a.seal_frame(b"hello cachyos").unwrap();
        let pt = sess_b.open_frame(&nonce, &ct).unwrap();
        assert_eq!(pt.as_slice(), b"hello cachyos");

        // Replaying the same frame must be rejected!
        assert!(sess_b.open_frame(&nonce, &ct).is_err());

        // Symmetric SAS must match
        let v_str = "7b9c1f2e-3a4b-5c6d-8e9f-0a1b2c3d4e5f";
        let vk_a = hex::encode(key_a.verifying_key_bytes());
        let vk_b = hex::encode(key_b.verifying_key_bytes());
        assert_eq!(
            compute_sas_digits(v_str, &vk_a, &vk_b),
            compute_sas_digits(v_str, &vk_b, &vk_a)
        );
    }
}
