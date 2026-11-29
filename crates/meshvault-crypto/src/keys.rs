use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, Result};

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| CryptoError::RandomFailure(e.to_string()))?;
    Ok(buf)
}

/// Argon2id parameters stored in the unencrypted vault header.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Argon2Params {
    pub const fn desktop_default() -> Self {
        Self {
            memory_kib: 65_536, // 64 MiB
            iterations: 3,
            parallelism: 4,
        }
    }

    pub const fn mobile_default() -> Self {
        Self {
            memory_kib: 32_768, // 32 MiB
            iterations: 4,
            parallelism: 2,
        }
    }

    pub const fn fast_test() -> Self {
        Self {
            memory_kib: 1024,
            iterations: 2,
            parallelism: 2,
        }
    }
}

/// 256-bit Key Encryption Key derived from Master Password (+ optional hardware/keyfile secret).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKek([u8; 32]);

impl MasterKek {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// 256-bit independent Vault Root Key. Changing Master Password only re-wraps this key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultRootKey([u8; 32]);

impl VaultRootKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes::<32>()?))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn derive_subkeys(&self, vault_id: &[u8; 16]) -> Result<VaultSubkeys> {
        VaultSubkeys::derive(self, vault_id)
    }
}

/// Domain-separated subkeys derived via HKDF-SHA512 from VaultRootKey.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultSubkeys {
    pub k_vault_db: [u8; 32],
    pub k_media_master: [u8; 32],
    pub k_dedup: [u8; 32],
    pub k_cdc_seed: [u8; 32],
    pub k_pack_index: [u8; 32],
    pub k_snapshot: [u8; 32],
    pub k_cloud_escrow: [u8; 32],
    pub k_p2p_psk: [u8; 32],
}

impl VaultSubkeys {
    pub fn derive(root_key: &VaultRootKey, vault_id: &[u8; 16]) -> Result<Self> {
        let hk = Hkdf::<Sha512>::new(Some(vault_id), root_key.as_bytes());

        let expand32 = |info: &[u8]| -> Result<[u8; 32]> {
            let mut okm = [0u8; 32];
            hk.expand(info, &mut okm)
                .map_err(|_| CryptoError::HkdfInvalidLength)?;
            Ok(okm)
        };

        Ok(Self {
            k_vault_db: expand32(b"mv:v1:vault_db")?,
            k_media_master: expand32(b"mv:v1:media_master")?,
            k_dedup: expand32(b"mv:v1:dedup_hash")?,
            k_cdc_seed: expand32(b"mv:v1:cdc_seed")?,
            k_pack_index: expand32(b"mv:v1:pack_index")?,
            k_snapshot: expand32(b"mv:v1:snapshot_aead")?,
            k_cloud_escrow: expand32(b"mv:v1:cloud_escrow")?,
            k_p2p_psk: expand32(b"mv:v1:p2p_psk")?,
        })
    }

    /// Derive a unique 256-bit key for an individual media asset.
    pub fn derive_file_key(&self, asset_id: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
        let hk = Hkdf::<Sha512>::new(Some(asset_id), &self.k_media_master);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(b"mv:v1:file_key", out.as_mut())
            .map_err(|_| CryptoError::HkdfInvalidLength)?;
        Ok(out)
    }

    /// Extract 64-bit FastCDC Gear-table permutation seed.
    pub fn cdc_seed_u64(&self) -> u64 {
        u64::from_le_bytes(self.k_cdc_seed[0..8].try_into().unwrap_or([0u8; 8]))
    }
}

/// Derive MasterKek using Argon2id v19.
/// When an optional 32-byte hardware/keyfile secret is supplied, mixes it using keyed BLAKE3.
pub fn derive_master_kek(
    password: &[u8],
    salt: &[u8],
    optional_hardware_secret: Option<&[u8; 32]>,
    params: Argon2Params,
) -> Result<MasterKek> {
    if salt.len() < 16 {
        return Err(CryptoError::KdfFailed("salt must be >= 16 bytes".into()));
    }

    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut out = [0u8; 32];
    match optional_hardware_secret {
        None => {
            argon2
                .hash_password_into(password, salt, &mut out)
                .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
        }
        Some(hw_secret) => {
            const IKM_DOMAIN_KEY: &[u8; 32] = b"meshvault:v1:password+hw_binding";
            let mut hasher = blake3::Hasher::new_keyed(IKM_DOMAIN_KEY);
            hasher.update(password);
            hasher.update(&[0x00]);
            hasher.update(hw_secret);
            let combined = Zeroizing::new(*hasher.finalize().as_bytes());
            argon2
                .hash_password_into(combined.as_ref(), salt, &mut out)
                .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
        }
    }

    Ok(MasterKek(out))
}

/// Encrypted key wrapper stored in vault header (supports master password, recovery key, biometric KEK).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyEnvelope {
    pub label: String,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl KeyEnvelope {
    fn build_aad(vault_id: &[u8; 16], label: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(5 + 16 + label.len());
        aad.extend_from_slice(b"MVKE\x01");
        aad.extend_from_slice(vault_id);
        aad.extend_from_slice(label.as_bytes());
        aad
    }

    pub fn wrap(
        wrapping_key: &[u8; 32],
        vault_id: &[u8; 16],
        label: impl Into<String>,
        root_key: &VaultRootKey,
    ) -> Result<Self> {
        let label = label.into();
        let nonce_bytes = random_bytes::<24>()?;
        let cipher = XChaCha20Poly1305::new_from_slice(wrapping_key)
            .map_err(|_| CryptoError::EncryptFailed)?;
        let aad = Self::build_aad(vault_id, &label);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: root_key.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;

        Ok(Self {
            label,
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    pub fn unwrap(&self, wrapping_key: &[u8; 32], vault_id: &[u8; 16]) -> Result<VaultRootKey> {
        let cipher =
            XChaCha20Poly1305::new_from_slice(wrapping_key).map_err(|_| CryptoError::AuthFailed)?;
        let aad = Self::build_aad(vault_id, &self.label);
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&self.nonce),
                    Payload {
                        msg: &self.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::AuthFailed)?,
        );
        if pt.len() != 32 {
            return Err(CryptoError::MalformedEnvelope(
                "unwrapped root key must be 32 bytes".into(),
            ));
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&pt);
        Ok(VaultRootKey(raw))
    }
}

/// 256-bit Recovery Key formatted as human-verifiable grouped Base32 with 16-bit BLAKE3 checksum.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; 32]);

const BASE32_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

impl RecoveryKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes::<32>()?))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode as 11 groups of 5 Crockford Base32 chars (`MV1-XXXXX-XXXXX-...`, 34 bytes w/ 2-byte checksum).
    pub fn to_recovery_code(&self) -> String {
        let checksum = blake3::hash(&self.0);
        let mut payload = Zeroizing::new([0u8; 34]);
        payload[..32].copy_from_slice(&self.0);
        payload[32..34].copy_from_slice(&checksum.as_bytes()[..2]);

        let mut bits: u64 = 0;
        let mut bit_count: usize = 0;
        let mut encoded = String::with_capacity(55);
        for &b in payload.iter() {
            bits = (bits << 8) | u64::from(b);
            bit_count += 8;
            while bit_count >= 5 {
                bit_count -= 5;
                let idx = ((bits >> bit_count) & 0x1F) as usize;
                encoded.push(BASE32_ALPHABET[idx] as char);
            }
        }
        if bit_count > 0 {
            let idx = ((bits << (5 - bit_count)) & 0x1F) as usize;
            encoded.push(BASE32_ALPHABET[idx] as char);
        }

        let mut formatted = String::from("MV1");
        for chunk in encoded.as_bytes().chunks(5) {
            formatted.push('-');
            formatted.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        }
        formatted
    }

    pub fn from_recovery_code(code: &str) -> Result<Self> {
        let trimmed = code.trim().to_ascii_uppercase();
        let body = trimmed
            .strip_prefix("MV1-")
            .ok_or(CryptoError::InvalidRecoveryKey)?;
        let clean: String = body.chars().filter(|&c| c != '-' && c != ' ').collect();
        if clean.len() != 55 {
            return Err(CryptoError::InvalidRecoveryKey);
        }

        let mut bits: u64 = 0;
        let mut bit_count: usize = 0;
        let mut raw = Zeroizing::new(Vec::with_capacity(35));
        for ch in clean.bytes() {
            let val = match ch {
                b'O' => 0,
                b'I' | b'L' => 1,
                _ => BASE32_ALPHABET
                    .iter()
                    .position(|&x| x == ch)
                    .ok_or(CryptoError::InvalidRecoveryKey)?,
            };
            bits = (bits << 5) | (val as u64);
            bit_count += 5;
            if bit_count >= 8 {
                bit_count -= 8;
                raw.push(((bits >> bit_count) & 0xFF) as u8);
            }
        }
        if raw.len() != 34 {
            return Err(CryptoError::InvalidRecoveryKey);
        }
        if bit_count > 0 && (bits & ((1u64 << bit_count) - 1)) != 0 {
            return Err(CryptoError::InvalidRecoveryKey);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw[..32]);
        let expected_chk = blake3::hash(&key);
        if subtle::ConstantTimeEq::ct_eq(&raw[32..34], &expected_chk.as_bytes()[..2]).unwrap_u8()
            != 1
        {
            return Err(CryptoError::InvalidRecoveryKey);
        }
        Ok(Self(key))
    }
}

/// Generate a high-entropy CSPRNG password with unbiased rejection sampling.
pub fn generate_secure_password(length: usize, include_symbols: bool) -> Result<String> {
    let clamped_len = length.clamp(8, 128);
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";

    let mut alphabet = Vec::with_capacity(96);
    alphabet.extend_from_slice(UPPER);
    alphabet.extend_from_slice(LOWER);
    alphabet.extend_from_slice(DIGITS);
    if include_symbols {
        alphabet.extend_from_slice(SYMBOLS);
    }

    let sample_char = |pool: &[u8]| -> Result<u8> {
        let limit = (256usize / pool.len()) * pool.len();
        loop {
            let b = random_bytes::<1>()?[0] as usize;
            if b < limit {
                return Ok(pool[b % pool.len()]);
            }
        }
    };

    let mut chars = Vec::with_capacity(clamped_len);
    chars.push(sample_char(UPPER)?);
    chars.push(sample_char(LOWER)?);
    chars.push(sample_char(DIGITS)?);
    if include_symbols {
        chars.push(sample_char(SYMBOLS)?);
    }
    while chars.len() < clamped_len {
        chars.push(sample_char(&alphabet)?);
    }

    // Fisher-Yates shuffle using CSPRNG
    for i in (1..chars.len()).rev() {
        let range = i + 1;
        let limit = (256usize / range) * range;
        let j = loop {
            let b = random_bytes::<1>()?[0] as usize;
            if b < limit {
                break b % range;
            }
        };
        chars.swap(i, j);
    }

    Ok(String::from_utf8(chars).unwrap_or_default())
}

const PASSPHRASE_WORDS_RAW: &str = "\
amber anchor apple apricot arctic arrow atlas aurora \
autumn badger bamboo beacon berry bison blade bloom \
breeze bridge bronze brook canyon carbon cedar cherry \
cinder cipher citadel cloud clover cobalt comet compass \
copper coral cosmos crater creek crimson crystal cypress \
dagger dawn delta desert diamond dolphin dragon drift \
eagle echo eclipse ember emerald falcon feather fern \
field fjord flame flint forest forge fossil frost \
galaxy garnet geyser glacier granite griffin harbor harvest \
haven hazel helium horizon hunter indigo iris island \
ivory jade jaguar jasper juniper karma kestrel keystone \
lagoon lantern larch laser laurel lava lemon leopard \
lichen light lilac linden lotus lunar lynx magnet \
maple marble meadow mercury meteor mirage monarch moon \
moss mountain nebula nectar needle neon nickel nimbus \
north nova oak oasis obsidian ocean olive omega \
onyx opal orbit orchid orion osprey otter oxide \
palace panther paradox pebble pelican pepper phantom phoenix \
pine pioneer planet plasma platinum plume polar poplar \
portal prism pulsar puma pyramid python quantum quartz \
quiver radar radius raven redwood reef relic ridge \
ripple river rocket ruby sable saffron sage sapphire \
saturn scarlet sculpt sequoia shadow shield shimmer sierra \
signal silver skyline slate solar solstice sonar spark \
spectrum sphere spruce starlight stealth stone storm stratus \
stream summit sunbeam sunset surge swift symbol sycamore \
talon tangerine temple terra thistle thunder tiger timber \
titanium topaz torch torrent trail trident tundra tunnel \
turbine twilight typhoon umbra uranium valley vector velvet \
venture vertex violet viper vista vortex walnut warden \
whisper willow winter wolf zenith zephyr zinc zircon";

/// Generate an unbiased Diceware-style memorable passphrase (`word-word-word-word-42`).
pub fn generate_passphrase(word_count: usize, separator: &str) -> Result<String> {
    let words: Vec<&str> = PASSPHRASE_WORDS_RAW.split_ascii_whitespace().collect();
    let count = word_count.clamp(3, 10);
    let len = words.len();
    let limit = (65_536usize / len) * len;
    let mut picked = Vec::with_capacity(count + 1);
    for _ in 0..count {
        let idx = loop {
            let b = random_bytes::<2>()?;
            let val = u16::from_le_bytes(b) as usize;
            if val < limit {
                break val % len;
            }
        };
        picked.push(words[idx].to_string());
    }
    let num = loop {
        let b = random_bytes::<1>()?[0];
        if b < 180 {
            break (b % 90) + 10;
        }
    };
    picked.push(num.to_string());
    Ok(picked.join(separator))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_passphrase_with_words_and_digits() {
        let phrase = generate_passphrase(5, "-").unwrap();
        let parts: Vec<&str> = phrase.split('-').collect();
        assert_eq!(parts.len(), 6);
        let tail = parts[5].parse::<u32>().unwrap();
        assert!((10..=99).contains(&tail));
    }
}
