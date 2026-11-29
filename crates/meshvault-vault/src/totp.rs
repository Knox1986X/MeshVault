use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::error::{Result, VaultError};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret_base32: String,
    pub period: u64,
    pub digits: u32,
    pub algorithm: TotpAlgorithm,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            secret_base32: String::new(),
            period: 30,
            digits: 6,
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let clean: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.is_empty() {
        return Err(VaultError::InvalidTotp("empty base32 secret".into()));
    }
    let mut out = Vec::with_capacity((clean.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for ch in clean.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => 26 + (ch - b'2'),
            _ => {
                return Err(VaultError::InvalidTotp(format!(
                    "invalid base32 char '{}'",
                    ch as char
                )));
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn generate_totp_from_raw(
    secret: &[u8],
    unix_seconds: u64,
    period: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> Result<TotpCode> {
    if period == 0 || !(6..=8).contains(&digits) {
        return Err(VaultError::InvalidTotp(
            "period must be >0 and digits 6..=8".into(),
        ));
    }
    let counter = unix_seconds / period;
    let msg = counter.to_be_bytes();

    let digest: Vec<u8> = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1>>::new_from_slice(secret)
                .map_err(|_| VaultError::InvalidTotp("invalid HMAC key".into()))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256>>::new_from_slice(secret)
                .map_err(|_| VaultError::InvalidTotp("invalid HMAC key".into()))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512>>::new_from_slice(secret)
                .map_err(|_| VaultError::InvalidTotp("invalid HMAC key".into()))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let modulo = 10u32.pow(digits);
    let code_num = binary % modulo;
    let code = format!("{:0width$}", code_num, width = digits as usize);
    let remaining_seconds = period - (unix_seconds % period);

    Ok(TotpCode {
        code,
        remaining_seconds,
        period,
    })
}

pub fn generate_totp(cfg: &TotpConfig, unix_seconds: u64) -> Result<TotpCode> {
    let secret = decode_base32(&cfg.secret_base32)?;
    generate_totp_from_raw(&secret, unix_seconds, cfg.period, cfg.digits, cfg.algorithm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector() {
        let code = generate_totp_from_raw(b"12345678901234567890", 59, 30, 8, TotpAlgorithm::Sha1)
            .unwrap();
        assert_eq!(code.code, "94287082");
    }

    #[test]
    fn base32_roundtrip() {
        // "JBSWY3DPEHPK3PXP" -> "Hello!\xde\xad\xbe\xef"
        let raw = decode_base32("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(raw, b"Hello!\xde\xad\xbe\xef");
    }
}
