use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crdt::{SecretEntry, SecretItemKind};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuditSeverity {
    Critical,
    Warning,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    pub entry_id: Uuid,
    pub title: String,
    pub severity: AuditSeverity,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultAuditReport {
    pub total_logins: usize,
    pub average_entropy_bits: f64,
    pub reused_groups: usize,
    pub weak_count: usize,
    pub missing_totp_count: usize,
    pub insecure_uri_count: usize,
    pub score: u8,
    pub findings: Vec<AuditFinding>,
}

/// Estimate conservative password strength in bits, penalizing repeats and keyboard/sequential runs.
pub fn estimate_password_entropy(pw: &str) -> f64 {
    if pw.is_empty() {
        return 0.0;
    }
    let has_lower = pw.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = pw.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = pw.bytes().any(|b| b.is_ascii_digit());
    let has_sym = pw.bytes().any(|b| !b.is_ascii_alphanumeric());

    let mut pool = 0u32;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_sym {
        pool += 33;
    }
    let unique_chars = pw.chars().collect::<HashSet<_>>().len().max(1) as f64;
    let raw_bits = (pw.chars().count() as f64) * (pool.max(1) as f64).log2();
    let diversity_ratio = (unique_chars / pw.chars().count() as f64).clamp(0.35, 1.0);
    let mut score = raw_bits * diversity_ratio;

    let lower = pw.to_ascii_lowercase();
    for common_seq in ["1234", "qwerty", "password", "admin", "abcd", "0000"] {
        if lower.contains(common_seq) {
            score *= 0.55;
            break;
        }
    }
    score
}

/// 100% offline security hygiene audit across passwords, TOTP coverage, and phishing-prone URIs.
pub fn audit_vault(entries: &[&SecretEntry]) -> VaultAuditReport {
    let mut findings = Vec::new();
    let mut pw_map: HashMap<[u8; 32], Vec<(Uuid, String)>> = HashMap::new();

    let logins: Vec<&SecretEntry> = entries
        .iter()
        .copied()
        .filter(|e| !e.deleted.value && e.kind == SecretItemKind::Login)
        .collect();

    let mut entropy_sum = 0.0;
    let mut weak_count = 0usize;
    let mut missing_totp_count = 0usize;
    let mut insecure_uri_count = 0usize;

    for entry in &logins {
        let pw = &entry.password.value;
        let bits = estimate_password_entropy(pw);
        entropy_sum += bits;

        if bits < 45.0 {
            weak_count += 1;
            findings.push(AuditFinding {
                entry_id: entry.id,
                title: entry.title.value.clone(),
                severity: AuditSeverity::Critical,
                code: "WEAK_PASSWORD".into(),
                message: format!("Estimated entropy {:.1} bits (< 45 bits threshold)", bits),
            });
        }

        if !pw.is_empty() {
            let hash = *blake3::hash(pw.as_bytes()).as_bytes();
            pw_map
                .entry(hash)
                .or_default()
                .push((entry.id, entry.title.value.clone()));
        }

        if entry.totp.value.is_none() {
            missing_totp_count += 1;
            findings.push(AuditFinding {
                entry_id: entry.id,
                title: entry.title.value.clone(),
                severity: AuditSeverity::Info,
                code: "NO_TOTP".into(),
                message: "No 2FA/TOTP authenticator configured".into(),
            });
        }

        for rule in &entry.uris.value {
            let lower = rule.uri.trim().to_ascii_lowercase();
            if lower.starts_with("http://")
                && !lower.starts_with("http://localhost")
                && !lower.starts_with("http://127.0.0.1")
            {
                insecure_uri_count += 1;
                findings.push(AuditFinding {
                    entry_id: entry.id,
                    title: entry.title.value.clone(),
                    severity: AuditSeverity::Warning,
                    code: "INSECURE_HTTP_URI".into(),
                    message: format!("Cleartext HTTP URI detected: {}", rule.uri),
                });
            }
            if lower.contains("xn--") {
                findings.push(AuditFinding {
                    entry_id: entry.id,
                    title: entry.title.value.clone(),
                    severity: AuditSeverity::Warning,
                    code: "IDN_PUNYCODE_URI".into(),
                    message: format!(
                        "Punycode/homograph domain requires verification: {}",
                        rule.uri
                    ),
                });
            }
        }
    }

    let mut reused_groups = 0usize;
    for group in pw_map.values() {
        if group.len() > 1 {
            reused_groups += 1;
            let titles: Vec<String> = group.iter().map(|(_, t)| t.clone()).collect();
            for (id, title) in group {
                findings.push(AuditFinding {
                    entry_id: *id,
                    title: title.clone(),
                    severity: AuditSeverity::Critical,
                    code: "REUSED_PASSWORD".into(),
                    message: format!(
                        "Password shared across {} accounts ({})",
                        group.len(),
                        titles.join(", ")
                    ),
                });
            }
        }
    }

    let total_logins = logins.len();
    let average_entropy_bits = if total_logins == 0 {
        0.0
    } else {
        entropy_sum / total_logins as f64
    };

    let penalty = (weak_count * 15)
        + (reused_groups * 18)
        + (insecure_uri_count * 6)
        + (missing_totp_count * 2);
    let score = 100usize.saturating_sub(penalty).min(100) as u8;

    VaultAuditReport {
        total_logins,
        average_entropy_bits,
        reused_groups,
        weak_count,
        missing_totp_count,
        insecure_uri_count,
        score,
        findings,
    }
}
