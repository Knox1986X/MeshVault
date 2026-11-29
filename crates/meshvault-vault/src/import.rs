use std::collections::HashSet;

use uuid::Uuid;

use crate::{
    crdt::{LwwField, SecretEntry, UriMatchMode, UriRule},
    error::Result,
    store::VaultSession,
    totp::{TotpAlgorithm, TotpConfig, decode_base32},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvImportReport {
    pub imported_count: usize,
    pub skipped_count: usize,
}

fn percent_decode_simple(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex_slice = &raw[i + 1..i + 3];
            if let Ok(val) = u8::from_str_radix(hex_slice, 16) {
                out.push(val);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse an `otpauth://totp/...` URI or raw Base32 secret into a `TotpConfig`.
pub fn parse_totp_input(raw: &str) -> Option<(TotpConfig, Option<String>, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("otpauth://totp/") {
        let clean: String = trimmed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if decode_base32(&clean).is_ok() {
            let cfg = TotpConfig {
                secret_base32: clean,
                ..Default::default()
            };
            return Some((cfg, None, None));
        }
        return None;
    }

    let rest = &trimmed[15..];
    let (label_raw, query_raw) = rest.split_once('?').unwrap_or((rest, ""));
    let label_dec = percent_decode_simple(label_raw);
    let clean_opt = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_string())
    };
    let (label_issuer, label_account) = match label_dec.split_once(':') {
        Some((iss, acc)) => (clean_opt(iss), clean_opt(acc)),
        None => (None, clean_opt(&label_dec)),
    };

    let mut secret = None;
    let mut issuer = label_issuer;
    let mut period: u64 = 30;
    let mut digits: u32 = 6;
    let mut algorithm = TotpAlgorithm::Sha1;

    for pair in query_raw.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key_low = k.to_ascii_lowercase();
        let val_dec = percent_decode_simple(v);
        match key_low.as_str() {
            "secret" => {
                let clean: String = val_dec
                    .chars()
                    .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
                    .map(|c| c.to_ascii_uppercase())
                    .collect();
                if decode_base32(&clean).is_ok() {
                    secret = Some(clean);
                }
            }
            "issuer" => {
                let clean_iss = val_dec.trim().to_string();
                if !clean_iss.is_empty() {
                    issuer = Some(clean_iss);
                }
            }
            "period" => {
                let parsed = val_dec.trim().parse::<u64>().unwrap_or(0);
                if parsed > 0 {
                    period = parsed;
                }
            }
            "digits" => {
                let parsed = val_dec.trim().parse::<u32>().unwrap_or(0);
                if (6..=8).contains(&parsed) {
                    digits = parsed;
                }
            }
            "algorithm" => {
                algorithm = match val_dec.trim().to_ascii_uppercase().as_str() {
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => TotpAlgorithm::Sha1,
                };
            }
            _ => {}
        }
    }

    let secret_base32 = secret?;
    let cfg = TotpConfig {
        secret_base32,
        period,
        digits,
        algorithm,
    };
    Some((cfg, issuer, label_account))
}

/// RFC-4180 CSV parser supporting quoted commas, doubled quotes, and multiline fields.
fn parse_csv_rows(raw_input: &str) -> Vec<Vec<String>> {
    let stripped = raw_input.strip_prefix('\u{feff}');
    let text = stripped.unwrap_or(raw_input);
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;

    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if in_quotes {
            if ch == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    field.push('"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    row.push(field.trim().to_string());
                    field.clear();
                }
                '\r' => {
                    if i + 1 < chars.len() && chars[i + 1] == '\n' {
                        i += 1;
                    }
                    row.push(field.trim().to_string());
                    field.clear();
                    if row.iter().any(|c| !c.is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(field.trim().to_string());
                    field.clear();
                    if row.iter().any(|c| !c.is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(ch),
            }
        }
        i += 1;
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field.trim().to_string());
        if row.iter().any(|c| !c.is_empty()) {
            rows.push(row);
        }
    }
    rows
}

struct ColumnMap {
    title: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    url: Option<usize>,
    notes: Option<usize>,
    totp: Option<usize>,
    item_type: Option<usize>,
}

fn find_col(headers: &[String], candidates: &[&str]) -> Option<usize> {
    headers.iter().position(|h| {
        let low = h.trim().to_ascii_lowercase();
        candidates.contains(&low.as_str())
    })
}

const TITLE_COLS: &[&str] = &["name", "title", "service", "account"];
const USER_COLS: &[&str] = &["username", "login_username", "user", "login", "email"];
const PASS_COLS: &[&str] = &["password", "login_password", "pass"];
const URL_COLS: &[&str] = &["url", "login_uri", "uri", "website", "origin", "hostname"];
const NOTE_COLS: &[&str] = &["note", "notes", "extra", "comment"];
const TOTP_COLS: &[&str] = &["totp", "login_totp", "otp", "2fa"];
const TYPE_COLS: &[&str] = &["type", "kind"];

fn build_column_map(headers: &[String]) -> ColumnMap {
    ColumnMap {
        title: find_col(headers, TITLE_COLS),
        username: find_col(headers, USER_COLS),
        password: find_col(headers, PASS_COLS),
        url: find_col(headers, URL_COLS),
        notes: find_col(headers, NOTE_COLS),
        totp: find_col(headers, TOTP_COLS),
        item_type: find_col(headers, TYPE_COLS),
    }
}

fn cell_at(row: &[String], idx: Option<usize>) -> String {
    idx.and_then(|i| row.get(i))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn title_from_url(url: &str) -> String {
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim());
    let host = stripped.split(['/', '?', ':']).next().unwrap_or("");
    let clean = host.strip_prefix("www.").unwrap_or(host);
    if clean.is_empty() {
        "Imported Login".into()
    } else {
        clean.to_string()
    }
}

impl VaultSession {
    /// Import logins from Chrome, Firefox, Bitwarden, Proton Pass, or 1Password CSV text.
    pub fn import_passwords_csv(&mut self, csv_text: &str) -> Result<CsvImportReport> {
        let rows = parse_csv_rows(csv_text);
        if rows.len() < 2 {
            return Ok(CsvImportReport {
                imported_count: 0,
                skipped_count: 0,
            });
        }
        let cols = build_column_map(&rows[0]);
        let mut seen: HashSet<(String, String, String)> = self
            .state
            .active_secrets()
            .into_iter()
            .map(|s| {
                let uri = s
                    .uris
                    .value
                    .first()
                    .map(|u| u.uri.to_ascii_lowercase())
                    .unwrap_or_default();
                (
                    s.title.value.to_ascii_lowercase(),
                    s.username.value.to_ascii_lowercase(),
                    uri,
                )
            })
            .collect();

        let mut imported_count = 0usize;
        let mut skipped_count = 0usize;

        for row in &rows[1..] {
            let kind_str = cell_at(row, cols.item_type).to_ascii_lowercase();
            if kind_str == "note" || kind_str == "card" || kind_str == "identity" {
                skipped_count += 1;
                continue;
            }
            let username = cell_at(row, cols.username);
            let password = cell_at(row, cols.password);
            let url = cell_at(row, cols.url);
            let notes = cell_at(row, cols.notes);
            let raw_title = cell_at(row, cols.title);
            let title = if raw_title.is_empty() {
                title_from_url(&url)
            } else {
                raw_title
            };
            if password.is_empty() && username.is_empty() {
                skipped_count += 1;
                continue;
            }
            let dedup_key = (
                title.to_ascii_lowercase(),
                username.to_ascii_lowercase(),
                url.to_ascii_lowercase(),
            );
            if !seen.insert(dedup_key) {
                skipped_count += 1;
                continue;
            }

            let ts = self.next_timestamp();
            let uris = if url.is_empty() {
                Vec::new()
            } else {
                vec![UriRule {
                    uri: url,
                    match_mode: UriMatchMode::BaseDomain,
                }]
            };
            let id = Uuid::new_v4();
            let mut entry = SecretEntry::new_login(id, title, username, password, uris, ts);
            if !notes.is_empty() {
                entry.notes = LwwField::new(notes, ts);
            }
            let raw_totp = cell_at(row, cols.totp);
            if let Some((cfg, _, _)) = parse_totp_input(&raw_totp) {
                entry.totp = LwwField::new(Some(cfg), ts);
            }
            self.upsert_secret(entry)?;
            imported_count += 1;
        }

        Ok(CsvImportReport {
            imported_count,
            skipped_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshvault_crypto::keys::Argon2Params;
    use tempfile::tempdir;

    #[test]
    fn parses_otpauth_and_imports_chrome_and_bitwarden_csv() {
        let head = "otpauth://totp/GitHub:knox%40me";
        let tail = "?secret=jbswy3dpehpk3pxp&issuer=GitHub&digits=6&period=30";
        let otp_uri = format!("{head}{tail}");
        let parsed = parse_totp_input(&otp_uri).unwrap();
        assert_eq!(parsed.0.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.1.as_deref(), Some("GitHub"));
        assert_eq!(parsed.2.as_deref(), Some("knox@me"));

        let dir = tempdir().unwrap();
        let db = dir.path().join("csv.db");
        let params = Argon2Params::fast_test();
        let created = VaultSession::create(&db, b"ImportTest!Pass99", "CachyOS", params);
        let (mut sess, _) = created.unwrap();

        let csv = concat!(
            "\u{feff}folder,favorite,type,name,notes,fields,",
            "reprompt,login_uri,login_username,login_password,login_totp\n",
            ",0,login,GitHub,\"line1\nline2\",,0,https://github.com,knox,P@ss!98765,",
            "\"otpauth://totp/GitHub:knox?secret=JBSWY3DPEHPK3PXP\"\n",
            ",0,login,GitHub,, ,0,https://github.com,knox,P@ss!98765,\n",
            ",0,note,Secret Note,hi,,,,,\n"
        );
        let rep = sess.import_passwords_csv(csv).unwrap();
        assert_eq!(rep.imported_count, 1);
        assert_eq!(rep.skipped_count, 2);
        let items = sess.state.active_secrets();
        assert_eq!(items.len(), 1);
        assert!(items[0].totp.value.is_some());
        assert_eq!(items[0].notes.value, "line1\nline2");
    }
}
