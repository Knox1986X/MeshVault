use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    backend::{
        BackendCapabilities, BackendHealth, BlobReceipt, ProviderKind, RemoteObject,
        StorageBackend,
    },
    error::{Result, SyncError},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3Config {
    pub id: String,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub force_path_style: bool,
}

/// S3-compatible object storage backend with full AWS SigV4 signing (Backblaze B2, Cloudflare R2, MinIO, AWS S3).
pub struct S3Backend {
    cfg: S3Config,
    http: Client,
}

impl S3Backend {
    pub fn new(cfg: S3Config) -> Result<Self> {
        let http = Client::builder().timeout(Duration::from_secs(120)).build()?;
        Ok(Self { cfg, http })
    }

    fn full_key(&self, key: &str) -> String {
        let p = self.cfg.prefix.trim_matches('/');
        let k = key.trim_start_matches('/');
        if p.is_empty() {
            k.to_string()
        } else {
            format!("{p}/{k}")
        }
    }

    fn url_and_host(&self, object_key: &str, query: &str) -> (String, String, String) {
        let ep = self.cfg.endpoint.trim_end_matches('/');
        let host = ep
            .strip_prefix("https://")
            .or_else(|| ep.strip_prefix("http://"))
            .unwrap_or(ep)
            .split('/')
            .next()
            .unwrap_or(ep)
            .to_string();
        let encoded_key = object_key
            .split('/')
            .map(|seg| urlencoding::encode(seg).into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let canonical_uri = if encoded_key.is_empty() {
            format!("/{}", self.cfg.bucket)
        } else {
            format!("/{}/{}", self.cfg.bucket, encoded_key)
        };
        let url = if query.is_empty() {
            format!("{ep}{canonical_uri}")
        } else {
            format!("{ep}{canonical_uri}?{query}")
        };
        (url, host, canonical_uri)
    }

    fn sign_v4(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        host: &str,
        payload_sha256: &str,
    ) -> (String, String, String) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let (date_stamp, amz_date) = format_iso8601_utc(secs);

        let canonical_headers = format!(
            "host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_req = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

        let k_date = hmac_sha256(
            format!("AWS4{}", self.cfg.secret_access_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.cfg.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.cfg.access_key_id, scope, signed_headers, signature
        );
        (auth, amz_date, payload_sha256.to_string())
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn format_iso8601_utc(unix_secs: u64) -> (String, String) {
    // Civil date conversion from Howard Hinnant's algorithm
    let days = (unix_secs / 86400) as i64;
    let rem = unix_secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (date_stamp, amz_date)
}

#[async_trait]
impl StorageBackend for S3Backend {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn provider_kind(&self) -> ProviderKind {
        ProviderKind::S3
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_range_read: true,
            supports_resumable_upload: true,
            max_single_put_bytes: 5 * 1024 * 1024 * 1024,
            is_experimental: false,
            notes: "S3-compatible SigV4 backend (Backblaze B2, Cloudflare R2, MinIO, AWS S3)".into(),
        }
    }

    async fn put_blob(&self, key: &str, data: Bytes) -> Result<BlobReceipt> {
        let obj_key = self.full_key(key);
        let (url, host, uri) = self.url_and_host(&obj_key, "");
        let payload_hash = hex::encode(Sha256::digest(&data));
        let (auth, amz_date, sha_hdr) = self.sign_v4("PUT", &uri, "", &host, &payload_hash);
        let size = data.len() as u64;

        let resp = self
            .http
            .put(&url)
            .header("Host", &host)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", sha_hdr)
            .header("Authorization", auth)
            .body(data)
            .send()
            .await?;

        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        resp.error_for_status()?;
        Ok(BlobReceipt {
            backend_id: self.cfg.id.clone(),
            key: key.to_string(),
            size,
            etag,
        })
    }

    async fn get_blob(&self, key: &str) -> Result<Bytes> {
        let obj_key = self.full_key(key);
        let (url, host, uri) = self.url_and_host(&obj_key, "");
        let empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (auth, amz_date, sha_hdr) = self.sign_v4("GET", &uri, "", &host, empty_hash);

        let resp = self
            .http
            .get(&url)
            .header("Host", &host)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", sha_hdr)
            .header("Authorization", auth)
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(key.to_string()));
        }
        Ok(resp.error_for_status()?.bytes().await?)
    }

    async fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let obj_key = self.full_key(key);
        let (url, host, uri) = self.url_and_host(&obj_key, "");
        let empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (auth, amz_date, sha_hdr) = self.sign_v4("GET", &uri, "", &host, empty_hash);
        let range = format!("bytes={}-{}", offset, offset + len - 1);

        let resp = self
            .http
            .get(&url)
            .header("Host", &host)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", sha_hdr)
            .header("Authorization", auth)
            .header("Range", range)
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(key.to_string()));
        }
        Ok(resp.error_for_status()?.bytes().await?)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let full_pref = self.full_key(prefix);
        let query = format!(
            "list-type=2&prefix={}",
            urlencoding::encode(&full_pref)
        );
        let (url, host, uri) = self.url_and_host("", &query);
        let empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (auth, amz_date, sha_hdr) = self.sign_v4("GET", &uri, &query, &host, empty_hash);

        let xml = self
            .http
            .get(&url)
            .header("Host", &host)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", sha_hdr)
            .header("Authorization", auth)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        let strip = self.cfg.prefix.trim_matches('/');
        let mut out = Vec::new();
        for item in xml.split("<Contents>").skip(1) {
            let key = item
                .split("<Key>")
                .nth(1)
                .and_then(|s| s.split("</Key>").next())
                .unwrap_or("");
            let size = item
                .split("<Size>")
                .nth(1)
                .and_then(|s| s.split("</Size>").next())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let rel = if strip.is_empty() {
                key.to_string()
            } else {
                key.strip_prefix(strip)
                    .unwrap_or(key)
                    .trim_start_matches('/')
                    .to_string()
            };
            if !rel.is_empty() {
                out.push(RemoteObject {
                    key: rel,
                    size,
                    etag: None,
                });
            }
        }
        Ok(out)
    }

    async fn delete_blob(&self, key: &str) -> Result<()> {
        let obj_key = self.full_key(key);
        let (url, host, uri) = self.url_and_host(&obj_key, "");
        let empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let (auth, amz_date, sha_hdr) = self.sign_v4("DELETE", &uri, "", &host, empty_hash);

        let _ = self
            .http
            .delete(&url)
            .header("Host", &host)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", sha_hdr)
            .header("Authorization", auth)
            .send()
            .await?;
        Ok(())
    }

    async fn health_check(&self) -> Result<BackendHealth> {
        let started = Instant::now();
        let ok = self.list_prefix("snapshots/").await.is_ok();
        Ok(BackendHealth {
            backend_id: self.cfg.id.clone(),
            provider: ProviderKind::S3,
            ok,
            latency_ms: started.elapsed().as_millis() as u64,
            free_bytes: None,
            message: if ok {
                format!("S3 bucket '{}' accessible", self.cfg.bucket)
            } else {
                "S3 SigV4 probe failed".into()
            },
        })
    }
}
