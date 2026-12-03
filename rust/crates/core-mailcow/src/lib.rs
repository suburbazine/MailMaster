//! First-class Mailcow REST API v1 adapter & Auto-Discovery engine.
//!
//! Supports:
//! - One-step auto-discovery from a Mailcow hostname (e.g., `mail.xtremission.com`)
//! - Live endpoint diagnostics (HTTPS 443, IMAPS 993, SMTPS 465, ManageSieve 4190)
//! - Quarantine Center (`/api/v1/get/quarantine/all`, release, whitelist, delete)
//! - Rspamd History & Symbol inspection (`/api/v1/get/logs/rspamd-history/50`)
//! - Alias & temporary `spamalias` management (`/api/v1/get/alias/all`, `/api/v1/add/alias`, `/api/v1/add/time_limited_alias`)

use core_protocols::{imap, probe_managesieve, smtp, tls};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MailcowError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Mailcow API returned status {status}: {body}")]
    ApiError { status: u16, body: String },
    #[error("Mailcow API key is not configured for this account")]
    MissingApiKey,
    #[error("invalid Mailcow base URL: {0}")]
    InvalidUrl(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailcowDiscoveredConfig {
    pub hostname: String,
    pub base_url: String,
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_tls_mode: String,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_tls_mode: String,
    pub sieve_host: String,
    pub sieve_port: u16,
    pub caldav_url: String,
    pub carddav_url: String,
    pub trusted_authserv_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailcowDiagnostics {
    pub hostname: String,
    pub https_ok: bool,
    pub https_server_header: Option<String>,
    pub imap_probe: imap::ImapProbeResult,
    pub smtp_probe: smtp::SmtpProbeResult,
    pub sieve_probe: core_protocols::SieveProbeResult,
    pub leaf_cert_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub sender: String,
    pub recipient: String,
    pub subject: String,
    pub score: f64,
    pub action: String,
    pub created: String,
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailcowAlias {
    pub id: i64,
    pub address: String,
    pub goto: String,
    pub active: bool,
    pub public_comment: Option<String>,
    pub is_temp: bool,
    pub validity: Option<i64>,
    pub permanent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RspamdLogEntry {
    pub time: i64,
    pub subject: String,
    pub sender_smtp: String,
    pub score: f64,
    pub required_score: f64,
    pub action: String,
    pub symbols: Vec<String>,
}

/// Derive all standard Mailcow endpoints from a single server hostname and user email.
pub fn discover_mailcow_endpoints(hostname: &str, email: &str) -> MailcowDiscoveredConfig {
    let clean_host = hostname
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let encoded_email = email.trim();
    MailcowDiscoveredConfig {
        hostname: clean_host.clone(),
        base_url: format!("https://{clean_host}"),
        imap_host: clean_host.clone(),
        imap_port: 993,
        imap_tls_mode: "implicit_tls".into(),
        smtp_host: clean_host.clone(),
        smtp_port: 465,
        smtp_tls_mode: "implicit_tls".into(),
        sieve_host: clean_host.clone(),
        sieve_port: 4190,
        caldav_url: format!("https://{clean_host}/SOGo/dav/{encoded_email}/Calendar/"),
        carddav_url: format!("https://{clean_host}/SOGo/dav/{encoded_email}/Contacts/"),
        trusted_authserv_id: clean_host,
    }
}

/// Run parallel live diagnostics against a Mailcow server (HTTPS 443, IMAPS 993, SMTPS 465, ManageSieve 4190).
pub async fn run_live_diagnostics(
    hostname: &str,
    username: Option<&str>,
    password: Option<&str>,
    pinned_cert_sha256: Option<String>,
) -> MailcowDiagnostics {
    tls::ensure_crypto_provider();
    let clean_host = hostname
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');

    let https_fut = async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build();
        match client {
            Ok(c) => match c.get(format!("https://{clean_host}/")).send().await {
                Ok(resp) => {
                    let hdr = resp
                        .headers()
                        .get("server")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_owned());
                    (resp.status().is_success() || resp.status().is_redirection(), hdr)
                }
                Err(_) => (false, None),
            },
            Err(_) => (false, None),
        }
    };

    let (https_res, imap_probe, smtp_probe, sieve_probe) = tokio::join!(
        https_fut,
        imap::probe_imap(clean_host, 993, username, password, pinned_cert_sha256.clone()),
        smtp::probe_smtps_465(clean_host, 465, pinned_cert_sha256),
        probe_managesieve(clean_host, 4190),
    );

    let leaf_cert_sha256 = imap_probe
        .tls
        .as_ref()
        .or(smtp_probe.tls.as_ref())
        .map(|t| t.leaf_cert_sha256.clone());

    MailcowDiagnostics {
        hostname: clean_host.to_owned(),
        https_ok: https_res.0,
        https_server_header: https_res.1,
        imap_probe,
        smtp_probe,
        sieve_probe,
        leaf_cert_sha256,
    }
}

#[derive(Debug, Clone)]
enum MailcowAuth {
    /// Traditional Mailcow admin API key (`X-API-Key` against `/api/v1/...`).
    ApiKey(String),
    /// Per-mailbox OAuth2 Bearer token (`Authorization: Bearer` against `/mailmaster-user-api/v1/...`).
    OAuthBearer(String),
}

/// Authenticated Mailcow REST API client supporting both:
/// - Zero-key per-mailbox OAuth2 Bearer auth (`/mailmaster-user-api/v1/...`), and
/// - Optional Mailcow admin `X-API-Key` auth (`/api/v1/...`).
pub struct MailcowApiClient {
    base_url: String,
    auth: MailcowAuth,
    http: reqwest::Client,
}

impl MailcowApiClient {
    pub fn new(base_url: &str, api_key: &str) -> Result<Self, MailcowError> {
        if api_key.trim().is_empty() {
            return Err(MailcowError::MissingApiKey);
        }
        Self::with_auth(base_url, MailcowAuth::ApiKey(api_key.trim().to_owned()))
    }

    pub fn new_oauth(base_url: &str, access_token: &str) -> Result<Self, MailcowError> {
        if access_token.trim().is_empty() {
            return Err(MailcowError::MissingApiKey);
        }
        Self::with_auth(
            base_url,
            MailcowAuth::OAuthBearer(access_token.trim().to_owned()),
        )
    }

    fn with_auth(base_url: &str, auth: MailcowAuth) -> Result<Self, MailcowError> {
        tls::ensure_crypto_provider();
        let clean = base_url.trim().trim_end_matches('/').to_owned();
        if !clean.starts_with("https://") {
            return Err(MailcowError::InvalidUrl(
                "Mailcow API requires HTTPS (plaintext HTTP is forbidden)".into(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("MailMaster/0.2 (com.xtremission.mailmaster)")
            .build()?;
        Ok(Self {
            base_url: clean,
            auth,
            http,
        })
    }

    pub fn is_oauth_user_scoped(&self) -> bool {
        matches!(self.auth, MailcowAuth::OAuthBearer(_))
    }

    fn endpoint_url(&self, path: &str) -> String {
        let prefix = match self.auth {
            MailcowAuth::ApiKey(_) => "api/v1",
            MailcowAuth::OAuthBearer(_) => "mailmaster-user-api/v1",
        };
        format!("{}/{prefix}/{}", self.base_url, path.trim_start_matches('/'))
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.auth {
            MailcowAuth::ApiKey(k) => req.header("X-API-Key", k),
            MailcowAuth::OAuthBearer(tok) => req.bearer_auth(tok),
        }
    }

    async fn get_json(&self, path: &str) -> Result<serde_json::Value, MailcowError> {
        let url = self.endpoint_url(path);
        let resp = self
            .apply_auth(self.http.get(&url).header("Accept", "application/json"))
            .send()
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(MailcowError::ApiError { status, body: text });
        }
        serde_json::from_str(&text).map_err(|e| MailcowError::ApiError {
            status,
            body: format!("Invalid JSON from Mailcow: {e}"),
        })
    }

    async fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, MailcowError> {
        let url = self.endpoint_url(path);
        let resp = self
            .apply_auth(self.http.post(&url).header("Accept", "application/json"))
            .json(body)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(MailcowError::ApiError { status, body: text });
        }
        serde_json::from_str(&text).map_err(|e| MailcowError::ApiError {
            status,
            body: format!("Invalid JSON from Mailcow: {e}"),
        })
    }

    /// List quarantined messages held by Mailcow/Rspamd.
    pub async fn list_quarantine(&self) -> Result<Vec<QuarantineItem>, MailcowError> {
        let val = self.get_json("get/quarantine/all").await?;
        let Some(arr) = val.as_array() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for item in arr {
            let symbols = item
                .get("symbols")
                .and_then(|s| s.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.get("name").and_then(|n| n.as_str()).map(|s| s.to_owned()))
                        .collect()
                })
                .unwrap_or_default();
            out.push(QuarantineItem {
                id: item.get("id").map(val_to_string).unwrap_or_default(),
                sender: item.get("sender").and_then(|v| v.as_str()).unwrap_or("").into(),
                recipient: item.get("rcpt").and_then(|v| v.as_str()).unwrap_or("").into(),
                subject: item.get("subject").and_then(|v| v.as_str()).unwrap_or("(No Subject)").into(),
                score: item.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0),
                action: item.get("action").and_then(|v| v.as_str()).unwrap_or("quarantine").into(),
                created: item.get("created").map(val_to_string).unwrap_or_default(),
                symbols,
            });
        }
        Ok(out)
    }

    /// Release, whitelist, or delete quarantined messages by Mailcow quarantine ID.
    pub async fn quarantine_action(&self, ids: &[String], action: &str) -> Result<String, MailcowError> {
        let norm = action.trim().to_ascii_lowercase();
        let path = if norm == "delete" {
            "delete/qitem"
        } else {
            "edit/qitem"
        };
        let mailcow_action = match norm.as_str() {
            "whitelist" => "whitelist",
            "learnspam" => "learnspam",
            _ => "deliver",
        };
        let payload = if path == "delete/qitem" {
            serde_json::json!(ids)
        } else {
            serde_json::json!({
                "items": ids,
                "attr": { "action": mailcow_action }
            })
        };
        let res = self.post_json(path, &payload).await?;
        Ok(res.to_string())
    }

    /// Fetch recent Rspamd history logs from Mailcow.
    pub async fn get_rspamd_history(&self, count: usize) -> Result<Vec<RspamdLogEntry>, MailcowError> {
        let val = self
            .get_json(&format!("get/logs/rspamd-history/{}", count.min(200)))
            .await?;
        let Some(arr) = val.as_array() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for item in arr {
            let symbols = item
                .get("symbols")
                .and_then(|s| s.as_object())
                .map(|m| m.keys().cloned().take(15).collect())
                .unwrap_or_default();
            out.push(RspamdLogEntry {
                time: item.get("unix_time").and_then(|v| v.as_i64()).unwrap_or(0),
                subject: item.get("subject").and_then(|v| v.as_str()).unwrap_or("").into(),
                sender_smtp: item.get("sender_smtp").and_then(|v| v.as_str()).unwrap_or("").into(),
                score: item.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0),
                required_score: item.get("required_score").and_then(|v| v.as_f64()).unwrap_or(15.0),
                action: item.get("action").and_then(|v| v.as_str()).unwrap_or("").into(),
                symbols,
            });
        }
        Ok(out)
    }

    /// List aliases & disposable `spamalias` addresses configured for the account/server.
    pub async fn list_aliases(&self) -> Result<Vec<MailcowAlias>, MailcowError> {
        let val = self.get_json("get/alias/all").await?;
        let Some(arr) = val.as_array() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for item in arr {
            let is_temp = item
                .get("is_temp")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let permanent = item
                .get("permanent")
                .and_then(|v| v.as_bool().or_else(|| v.as_i64().map(|n| n != 0)))
                .unwrap_or(!is_temp);
            out.push(MailcowAlias {
                id: item.get("id").and_then(|v| v.as_i64()).unwrap_or(0),
                address: item.get("address").and_then(|v| v.as_str()).unwrap_or("").into(),
                goto: item.get("goto").and_then(|v| v.as_str()).unwrap_or("").into(),
                active: item.get("active").and_then(|v| v.as_i64()).unwrap_or(0) != 0,
                public_comment: item
                    .get("public_comment")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_owned()),
                is_temp,
                validity: item.get("validity").and_then(|v| v.as_i64()),
                permanent,
            });
        }
        Ok(out)
    }

    /// Create a new permanent alias routing to `goto_mailbox`.
    pub async fn create_alias(
        &self,
        address: &str,
        goto_mailbox: &str,
        comment: &str,
    ) -> Result<String, MailcowError> {
        let payload = serde_json::json!({
            "active": "1",
            "address": address,
            "goto": goto_mailbox,
            "public_comment": comment,
        });
        let res = self.post_json("add/alias", &payload).await?;
        Ok(res.to_string())
    }

    /// Generate a disposable time-limited Mailcow `spamalias` address for `username`.
    pub async fn create_temp_alias(
        &self,
        username: &str,
        domain: &str,
        validity_hours: u32,
    ) -> Result<String, MailcowError> {
        let payload = serde_json::json!({
            "username": username,
            "domain": domain,
            "validity": validity_hours,
        });
        let res = self.post_json("add/time_limited_alias", &payload).await?;
        Ok(res.to_string())
    }

    /// Extend a disposable `spamalias` validity window or mark it permanent.
    pub async fn extend_temp_alias(
        &self,
        address: &str,
        validity_hours: u32,
        permanent: bool,
    ) -> Result<String, MailcowError> {
        let attr = if permanent {
            serde_json::json!({ "permanent": true })
        } else {
            serde_json::json!({ "validity": validity_hours.clamp(1, 87600) })
        };
        let payload = serde_json::json!({
            "items": [address.trim()],
            "attr": attr,
        });
        let res = self.post_json("edit/time_limited_alias", &payload).await?;
        Ok(res.to_string())
    }

    /// Delete a disposable `spamalias` address owned by the authenticated mailbox.
    pub async fn delete_temp_alias(&self, address: &str) -> Result<String, MailcowError> {
        let payload = serde_json::json!([address.trim()]);
        let res = self.post_json("delete/time_limited_alias", &payload).await?;
        Ok(res.to_string())
    }

    /// Add a sender (`user@evil.tld`) or entire domain (`*@evil.tld`) to a Mailcow mailbox
    /// Rspamd blacklist (`is_blacklist = true`) or whitelist (`is_blacklist = false`).
    pub async fn add_mailbox_policy(
        &self,
        mailbox: &str,
        is_blacklist: bool,
        object_from: &str,
    ) -> Result<String, MailcowError> {
        let cleaned = sanitize_mailcow_policy_pattern(object_from)?;
        let payload = serde_json::json!({
            "username": mailbox.trim(),
            "object_list": if is_blacklist { "bl" } else { "wl" },
            "object_from": cleaned,
        });
        let res = self.post_json("add/mailbox-policy", &payload).await?;
        Ok(res.to_string())
    }

    /// Add a sender or entire domain (`*@evil.tld`) to a Mailcow domain-wide Rspamd blacklist/whitelist,
    /// protecting every mailbox on the domain immediately.
    pub async fn add_domain_policy(
        &self,
        domain: &str,
        is_blacklist: bool,
        object_from: &str,
    ) -> Result<String, MailcowError> {
        let cleaned = sanitize_mailcow_policy_pattern(object_from)?;
        let payload = serde_json::json!({
            "domain": domain.trim().to_ascii_lowercase(),
            "object_list": if is_blacklist { "bl" } else { "wl" },
            "object_from": cleaned,
        });
        let res = self.post_json("add/domain-policy", &payload).await?;
        Ok(res.to_string())
    }
}

/// Enforce Mailcow's `functions.policy.inc.php` allowed pattern characters (`a-z0-9@_.-*`).
pub fn sanitize_mailcow_policy_pattern(raw: &str) -> Result<String, MailcowError> {
    let cleaned = raw.trim().to_ascii_lowercase();
    if cleaned.is_empty()
        || !cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '_' | '.' | '-' | '*'))
    {
        return Err(MailcowError::InvalidUrl(format!(
            "Invalid Mailcow policy pattern: '{raw}'"
        )));
    }
    Ok(cleaned)
}

fn val_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_mailcow_endpoints_correctly() {
        let cfg = discover_mailcow_endpoints("mail.xtremission.com", "user@example.com");
        assert_eq!(cfg.imap_port, 993);
        assert_eq!(cfg.smtp_port, 465);
        assert_eq!(
            cfg.caldav_url,
            "https://mail.xtremission.com/SOGo/dav/user@example.com/Calendar/"
        );

        let api_client = MailcowApiClient::new("https://mail.example.com/", "key-123").unwrap();
        assert!(!api_client.is_oauth_user_scoped());
        assert_eq!(
            api_client.endpoint_url("get/quarantine/all"),
            "https://mail.example.com/api/v1/get/quarantine/all"
        );

        let oauth_client =
            MailcowApiClient::new_oauth("https://mail.example.com/", "tok-123").unwrap();
        assert!(oauth_client.is_oauth_user_scoped());
        assert_eq!(
            oauth_client.endpoint_url("get/quarantine/all"),
            "https://mail.example.com/mailmaster-user-api/v1/get/quarantine/all"
        );
    }

    #[tokio::test]
    async fn live_mailcow_diagnostics_when_env_set() {
        let Ok(host) = std::env::var("MAILMASTER_LIVE_MAILCOW_HOST") else {
            return;
        };
        let host = host.trim();
        if host.is_empty() {
            return;
        }
        let diag = run_live_diagnostics(host, None, None, None).await;
        println!(
            "LIVE {host} -> https_ok={} imap_ok={} smtp_ok={} banner={:?} tls={:?} cert_sha256={:?} sieve_reachable={}",
            diag.https_ok,
            diag.imap_probe.ok,
            diag.smtp_probe.ok,
            diag.smtp_probe.banner,
            diag.imap_probe.tls.as_ref().map(|t| &t.protocol_version),
            diag.leaf_cert_sha256,
            diag.sieve_probe.reachable
        );
        assert!(diag.https_ok, "Mailcow HTTPS 443 should be reachable");
        assert!(diag.imap_probe.ok, "Mailcow IMAPS 993 TLS should succeed");
        assert!(diag.smtp_probe.ok, "Mailcow SMTPS 465 TLS + clean EHLO should succeed");
        assert!(
            diag.leaf_cert_sha256.as_ref().is_some_and(|s| s.len() == 64),
            "Should capture valid 64-char SHA-256 leaf cert fingerprint"
        );
    }
}
