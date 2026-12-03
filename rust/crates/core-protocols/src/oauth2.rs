//! Full OAuth2 / OIDC + PKCE (RFC 7636) client, local RFC 8252 loopback listener (PC),
//! token exchange/refresh, userinfo profile lookup, and XOAUTH2/OAUTHBEARER SASL payload builders.
//!
//! Supported portals:
//! - Google (Gmail / Google Workspace): `https://accounts.google.com/o/oauth2/v2/auth`,
//!   `https://oauth2.googleapis.com/token`, scope `https://mail.google.com/ openid email profile`
//! - Xtremission / Mailcow OAuth2 Portal: `https://<host>/oauth/authorize`,
//!   `https://<host>/oauth/token`, `https://<host>/oauth/profile`, scope `profile`
//! - Generic OIDC / Custom OAuth2 Portal (supports `/.well-known/openid-configuration` discovery)

use crate::tls;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use url::Url;

pub const ANDROID_OAUTH_REDIRECT_URI: &str = "com.xtremission.mailmaster:/oauth2redirect";
pub const XTREMISSION_OAUTH_CLIENT_ID: &str = "mailmaster-xtremission";
/// Primary desktop OAuth2 loopback port — intentionally outside IANA/Windows Hyper-V/WSL2
/// dynamic excluded port ranges (`49152–65535`) to avoid Windows `WSAEACCES (10013)` errors.
pub const XTREMISSION_DESKTOP_LOOPBACK_PORT: u16 = 38210;
/// Ordered desktop loopback fallback pool registered on `mail.xtremission.com` (`oauth_clients`).
pub const XTREMISSION_DESKTOP_LOOPBACK_PORTS: &[u16] = &[38210, 38211, 38212, 38213, 38214, 49210];
pub const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";
pub const GOOGLE_MAIL_SCOPES: &str = "https://mail.google.com/ openid email profile";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthProviderConfig {
    pub provider_id: String, // "google" | "xtremission" | "mailcow_oauth" | "custom_oidc"
    pub label: String,
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: Option<String>,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: String,
    pub redirect_uri: String,
    pub use_pkce: bool,
    pub sasl_mechanism: String, // "xoauth2" | "oauthbearer"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthBookmarkPreset {
    pub id: String,
    pub label: String,
    pub description: String,
    pub account_kind: String, // "oauth_google" | "mailcow" | "standard_imap"
    pub auth_method: String,  // "oauth2" | "password"
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_tls_mode: String,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_tls_mode: String,
    pub mailcow_base_url: Option<String>,
    pub oauth_auth_url: Option<String>,
    pub oauth_token_url: Option<String>,
    pub oauth_userinfo_url: Option<String>,
    pub oauth_scopes: Option<String>,
    /// Public zero-secret OAuth2 client ID baked into the app bookmark (if registered on the portal).
    pub built_in_client_id: Option<String>,
    /// Fixed localhost callback port when a portal enforces exact loopback port matching (e.g. Mailcow).
    pub desktop_loopback_port: Option<u16>,
    pub sasl_mechanism: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkceSession {
    pub verifier: String,
    pub challenge: String,
    pub state: String,
    pub authorize_url: String,
    pub redirect_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenBundle {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at_unix: i64,
    pub token_type: String,
    pub scope: Option<String>,
    pub profile_email: Option<String>,
    pub profile_name: Option<String>,
}

/// Service setup bookmarks (offered as optional quick-setup buttons; never auto-populated on open).
pub fn service_bookmarks() -> Vec<OAuthBookmarkPreset> {
    let google_compile_client = option_env!("MAILMASTER_GOOGLE_CLIENT_ID")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    vec![
        OAuthBookmarkPreset {
            id: "xtremission".into(),
            label: "Xtremission Portal".into(),
            description: "1-click browser sign-in via mail.xtremission.com (auto-configures IMAPS/SMTPS + MFA)".into(),
            account_kind: "mailcow".into(),
            auth_method: "oauth2".into(),
            imap_host: "mail.xtremission.com".into(),
            imap_port: 993,
            imap_tls_mode: "implicit_tls".into(),
            smtp_host: "mail.xtremission.com".into(),
            smtp_port: 465,
            smtp_tls_mode: "implicit_tls".into(),
            mailcow_base_url: Some("https://mail.xtremission.com".into()),
            oauth_auth_url: Some("https://mail.xtremission.com/oauth/authorize".into()),
            oauth_token_url: Some("https://mail.xtremission.com/oauth/token".into()),
            oauth_userinfo_url: Some("https://mail.xtremission.com/oauth/profile".into()),
            oauth_scopes: Some("profile".into()),
            built_in_client_id: Some(XTREMISSION_OAUTH_CLIENT_ID.into()),
            desktop_loopback_port: Some(XTREMISSION_DESKTOP_LOOPBACK_PORT),
            sasl_mechanism: "oauthbearer".into(),
        },
        OAuthBookmarkPreset {
            id: "google".into(),
            label: "Google / Gmail".into(),
            description: "1-click Google OAuth2 browser sign-in (auto-configures Gmail XOAUTH2)".into(),
            account_kind: "oauth_google".into(),
            auth_method: "oauth2".into(),
            imap_host: "imap.gmail.com".into(),
            imap_port: 993,
            imap_tls_mode: "implicit_tls".into(),
            smtp_host: "smtp.gmail.com".into(),
            smtp_port: 465,
            smtp_tls_mode: "implicit_tls".into(),
            mailcow_base_url: None,
            oauth_auth_url: Some(GOOGLE_AUTH_URL.into()),
            oauth_token_url: Some(GOOGLE_TOKEN_URL.into()),
            oauth_userinfo_url: Some(GOOGLE_USERINFO_URL.into()),
            oauth_scopes: Some(GOOGLE_MAIL_SCOPES.into()),
            built_in_client_id: google_compile_client,
            desktop_loopback_port: None,
            sasl_mechanism: "xoauth2".into(),
        },
        OAuthBookmarkPreset {
            id: "mailcow_generic".into(),
            label: "Custom Mailcow".into(),
            description: "Self-hosted Mailcow server (auto-discover from domain)".into(),
            account_kind: "mailcow".into(),
            auth_method: "password".into(),
            imap_host: String::new(),
            imap_port: 993,
            imap_tls_mode: "implicit_tls".into(),
            smtp_host: String::new(),
            smtp_port: 465,
            smtp_tls_mode: "implicit_tls".into(),
            mailcow_base_url: None,
            oauth_auth_url: None,
            oauth_token_url: None,
            oauth_userinfo_url: None,
            oauth_scopes: Some("profile".into()),
            built_in_client_id: None,
            desktop_loopback_port: None,
            sasl_mechanism: "oauthbearer".into(),
        },
        OAuthBookmarkPreset {
            id: "standard_imap".into(),
            label: "Standard IMAP / SMTP".into(),
            description: "Any RFC-compliant IMAP4rev1/rev2 + SMTP mail provider".into(),
            account_kind: "standard_imap".into(),
            auth_method: "password".into(),
            imap_host: String::new(),
            imap_port: 993,
            imap_tls_mode: "implicit_tls".into(),
            smtp_host: String::new(),
            smtp_port: 465,
            smtp_tls_mode: "implicit_tls".into(),
            mailcow_base_url: None,
            oauth_auth_url: None,
            oauth_token_url: None,
            oauth_userinfo_url: None,
            oauth_scopes: None,
            built_in_client_id: None,
            desktop_loopback_port: None,
            sasl_mechanism: "xoauth2".into(),
        },
    ]
}

/// Discover OIDC endpoints from `https://<issuer>/.well-known/openid-configuration`,
/// falling back cleanly to Mailcow's `/oauth/authorize`, `/oauth/token`, `/oauth/profile`.
pub async fn discover_oauth_portal(base_url: &str) -> Result<(String, String, Option<String>), String> {
    tls::ensure_crypto_provider();
    let clean = base_url.trim().trim_end_matches('/');
    if !clean.starts_with("https://") {
        return Err("OAuth portal URL must use HTTPS".into());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;

    let well_known = format!("{clean}/.well-known/openid-configuration");
    if let Ok(resp) = client.get(&well_known).send().await {
        if resp.status().is_success() {
            if let Ok(json) = resp.json::<serde_json::Value>().await {
                if let (Some(auth), Some(tok)) = (
                    json.get("authorization_endpoint").and_then(|v| v.as_str()),
                    json.get("token_endpoint").and_then(|v| v.as_str()),
                ) {
                    let userinfo = json
                        .get("userinfo_endpoint")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_owned());
                    return Ok((auth.to_owned(), tok.to_owned(), userinfo));
                }
            }
        }
    }

    // Standard Mailcow OAuth2 portal paths
    Ok((
        format!("{clean}/oauth/authorize"),
        format!("{clean}/oauth/token"),
        Some(format!("{clean}/oauth/profile")),
    ))
}

/// Generate a PKCE (S256) challenge, CSRF `state`, and full browser authorization URL.
pub fn build_authorize_session(
    cfg: &OAuthProviderConfig,
    login_hint: Option<&str>,
) -> Result<PkceSession, String> {
    if cfg.client_id.trim().is_empty() {
        return Err("OAuth Client ID is required to start portal sign-in".into());
    }
    if !cfg.auth_url.starts_with("https://") {
        return Err("OAuth authorization URL must use HTTPS".into());
    }

    let mut v_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut v_bytes);
    rand::rngs::OsRng.fill_bytes(&mut s_bytes);

    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v_bytes);
    let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s_bytes);
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize());

    let mut url = Url::parse(&cfg.auth_url).map_err(|e| format!("Invalid auth URL: {e}"))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", cfg.client_id.trim());
        qp.append_pair("redirect_uri", cfg.redirect_uri.trim());
        qp.append_pair("state", &state);
        if !cfg.scopes.trim().is_empty() {
            qp.append_pair("scope", cfg.scopes.trim());
        }
        if cfg.use_pkce {
            qp.append_pair("code_challenge", &challenge);
            qp.append_pair("code_challenge_method", "S256");
        }
        // Request refresh token for Google offline IMAP/SMTP access
        if cfg.provider_id == "google" || cfg.auth_url.contains("accounts.google.com") {
            qp.append_pair("access_type", "offline");
            qp.append_pair("prompt", "consent");
        }
        if let Some(hint) = login_hint.filter(|s| !s.trim().is_empty()) {
            qp.append_pair("login_hint", hint.trim());
        }
    }

    Ok(PkceSession {
        verifier,
        challenge,
        state,
        authorize_url: url.to_string(),
        redirect_uri: cfg.redirect_uri.clone(),
    })
}

/// Bind a localhost loopback TCP listener (RFC 8252) on `127.0.0.1` using either an ephemeral
/// port (`preferred_port == None`) or a resilient candidate list when the portal enforces exact
/// registered loopback ports (preventing Windows Hyper-V/WSL2 `WSAEACCES 10013` exclusions).
pub async fn bind_loopback_listener(preferred_port: Option<u16>) -> Result<(TcpListener, String), String> {
    match preferred_port {
        None => bind_loopback_listener_with_fallbacks(&[0]).await,
        Some(port) if XTREMISSION_DESKTOP_LOOPBACK_PORTS.contains(&port) => {
            bind_loopback_listener_with_fallbacks(XTREMISSION_DESKTOP_LOOPBACK_PORTS).await
        }
        Some(port) => bind_loopback_listener_with_fallbacks(&[port]).await,
    }
}

/// Try binding `127.0.0.1` across each candidate port in order, returning the first listener that
/// succeeds (port `0` lets the OS pick any unexcluded ephemeral port).
pub async fn bind_loopback_listener_with_fallbacks(
    candidate_ports: &[u16],
) -> Result<(TcpListener, String), String> {
    let ports = if candidate_ports.is_empty() {
        &[0u16][..]
    } else {
        candidate_ports
    };
    let mut last_err: Option<std::io::Error> = None;
    for &port in ports {
        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => {
                let actual_port = listener
                    .local_addr()
                    .map_err(|e| e.to_string())?
                    .port();
                let redirect_uri = format!("http://127.0.0.1:{actual_port}/oauth/callback");
                return Ok((listener, redirect_uri));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let tried = ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let err_msg = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "unknown bind error".to_owned());
    Err(format!(
        "Failed binding localhost OAuth callback listener (tried ports {tried}): {err_msg}"
    ))
}

/// Wait on an already-bound loopback listener for the `/oauth/callback` redirect, ignoring stray
/// browser requests like `/favicon.ico` or speculative preconnects, verify `state`, and extract `code`.
pub async fn await_loopback_code(
    listener: TcpListener,
    expected_state: &str,
    timeout_secs: u64,
) -> Result<String, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "Timed out waiting {timeout_secs}s for browser OAuth sign-in"
            ));
        }

        let accept_res = timeout(remaining, listener.accept())
            .await
            .map_err(|_| format!("Timed out waiting {timeout_secs}s for browser OAuth sign-in"))?
            .map_err(|e| format!("Loopback accept failed: {e}"))?;

        let (mut socket, _) = accept_res;
        let mut buf = vec![0u8; 8192];
        let read_limit = remaining.min(Duration::from_secs(5));
        let n = match timeout(read_limit, socket.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => {
                // Speculative browser preconnect closed without sending a request; keep waiting.
                continue;
            }
            Ok(Ok(n)) => n,
            Ok(Err(_)) => continue,
        };

        let req_str = String::from_utf8_lossy(&buf[..n]);
        let first_line = req_str.lines().next().unwrap_or("");
        let req_path = first_line.split_whitespace().nth(1).unwrap_or("/");

        // Ignore non-callback probes (e.g., `/favicon.ico`) so they don't abort sign-in.
        if !req_path.starts_with("/oauth/callback") {
            let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = socket.write_all(not_found.as_bytes()).await;
            let _ = socket.shutdown().await;
            continue;
        }

        let parsed = extract_code_from_callback(&format!("http://127.0.0.1{req_path}"), expected_state);

        let (status_line, body_html) = match &parsed {
            Ok(_) => (
                "HTTP/1.1 200 OK",
                "<!doctype html><html><body style=\"font-family:sans-serif;background:#0d1117;color:#e6edf3;padding:40px;text-align:center\"><h2>MailMaster Sign-In Complete</h2><p>Authentication verified. You may close this browser tab and return to MailMaster.</p></body></html>",
            ),
            Err(msg) => (
                "HTTP/1.1 400 Bad Request",
                if msg.contains("state") {
                    "<!doctype html><html><body style=\"font-family:sans-serif;background:#0d1117;color:#ef4444;padding:40px;text-align:center\"><h2>OAuth State Mismatch</h2><p>CSRF protection rejected this callback. Please retry from MailMaster.</p></body></html>"
                } else {
                    "<!doctype html><html><body style=\"font-family:sans-serif;background:#0d1117;color:#ef4444;padding:40px;text-align:center\"><h2>OAuth Sign-In Failed</h2><p>No authorization code was returned. Please return to MailMaster.</p></body></html>"
                },
            ),
        };

        let http_resp = format!(
            "{status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_html}",
            body_html.len()
        );
        let _ = socket.write_all(http_resp.as_bytes()).await;
        let _ = socket.shutdown().await;

        return parsed;
    }
}

/// Extract and validate `code` & CSRF `state` from either a loopback callback URL or Android deep-link URI.
pub fn extract_code_from_callback(callback_url: &str, expected_state: &str) -> Result<String, String> {
    let url = Url::parse(callback_url).map_err(|e| format!("Invalid callback URI: {e}"))?;
    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if let Some(err) = params.get("error") {
        let desc = params
            .get("error_description")
            .cloned()
            .unwrap_or_default();
        return Err(format!("OAuth provider rejected sign-in: {err} {desc}").trim().to_owned());
    }

    let got_state = params
        .get("state")
        .ok_or_else(|| "OAuth callback missing CSRF state parameter".to_owned())?;
    if got_state != expected_state {
        return Err("OAuth CSRF state mismatch — aborted for security".into());
    }

    params
        .get("code")
        .filter(|c| !c.is_empty())
        .cloned()
        .ok_or_else(|| "OAuth callback missing authorization code".to_owned())
}

/// Exchange an authorization `code` + PKCE `verifier` for access & refresh tokens over strict TLS,
/// and optionally fetch verified user email/name from the portal's userinfo/profile endpoint.
pub async fn exchange_authorization_code(
    cfg: &OAuthProviderConfig,
    code: &str,
    pkce_verifier: &str,
) -> Result<OAuthTokenBundle, String> {
    tls::ensure_crypto_provider();
    if !cfg.token_url.starts_with("https://") {
        return Err("OAuth token endpoint must use HTTPS".into());
    }

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code.trim()),
        ("redirect_uri", cfg.redirect_uri.trim()),
        ("client_id", cfg.client_id.trim()),
    ];
    if cfg.use_pkce && !pkce_verifier.is_empty() {
        form.push(("code_verifier", pkce_verifier));
    }
    if let Some(ref secret) = cfg.client_secret {
        if !secret.trim().is_empty() {
            form.push(("client_secret", secret.trim()));
        }
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("MailMaster/0.1 (com.xtremission.mailmaster)")
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .post(&cfg.token_url)
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("OAuth token request failed: {e}"))?;

    let status = resp.status();
    let body = resp.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("OAuth token endpoint error ({status}): {body}"));
    }

    let json: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("Invalid JSON from OAuth token endpoint: {e}"))?;

    let access_token = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "OAuth response missing access_token".to_owned())?
        .to_owned();
    let refresh_token = json
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned());
    let expires_in = json
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .unwrap_or(3600);
    let token_type = json
        .get("token_type")
        .and_then(|v| v.as_str())
        .unwrap_or("Bearer")
        .to_owned();
    let scope = json
        .get("scope")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());

    let (profile_email, profile_name) = if let Some(ref ui_url) = cfg.userinfo_url {
        fetch_profile(&client, ui_url, &access_token).await
    } else {
        (None, None)
    };

    Ok(OAuthTokenBundle {
        access_token,
        refresh_token,
        expires_at_unix: chrono::Utc::now().timestamp() + expires_in,
        token_type,
        scope,
        profile_email,
        profile_name,
    })
}

/// Refresh an expired OAuth2 access token using the sealed `refresh_token`.
pub async fn refresh_access_token(
    token_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
) -> Result<OAuthTokenBundle, String> {
    tls::ensure_crypto_provider();
    if !token_url.starts_with("https://") {
        return Err("OAuth token endpoint must use HTTPS".into());
    }

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", client_id.trim()),
    ];
    if let Some(sec) = client_secret.filter(|s| !s.trim().is_empty()) {
        form.push(("client_secret", sec.trim()));
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .post(token_url)
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("OAuth token refresh failed: {e}"))?;

    let status = resp.status();
    let body = resp.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("OAuth refresh error ({status}): {body}"));
    }

    let json: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("Invalid JSON from token refresh: {e}"))?;

    let access_token = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Refresh response missing access_token".to_owned())?
        .to_owned();
    let rotated_refresh = json
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());
    let expires_in = json
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .unwrap_or(3600);

    Ok(OAuthTokenBundle {
        access_token,
        refresh_token: rotated_refresh,
        expires_at_unix: chrono::Utc::now().timestamp() + expires_in,
        token_type: "Bearer".into(),
        scope: json.get("scope").and_then(|v| v.as_str()).map(|s| s.to_owned()),
        profile_email: None,
        profile_name: None,
    })
}

async fn fetch_profile(
    client: &reqwest::Client,
    userinfo_url: &str,
    access_token: &str,
) -> (Option<String>, Option<String>) {
    if !userinfo_url.starts_with("https://") {
        return (None, None);
    }
    let Ok(resp) = client
        .get(userinfo_url)
        .bearer_auth(access_token)
        .header("Accept", "application/json")
        .send()
        .await
    else {
        return (None, None);
    };
    if !resp.status().is_success() {
        return (None, None);
    }
    let Ok(json) = resp.json::<serde_json::Value>().await else {
        return (None, None);
    };

    // Supports both Google OIDC (`email`, `name`) and Mailcow `/oauth/profile` (`email`, `username`, `displayName`)
    let email = json
        .get("email")
        .or_else(|| json.get("username"))
        .and_then(|v| v.as_str())
        .filter(|s| s.contains('@'))
        .map(|s| s.to_owned());
    let name = json
        .get("name")
        .or_else(|| json.get("displayName"))
        .or_else(|| json.get("full_name"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_owned());
    (email, name)
}

/// Build Google/Microsoft `XOAUTH2` SASL initial client response string:
/// `user=<email>\x01auth=Bearer <token>\x01\x01`
pub fn build_xoauth2_payload(user: &str, access_token: &str) -> String {
    format!("user={user}\x01auth=Bearer {access_token}\x01\x01")
}

/// Build RFC 7628 `OAUTHBEARER` SASL initial client response string:
/// `n,a=<email>,\x01host=<host>\x01port=<port>\x01auth=Bearer <token>\x01\x01`
pub fn build_oauthbearer_payload(user: &str, host: &str, port: u16, access_token: &str) -> String {
    format!("n,a={user},\x01host={host}\x01port={port}\x01auth=Bearer {access_token}\x01\x01")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_authorize_url_and_callback_validation() {
        let cfg = OAuthProviderConfig {
            provider_id: "google".into(),
            label: "Google".into(),
            auth_url: GOOGLE_AUTH_URL.into(),
            token_url: GOOGLE_TOKEN_URL.into(),
            userinfo_url: Some(GOOGLE_USERINFO_URL.into()),
            client_id: "test-client.apps.googleusercontent.com".into(),
            client_secret: None,
            scopes: GOOGLE_MAIL_SCOPES.into(),
            redirect_uri: "http://127.0.0.1:41234/oauth/callback".into(),
            use_pkce: true,
            sasl_mechanism: "xoauth2".into(),
        };
        let sess = build_authorize_session(&cfg, Some("user@example.com")).expect("pkce session");
        assert!(sess.authorize_url.contains("code_challenge_method=S256"));
        assert!(sess.authorize_url.contains("access_type=offline"));

        let cb = format!(
            "http://127.0.0.1:41234/oauth/callback?code=AUTH_CODE_99&state={}",
            sess.state
        );
        assert_eq!(
            extract_code_from_callback(&cb, &sess.state).expect("extract"),
            "AUTH_CODE_99"
        );

        // Wrong CSRF state must be rejected
        assert!(extract_code_from_callback(&cb, "forged-state").is_err());

        // Android custom scheme callback must also parse cleanly
        let android_cb = format!(
            "{ANDROID_OAUTH_REDIRECT_URI}?code=ANDROID_CODE&state={}",
            sess.state
        );
        assert_eq!(
            extract_code_from_callback(&android_cb, &sess.state).expect("android extract"),
            "ANDROID_CODE"
        );
    }

    #[test]
    fn sasl_xoauth2_and_oauthbearer_formats_match_rfcs() {
        let x = build_xoauth2_payload("alice@gmail.com", "ya29.tok");
        assert_eq!(x, "user=alice@gmail.com\x01auth=Bearer ya29.tok\x01\x01");
        let ob = build_oauthbearer_payload("bob@xtremission.com", "mail.xtremission.com", 993, "tok123");
        assert_eq!(
            ob,
            "n,a=bob@xtremission.com,\x01host=mail.xtremission.com\x01port=993\x01auth=Bearer tok123\x01\x01"
        );
    }

    #[test]
    fn bookmarks_contain_google_and_xtremission_without_personal_pii() {
        let bms = service_bookmarks();
        assert!(bms.iter().any(|b| b.id == "google"));
        let xtr = bms.iter().find(|b| b.id == "xtremission").expect("xtremission bookmark");
        let port = xtr.desktop_loopback_port.expect("desktop loopback port");
        assert!(
            port < 49152,
            "primary desktop loopback port {port} must stay outside Windows Hyper-V dynamic range (49152..65535)"
        );
        let json = serde_json::to_string(&bms).unwrap();
        assert!(!json.contains('@'), "bookmarks must never pre-populate email addresses");
        for generic_id in ["mailcow_generic", "standard_imap"] {
            let bm = bms.iter().find(|b| b.id == generic_id).expect("generic bookmark");
            assert!(bm.imap_host.is_empty(), "{generic_id} imap_host must start blank");
            assert!(bm.smtp_host.is_empty(), "{generic_id} smtp_host must start blank");
        }
    }

    #[tokio::test]
    async fn loopback_listener_falls_back_on_busy_port_and_ignores_favicon() {
        // Occupy a local port so the first candidate fails to bind, verifying fallback succeeds.
        let blocker = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind blocker");
        let busy_port = blocker.local_addr().unwrap().port();
        let (listener, redirect_uri) = bind_loopback_listener_with_fallbacks(&[busy_port, 0])
            .await
            .expect("fallback bind must succeed");
        let bound_port = listener.local_addr().unwrap().port();
        assert_ne!(bound_port, busy_port);
        assert_eq!(redirect_uri, format!("http://127.0.0.1:{bound_port}/oauth/callback"));

        let waiter = tokio::spawn(async move {
            await_loopback_code(listener, "EXPECTED_STATE_77", 5).await
        });

        // Probe `/favicon.ico` first — must return 404 and NOT abort the OAuth wait loop.
        let mut fav_sock = tokio::net::TcpStream::connect(("127.0.0.1", bound_port))
            .await
            .expect("connect favicon");
        fav_sock
            .write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write favicon");
        let mut fav_resp = Vec::new();
        fav_sock.read_to_end(&mut fav_resp).await.expect("read favicon resp");
        assert!(String::from_utf8_lossy(&fav_resp).starts_with("HTTP/1.1 404"));

        // Now send the actual OAuth callback.
        let mut cb_sock = tokio::net::TcpStream::connect(("127.0.0.1", bound_port))
            .await
            .expect("connect callback");
        cb_sock
            .write_all(b"GET /oauth/callback?code=AUTH_OK_42&state=EXPECTED_STATE_77 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write callback");
        let mut cb_resp = Vec::new();
        cb_sock.read_to_end(&mut cb_resp).await.expect("read callback resp");
        assert!(String::from_utf8_lossy(&cb_resp).starts_with("HTTP/1.1 200"));

        let code = waiter.await.expect("join").expect("oauth code");
        assert_eq!(code, "AUTH_OK_42");
        drop(blocker);
    }
}
