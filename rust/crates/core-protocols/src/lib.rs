//! ManageSieve (RFC 5804), SOGo CalDAV/CardDAV, OAuth2 PKCE (RFC 7636), and crate root.

pub mod autoconfig;
pub mod dav;
pub mod imap;
pub mod oauth2;
pub mod remote_media;
pub mod smtp;
pub mod spam_report;
pub mod tls;
pub mod updater;

use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};

/// Result of probing a ManageSieve server on port 4190.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SieveProbeResult {
    pub reachable: bool,
    pub supports_starttls: bool,
    pub implementation: Option<String>,
    pub note: String,
}

/// Probe ManageSieve (RFC 5804) on `host:port` with a fast timeout so firewalled ports
/// (e.g., Mailcow VMs where UFW keeps 4190 closed) report cleanly without stalling onboarding.
pub async fn probe_managesieve(host: &str, port: u16) -> SieveProbeResult {
    let conn = timeout(Duration::from_secs(4), TcpStream::connect((host, port))).await;
    let Ok(Ok(stream)) = conn else {
        return SieveProbeResult {
            reachable: false,
            supports_starttls: false,
            implementation: None,
            note: format!(
                "ManageSieve ({host}:{port}) is not publicly reachable (often closed by server firewall). Standard IMAP/SMTP & Mailcow API still work normally."
            ),
        };
    };

    let mut reader = BufReader::new(stream);
    let mut impl_name = None;
    let mut starttls = false;
    for _ in 0..16 {
        let mut line = String::new();
        match timeout(Duration::from_secs(3), reader.read_line(&mut line)).await {
            Ok(Ok(n)) if n > 0 => {
                let trim = line.trim();
                if trim.starts_with("\"IMPLEMENTATION\"") {
                    impl_name = Some(trim.to_owned());
                }
                if trim.contains("\"STARTTLS\"") {
                    starttls = true;
                }
                if trim.starts_with("OK") {
                    break;
                }
            }
            _ => break,
        }
    }
    let _ = reader.get_mut().write_all(b"LOGOUT\r\n").await;

    SieveProbeResult {
        reachable: true,
        supports_starttls: starttls,
        implementation: impl_name,
        note: "ManageSieve ready (mandatory STARTTLS)".into(),
    }
}

/// OAuth2 PKCE (RFC 7636) state for Gmail, Microsoft 365, Fastmail, and custom OIDC/Mailcow providers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkceChallenge {
    pub verifier: String,
    pub challenge: String,
    pub state: String,
}

pub fn generate_pkce_challenge() -> PkceChallenge {
    let mut v_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut v_bytes);
    rand::rngs::OsRng.fill_bytes(&mut s_bytes);

    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v_bytes);
    let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s_bytes);
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize());

    PkceChallenge {
        verifier,
        challenge,
        state,
    }
}

/// Probe a SOGo / standard CalDAV or CardDAV endpoint (`OPTIONS` / `PROPFIND` over strict TLS).
pub async fn probe_dav_endpoint(
    url: &str,
    username: &str,
    password: &str,
) -> Result<bool, String> {
    tls::ensure_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            url,
        )
        .header("Depth", "0")
        .basic_auth(username, Some(password))
        .send()
        .await
        .map_err(|e| format!("DAV probe failed: {e}"))?;

    Ok(resp.status().is_success() || resp.status().as_u16() == 207)
}
