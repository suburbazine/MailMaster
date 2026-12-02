//! Privacy-preserving, SSRF-hardened remote image fetcher for opt-in image display.
//!
//! Guarantees:
//! - Only allows `https://` and `http://` schemes.
//! - Resolves DNS and blocks loopback, private LAN, link-local, and cloud-metadata IPs.
//! - Zero cookies, zero `Referer` header, strict 10 MiB size cap, 12s timeout.
//! - Caller runs pure-Rust Image CDR (`cdr_transcode_image`) before handing bytes to UI.

use crate::tls::ensure_crypto_provider;
use std::net::IpAddr;
use std::time::Duration;
use url::Url;

pub const MAX_REMOTE_IMAGE_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                // Carrier-grade NAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00) // unique local fc00::/7
                || ((v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
                || v6.to_ipv4_mapped().map(|v4| is_forbidden_ip(IpAddr::V4(v4))).unwrap_or(false)
        }
    }
}

/// Validate URL scheme and verify DNS does not resolve to private/loopback/metadata IPs.
pub async fn validate_public_image_url(raw_url: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw_url.trim()).map_err(|e| format!("Invalid image URL: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(format!("Blocked non-HTTP(S) image scheme: {scheme}"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Image URL has no host".to_owned())?;
    let lower_host = host.to_ascii_lowercase();
    if lower_host == "localhost" || lower_host.ends_with(".local") || lower_host.ends_with(".internal") {
        return Err(format!("Blocked local/private image host: {host}"));
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(format!("Blocked private/loopback IP address: {ip}"));
        }
        return Ok(parsed);
    }

    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?;
    let mut saw_any = false;
    for addr in resolved {
        saw_any = true;
        if is_forbidden_ip(addr.ip()) {
            return Err(format!(
                "Blocked image host {host} resolving to private IP {}",
                addr.ip()
            ));
        }
    }
    if !saw_any {
        return Err(format!("No DNS records found for {host}"));
    }
    Ok(parsed)
}

/// Fetch a user-approved remote image without cookies or Referer header, bounded to 10 MiB.
pub async fn fetch_remote_image_safe(raw_url: &str) -> Result<Vec<u8>, String> {
    ensure_crypto_provider();
    let mut current_url = validate_public_image_url(raw_url).await?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("MailMaster-SafeImageProxy/1.0")
        .build()
        .map_err(|e| format!("HTTP client build failed: {e}"))?;

    // Follow at most 3 redirects manually, re-validating SSRF on every hop!
    for _hop in 0..4 {
        let resp = client
            .get(current_url.as_str())
            .header("Accept", "image/png,image/jpeg,image/webp,image/gif,*/*;q=0.5")
            .send()
            .await
            .map_err(|e| format!("Image fetch failed: {e}"))?;

        if resp.status().is_redirection() {
            let Some(loc) = resp.headers().get(reqwest::header::LOCATION) else {
                return Err("Redirect missing Location header".into());
            };
            let loc_str = loc.to_str().map_err(|_| "Invalid Location header".to_owned())?;
            let next = current_url
                .join(loc_str)
                .map_err(|e| format!("Invalid redirect URL: {e}"))?;
            current_url = validate_public_image_url(next.as_str()).await?;
            continue;
        }

        if !resp.status().is_success() {
            return Err(format!("Remote image server returned HTTP {}", resp.status()));
        }

        if let Some(len) = resp.content_length() {
            if len as usize > MAX_REMOTE_IMAGE_BYTES {
                return Err(format!(
                    "Remote image exceeds safe size limit ({len} > {MAX_REMOTE_IMAGE_BYTES} bytes)"
                ));
            }
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed reading remote image body: {e}"))?;
        if bytes.len() > MAX_REMOTE_IMAGE_BYTES {
            return Err("Remote image exceeds 10 MiB safety cap".into());
        }
        return Ok(bytes.to_vec());
    }

    Err("Too many HTTP redirects while fetching remote image".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_ssrf_and_dangerous_schemes() {
        assert!(validate_public_image_url("http://127.0.0.1/secret.png").await.is_err());
        assert!(validate_public_image_url("http://169.254.169.254/latest/meta-data").await.is_err());
        assert!(validate_public_image_url("http://10.0.0.1/internal.jpg").await.is_err());
        assert!(validate_public_image_url("http://localhost:8080/a.png").await.is_err());
        assert!(validate_public_image_url("javascript:alert(1)").await.is_err());
        assert!(validate_public_image_url("file:///etc/passwd").await.is_err());
    }
}
