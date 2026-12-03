//! Privacy-preserving GitHub Releases update checker for MailMaster (`suburbazine/MailMaster`).
//!
//! - Strictly talks only to `https://api.github.com/repos/suburbazine/MailMaster/releases/latest`
//!   over rustls TLS 1.3 with zero cookies, zero user/account telemetry, and a 10s timeout.
//! - Strictly allowlists returned web and download URLs to `https://github.com/suburbazine/MailMaster/releases/`.

use crate::tls;
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/suburbazine/MailMaster/releases/latest";
pub const GITHUB_RELEASES_WEB_URL: &str =
    "https://github.com/suburbazine/MailMaster/releases";
const ALLOWED_RELEASE_URL_PREFIX: &str =
    "https://github.com/suburbazine/MailMaster/releases/";
const ALLOWED_DOWNLOAD_URL_PREFIX: &str =
    "https://github.com/suburbazine/MailMaster/releases/download/";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseUpdateCheck {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub release_name: String,
    pub release_url: String,
    pub download_url: Option<String>,
    pub download_filename: Option<String>,
    pub published_at: Option<String>,
    pub summary_markdown: String,
}

/// Parse a semver string (`"v0.2.5"`, `"0.2.5+13"`, `"0.2.5-rc.1"`) into `(major, minor, patch)`.
pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['+', '-']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` strictly when `candidate` has a higher `(major, minor, patch)` than `current`.
pub fn is_newer_semver(current: &str, candidate: &str) -> bool {
    match (parse_semver_tuple(current), parse_semver_tuple(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Pick the best official signed release download asset for `target_os` (`windows`, `android`, `macos`, `linux`).
pub fn select_platform_asset(
    assets: &[serde_json::Value],
    target_os: &str,
) -> Option<(String, String)> {
    let preferred_suffixes: &[&str] = match target_os {
        "windows" => &["-windows-x64-setup.exe", "-windows-x64.zip"],
        "android" => &["-android-release.apk"],
        "macos" => &["-macos-arm64.zip"],
        "linux" => &["-linux-x64.tar.gz"],
        _ => &[],
    };

    for suffix in preferred_suffixes {
        for asset in assets {
            let name = asset
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let url = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if name.to_ascii_lowercase().ends_with(suffix)
                && url.starts_with(ALLOWED_DOWNLOAD_URL_PREFIX)
            {
                return Some((name.to_owned(), url.to_owned()));
            }
        }
    }
    None
}

/// Parse GitHub's `/releases/latest` JSON payload into a safe, verified `ReleaseUpdateCheck`.
pub fn parse_github_release_json(
    current_version: &str,
    target_os: &str,
    val: &serde_json::Value,
) -> Result<ReleaseUpdateCheck, String> {
    let is_draft = val.get("draft").and_then(|v| v.as_bool()).unwrap_or(false);
    let is_pre = val
        .get("prerelease")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let latest_tag = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_owned();
    if latest_tag.is_empty() {
        return Err("GitHub release response is missing tag_name".into());
    }
    let latest_version = latest_tag
        .trim_start_matches(['v', 'V'])
        .split(['+', '-'])
        .next()
        .unwrap_or(&latest_tag)
        .to_owned();
    let update_available = !is_draft && !is_pre && is_newer_semver(current_version, &latest_tag);

    let release_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("MailMaster {latest_tag}"));

    let raw_html_url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let release_url = if raw_html_url.starts_with(ALLOWED_RELEASE_URL_PREFIX) {
        raw_html_url.to_owned()
    } else {
        GITHUB_RELEASES_WEB_URL.to_owned()
    };

    let assets = val
        .get("assets")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let (download_filename, download_url) = match select_platform_asset(assets, target_os) {
        Some((name, url)) => (Some(name), Some(url)),
        None => (None, None),
    };

    let published_at = val
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let raw_body = val
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    // Keep only the "What's Changed" highlights (trim verification commands footer) and cap length
    let concise = raw_body
        .split("## Verifying Signatures")
        .next()
        .unwrap_or(raw_body)
        .trim();
    let summary_markdown: String = concise.chars().take(2400).collect();

    Ok(ReleaseUpdateCheck {
        current_version: current_version.trim().to_owned(),
        latest_version,
        latest_tag,
        update_available,
        release_name,
        release_url,
        download_url,
        download_filename,
        published_at,
        summary_markdown,
    })
}

/// Query GitHub's official latest release endpoint over HTTPS (TLS 1.3, cookie-free, 10s timeout).
pub async fn check_github_latest_release(current_version: &str) -> Result<ReleaseUpdateCheck, String> {
    tls::ensure_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(format!(
            "MailMaster/{current_version} (https://github.com/suburbazine/MailMaster)"
        ))
        .build()
        .map_err(|e| format!("Failed initializing update HTTP client: {e}"))?;

    let resp = client
        .get(GITHUB_LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| format!("Could not reach GitHub Releases: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!(
            "GitHub Releases API returned HTTP {}",
            status.as_u16()
        ));
    }

    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid GitHub Releases JSON: {e}"))?;

    parse_github_release_json(current_version, std::env::consts::OS, &val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semvers_and_selects_platform_assets_safely() {
        assert!(is_newer_semver("0.2.4", "v0.2.5"));
        assert!(is_newer_semver("0.2.4", "v0.3.0"));
        assert!(is_newer_semver("0.2.4", "1.0.0"));
        assert!(!is_newer_semver("0.2.5", "v0.2.5"));
        assert!(!is_newer_semver("0.2.5", "v0.2.4"));
        assert!(!is_newer_semver("0.2.5", "invalid"));

        let payload = serde_json::json!({
            "tag_name": "v0.2.6",
            "name": "MailMaster v0.2.6",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/suburbazine/MailMaster/releases/tag/v0.2.6",
            "published_at": "2026-12-03T05:00:00Z",
            "body": "## What's Changed\n- TNEF inspection\n\n## Verifying Signatures & Checksums\nfoo",
            "assets": [
                {
                    "name": "MailMaster-v0.2.6-windows-x64-Setup.exe",
                    "browser_download_url": "https://github.com/suburbazine/MailMaster/releases/download/v0.2.6/MailMaster-v0.2.6-windows-x64-Setup.exe"
                },
                {
                    "name": "MailMaster-v0.2.6-android-release.apk",
                    "browser_download_url": "https://github.com/suburbazine/MailMaster/releases/download/v0.2.6/MailMaster-v0.2.6-android-release.apk"
                },
                {
                    "name": "MailMaster-v0.2.6-linux-x64.tar.gz",
                    "browser_download_url": "https://evil.invalid/hijack.tar.gz"
                }
            ]
        });

        let win = parse_github_release_json("0.2.5", "windows", &payload).unwrap();
        assert!(win.update_available);
        assert_eq!(win.latest_version, "0.2.6");
        assert_eq!(
            win.download_filename.as_deref(),
            Some("MailMaster-v0.2.6-windows-x64-Setup.exe")
        );
        assert!(!win.summary_markdown.contains("Verifying Signatures"));

        let android = parse_github_release_json("0.2.5", "android", &payload).unwrap();
        assert_eq!(
            android.download_filename.as_deref(),
            Some("MailMaster-v0.2.6-android-release.apk")
        );

        // Disallowed third-party download URL must be rejected!
        let linux = parse_github_release_json("0.2.5", "linux", &payload).unwrap();
        assert!(linux.download_url.is_none());
    }
}
