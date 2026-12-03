//! Email authentication header verification (`Authentication-Results`, `ARC`, `SPF`, `DKIM`, `DMARC`)
//! and Mailcow Rspamd (`X-Spamd-Result`) parsing with trusted-boundary awareness.

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthVerdict {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    TempError,
    PermError,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSummary {
    pub spf: AuthVerdict,
    pub dkim: AuthVerdict,
    pub dmarc: AuthVerdict,
    pub arc: AuthVerdict,
    pub authserv_id: Option<String>,
    pub trusted_boundary_matched: bool,
    pub untrusted_header_warning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RspamdSummary {
    pub score: f64,
    pub required_score: Option<f64>,
    pub action: String,
    pub symbols: Vec<String>,
}

/// Inspect `Authentication-Results` and `ARC-Authentication-Results` headers.
/// Only trusts the top-most header matching `trusted_authserv_id` (e.g., `mail.xtremission.com`)
/// when configured, preventing attackers from injecting fake `Authentication-Results: pass` headers!
pub fn inspect_auth_headers(
    headers: &[(String, String)],
    trusted_authserv_id: Option<&str>,
) -> AuthSummary {
    let auth_headers: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Authentication-Results"))
        .map(|(_, v)| v.as_str())
        .collect();

    let (chosen, trusted_matched, untrusted_warn) = if let Some(expected) = trusted_authserv_id {
        let exp_lower = expected.to_ascii_lowercase();
        if let Some(h) = auth_headers.iter().find(|h| {
            let authserv = h
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            authserv == exp_lower || authserv.ends_with(&format!(".{exp_lower}"))
        }) {
            (Some(*h), true, false)
        } else {
            (auth_headers.first().copied(), false, !auth_headers.is_empty())
        }
    } else {
        (auth_headers.first().copied(), false, false)
    };

    let mut spf = AuthVerdict::None;
    let mut dkim = AuthVerdict::None;
    let mut dmarc = AuthVerdict::None;
    let mut arc = AuthVerdict::None;
    let mut authserv_id = None;

    if let Some(h) = chosen {
        authserv_id = h
            .split(';')
            .next()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        spf = extract_result(h, "spf");
        dkim = extract_result(h, "dkim");
        dmarc = extract_result(h, "dmarc");
        arc = extract_result(h, "arc");
    }

    // Fall back to Received-SPF if Authentication-Results lacked SPF
    if spf == AuthVerdict::None {
        if let Some((_, val)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Received-SPF"))
        {
            let first_word = val.split_whitespace().next().unwrap_or("");
            spf = parse_verdict(first_word);
        }
    }

    // Check ARC-Authentication-Results if ARC not present in main header
    if arc == AuthVerdict::None {
        if let Some((_, val)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("ARC-Authentication-Results"))
        {
            arc = extract_result(val, "arc");
        }
    }

    AuthSummary {
        spf,
        dkim,
        dmarc,
        arc,
        authserv_id,
        trusted_boundary_matched: trusted_matched,
        untrusted_header_warning: untrusted_warn,
    }
}

fn extract_result(header: &str, mechanism: &str) -> AuthVerdict {
    let pattern = format!(r"(?i)\b{mechanism}\s*=\s*([a-z]+)");
    let Ok(re) = Regex::new(&pattern) else {
        return AuthVerdict::None;
    };
    if let Some(cap) = re.captures(header) {
        if let Some(m) = cap.get(1) {
            return parse_verdict(m.as_str());
        }
    }
    AuthVerdict::None
}

fn parse_verdict(raw: &str) -> AuthVerdict {
    match raw.to_ascii_lowercase().as_str() {
        "pass" => AuthVerdict::Pass,
        "fail" | "hardfail" | "reject" => AuthVerdict::Fail,
        "softfail" => AuthVerdict::SoftFail,
        "neutral" => AuthVerdict::Neutral,
        "temperror" => AuthVerdict::TempError,
        "permerror" | "policy" => AuthVerdict::PermError,
        _ => AuthVerdict::None,
    }
}

/// Parse Mailcow Rspamd `X-Spamd-Result` header:
/// Example: `default: False [1.45 / 15.00]; R_DKIM_ALLOW(-0.20)[...]; DMARC_POLICY_ALLOW(-0.50)[...]`
pub fn parse_rspamd_headers(headers: &[(String, String)]) -> Option<RspamdSummary> {
    let (_, val) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Spamd-Result") || k.eq_ignore_ascii_case("X-Rspamd-Result"))?;

    let score_re = Regex::new(r"\[\s*(-?\d+(?:\.\d+)?)\s*/\s*(-?\d+(?:\.\d+)?)\s*\]").ok()?;
    let (score, required_score) = if let Some(c) = score_re.captures(val) {
        (
            c.get(1).and_then(|m| m.as_str().parse::<f64>().ok()).unwrap_or(0.0),
            c.get(2).and_then(|m| m.as_str().parse::<f64>().ok()),
        )
    } else {
        (0.0, None)
    };

    let sym_re = Regex::new(r"([A-Z0-9_]{3,})\((-?\d+(?:\.\d+)?)\)").ok()?;
    let symbols: Vec<String> = sym_re
        .captures_iter(val)
        .map(|c| format!("{}({})", &c[1], &c[2]))
        .take(25)
        .collect();

    let action = if val.to_ascii_lowercase().contains("default: true") {
        "add_header / spam".into()
    } else if score >= 15.0 {
        "reject".into()
    } else if score >= 6.0 {
        "quarantine / spam".into()
    } else {
        "no_action".into()
    };

    Some(RspamdSummary {
        score,
        required_score,
        action,
        symbols,
    })
}

/// Detect whether the message was submitted directly via authenticated SMTP (`ESMTPSA` / `SMTPSA` / `ESMTPA`)
/// with zero unauthenticated external `Received:` relay hops (e.g. mail sent from the user's own
/// Outlook/client through their mail server). External mail always has an inbound `ESMTP`/`ESMTPS` hop
/// prepended by the receiving MX and will return `false`.
pub fn has_authenticated_local_submission(headers: &[(String, String)]) -> bool {
    let received: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Received"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect();
    if received.is_empty() {
        return false;
    }

    let mut saw_auth_submission = false;
    for hop in &received {
        let is_auth = hop.contains("with esmtpsa")
            || hop.contains("with smtpsa")
            || hop.contains("with esmtpa")
            || hop.contains("with smtpa")
            || hop.contains("with: some(esmtpsa)")
            || hop.contains("with: some(smtpsa)")
            || hop.contains("with: some(esmtpa)")
            || hop.contains("with: some(smtpa)");
        let is_internal = hop.contains("with lmtp")
            || hop.contains("with: some(lmtp)")
            || hop.contains("with local")
            || hop.contains("with: some(local)")
            || hop.contains("from [127.0.0.1]")
            || hop.contains("from localhost")
            || hop.contains("127.0.0.1")
            || hop.contains("localhost");
        if is_auth {
            saw_auth_submission = true;
        } else if !is_internal {
            // An unauthenticated external relay hop was traversed!
            return false;
        }
    }
    saw_auth_submission
}

fn is_internal_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local()
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        }
    }
}

/// Detect an authentic reply injected internally by Mailcow's `secure-relay` HTTPS pickup portal.
///
/// Security invariants (prevents external attackers from spoofing `X-SecureMail-Portal-Reply: true`):
/// 1. `X-SecureMail-Portal-Reply: true` header must be present.
/// 2. `Message-ID` must originate from the internal portal (`@secure-portal.local`).
/// 3. At least one `Received:` header must exist.
/// 4. **Every** `Received:` hop must be strictly internal (private/loopback IP or local `LMTP`
///    delivery) with **zero** public/routable IP addresses anywhere in the chain (Postfix always
///    prepends the remote peer's public IP for external SMTP traffic).
/// 5. At least one internal private-IP hop must be received by `trusted_authserv_id` (when
///    configured) or carry `secure-relay`.
pub fn has_verified_internal_portal_reply(
    headers: &[(String, String)],
    trusted_authserv_id: Option<&str>,
) -> bool {
    let has_portal_hdr = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("X-SecureMail-Portal-Reply")
            && v.trim().eq_ignore_ascii_case("true")
    });
    if !has_portal_hdr {
        return false;
    }

    let has_portal_msgid = headers.iter().any(|(k, v)| {
        if !k.eq_ignore_ascii_case("Message-ID") {
            return false;
        }
        let cleaned = v.trim().trim_matches(&['<', '>', ' '][..]).to_ascii_lowercase();
        cleaned.ends_with("@secure-portal.local")
    });
    if !has_portal_msgid {
        return false;
    }

    let received: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Received"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect();
    if received.is_empty() {
        return false;
    }

    let Ok(ipv4_re) = Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b") else {
        return false;
    };
    let Ok(from_ip_re) = Regex::new(r"from_ip:\s*some\(([^)]+)\)") else {
        return false;
    };
    let Ok(ipv6_re) = Regex::new(r"(?:v6\(|\[)([0-9a-f:]*:[0-9a-f:]+)(?:\)|\])") else {
        return false;
    };

    let trusted_host = trusted_authserv_id
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut saw_internal_server_hop = false;
    for hop in &received {
        let mut hop_has_internal_ip = false;

        for cap in from_ip_re.captures_iter(hop) {
            let raw_ip = cap[1].trim().trim_matches('"');
            if let Ok(ip) = raw_ip.parse::<std::net::IpAddr>() {
                if !is_internal_ip(ip) {
                    return false;
                }
                hop_has_internal_ip = true;
            }
        }
        for cap in ipv4_re.captures_iter(hop) {
            if let Ok(ip) = cap[1].parse::<std::net::IpAddr>() {
                if !is_internal_ip(ip) {
                    return false;
                }
                hop_has_internal_ip = true;
            }
        }
        for cap in ipv6_re.captures_iter(hop) {
            if let Ok(ip) = cap[1].parse::<std::net::IpAddr>() {
                if !is_internal_ip(ip) {
                    return false;
                }
                hop_has_internal_ip = true;
            }
        }

        let is_lmtp_or_local = hop.contains("with lmtp")
            || hop.contains("with: some(lmtp)")
            || hop.contains("with local")
            || hop.contains("with: some(local)");

        if !hop_has_internal_ip && !is_lmtp_or_local {
            return false;
        }

        if hop_has_internal_ip {
            let matches_trusted = trusted_host
                .as_deref()
                .map(|t| hop.contains(t))
                .unwrap_or(true);
            if matches_trusted || hop.contains("secure-relay") {
                saw_internal_server_hop = true;
            }
        }
    }

    saw_internal_server_hop
}

/// Check standard upstream spam-flag headers (`X-Spam-Flag: YES`, `X-Spam: Yes`, `X-Spam-Status: Yes`,
/// `X-Rspamd-Action: add header|rewrite subject|reject`) in case `X-Spamd-Result` is absent.
pub fn has_upstream_spam_header(headers: &[(String, String)]) -> bool {
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        let vl = v.trim().to_ascii_lowercase();
        if (kl == "x-spam-flag" || kl == "x-spam") && (vl == "yes" || vl.starts_with("yes,") || vl.starts_with("yes ")) {
            return true;
        }
        if kl == "x-spam-status" && vl.starts_with("yes") {
            return true;
        }
        if kl == "x-rspamd-action"
            && (vl.contains("add header")
                || vl.contains("rewrite subject")
                || vl.contains("reject"))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mailcow_auth_and_rspamd_headers() {
        let headers = vec![
            (
                "Authentication-Results".into(),
                "mail.xtremission.com; dkim=pass header.d=xtremission.com; spf=pass; dmarc=pass".into(),
            ),
            (
                "X-Spamd-Result".into(),
                "default: False [-0.70 / 15.00]; R_DKIM_ALLOW(-0.20)[xtremission.com]; DMARC_POLICY_ALLOW(-0.50)[xtremission.com]".into(),
            ),
        ];
        let auth = inspect_auth_headers(&headers, Some("mail.xtremission.com"));
        assert!(auth.trusted_boundary_matched);
        assert_eq!(auth.spf, AuthVerdict::Pass);
        assert_eq!(auth.dkim, AuthVerdict::Pass);
        assert_eq!(auth.dmarc, AuthVerdict::Pass);

        let rs = parse_rspamd_headers(&headers).expect("rspamd");
        assert!((rs.score - (-0.70)).abs() < 0.01);
        assert_eq!(rs.symbols.len(), 2);
    }

    #[test]
    fn flags_untrusted_forged_auth_header() {
        let headers = vec![(
            "Authentication-Results".into(),
            "evil.attacker.tld; spf=pass; dkim=pass; dmarc=pass".into(),
        )];
        let auth = inspect_auth_headers(&headers, Some("mail.xtremission.com"));
        assert!(!auth.trusted_boundary_matched);
        assert!(auth.untrusted_header_warning);
    }
}
