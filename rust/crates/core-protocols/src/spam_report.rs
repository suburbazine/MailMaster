//! Opt-in automated spam & abuse feedback reporting:
//! - SpamCop submission (`multipart/mixed` with verbatim `message/rfc822` attachment)
//! - RFC 5965 ARF (`multipart/report; report-type=feedback-report`)
//! - AbuseIPDB v2 IP reporting (strictly public routable IPs only, zero PII)
//! - Originating external IP extraction from trusted `Received:` headers
//!
//! Security & privacy invariants:
//! - Disabled by default; never sends external reports unless explicitly configured by the user.
//! - Rejects non-public / loopback / RFC 1918 / link-local IPs before any external API call.
//! - Optional recipient header redaction (`Delivered-To`, `X-Original-To`, `X-Envelope-To`)
//!   without mutating the email body.

use crate::tls::ensure_crypto_provider;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpamReportConfig {
    pub spamcop_enabled: bool,
    pub spamcop_submit_email: String,
    pub arf_enabled: bool,
    pub arf_recipient_email: String,
    pub arf_redact_recipient: bool,
    pub abuseipdb_enabled: bool,
    pub auto_report_on_spam: bool,
}

impl Default for SpamReportConfig {
    fn default() -> Self {
        Self {
            spamcop_enabled: false,
            spamcop_submit_email: String::new(),
            arf_enabled: false,
            arf_recipient_email: String::new(),
            arf_redact_recipient: true,
            abuseipdb_enabled: false,
            auto_report_on_spam: false,
        }
    }
}

/// Returns true only for globally routable public IP addresses (blocks loopback, RFC 1918,
/// CGNAT 100.64/10, link-local, documentation, multicast, and IPv6 ULA).
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
    {
        return false;
    }
    // CGNAT 100.64.0.0/10, benchmarking 198.18.0.0/15, reserved >= 240.0.0.0
    if (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
        || o[0] == 0
    {
        return false;
    }
    true
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segs = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    // Unique local fc00::/7, link-local fe80::/10, documentation 2001:db8::/32
    if (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
    {
        return false;
    }
    true
}

/// Walk `Received:` headers from top (closest to receiving MTA) downward and return
/// the first public external originating IP address (ignoring private Docker/LAN hops).
pub fn extract_originating_source_ip(raw_eml: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw_eml);
    let header_block = text
        .split("\r\n\r\n")
        .next()
        .or_else(|| text.split("\n\n").next())
        .unwrap_or(&text);

    // Unfold RFC 5322 headers
    let mut headers: Vec<String> = Vec::new();
    for line in header_block.replace("\r\n", "\n").split('\n') {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = headers.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
                continue;
            }
        }
        headers.push(line.to_owned());
    }

    for h in headers {
        if !h.to_ascii_lowercase().starts_with("received:") {
            continue;
        }
        // Only inspect the "from ..." clause before "by ..." when present so we don't pick our own server's IP
        let lower = h.to_ascii_lowercase();
        let search_slice = if let Some(by_idx) = lower.find(" by ") {
            &h[..by_idx]
        } else {
            &h
        };
        if let Some(ip) = find_first_public_ip_in_str(search_slice) {
            return Some(ip.to_string());
        }
    }
    None
}

fn find_first_public_ip_in_str(s: &str) -> Option<IpAddr> {
    // Prefer bracketed IP literals `[1.2.3.4]` or `[IPv6:2001:...]` used by RFC 5321 Received headers
    let mut rest = s;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(']') else {
            break;
        };
        let cand = after[..close]
            .trim()
            .trim_start_matches("IPv6:")
            .trim_start_matches("ipv6:");
        if let Ok(ip) = cand.parse::<IpAddr>() {
            if is_public_routable_ip(ip) {
                return Some(ip);
            }
        }
        rest = &after[close + 1..];
    }

    // Fallback: scan parenthesized/whitespace tokens for bare IP literals
    for tok in s.split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ',' | ';')) {
        let cleaned = tok.trim_start_matches("IPv6:").trim_start_matches("ipv6:");
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            if is_public_routable_ip(ip) {
                return Some(ip);
            }
        }
    }
    None
}

/// Redact sensitive recipient-identifying envelope headers (`Delivered-To`, `X-Original-To`,
/// `X-Envelope-To`) inside the header section while keeping the message body verbatim.
pub fn redact_recipient_headers(raw_eml: &[u8]) -> Vec<u8> {
    let split_pos = raw_eml
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4usize))
        .or_else(|| raw_eml.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2usize)));

    let Some((hdr_end, sep_len)) = split_pos else {
        return raw_eml.to_vec();
    };
    let hdr_str = String::from_utf8_lossy(&raw_eml[..hdr_end]);
    let mut out_lines = Vec::new();
    let mut skipping_folded = false;
    for line in hdr_str.replace("\r\n", "\n").split('\n') {
        if line.starts_with(' ') || line.starts_with('\t') {
            if !skipping_folded {
                out_lines.push(line.to_owned());
            }
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("delivered-to:")
            || lower.starts_with("x-original-to:")
            || lower.starts_with("x-envelope-to:")
        {
            let name = line.split(':').next().unwrap_or("Delivered-To");
            out_lines.push(format!("{name}: <redacted@redacted.invalid>"));
            skipping_folded = true;
        } else {
            skipping_folded = false;
            out_lines.push(line.to_owned());
        }
    }

    let mut result = out_lines.join("\r\n").into_bytes();
    result.extend_from_slice(b"\r\n\r\n");
    result.extend_from_slice(&raw_eml[hdr_end + sep_len..]);
    result
}

fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Build an RFC 2046 `multipart/mixed` SpamCop submission containing the intact raw `.eml`
/// attached as `message/rfc822`.
pub fn build_spamcop_raw_rfc822(
    from_name: &str,
    from_address: &str,
    submit_email: &str,
    orig_subject: &str,
    raw_eml: &[u8],
) -> Result<Vec<u8>, String> {
    if !submit_email.contains('@') {
        return Err("Invalid SpamCop submission email address".into());
    }
    let boundary = format!("----=_MailMaster_SpamCop_{}", uuid::Uuid::new_v4().simple());
    let clean_from = if from_name.trim().is_empty() {
        sanitize_header_value(from_address)
    } else {
        format!(
            "\"{}\" <{}>",
            sanitize_header_value(from_name).replace('"', ""),
            sanitize_header_value(from_address)
        )
    };
    let clean_to = sanitize_header_value(submit_email);
    let clean_subj = sanitize_header_value(orig_subject);
    let date_hdr = chrono::Utc::now().to_rfc2822();
    let msg_id = format!("<mm-sc-{}@mailmaster.client>", uuid::Uuid::new_v4().simple());

    let mut out = Vec::with_capacity(raw_eml.len() + 1024);
    let header = format!(
        "From: {clean_from}\r\n\
         To: {clean_to}\r\n\
         Date: {date_hdr}\r\n\
         Message-ID: {msg_id}\r\n\
         Subject: Spam Report: {clean_subj}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         Automated spam submission from MailMaster.\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: message/rfc822\r\n\
         Content-Disposition: attachment; filename=\"spam.eml\"\r\n\
         \r\n"
    );
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(raw_eml);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok(out)
}

/// Build an authentic **RFC 5965** Abuse Reporting Format (`multipart/report; report-type=feedback-report`)
/// message containing a human summary, machine-readable `message/feedback-report`, and `message/rfc822` sample.
#[allow(clippy::too_many_arguments)]
pub fn build_arf_raw_rfc822(
    from_name: &str,
    from_address: &str,
    report_to: &str,
    source_ip: Option<&str>,
    mail_from: &str,
    reported_domain: &str,
    auth_results_summary: Option<&str>,
    arrival_unix: i64,
    raw_eml: &[u8],
    redact_rcpt: bool,
) -> Result<Vec<u8>, String> {
    if !report_to.contains('@') {
        return Err("Invalid ARF abuse recipient email address".into());
    }
    let boundary = format!("----=_MailMaster_ARF_{}", uuid::Uuid::new_v4().simple());
    let clean_from = if from_name.trim().is_empty() {
        sanitize_header_value(from_address)
    } else {
        format!(
            "\"{}\" <{}>",
            sanitize_header_value(from_name).replace('"', ""),
            sanitize_header_value(from_address)
        )
    };
    let clean_to = sanitize_header_value(report_to);
    let date_hdr = chrono::Utc::now().to_rfc2822();
    let arrival_rfc = chrono::DateTime::from_timestamp(arrival_unix, 0)
        .unwrap_or_else(chrono::Utc::now)
        .to_rfc2822();
    let msg_id = format!("<mm-arf-{}@mailmaster.client>", uuid::Uuid::new_v4().simple());

    let mut report_fields = String::new();
    report_fields.push_str("Feedback-Type: abuse\r\n");
    report_fields.push_str("User-Agent: MailMaster/0.2\r\n");
    report_fields.push_str("Version: 1\r\n");
    if !mail_from.trim().is_empty() {
        report_fields.push_str(&format!(
            "Original-Mail-From: {}\r\n",
            sanitize_header_value(mail_from)
        ));
    }
    if !redact_rcpt && !from_address.trim().is_empty() {
        report_fields.push_str(&format!(
            "Original-Rcpt-To: {}\r\n",
            sanitize_header_value(from_address)
        ));
    }
    report_fields.push_str(&format!("Arrival-Date: {arrival_rfc}\r\n"));
    if let Some(ip) = source_ip.filter(|s| !s.trim().is_empty()) {
        report_fields.push_str(&format!("Source-IP: {}\r\n", sanitize_header_value(ip)));
    }
    if !reported_domain.trim().is_empty() {
        report_fields.push_str(&format!(
            "Reported-Domain: {}\r\n",
            sanitize_header_value(reported_domain)
        ));
    }
    if let Some(ar) = auth_results_summary.filter(|s| !s.trim().is_empty()) {
        report_fields.push_str(&format!(
            "Authentication-Results: {}\r\n",
            sanitize_header_value(ar)
        ));
    }

    let attached_eml = if redact_rcpt {
        redact_recipient_headers(raw_eml)
    } else {
        raw_eml.to_vec()
    };

    let human_summary = format!(
        "This is an RFC 5965 email abuse report generated by MailMaster.\r\n\
         Reported sender: {}\r\n\
         Reported domain: {}\r\n\
         Source IP: {}\r\n\
         Arrival date: {}\r\n",
        sanitize_header_value(mail_from),
        sanitize_header_value(reported_domain),
        source_ip.unwrap_or("unknown"),
        arrival_rfc
    );

    let mut out = Vec::with_capacity(attached_eml.len() + 1536);
    let prefix = format!(
        "From: {clean_from}\r\n\
         To: {clean_to}\r\n\
         Date: {date_hdr}\r\n\
         Message-ID: {msg_id}\r\n\
         Subject: Abuse Feedback Report (RFC 5965)\r\n\
         Auto-Submitted: auto-generated\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=feedback-report; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {human_summary}\r\n\
         --{boundary}\r\n\
         Content-Type: message/feedback-report\r\n\
         \r\n\
         {report_fields}\r\n\
         --{boundary}\r\n\
         Content-Type: message/rfc822\r\n\
         Content-Disposition: inline\r\n\
         \r\n"
    );
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(&attached_eml);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok(out)
}

/// Submit a verified public spammer IP address to AbuseIPDB v2 using the user's sealed API key.
/// Category 11 = Email Spam; category 7 = Phishing (added when `is_phishing` is true).
pub async fn submit_abuseipdb_report(
    api_key: &str,
    source_ip: &str,
    is_phishing: bool,
    reported_domain: &str,
) -> Result<String, String> {
    let parsed_ip: IpAddr = source_ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IP address: {source_ip}"))?;
    if !is_public_routable_ip(parsed_ip) {
        return Err(format!("Refusing to report non-public IP {parsed_ip} to AbuseIPDB"));
    }
    ensure_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("MailMaster/0.2")
        .build()
        .map_err(|e| format!("Failed creating AbuseIPDB HTTP client: {e}"))?;

    let categories = if is_phishing { "11,7" } else { "11" };
    let clean_domain = sanitize_header_value(reported_domain);
    let comment = if clean_domain.is_empty() {
        "Unsolicited bulk/phishing email reported via MailMaster".to_owned()
    } else {
        format!("Unsolicited spam/phishing email from domain {clean_domain} reported via MailMaster")
    };

    let resp = client
        .post("https://api.abuseipdb.com/api/v2/report")
        .header("Key", api_key.trim())
        .header("Accept", "application/json")
        .form(&[
            ("ip", parsed_ip.to_string()),
            ("categories", categories.to_owned()),
            ("comment", comment),
        ])
        .send()
        .await
        .map_err(|e| format!("AbuseIPDB request failed: {e}"))?;

    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("AbuseIPDB returned HTTP {status}: {body}"));
    }
    Ok(format!("Reported {parsed_ip} to AbuseIPDB"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_first_public_ip_skipping_private_docker_hops() {
        let raw = concat!(
            "Received: from rspamd (172.22.1.250) by dovecot (172.22.1.251)\r\n",
            "Received: from localhost ([127.0.0.1]) by postfix\r\n",
            "Received: from badhost.spammer.example ([198.51.100.42]) by mail.example.com ([203.0.113.10])\r\n",
            "From: scam@spammer.example\r\n\r\nBody"
        );
        // 198.51.100.42 is RFC 5737 documentation IP (non-public), so test with a real public IP literal:
        let raw_pub = raw.replace("198.51.100.42", "8.8.4.4");
        let ip = extract_originating_source_ip(raw_pub.as_bytes()).expect("public IP");
        assert_eq!(ip, "8.8.4.4");
    }

    #[test]
    fn blocks_private_and_documentation_ips() {
        assert!(!is_public_routable_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("10.0.0.5".parse().unwrap()));
        assert!(!is_public_routable_ip("172.22.1.248".parse().unwrap()));
        assert!(!is_public_routable_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_routable_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("fc00::1".parse().unwrap()));
        assert!(is_public_routable_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn builds_valid_spamcop_and_rfc5965_arf_messages_with_redaction() {
        let sample = b"Delivered-To: victim@example.com\r\nX-Original-To: victim@example.com\r\nFrom: bad@evil.example\r\nSubject: Win Prize\r\n\r\nClick here";
        let sc = build_spamcop_raw_rfc822(
            "User",
            "user@example.com",
            "submit.abc123@spam.spamcop.net",
            "Win Prize",
            sample,
        )
        .expect("spamcop");
        let sc_str = String::from_utf8_lossy(&sc);
        assert!(sc_str.contains("Content-Type: message/rfc822"));
        assert!(sc_str.contains("filename=\"spam.eml\""));
        assert!(sc_str.contains("Click here"));

        let arf = build_arf_raw_rfc822(
            "User",
            "user@example.com",
            "abuse@provider.example",
            Some("1.1.1.1"),
            "bad@evil.example",
            "evil.example",
            Some("spf=fail dmarc=fail"),
            1_764_640_000,
            sample,
            true,
        )
        .expect("arf");
        let arf_str = String::from_utf8_lossy(&arf);
        assert!(arf_str.contains("multipart/report; report-type=feedback-report"));
        assert!(arf_str.contains("Content-Type: message/feedback-report"));
        assert!(arf_str.contains("Feedback-Type: abuse"));
        assert!(arf_str.contains("Source-IP: 1.1.1.1"));
        assert!(arf_str.contains("Delivered-To: <redacted@redacted.invalid>"));
        assert!(!arf_str.contains("victim@example.com"));
        assert!(arf_str.contains("Click here"));
    }
}
