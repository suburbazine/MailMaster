//! Mozilla / Thunderbird RFC Autoconfig XML discovery (`config-v1.1.xml`).
//!
//! Queries in strict HTTPS order:
//! 1. `https://autoconfig.<domain>/mail/config-v1.1.xml?emailaddress=<email>`
//! 2. `https://<domain>/.well-known/autoconfig/mail/config-v1.1.xml`
//! 3. `https://autoconfig.thunderbird.net/v1.1/<domain>` (ISPDB)

use crate::tls;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoconfigResult {
    pub found: bool,
    pub source_url: Option<String>,
    pub provider_name: Option<String>,
    pub imap_host: Option<String>,
    pub imap_port: Option<u16>,
    pub imap_tls_mode: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_tls_mode: Option<String>,
    pub prefers_oauth2: bool,
    pub is_mailcow: bool,
}

/// Auto-discover IMAP/SMTP settings for any email address via HTTPS autoconfig XML.
pub async fn discover_email_autoconfig(email: &str) -> AutoconfigResult {
    tls::ensure_crypto_provider();
    let trimmed = email.trim();
    let Some((_, domain)) = trimmed.rsplit_once('@') else {
        return empty_result();
    };
    let domain_lower = domain.trim().to_ascii_lowercase();
    if domain_lower.is_empty() || !domain_lower.contains('.') {
        return empty_result();
    }

    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(7))
        .user_agent("MailMaster/0.1 (com.xtremission.mailmaster)")
        .build()
    else {
        return empty_result();
    };

    let candidates = [
        format!("https://autoconfig.{domain_lower}/mail/config-v1.1.xml?emailaddress={trimmed}"),
        format!("https://{domain_lower}/.well-known/autoconfig/mail/config-v1.1.xml"),
        format!("https://autoconfig.thunderbird.net/v1.1/{domain_lower}"),
    ];

    for url in candidates {
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(xml) = resp.text().await {
                    if xml.contains("<clientConfig") && xml.contains("<incomingServer") {
                        if let Some(parsed) = parse_autoconfig_xml(&xml, &url) {
                            return parsed;
                        }
                    }
                }
            }
        }
    }

    empty_result()
}

pub fn parse_autoconfig_xml(xml: &str, source_url: &str) -> Option<AutoconfigResult> {
    let provider_name = extract_tag(xml, "displayName");
    let is_mailcow = xml.to_ascii_lowercase().contains("mailcow");
    let prefers_oauth2 = xml.contains("<authentication>OAuth2</authentication>");

    // Prefer implicit SSL (993/465) blocks first; fall back to STARTTLS (143/587).
    let (imap_host, imap_port, imap_tls) = find_best_server(xml, "incomingServer", "imap")?;
    let (smtp_host, smtp_port, smtp_tls) = find_best_server(xml, "outgoingServer", "smtp")
        .unwrap_or((imap_host.clone(), 465, "implicit_tls".into()));

    Some(AutoconfigResult {
        found: true,
        source_url: Some(source_url.to_owned()),
        provider_name,
        imap_host: Some(imap_host),
        imap_port: Some(imap_port),
        imap_tls_mode: Some(imap_tls),
        smtp_host: Some(smtp_host),
        smtp_port: Some(smtp_port),
        smtp_tls_mode: Some(smtp_tls),
        prefers_oauth2,
        is_mailcow,
    })
}

fn find_best_server(xml: &str, outer_tag: &str, server_type: &str) -> Option<(String, u16, String)> {
    let pat = format!(r#"(?s)<{outer_tag}\s+[^>]*type="{server_type}"[^>]*>(.*?)</{outer_tag}>"#);
    let re = Regex::new(&pat).ok()?;
    let mut fallback: Option<(String, u16, String)> = None;

    for cap in re.captures_iter(xml) {
        let block = cap.get(1)?.as_str();
        let host = extract_tag(block, "hostname")?;
        let port = extract_tag(block, "port")?.parse::<u16>().ok()?;
        let sock = extract_tag(block, "socketType").unwrap_or_default().to_ascii_uppercase();
        let tls_mode = if sock == "SSL" {
            "implicit_tls".to_owned()
        } else if sock == "STARTTLS" {
            "starttls".to_owned()
        } else {
            continue; // Refuse plaintext servers
        };
        if tls_mode == "implicit_tls" {
            return Some((host, port, tls_mode));
        }
        if fallback.is_none() {
            fallback = Some((host, port, tls_mode));
        }
    }
    fallback
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let pat = format!(r"(?s)<{tag}>(.*?)</{tag}>");
    let re = Regex::new(&pat).ok()?;
    re.captures(xml)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn empty_result() -> AutoconfigResult {
    AutoconfigResult {
        found: false,
        source_url: None,
        provider_name: None,
        imap_host: None,
        imap_port: None,
        imap_tls_mode: None,
        smtp_host: None,
        smtp_port: None,
        smtp_tls_mode: None,
        prefers_oauth2: false,
        is_mailcow: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mailcow_autoconfig_xml_preferring_implicit_tls() {
        let sample = r#"<?xml version="1.0"?><clientConfig version="1.1">
          <emailProvider id="mail.xtremission.com">
            <displayName>A mailcow mail server</displayName>
            <incomingServer type="imap">
              <hostname>mail.xtremission.com</hostname>
              <port>993</port>
              <socketType>SSL</socketType>
            </incomingServer>
            <incomingServer type="imap">
              <hostname>mail.xtremission.com</hostname>
              <port>143</port>
              <socketType>STARTTLS</socketType>
            </incomingServer>
            <outgoingServer type="smtp">
              <hostname>mail.xtremission.com</hostname>
              <port>465</port>
              <socketType>SSL</socketType>
            </outgoingServer>
          </emailProvider>
        </clientConfig>"#;

        let res = parse_autoconfig_xml(sample, "https://autoconfig.xtremission.com/mail/config-v1.1.xml")
            .expect("parsed");
        assert!(res.found);
        assert!(res.is_mailcow);
        assert_eq!(res.imap_host.as_deref(), Some("mail.xtremission.com"));
        assert_eq!(res.imap_port, Some(993));
        assert_eq!(res.imap_tls_mode.as_deref(), Some("implicit_tls"));
        assert_eq!(res.smtp_port, Some(465));
    }
}
