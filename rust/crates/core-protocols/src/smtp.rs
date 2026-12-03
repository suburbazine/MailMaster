//! Hardened async SMTP submission client (`lettre` over `tokio-rustls` + `ring`).
//!
//! Supports both Password / App Password (`PLAIN`/`LOGIN`) and OAuth2 (`XOAUTH2`) SASL.
//! Uses pure-Rust dual-stack sockets + privacy-preserving `EHLO mailmaster.client`
//! (immune to mobile IPv6/NAT64 `libetpan` bugs and zero LAN/cellular IP leakage).

use crate::tls::{connect_implicit_tls, ensure_crypto_provider, TlsHandshakeInfo};
use lettre::address::Envelope;
use lettre::message::header::ContentType;
use lettre::message::{MultiPart, SinglePart};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Clone)]
pub enum SmtpAuth {
    Password(String),
    OAuth2 { access_token: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpProbeResult {
    pub ok: bool,
    pub banner: Option<String>,
    pub tls: Option<TlsHandshakeInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutgoingEmail {
    pub from_name: String,
    pub from_address: String,
    pub to_addresses: Vec<String>,
    pub cc_addresses: Vec<String>,
    pub bcc_addresses: Vec<String>,
    pub subject: String,
    pub body_plain: String,
    pub body_html: Option<String>,
    /// Optional RFC 5546 iTIP calendar part `(method, ics_body)`, e.g. `("REPLY", ics)`.
    #[serde(default)]
    pub calendar_ics: Option<(String, String)>,
}

/// Probe SMTPS (465 implicit TLS) banner + clean `EHLO mailmaster.client` + `QUIT`.
pub async fn probe_smtps_465(
    host: &str,
    port: u16,
    pinned_cert_sha256: Option<String>,
) -> SmtpProbeResult {
    let (tls_stream, tls_info) = match connect_implicit_tls(host, port, pinned_cert_sha256, 12).await {
        Ok(res) => res,
        Err(e) => {
            return SmtpProbeResult {
                ok: false,
                banner: None,
                tls: None,
                error: Some(e),
            };
        }
    };

    let mut reader = BufReader::new(tls_stream);
    let mut banner = String::new();
    if let Err(e) = reader.read_line(&mut banner).await {
        return SmtpProbeResult {
            ok: false,
            banner: None,
            tls: Some(tls_info),
            error: Some(format!("Failed reading SMTP 220 banner: {e}")),
        };
    }

    let ok_banner = banner.starts_with("220");
    let _ = reader.get_mut().write_all(b"EHLO mailmaster.client\r\n").await;
    let mut ehlo_line = String::new();
    let _ = reader.read_line(&mut ehlo_line).await;
    let _ = reader.get_mut().write_all(b"QUIT\r\n").await;

    SmtpProbeResult {
        ok: ok_banner,
        banner: Some(banner.trim().to_owned()),
        tls: Some(tls_info),
        error: if ok_banner {
            None
        } else {
            Some(format!("Unexpected SMTP banner: {}", banner.trim()))
        },
    }
}

/// Build a standards-compliant RFC 5322 / RFC 2046 message (plain text or `multipart/alternative` HTML + plain).
pub fn build_rfc5322_message(email: &OutgoingEmail) -> Result<Message, String> {
    let from_mb = if email.from_name.trim().is_empty() {
        email.from_address.clone()
    } else {
        format!("{} <{}>", email.from_name.trim(), email.from_address.trim())
    };
    let mut builder = Message::builder()
        .from(
            from_mb
                .parse()
                .map_err(|e| format!("Invalid From address: {e}"))?,
        )
        .subject(&email.subject);

    if email.to_addresses.is_empty() {
        return Err("At least one recipient (To) is required".into());
    }
    for to in &email.to_addresses {
        builder = builder.to(to.parse().map_err(|e| format!("Invalid To address {to}: {e}"))?);
    }
    for cc in &email.cc_addresses {
        if !cc.trim().is_empty() {
            builder = builder.cc(cc.parse().map_err(|e| format!("Invalid Cc address {cc}: {e}"))?);
        }
    }
    for bcc in &email.bcc_addresses {
        if !bcc.trim().is_empty() {
            builder = builder.bcc(bcc.parse().map_err(|e| format!("Invalid Bcc address {bcc}: {e}"))?);
        }
    }

    if let Some((method, ics_body)) = &email.calendar_ics {
        let ct = ContentType::parse(&format!(
            "text/calendar; charset=utf-8; method={}",
            method.trim().to_ascii_uppercase()
        ))
        .unwrap_or_else(|_| ContentType::parse("text/calendar; charset=utf-8").unwrap());
        builder
            .multipart(
                MultiPart::alternative()
                    .singlepart(SinglePart::plain(email.body_plain.clone()))
                    .singlepart(SinglePart::builder().header(ct).body(ics_body.clone())),
            )
            .map_err(|e| format!("Failed building calendar iTIP message: {e}"))
    } else if let Some(html) = email
        .body_html
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        let full_doc = if html.to_ascii_lowercase().contains("<html") {
            html.to_owned()
        } else {
            format!(
                "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body style=\"font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 15px; line-height: 1.5; color: #1f2937;\">{html}</body></html>"
            )
        };
        builder
            .multipart(MultiPart::alternative_plain_html(
                email.body_plain.clone(),
                full_doc,
            ))
            .map_err(|e| format!("Failed building multipart/alternative message: {e}"))
    } else {
        builder
            .header(ContentType::TEXT_PLAIN)
            .body(email.body_plain.clone())
            .map_err(|e| format!("Failed building RFC 5322 message: {e}"))
    }
}

/// SMTP submission outcome together with the exact formatted RFC 5322 bytes for IMAP `APPEND Sent`.
#[derive(Debug, Clone)]
pub struct SentEmailReceipt {
    pub smtp_response: String,
    pub raw_rfc5322: Vec<u8>,
}

/// Returns `true` for SMTP submission servers that automatically archive sent mail server-side
/// (preventing duplicate Sent items when a client would otherwise run IMAP `APPEND`).
pub fn provider_auto_saves_sent(account_kind: &str, smtp_host: &str) -> bool {
    if account_kind.eq_ignore_ascii_case("oauth_google") {
        return true;
    }
    let host = smtp_host.trim().to_ascii_lowercase();
    host == "smtp.gmail.com"
        || host.ends_with(".gmail.com")
        || host == "smtp.googlemail.com"
        || host.ends_with(".googlemail.com")
        || host == "smtp.office365.com"
        || host.ends_with(".office365.com")
        || host == "smtp-mail.outlook.com"
        || host.ends_with(".outlook.com")
        || host == "smtp.live.com"
        || host.ends_with(".live.com")
}

/// Prepare an RFC 3501 compliant CRLF byte buffer for appending to the user's private `Sent`
/// mailbox. Restores `Bcc:` ONLY in this private archived copy (never on the SMTP wire).
pub fn prepare_sent_copy_bytes(raw_rfc5322: &[u8], bcc_addresses: &[String]) -> Vec<u8> {
    // Normalize any lone LF to CRLF for strict RFC 3501 IMAP APPEND compliance.
    let mut normalized = Vec::with_capacity(raw_rfc5322.len() + 64);
    let mut prev = 0u8;
    for &b in raw_rfc5322 {
        if b == b'\n' && prev != b'\r' {
            normalized.push(b'\r');
        }
        normalized.push(b);
        prev = b;
    }

    let clean_bcc: Vec<String> = bcc_addresses
        .iter()
        .map(|s| s.replace(['\r', '\n'], "").trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if clean_bcc.is_empty() {
        return normalized;
    }

    let Some(sep_idx) = normalized.windows(4).position(|w| w == b"\r\n\r\n") else {
        return normalized;
    };
    let header_block = String::from_utf8_lossy(&normalized[..sep_idx]);
    let already_has_bcc = header_block
        .lines()
        .any(|line| line.to_ascii_lowercase().starts_with("bcc:"));
    if already_has_bcc {
        return normalized;
    }

    let bcc_header = format!("\r\nBcc: {}", clean_bcc.join(", "));
    let mut out = Vec::with_capacity(normalized.len() + bcc_header.len());
    out.extend_from_slice(&normalized[..sep_idx]);
    out.extend_from_slice(bcc_header.as_bytes());
    out.extend_from_slice(&normalized[sep_idx..]);
    out
}

/// Send an email over implicit TLS (465) or mandatory STARTTLS (587) using Password or OAuth2 XOAUTH2,
/// returning both the SMTP response and the exact RFC 5322 bytes for optional IMAP `APPEND Sent`.
pub async fn send_email_with_copy(
    host: &str,
    port: u16,
    tls_mode: &str,
    username: &str,
    auth: &SmtpAuth,
    email: &OutgoingEmail,
) -> Result<SentEmailReceipt, String> {
    ensure_crypto_provider();
    let msg = build_rfc5322_message(email)?;
    let raw_rfc5322 = msg.formatted();

    let tls_params = TlsParameters::new(host.to_owned())
        .map_err(|e| format!("Failed configuring SMTP TLS parameters: {e}"))?;
    let tls = if tls_mode == "starttls" || port == 587 {
        Tls::Required(tls_params)
    } else {
        Tls::Wrapper(tls_params)
    };

    let mut transport_builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
        .port(port)
        .tls(tls)
        .hello_name(ClientId::Domain("mailmaster.client".into()))
        .timeout(Some(Duration::from_secs(20)));

    transport_builder = match auth {
        SmtpAuth::Password(pw) => transport_builder
            .credentials(Credentials::new(username.to_owned(), pw.clone())),
        SmtpAuth::OAuth2 { access_token } => transport_builder
            .credentials(Credentials::new(username.to_owned(), access_token.clone()))
            .authentication(vec![Mechanism::Xoauth2]),
    };

    let mailer = transport_builder.build();
    let resp = mailer
        .send(msg)
        .await
        .map_err(|e| format!("SMTP send failed: {e}"))?;
    Ok(SentEmailReceipt {
        smtp_response: resp.message().collect::<Vec<_>>().join(" "),
        raw_rfc5322,
    })
}

/// Send an email over implicit TLS (465) or mandatory STARTTLS (587) using Password or OAuth2 XOAUTH2.
pub async fn send_email(
    host: &str,
    port: u16,
    tls_mode: &str,
    username: &str,
    auth: &SmtpAuth,
    email: &OutgoingEmail,
) -> Result<String, String> {
    let receipt = send_email_with_copy(host, port, tls_mode, username, auth, email).await?;
    Ok(receipt.smtp_response)
}

/// Send a pre-constructed raw RFC 5322 / RFC 5965 MIME payload (used for SpamCop `message/rfc822`
/// and RFC 5965 ARF `multipart/report; report-type=feedback-report` submissions).
#[allow(clippy::too_many_arguments)]
pub async fn send_raw_rfc5322(
    host: &str,
    port: u16,
    tls_mode: &str,
    username: &str,
    auth: &SmtpAuth,
    envelope_from: &str,
    envelope_to: &str,
    raw_bytes: &[u8],
) -> Result<String, String> {
    ensure_crypto_provider();
    let from_addr = envelope_from
        .trim()
        .parse()
        .map_err(|e| format!("Invalid SMTP envelope From '{envelope_from}': {e}"))?;
    let to_addr = envelope_to
        .trim()
        .parse()
        .map_err(|e| format!("Invalid SMTP envelope To '{envelope_to}': {e}"))?;
    let envelope = Envelope::new(Some(from_addr), vec![to_addr])
        .map_err(|e| format!("Invalid SMTP envelope: {e}"))?;

    let tls_params = TlsParameters::new(host.to_owned())
        .map_err(|e| format!("Failed configuring SMTP TLS parameters: {e}"))?;
    let tls = if tls_mode == "starttls" || port == 587 {
        Tls::Required(tls_params)
    } else {
        Tls::Wrapper(tls_params)
    };

    let mut transport_builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
        .port(port)
        .tls(tls)
        .hello_name(ClientId::Domain("mailmaster.client".into()))
        .timeout(Some(Duration::from_secs(25)));

    transport_builder = match auth {
        SmtpAuth::Password(pw) => transport_builder
            .credentials(Credentials::new(username.to_owned(), pw.clone())),
        SmtpAuth::OAuth2 { access_token } => transport_builder
            .credentials(Credentials::new(username.to_owned(), access_token.clone()))
            .authentication(vec![Mechanism::Xoauth2]),
    };

    let mailer = transport_builder.build();
    let resp = mailer
        .send_raw(&envelope, raw_bytes)
        .await
        .map_err(|e| format!("SMTP raw send failed: {e}"))?;
    Ok(resp.message().collect::<Vec<_>>().join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_multipart_alternative_html_email_with_bcc() {
        let email = OutgoingEmail {
            from_name: "MailMaster".into(),
            from_address: "sender@example.com".into(),
            to_addresses: vec!["to@example.com".into()],
            cc_addresses: vec!["cc@example.com".into()],
            bcc_addresses: vec!["bcc@example.com".into()],
            subject: "Rich HTML Test".into(),
            body_plain: "Hello bold world".into(),
            body_html: Some("<p>Hello <strong>bold</strong> world</p>".into()),
            calendar_ics: None,
        };
        let msg = build_rfc5322_message(&email).expect("valid multipart email");
        let raw = String::from_utf8_lossy(&msg.formatted()).to_string();
        assert!(raw.contains("multipart/alternative"));
        assert!(raw.contains("text/plain"));
        assert!(raw.contains("text/html"));
        assert!(raw.contains("<strong>bold</strong>"));
        assert!(raw.contains("cc@example.com"));
        // RFC 5322/5321: Bcc is in envelope, stripped from formatted headers by lettre
        assert!(!raw.contains("bcc@example.com"));

        // Archived Sent-folder copy restores Bcc privately and keeps CRLF endings
        let sent_copy = prepare_sent_copy_bytes(&msg.formatted(), &email.bcc_addresses);
        let sent_str = String::from_utf8_lossy(&sent_copy);
        assert!(sent_str.contains("\r\nBcc: bcc@example.com\r\n\r\n"));

        // Re-running prepare_sent_copy_bytes does not duplicate an existing Bcc header
        let sent_copy_twice = prepare_sent_copy_bytes(&sent_copy, &email.bcc_addresses);
        assert_eq!(sent_copy_twice, sent_copy);
    }

    #[test]
    fn provider_auto_saves_sent_skips_gmail_and_m365_but_not_mailcow() {
        assert!(provider_auto_saves_sent("oauth_google", "smtp.gmail.com"));
        assert!(provider_auto_saves_sent("standard_imap", "smtp.gmail.com"));
        assert!(provider_auto_saves_sent("standard_imap", "smtp.office365.com"));
        assert!(provider_auto_saves_sent("standard_imap", "smtp-mail.outlook.com"));
        assert!(!provider_auto_saves_sent("mailcow", "mail.xtremission.com"));
        assert!(!provider_auto_saves_sent("standard_imap", "mail.example.com"));
    }
}
