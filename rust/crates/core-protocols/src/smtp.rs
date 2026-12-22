//! Hardened async SMTP submission client (`lettre` over `tokio-rustls` + `ring`).
//!
//! Supports both Password / App Password (`PLAIN`/`LOGIN`) and OAuth2 (`XOAUTH2`) SASL.
//! Uses pure-Rust dual-stack sockets + privacy-preserving RFC 5321 `EHLO [127.0.0.1]`
//! (immune to mobile IPv6/NAT64 `libetpan` bugs and zero LAN/cellular IP leakage).

use crate::tls::{connect_implicit_tls, ensure_crypto_provider, TlsHandshakeInfo};
use lettre::address::Envelope;
use lettre::message::header::{ContentDisposition, ContentId, ContentTransferEncoding, ContentType};
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
pub struct OutgoingAttachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    /// Optional Content-ID (without angle brackets) for RFC 2387 inline `cid:` images.
    #[serde(default)]
    pub inline_content_id: Option<String>,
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
    /// Optional RFC 5322 `In-Reply-To` parent Message-ID (e.g. `<abc@example.com>`).
    #[serde(default)]
    pub in_reply_to: Option<String>,
    /// Optional RFC 5322 `References` ancestor Message-ID chain (oldest first).
    #[serde(default)]
    pub references: Vec<String>,
    /// Optional file/media attachments and RFC 2387 inline `cid:` images.
    #[serde(default)]
    pub attachments: Vec<OutgoingAttachment>,
}

/// RFC 5321 §4.1.1.1 privacy-preserving address-literal EHLO identity (accepted by Mailcow, Gmail,
/// M365, and Exim while leaking zero LAN IP or local hostname).
fn rfc5321_client_id() -> ClientId {
    ClientId::Domain("[127.0.0.1]".into())
}

/// Probe SMTPS (465 implicit TLS) banner + clean RFC 5321 `EHLO [127.0.0.1]` + `QUIT`.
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
    let _ = reader.get_mut().write_all(b"EHLO [127.0.0.1]\r\n").await;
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

/// Construct an RFC 5322 / RFC 2047-safe [`Mailbox`] from a display name and bare address.
///
/// Unlike formatting `"{name} <{addr}>"` and calling `Mailbox::from_str`, using [`Mailbox::new`]
/// lets `lettre` automatically quote RFC 5322 specials (`.`, `,`, `(`, `)`, `@`, `"`, etc.) and
/// encode UTF-8 display names. When the display name is empty or literally identical to the email
/// address itself (e.g. a Gmail account added without a custom display name), we omit the redundant
/// display name so the `From:` header is cleanly `user@gmail.com`.
fn build_mailbox(display_name: &str, raw_address: &str) -> Result<Mailbox, String> {
    let trimmed_addr = raw_address.trim();
    let bare_addr = trimmed_addr
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(trimmed_addr)
        .trim();
    let addr: Address = bare_addr
        .parse()
        .map_err(|e| format!("Invalid address '{bare_addr}': {e}"))?;

    // Strip any CR/LF to prevent header injection and unwrap redundant outer double quotes.
    let sanitized_name: String = display_name
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();
    let clean_name = sanitized_name.trim();
    let unquoted = clean_name
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .map(str::trim)
        .unwrap_or(clean_name);

    let effective_name = if unquoted.is_empty() || unquoted.eq_ignore_ascii_case(bare_addr) {
        None
    } else {
        Some(unquoted.to_owned())
    };
    Ok(Mailbox::new(effective_name, addr))
}

/// Parse a recipient string such as `user@example.com`, `<user@example.com>`, or
/// `Dr. Jane Smith <user@example.com>` even when the display name contains unquoted RFC 5322
/// special characters like periods, commas, or parentheses.
fn parse_recipient_mailbox(raw: &str) -> Result<Mailbox, String> {
    let trimmed = raw.trim();
    if let Ok(mb) = trimmed.parse::<Mailbox>() {
        return Ok(mb);
    }
    if let (Some(open), Some(close)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if open < close && trimmed[close + 1..].trim().is_empty() {
            let name = trimmed[..open].trim();
            let addr = trimmed[open + 1..close].trim();
            return build_mailbox(name, addr);
        }
    }
    build_mailbox("", trimmed)
}

/// Normalize a raw Message-ID token into RFC 5322 `<local@domain>` form (rejecting whitespace/CR/LF).
fn normalize_rfc5322_msgid(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .trim_matches(&['<', '>', ' ', '\t', '\r', '\n'][..]);
    if stripped.is_empty()
        || !stripped.contains('@')
        || stripped.chars().any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>')
    {
        return None;
    }
    Some(format!("<{stripped}>"))
}

/// Build an RFC 2045 `quoted-printable` UTF-8 text part (guarantees <=76-char lines and avoids
/// `Content-Transfer-Encoding: base64` spam triggers like `MIME_BASE64_TEXT`).
fn build_qp_part(content_type: ContentType, body: String) -> SinglePart {
    SinglePart::builder()
        .header(content_type)
        .header(ContentTransferEncoding::QuotedPrintable)
        .body(body)
}

fn sanitize_attachment_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\' && c != '"' && c != '\r' && c != '\n')
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "attachment.bin".to_owned()
    } else {
        trimmed.chars().take(180).collect()
    }
}

fn escape_html_attr(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn plain_text_to_simple_html(plain: &str) -> String {
    let escaped = escape_html_attr(plain);
    let body = escaped.replace("\r\n", "\n").replace('\n', "<br>");
    format!("<p style=\"margin:0;line-height:1.5;\">{body}</p>")
}

fn parse_attachment_content_type(raw: &str) -> ContentType {
    ContentType::parse(raw.trim()).unwrap_or(ContentType::parse("application/octet-stream").unwrap())
}

fn build_regular_attachment_part(att: &OutgoingAttachment) -> SinglePart {
    let safe_name = sanitize_attachment_filename(&att.filename);
    let ct = parse_attachment_content_type(&att.content_type);
    Attachment::new(safe_name).body(att.data.clone(), ct)
}

fn build_inline_attachment_part(att: &OutgoingAttachment, cid: &str) -> SinglePart {
    let safe_name = sanitize_attachment_filename(&att.filename);
    let ct = parse_attachment_content_type(&att.content_type);
    let clean_cid = cid.trim().trim_matches(&['<', '>'][..]);
    SinglePart::builder()
        .header(ct)
        .header(ContentDisposition::inline_with_name(&safe_name))
        .header(ContentId::from(format!("<{clean_cid}>")))
        .header(ContentTransferEncoding::Base64)
        .body(att.data.clone())
}

/// Core RFC 5322 / RFC 2045 / RFC 2046 / RFC 2387 message builder supporting:
/// - Clean `text/plain`
/// - `multipart/alternative` (plain + sanitized HTML)
/// - `multipart/related` (HTML + inline `cid:` images)
/// - `multipart/mixed` (body + binary/media file attachments)
fn build_rfc5322_message_internal(
    email: &OutgoingEmail,
    allow_empty_recipients: bool,
) -> Result<(Message, String), String> {
    let from_mb = build_mailbox(&email.from_name, &email.from_address)
        .map_err(|e| format!("Invalid From address: {e}"))?;
    let mid_domain = from_mb.email.domain();
    let message_id = format!("<{}@{mid_domain}>", uuid::Uuid::new_v4());
    let mut builder = Message::builder()
        .from(from_mb)
        .message_id(Some(message_id.clone()))
        .date_now()
        .user_agent(format!("MailMaster/{}", env!("CARGO_PKG_VERSION")))
        .subject(&email.subject);

    // RFC 5322 §3.6.4 reply threading headers (prevents FAKE_REPLY_C / broken threads)
    let clean_irt = email
        .in_reply_to
        .as_deref()
        .and_then(normalize_rfc5322_msgid);
    if let Some(ref irt) = clean_irt {
        builder = builder.in_reply_to(irt.clone());
    }
    let mut ref_chain: Vec<String> = Vec::new();
    let mut seen_refs: HashSet<String> = HashSet::new();
    for raw_ref in &email.references {
        if let Some(tok) = normalize_rfc5322_msgid(raw_ref) {
            let key = tok.to_ascii_lowercase();
            if seen_refs.insert(key) {
                ref_chain.push(tok);
            }
        }
    }
    if let Some(irt) = clean_irt {
        let key = irt.to_ascii_lowercase();
        if seen_refs.insert(key) {
            ref_chain.push(irt);
        }
    }
    if ref_chain.len() > 20 {
        // Keep root ancestor + latest 19 messages per RFC 5322 / JWZ threading best practice
        let root = ref_chain[0].clone();
        let tail = ref_chain[ref_chain.len() - 19..].to_vec();
        ref_chain = std::iter::once(root).chain(tail).collect();
    }
    if !ref_chain.is_empty() {
        builder = builder.references(ref_chain.join(" "));
    }

    let valid_to: Vec<&String> = email
        .to_addresses
        .iter()
        .filter(|s| !s.trim().is_empty())
        .collect();
    if !allow_empty_recipients && valid_to.is_empty() {
        return Err("At least one recipient (To) is required".into());
    }
    for to in valid_to {
        match parse_recipient_mailbox(to) {
            Ok(mb) => builder = builder.to(mb),
            Err(e) if !allow_empty_recipients => return Err(format!("Invalid To address {to}: {e}")),
            Err(_) => {}
        }
    }
    for cc in &email.cc_addresses {
        if !cc.trim().is_empty() {
            match parse_recipient_mailbox(cc) {
                Ok(mb) => builder = builder.cc(mb),
                Err(e) if !allow_empty_recipients => return Err(format!("Invalid Cc address {cc}: {e}")),
                Err(_) => {}
            }
        }
    }
    for bcc in &email.bcc_addresses {
        if !bcc.trim().is_empty() {
            match parse_recipient_mailbox(bcc) {
                Ok(mb) => builder = builder.bcc(mb),
                Err(e) if !allow_empty_recipients => return Err(format!("Invalid Bcc address {bcc}: {e}")),
                Err(_) => {}
            }
        }
    }

    let mut inline_atts: Vec<(&OutgoingAttachment, String)> = Vec::new();
    let mut regular_atts: Vec<&OutgoingAttachment> = Vec::new();
    for att in &email.attachments {
        if let Some(cid) = att
            .inline_content_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            inline_atts.push((att, cid.trim_matches(&['<', '>'][..]).to_owned()));
        } else {
            regular_atts.push(att);
        }
    }

    enum BodyPayload {
        Single(SinglePart),
        Multi(MultiPart),
    }

    let body_payload = if let Some((method, ics_body)) = &email.calendar_ics {
        let ct = ContentType::parse(&format!(
            "text/calendar; charset=utf-8; method={}",
            method.trim().to_ascii_uppercase()
        ))
        .unwrap_or_else(|_| ContentType::parse("text/calendar; charset=utf-8").unwrap());
        BodyPayload::Multi(
            MultiPart::alternative()
                .singlepart(build_qp_part(ContentType::TEXT_PLAIN, email.body_plain.clone()))
                .singlepart(build_qp_part(ct, ics_body.clone())),
        )
    } else if email
        .body_html
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .is_some()
        || !inline_atts.is_empty()
    {
        let raw_html = email
            .body_html
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| plain_text_to_simple_html(&email.body_plain));

        let mut extra_inline_tags = String::new();
        for (att, cid) in &inline_atts {
            let needle = format!("cid:{cid}");
            if !raw_html.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()) {
                let alt = escape_html_attr(&sanitize_attachment_filename(&att.filename));
                let esc_cid = escape_html_attr(cid);
                extra_inline_tags.push_str(&format!(
                    "<div style=\"margin-top:12px;\"><img src=\"cid:{esc_cid}\" alt=\"{alt}\" style=\"max-width:100%;height:auto;display:block;border-radius:6px;\"></div>"
                ));
            }
        }

        let merged_html = if extra_inline_tags.is_empty() {
            raw_html
        } else if let Some(idx) = raw_html.to_ascii_lowercase().rfind("</body>") {
            let mut s = String::with_capacity(raw_html.len() + extra_inline_tags.len());
            s.push_str(&raw_html[..idx]);
            s.push_str(&extra_inline_tags);
            s.push_str(&raw_html[idx..]);
            s
        } else {
            format!("{raw_html}{extra_inline_tags}")
        };

        let full_doc = if merged_html.to_ascii_lowercase().contains("<html") {
            merged_html
        } else {
            format!("<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body>{merged_html}</body></html>")
        };

        if !inline_atts.is_empty() {
            let mut related =
                MultiPart::related().singlepart(build_qp_part(ContentType::TEXT_HTML, full_doc));
            for (att, cid) in &inline_atts {
                related = related.singlepart(build_inline_attachment_part(att, cid));
            }
            BodyPayload::Multi(
                MultiPart::alternative()
                    .singlepart(build_qp_part(ContentType::TEXT_PLAIN, email.body_plain.clone()))
                    .multipart(related),
            )
        } else {
            BodyPayload::Multi(
                MultiPart::alternative()
                    .singlepart(build_qp_part(ContentType::TEXT_PLAIN, email.body_plain.clone()))
                    .singlepart(build_qp_part(ContentType::TEXT_HTML, full_doc)),
            )
        }
    } else {
        BodyPayload::Single(build_qp_part(
            ContentType::TEXT_PLAIN,
            email.body_plain.clone(),
        ))
    };

    let msg = if !regular_atts.is_empty() {
        let mut mixed = match body_payload {
            BodyPayload::Single(sp) => MultiPart::mixed().singlepart(sp),
            BodyPayload::Multi(mp) => MultiPart::mixed().multipart(mp),
        };
        for att in regular_atts {
            mixed = mixed.singlepart(build_regular_attachment_part(att));
        }
        builder
            .multipart(mixed)
            .map_err(|e| format!("Failed building multipart/mixed message with attachments: {e}"))?
    } else {
        match body_payload {
            BodyPayload::Single(sp) => builder
                .singlepart(sp)
                .map_err(|e| format!("Failed building RFC 5322 message: {e}"))?,
            BodyPayload::Multi(mp) => builder
                .multipart(mp)
                .map_err(|e| format!("Failed building multipart message: {e}"))?,
        }
    };

    Ok((msg, message_id))
}

/// Build a standards-compliant RFC 5322 / RFC 2045 / RFC 2046 / RFC 2387 message
/// (clean `text/plain`, `multipart/alternative`, `multipart/related` inline images,
/// and `multipart/mixed` file attachments).
pub fn build_rfc5322_message(email: &OutgoingEmail) -> Result<Message, String> {
    build_rfc5322_message_internal(email, false).map(|(msg, _)| msg)
}

/// Build CRLF-normalized RFC 5322 bytes for storing a work-in-progress draft via IMAP `APPEND \Draft`
/// (permits empty `To:` recipients and preserves private `Bcc:` headers).
pub fn build_draft_rfc5322_bytes(email: &OutgoingEmail) -> Result<(Vec<u8>, String), String> {
    let (msg, message_id) = build_rfc5322_message_internal(email, true)?;
    let raw = prepare_sent_copy_bytes(&msg.formatted(), &email.bcc_addresses);
    Ok((raw, message_id))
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
        .hello_name(rfc5321_client_id())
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
        .hello_name(rfc5321_client_id())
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
            in_reply_to: None,
            references: vec![],
            attachments: vec![],
        };
        let msg = build_rfc5322_message(&email).expect("valid multipart email");
        let raw = String::from_utf8_lossy(&msg.formatted()).to_string();
        let mid_line = raw
            .lines()
            .find(|l| l.starts_with("Message-ID:"))
            .expect("RFC 5322 Message-ID header must always be present");
        assert!(
            mid_line.contains("@example.com>"),
            "Message-ID should use sender domain, got: {mid_line}"
        );
        assert!(raw.lines().any(|l| l.starts_with("Date:")));
        assert!(raw.lines().any(|l| l.starts_with("User-Agent: MailMaster/")));
        assert!(raw.contains("multipart/alternative"));
        assert!(!raw.to_ascii_lowercase().contains("content-transfer-encoding: base64"));
        assert!(raw.contains("Content-Transfer-Encoding: quoted-printable"));
        assert!(raw.contains("text/plain"));
        assert!(raw.contains("text/html"));
        // Unwrap RFC 2045 quoted-printable soft line breaks (`=\r\n`) when checking HTML payload
        assert!(raw.replace("=\r\n", "").contains("<strong>bold</strong>"));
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

    #[test]
    fn builds_valid_from_header_when_display_name_is_email_or_has_rfc5322_specials() {
        // Gmail / manual accounts added without a custom display name store `display_name == email`
        let gmail_default = OutgoingEmail {
            from_name: "user.name@gmail.com".into(),
            from_address: "user.name@gmail.com".into(),
            to_addresses: vec!["Dr. Jane Doe <jane@example.com>".into()],
            cc_addresses: vec!["Acme, Inc. <ops@acme.example>".into()],
            bcc_addresses: vec![],
            subject: "Gmail Send Fix".into(),
            body_plain: "Hello from Gmail".into(),
            body_html: None,
            calendar_ics: None,
            in_reply_to: None,
            references: vec![],
            attachments: vec![],
        };
        let msg = build_rfc5322_message(&gmail_default).expect("gmail email-as-display-name must succeed");
        let raw = String::from_utf8_lossy(&msg.formatted()).to_string();
        assert!(raw.contains("From: user.name@gmail.com\r\n"));
        assert!(raw.contains("jane@example.com"));
        assert!(raw.contains("ops@acme.example"));
        // Pure plain-text sends emit text/plain directly with zero multipart HTML bloat
        assert!(!raw.contains("multipart/alternative"));
        assert!(raw.contains("Content-Type: text/plain; charset=utf-8"));

        // Display name containing periods, commas, parentheses, and Unicode must also quote cleanly
        let special_name = OutgoingEmail {
            from_name: "J. Russell (Gmail)".into(),
            from_address: "user.name@gmail.com".into(),
            to_addresses: vec!["to@example.com".into()],
            cc_addresses: vec![],
            bcc_addresses: vec![],
            subject: "Quoted Display Name".into(),
            body_plain: "Body".into(),
            body_html: None,
            calendar_ics: None,
            in_reply_to: None,
            references: vec![],
            attachments: vec![],
        };
        let msg2 = build_rfc5322_message(&special_name).expect("special display name must quote cleanly");
        let raw2 = String::from_utf8_lossy(&msg2.formatted()).to_string();
        let from_line = raw2
            .lines()
            .find(|l| l.starts_with("From:"))
            .expect("From header must exist");
        assert!(
            from_line.contains("<user.name@gmail.com>"),
            "unexpected From header: {from_line}"
        );
        // Must be RFC 5322 quoted or RFC 2047 encoded — never raw unquoted specials
        assert!(
            from_line.contains("\"J. Russell (Gmail)\"") || from_line.contains("=?utf-8?"),
            "expected safe RFC 5322/2047 encoding in From header, got: {from_line}"
        );

        // Truly malformed From address still fails with an informative message
        let bad_addr = OutgoingEmail {
            from_name: "Tester".into(),
            from_address: "not-an-email".into(),
            to_addresses: vec!["to@example.com".into()],
            cc_addresses: vec![],
            bcc_addresses: vec![],
            subject: "Bad".into(),
            body_plain: "Body".into(),
            body_html: None,
            calendar_ics: None,
            in_reply_to: None,
            references: vec![],
            attachments: vec![],
        };
        let err = build_rfc5322_message(&bad_addr).unwrap_err();
        assert!(err.contains("Invalid From address"));
        assert!(err.contains("not-an-email"));
    }

    #[test]
    fn enforces_rfc5322_reply_threading_and_line_length_limits() {
        let long_para = "word ".repeat(500); // 2,500 chars > RFC 5322 998-byte limit!
        let email = OutgoingEmail {
            from_name: "Justin Russell".into(),
            from_address: "jrussell@xtremission.com".into(),
            to_addresses: vec!["client@example.org".into()],
            cc_addresses: vec![],
            bcc_addresses: vec![],
            subject: "Re: Project Plan".into(),
            body_plain: format!("Thanks — confirming details: {long_para}"),
            body_html: Some(format!("<p>Thanks — confirming details: <strong>{long_para}</strong></p>")),
            calendar_ics: None,
            in_reply_to: Some("parent-2@example.org".into()),
            references: vec![
                "<root-1@example.org>".into(),
                "parent-2@example.org".into(),
            ],
            attachments: vec![],
        };
        let msg = build_rfc5322_message(&email).expect("valid reply message");
        let raw_bytes = msg.formatted();
        let raw = String::from_utf8_lossy(&raw_bytes);

        assert!(raw.contains("In-Reply-To: <parent-2@example.org>"));
        assert!(raw.contains("References: <root-1@example.org> <parent-2@example.org>"));
        assert!(!raw.to_ascii_lowercase().contains("content-transfer-encoding: base64"));

        // RFC 5322 §2.1.1: EVERY line MUST be <= 998 octets (excluding CRLF)
        for line in raw_bytes.split(|&b| b == b'\n') {
            let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
            assert!(
                trimmed.len() <= 998,
                "RFC 5322 line length exceeded 998 octets: {} bytes",
                trimmed.len()
            );
        }
    }

    #[test]
    fn builds_multipart_mixed_and_related_with_attachments_and_inline_cid_images() {
        let email = OutgoingEmail {
            from_name: "Jason Russell".into(),
            from_address: "jrussell@xtremission.com".into(),
            to_addresses: vec!["friend@example.org".into()],
            cc_addresses: vec![],
            bcc_addresses: vec!["hidden@example.org".into()],
            subject: "Photos and PDF".into(),
            body_plain: "See photo and attached report.".into(),
            body_html: Some("<p>See photo and attached report.</p>".into()),
            calendar_ics: None,
            in_reply_to: None,
            references: vec![],
            attachments: vec![
                OutgoingAttachment {
                    filename: "photo.png".into(),
                    content_type: "image/png".into(),
                    data: vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
                    inline_content_id: Some("img-1@xtremission.com".into()),
                },
                OutgoingAttachment {
                    filename: "../report.pdf".into(),
                    content_type: "application/pdf".into(),
                    data: b"%PDF-1.7\nhello".to_vec(),
                    inline_content_id: None,
                },
            ],
        };
        let msg = build_rfc5322_message(&email).expect("valid multipart/mixed+related");
        let raw = String::from_utf8_lossy(&msg.formatted()).to_string();
        assert!(raw.contains("multipart/mixed"));
        assert!(raw.contains("multipart/alternative"));
        assert!(raw.contains("multipart/related"));
        assert!(raw.contains("Content-ID: <img-1@xtremission.com>"));
        assert!(raw.replace("=\r\n", "").contains("cid:img-1@xtremission.com"));
        assert!(raw.contains("report.pdf"));
        assert!(!raw.contains("../report.pdf"));
        assert!(raw.contains("application/pdf"));
        assert!(!raw.contains("hidden@example.org"));
    }

    #[test]
    fn builds_draft_rfc5322_without_recipients_and_preserves_bcc() {
        let draft = OutgoingEmail {
            from_name: "Jason Russell".into(),
            from_address: "jrussell@xtremission.com".into(),
            to_addresses: vec![],
            cc_addresses: vec![],
            bcc_addresses: vec!["archive@example.org".into()],
            subject: "Work in progress".into(),
            body_plain: "Half typed email".into(),
            body_html: None,
            calendar_ics: None,
            in_reply_to: None,
            references: vec![],
            attachments: vec![OutgoingAttachment {
                filename: "notes.txt".into(),
                content_type: "text/plain".into(),
                data: b"hello draft".to_vec(),
                inline_content_id: None,
            }],
        };
        let (bytes, mid) = build_draft_rfc5322_bytes(&draft).expect("draft builds without To");
        let text = String::from_utf8_lossy(&bytes);
        assert!(mid.starts_with('<') && mid.ends_with("@xtremission.com>"));
        assert!(text.contains("Subject: Work in progress"));
        assert!(text.contains("Bcc: archive@example.org"));
        assert!(text.contains("notes.txt"));
    }
}
