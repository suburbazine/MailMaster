//! Comprehensive email security & threat-vector analysis engine for MailMaster.
//!
//! Covers:
//! - Authentication header verification (SPF, DKIM, DMARC, ARC, Mailcow Rspamd symbols)
//! - Phishing & spoofing detection (display-name impersonation, Reply-To/Return-Path mismatch,
//!   IDN/Punycode, Unicode mixed-script homographs, lookalike domains, first-time sender)
//! - Link inspection, redirector unwrapping (SafeLinks/Proofpoint), tracking-param stripping
//! - Attachment static inspection (magic-byte mismatch, double extension, zip bombs, Zip Slip,
//!   Office VBA macros & external template injection, PDF JS/OpenAction/Launch/UNC NTLM leaks)
//! - Pure-Rust image Content Disarm & Reconstruction (CDR) pixel transcoding
//! - Windows Mark-of-the-Web (Zone.Identifier ADS) safe file export

pub mod attachments;
pub mod auth;
pub mod links;
pub mod phishing;

use core_mime::ParsedEmail;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatLevel {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl ThreatLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub code: String,
    pub severity: ThreatLevel,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSecurityReport {
    pub overall_level: ThreatLevel,
    pub auth: auth::AuthSummary,
    pub rspamd: Option<auth::RspamdSummary>,
    pub findings: Vec<SecurityFinding>,
    pub inspected_links: Vec<links::InspectedLink>,
    pub attachment_reports: Vec<attachments::AttachmentThreatReport>,
    pub default_render_tier: String, // "plain_text" | "safe_ast"
}

/// Returns `true` when `folder_role` (RFC 6154 role such as `"sent"` or `"drafts"`)
/// or `folder_name` (IMAP mailbox name fallback) identifies a user-authored outbound folder.
pub fn is_outbound_folder(folder_role: Option<&str>, folder_name: Option<&str>) -> bool {
    if let Some(role) = folder_role {
        if role.eq_ignore_ascii_case("sent") || role.eq_ignore_ascii_case("drafts") {
            return true;
        }
    }
    if let Some(name) = folder_name {
        let lower = name.trim().to_ascii_lowercase();
        let leaf = lower.rsplit(['/', '.']).next().unwrap_or(&lower).trim();
        if matches!(
            leaf,
            "sent"
                | "sent items"
                | "sent messages"
                | "sent mail"
                | "outbox"
                | "drafts"
                | "draft"
        ) || lower.ends_with("/sent mail")
        {
            return true;
        }
    }
    false
}

/// Run the full multi-layer security inspection pipeline over a parsed email.
///
/// When `is_outbound_folder` is `true` (e.g. `Sent` or `Drafts`), inbound spoofing/auth/spam
/// rules are suppressed because client-saved sent copies legitimately carry the user's own
/// `From:` address without inbound `Authentication-Results` or `Received` headers, and any
/// informational link/attachment notes are capped at `ThreatLevel::Low` so user-sent mail is
/// never flagged as `Medium`/`High`/`Critical`.
pub fn analyze_message(
    email: &ParsedEmail,
    trusted_authserv_id: Option<&str>,
    is_known_contact: bool,
    protected_domains: &[String],
    account_email: Option<&str>,
    is_outbound_folder: bool,
) -> MessageSecurityReport {
    let mut findings = Vec::new();

    // 1. Auth & Rspamd header analysis
    let auth = auth::inspect_auth_headers(&email.raw_headers, trusted_authserv_id);
    let rspamd = auth::parse_rspamd_headers(&email.raw_headers);
    let local_auth_submission = auth::has_authenticated_local_submission(&email.raw_headers);
    let upstream_spam_flag = auth::has_upstream_spam_header(&email.raw_headers);
    let verified_portal_reply = !is_outbound_folder
        && auth::has_verified_internal_portal_reply(&email.raw_headers, trusted_authserv_id);

    if !is_outbound_folder {
        if auth.dmarc == auth::AuthVerdict::Fail {
            findings.push(SecurityFinding {
                code: "AUTH_DMARC_FAIL".into(),
                severity: ThreatLevel::High,
                title: "DMARC verification failed".into(),
                detail: "Sender domain failed DMARC alignment; this message may be spoofed.".into(),
            });
        }
        if auth.spf == auth::AuthVerdict::Fail {
            findings.push(SecurityFinding {
                code: "AUTH_SPF_FAIL".into(),
                severity: ThreatLevel::Medium,
                title: "SPF verification failed".into(),
                detail: "Sending server IP is not authorized by the sender domain's SPF record.".into(),
            });
        }
        if auth.dkim == auth::AuthVerdict::Fail {
            findings.push(SecurityFinding {
                code: "AUTH_DKIM_FAIL".into(),
                severity: ThreatLevel::Medium,
                title: "DKIM signature invalid".into(),
                detail: "Message signature failed verification or content was modified in transit.".into(),
            });
        }
        if auth.untrusted_header_warning {
            findings.push(SecurityFinding {
                code: "AUTH_UNTRUSTED_BOUNDARY".into(),
                severity: ThreatLevel::Low,
                title: "Authentication-Results not signed by your trusted mail server".into(),
                detail: "No Authentication-Results header matched your configured receiving MX boundary.".into(),
            });
        }

        let mut flagged_rspamd_high = false;
        if let Some(ref rs) = rspamd {
            if rs.score >= 6.0 {
                flagged_rspamd_high = true;
                findings.push(SecurityFinding {
                    code: "RSPAMD_HIGH_SCORE".into(),
                    severity: ThreatLevel::High,
                    title: format!("Mailcow Rspamd flagged high risk (score {:.2})", rs.score),
                    detail: format!("Action: {}. Symbols: {}", rs.action, rs.symbols.join(", ")),
                });
            } else if rs.score >= 3.0 {
                findings.push(SecurityFinding {
                    code: "RSPAMD_ELEVATED_SCORE".into(),
                    severity: ThreatLevel::Medium,
                    title: format!("Elevated Rspamd score ({:.2})", rs.score),
                    detail: format!("Symbols: {}", rs.symbols.join(", ")),
                });
            }
        }

        if upstream_spam_flag && !flagged_rspamd_high {
            findings.push(SecurityFinding {
                code: "UPSTREAM_SPAM_FLAG".into(),
                severity: ThreatLevel::High,
                title: "Mail server flagged this message as spam".into(),
                detail: "Upstream spam headers (X-Spam-Flag / X-Rspamd-Action) marked this email as spam.".into(),
            });
        }

        // Check self-sender / own-domain spoofing vs authenticated local Outlook/client MDN receipts
        let from_addr_lower = email
            .from
            .first()
            .map(|a| a.address.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let from_dom_lower = phishing::extract_domain(&from_addr_lower)
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_exact_self = account_email
            .map(|me| !from_addr_lower.is_empty() && from_addr_lower.eq_ignore_ascii_case(me.trim()))
            .unwrap_or(false);
        let is_protected_dom = !from_dom_lower.is_empty()
            && protected_domains
                .iter()
                .any(|d| d.trim().eq_ignore_ascii_case(&from_dom_lower));
        let auth_passed = auth.dmarc == auth::AuthVerdict::Pass
            || (auth.dkim == auth::AuthVerdict::Pass && auth.spf == auth::AuthVerdict::Pass);
        let subj_lower = email.subject.trim().to_ascii_lowercase();
        let is_mdn_subject = subj_lower.starts_with("not read:") || subj_lower.starts_with("read:");
        let has_null_return_path = email
            .return_path
            .as_deref()
            .map(|rp| rp.trim().trim_matches(&['<', '>', ' '][..]).is_empty())
            .unwrap_or(true);

        if verified_portal_reply {
            findings.push(SecurityFinding {
                code: "VERIFIED_PORTAL_REPLY".into(),
                severity: ThreatLevel::Safe,
                title: "Verified encrypted portal reply".into(),
                detail: "Submitted over OTP-verified HTTPS through your mail server's internal Secure Mail Portal and pre-scanned by Rspamd/ClamAV.".into(),
            });
        } else if (is_exact_self || is_protected_dom) && !auth_passed {
            if local_auth_submission {
                if is_mdn_subject && has_null_return_path {
                    findings.push(SecurityFinding {
                        code: "LOCAL_CLIENT_MDN_RECEIPT".into(),
                        severity: ThreatLevel::Low,
                        title: "Automated Read / Not-Read receipt from your own mail client".into(),
                        detail: "Submitted via authenticated SMTP (ESMTPSA) by one of your clients (e.g. Outlook) when an unread message requesting a receipt was deleted. Disable read receipts in Outlook Options -> Mail -> Tracking to stop these.".into(),
                    });
                }
            } else if is_exact_self {
                findings.push(SecurityFinding {
                    code: "SELF_SENDER_SPOOF".into(),
                    severity: ThreatLevel::Critical,
                    title: "Spoofed self-sender impersonating your own email address".into(),
                    detail: format!(
                        "External/unauthenticated email claims From <{from_addr_lower}> without valid SPF/DKIM/DMARC authentication — classic self-spoofing spam or extortion tactic."
                    ),
                });
            } else {
                findings.push(SecurityFinding {
                    code: "OWN_DOMAIN_SPOOF".into(),
                    severity: ThreatLevel::High,
                    title: format!("Unauthenticated email impersonating your domain ({from_dom_lower})"),
                    detail: format!(
                        "Message claims From <{from_addr_lower}> on your protected domain without passing SPF/DKIM/DMARC or local authenticated submission."
                    ),
                });
            }
        }

        // Subject spam tag (`***SPAM***` / `[SPAM]`) check when not already flagged high
        if subj_lower.contains("***spam***") || subj_lower.starts_with("[spam]") {
            if local_auth_submission && is_mdn_subject {
                findings.push(SecurityFinding {
                    code: "QUOTED_SPAM_SUBJECT".into(),
                    severity: ThreatLevel::Low,
                    title: "Subject references an earlier ***SPAM***-tagged email".into(),
                    detail: "Your mail client quoted the original spam subject inside an automated Not-Read receipt.".into(),
                });
            } else if !flagged_rspamd_high && !upstream_spam_flag {
                findings.push(SecurityFinding {
                    code: "SUBJECT_SPAM_TAG".into(),
                    severity: ThreatLevel::Medium,
                    title: "Subject carries a server ***SPAM*** tag".into(),
                    detail: "A mail filter tagged this subject line as spam.".into(),
                });
            }
        }

        // 2. Phishing & identity checks (suppress bogus "first-time sender" notice on authentic self-mail,
        //    and suppress intentional Display-Name / Reply-To rewriting on verified internal portal replies)
        let effective_known = is_known_contact
            || verified_portal_reply
            || (is_exact_self && (auth_passed || local_auth_submission));
        let mut identity_findings = phishing::analyze_identity(
            email,
            effective_known,
            protected_domains,
        );
        if verified_portal_reply {
            identity_findings.retain(|f| {
                f.code != "DISPLAY_NAME_SPOOF"
                    && f.code != "REPLY_TO_MISMATCH"
                    && f.code != "FIRST_TIME_SENDER"
            });
        }
        findings.extend(identity_findings);
    }

    if email.bidi_controls_stripped > 0 {
        findings.push(SecurityFinding {
            code: "BIDI_OVERRIDE_STRIPPED".into(),
            severity: if is_outbound_folder {
                ThreatLevel::Low
            } else {
                ThreatLevel::High
            },
            title: "Hidden bidirectional Unicode spoofing characters stripped".into(),
            detail: format!(
                "Removed {} Unicode BiDi control character(s) commonly used to disguise filenames or text.",
                email.bidi_controls_stripped
            ),
        });
    }

    // 3. Link inspection (always unwrap trackers & block dangerous URI schemes; keep findings informational in Sent/Drafts)
    let mut inspected_links = Vec::with_capacity(email.safe_doc.links.len());
    for link in &email.safe_doc.links {
        let inspected = links::inspect_link(&link.visible_text, &link.href);
        if inspected.severity >= ThreatLevel::Medium {
            findings.push(SecurityFinding {
                code: "SUSPICIOUS_LINK".into(),
                severity: if is_outbound_folder {
                    ThreatLevel::Low
                } else {
                    inspected.severity
                },
                title: format!("Suspicious link destination: {}", inspected.display_host),
                detail: inspected.warnings.join("; "),
            });
        }
        inspected_links.push(inspected);
    }

    // 4. Attachment static threat inspection
    let mut attachment_reports = Vec::with_capacity(email.attachments.len());
    for att in &email.attachments {
        let rep = attachments::inspect_attachment(&att.filename, &att.declared_mime, &att.bytes);
        if rep.risk_level >= ThreatLevel::Medium {
            findings.push(SecurityFinding {
                code: "RISKY_ATTACHMENT".into(),
                severity: if is_outbound_folder {
                    ThreatLevel::Low
                } else {
                    rep.risk_level
                },
                title: format!("Attachment threat alert: {}", rep.filename),
                detail: rep.findings.join("; "),
            });
        }
        attachment_reports.push(rep);
    }

    // Compute overall threat level
    let overall_level = if is_outbound_folder {
        findings
            .iter()
            .map(|f| f.severity.min(ThreatLevel::Low))
            .max()
            .unwrap_or(ThreatLevel::Safe)
    } else {
        findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(if is_known_contact && auth.dmarc == auth::AuthVerdict::Pass {
                ThreatLevel::Safe
            } else {
                ThreatLevel::Low
            })
    };

    // Strict rendering policy: default to plain text for unknown senders or elevated risk,
    // while keeping the user's own Sent/Drafts copies and verified internal portal replies in Safe AST.
    let default_render_tier = if is_outbound_folder
        || ((is_known_contact || verified_portal_reply) && overall_level <= ThreatLevel::Low)
    {
        "safe_ast".into()
    } else {
        "plain_text".into()
    };

    MessageSecurityReport {
        overall_level,
        auth,
        rspamd,
        findings,
        inspected_links,
        attachment_reports,
        default_render_tier,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_mime::parse_email_bounded;

    #[test]
    fn flags_external_self_spoof_as_critical_and_distinguishes_local_outlook_mdn() {
        let external_spoof = concat!(
            "Return-Path: <bounce@evil.invalid>\r\n",
            "Received: from mail.evil.invalid (198.51.100.22) by mail.example.com with ESMTPS\r\n",
            "From: alice@example.com\r\n",
            "To: alice@example.com\r\n",
            "Subject: I hacked your account\r\n",
            "\r\n",
            "Send bitcoin now."
        );
        let parsed_spoof = parse_email_bounded(external_spoof.as_bytes()).unwrap();
        let rep_spoof = analyze_message(
            &parsed_spoof,
            Some("mail.example.com"),
            false,
            &["example.com".to_owned()],
            Some("alice@example.com"),
            false,
        );
        assert_eq!(rep_spoof.overall_level, ThreatLevel::Critical);
        assert!(rep_spoof.findings.iter().any(|f| f.code == "SELF_SENDER_SPOOF"));

        let local_mdn = concat!(
            "Return-Path: <>\r\n",
            "Received: from mail.example.com ([172.22.1.253]) by dovecot with LMTP\r\n",
            "Received: from [127.0.0.1] (localhost [127.0.0.1]) by localhost with ESMTPSA\r\n",
            "From: <alice@example.com>\r\n",
            "To: <alice@example.com>\r\n",
            "Subject: Not read: ***SPAM*** Offer\r\n",
            "X-Mailer: Microsoft Outlook 16.0\r\n",
            "\r\n"
        );
        let parsed_mdn = parse_email_bounded(local_mdn.as_bytes()).unwrap();
        let rep_mdn = analyze_message(
            &parsed_mdn,
            Some("mail.example.com"),
            false,
            &["example.com".to_owned()],
            Some("alice@example.com"),
            false,
        );
        assert_eq!(rep_mdn.overall_level, ThreatLevel::Low);
        assert!(rep_mdn.findings.iter().any(|f| f.code == "LOCAL_CLIENT_MDN_RECEIPT"));
        assert!(!rep_mdn.findings.iter().any(|f| f.code == "SELF_SENDER_SPOOF"));
        assert!(!rep_mdn.findings.iter().any(|f| f.code == "FIRST_TIME_SENDER"));

        let upstream_spam = concat!(
            "From: promo@bulk.invalid\r\n",
            "To: alice@example.com\r\n",
            "Subject: ***SPAM*** Great deals\r\n",
            "X-Spam-Flag: YES\r\n",
            "\r\n",
            "Buy now"
        );
        let parsed_spam = parse_email_bounded(upstream_spam.as_bytes()).unwrap();
        let rep_spam = analyze_message(
            &parsed_spam,
            Some("mail.example.com"),
            false,
            &["example.com".to_owned()],
            Some("alice@example.com"),
            false,
        );
        assert_eq!(rep_spam.overall_level, ThreatLevel::High);
        assert!(rep_spam.findings.iter().any(|f| f.code == "UPSTREAM_SPAM_FLAG"));
    }

    #[test]
    fn sent_and_drafts_messages_are_never_flagged_critical_or_self_spoofed() {
        assert!(is_outbound_folder(Some("sent"), Some("INBOX")));
        assert!(is_outbound_folder(Some("drafts"), Some("Drafts")));
        assert!(is_outbound_folder(None, Some("Sent")));
        assert!(is_outbound_folder(None, Some("INBOX.Sent")));
        assert!(is_outbound_folder(None, Some("[Gmail]/Sent Mail")));
        assert!(is_outbound_folder(None, Some("Sent Items")));
        assert!(!is_outbound_folder(Some("inbox"), Some("INBOX")));
        assert!(!is_outbound_folder(Some("custom"), Some("Sent Alerts")));
        assert!(!is_outbound_folder(Some("custom"), Some("Consent Forms")));

        // Standard user-sent copy appended to Sent (no Received / Authentication-Results headers)
        let sent_copy = concat!(
            "From: Alice <alice@example.com>\r\n",
            "To: bob@partner.org\r\n",
            "Subject: Project update\r\n",
            "Date: Thu, 3 Dec 2026 11:00:00 +0000\r\n",
            "\r\n",
            "Hi Bob, here is the update."
        );
        let parsed_sent = parse_email_bounded(sent_copy.as_bytes()).unwrap();
        let rep_sent = analyze_message(
            &parsed_sent,
            Some("mail.example.com"),
            false,
            &["example.com".to_owned()],
            Some("alice@example.com"),
            true,
        );
        assert_eq!(rep_sent.overall_level, ThreatLevel::Safe);
        assert_eq!(rep_sent.default_render_tier, "safe_ast");
        assert!(rep_sent.findings.is_empty());

        // Forwarded spam / quoted deceptive link in Sent must remain <= Low (never Critical/High)
        let forwarded_in_sent = concat!(
            "From: Alice <alice@example.com>\r\n",
            "To: abuse@example.com\r\n",
            "Subject: Fwd: ***SPAM*** Look at this link\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<p>FYI: <a href=\"https://evil.invalid/phish\">https://bank.example.com/login</a></p>"
        );
        let parsed_fwd = parse_email_bounded(forwarded_in_sent.as_bytes()).unwrap();
        let rep_fwd = analyze_message(
            &parsed_fwd,
            Some("mail.example.com"),
            false,
            &["example.com".to_owned()],
            Some("alice@example.com"),
            true,
        );
        assert_eq!(rep_fwd.overall_level, ThreatLevel::Low);
        assert_eq!(rep_fwd.default_render_tier, "safe_ast");
        assert!(!rep_fwd.findings.iter().any(|f| f.code == "SELF_SENDER_SPOOF"));
        assert!(!rep_fwd.findings.iter().any(|f| f.code == "SUBJECT_SPAM_TAG"));
        assert_eq!(rep_fwd.inspected_links.len(), 1);
    }

    #[test]
    fn verifies_authentic_internal_portal_reply_and_rejects_external_spoof() {
        let authentic_reply = concat!(
            "Return-Path: <alice@example.com>\r\n",
            "Delivered-To: alice@example.com\r\n",
            "Received: from mail.example.com ([172.22.1.253])\r\n",
            "\tby dovecot with LMTP id TEST123\r\n",
            "\tfor <alice@example.com>; Thu, 03 Dec 2026 06:18:18 -0600\r\n",
            "Received: from mail.example.com (mailcowdockerized-secure-relay-mailcow-1.mailcowdockerized_mailcow-network [172.22.1.245])\r\n",
            "\tby mail.example.com (Postcow) with ESMTP id 93240C0DF6\r\n",
            "\tfor <alice@example.com>; Thu, 03 Dec 2026 06:18:18 -0600 (CST)\r\n",
            "From: \"partner@gmail.com via Xtremission Secure Encryption\" <alice@example.com>\r\n",
            "Reply-To: partner@gmail.com\r\n",
            "To: alice@example.com\r\n",
            "Subject: Re: [Secure] HIPAA Verification Test\r\n",
            "Message-ID: <179630029816.1@secure-portal.local>\r\n",
            "X-SecureMail-Portal-Reply: true\r\n",
            "\r\n",
            "Verified encrypted portal reply body."
        );
        let parsed_ok = parse_email_bounded(authentic_reply.as_bytes()).unwrap();
        let rep_ok = analyze_message(
            &parsed_ok,
            Some("mail.example.com"),
            false,
            &["example.com".to_owned()],
            Some("alice@example.com"),
            false,
        );
        assert_eq!(rep_ok.overall_level, ThreatLevel::Safe);
        assert_eq!(rep_ok.default_render_tier, "safe_ast");
        assert!(rep_ok.findings.iter().any(|f| f.code == "VERIFIED_PORTAL_REPLY"));
        assert!(!rep_ok.findings.iter().any(|f| f.code == "SELF_SENDER_SPOOF"));
        assert!(!rep_ok.findings.iter().any(|f| f.code == "DISPLAY_NAME_SPOOF"));
        assert!(!rep_ok.findings.iter().any(|f| f.code == "REPLY_TO_MISMATCH"));
        assert!(!rep_ok.findings.iter().any(|f| f.code == "FIRST_TIME_SENDER"));

        // External attacker forging X-SecureMail-Portal-Reply + fake internal Received hop
        // MUST still be flagged Critical because Postfix prepends the external public IP hop!
        let forged_external = concat!(
            "Received: from mail.example.com ([172.22.1.253]) by dovecot with LMTP\r\n",
            "Received: from evil.attacker.tld ([198.51.100.44]) by mail.example.com with ESMTPS\r\n",
            "Received: from mail.example.com (secure-relay [172.22.1.245]) by mail.example.com with ESMTP\r\n",
            "From: \"partner@gmail.com via Xtremission Secure Encryption\" <alice@example.com>\r\n",
            "Reply-To: partner@gmail.com\r\n",
            "To: alice@example.com\r\n",
            "Subject: Re: Wire transfer\r\n",
            "Message-ID: <179630029816.2@secure-portal.local>\r\n",
            "X-SecureMail-Portal-Reply: true\r\n",
            "\r\n",
            "Send money immediately."
        );
        let parsed_forged = parse_email_bounded(forged_external.as_bytes()).unwrap();
        let rep_forged = analyze_message(
            &parsed_forged,
            Some("mail.example.com"),
            false,
            &["example.com".to_owned()],
            Some("alice@example.com"),
            false,
        );
        assert_eq!(rep_forged.overall_level, ThreatLevel::Critical);
        assert!(!rep_forged.findings.iter().any(|f| f.code == "VERIFIED_PORTAL_REPLY"));
        assert!(rep_forged.findings.iter().any(|f| f.code == "SELF_SENDER_SPOOF"));
        assert!(rep_forged.findings.iter().any(|f| f.code == "DISPLAY_NAME_SPOOF"));

        // Authentic portal reply carrying a deceptive phishing link MUST still be flagged Critical!
        let reply_with_phish_link = concat!(
            "Received: from mail.example.com ([172.22.1.253]) by dovecot with LMTP\r\n",
            "Received: from mail.example.com (mailcowdockerized-secure-relay-mailcow-1 [172.22.1.245]) by mail.example.com with ESMTP\r\n",
            "From: \"partner@gmail.com via Xtremission Secure Encryption\" <alice@example.com>\r\n",
            "Reply-To: partner@gmail.com\r\n",
            "To: alice@example.com\r\n",
            "Subject: Re: Login link\r\n",
            "Message-ID: <179630029816.3@secure-portal.local>\r\n",
            "X-SecureMail-Portal-Reply: true\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<a href=\"https://evil.invalid/steal\">https://bank.example.com/login</a>"
        );
        let parsed_link = parse_email_bounded(reply_with_phish_link.as_bytes()).unwrap();
        let rep_link = analyze_message(
            &parsed_link,
            Some("mail.example.com"),
            false,
            &["example.com".to_owned()],
            Some("alice@example.com"),
            false,
        );
        assert_eq!(rep_link.overall_level, ThreatLevel::Critical);
        assert!(rep_link.findings.iter().any(|f| f.code == "SUSPICIOUS_LINK"));
    }
}
