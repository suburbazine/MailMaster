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

/// Run the full multi-layer security inspection pipeline over a parsed email.
pub fn analyze_message(
    email: &ParsedEmail,
    trusted_authserv_id: Option<&str>,
    is_known_contact: bool,
    protected_domains: &[String],
    account_email: Option<&str>,
) -> MessageSecurityReport {
    let mut findings = Vec::new();

    // 1. Auth & Rspamd header analysis
    let auth = auth::inspect_auth_headers(&email.raw_headers, trusted_authserv_id);
    let rspamd = auth::parse_rspamd_headers(&email.raw_headers);
    let local_auth_submission = auth::has_authenticated_local_submission(&email.raw_headers);
    let upstream_spam_flag = auth::has_upstream_spam_header(&email.raw_headers);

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

    if (is_exact_self || is_protected_dom) && !auth_passed {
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

    if email.bidi_controls_stripped > 0 {
        findings.push(SecurityFinding {
            code: "BIDI_OVERRIDE_STRIPPED".into(),
            severity: ThreatLevel::High,
            title: "Hidden bidirectional Unicode spoofing characters stripped".into(),
            detail: format!(
                "Removed {} Unicode BiDi control character(s) commonly used to disguise filenames or text.",
                email.bidi_controls_stripped
            ),
        });
    }

    // 2. Phishing & identity checks (suppress bogus "first-time sender" notice on authentic self-mail)
    let effective_known = is_known_contact || (is_exact_self && (auth_passed || local_auth_submission));
    findings.extend(phishing::analyze_identity(
        email,
        effective_known,
        protected_domains,
    ));

    // 3. Link inspection
    let mut inspected_links = Vec::with_capacity(email.safe_doc.links.len());
    for link in &email.safe_doc.links {
        let inspected = links::inspect_link(&link.visible_text, &link.href);
        if inspected.severity >= ThreatLevel::Medium {
            findings.push(SecurityFinding {
                code: "SUSPICIOUS_LINK".into(),
                severity: inspected.severity,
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
                severity: rep.risk_level,
                title: format!("Attachment threat alert: {}", rep.filename),
                detail: rep.findings.join("; "),
            });
        }
        attachment_reports.push(rep);
    }

    // Compute overall threat level
    let overall_level = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(if is_known_contact && auth.dmarc == auth::AuthVerdict::Pass {
            ThreatLevel::Safe
        } else {
            ThreatLevel::Low
        });

    // Strict rendering policy: default to plain text for unknown senders or elevated risk!
    let default_render_tier = if is_known_contact && overall_level <= ThreatLevel::Low {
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
        );
        assert_eq!(rep_spam.overall_level, ThreatLevel::High);
        assert!(rep_spam.findings.iter().any(|f| f.code == "UPSTREAM_SPAM_FLAG"));
    }
}
