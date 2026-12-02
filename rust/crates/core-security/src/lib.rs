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
) -> MessageSecurityReport {
    let mut findings = Vec::new();

    // 1. Auth & Rspamd header analysis
    let auth = auth::inspect_auth_headers(&email.raw_headers, trusted_authserv_id);
    let rspamd = auth::parse_rspamd_headers(&email.raw_headers);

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

    if let Some(ref rs) = rspamd {
        if rs.score >= 6.0 {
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

    // 2. Phishing & identity checks
    findings.extend(phishing::analyze_identity(
        email,
        is_known_contact,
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
