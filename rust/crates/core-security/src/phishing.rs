//! Sender identity, spoofing, IDN/Punycode homograph, and lookalike domain detection.

use crate::{SecurityFinding, ThreatLevel};
use core_mime::ParsedEmail;
use regex::Regex;

pub fn analyze_identity(
    email: &ParsedEmail,
    is_known_contact: bool,
    protected_domains: &[String],
) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    let Some(from) = email.from.first() else {
        findings.push(SecurityFinding {
            code: "MISSING_FROM".into(),
            severity: ThreatLevel::High,
            title: "Missing From header".into(),
            detail: "Email lacks a valid sender address.".into(),
        });
        return findings;
    };

    let from_addr = from.address.to_ascii_lowercase();
    let from_domain = extract_domain(&from_addr).unwrap_or("");

    // 1. Display name contains a different email address (classic CEO / executive spoofing)
    if let Ok(email_re) = Regex::new(r"(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}") {
        for m in email_re.find_iter(&from.display_name) {
            let embedded = m.as_str().to_ascii_lowercase();
            if embedded != from_addr {
                findings.push(SecurityFinding {
                    code: "DISPLAY_NAME_SPOOF".into(),
                    severity: ThreatLevel::Critical,
                    title: "Display name impersonates a different email address".into(),
                    detail: format!(
                        "Display name shows \"{embedded}\" but actual sender is <{from_addr}>."
                    ),
                });
            }
        }
    }

    // 2. Reply-To domain differs from From domain
    for rt in &email.reply_to {
        let rt_addr = rt.address.to_ascii_lowercase();
        let rt_domain = extract_domain(&rt_addr).unwrap_or("");
        if !rt_domain.is_empty() && !from_domain.is_empty() && rt_domain != from_domain {
            findings.push(SecurityFinding {
                code: "REPLY_TO_MISMATCH".into(),
                severity: ThreatLevel::Medium,
                title: "Reply-To points to a different domain".into(),
                detail: format!(
                    "Replies will go to <{rt_addr}> instead of sender domain {from_domain}."
                ),
            });
        }
    }

    // 3. Return-Path mismatch (note: legitimate ESPs sometimes use bounce subdomains, so keep Low unless paired)
    if let Some(ref rp) = email.return_path {
        let rp_clean = rp.trim_matches(&['<', '>', ' '][..]).to_ascii_lowercase();
        if let Some(rp_dom) = extract_domain(&rp_clean) {
            if !from_domain.is_empty()
                && rp_dom != from_domain
                && !rp_dom.ends_with(&format!(".{from_domain}"))
            {
                findings.push(SecurityFinding {
                    code: "RETURN_PATH_DIFFERENT".into(),
                    severity: ThreatLevel::Low,
                    title: "Envelope Return-Path uses a different domain".into(),
                    detail: format!("Return-Path domain is {rp_dom} (From domain is {from_domain})."),
                });
            }
        }
    }

    // 4. IDN / Punycode & Mixed-Script Unicode Homograph check
    if !from_domain.is_empty() {
        let (unicode_dom, _err) = idna::domain_to_unicode(from_domain);
        if from_domain.contains("xn--") || has_mixed_confusable_scripts(&unicode_dom) {
            findings.push(SecurityFinding {
                code: "HOMOGRAPH_DOMAIN".into(),
                severity: ThreatLevel::High,
                title: "Internationalized / potential homograph sender domain".into(),
                detail: format!(
                    "Sender domain \"{from_domain}\" (Unicode: \"{unicode_dom}\") uses Punycode or mixed Unicode scripts."
                ),
            });
        }

        // 5. Lookalike / typosquatting check against user's own & protected domains
        let normalized_from = normalize_confusables(&unicode_dom);
        for target in protected_domains {
            let t_lower = target.to_ascii_lowercase();
            if from_domain != t_lower && !from_domain.ends_with(&format!(".{t_lower}")) {
                let dist = levenshtein(&normalized_from, &t_lower);
                if dist <= 2 {
                    findings.push(SecurityFinding {
                        code: "LOOKALIKE_DOMAIN".into(),
                        severity: ThreatLevel::Critical,
                        title: format!("Possible lookalike domain impersonating {t_lower}"),
                        detail: format!(
                            "Sender domain \"{from_domain}\" closely resembles your domain \"{t_lower}\" (edit distance {dist})."
                        ),
                    });
                }
            }
        }
    }

    // 6. First-time sender indicator
    if !is_known_contact {
        findings.push(SecurityFinding {
            code: "FIRST_TIME_SENDER".into(),
            severity: ThreatLevel::Low,
            title: "First time receiving mail from this sender".into(),
            detail: format!("No prior trusted contact record for <{from_addr}>. Defaulting to safe plain-text view."),
        });
    }

    findings
}

pub fn extract_domain(email: &str) -> Option<&str> {
    email.rsplit_once('@').map(|(_, d)| d.trim())
}

/// Detect dangerous mixed scripts (e.g., Latin combined with Cyrillic or Greek characters in one domain).
pub fn has_mixed_confusable_scripts(s: &str) -> bool {
    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;
    for ch in s.chars() {
        match ch {
            'a'..='z' | 'A'..='Z' => has_latin = true,
            '\u{0400}'..='\u{04FF}' => has_cyrillic = true,
            '\u{0370}'..='\u{03FF}' => has_greek = true,
            _ => {}
        }
    }
    (has_latin && (has_cyrillic || has_greek)) || (has_cyrillic && has_greek)
}

/// Map common Cyrillic/Greek/leet homoglyphs to ASCII skeletons for lookalike matching.
pub fn normalize_confusables(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'а' | 'А' | 'α' => 'a',
            'е' | 'Е' | 'ε' => 'e',
            'о' | 'О' | 'ο' | '0' => 'o',
            'р' | 'Р' | 'ρ' => 'p',
            'с' | 'С' => 'c',
            'х' | 'Х' | 'χ' => 'x',
            'у' | 'У' => 'y',
            'і' | 'І' | '1' | 'l' | 'I' => 'i',
            'м' | 'М' => 'm',
            'т' | 'Т' => 't',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

pub fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];

    for (i, &ac) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cyrillic_homograph_and_typosquat() {
        assert!(has_mixed_confusable_scripts("xtrеmission.com")); // Cyrillic 'е'
        let skel = normalize_confusables("xtrеmission.com");
        assert_eq!(levenshtein(&skel, "xtremission.com"), 0);
        assert_eq!(levenshtein("xtremisi0n.com", "xtremission.com"), 2);
    }
}
