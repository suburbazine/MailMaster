//! Link inspection, redirector unwrapping (SafeLinks/Proofpoint), tracking parameter stripping,
//! and deceptive anchor-text vs destination analysis.

use crate::phishing::has_mixed_confusable_scripts;
use crate::ThreatLevel;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use url::Url;

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "yclid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectedLink {
    pub original_href: String,
    pub unwrapped_clean_url: String,
    pub display_host: String,
    pub unicode_host: String,
    pub visible_text: String,
    pub stripped_trackers: Vec<String>,
    pub warnings: Vec<String>,
    pub severity: ThreatLevel,
    pub blocked: bool,
}

pub fn inspect_link(visible_text: &str, raw_href: &str) -> InspectedLink {
    let trimmed = raw_href.trim();
    let lower = trimmed.to_ascii_lowercase();

    // 1. Block dangerous schemes immediately
    let dangerous_schemes = [
        "javascript:",
        "vbscript:",
        "data:",
        "file:",
        "ms-msdt:",
        "search-ms:",
        "ms-officecmd:",
    ];
    if dangerous_schemes.iter().any(|s| lower.starts_with(s)) {
        return InspectedLink {
            original_href: trimmed.to_owned(),
            unwrapped_clean_url: String::new(),
            display_host: "(blocked scheme)".into(),
            unicode_host: String::new(),
            visible_text: visible_text.to_owned(),
            stripped_trackers: Vec::new(),
            warnings: vec![format!("Blocked dangerous URI scheme in link: {trimmed}")],
            severity: ThreatLevel::Critical,
            blocked: true,
        };
    }

    if lower.starts_with("mailto:") {
        return InspectedLink {
            original_href: trimmed.to_owned(),
            unwrapped_clean_url: trimmed.to_owned(),
            display_host: trimmed.trim_start_matches("mailto:").to_owned(),
            unicode_host: String::new(),
            visible_text: visible_text.to_owned(),
            stripped_trackers: Vec::new(),
            warnings: Vec::new(),
            severity: ThreatLevel::Safe,
            blocked: false,
        };
    }

    let Ok(mut url) = Url::parse(trimmed) else {
        return InspectedLink {
            original_href: trimmed.to_owned(),
            unwrapped_clean_url: trimmed.to_owned(),
            display_host: "(invalid URL)".into(),
            unicode_host: String::new(),
            visible_text: visible_text.to_owned(),
            stripped_trackers: Vec::new(),
            warnings: vec!["Malformed URL".into()],
            severity: ThreatLevel::Medium,
            blocked: true,
        };
    };

    let mut warnings = Vec::new();
    let mut severity = ThreatLevel::Safe;

    // 2. Unwrap Microsoft SafeLinks / Proofpoint / Google redirectors
    if let Some(inner) = unwrap_redirector(&url) {
        if let Ok(inner_url) = Url::parse(&inner) {
            url = inner_url;
        }
    }

    // 3. Strip tracking query parameters
    let mut stripped_trackers = Vec::new();
    let kept_pairs: Vec<(String, String)> = url
        .query_pairs()
        .filter_map(|(k, v)| {
            let kl = k.to_ascii_lowercase();
            if TRACKING_PARAMS.contains(&kl.as_str()) {
                stripped_trackers.push(k.into_owned());
                None
            } else {
                Some((k.into_owned(), v.into_owned()))
            }
        })
        .collect();
    if !stripped_trackers.is_empty() {
        if kept_pairs.is_empty() {
            url.set_query(None);
        } else {
            let mut qp = url.query_pairs_mut();
            qp.clear();
            for (k, v) in kept_pairs {
                qp.append_pair(&k, &v);
            }
        }
    }

    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let (unicode_host, _) = idna::domain_to_unicode(&host);

    // 4. Plain HTTP warning
    if url.scheme() == "http" {
        warnings.push("Unencrypted HTTP link (not HTTPS)".into());
        severity = severity.max(ThreatLevel::Low);
    }

    // 5. Embedded credentials (`https://bank.com@evil.tld`)
    if !url.username().is_empty() || url.password().is_some() {
        warnings.push("URL contains embedded userinfo (@) frequently used in phishing".into());
        severity = severity.max(ThreatLevel::Critical);
    }

    // 6. Raw IP address destination
    if host.trim_matches(&['[', ']'][..]).parse::<IpAddr>().is_ok() {
        warnings.push("Link points directly to a raw IP address instead of a domain".into());
        severity = severity.max(ThreatLevel::High);
    }

    // 7. Punycode / Homograph host
    if host.contains("xn--") || has_mixed_confusable_scripts(&unicode_host) {
        warnings.push(format!(
            "Internationalized/homograph host detected: {host} ({unicode_host})"
        ));
        severity = severity.max(ThreatLevel::High);
    }

    // 8. Visible anchor text looks like a URL to a DIFFERENT host!
    let vis_trim = visible_text.trim();
    if vis_trim.starts_with("http://") || vis_trim.starts_with("https://") {
        if let Ok(vis_url) = Url::parse(vis_trim) {
            let vis_host = vis_url.host_str().unwrap_or("").to_ascii_lowercase();
            if !vis_host.is_empty() && vis_host != host {
                warnings.push(format!(
                    "Deceptive link: visible text claims \"{vis_host}\" but destination is \"{host}\""
                ));
                severity = severity.max(ThreatLevel::Critical);
            }
        }
    }

    InspectedLink {
        original_href: trimmed.to_owned(),
        unwrapped_clean_url: url.to_string(),
        display_host: host,
        unicode_host,
        visible_text: visible_text.to_owned(),
        stripped_trackers,
        warnings,
        severity,
        blocked: false,
    }
}

fn unwrap_redirector(url: &Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    if host.ends_with(".safelinks.protection.outlook.com") {
        return url
            .query_pairs()
            .find(|(k, _)| k.eq_ignore_ascii_case("url"))
            .map(|(_, v)| v.into_owned());
    }
    if host == "www.google.com" && url.path() == "/url" {
        return url
            .query_pairs()
            .find(|(k, _)| k == "q" || k == "url")
            .map(|(_, v)| v.into_owned());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_deceptive_link_and_strips_utm() {
        let rep = inspect_link(
            "https://mail.xtremission.com/login",
            "https://evil-phish.tld/steal?utm_source=phish&fbclid=123&id=9",
        );
        assert_eq!(rep.severity, ThreatLevel::Critical);
        assert_eq!(rep.unwrapped_clean_url, "https://evil-phish.tld/steal?id=9");
        assert_eq!(rep.stripped_trackers.len(), 2);
    }

    #[test]
    fn blocks_javascript_scheme() {
        let rep = inspect_link("Click me", "javascript:alert(document.cookie)");
        assert!(rep.blocked);
        assert_eq!(rep.severity, ThreatLevel::Critical);
    }
}
