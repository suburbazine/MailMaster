//! Hardened pure-Rust CalDAV (RFC 4791), CardDAV (RFC 6352), iCalendar (RFC 5545),
//! and vCard (RFC 2426 / 6350) client and parser.
//!
//! Security guarantees:
//! - Pure-Rust `reqwest` + `rustls` (TLS 1.3/1.2); supports both OAuth2 `Bearer` tokens
//!   (zero App Passwords on OAuth-enabled Mailcow/SOGo or Google/OIDC DAV) and `Basic` auth.
//! - Zero XML DTD / external entity expansion (rejects `<!DOCTYPE` / `<!ENTITY` upfront).
//! - Hard size limits on DAV XML responses (`MAX_DAV_XML_BYTES`) and individual `.ics`/`.vcf`
//!   resources (`MAX_RESOURCE_BYTES`).
//! - Bounded `RRULE` recurrence expansion (`MAX_RECURRENCE_INSTANCES`) to prevent calendar DoS bombs.
//! - Strips Unicode BiDi override controls (`U+202A–U+202E`, `U+2066–U+2069`) from all text fields.
//! - Never auto-fetches remote `PHOTO;VALUE=URI:` or `ATTACH` URLs.

use crate::tls::ensure_crypto_provider;
use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use url::Url;

pub const MAX_DAV_XML_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RESOURCE_BYTES: usize = 512 * 1024;
pub const MAX_RECURRENCE_INSTANCES: usize = 180;
pub const COLLECTED_ADDRESS_BOOK_SLUG: &str = "mailmaster-collected";

#[derive(Debug, Clone)]
pub enum DavAuth {
    Bearer(String),
    Basic { username: String, password: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DavCollection {
    pub href: String,
    pub display_name: String,
    pub kind: String, // calendar: "calendar" | contacts: "personal" | "collected" | "directory" | "shared"
    pub color_hex: Option<String>,
    pub ctag: Option<String>,
    pub is_read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DavResourceMeta {
    pub href: String,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DavResourceData {
    pub href: String,
    pub etag: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedVCard {
    pub uid: String,
    pub display_name: String,
    pub email: String,
    pub additional_emails: Vec<String>,
    pub phones: Vec<String>,
    pub organization: String,
    pub title: String,
    pub notes: String,
    pub interaction_count: i64,
    pub last_interacted_at: i64,
    pub tier: String, // "saved" | "remembered"
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CalendarAttendee {
    pub name: String,
    pub email: String,
    pub partstat: String, // "NEEDS-ACTION" | "ACCEPTED" | "TENTATIVE" | "DECLINED"
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedCalendarEvent {
    pub uid: String,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub start_unix: i64,
    pub end_unix: i64,
    pub all_day: bool,
    pub organizer_email: Option<String>,
    pub organizer_name: Option<String>,
    pub attendees: Vec<CalendarAttendee>,
    pub rrule: Option<String>,
    pub status: String,
    pub method: Option<String>,
    pub raw_ics: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpandedEventOccurrence {
    pub start_unix: i64,
    pub end_unix: i64,
}

/// Strip dangerous Unicode BiDi overrides and non-printable control characters.
pub fn sanitize_dav_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(
            ch,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{0000}'..='\u{0008}'
                | '\u{000B}'
                | '\u{000C}'
                | '\u{000E}'..='\u{001F}'
                | '\u{007F}'
        ) {
            continue;
        }
        out.push(ch);
    }
    out
}

fn build_dav_client() -> Result<reqwest::Client, String> {
    ensure_crypto_provider();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("MailMaster/0.2 (Rust-DAV)")
        .build()
        .map_err(|e| format!("Failed initializing DAV HTTP client: {e}"))
}

fn apply_dav_auth(req: reqwest::RequestBuilder, auth: &DavAuth) -> reqwest::RequestBuilder {
    match auth {
        DavAuth::Bearer(token) => req.bearer_auth(token),
        DavAuth::Basic { username, password } => req.basic_auth(username, Some(password)),
    }
}

/// Resolve a DAV href (absolute or root-relative `/SOGo/dav/...`) against a base URL.
pub fn resolve_dav_url(base_url: &str, href: &str) -> Result<String, String> {
    let trimmed = href.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return Ok(trimmed.to_owned());
    }
    let base = Url::parse(base_url).map_err(|e| format!("Invalid DAV base URL: {e}"))?;
    base.join(trimmed)
        .map(|u| u.to_string())
        .map_err(|e| format!("Failed resolving DAV href '{trimmed}': {e}"))
}

fn reject_unsafe_xml(xml: &str) -> Result<(), String> {
    if xml.len() > MAX_DAV_XML_BYTES {
        return Err(format!(
            "DAV XML response exceeded safe limit ({} bytes)",
            xml.len()
        ));
    }
    let head = &xml[..xml.len().min(4096)].to_ascii_uppercase();
    if head.contains("<!DOCTYPE") || head.contains("<!ENTITY") {
        return Err("Refusing unsafe DAV XML containing DOCTYPE/ENTITY declarations".into());
    }
    Ok(())
}

/// Discover CalDAV calendars or CardDAV address books under a home URL (`PROPFIND` Depth: 1).
pub async fn discover_collections(
    home_url: &str,
    is_calendar: bool,
    auth: &DavAuth,
) -> Result<Vec<DavCollection>, String> {
    let client = build_dav_client()?;
    let propfind = reqwest::Method::from_bytes(b"PROPFIND").map_err(|e| e.to_string())?;
    let body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CR="urn:ietf:params:xml:ns:carddav" xmlns:CS="http://calendarserver.org/ns/" xmlns:A="http://apple.com/ns/ical/">
  <D:prop>
    <D:resourcetype/>
    <D:displayname/>
    <CS:getctag/>
    <A:calendar-color/>
    <D:current-user-privilege-set/>
  </D:prop>
</D:propfind>"#;

    let resp = apply_dav_auth(client.request(propfind, home_url), auth)
        .header("Depth", "1")
        .header("Content-Type", "application/xml; charset=utf-8")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("DAV PROPFIND failed: {e}"))?;

    let status = resp.status();
    if status.as_u16() == 401 || status.as_u16() == 403 {
        return Err(format!(
            "DAV server denied access ({status}) — check OAuth2 session or DAV permissions"
        ));
    }
    if !status.is_success() && status.as_u16() != 207 {
        return Err(format!("DAV PROPFIND returned HTTP {status}"));
    }

    let xml = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading DAV XML: {e}"))?;
    parse_collections_multistatus(&xml, home_url, is_calendar)
}

/// Parse WebDAV `<multistatus>` `<response>` blocks into calendar or address-book collections.
pub fn parse_collections_multistatus(
    xml: &str,
    home_url: &str,
    is_calendar: bool,
) -> Result<Vec<DavCollection>, String> {
    reject_unsafe_xml(xml)?;
    let home_path = Url::parse(home_url)
        .ok()
        .map(|u| u.path().trim_end_matches('/').to_owned())
        .unwrap_or_default();

    let mut out = Vec::new();
    for block in split_xml_elements(xml, "response") {
        let Some(href_raw) = extract_xml_text(&block, "href") else {
            continue;
        };
        let href = href_raw.trim().to_owned();
        if href.is_empty() {
            continue;
        }
        let norm_href = href.trim_end_matches('/');
        if !home_path.is_empty() && norm_href.eq_ignore_ascii_case(&home_path) {
            continue;
        }
        // Skip non-collection helper files (e.g. SOGo's `personal.ics`, `personal.xml`)
        let lower_href = href.to_ascii_lowercase();
        if lower_href.ends_with(".ics") || lower_href.ends_with(".xml") || lower_href.ends_with(".vcf") {
            continue;
        }

        let res_type = extract_xml_inner(&block, "resourcetype").unwrap_or_default();
        let res_lower = res_type.to_ascii_lowercase();
        if is_calendar {
            // Must be a calendar collection (skip scheduling inbox/outbox)
            if !res_lower.contains("calendar") || res_lower.contains("schedule-inbox") || res_lower.contains("schedule-outbox") {
                continue;
            }
        } else {
            // CardDAV addressbook or collection under Contacts/
            if !res_lower.contains("addressbook") && !res_lower.contains("collection") {
                continue;
            }
        }

        let display_name = extract_xml_text(&block, "displayname")
            .map(|s| sanitize_dav_text(s.trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                norm_href
                    .rsplit('/')
                    .next()
                    .unwrap_or(if is_calendar { "Calendar" } else { "Contacts" })
                    .to_owned()
            });

        let ctag = extract_xml_text(&block, "getctag").map(|s| s.trim().to_owned());
        let color_hex = extract_xml_text(&block, "calendar-color")
            .map(|s| s.trim().to_owned())
            .filter(|s| s.starts_with('#') && (s.len() == 7 || s.len() == 9));

        let privs = extract_xml_inner(&block, "current-user-privilege-set").unwrap_or_default();
        let privs_lower = privs.to_ascii_lowercase();
        let slug = norm_href.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
        let explicitly_no_write = !privs_lower.is_empty()
            && !privs_lower.contains("write")
            && !privs_lower.contains(":all")
            && !privs_lower.contains("<all");
        // SOGo domain-wide directory looks like `/Contacts/xtremission.com/` (contains a dot)
        let is_directory = !is_calendar && slug.contains('.') && slug != "personal";
        let is_read_only = explicitly_no_write || is_directory;

        let kind = if is_calendar {
            "calendar".to_owned()
        } else if slug == COLLECTED_ADDRESS_BOOK_SLUG || slug.contains("collected") {
            "collected".to_owned()
        } else if is_directory {
            "directory".to_owned()
        } else if slug == "personal" {
            "personal".to_owned()
        } else {
            "shared".to_owned()
        };

        out.push(DavCollection {
            href: if href.ends_with('/') { href } else { format!("{href}/") },
            display_name,
            kind,
            color_hex,
            ctag,
            is_read_only,
        });
    }
    Ok(out)
}

/// Ensure a dedicated server-side CardDAV address book exists for MailMaster's
/// Outlook-style Remembered Contacts (`mailmaster-collected/`), creating it via `MKCOL` if needed.
pub async fn ensure_collected_address_book(
    contacts_home_url: &str,
    existing: &[DavCollection],
    auth: &DavAuth,
) -> Result<Option<DavCollection>, String> {
    if let Some(found) = existing.iter().find(|c| c.kind == "collected" && !c.is_read_only) {
        return Ok(Some(found.clone()));
    }
    let home = if contacts_home_url.ends_with('/') {
        contacts_home_url.to_owned()
    } else {
        format!("{contacts_home_url}/")
    };
    let target_url = format!("{home}{COLLECTED_ADDRESS_BOOK_SLUG}/");
    let client = build_dav_client()?;
    let mkcol = reqwest::Method::from_bytes(b"MKCOL").map_err(|e| e.to_string())?;
    let body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:set>
    <D:prop>
      <D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>
      <D:displayname>Remembered Contacts</D:displayname>
    </D:prop>
  </D:set>
</D:mkcol>"#;

    let resp = apply_dav_auth(client.request(mkcol, &target_url), auth)
        .header("Content-Type", "application/xml; charset=utf-8")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("CardDAV MKCOL failed: {e}"))?;

    let code = resp.status().as_u16();
    if code == 201 || code == 200 || code == 204 || code == 405 {
        let href = Url::parse(&target_url)
            .map(|u| u.path().to_owned())
            .unwrap_or_else(|_| target_url.clone());
        return Ok(Some(DavCollection {
            href,
            display_name: "Remembered Contacts".into(),
            kind: "collected".into(),
            color_hex: None,
            ctag: None,
            is_read_only: false,
        }));
    }
    Ok(None)
}

/// List all `.vcf` or `.ics` resource hrefs + ETags inside a collection (`PROPFIND` Depth: 1).
pub async fn list_collection_etags(
    collection_url: &str,
    auth: &DavAuth,
) -> Result<Vec<DavResourceMeta>, String> {
    let client = build_dav_client()?;
    let propfind = reqwest::Method::from_bytes(b"PROPFIND").map_err(|e| e.to_string())?;
    let body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:">
  <D:prop>
    <D:getetag/>
    <D:resourcetype/>
  </D:prop>
</D:propfind>"#;

    let resp = apply_dav_auth(client.request(propfind, collection_url), auth)
        .header("Depth", "1")
        .header("Content-Type", "application/xml; charset=utf-8")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("DAV collection PROPFIND failed: {e}"))?;

    let status = resp.status();
    if !status.is_success() && status.as_u16() != 207 {
        return Err(format!("DAV collection PROPFIND returned HTTP {status}"));
    }
    let xml = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading collection XML: {e}"))?;
    parse_resource_etags_multistatus(&xml, collection_url)
}

pub fn parse_resource_etags_multistatus(
    xml: &str,
    collection_url: &str,
) -> Result<Vec<DavResourceMeta>, String> {
    reject_unsafe_xml(xml)?;
    let col_path = Url::parse(collection_url)
        .ok()
        .map(|u| u.path().trim_end_matches('/').to_owned())
        .unwrap_or_default();

    let mut out = Vec::new();
    for block in split_xml_elements(xml, "response") {
        let Some(href_raw) = extract_xml_text(&block, "href") else {
            continue;
        };
        let href = href_raw.trim().to_owned();
        if href.is_empty() || href.ends_with('/') {
            continue;
        }
        let norm_href = href.trim_end_matches('/');
        if !col_path.is_empty() && norm_href.eq_ignore_ascii_case(&col_path) {
            continue;
        }
        let res_type = extract_xml_inner(&block, "resourcetype").unwrap_or_default();
        if res_type.to_ascii_lowercase().contains("collection") {
            continue;
        }
        let etag = extract_xml_text(&block, "getetag")
            .map(|e| e.trim().trim_matches('"').to_owned())
            .filter(|e| !e.is_empty());
        out.push(DavResourceMeta { href, etag });
    }
    Ok(out)
}

/// Fetch resource payloads (`.vcf` or `.ics`) in batches using CardDAV/CalDAV `multiget` `REPORT`,
/// falling back cleanly to individual `GET` requests if a server doesn't support `multiget`.
pub async fn fetch_dav_resources(
    collection_url: &str,
    hrefs: &[String],
    is_calendar: bool,
    auth: &DavAuth,
) -> Result<Vec<DavResourceData>, String> {
    if hrefs.is_empty() {
        return Ok(Vec::new());
    }
    let client = build_dav_client()?;
    let report = reqwest::Method::from_bytes(b"REPORT").map_err(|e| e.to_string())?;
    let mut results = Vec::with_capacity(hrefs.len());

    for chunk in hrefs.chunks(40) {
        let mut href_xml = String::new();
        for h in chunk {
            href_xml.push_str("  <D:href>");
            href_xml.push_str(&escape_xml(h));
            href_xml.push_str("</D:href>\n");
        }
        let req_xml = if is_calendar {
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\n  <D:prop><D:getetag/><C:calendar-data/></D:prop>\n{href_xml}</C:calendar-multiget>"
            )
        } else {
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<CR:addressbook-multiget xmlns:D=\"DAV:\" xmlns:CR=\"urn:ietf:params:xml:ns:carddav\">\n  <D:prop><D:getetag/><CR:address-data/></D:prop>\n{href_xml}</CR:addressbook-multiget>"
            )
        };

        let resp = apply_dav_auth(client.request(report.clone(), collection_url), auth)
            .header("Depth", "1")
            .header("Content-Type", "application/xml; charset=utf-8")
            .body(req_xml)
            .send()
            .await;

        let mut chunk_ok = false;
        if let Ok(r) = resp {
            if r.status().is_success() || r.status().as_u16() == 207 {
                if let Ok(xml) = r.text().await {
                    if let Ok(parsed) = parse_multiget_response(&xml, is_calendar) {
                        if !parsed.is_empty() {
                            results.extend(parsed);
                            chunk_ok = true;
                        }
                    }
                }
            }
        }

        if !chunk_ok {
            for h in chunk {
                if let Ok(url) = resolve_dav_url(collection_url, h) {
                    if let Ok(r) = apply_dav_auth(client.get(&url), auth).send().await {
                        if r.status().is_success() {
                            let etag = r
                                .headers()
                                .get("etag")
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.trim().trim_matches('"').to_owned());
                            if let Ok(body) = r.text().await {
                                if body.len() <= MAX_RESOURCE_BYTES {
                                    results.push(DavResourceData {
                                        href: h.clone(),
                                        etag,
                                        body,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(results)
}

pub fn parse_multiget_response(xml: &str, is_calendar: bool) -> Result<Vec<DavResourceData>, String> {
    reject_unsafe_xml(xml)?;
    let data_tag = if is_calendar {
        "calendar-data"
    } else {
        "address-data"
    };
    let mut out = Vec::new();
    for block in split_xml_elements(xml, "response") {
        let Some(href) = extract_xml_text(&block, "href") else {
            continue;
        };
        let Some(body) = extract_xml_text(&block, data_tag) else {
            continue;
        };
        if body.len() > MAX_RESOURCE_BYTES || body.trim().is_empty() {
            continue;
        }
        let etag = extract_xml_text(&block, "getetag")
            .map(|e| e.trim().trim_matches('"').to_owned())
            .filter(|e| !e.is_empty());
        out.push(DavResourceData {
            href: href.trim().to_owned(),
            etag,
            body,
        });
    }
    Ok(out)
}

/// Upload or update a `.vcf` or `.ics` resource via `PUT`, returning the new ETag if supplied.
pub async fn put_dav_resource(
    resource_url: &str,
    content_type: &str,
    body: &str,
    if_match_etag: Option<&str>,
    auth: &DavAuth,
) -> Result<Option<String>, String> {
    if body.len() > MAX_RESOURCE_BYTES {
        return Err("Resource exceeds maximum safe upload size".into());
    }
    let client = build_dav_client()?;
    let mut req = apply_dav_auth(client.put(resource_url), auth)
        .header("Content-Type", content_type)
        .body(body.to_owned());
    if let Some(etag) = if_match_etag.filter(|e| !e.trim().is_empty()) {
        req = req.header("If-Match", format!("\"{}\"", etag.trim_matches('"')));
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("DAV PUT failed: {e}"))?;
    let status = resp.status();
    if status.as_u16() == 412 && if_match_etag.is_some() {
        // Retry once without stale If-Match to converge edits cleanly
        let retry = apply_dav_auth(client.put(resource_url), auth)
            .header("Content-Type", content_type)
            .body(body.to_owned())
            .send()
            .await
            .map_err(|e| format!("DAV PUT retry failed: {e}"))?;
        if !retry.status().is_success() {
            return Err(format!("DAV PUT failed with HTTP {}", retry.status()));
        }
        return Ok(retry
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().trim_matches('"').to_owned()));
    }
    if !status.is_success() {
        return Err(format!("DAV PUT returned HTTP {status}"));
    }
    Ok(resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_matches('"').to_owned()))
}

/// Delete a remote `.vcf` or `.ics` resource (404 treated as already deleted).
pub async fn delete_dav_resource(resource_url: &str, auth: &DavAuth) -> Result<(), String> {
    let client = build_dav_client()?;
    let resp = apply_dav_auth(client.delete(resource_url), auth)
        .send()
        .await
        .map_err(|e| format!("DAV DELETE failed: {e}"))?;
    let code = resp.status().as_u16();
    if resp.status().is_success() || code == 404 {
        Ok(())
    } else {
        Err(format!("DAV DELETE returned HTTP {code}"))
    }
}

// =============================================================================
// Bounded RFC 2426 / 6350 vCard Parser & Serializer
// =============================================================================

pub fn parse_vcard(raw: &str) -> Option<ParsedVCard> {
    if raw.len() > MAX_RESOURCE_BYTES {
        return None;
    }
    let lines = unfold_content_lines(raw);
    let mut uid = String::new();
    let mut fn_name = String::new();
    let mut n_name = String::new();
    let mut emails: Vec<String> = Vec::new();
    let mut phones: Vec<String> = Vec::new();
    let mut org = String::new();
    let mut title = String::new();
    let mut notes = String::new();
    let mut interactions: i64 = 0;
    let mut last_seen: i64 = 0;
    let mut tier = "saved".to_owned();
    let mut in_vcard = false;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("BEGIN:VCARD") {
            in_vcard = true;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("END:VCARD") {
            break;
        }
        if !in_vcard {
            continue;
        }
        let Some((key_part, val_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let prop_name = key_part
            .split(';')
            .next()
            .unwrap_or("")
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let val = sanitize_dav_text(&unescape_dav_value(val_raw.trim()));

        match prop_name.as_str() {
            "UID" => uid = val,
            "FN" => fn_name = val,
            "N" => {
                // Family;Given;Additional;Prefix;Suffix -> "Given Family"
                let parts: Vec<&str> = val.split(';').map(str::trim).collect();
                let given = parts.get(1).copied().unwrap_or("");
                let family = parts.first().copied().unwrap_or("");
                let joined = format!("{given} {family}").trim().to_owned();
                if !joined.is_empty() {
                    n_name = joined;
                }
            }
            "EMAIL" => {
                let clean_email = val.trim().trim_start_matches("mailto:").to_ascii_lowercase();
                if clean_email.contains('@') && !emails.contains(&clean_email) {
                    emails.push(clean_email);
                }
            }
            "TEL" => {
                let clean = val.trim().to_owned();
                if !clean.is_empty() && !phones.contains(&clean) {
                    phones.push(clean);
                }
            }
            "ORG" => {
                org = val
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" · ");
            }
            "TITLE" => title = val,
            "NOTE" => notes = val,
            "X-MAILMASTER-INTERACTIONS" => {
                interactions = val.parse::<i64>().unwrap_or(0).max(0);
            }
            "X-MAILMASTER-LAST-SEEN" => {
                last_seen = val.parse::<i64>().unwrap_or(0).max(0);
            }
            "X-MAILMASTER-TIER" => {
                if val.eq_ignore_ascii_case("remembered") {
                    tier = "remembered".to_owned();
                }
            }
            // Deliberately ignore remote PHOTO URLs (zero tracker / SSRF exposure)
            "PHOTO" => {}
            _ => {}
        }
    }

    if !in_vcard && fn_name.is_empty() && emails.is_empty() {
        return None;
    }
    let primary_email = emails.first().cloned().unwrap_or_default();
    let additional_emails = if emails.len() > 1 {
        emails[1..].to_vec()
    } else {
        Vec::new()
    };
    let display_name = if !fn_name.is_empty() {
        fn_name
    } else if !n_name.is_empty() {
        n_name
    } else if !primary_email.is_empty() {
        primary_email.clone()
    } else {
        "Unnamed Contact".to_owned()
    };
    if uid.is_empty() {
        uid = if !primary_email.is_empty() {
            format!("mm-{}", deterministic_slug(&primary_email))
        } else {
            uuid::Uuid::new_v4().to_string()
        };
    }

    Some(ParsedVCard {
        uid,
        display_name,
        email: primary_email,
        additional_emails,
        phones,
        organization: org,
        title,
        notes,
        interaction_count: interactions,
        last_interacted_at: last_seen,
        tier,
    })
}

/// Serialize a contact to RFC 2426 vCard 3.0 (widely compatible with SOGo, iOS, macOS, Thunderbird, DAVx5).
pub fn serialize_vcard(c: &ParsedVCard) -> String {
    let mut lines = Vec::new();
    lines.push("BEGIN:VCARD".to_owned());
    lines.push("VERSION:3.0".to_owned());
    lines.push("PRODID:-//MailMaster//CardDAV//EN".to_owned());
    lines.push(format!("UID:{}", escape_dav_value(&sanitize_dav_text(&c.uid))));
    let clean_name = sanitize_dav_text(c.display_name.trim());
    let fn_val = if clean_name.is_empty() {
        c.email.clone()
    } else {
        clean_name
    };
    lines.push(format!("FN:{}", escape_dav_value(&fn_val)));
    let (given, family) = split_display_name(&fn_val);
    lines.push(format!(
        "N:{};{};;;",
        escape_dav_value(&family),
        escape_dav_value(&given)
    ));
    if !c.email.trim().is_empty() {
        lines.push(format!(
            "EMAIL;TYPE=INTERNET,PREF:{}",
            escape_dav_value(c.email.trim())
        ));
    }
    for extra in &c.additional_emails {
        let e = extra.trim();
        if !e.is_empty() && !e.eq_ignore_ascii_case(c.email.trim()) {
            lines.push(format!("EMAIL;TYPE=INTERNET:{}", escape_dav_value(e)));
        }
    }
    for phone in &c.phones {
        let p = sanitize_dav_text(phone.trim());
        if !p.is_empty() {
            lines.push(format!("TEL;TYPE=VOICE:{}", escape_dav_value(&p)));
        }
    }
    if !c.organization.trim().is_empty() {
        lines.push(format!(
            "ORG:{}",
            escape_dav_value(&sanitize_dav_text(c.organization.trim()))
        ));
    }
    if !c.title.trim().is_empty() {
        lines.push(format!(
            "TITLE:{}",
            escape_dav_value(&sanitize_dav_text(c.title.trim()))
        ));
    }
    if !c.notes.trim().is_empty() {
        lines.push(format!(
            "NOTE:{}",
            escape_dav_value(&sanitize_dav_text(c.notes.trim()))
        ));
    }
    if c.interaction_count > 0 {
        lines.push(format!("X-MAILMASTER-INTERACTIONS:{}", c.interaction_count));
    }
    if c.last_interacted_at > 0 {
        lines.push(format!("X-MAILMASTER-LAST-SEEN:{}", c.last_interacted_at));
    }
    if c.tier == "remembered" {
        lines.push("X-MAILMASTER-TIER:remembered".to_owned());
    }
    lines.push(format!(
        "REV:{}",
        Utc::now().format("%Y%m%dT%H%M%SZ")
    ));
    lines.push("END:VCARD".to_owned());
    format!("{}\r\n", lines.join("\r\n"))
}

// =============================================================================
// Bounded RFC 5545 iCalendar Parser, Serializer, RRULE Expander & iTIP Reply
// =============================================================================

pub fn parse_ics_events(raw: &str) -> Vec<ParsedCalendarEvent> {
    if raw.len() > MAX_RESOURCE_BYTES {
        return Vec::new();
    }
    let lines = unfold_content_lines(raw);
    let mut method: Option<String> = None;
    let mut events = Vec::new();

    let mut in_event = false;
    let mut in_subcomponent = 0usize; // Skip VALARM nested inside VEVENT
    let mut uid = String::new();
    let mut summary = String::new();
    let mut description = String::new();
    let mut location = String::new();
    let mut start_unix: Option<i64> = None;
    let mut end_unix: Option<i64> = None;
    let mut duration_secs: Option<i64> = None;
    let mut all_day = false;
    let mut organizer_email: Option<String> = None;
    let mut organizer_name: Option<String> = None;
    let mut attendees: Vec<CalendarAttendee> = Vec::new();
    let mut rrule: Option<String> = None;
    let mut status = "CONFIRMED".to_owned();

    for line in lines {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper == "BEGIN:VEVENT" {
            in_event = true;
            in_subcomponent = 0;
            uid.clear();
            summary.clear();
            description.clear();
            location.clear();
            start_unix = None;
            end_unix = None;
            duration_secs = None;
            all_day = false;
            organizer_email = None;
            organizer_name = None;
            attendees.clear();
            rrule = None;
            status = "CONFIRMED".to_owned();
            continue;
        }
        if upper == "END:VEVENT" && in_event {
            in_event = false;
            if let Some(st) = start_unix {
                let et = end_unix
                    .or_else(|| duration_secs.map(|d| st + d))
                    .unwrap_or_else(|| if all_day { st + 86_400 } else { st + 3600 });
                let final_uid = if uid.is_empty() {
                    uuid::Uuid::new_v4().to_string()
                } else {
                    uid.clone()
                };
                events.push(ParsedCalendarEvent {
                    uid: final_uid,
                    summary: if summary.is_empty() {
                        "(No title)".to_owned()
                    } else {
                        summary.clone()
                    },
                    description: description.clone(),
                    location: location.clone(),
                    start_unix: st,
                    end_unix: et.max(st),
                    all_day,
                    organizer_email: organizer_email.clone(),
                    organizer_name: organizer_name.clone(),
                    attendees: attendees.clone(),
                    rrule: rrule.clone(),
                    status: status.clone(),
                    method: method.clone(),
                    raw_ics: raw.to_owned(),
                });
            }
            continue;
        }
        if in_event && upper.starts_with("BEGIN:") {
            in_subcomponent += 1;
            continue;
        }
        if in_event && upper.starts_with("END:") {
            in_subcomponent = in_subcomponent.saturating_sub(1);
            continue;
        }

        let Some((key_part, val_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let mut param_iter = key_part.split(';');
        let prop_name = param_iter.next().unwrap_or("").to_ascii_uppercase();
        let params: HashMap<String, String> = param_iter
            .filter_map(|p| {
                let (k, v) = p.split_once('=')?;
                Some((
                    k.trim().to_ascii_uppercase(),
                    v.trim().trim_matches('"').to_owned(),
                ))
            })
            .collect();

        if !in_event {
            if prop_name == "METHOD" {
                method = Some(val_raw.trim().to_ascii_uppercase());
            }
            continue;
        }
        if in_subcomponent > 0 {
            continue;
        }

        let val_clean = sanitize_dav_text(&unescape_dav_value(val_raw.trim()));
        match prop_name.as_str() {
            "UID" => uid = val_clean,
            "SUMMARY" => summary = val_clean,
            "DESCRIPTION" => description = val_clean,
            "LOCATION" => location = val_clean,
            "DTSTART" => {
                let is_date = params
                    .get("VALUE")
                    .map(|v| v.eq_ignore_ascii_case("DATE"))
                    .unwrap_or(false)
                    || (val_raw.trim().len() == 8 && val_raw.trim().chars().all(|c| c.is_ascii_digit()));
                all_day = is_date;
                start_unix = parse_ical_timestamp(val_raw.trim());
            }
            "DTEND" => {
                end_unix = parse_ical_timestamp(val_raw.trim());
            }
            "DURATION" => {
                duration_secs = parse_ical_duration(val_raw.trim());
            }
            "ORGANIZER" => {
                let email = val_clean
                    .trim()
                    .trim_start_matches("mailto:")
                    .trim_start_matches("MAILTO:")
                    .to_ascii_lowercase();
                if !email.is_empty() {
                    organizer_email = Some(email);
                }
                organizer_name = params.get("CN").map(|s| sanitize_dav_text(s));
            }
            "ATTENDEE" => {
                let email = val_clean
                    .trim()
                    .trim_start_matches("mailto:")
                    .trim_start_matches("MAILTO:")
                    .to_ascii_lowercase();
                if !email.is_empty() && attendees.len() < 128 {
                    let name = params
                        .get("CN")
                        .map(|s| sanitize_dav_text(s))
                        .unwrap_or_else(|| email.clone());
                    let partstat = params
                        .get("PARTSTAT")
                        .cloned()
                        .unwrap_or_else(|| "NEEDS-ACTION".to_owned())
                        .to_ascii_uppercase();
                    attendees.push(CalendarAttendee {
                        name,
                        email,
                        partstat,
                    });
                }
            }
            "RRULE" => {
                if !val_raw.trim().is_empty() {
                    rrule = Some(val_raw.trim().to_ascii_uppercase());
                }
            }
            "STATUS" => {
                if !val_clean.is_empty() {
                    status = val_clean.to_ascii_uppercase();
                }
            }
            // Deliberately ignore ATTACH remote URLs
            "ATTACH" => {}
            _ => {}
        }
    }

    events
}

/// Serialize a calendar event to RFC 5545 `.ics` suitable for CalDAV `PUT`.
pub fn serialize_ics_event(ev: &ParsedCalendarEvent) -> String {
    let mut lines = Vec::new();
    lines.push("BEGIN:VCALENDAR".to_owned());
    lines.push("VERSION:2.0".to_owned());
    lines.push("PRODID:-//MailMaster//CalDAV//EN".to_owned());
    if let Some(m) = ev.method.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("METHOD:{}", m.to_ascii_uppercase()));
    }
    lines.push("BEGIN:VEVENT".to_owned());
    lines.push(format!("UID:{}", escape_dav_value(&sanitize_dav_text(&ev.uid))));
    lines.push(format!("DTSTAMP:{}", Utc::now().format("%Y%m%dT%H%M%SZ")));
    if ev.all_day {
        let s = Utc
            .timestamp_opt(ev.start_unix, 0)
            .single()
            .unwrap_or_else(Utc::now);
        let e = Utc
            .timestamp_opt(ev.end_unix.max(ev.start_unix + 86_400), 0)
            .single()
            .unwrap_or_else(|| s + ChronoDuration::days(1));
        lines.push(format!("DTSTART;VALUE=DATE:{}", s.format("%Y%m%d")));
        lines.push(format!("DTEND;VALUE=DATE:{}", e.format("%Y%m%d")));
    } else {
        let s = Utc
            .timestamp_opt(ev.start_unix, 0)
            .single()
            .unwrap_or_else(Utc::now);
        let e = Utc
            .timestamp_opt(ev.end_unix.max(ev.start_unix + 900), 0)
            .single()
            .unwrap_or_else(|| s + ChronoDuration::hours(1));
        lines.push(format!("DTSTART:{}", s.format("%Y%m%dT%H%M%SZ")));
        lines.push(format!("DTEND:{}", e.format("%Y%m%dT%H%M%SZ")));
    }
    lines.push(format!(
        "SUMMARY:{}",
        escape_dav_value(&sanitize_dav_text(&ev.summary))
    ));
    if !ev.location.trim().is_empty() {
        lines.push(format!(
            "LOCATION:{}",
            escape_dav_value(&sanitize_dav_text(ev.location.trim()))
        ));
    }
    if !ev.description.trim().is_empty() {
        lines.push(format!(
            "DESCRIPTION:{}",
            escape_dav_value(&sanitize_dav_text(ev.description.trim()))
        ));
    }
    if let Some(org) = ev.organizer_email.as_deref().filter(|s| !s.is_empty()) {
        if let Some(name) = ev.organizer_name.as_deref().filter(|s| !s.is_empty()) {
            lines.push(format!(
                "ORGANIZER;CN=\"{}\":mailto:{}",
                sanitize_dav_text(name).replace('"', ""),
                org.trim()
            ));
        } else {
            lines.push(format!("ORGANIZER:mailto:{}", org.trim()));
        }
    }
    for att in &ev.attendees {
        if att.email.trim().is_empty() {
            continue;
        }
        let cn = sanitize_dav_text(&att.name).replace('"', "");
        let ps = if att.partstat.is_empty() {
            "NEEDS-ACTION"
        } else {
            att.partstat.as_str()
        };
        lines.push(format!(
            "ATTENDEE;CN=\"{cn}\";PARTSTAT={ps}:mailto:{}",
            att.email.trim()
        ));
    }
    if let Some(rrule) = ev.rrule.as_deref().filter(|s| !s.trim().is_empty()) {
        lines.push(format!("RRULE:{}", rrule.trim().to_ascii_uppercase()));
    }
    lines.push(format!(
        "STATUS:{}",
        if ev.status.is_empty() {
            "CONFIRMED"
        } else {
            ev.status.as_str()
        }
    ));
    lines.push("END:VEVENT".to_owned());
    lines.push("END:VCALENDAR".to_owned());
    format!("{}\r\n", lines.join("\r\n"))
}

/// Build an RFC 5546 iTIP `METHOD:REPLY` calendar response (`ACCEPTED`, `TENTATIVE`, or `DECLINED`).
pub fn build_itip_reply_ics(
    invite: &ParsedCalendarEvent,
    attendee_email: &str,
    attendee_name: &str,
    partstat: &str,
) -> String {
    let norm_stat = match partstat.to_ascii_uppercase().as_str() {
        "ACCEPTED" => "ACCEPTED",
        "TENTATIVE" => "TENTATIVE",
        "DECLINED" => "DECLINED",
        _ => "TENTATIVE",
    };
    let reply_event = ParsedCalendarEvent {
        uid: invite.uid.clone(),
        summary: invite.summary.clone(),
        description: String::new(),
        location: invite.location.clone(),
        start_unix: invite.start_unix,
        end_unix: invite.end_unix,
        all_day: invite.all_day,
        organizer_email: invite.organizer_email.clone(),
        organizer_name: invite.organizer_name.clone(),
        attendees: vec![CalendarAttendee {
            name: attendee_name.to_owned(),
            email: attendee_email.to_ascii_lowercase(),
            partstat: norm_stat.to_owned(),
        }],
        rrule: None,
        status: invite.status.clone(),
        method: Some("REPLY".to_owned()),
        raw_ics: String::new(),
    };
    serialize_ics_event(&reply_event)
}

/// Expand a calendar event (including bounded `RRULE` recurrences) within `[window_start, window_end]`.
/// Strictly bounded by `MAX_RECURRENCE_INSTANCES` to protect against malicious infinite RRULE bombs.
pub fn expand_event_occurrences(
    start_unix: i64,
    end_unix: i64,
    rrule: Option<&str>,
    window_start: i64,
    window_end: i64,
) -> Vec<ExpandedEventOccurrence> {
    let duration = (end_unix - start_unix).max(0);
    let Some(rule_str) = rrule.map(str::trim).filter(|s| !s.is_empty()) else {
        if end_unix >= window_start && start_unix <= window_end {
            return vec![ExpandedEventOccurrence {
                start_unix,
                end_unix,
            }];
        }
        return Vec::new();
    };

    let mut freq = "";
    let mut interval: i64 = 1;
    let mut count_limit: Option<usize> = None;
    let mut until_unix: Option<i64> = None;

    for part in rule_str.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            match k.trim().to_ascii_uppercase().as_str() {
                "FREQ" => freq = v.trim(),
                "INTERVAL" => {
                    interval = v.trim().parse::<i64>().unwrap_or(1).clamp(1, 366);
                }
                "COUNT" => {
                    count_limit = v
                        .trim()
                        .parse::<usize>()
                        .ok()
                        .map(|c| c.min(MAX_RECURRENCE_INSTANCES));
                }
                "UNTIL" => {
                    until_unix = parse_ical_timestamp(v.trim());
                }
                _ => {}
            }
        }
    }

    let mut out = Vec::new();
    let mut cur = match Utc.timestamp_opt(start_unix, 0).single() {
        Some(dt) => dt,
        None => return out,
    };
    let max_steps = count_limit.unwrap_or(MAX_RECURRENCE_INSTANCES).min(MAX_RECURRENCE_INSTANCES);

    for step in 0..max_steps {
        let ts = cur.timestamp();
        if let Some(u) = until_unix {
            if ts > u {
                break;
            }
        }
        if ts > window_end {
            break;
        }
        if ts + duration >= window_start {
            out.push(ExpandedEventOccurrence {
                start_unix: ts,
                end_unix: ts + duration,
            });
        }
        if step + 1 >= max_steps {
            break;
        }
        cur = match freq.to_ascii_uppercase().as_str() {
            "DAILY" => cur + ChronoDuration::days(interval),
            "WEEKLY" => cur + ChronoDuration::weeks(interval),
            "MONTHLY" => add_months_clamped(cur, interval as u32),
            "YEARLY" => add_months_clamped(cur, (interval as u32).saturating_mul(12)),
            _ => break,
        };
    }

    out
}

/// Extract http/https URLs from event descriptions/locations so the UI can route meeting links
/// through MailMaster's Link Security Interstitial.
pub fn extract_urls_from_text(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for token in text.split_whitespace() {
        let cleaned = token
            .trim_matches(|c: char| matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';'));
        if (cleaned.starts_with("https://") || cleaned.starts_with("http://"))
            && Url::parse(cleaned).is_ok()
            && !urls.iter().any(|u| u == cleaned)
        {
            urls.push(cleaned.to_owned());
            if urls.len() >= 16 {
                break;
            }
        }
    }
    urls
}

fn add_months_clamped(dt: chrono::DateTime<Utc>, months: u32) -> chrono::DateTime<Utc> {
    let total_months = (dt.year() as i64) * 12 + (dt.month0() as i64) + (months as i64);
    let year = (total_months / 12) as i32;
    let month = (total_months % 12) as u32 + 1;
    let last_day = days_in_month(year, month);
    let day = dt.day().min(last_day);
    Utc.with_ymd_and_hms(year, month, day, dt.hour(), dt.minute(), dt.second())
        .single()
        .unwrap_or(dt + ChronoDuration::days(30))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let next_m = if month == 12 { 1 } else { month + 1 };
    let next_y = if month == 12 { year + 1 } else { year };
    NaiveDate::from_ymd_opt(next_y, next_m, 1)
        .and_then(|d| d.pred_opt())
        .map(|d| d.day())
        .unwrap_or(28)
}

fn parse_ical_timestamp(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ") {
        return Some(dt.and_utc().timestamp());
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%S") {
        return Some(dt.and_utc().timestamp());
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y%m%d") {
        return d.and_hms_opt(0, 0, 0).map(|dt| dt.and_utc().timestamp());
    }
    None
}

fn parse_ical_duration(raw: &str) -> Option<i64> {
    // Minimal RFC 5545 duration parser: P[nW] | P[nD][T[nH][nM][nS]]
    let s = raw.trim().to_ascii_uppercase();
    let rest = s.strip_prefix('P').or_else(|| s.strip_prefix("+P"))?;
    let mut total: i64 = 0;
    let mut num_buf = String::new();
    let mut in_time = false;
    for ch in rest.chars() {
        if ch == 'T' {
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() {
            num_buf.push(ch);
            continue;
        }
        let n = num_buf.parse::<i64>().unwrap_or(0);
        num_buf.clear();
        match (in_time, ch) {
            (false, 'W') => total = total.saturating_add(n.saturating_mul(7 * 86_400)),
            (false, 'D') => total = total.saturating_add(n.saturating_mul(86_400)),
            (true, 'H') => total = total.saturating_add(n.saturating_mul(3600)),
            (true, 'M') => total = total.saturating_add(n.saturating_mul(60)),
            (true, 'S') => total = total.saturating_add(n),
            _ => {}
        }
    }
    if total > 0 { Some(total) } else { None }
}

fn unfold_content_lines(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in raw.replace("\r\n", "\n").split('\n') {
        if let Some(rest) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t')) {
            if let Some(prev) = out.last_mut() {
                prev.push_str(rest);
                continue;
            }
        }
        out.push(line.to_owned());
    }
    out
}

fn escape_dav_value(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "")
        .replace(';', "\\;")
        .replace(',', "\\,")
}

fn unescape_dav_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some('\\') => out.push('\\'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn split_display_name(name: &str) -> (String, String) {
    let parts: Vec<&str> = name.split_whitespace().collect();
    match parts.as_slice() {
        [] => (String::new(), String::new()),
        [only] => ((*only).to_owned(), String::new()),
        [first @ .., last] => (first.join(" "), (*last).to_owned()),
    }
}

pub fn deterministic_slug(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.trim().to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..12])
}

// =============================================================================
// Minimal Zero-DTD Namespace-Aware WebDAV XML Helpers
// =============================================================================

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn unescape_xml(input: &str) -> String {
    let mut s = input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#13;", "\r")
        .replace("&#10;", "\n")
        .replace("&#xD;", "\r")
        .replace("&#xA;", "\n");
    // Unescape &amp; last so double-encoded entities stay intact
    s = s.replace("&amp;", "&");
    s
}

/// Extract all `<[ns:]tag ...>...</[ns:]tag>` blocks matching local tag name `local`.
fn split_xml_elements(xml: &str, local: &str) -> Vec<String> {
    let mut results = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let local_l = local.to_ascii_lowercase();
    let mut cursor = 0usize;

    while cursor < xml.len() {
        let Some(rel_lt) = lower[cursor..].find('<') else {
            break;
        };
        let open_pos = cursor + rel_lt;
        let Some(rel_gt) = lower[open_pos..].find('>') else {
            break;
        };
        let tag_end = open_pos + rel_gt;
        let tag_header = &lower[open_pos + 1..tag_end];
        if tag_header.starts_with('/') || tag_header.starts_with('?') || tag_header.starts_with('!') {
            cursor = tag_end + 1;
            continue;
        }
        let full_name = tag_header
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let found_local = full_name.rsplit(':').next().unwrap_or(full_name);
        if found_local != local_l {
            cursor = tag_end + 1;
            continue;
        }
        if tag_header.ends_with('/') {
            cursor = tag_end + 1;
            continue;
        }

        // Find matching closing tag `</full_name>` handling nested tags of same name
        let open_needle = format!("<{full_name}");
        let close_needle = format!("</{full_name}>");
        let mut depth = 1usize;
        let mut scan = tag_end + 1;
        let mut matched_end = None;
        while scan < lower.len() {
            let next_open = lower[scan..].find(&open_needle).map(|i| scan + i);
            let next_close = lower[scan..].find(&close_needle).map(|i| scan + i);
            match (next_open, next_close) {
                (Some(o), Some(c)) if o < c => {
                    // Check char after open_needle is whitespace, '>', or '/'
                    let after = lower.as_bytes().get(o + open_needle.len()).copied();
                    if matches!(after, Some(b' ' | b'>' | b'/' | b'\t' | b'\n' | b'\r')) {
                        depth += 1;
                    }
                    scan = o + open_needle.len();
                }
                (_, Some(c)) => {
                    depth -= 1;
                    if depth == 0 {
                        matched_end = Some(c + close_needle.len());
                        break;
                    }
                    scan = c + close_needle.len();
                }
                _ => break,
            }
        }
        if let Some(end_pos) = matched_end {
            results.push(xml[open_pos..end_pos].to_owned());
            cursor = end_pos;
        } else {
            cursor = tag_end + 1;
        }
    }

    results
}

fn extract_xml_inner(xml: &str, local: &str) -> Option<String> {
    let el = split_xml_elements(xml, local).into_iter().next()?;
    let open_end = el.find('>')?;
    let close_start = el.rfind("</")?;
    if close_start <= open_end {
        return None;
    }
    Some(el[open_end + 1..close_start].to_owned())
}

fn extract_xml_text(xml: &str, local: &str) -> Option<String> {
    let inner = extract_xml_inner(xml, local)?;
    let trimmed = inner.trim();
    if let Some(cdata) = trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
    {
        return Some(cdata.to_owned());
    }
    Some(unescape_xml(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_xxe_doctype_in_webdav_xml() {
        let evil = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><D:multistatus/>"#;
        let err = parse_collections_multistatus(evil, "https://mail.example.com/SOGo/dav/u/Contacts/", false)
            .expect_err("must reject DOCTYPE/ENTITY");
        assert!(err.contains("DOCTYPE"));
    }

    #[test]
    fn parses_sogo_carddav_collections_and_detects_readonly_directory() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav" xmlns:CS="http://calendarserver.org/ns/">
  <D:response>
    <D:href>/SOGo/dav/u@example.com/Contacts/</D:href>
    <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/SOGo/dav/u@example.com/Contacts/personal/</D:href>
    <D:propstat><D:prop><D:resourcetype><D:collection/><CR:addressbook/></D:resourcetype><D:displayname>Personal Address Book</D:displayname><CS:getctag>123</CS:getctag></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/SOGo/dav/u@example.com/Contacts/example.com/</D:href>
    <D:propstat><D:prop><D:resourcetype><D:collection/><CR:addressbook/></D:resourcetype><D:displayname>Domain Directory</D:displayname></D:prop></D:propstat>
  </D:response>
</D:multistatus>"#;
        let cols = parse_collections_multistatus(
            xml,
            "https://mail.example.com/SOGo/dav/u@example.com/Contacts/",
            false,
        )
        .unwrap();
        assert_eq!(cols.len(), 2);
        assert_eq!(cols[0].kind, "personal");
        assert!(!cols[0].is_read_only);
        assert_eq!(cols[1].kind, "directory");
        assert!(cols[1].is_read_only);
    }

    #[test]
    fn vcard_roundtrip_strips_bidi_and_preserves_memory_metadata() {
        let c = ParsedVCard {
            uid: "uid-42".into(),
            display_name: "Alice \u{202E}Smith".into(),
            email: "alice@example.com".into(),
            additional_emails: vec!["alice.work@example.com".into()],
            phones: vec!["+1-555-0100".into()],
            organization: "Acme Corp".into(),
            title: "Engineer".into(),
            notes: "Met at conference\nFollow up".into(),
            interaction_count: 14,
            last_interacted_at: 1_764_640_000,
            tier: "remembered".into(),
        };
        let raw = serialize_vcard(&c);
        let parsed = parse_vcard(&raw).expect("valid vcard");
        assert_eq!(parsed.uid, "uid-42");
        assert_eq!(parsed.display_name, "Alice Smith");
        assert_eq!(parsed.email, "alice@example.com");
        assert_eq!(parsed.additional_emails, vec!["alice.work@example.com"]);
        assert_eq!(parsed.phones, vec!["+1-555-0100"]);
        assert_eq!(parsed.organization, "Acme Corp");
        assert_eq!(parsed.interaction_count, 14);
        assert_eq!(parsed.last_interacted_at, 1_764_640_000);
        assert_eq!(parsed.tier, "remembered");
    }

    #[test]
    fn ics_parse_bounded_rrule_and_itip_reply() {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:evt-99\r\nDTSTART:20261202T150000Z\r\nDTEND:20261202T160000Z\r\nSUMMARY:Weekly Sync\r\nLOCATION:https://meet.example.com/room\r\nORGANIZER;CN=\"Bob\":mailto:bob@example.com\r\nRRULE:FREQ=WEEKLY;INTERVAL=1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let events = parse_ics_events(ics);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.uid, "evt-99");
        assert_eq!(ev.method.as_deref(), Some("REQUEST"));
        assert_eq!(ev.organizer_email.as_deref(), Some("bob@example.com"));
        assert_eq!(extract_urls_from_text(&ev.location), vec!["https://meet.example.com/room"]);

        // Infinite RRULE without COUNT/UNTIL must stay strictly bounded
        let occs = expand_event_occurrences(
            ev.start_unix,
            ev.end_unix,
            ev.rrule.as_deref(),
            ev.start_unix,
            ev.start_unix + 365 * 86_400 * 10,
        );
        assert_eq!(occs.len(), MAX_RECURRENCE_INSTANCES);

        let reply = build_itip_reply_ics(ev, "alice@example.com", "Alice", "ACCEPTED");
        assert!(reply.contains("METHOD:REPLY"));
        assert!(reply.contains("PARTSTAT=ACCEPTED:mailto:alice@example.com"));
    }
}
