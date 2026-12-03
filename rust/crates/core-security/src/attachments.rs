//! Attachment static threat inspection, archive/OOXML/PDF scanning,
//! pure-Rust Image CDR pixel transcoding, and Windows Mark-of-the-Web (MotW) safe export.

use crate::ThreatLevel;
use image::ImageFormat;
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};
use std::path::Path;
use thiserror::Error;

pub const MAX_CDR_IMAGE_DIM: u32 = 8192;
pub const MAX_ARCHIVE_ENTRIES: usize = 512;
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 250 * 1024 * 1024; // 250 MiB
pub const MAX_COMPRESSION_RATIO: f64 = 100.0;
pub const MAX_TNEF_ATTRIBUTES: usize = 256;
pub const MAX_TNEF_ATTACHMENTS: usize = 64;
const TNEF_SIGNATURE: [u8; 4] = [0x78, 0x9F, 0x3E, 0x22]; // 0x223E9F78 LE

#[derive(Debug, Error)]
pub enum AttachmentError {
    #[error("image CDR decode/encode failed: {0}")]
    ImageCdr(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentThreatReport {
    pub filename: String,
    pub declared_mime: String,
    pub detected_mime: Option<String>,
    pub size_bytes: usize,
    pub risk_level: ThreatLevel,
    pub blocked_by_default: bool,
    pub can_safe_preview_cdr: bool,
    pub findings: Vec<String>,
}

const CRITICAL_EXTS: &[&str] = &[
    "exe", "dll", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "msi", "msp", "lnk", "iso", "img",
    "vhd", "vhdx", "chm", "cpl", "reg", "inf", "pif", "apk", "jar", "appimage",
];

const SMUGGLING_EXTS: &[&str] = &["html", "htm", "mhtml", "xhtml", "svg", "svgz"];

const MACRO_OFFICE_EXTS: &[&str] = &["docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "doc", "xls", "ppt"];

/// Inspect an untrusted attachment entirely in memory (never touching disk).
pub fn inspect_attachment(
    filename: &str,
    declared_mime: &str,
    bytes: &[u8],
) -> AttachmentThreatReport {
    inspect_attachment_depth(filename, declared_mime, bytes, 0)
}

fn inspect_attachment_depth(
    filename: &str,
    declared_mime: &str,
    bytes: &[u8],
    depth: u8,
) -> AttachmentThreatReport {
    let mut findings = Vec::new();
    let mut risk = ThreatLevel::Safe;
    let mut blocked = false;

    let lower_name = filename.to_ascii_lowercase();
    let lower_mime = declared_mime.to_ascii_lowercase();
    let ext = Path::new(&lower_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    // 1. Magic-byte detection via `infer` + Microsoft TNEF signature check
    let mut detected_mime = infer::get(bytes).map(|t| t.mime_type().to_owned());
    let has_tnef_magic = bytes.len() >= 6 && bytes[0..4] == TNEF_SIGNATURE;
    if has_tnef_magic {
        detected_mime = Some("application/ms-tnef".to_owned());
    }

    // 2. Double extension spoofing (e.g. invoice.pdf.exe or doc.txt.lnk)
    let segments: Vec<&str> = lower_name.split('.').collect();
    if segments.len() >= 3 {
        let last = segments[segments.len() - 1];
        let prev = segments[segments.len() - 2];
        let decoy_exts = ["pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png", "zip"];
        if decoy_exts.contains(&prev) && (CRITICAL_EXTS.contains(&last) || SMUGGLING_EXTS.contains(&last)) {
            findings.push(format!(
                "Double-extension spoofing detected (.{prev}.{last})"
            ));
            risk = ThreatLevel::Critical;
            blocked = true;
        }
    }

    // 3. Dangerous / executable extensions
    if CRITICAL_EXTS.contains(&ext) {
        findings.push(format!(
            "High-risk executable/script/container file extension (.{ext})"
        ));
        risk = ThreatLevel::Critical;
        blocked = true;
    } else if SMUGGLING_EXTS.contains(&ext) {
        findings.push(format!(
            "Active HTML/SVG file (.{ext}) commonly abused for HTML smuggling & credential theft"
        ));
        risk = risk.max(ThreatLevel::High);
        blocked = true;
    } else if MACRO_OFFICE_EXTS.contains(&ext) {
        findings.push(format!("Macro-capable Office format (.{ext})"));
        risk = risk.max(ThreatLevel::Medium);
    }

    // 4. Magic-byte vs declared extension / executable magic check (PE MZ, ELF, Mach-O, DEX)
    if let Some(ref det) = detected_mime {
        if matches!(
            det.as_str(),
            "application/vnd.microsoft.portable-executable"
                | "application/x-executable"
                | "application/x-mach-binary"
                | "application/vnd.android.dex"
        ) {
            findings.push(format!("Binary executable magic signature detected ({det})"));
            risk = ThreatLevel::Critical;
            blocked = true;
        }
        // Flag major type mismatch (e.g., claims PDF but is ZIP/HTML/EXE)
        if ext == "pdf" && det != "application/pdf" {
            findings.push(format!(
                "File extension is .pdf but magic bytes indicate {det}"
            ));
            risk = risk.max(ThreatLevel::High);
        }
    } else if ext == "pdf" && !bytes.starts_with(b"%PDF-") {
        let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_ascii_lowercase();
        if preview.contains("<html") || preview.contains("<script") {
            findings.push("File claims .pdf but contains HTML/script content (HTML smuggling)".into());
            risk = ThreatLevel::Critical;
            blocked = true;
        }
    }

    // 5. ZIP / OOXML bounded archive & Office macro/external-template inspection
    let is_zip_magic = bytes.len() >= 4 && &bytes[0..4] == b"PK\x03\x04";
    if is_zip_magic || matches!(ext, "zip" | "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm") {
        inspect_zip_or_ooxml(bytes, &mut findings, &mut risk, &mut blocked);
    }

    // 6. PDF structural threat inspection
    if bytes.starts_with(b"%PDF-") || ext == "pdf" {
        inspect_pdf_structure(bytes, &mut findings, &mut risk);
    }

    // 7. Microsoft TNEF (`winmail.dat` / `application/ms-tnef`) container inspection
    let is_tnef_declared = lower_name == "winmail.dat"
        || lower_mime == "application/ms-tnef"
        || lower_mime == "application/vnd.ms-tnef";
    if has_tnef_magic || is_tnef_declared {
        inspect_tnef_container(bytes, has_tnef_magic, depth, &mut findings, &mut risk, &mut blocked);
    }

    let can_safe_preview_cdr = matches!(
        detected_mime.as_deref(),
        Some("image/png" | "image/jpeg" | "image/gif" | "image/webp")
    ) && !blocked;

    AttachmentThreatReport {
        filename: filename.to_owned(),
        declared_mime: declared_mime.to_owned(),
        detected_mime,
        size_bytes: bytes.len(),
        risk_level: risk,
        blocked_by_default: blocked,
        can_safe_preview_cdr,
        findings,
    }
}

fn inspect_zip_or_ooxml(
    bytes: &[u8],
    findings: &mut Vec<String>,
    risk: &mut ThreatLevel,
    blocked: &mut bool,
) {
    let cursor = Cursor::new(bytes);
    let Ok(mut archive) = zip::ZipArchive::new(cursor) else {
        findings.push("Malformed or unsupported ZIP/OOXML container".into());
        *risk = (*risk).max(ThreatLevel::Medium);
        return;
    };

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        findings.push(format!(
            "Archive contains excessive entries ({} > {}) — potential archive bomb",
            archive.len(),
            MAX_ARCHIVE_ENTRIES
        ));
        *risk = ThreatLevel::High;
        *blocked = true;
        return;
    }

    let mut total_uncompressed: u64 = 0;
    let mut encrypted_count = 0usize;

    for i in 0..archive.len() {
        let Ok(entry) = archive.by_index_raw(i) else {
            continue;
        };
        let name = entry.name().to_owned();
        let lower = name.to_ascii_lowercase();

        // Zip Slip traversal check
        if name.contains("..") || name.starts_with('/') || name.starts_with('\\') || name.contains(':') {
            findings.push(format!("Zip Slip path traversal entry detected: {name}"));
            *risk = ThreatLevel::Critical;
            *blocked = true;
        }

        if entry.encrypted() {
            encrypted_count += 1;
        }

        let comp = entry.compressed_size().max(1);
        let uncomp = entry.size();
        total_uncompressed = total_uncompressed.saturating_add(uncomp);
        let ratio = (uncomp as f64) / (comp as f64);
        if ratio > MAX_COMPRESSION_RATIO && uncomp > 1024 * 1024 {
            findings.push(format!(
                "Zip bomb suspicion: entry \"{name}\" has {ratio:.0}x compression ratio"
            ));
            *risk = ThreatLevel::Critical;
            *blocked = true;
        }

        // Nested dangerous executable inside archive
        let inner_ext = Path::new(&lower)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        if CRITICAL_EXTS.contains(&inner_ext) {
            findings.push(format!("Archive contains executable/script payload: {name}"));
            *risk = ThreatLevel::Critical;
            *blocked = true;
        }

        // Office VBA macros inside OOXML
        if lower.ends_with("vbaproject.bin") || lower.ends_with("vbadata.xml") {
            findings.push(format!("Office document contains VBA macro payload ({name})"));
            *risk = (*risk).max(ThreatLevel::High);
            *blocked = true;
        }

        // Office External Template Injection (`TargetMode="External"` inside `_rels/*.rels`)
        if lower.ends_with(".rels") && uncomp < 512_000 && !entry.encrypted() {
            drop(entry);
            if let Ok(mut dec_entry) = archive.by_index(i) {
                let mut rels_text = String::new();
                let mut limited = dec_entry.by_ref().take(512_000);
                if limited.read_to_string(&mut rels_text).is_ok() {
                    if rels_text.contains("TargetMode=\"External\"")
                        && (rels_text.contains("attachedTemplate")
                            || rels_text.contains("oleObject")
                            || rels_text.contains("frame"))
                    {
                        findings.push(format!(
                            "Office external template/OLE remote fetch detected in {name}"
                        ));
                        *risk = ThreatLevel::Critical;
                        *blocked = true;
                    }
                }
            }
        }
    }

    if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
        findings.push(format!(
            "Archive expands to {} MiB (exceeds safe budget)",
            total_uncompressed / (1024 * 1024)
        ));
        *risk = ThreatLevel::High;
        *blocked = true;
    }

    if encrypted_count > 0 {
        findings.push(format!(
            "Password-protected archive ({encrypted_count} encrypted entries) cannot be statically scanned — common malware delivery tactic"
        ));
        *risk = (*risk).max(ThreatLevel::High);
    }
}

fn inspect_pdf_structure(bytes: &[u8], findings: &mut Vec<String>, risk: &mut ThreatLevel) {
    // Bounded scan of raw PDF dictionary tokens (case-sensitive PDF names)
    let scan_slice = &bytes[..bytes.len().min(8 * 1024 * 1024)];
    let checks: &[(&[u8], ThreatLevel, &str)] = &[
        (b"/JavaScript", ThreatLevel::High, "PDF contains embedded /JavaScript action"),
        (b"/JS", ThreatLevel::High, "PDF contains /JS script trigger"),
        (b"/Launch", ThreatLevel::Critical, "PDF contains /Launch command execution action"),
        (b"/OpenAction", ThreatLevel::Medium, "PDF defines automatic /OpenAction on document open"),
        (b"/AA", ThreatLevel::Medium, "PDF defines Additional Actions (/AA)"),
        (b"/EmbeddedFile", ThreatLevel::Medium, "PDF embeds hidden file attachment (/EmbeddedFile)"),
        (b"/XFA", ThreatLevel::High, "PDF uses legacy /XFA dynamic XML forms (high exploit history)"),
        (b"/RichMedia", ThreatLevel::High, "PDF contains /RichMedia embedded active object"),
    ];

    for (needle, sev, msg) in checks {
        if contains_subslice(scan_slice, needle) {
            findings.push((*msg).into());
            *risk = (*risk).max(*sev);
        }
    }

    // Check for Windows UNC path inside PDF URI (NTLM credential leak vector)
    if contains_subslice(scan_slice, b"/URI")
        && (contains_subslice(scan_slice, b"\\\\\\\\") || contains_subslice(scan_slice, b"file://"))
    {
        findings.push("PDF contains UNC / file:// URI (Windows NTLM hash leak vector)".into());
        *risk = ThreatLevel::Critical;
    }
}

fn inspect_tnef_container(
    bytes: &[u8],
    has_tnef_magic: bool,
    depth: u8,
    findings: &mut Vec<String>,
    risk: &mut ThreatLevel,
    blocked: &mut bool,
) {
    if bytes.is_empty() {
        findings.push(
            "Microsoft TNEF (winmail.dat) container not yet downloaded or empty — inspect full body before opening".into(),
        );
        *risk = (*risk).max(ThreatLevel::Medium);
        return;
    }

    if !has_tnef_magic {
        findings.push(
            "File claims Microsoft TNEF (winmail.dat) but lacks valid TNEF magic signature (0x223E9F78) — possible disguised payload".into(),
        );
        *risk = (*risk).max(ThreatLevel::High);
        *blocked = true;
        return;
    }

    if depth >= 1 {
        findings.push("Nested TNEF container inside TNEF (evasion technique)".into());
        *risk = (*risk).max(ThreatLevel::High);
        *blocked = true;
        return;
    }

    // Parse MS-OXTNEF stream: 4-byte signature + 2-byte legacy key + bounded TLV attributes
    let mut pos = 6usize;
    let mut attr_count = 0usize;
    let mut truncated = false;
    let mut bad_checksums = 0usize;
    let mut message_class: Option<String> = None;

    struct TnefEmbedded {
        filename: String,
        data: Vec<u8>,
    }
    let mut embedded: Vec<TnefEmbedded> = Vec::new();
    let mut cur_title: Option<String> = None;
    let mut cur_data: Option<Vec<u8>> = None;

    let flush_embedded = |cur_title: &mut Option<String>,
                          cur_data: &mut Option<Vec<u8>>,
                          embedded: &mut Vec<TnefEmbedded>| {
        if let Some(data) = cur_data.take() {
            if embedded.len() < MAX_TNEF_ATTACHMENTS {
                let name = cur_title
                    .take()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("tnef_embedded_{}.bin", embedded.len() + 1));
                embedded.push(TnefEmbedded {
                    filename: name,
                    data,
                });
            }
        } else {
            cur_title.take();
        }
    };

    while pos < bytes.len() && attr_count < MAX_TNEF_ATTRIBUTES {
        // Need level (1) + id_and_type (4) + length (4) = 9 bytes minimum
        if pos + 9 > bytes.len() {
            truncated = true;
            break;
        }
        let level = bytes[pos];
        if level != 0x01 && level != 0x02 {
            truncated = true;
            break;
        }
        let attr_full = u32::from_le_bytes([
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
        ]);
        let attr_id = (attr_full & 0xFFFF) as u16;
        let attr_len = u32::from_le_bytes([
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
            bytes[pos + 8],
        ]) as usize;
        pos += 9;

        if attr_len > 16 * 1024 * 1024 || pos.saturating_add(attr_len).saturating_add(2) > bytes.len() {
            truncated = true;
            break;
        }
        let data = &bytes[pos..pos + attr_len];
        let expected_cksum = u16::from_le_bytes([bytes[pos + attr_len], bytes[pos + attr_len + 1]]);
        let computed_cksum: u16 = data.iter().fold(0u16, |acc, &b| acc.wrapping_add(b as u16));
        if computed_cksum != expected_cksum {
            bad_checksums += 1;
        }
        pos += attr_len + 2;
        attr_count += 1;

        match (level, attr_id) {
            // attMessageClass (0x8008)
            (0x01, 0x8008) => {
                let s = decode_tnef_cstr(data);
                if !s.is_empty() {
                    message_class = Some(s);
                }
            }
            // attAttachRenddata (0x9002) starts a new embedded attachment record
            (0x02, 0x9002) => {
                flush_embedded(&mut cur_title, &mut cur_data, &mut embedded);
            }
            // attAttachTitle (0x8010) short filename
            (0x02, 0x8010) => {
                let s = decode_tnef_cstr(data);
                if !s.is_empty() {
                    cur_title = Some(s);
                }
            }
            // attAttachData (0x800F) raw embedded attachment bytes
            (0x02, 0x800F) => {
                cur_data = Some(data.to_vec());
            }
            // attAttachment (0x9005) attachment MAPI properties (may hold long filename PidTagAttachLongFilename 0x3707)
            (0x02, 0x9005) => {
                if let Some(long_name) = extract_mapi_long_filename(data) {
                    cur_title = Some(long_name);
                }
            }
            _ => {}
        }
    }
    flush_embedded(&mut cur_title, &mut cur_data, &mut embedded);

    if truncated {
        findings.push("Malformed or truncated Microsoft TNEF (winmail.dat) stream".into());
        *risk = (*risk).max(ThreatLevel::Medium);
    }
    if bad_checksums > 0 {
        findings.push(format!(
            "TNEF container has {bad_checksums} invalid attribute checksum(s)"
        ));
        *risk = (*risk).max(ThreatLevel::Medium);
    }

    // Recursively inspect every embedded attachment hidden inside winmail.dat!
    for emb in &embedded {
        let sub = inspect_attachment_depth(&emb.filename, "application/octet-stream", &emb.data, depth + 1);
        if sub.risk_level >= ThreatLevel::Medium || !sub.findings.is_empty() {
            findings.push(format!(
                "Hidden file inside winmail.dat: \"{}\" ({} B, {}) — {}",
                emb.filename,
                emb.data.len(),
                sub.risk_level.as_str(),
                if sub.findings.is_empty() {
                    "embedded payload".to_owned()
                } else {
                    sub.findings.join("; ")
                }
            ));
            *risk = (*risk).max(sub.risk_level);
            if sub.blocked_by_default {
                *blocked = true;
            }
        } else {
            findings.push(format!(
                "Contains embedded file inside winmail.dat: \"{}\" ({} B)",
                emb.filename,
                emb.data.len()
            ));
            *risk = (*risk).max(ThreatLevel::Medium);
        }
    }

    let is_outlook_mdn = message_class
        .as_deref()
        .map(|c| {
            let up = c.to_ascii_uppercase();
            up.starts_with("REPORT.IPM.NOTE.IPN") || up.starts_with("REPORT.IPM.NOTE.DR") || up.starts_with("REPORT.IPM.NOTE.NDR")
        })
        .unwrap_or(false);

    if let Some(ref cls) = message_class {
        if is_outlook_mdn && embedded.is_empty() && !truncated && bad_checksums == 0 {
            findings.push(format!(
                "Microsoft Outlook TNEF read/delivery receipt ({cls}) with no embedded files"
            ));
            *risk = (*risk).max(ThreatLevel::Low);
        } else if embedded.is_empty() {
            findings.push(format!(
                "Opaque Microsoft TNEF (winmail.dat) container (class: {cls}) — binary MAPI format can obscure content from standard filters"
            ));
            *risk = (*risk).max(ThreatLevel::Medium);
        }
    } else if embedded.is_empty() {
        findings.push(
            "Opaque Microsoft TNEF (winmail.dat) container — binary MAPI format can obscure payloads from standard filters".into(),
        );
        *risk = (*risk).max(ThreatLevel::Medium);
    }
}

fn decode_tnef_cstr(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).trim().to_owned()
}

/// Best-effort bounded parser over a TNEF `attAttachment` MAPI property block to recover
/// `PidTagAttachLongFilename` (`0x3707`) or `PidTagAttachFilename` (`0x3704`).
fn extract_mapi_long_filename(data: &[u8]) -> Option<String> {
    if data.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let max_props = count.min(128);
    let mut pos = 4usize;
    let mut short_fallback: Option<String> = None;

    for _ in 0..max_props {
        if pos + 4 > data.len() {
            break;
        }
        let raw_type = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let prop_id = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
        pos += 4;

        // Skip named-property GUID + kind/id header if prop_id >= 0x8000
        if prop_id >= 0x8000 {
            if pos + 20 > data.len() {
                break;
            }
            let kind = u32::from_le_bytes([data[pos + 16], data[pos + 17], data[pos + 18], data[pos + 19]]);
            pos += 20;
            if kind == 0 {
                if pos + 4 > data.len() {
                    break;
                }
                pos += 4;
            } else if kind == 1 {
                if pos + 4 > data.len() {
                    break;
                }
                let name_len = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
                let padded = (name_len + 3) & !3;
                pos = pos.saturating_add(4).saturating_add(padded);
                if pos > data.len() {
                    break;
                }
            } else {
                break;
            }
        }

        let is_multi = (raw_type & 0x1000) != 0;
        let base_type = raw_type & 0x0FFF;

        match base_type {
            // Fixed-size scalar types
            0x0002 | 0x0003 | 0x0004 | 0x000A | 0x000B => {
                if is_multi {
                    break;
                }
                pos = pos.saturating_add(4);
            }
            0x0005 | 0x0006 | 0x0007 | 0x0014 | 0x0040 => {
                if is_multi {
                    break;
                }
                pos = pos.saturating_add(8);
            }
            0x0048 => {
                if is_multi {
                    break;
                }
                pos = pos.saturating_add(16);
            }
            // Variable-length string / binary types (prefixed with u32 value count)
            0x001E | 0x001F | 0x0102 | 0x000D => {
                if pos + 4 > data.len() {
                    break;
                }
                let val_count = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
                pos += 4;
                if val_count > 64 {
                    break;
                }
                for _ in 0..val_count {
                    if pos + 4 > data.len() {
                        return short_fallback;
                    }
                    let vlen = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
                    pos += 4;
                    let padded = (vlen + 3) & !3;
                    if pos.saturating_add(vlen) > data.len() {
                        return short_fallback;
                    }
                    let slice = &data[pos..pos + vlen];
                    pos = pos.saturating_add(padded);

                    if prop_id == 0x3707 || prop_id == 0x3704 {
                        let parsed = if base_type == 0x001F {
                            let u16s: Vec<u16> = slice
                                .chunks_exact(2)
                                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                .take_while(|&w| w != 0)
                                .collect();
                            String::from_utf16_lossy(&u16s).trim().to_owned()
                        } else {
                            decode_tnef_cstr(slice)
                        };
                        if !parsed.is_empty() {
                            if prop_id == 0x3707 {
                                return Some(parsed);
                            }
                            short_fallback = Some(parsed);
                        }
                    }
                }
            }
            _ => break,
        }
    }
    short_fallback
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Content Disarm & Reconstruction (CDR) for untrusted images:
/// Decodes pixels in memory-safe Rust with strict dimension caps, normalizes to 8-bit RGBA
/// (handling CMYK JPEGs, indexed GIFs, WebP, BMP, ICO, and 16-bit PNGs cleanly), and re-encodes
/// as a fresh PNG—completely stripping EXIF GPS/camera metadata, ICC exploit payloads, and polyglot trailers.
pub fn cdr_transcode_image(raw_bytes: &[u8]) -> Result<Vec<u8>, AttachmentError> {
    // Reject obvious HTML/SVG responses clearly before invoking raster decoders
    let head = String::from_utf8_lossy(&raw_bytes[..raw_bytes.len().min(256)])
        .trim_start()
        .to_ascii_lowercase();
    if head.starts_with("<svg") || head.contains("<svg ") {
        return Err(AttachmentError::ImageCdr(
            "SVG vector image blocked for safety (active script container)".into(),
        ));
    }
    if head.starts_with("<!doctype html") || head.starts_with("<html") {
        return Err(AttachmentError::ImageCdr(
            "Server returned HTML instead of an image".into(),
        ));
    }

    let reader = image::ImageReader::new(Cursor::new(raw_bytes))
        .with_guessed_format()
        .map_err(|e| AttachmentError::ImageCdr(e.to_string()))?;

    let (w, h) = reader
        .into_dimensions()
        .map_err(|e| AttachmentError::ImageCdr(e.to_string()))?;
    if w == 0 || h == 0 || w > MAX_CDR_IMAGE_DIM || h > MAX_CDR_IMAGE_DIM {
        return Err(AttachmentError::ImageCdr(format!(
            "Image dimensions {w}x{h} exceed safe CDR limit ({MAX_CDR_IMAGE_DIM}x{MAX_CDR_IMAGE_DIM})"
        )));
    }

    let img = image::ImageReader::new(Cursor::new(raw_bytes))
        .with_guessed_format()
        .map_err(|e| AttachmentError::ImageCdr(e.to_string()))?
        .decode()
        .map_err(|e| AttachmentError::ImageCdr(e.to_string()))?;

    // Always normalize to 8-bit RGBA before encoding PNG so CMYK JPEGs and unusual color spaces succeed!
    let rgba = image::DynamicImage::ImageRgba8(img.to_rgba8());
    let mut clean_png = Vec::new();
    rgba.write_to(&mut Cursor::new(&mut clean_png), ImageFormat::Png)
        .map_err(|e| AttachmentError::ImageCdr(e.to_string()))?;
    Ok(clean_png)
}

/// Export a decrypted attachment safely to disk, attaching Windows Mark-of-the-Web (`Zone.Identifier` ADS)
/// so Windows SmartScreen and Office Protected View stay enforced.
pub fn export_with_motw(dest_path: &Path, bytes: &[u8], origin_hint: &str) -> Result<(), AttachmentError> {
    std::fs::write(dest_path, bytes)?;

    #[cfg(windows)]
    {
        let ads_path = format!("{}:Zone.Identifier", dest_path.to_string_lossy());
        let zone_content = format!(
            "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=mailmaster://{origin_hint}\r\n"
        );
        // Best-effort ADS write (works on NTFS; non-fatal on FAT32/exFAT)
        let _ = std::fs::write(ads_path, zone_content);
    }
    #[cfg(not(windows))]
    {
        let _ = origin_hint;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_double_extension_and_pdf_javascript() {
        let r1 = inspect_attachment("Invoice_2026.pdf.exe", "application/pdf", b"MZ\x90\x00test");
        assert_eq!(r1.risk_level, ThreatLevel::Critical);
        assert!(r1.blocked_by_default);

        let hostile_pdf = b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /URI (file://10.0.0.1/share) >> endobj";
        let r2 = inspect_attachment("statement.pdf", "application/pdf", hostile_pdf);
        assert_eq!(r2.risk_level, ThreatLevel::Critical);
        assert!(r2.findings.iter().any(|f| f.contains("JavaScript")));
        assert!(r2.findings.iter().any(|f| f.contains("NTLM")));
    }

    #[test]
    fn cdr_strips_trailing_polyglot_payload_from_png() {
        let img = image::RgbaImage::from_pixel(4, 4, image::Rgba([10, 120, 220, 255]));
        let mut raw = Vec::new();
        img.write_to(&mut Cursor::new(&mut raw), ImageFormat::Png).unwrap();
        raw.extend_from_slice(b"HIDDEN_POLYGLOT_SCRIPT_PAYLOAD");

        let clean = cdr_transcode_image(&raw).expect("cdr");
        assert!(!contains_subslice(&clean, b"HIDDEN_POLYGLOT_SCRIPT_PAYLOAD"));

        // BMP image should transcode cleanly to RGBA PNG
        let bmp_img = image::RgbImage::from_pixel(4, 4, image::Rgb([30, 140, 200]));
        let mut raw_bmp = Vec::new();
        bmp_img.write_to(&mut Cursor::new(&mut raw_bmp), ImageFormat::Bmp).unwrap();
        let clean_bmp = cdr_transcode_image(&raw_bmp).expect("cdr bmp");
        assert!(clean_bmp.starts_with(b"\x89PNG\r\n\x1a\n"));

        // SVG & HTML responses must fail cleanly with descriptive errors
        let svg_err = cdr_transcode_image(b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").unwrap_err();
        assert!(svg_err.to_string().contains("SVG"));
        let html_err = cdr_transcode_image(b"<!DOCTYPE html><html><body>403</body></html>").unwrap_err();
        assert!(html_err.to_string().contains("HTML"));
    }

    fn build_tnef_attr(level: u8, attr_id: u32, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(level);
        out.extend_from_slice(&attr_id.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        let cksum: u16 = data.iter().fold(0u16, |a, &b| a.wrapping_add(b as u16));
        out.extend_from_slice(&cksum.to_le_bytes());
        out
    }

    #[test]
    fn inspects_tnef_winmail_receipts_and_catches_smuggled_executables() {
        // 1. Benign Outlook "Not read" receipt (REPORT.IPM.Note.IPNNRN)
        let mut mdn = Vec::new();
        mdn.extend_from_slice(&TNEF_SIGNATURE);
        mdn.extend_from_slice(&0x0001u16.to_le_bytes());
        mdn.extend_from_slice(&build_tnef_attr(0x01, 0x0007_8008, b"REPORT.IPM.Note.IPNNRN\0"));
        let r_mdn = inspect_attachment("winmail.dat", "application/ms-tnef", &mdn);
        assert_eq!(r_mdn.detected_mime.as_deref(), Some("application/ms-tnef"));
        assert_eq!(r_mdn.risk_level, ThreatLevel::Low);
        assert!(!r_mdn.blocked_by_default);
        assert!(r_mdn.findings.iter().any(|f| f.contains("REPORT.IPM.Note.IPNNRN")));

        // 2. Hostile winmail.dat smuggling a double-extension executable!
        let mut hostile = Vec::new();
        hostile.extend_from_slice(&TNEF_SIGNATURE);
        hostile.extend_from_slice(&0x0001u16.to_le_bytes());
        hostile.extend_from_slice(&build_tnef_attr(0x01, 0x0007_8008, b"IPM.Note\0"));
        hostile.extend_from_slice(&build_tnef_attr(0x02, 0x0006_9002, &[0u8; 14]));
        hostile.extend_from_slice(&build_tnef_attr(0x02, 0x0001_8010, b"invoice.pdf.exe\0"));
        hostile.extend_from_slice(&build_tnef_attr(0x02, 0x0006_800F, b"MZ\x90\x00fakepe"));
        let r_hostile = inspect_attachment("winmail.dat", "application/ms-tnef", &hostile);
        assert_eq!(r_hostile.risk_level, ThreatLevel::Critical);
        assert!(r_hostile.blocked_by_default);
        assert!(r_hostile.findings.iter().any(|f| f.contains("invoice.pdf.exe")));

        // 3. Disguised non-TNEF payload masquerading as winmail.dat
        let r_fake = inspect_attachment("winmail.dat", "application/ms-tnef", b"<html><script>alert(1)</script></html>");
        assert_eq!(r_fake.risk_level, ThreatLevel::High);
        assert!(r_fake.blocked_by_default);
    }
}
