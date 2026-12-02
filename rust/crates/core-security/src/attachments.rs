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
    let mut findings = Vec::new();
    let mut risk = ThreatLevel::Safe;
    let mut blocked = false;

    let lower_name = filename.to_ascii_lowercase();
    let ext = Path::new(&lower_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    // 1. Magic-byte detection via `infer`
    let detected_mime = infer::get(bytes).map(|t| t.mime_type().to_owned());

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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Content Disarm & Reconstruction (CDR) for untrusted images:
/// Decodes pixels in memory-safe Rust with strict dimension caps and re-encodes as a fresh PNG,
/// completely stripping EXIF GPS/camera metadata, ICC exploit payloads, and polyglot trailers.
pub fn cdr_transcode_image(raw_bytes: &[u8]) -> Result<Vec<u8>, AttachmentError> {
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

    let img = image::load_from_memory(raw_bytes)
        .map_err(|e| AttachmentError::ImageCdr(e.to_string()))?;

    let mut clean_png = Vec::new();
    img.write_to(&mut Cursor::new(&mut clean_png), ImageFormat::Png)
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
    }
}
