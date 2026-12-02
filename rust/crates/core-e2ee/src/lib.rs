//! End-to-End Encryption (OpenPGP / Autocrypt / WKD & S/MIME) detection & helper layer.
//!
//! Provides:
//! - Detection of PGP/MIME, inline OpenPGP, and S/MIME payloads
//! - Autocrypt Level 1 header parsing (`addr=...; prefer-encrypt=...; keydata=...`)
//! - RFC-compliant OpenPGP Web Key Directory (WKD) URL builder (SHA-1 -> z-base-32)
//! - Clean foundation for Phase 5 full `sequoia-openpgp` & S/MIME signing/encryption.

use core_mime::ParsedEmail;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeInspection {
    pub protocol: String, // "none" | "openpgp_mime" | "openpgp_inline" | "smime"
    pub is_encrypted: bool,
    pub is_signed: bool,
    pub autocrypt_header_present: bool,
    pub autocrypt_addr: Option<String>,
    pub wkd_lookup_url: Option<String>,
}

/// Inspect a parsed email for OpenPGP, S/MIME, and Autocrypt headers.
pub fn inspect_e2ee(email: &ParsedEmail) -> E2eeInspection {
    let mut protocol = "none".to_owned();
    let mut is_encrypted = false;
    let mut is_signed = false;
    let mut autocrypt_present = false;
    let mut autocrypt_addr = None;

    for (k, v) in &email.raw_headers {
        let kl = k.to_ascii_lowercase();
        let vl = v.to_ascii_lowercase();
        if kl == "content-type" {
            if vl.contains("application/pgp-encrypted") {
                protocol = "openpgp_mime".into();
                is_encrypted = true;
            } else if vl.contains("application/pgp-signature") {
                protocol = "openpgp_mime".into();
                is_signed = true;
            } else if vl.contains("application/pkcs7-mime") || vl.contains("application/x-pkcs7-mime") {
                protocol = "smime".into();
                is_encrypted = true;
            } else if vl.contains("application/pkcs7-signature") || vl.contains("application/x-pkcs7-signature") {
                protocol = "smime".into();
                is_signed = true;
            }
        } else if kl == "autocrypt" {
            autocrypt_present = true;
            for part in v.split(';') {
                let p = part.trim();
                if let Some(addr) = p.strip_prefix("addr=") {
                    autocrypt_addr = Some(addr.trim().to_owned());
                }
            }
        }
    }

    if protocol == "none" {
        if email.plain_text.contains("-----BEGIN PGP MESSAGE-----") {
            protocol = "openpgp_inline".into();
            is_encrypted = true;
        } else if email.plain_text.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
            protocol = "openpgp_inline".into();
            is_signed = true;
        }
    }

    let wkd_lookup_url = email
        .from
        .first()
        .and_then(|f| build_wkd_direct_url(&f.address));

    E2eeInspection {
        protocol,
        is_encrypted,
        is_signed,
        autocrypt_header_present: autocrypt_present,
        autocrypt_addr,
        wkd_lookup_url,
    }
}

/// Build the OpenPGP Web Key Directory (WKD) Direct Method HTTPS lookup URL for an email address.
pub fn build_wkd_direct_url(email: &str) -> Option<String> {
    let (local, domain) = email.trim().rsplit_once('@')?;
    let local_lower = local.to_ascii_lowercase();
    let domain_lower = domain.to_ascii_lowercase();
    let sha1 = sha1_bytes(local_lower.as_bytes());
    let z32 = zbase32_encode(&sha1);
    Some(format!(
        "https://{domain_lower}/.well-known/openpgpkey/hu/{z32}?l={local_lower}"
    ))
}

/// Compact pure-Rust SHA-1 strictly for RFC OpenPGP WKD local-part hashing (NOT for cryptographic signing).
fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn zbase32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wkd_hash_matches_rfc_test_vector() {
        // RFC draft-koch-openpgp-webkey-service test vector: Joe.Doe@Example.ORG -> iy9q119eutrkn8s1mk4r39qejnbu3n5q
        let url = build_wkd_direct_url("Joe.Doe@Example.ORG").unwrap();
        assert_eq!(
            url,
            "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=joe.doe"
        );
    }
}
