//! Core cryptographic primitives for MailMaster (`com.xtremission.mailmaster`).
//!
//! Responsibilities:
//! - Zeroized 256-bit master key representation (`MasterKey`)
//! - Argon2id passphrase KDF for user-locked vaults / backups
//! - HKDF-SHA256 domain-separated subkey derivation (SQLCipher DB key, per-blob vault keys, secret-store key)
//! - XChaCha20-Poly1305 authenticated encryption with Associated Data (AEAD)
//! - OS hardware/platform keystore abstraction (Windows DPAPI native support + platform bridge hooks)

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MASTER_KEY_LEN: usize = 32;
pub const XNONCE_LEN: usize = 24;
pub const BLOB_MAGIC: &[u8; 4] = b"MMV1"; // MailMaster Vault v1

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed or ciphertext tampered")]
    Decrypt,
    #[error("invalid encrypted envelope format")]
    InvalidFormat,
    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("platform keystore error: {0}")]
    Keystore(String),
}

/// 256-bit master secret wiped from memory automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    /// Generate a cryptographically random 256-bit master key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; MASTER_KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != MASTER_KEY_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: MASTER_KEY_LEN,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; MASTER_KEY_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.0
    }

    /// Derive a 256-bit MasterKey from a user passphrase and 16+ byte random salt using Argon2id
    /// with explicit bounded parameters (used for cross-device E2EE vault sync compatibility).
    pub fn derive_from_passphrase_params(
        passphrase: &[u8],
        salt: &[u8],
        mem_kib: u32,
        iters: u32,
        lanes: u32,
    ) -> Result<Self, CryptoError> {
        if salt.len() < 16 {
            return Err(CryptoError::Kdf("salt must be at least 16 bytes".into()));
        }
        if !(16_384..=524_288).contains(&mem_kib)
            || !(1..=20).contains(&iters)
            || !(1..=8).contains(&lanes)
        {
            return Err(CryptoError::Kdf(
                "Argon2id parameters out of safe interactive bounds".into(),
            ));
        }
        let params = Params::new(mem_kib, iters, lanes, Some(MASTER_KEY_LEN))
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; MASTER_KEY_LEN];
        argon2
            .hash_password_into(passphrase, salt, &mut out)
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        Ok(Self(out))
    }

    /// Derive a 256-bit MasterKey from a user passphrase and 16+ byte random salt using Argon2id.
    pub fn derive_from_passphrase(passphrase: &[u8], salt: &[u8]) -> Result<Self, CryptoError> {
        // OWASP-aligned interactive desktop/mobile parameters: 64 MiB, 3 iterations, 1 lane
        Self::derive_from_passphrase_params(passphrase, salt, 65_536, 3, 1)
    }

    /// Derive a domain-separated 32-byte subkey via HKDF-SHA256.
    pub fn derive_subkey(&self, context: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let hk = Hkdf::<Sha256>::new(Some(context), &self.0);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info, okm.as_mut())
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        Ok(okm)
    }

    /// Derive the hex-encoded 256-bit raw SQLCipher database key (`x'...'` format, zeroized on drop).
    pub fn derive_sqlcipher_hex_key(&self) -> Result<Zeroizing<String>, CryptoError> {
        let sub = self.derive_subkey(b"com.xtremission.mailmaster.db.v1", b"sqlcipher-raw-key")?;
        Ok(Zeroizing::new(hex::encode(&*sub)))
    }
}

/// Generate a random salt (default 32 bytes).
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Compute SHA-256 hex digest of arbitrary bytes (used for attachment hashing, SPKI pins, dedup).
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Encrypt a blob with XChaCha20-Poly1305 using a per-object HKDF subkey and AAD binding.
///
/// Envelope format:
/// `[4-byte magic "MMV1"][24-byte random XNonce][ciphertext + 16-byte Poly1305 tag]`
pub fn encrypt_blob(
    master_key: &MasterKey,
    object_id: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let subkey = master_key.derive_subkey(b"com.xtremission.mailmaster.blob.v1", object_id.as_bytes())?;
    let cipher = XChaCha20Poly1305::new((&*subkey).into());

    let mut nonce_bytes = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;

    let mut out = Vec::with_capacity(BLOB_MAGIC.len() + XNONCE_LEN + ciphertext.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt an `MMV1` encrypted blob and verify both Poly1305 MAC and AAD binding.
pub fn decrypt_blob(
    master_key: &MasterKey,
    object_id: &str,
    aad: &[u8],
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let header_len = BLOB_MAGIC.len() + XNONCE_LEN;
    if envelope.len() < header_len + 16 || &envelope[..4] != BLOB_MAGIC {
        return Err(CryptoError::InvalidFormat);
    }

    let subkey = master_key.derive_subkey(b"com.xtremission.mailmaster.blob.v1", object_id.as_bytes())?;
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let nonce = XNonce::from_slice(&envelope[4..header_len]);
    let ciphertext = &envelope[header_len..];

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;

    Ok(Zeroizing::new(plaintext))
}

/// Encrypt a UTF-8 secret (e.g., Mailcow App Password, API key, OAuth2 refresh token) for DB storage.
pub fn seal_secret(
    master_key: &MasterKey,
    secret_id: &str,
    plaintext: &str,
) -> Result<String, CryptoError> {
    use base64::Engine;
    let aad = format!("secret:{secret_id}");
    let sealed = encrypt_blob(master_key, secret_id, aad.as_bytes(), plaintext.as_bytes())?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sealed))
}

/// Decrypt a sealed UTF-8 secret into a `Zeroizing<String>`.
pub fn unseal_secret(
    master_key: &MasterKey,
    secret_id: &str,
    sealed_b64: &str,
) -> Result<Zeroizing<String>, CryptoError> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(sealed_b64)
        .map_err(|_| CryptoError::InvalidFormat)?;
    let aad = format!("secret:{secret_id}");
    let pt = decrypt_blob(master_key, secret_id, aad.as_bytes(), &raw)?;
    let s = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::InvalidFormat)?;
    Ok(Zeroizing::new(s))
}

/// Platform keystore wrapper for protecting the local MasterKey at rest.
/// On Windows, uses native DPAPI (`CryptProtectData` / `CryptUnprotectData`) scoped to current user.
/// On Android/macOS/Linux, Flutter injects hardware-backed wrapped keys via `KeystoreBridge`.
pub mod platform_keystore {
    use super::*;

    /// Protect bytes using Windows DPAPI (Current User scope + MailMaster entropy).
    #[cfg(windows)]
    pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        use std::ptr;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let entropy_bytes = b"com.xtremission.mailmaster.dpapi.v1";
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: Valid pointers to stack structs and live slices; output freed via LocalFree.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(CryptoError::Keystore("Windows DPAPI CryptProtectData failed".into()));
        }
        let result = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            LocalFree(out_blob.pbData as _);
            vec
        };
        Ok(result)
    }

    /// Unprotect bytes previously protected with `dpapi_protect`.
    #[cfg(windows)]
    pub fn dpapi_unprotect(protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        use std::ptr;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let entropy_bytes = b"com.xtremission.mailmaster.dpapi.v1";
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: protected.len() as u32,
            pbData: protected.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: Valid pointers; output buffer zeroed and freed with LocalFree.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(CryptoError::Keystore("Windows DPAPI CryptUnprotectData failed".into()));
        }
        let result = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let vec = Zeroizing::new(slice.to_vec());
            slice.zeroize();
            LocalFree(out_blob.pbData as _);
            vec
        };
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_roundtrip_and_tamper_detection() {
        let mk = MasterKey::generate();
        let pt = b"Confidential Mailcow message attachment payload";
        let aad = b"account:1|msg:42|att:invoice.pdf";

        let ct = encrypt_blob(&mk, "att-uuid-001", aad, pt).expect("encrypt");
        assert_ne!(&ct[..], pt);
        assert_eq!(&ct[..4], BLOB_MAGIC);

        let dec = decrypt_blob(&mk, "att-uuid-001", aad, &ct).expect("decrypt");
        assert_eq!(&dec[..], pt);

        // Wrong AAD must fail authentication
        assert!(decrypt_blob(&mk, "att-uuid-001", b"wrong-aad", &ct).is_err());

        // Wrong object_id must fail authentication
        assert!(decrypt_blob(&mk, "att-uuid-002", aad, &ct).is_err());

        // Single bit flip in ciphertext must fail authentication
        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_blob(&mk, "att-uuid-001", aad, &tampered).is_err());
    }

    #[test]
    fn secret_seal_unseal_roundtrip() {
        let mk = MasterKey::generate();
        let sealed = seal_secret(&mk, "mailcow-app-pass", "aBcDe-12345-fGhIj-67890").expect("seal");
        assert!(!sealed.contains("aBcDe"));
        let unsealed = unseal_secret(&mk, "mailcow-app-pass", &sealed).expect("unseal");
        assert_eq!(unsealed.as_str(), "aBcDe-12345-fGhIj-67890");
    }

    #[test]
    fn argon2id_derivation_deterministic() {
        let salt = b"0123456789abcdef0123456789abcdef";
        let k1 = MasterKey::derive_from_passphrase(b"correct-horse-battery", salt).expect("k1");
        let k2 = MasterKey::derive_from_passphrase(b"correct-horse-battery", salt).expect("k2");
        let k3 = MasterKey::derive_from_passphrase(b"wrong-passphrase", salt).expect("k3");
        assert_eq!(k1.as_bytes(), k2.as_bytes());
        assert_ne!(k1.as_bytes(), k3.as_bytes());
    }

    #[cfg(windows)]
    #[test]
    fn windows_dpapi_roundtrip() {
        let mk = MasterKey::generate();
        let protected = platform_keystore::dpapi_protect(mk.as_bytes()).expect("dpapi protect");
        assert_ne!(&protected[..], mk.as_bytes());
        let recovered = platform_keystore::dpapi_unprotect(&protected).expect("dpapi unprotect");
        assert_eq!(&recovered[..], mk.as_bytes());
    }
}
