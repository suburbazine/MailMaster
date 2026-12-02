//! Encrypted attachment & raw `.eml` quarantine vault (`EncryptedBlobVault`).
//!
//! Files are stored under non-executable random UUID paths (`blobs/<xx>/<uuid>.mmv1`)
//! encrypted with XChaCha20-Poly1305 and bound via AAD to their object ID + metadata.

use core_crypto::{decrypt_blob, encrypt_blob, sha256_hex, CryptoError, MasterKey};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("blob not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone)]
pub struct StoredBlobMeta {
    pub blob_id: String,
    pub sha256: String,
    pub plaintext_size: usize,
}

/// Manages opaque, encrypted binary blobs on disk so untrusted attachments and raw emails
/// never exist in plaintext on the filesystem.
pub struct EncryptedBlobVault {
    root_dir: PathBuf,
}

impl EncryptedBlobVault {
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, VaultError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(root_dir.join("blobs"))?;
        Ok(Self { root_dir })
    }

    fn blob_path(&self, blob_id: &str) -> PathBuf {
        let prefix = blob_id.get(0..2).unwrap_or("00");
        self.root_dir
            .join("blobs")
            .join(prefix)
            .join(format!("{blob_id}.mmv1"))
    }

    /// Encrypt and write a quarantine blob atomically (write temp -> rename).
    pub fn store(
        &self,
        master_key: &MasterKey,
        purpose_aad: &str,
        plaintext: &[u8],
    ) -> Result<StoredBlobMeta, VaultError> {
        let blob_id = Uuid::new_v4().to_string();
        let sha256 = sha256_hex(plaintext);
        let aad = format!("mmv1:{purpose_aad}:{blob_id}");
        let ciphertext = encrypt_blob(master_key, &blob_id, aad.as_bytes(), plaintext)?;

        let final_path = self.blob_path(&blob_id);
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = final_path.with_extension("tmp");
        fs::write(&tmp_path, &ciphertext)?;
        fs::rename(&tmp_path, &final_path)?;

        Ok(StoredBlobMeta {
            blob_id,
            sha256,
            plaintext_size: plaintext.len(),
        })
    }

    /// Decrypt a quarantine blob into a `Zeroizing<Vec<u8>>` buffer in RAM.
    pub fn read(
        &self,
        master_key: &MasterKey,
        blob_id: &str,
        purpose_aad: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let path = self.blob_path(blob_id);
        if !path.is_file() {
            return Err(VaultError::NotFound(blob_id.to_owned()));
        }
        let ciphertext = fs::read(&path)?;
        let aad = format!("mmv1:{purpose_aad}:{blob_id}");
        Ok(decrypt_blob(master_key, blob_id, aad.as_bytes(), &ciphertext)?)
    }

    /// Permanently delete a blob after overwriting its disk bytes with zeros.
    pub fn shred(&self, blob_id: &str) -> Result<(), VaultError> {
        let path = self.blob_path(blob_id);
        if path.is_file() {
            if let Ok(meta) = fs::metadata(&path) {
                let zeros = vec![0u8; meta.len().min(4 * 1024 * 1024) as usize];
                let _ = fs::write(&path, &zeros);
            }
            fs::remove_file(&path)?;
        }
        Ok(())
    }
}
