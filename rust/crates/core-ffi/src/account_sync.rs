//! Zero-Knowledge End-to-End Encrypted (E2EE) Cross-Device Account Vault Sync.
//!
//! Security model:
//! - User's Sync Passphrase NEVER leaves the device and is NEVER sent to `mail.xtremission.com`.
//! - A 256-bit `sync_key` is derived client-side via Argon2id (`64 MiB`, `3 iters`, `1 lane`)
//!   with a per-vault 32-byte random salt, and stored locally sealed inside SQLCipher (`app_settings`).
//! - All synced account profiles + secrets (IMAP/SMTP passwords, App Passwords, external OAuth2
//!   refresh tokens, Mailcow API keys) are encrypted with XChaCha20-Poly1305 (`MMV1` envelope)
//!   with AAD bound strictly to `owner_email_lower` + `kdf_salt_b64` so the server can neither
//!   read credentials nor swap encrypted blobs across mailboxes.
//! - The Sync Hub account itself (the user's primary Xtremission OAuth2 mailbox) is excluded
//!   from the synced bundle so every device maintains its own independent hub OAuth2 session.

use base64::Engine as _;
use core_crypto::MasterKey;
use core_mailcow::{
    AccountVaultPutOutcome, AccountVaultPutRequest, MailcowApiClient, RemoteAccountVaultEnvelope,
};
use core_storage::{AccountRecord, AccountSecretsInput, EncryptedStore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SYNC_KEY_SETTING: &str = "account_vault_sync_key_v1";
pub const SYNC_META_SETTING: &str = "account_vault_sync_meta_v1";
pub const VAULT_OBJECT_ID: &str = "account-vault-sync-v1";
pub const VAULT_SCHEMA_VERSION: u32 = 1;
pub const KDF_ALG_ARGON2ID: &str = "argon2id-v13";
pub const DEFAULT_KDF_MEM_KIB: u32 = 65_536;
pub const DEFAULT_KDF_ITERS: u32 = 3;
pub const DEFAULT_KDF_LANES: u32 = 1;
const TOMBSTONE_RETENTION_SECS: i64 = 90 * 86_400;
const MIN_PASSPHRASE_LEN: usize = 10;

/// Plaintext local metadata stored inside SQLCipher `app_settings` (`SYNC_META_SETTING`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSyncMeta {
    pub hub_account_id: String,
    pub hub_email: String,
    pub kdf_alg: String,
    pub kdf_salt_b64: String,
    pub kdf_mem_kib: u32,
    pub kdf_iters: u32,
    pub kdf_lanes: u32,
    pub last_revision: i64,
    pub last_synced_at: i64,
    #[serde(default)]
    pub synced_account_count: u32,
    #[serde(default)]
    pub synced_emails_updated_at: HashMap<String, i64>,
    #[serde(default)]
    pub pending_tombstones: Vec<SyncedTombstone>,
}

/// Deletion tombstone so removing an external account on one device propagates safely.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncedTombstone {
    pub email: String,
    pub deleted_at: i64,
}

/// Complete external account snapshot serialized ONLY inside the encrypted XChaCha20-Poly1305 blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedAccountEntry {
    pub email: String,
    pub display_name: String,
    pub account_kind: String,
    pub auth_method: String,
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_tls_mode: String,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_tls_mode: String,
    pub username: String,
    pub oauth_provider: Option<String>,
    pub oauth_auth_url: Option<String>,
    pub oauth_token_url: Option<String>,
    pub oauth_userinfo_url: Option<String>,
    pub oauth_client_id: Option<String>,
    pub oauth_scopes: Option<String>,
    pub oauth_sasl_mechanism: String,
    pub oauth_expires_at: Option<i64>,
    pub mailcow_base_url: Option<String>,
    pub sieve_host: Option<String>,
    pub sieve_port: Option<u16>,
    pub caldav_url: Option<String>,
    pub carddav_url: Option<String>,
    pub pinned_spki_sha256: Option<String>,
    pub trusted_authserv_id: Option<String>,
    // Secrets (never stored in plaintext on the server!)
    pub password: Option<String>,
    pub mailcow_api_key: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub oauth_refresh_token: Option<String>,
    pub oauth_access_token: Option<String>,
    pub updated_at: i64,
}

impl SyncedAccountEntry {
    /// Semantic equality check ignoring timestamps and short-lived access tokens so
    /// unmodified devices never emit redundant server revisions.
    pub fn semantically_equal(&self, other: &Self) -> bool {
        self.email.eq_ignore_ascii_case(&other.email)
            && self.display_name == other.display_name
            && self.account_kind == other.account_kind
            && self.auth_method == other.auth_method
            && self.imap_host == other.imap_host
            && self.imap_port == other.imap_port
            && self.imap_tls_mode == other.imap_tls_mode
            && self.smtp_host == other.smtp_host
            && self.smtp_port == other.smtp_port
            && self.smtp_tls_mode == other.smtp_tls_mode
            && self.username == other.username
            && self.oauth_provider == other.oauth_provider
            && self.oauth_auth_url == other.oauth_auth_url
            && self.oauth_token_url == other.oauth_token_url
            && self.oauth_userinfo_url == other.oauth_userinfo_url
            && self.oauth_client_id == other.oauth_client_id
            && self.oauth_scopes == other.oauth_scopes
            && self.oauth_sasl_mechanism == other.oauth_sasl_mechanism
            && self.mailcow_base_url == other.mailcow_base_url
            && self.sieve_host == other.sieve_host
            && self.sieve_port == other.sieve_port
            && self.caldav_url == other.caldav_url
            && self.carddav_url == other.carddav_url
            && self.pinned_spki_sha256 == other.pinned_spki_sha256
            && self.trusted_authserv_id == other.trusted_authserv_id
            && self.password == other.password
            && self.mailcow_api_key == other.mailcow_api_key
            && self.oauth_client_secret == other.oauth_client_secret
            && self.oauth_refresh_token == other.oauth_refresh_token
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedAccountVaultPayload {
    pub schema_version: u32,
    pub revision: i64,
    pub updated_at: i64,
    pub updated_by_device: String,
    pub accounts: Vec<SyncedAccountEntry>,
    #[serde(default)]
    pub deleted_emails: Vec<SyncedTombstone>,
}

#[derive(Debug, Clone)]
pub struct MergeOutcome {
    pub merged_accounts: Vec<SyncedAccountEntry>,
    pub merged_tombstones: Vec<SyncedTombstone>,
    pub imported_count: u32,
    pub updated_count: u32,
    pub removed_count: u32,
    pub needs_push: bool,
}

/// Generate a high-entropy 120-bit recovery passphrase (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`)
/// using an unambiguous 32-character alphabet from the OS CSPRNG.
pub fn generate_strong_passphrase() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let rand_bytes = core_crypto::random_bytes(24);
    let mut out = String::with_capacity(29);
    for (i, b) in rand_bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[(b & 0x1F) as usize] as char);
    }
    out
}

pub fn validate_passphrase(passphrase: &str) -> Result<(), String> {
    let trimmed = passphrase.trim();
    if trimmed.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(format!(
            "Sync passphrase must be at least {MIN_PASSPHRASE_LEN} characters long."
        ));
    }
    Ok(())
}

pub fn build_vault_aad(owner_email: &str, kdf_salt_b64: &str) -> String {
    format!(
        "mailmaster-account-vault:v1:{}:{}",
        owner_email.trim().to_ascii_lowercase(),
        kdf_salt_b64.trim()
    )
}

pub fn derive_sync_key(
    passphrase: &str,
    kdf_salt_b64: &str,
    mem_kib: u32,
    iters: u32,
    lanes: u32,
) -> Result<MasterKey, String> {
    let salt = base64::engine::general_purpose::STANDARD
        .decode(kdf_salt_b64.trim())
        .map_err(|_| "Invalid KDF salt encoding on remote vault".to_owned())?;
    MasterKey::derive_from_passphrase_params(
        passphrase.trim().as_bytes(),
        &salt,
        mem_kib,
        iters,
        lanes,
    )
    .map_err(|e| format!("Failed deriving E2EE sync key: {e}"))
}

pub fn encrypt_vault_payload(
    sync_key: &MasterKey,
    owner_email: &str,
    kdf_salt_b64: &str,
    kdf_mem_kib: u32,
    kdf_iters: u32,
    kdf_lanes: u32,
    expected_revision: i64,
    payload: &SyncedAccountVaultPayload,
) -> Result<AccountVaultPutRequest, String> {
    let json_bytes = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| format!("Failed serializing encrypted account vault: {e}"))?,
    );
    let aad = build_vault_aad(owner_email, kdf_salt_b64);
    let sealed = core_crypto::encrypt_blob(sync_key, VAULT_OBJECT_ID, aad.as_bytes(), &json_bytes)
        .map_err(|e| format!("Failed encrypting account vault: {e}"))?;
    let sha = core_crypto::sha256_hex(&sealed);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&sealed);
    Ok(AccountVaultPutRequest {
        expected_revision,
        kdf_alg: KDF_ALG_ARGON2ID.to_owned(),
        kdf_salt_b64: kdf_salt_b64.trim().to_owned(),
        kdf_mem_kib,
        kdf_iters,
        kdf_lanes,
        ciphertext_b64: b64,
        ciphertext_sha256: sha,
        updated_by_device: payload.updated_by_device.clone(),
    })
}

pub fn decrypt_vault_envelope(
    sync_key: &MasterKey,
    owner_email: &str,
    envelope: &RemoteAccountVaultEnvelope,
) -> Result<SyncedAccountVaultPayload, String> {
    if !envelope.exists {
        return Err("Remote account vault does not exist yet".to_owned());
    }
    let raw_ct = base64::engine::general_purpose::STANDARD
        .decode(envelope.ciphertext_b64.trim())
        .map_err(|_| "Remote vault ciphertext is corrupted (invalid base64)".to_owned())?;
    if !envelope.ciphertext_sha256.trim().is_empty() {
        let actual_sha = core_crypto::sha256_hex(&raw_ct);
        if !actual_sha.eq_ignore_ascii_case(envelope.ciphertext_sha256.trim()) {
            return Err("Remote vault SHA-256 integrity verification failed".to_owned());
        }
    }
    let aad = build_vault_aad(owner_email, &envelope.kdf_salt_b64);
    let pt = core_crypto::decrypt_blob(sync_key, VAULT_OBJECT_ID, aad.as_bytes(), &raw_ct)
        .map_err(|_| {
            "Incorrect Sync Passphrase (or vault ciphertext tampered / bound to a different mailbox)"
                .to_owned()
        })?;
    let payload: SyncedAccountVaultPayload = serde_json::from_slice(&pt)
        .map_err(|e| format!("Decrypted vault payload is invalid JSON: {e}"))?;
    if payload.schema_version != VAULT_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported account vault schema version {} (upgrade MailMaster)",
            payload.schema_version
        ));
    }
    if payload.revision != envelope.revision {
        return Err(format!(
            "Remote vault revision mismatch (signed {} vs server {})",
            payload.revision, envelope.revision
        ));
    }
    Ok(payload)
}

pub fn load_local_sync_meta(store: &EncryptedStore) -> Option<LocalSyncMeta> {
    let raw = store.get_setting(SYNC_META_SETTING).ok().flatten()?;
    serde_json::from_str::<LocalSyncMeta>(&raw).ok()
}

pub fn save_local_sync_meta(store: &EncryptedStore, meta: &LocalSyncMeta) -> Result<(), String> {
    let json = serde_json::to_string(meta).map_err(|e| e.to_string())?;
    store
        .set_setting(SYNC_META_SETTING, &json)
        .map_err(|e| e.to_string())
}

pub fn load_local_sync_key(store: &EncryptedStore) -> Result<Option<MasterKey>, String> {
    let Some(hex_key) = store
        .get_sealed_setting(SYNC_KEY_SETTING)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let raw = Zeroizing::new(
        hex::decode(hex_key.trim())
            .map_err(|_| "Corrupted locally sealed account sync key".to_owned())?,
    );
    let key = MasterKey::from_slice(&raw)
        .map_err(|e| format!("Invalid locally sealed account sync key: {e}"))?;
    Ok(Some(key))
}

pub fn save_local_sync_key(store: &EncryptedStore, sync_key: &MasterKey) -> Result<(), String> {
    let hex_key = Zeroizing::new(hex::encode(sync_key.as_bytes()));
    store
        .set_sealed_setting(SYNC_KEY_SETTING, &hex_key)
        .map_err(|e| e.to_string())
}

pub fn clear_local_sync_state(store: &EncryptedStore) -> Result<(), String> {
    store
        .delete_setting(SYNC_KEY_SETTING)
        .map_err(|e| e.to_string())?;
    store
        .delete_setting(SYNC_META_SETTING)
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Record a deletion tombstone locally when the user removes a non-hub account on a synced device.
pub fn record_local_account_deletion_tombstone(
    store: &EncryptedStore,
    deleted_account_id: &str,
    deleted_email: &str,
) {
    let Some(mut meta) = load_local_sync_meta(store) else {
        return;
    };
    if meta.hub_account_id == deleted_account_id
        || meta.hub_email.eq_ignore_ascii_case(deleted_email.trim())
    {
        let _ = clear_local_sync_state(store);
        return;
    }
    let norm = deleted_email.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return;
    }
    let now = chrono::Utc::now().timestamp();
    meta.pending_tombstones.retain(|t| !t.email.eq_ignore_ascii_case(&norm));
    meta.pending_tombstones.push(SyncedTombstone {
        email: norm.clone(),
        deleted_at: now,
    });
    meta.synced_emails_updated_at.remove(&norm);
    let _ = save_local_sync_meta(store, &meta);
}

/// Determine whether `acc` can act as the Zero-Knowledge E2EE Account Sync Hub
/// (OAuth2 Mailcow account with an HTTPS base URL).
pub fn is_eligible_sync_hub(acc: &AccountRecord) -> bool {
    if acc.auth_method != "oauth2" || !acc.has_oauth_tokens {
        return false;
    }
    let has_base = acc
        .mailcow_base_url
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        || (acc.account_kind == "mailcow" && !acc.imap_host.trim().is_empty());
    has_base
}

pub fn resolve_hub_account(
    store: &EncryptedStore,
    preferred_hub_id: Option<&str>,
) -> Result<Option<AccountRecord>, String> {
    let accounts = store.list_accounts().map_err(|e| e.to_string())?;
    if let Some(pid) = preferred_hub_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = accounts.iter().find(|a| a.id == pid) {
            if is_eligible_sync_hub(found) {
                return Ok(Some(found.clone()));
            }
            return Err(
                "Selected account is not an OAuth2 Mailcow mailbox eligible to host Account Vault Sync."
                    .to_owned(),
            );
        }
    }
    if let Some(meta) = load_local_sync_meta(store) {
        if let Some(found) = accounts
            .iter()
            .find(|a| a.id == meta.hub_account_id && is_eligible_sync_hub(a))
        {
            return Ok(Some(found.clone()));
        }
    }
    Ok(accounts.into_iter().find(is_eligible_sync_hub))
}

/// Export all non-hub real accounts from local SQLCipher (with unsealed credentials strictly in RAM).
pub fn export_local_syncable_accounts(
    store: &EncryptedStore,
    hub_account_id: &str,
    hub_email: &str,
    meta: Option<&LocalSyncMeta>,
) -> Result<Vec<SyncedAccountEntry>, String> {
    let accounts = store.list_accounts().map_err(|e| e.to_string())?;
    let db_timestamps = store
        .list_account_updated_timestamps()
        .map_err(|e| e.to_string())?;
    let hub_email_lower = hub_email.trim().to_ascii_lowercase();
    let mut out = Vec::new();

    for acc in accounts {
        if acc.id == hub_account_id || acc.email.trim().eq_ignore_ascii_case(&hub_email_lower) {
            continue;
        }
        // Skip placeholder demo accounts if any exist
        if !acc.has_oauth_tokens && acc.imap_host.eq_ignore_ascii_case("mail.example.com") {
            continue;
        }
        let email_lower = acc.email.trim().to_ascii_lowercase();
        let db_ts = db_timestamps.get(&acc.id).copied().unwrap_or(0);
        // Preserve the last synced logical timestamp when this account wasn't edited locally since last sync
        let logical_ts = match meta {
            Some(m) if db_ts <= m.last_synced_at => m
                .synced_emails_updated_at
                .get(&email_lower)
                .copied()
                .unwrap_or(db_ts),
            _ => db_ts,
        };

        let pw = store
            .get_account_password(&acc.id)
            .map_err(|e| e.to_string())?
            .map(|z| z.to_string());
        let api_key = store
            .get_mailcow_api_key(&acc.id)
            .map_err(|e| e.to_string())?
            .map(|z| z.to_string());
        let oauth = store
            .get_oauth_credentials(&acc.id)
            .map_err(|e| e.to_string())?;

        out.push(SyncedAccountEntry {
            email: acc.email.trim().to_owned(),
            display_name: acc.display_name,
            account_kind: acc.account_kind,
            auth_method: acc.auth_method,
            imap_host: acc.imap_host,
            imap_port: acc.imap_port,
            imap_tls_mode: acc.imap_tls_mode,
            smtp_host: acc.smtp_host,
            smtp_port: acc.smtp_port,
            smtp_tls_mode: acc.smtp_tls_mode,
            username: acc.username,
            oauth_provider: acc.oauth_provider,
            oauth_auth_url: acc.oauth_auth_url,
            oauth_token_url: acc.oauth_token_url,
            oauth_userinfo_url: acc.oauth_userinfo_url,
            oauth_client_id: acc.oauth_client_id,
            oauth_scopes: acc.oauth_scopes,
            oauth_sasl_mechanism: acc.oauth_sasl_mechanism,
            oauth_expires_at: oauth.expires_at.or(acc.oauth_expires_at),
            mailcow_base_url: acc.mailcow_base_url,
            sieve_host: acc.sieve_host,
            sieve_port: acc.sieve_port,
            caldav_url: acc.caldav_url,
            carddav_url: acc.carddav_url,
            pinned_spki_sha256: acc.pinned_spki_sha256,
            trusted_authserv_id: acc.trusted_authserv_id,
            password: pw,
            mailcow_api_key: api_key,
            oauth_client_secret: oauth.client_secret.map(|z| z.to_string()),
            oauth_refresh_token: oauth.refresh_token.map(|z| z.to_string()),
            oauth_access_token: oauth.access_token.map(|z| z.to_string()),
            updated_at: logical_ts,
        });
    }

    out.sort_by(|a, b| a.email.to_ascii_lowercase().cmp(&b.email.to_ascii_lowercase()));
    Ok(out)
}

/// Apply bidirectional conflict-safe merge between remote decrypted payload and local SQLCipher store.
pub fn merge_remote_and_local_accounts(
    store: &EncryptedStore,
    hub_account_id: &str,
    hub_email: &str,
    remote: Option<&SyncedAccountVaultPayload>,
    local_meta: Option<&LocalSyncMeta>,
    now_unix: i64,
) -> Result<MergeOutcome, String> {
    let hub_email_lower = hub_email.trim().to_ascii_lowercase();
    let local_entries = export_local_syncable_accounts(store, hub_account_id, hub_email, local_meta)?;

    let mut local_map: BTreeMap<String, SyncedAccountEntry> = BTreeMap::new();
    for entry in local_entries {
        local_map.insert(entry.email.trim().to_ascii_lowercase(), entry);
    }

    let mut remote_map: BTreeMap<String, SyncedAccountEntry> = BTreeMap::new();
    if let Some(rem) = remote {
        for entry in &rem.accounts {
            let key = entry.email.trim().to_ascii_lowercase();
            if key.is_empty() || key == hub_email_lower {
                continue;
            }
            remote_map.insert(key, entry.clone());
        }
    }

    // Merge tombstones (latest deletion wins per email, pruning expired > 90 days)
    let cutoff = now_unix.saturating_sub(TOMBSTONE_RETENTION_SECS);
    let mut tomb_map: BTreeMap<String, i64> = BTreeMap::new();
    if let Some(rem) = remote {
        for t in &rem.deleted_emails {
            let k = t.email.trim().to_ascii_lowercase();
            if k.is_empty() || k == hub_email_lower || t.deleted_at < cutoff {
                continue;
            }
            tomb_map
                .entry(k)
                .and_modify(|cur| *cur = (*cur).max(t.deleted_at))
                .or_insert(t.deleted_at);
        }
    }
    if let Some(meta) = local_meta {
        for t in &meta.pending_tombstones {
            let k = t.email.trim().to_ascii_lowercase();
            if k.is_empty() || k == hub_email_lower || t.deleted_at < cutoff {
                continue;
            }
            tomb_map
                .entry(k)
                .and_modify(|cur| *cur = (*cur).max(t.deleted_at))
                .or_insert(t.deleted_at);
        }
    }

    let mut all_keys: Vec<String> = local_map
        .keys()
        .chain(remote_map.keys())
        .cloned()
        .collect();
    all_keys.sort();
    all_keys.dedup();

    let mut merged_accounts = Vec::new();
    let mut imported_count = 0u32;
    let mut updated_count = 0u32;
    let mut removed_count = 0u32;

    for key in all_keys {
        let local_opt = local_map.get(&key);
        let remote_opt = remote_map.get(&key);
        let tomb_ts = tomb_map.get(&key).copied();

        let best_account_ts = local_opt
            .map(|e| e.updated_at)
            .unwrap_or(0)
            .max(remote_opt.map(|e| e.updated_at).unwrap_or(0));

        // If a deletion tombstone is strictly newer than both local and remote copies, delete locally.
        if let Some(del_ts) = tomb_ts {
            if del_ts >= best_account_ts {
                if local_opt.is_some() {
                    if let Ok(Some(local_id)) = store.find_account_id_by_email(&key) {
                        if local_id != hub_account_id
                            && store.delete_account(&local_id).unwrap_or(false)
                        {
                            removed_count += 1;
                        }
                    }
                }
                continue;
            } else {
                // Account was re-added after deletion — clear stale tombstone!
                tomb_map.remove(&key);
            }
        }

        match (local_opt, remote_opt) {
            (None, Some(rem)) => {
                upsert_synced_entry_into_store(store, rem)?;
                imported_count += 1;
                merged_accounts.push(rem.clone());
            }
            (Some(loc), None) => {
                merged_accounts.push(loc.clone());
            }
            (Some(loc), Some(rem)) => {
                if loc.semantically_equal(rem) {
                    // Prefer whichever has the newer timestamp (keeps timestamps stable)
                    let chosen = if rem.updated_at >= loc.updated_at {
                        rem.clone()
                    } else {
                        loc.clone()
                    };
                    merged_accounts.push(chosen);
                } else if rem.updated_at > loc.updated_at {
                    upsert_synced_entry_into_store(store, rem)?;
                    updated_count += 1;
                    merged_accounts.push(rem.clone());
                } else {
                    merged_accounts.push(loc.clone());
                }
            }
            (None, None) => {}
        }
    }

    let merged_tombstones: Vec<SyncedTombstone> = tomb_map
        .into_iter()
        .map(|(email, deleted_at)| SyncedTombstone { email, deleted_at })
        .collect();

    // Determine whether remote needs a new revision push
    let needs_push = match remote {
        None => true, // First-time vault creation
        Some(rem) => {
            let mut rem_sorted: Vec<&SyncedAccountEntry> = rem
                .accounts
                .iter()
                .filter(|a| !a.email.trim().eq_ignore_ascii_case(&hub_email_lower))
                .collect();
            rem_sorted.sort_by(|a, b| a.email.to_ascii_lowercase().cmp(&b.email.to_ascii_lowercase()));

            let accounts_differ = rem_sorted.len() != merged_accounts.len()
                || rem_sorted
                    .iter()
                    .zip(merged_accounts.iter())
                    .any(|(r, m)| !r.semantically_equal(m));

            let mut rem_tombs: Vec<SyncedTombstone> = rem
                .deleted_emails
                .iter()
                .filter(|t| t.deleted_at >= cutoff && !t.email.trim().eq_ignore_ascii_case(&hub_email_lower))
                .cloned()
                .collect();
            rem_tombs.sort_by(|a, b| a.email.cmp(&b.email));

            accounts_differ || rem_tombs != merged_tombstones
        }
    };

    Ok(MergeOutcome {
        merged_accounts,
        merged_tombstones,
        imported_count,
        updated_count,
        removed_count,
        needs_push,
    })
}

fn upsert_synced_entry_into_store(
    store: &EncryptedStore,
    entry: &SyncedAccountEntry,
) -> Result<(), String> {
    let existing_id = store
        .find_account_id_by_email(&entry.email)
        .map_err(|e| e.to_string())?;
    let id = existing_id.unwrap_or_else(|| format!("acc-{}", Uuid::new_v4()));

    let record = AccountRecord {
        id,
        display_name: entry.display_name.clone(),
        email: entry.email.clone(),
        account_kind: entry.account_kind.clone(),
        auth_method: entry.auth_method.clone(),
        imap_host: entry.imap_host.clone(),
        imap_port: entry.imap_port,
        imap_tls_mode: entry.imap_tls_mode.clone(),
        smtp_host: entry.smtp_host.clone(),
        smtp_port: entry.smtp_port,
        smtp_tls_mode: entry.smtp_tls_mode.clone(),
        username: entry.username.clone(),
        oauth_provider: entry.oauth_provider.clone(),
        oauth_auth_url: entry.oauth_auth_url.clone(),
        oauth_token_url: entry.oauth_token_url.clone(),
        oauth_userinfo_url: entry.oauth_userinfo_url.clone(),
        oauth_client_id: entry.oauth_client_id.clone(),
        oauth_scopes: entry.oauth_scopes.clone(),
        oauth_sasl_mechanism: entry.oauth_sasl_mechanism.clone(),
        oauth_expires_at: entry.oauth_expires_at,
        mailcow_base_url: entry.mailcow_base_url.clone(),
        sieve_host: entry.sieve_host.clone(),
        sieve_port: entry.sieve_port,
        caldav_url: entry.caldav_url.clone(),
        carddav_url: entry.carddav_url.clone(),
        pinned_spki_sha256: entry.pinned_spki_sha256.clone(),
        trusted_authserv_id: entry.trusted_authserv_id.clone(),
        has_mailcow_api_key: entry
            .mailcow_api_key
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        has_oauth_tokens: entry
            .oauth_refresh_token
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
            || entry
                .oauth_access_token
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
    };

    store
        .upsert_account(
            &record,
            AccountSecretsInput {
                password: entry.password.as_deref(),
                mailcow_api_key: entry.mailcow_api_key.as_deref(),
                oauth_client_secret: entry.oauth_client_secret.as_deref(),
                oauth_access_token: entry.oauth_access_token.as_deref(),
                oauth_refresh_token: entry.oauth_refresh_token.as_deref(),
            },
        )
        .map_err(|e| format!("Failed persisting synced account {}: {e}", entry.email))?;
    Ok(())
}

/// Run bidirectional sync with up to 3 CAS conflict-retry rounds against `MailcowApiClient`.
#[allow(clippy::too_many_arguments)]
pub async fn run_sync_loop(
    client: &MailcowApiClient,
    store: &EncryptedStore,
    hub_account: &AccountRecord,
    sync_key: &MasterKey,
    kdf_salt_b64: &str,
    kdf_mem_kib: u32,
    kdf_iters: u32,
    kdf_lanes: u32,
    device_name: &str,
    force_push: bool,
) -> Result<(i64, u32, u32, u32, bool, u32), String> {
    let clean_device = if device_name.trim().is_empty() {
        "MailMaster Device".to_owned()
    } else {
        device_name.trim().chars().take(120).collect()
    };

    let mut remote_env = client.get_account_vault().await.map_err(|e| e.to_string())?;
    let mut total_imported = 0u32;
    let mut total_updated = 0u32;
    let mut total_removed = 0u32;

    for attempt in 0..3 {
        let local_meta = load_local_sync_meta(store);
        let remote_payload = if remote_env.exists {
            if let Some(m) = local_meta.as_ref() {
                if !force_push
                    && remote_env.kdf_salt_b64 == m.kdf_salt_b64
                    && remote_env.revision < m.last_revision
                {
                    return Err(format!(
                        "Refusing remote vault rollback (server rev {} < local rev {})",
                        remote_env.revision, m.last_revision
                    ));
                }
            }
            Some(decrypt_vault_envelope(
                sync_key,
                &hub_account.email,
                &remote_env,
            )?)
        } else {
            None
        };

        let now_unix = chrono::Utc::now().timestamp();
        let merge = merge_remote_and_local_accounts(
            store,
            &hub_account.id,
            &hub_account.email,
            remote_payload.as_ref(),
            local_meta.as_ref(),
            now_unix,
        )?;
        total_imported += merge.imported_count;
        total_updated += merge.updated_count;
        total_removed += merge.removed_count;

        let should_push = force_push || merge.needs_push;
        if !should_push && remote_env.exists {
            let sync_done_ts = chrono::Utc::now().timestamp();
            persist_synced_meta(
                store,
                hub_account,
                kdf_salt_b64,
                kdf_mem_kib,
                kdf_iters,
                kdf_lanes,
                remote_env.revision,
                sync_done_ts,
                &merge.merged_accounts,
            )?;
            return Ok((
                remote_env.revision,
                total_imported,
                total_updated,
                total_removed,
                false,
                merge.merged_accounts.len() as u32,
            ));
        }

        let expected_rev = if remote_env.exists {
            remote_env.revision
        } else {
            0
        };
        let next_rev = expected_rev + 1;
        let payload = SyncedAccountVaultPayload {
            schema_version: VAULT_SCHEMA_VERSION,
            revision: next_rev,
            updated_at: now_unix,
            updated_by_device: clean_device.clone(),
            accounts: merge.merged_accounts.clone(),
            deleted_emails: merge.merged_tombstones.clone(),
        };
        let put_req = encrypt_vault_payload(
            sync_key,
            &hub_account.email,
            kdf_salt_b64,
            kdf_mem_kib,
            kdf_iters,
            kdf_lanes,
            expected_rev,
            &payload,
        )?;

        match client
            .put_account_vault(&put_req)
            .await
            .map_err(|e| e.to_string())?
        {
            AccountVaultPutOutcome::Saved(saved_env) => {
                let sync_done_ts = chrono::Utc::now().timestamp();
                persist_synced_meta(
                    store,
                    hub_account,
                    kdf_salt_b64,
                    kdf_mem_kib,
                    kdf_iters,
                    kdf_lanes,
                    saved_env.revision,
                    sync_done_ts,
                    &merge.merged_accounts,
                )?;
                return Ok((
                    saved_env.revision,
                    total_imported,
                    total_updated,
                    total_removed,
                    true,
                    merge.merged_accounts.len() as u32,
                ));
            }
            AccountVaultPutOutcome::Conflict { latest, .. } => {
                if attempt == 2 {
                    return Err(
                        "Account vault changed concurrently on another device; please tap Sync Now again."
                            .to_owned(),
                    );
                }
                remote_env = latest;
            }
        }
    }

    Err("Account vault sync exceeded retry budget".to_owned())
}

#[allow(clippy::too_many_arguments)]
fn persist_synced_meta(
    store: &EncryptedStore,
    hub_account: &AccountRecord,
    kdf_salt_b64: &str,
    kdf_mem_kib: u32,
    kdf_iters: u32,
    kdf_lanes: u32,
    revision: i64,
    synced_at: i64,
    merged_accounts: &[SyncedAccountEntry],
) -> Result<(), String> {
    let mut ts_map = HashMap::with_capacity(merged_accounts.len());
    for a in merged_accounts {
        ts_map.insert(a.email.trim().to_ascii_lowercase(), a.updated_at);
    }
    let meta = LocalSyncMeta {
        hub_account_id: hub_account.id.clone(),
        hub_email: hub_account.email.clone(),
        kdf_alg: KDF_ALG_ARGON2ID.to_owned(),
        kdf_salt_b64: kdf_salt_b64.to_owned(),
        kdf_mem_kib,
        kdf_iters,
        kdf_lanes,
        last_revision: revision,
        last_synced_at: synced_at,
        synced_account_count: merged_accounts.len() as u32,
        synced_emails_updated_at: ts_map,
        pending_tombstones: Vec::new(),
    };
    save_local_sync_meta(store, &meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_store() -> (EncryptedStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!("mm_acct_sync_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = EncryptedStore::open(&dir, MasterKey::generate()).unwrap();
        (store, dir)
    }

    fn hub_record() -> AccountRecord {
        AccountRecord {
            id: "acc-hub".into(),
            display_name: "Jason Russell".into(),
            email: "jrussell@xtremission.com".into(),
            account_kind: "mailcow".into(),
            auth_method: "oauth2".into(),
            imap_host: "mail.xtremission.com".into(),
            imap_port: 993,
            imap_tls_mode: "implicit_tls".into(),
            smtp_host: "mail.xtremission.com".into(),
            smtp_port: 465,
            smtp_tls_mode: "implicit_tls".into(),
            username: "jrussell@xtremission.com".into(),
            oauth_provider: Some("xtremission".into()),
            oauth_auth_url: Some("https://mail.xtremission.com/oauth/authorize".into()),
            oauth_token_url: Some("https://mail.xtremission.com/oauth/token".into()),
            oauth_userinfo_url: Some("https://mail.xtremission.com/oauth/profile".into()),
            oauth_client_id: Some("mailmaster-client".into()),
            oauth_scopes: Some("profile".into()),
            oauth_sasl_mechanism: "xoauth2".into(),
            oauth_expires_at: Some(9_999_999_999),
            mailcow_base_url: Some("https://mail.xtremission.com".into()),
            sieve_host: Some("mail.xtremission.com".into()),
            sieve_port: Some(4190),
            caldav_url: None,
            carddav_url: None,
            pinned_spki_sha256: None,
            trusted_authserv_id: Some("mail.xtremission.com".into()),
            has_mailcow_api_key: false,
            has_oauth_tokens: true,
        }
    }

    fn external_imap_record(id: &str, email: &str) -> AccountRecord {
        AccountRecord {
            id: id.into(),
            display_name: "External User".into(),
            email: email.into(),
            account_kind: "standard_imap".into(),
            auth_method: "password".into(),
            imap_host: "imap.fastmail.com".into(),
            imap_port: 993,
            imap_tls_mode: "implicit_tls".into(),
            smtp_host: "smtp.fastmail.com".into(),
            smtp_port: 465,
            smtp_tls_mode: "implicit_tls".into(),
            username: email.into(),
            oauth_provider: None,
            oauth_auth_url: None,
            oauth_token_url: None,
            oauth_userinfo_url: None,
            oauth_client_id: None,
            oauth_scopes: None,
            oauth_sasl_mechanism: "xoauth2".into(),
            oauth_expires_at: None,
            mailcow_base_url: None,
            sieve_host: None,
            sieve_port: None,
            caldav_url: None,
            carddav_url: None,
            pinned_spki_sha256: None,
            trusted_authserv_id: None,
            has_mailcow_api_key: false,
            has_oauth_tokens: false,
        }
    }

    #[test]
    fn e2ee_vault_roundtrip_rejects_wrong_passphrase_and_cross_mailbox_swap() {
        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(core_crypto::random_bytes(32));
        let key = derive_sync_key("correct horse battery staple", &salt_b64, 16_384, 1, 1).unwrap();
        let wrong_key = derive_sync_key("wrong passphrase value!", &salt_b64, 16_384, 1, 1).unwrap();

        let payload = SyncedAccountVaultPayload {
            schema_version: VAULT_SCHEMA_VERSION,
            revision: 1,
            updated_at: 1_760_000_000,
            updated_by_device: "Windows Desktop".into(),
            accounts: vec![],
            deleted_emails: vec![],
        };

        let put = encrypt_vault_payload(
            &key,
            "jrussell@xtremission.com",
            &salt_b64,
            16_384,
            1,
            1,
            0,
            &payload,
        )
        .unwrap();

        let env = RemoteAccountVaultEnvelope {
            exists: true,
            owner: "jrussell@xtremission.com".into(),
            revision: 1,
            kdf_alg: put.kdf_alg.clone(),
            kdf_salt_b64: put.kdf_salt_b64.clone(),
            kdf_mem_kib: put.kdf_mem_kib,
            kdf_iters: put.kdf_iters,
            kdf_lanes: put.kdf_lanes,
            ciphertext_b64: put.ciphertext_b64.clone(),
            ciphertext_sha256: put.ciphertext_sha256.clone(),
            updated_at: 1_760_000_000,
            updated_by_device: "Windows Desktop".into(),
        };

        // Correct key + correct owner succeeds
        let dec = decrypt_vault_envelope(&key, "jrussell@xtremission.com", &env).unwrap();
        assert_eq!(dec.revision, 1);

        // Wrong passphrase fails Poly1305 verification
        assert!(decrypt_vault_envelope(&wrong_key, "jrussell@xtremission.com", &env).is_err());

        // Cross-mailbox blob swap fails AAD verification even with the same key!
        assert!(decrypt_vault_envelope(&key, "victim@xtremission.com", &env).is_err());

        // Revision tampering fails signed revision check
        let mut tampered = env.clone();
        tampered.revision = 2;
        assert!(decrypt_vault_envelope(&key, "jrussell@xtremission.com", &tampered).is_err());
    }

    #[test]
    fn merges_external_accounts_across_devices_preserving_hub_session_and_propagating_tombstones() {
        let (store_a, dir_a) = temp_store();
        let (store_b, dir_b) = temp_store();

        let hub_a = hub_record();
        store_a
            .upsert_account(
                &hub_a,
                AccountSecretsInput {
                    oauth_access_token: Some("hub-token-device-a"),
                    oauth_refresh_token: Some("hub-refresh-device-a"),
                    ..Default::default()
                },
            )
            .unwrap();
        let ext = external_imap_record("acc-ext-1", "alice@fastmail.com");
        store_a
            .upsert_account(
                &ext,
                AccountSecretsInput {
                    password: Some("super-secret-app-pw"),
                    ..Default::default()
                },
            )
            .unwrap();

        // Device B has its OWN independent hub session and NO external accounts yet
        let hub_b = hub_record();
        store_b
            .upsert_account(
                &hub_b,
                AccountSecretsInput {
                    oauth_access_token: Some("hub-token-device-b"),
                    oauth_refresh_token: Some("hub-refresh-device-b"),
                    ..Default::default()
                },
            )
            .unwrap();

        // Device A exports -> hub account must NOT be included
        let exported_a =
            export_local_syncable_accounts(&store_a, &hub_a.id, &hub_a.email, None).unwrap();
        assert_eq!(exported_a.len(), 1);
        assert_eq!(exported_a[0].email, "alice@fastmail.com");
        assert_eq!(exported_a[0].password.as_deref(), Some("super-secret-app-pw"));

        let remote_rev1 = SyncedAccountVaultPayload {
            schema_version: VAULT_SCHEMA_VERSION,
            revision: 1,
            updated_at: chrono::Utc::now().timestamp(),
            updated_by_device: "Device A".into(),
            accounts: exported_a,
            deleted_emails: vec![],
        };

        // Device B merges remote rev1 -> imports alice@fastmail.com with password intact,
        // keeps Device B's own hub OAuth2 tokens untouched, and needs_push == false!
        let m_b = merge_remote_and_local_accounts(
            &store_b,
            &hub_b.id,
            &hub_b.email,
            Some(&remote_rev1),
            None,
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        assert_eq!(m_b.imported_count, 1);
        assert!(!m_b.needs_push);

        let b_hub_oauth = store_b.get_oauth_credentials(&hub_b.id).unwrap();
        assert_eq!(
            b_hub_oauth.refresh_token.as_deref().map(|s| s.as_str()),
            Some("hub-refresh-device-b")
        );
        let b_ext_id = store_b
            .find_account_id_by_email("alice@fastmail.com")
            .unwrap()
            .expect("imported external account");
        assert_eq!(
            store_b
                .get_account_password(&b_ext_id)
                .unwrap()
                .as_deref()
                .map(|s| s.as_str()),
            Some("super-secret-app-pw")
        );

        // Now simulate deletion tombstone on rev2 -> Device B deletes alice@fastmail.com locally!
        let remote_rev2 = SyncedAccountVaultPayload {
            schema_version: VAULT_SCHEMA_VERSION,
            revision: 2,
            updated_at: chrono::Utc::now().timestamp() + 10,
            updated_by_device: "Device A".into(),
            accounts: vec![],
            deleted_emails: vec![SyncedTombstone {
                email: "alice@fastmail.com".into(),
                deleted_at: chrono::Utc::now().timestamp() + 10,
            }],
        };
        let m_b2 = merge_remote_and_local_accounts(
            &store_b,
            &hub_b.id,
            &hub_b.email,
            Some(&remote_rev2),
            None,
            chrono::Utc::now().timestamp() + 10,
        )
        .unwrap();
        assert_eq!(m_b2.removed_count, 1);
        assert!(store_b
            .find_account_id_by_email("alice@fastmail.com")
            .unwrap()
            .is_none());

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn generates_high_entropy_formatted_passphrases() {
        let p1 = generate_strong_passphrase();
        let p2 = generate_strong_passphrase();
        assert_eq!(p1.len(), 29); // 6 groups of 4 + 5 dashes
        assert_ne!(p1, p2);
        assert!(validate_passphrase(&p1).is_ok());
        assert!(validate_passphrase("short").is_err());
    }
}
