//! Encrypted persistent storage for MailMaster (`com.xtremission.mailmaster`).
//!
//! Combines:
//! - Authentic SQLCipher 4 + LibTomCrypt full-database encryption (zero plaintext SQLite pages/FTS5)
//! - XChaCha20-Poly1305 per-blob quarantine vault (`EncryptedBlobVault`)

pub mod pim;
pub mod schema;
pub mod sqlcipher;
pub mod vault;

pub use pim::{
    split_name_and_email, AddressBookRow, CalendarEventRow, CalendarRow, ContactRow,
    ContactSuggestionRow,
};

use core_crypto::MasterKey;
use serde::{Deserialize, Serialize};
use sqlcipher::{SqlCipherConn, SqlError, SqlValue};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;
use vault::{EncryptedBlobVault, StoredBlobMeta, VaultError};
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Sql(#[from] SqlError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("crypto error: {0}")]
    Crypto(#[from] core_crypto::CryptoError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("database lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: String,
    pub display_name: String,
    pub email: String,
    pub account_kind: String,
    pub auth_method: String, // "password" | "oauth2"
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
    pub has_mailcow_api_key: bool,
    pub has_oauth_tokens: bool,
}

#[derive(Debug, Default, Clone)]
pub struct AccountSecretsInput<'a> {
    pub password: Option<&'a str>,
    pub mailcow_api_key: Option<&'a str>,
    pub oauth_client_secret: Option<&'a str>,
    pub oauth_access_token: Option<&'a str>,
    pub oauth_refresh_token: Option<&'a str>,
}

/// Non-destructive update payload for editing an existing account without wiping
/// its sealed OAuth2 tokens, password, or Mailcow API key when omitted.
#[derive(Debug, Clone)]
pub struct AccountUpdateInput<'a> {
    pub account_id: &'a str,
    pub display_name: &'a str,
    pub email: &'a str,
    pub imap_host: &'a str,
    pub imap_port: u16,
    pub imap_tls_mode: &'a str,
    pub smtp_host: &'a str,
    pub smtp_port: u16,
    pub smtp_tls_mode: &'a str,
    pub username: &'a str,
    pub mailcow_base_url: Option<&'a str>,
    pub sieve_host: Option<&'a str>,
    pub sieve_port: Option<u16>,
    pub caldav_url: Option<&'a str>,
    pub carddav_url: Option<&'a str>,
    pub pinned_spki_sha256: Option<&'a str>,
    pub trusted_authserv_id: Option<&'a str>,
    /// When `Some(non_empty)`, re-seals the account password; when `None` or empty, keeps existing.
    pub new_password: Option<&'a str>,
    /// When `Some(non_empty)`, re-seals the Mailcow API key; when `None` or empty, keeps existing.
    pub new_mailcow_api_key: Option<&'a str>,
}

pub struct StoredOAuthCredentials {
    pub access_token: Option<Zeroizing<String>>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub client_secret: Option<Zeroizing<String>>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeDraftAttachmentRecord {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub blob_id: String,
    #[serde(default)]
    pub inline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeDraftRow {
    pub id: String,
    pub account_id: String,
    pub from_address: Option<String>,
    pub from_name: Option<String>,
    pub to_addresses: Vec<String>,
    pub cc_addresses: Vec<String>,
    pub bcc_addresses: Vec<String>,
    pub subject: String,
    pub body_plain: String,
    pub body_html: Option<String>,
    pub reply_to_message_id: Option<String>,
    pub attachments: Vec<ComposeDraftAttachmentRecord>,
    pub imap_folder: Option<String>,
    pub imap_uid: Option<u32>,
    pub imap_message_id: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderRow {
    pub id: String,
    pub account_id: String,
    pub imap_name: String,
    pub display_name: String,
    pub role: String,
    pub unread_count: i64,
    pub total_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSummaryRow {
    pub id: String,
    pub account_id: String,
    pub folder_id: String,
    pub imap_uid: u32,
    pub subject: String,
    pub from_display: String,
    pub from_address: String,
    pub date_unix: i64,
    pub snippet: String,
    pub is_read: bool,
    pub is_starred: bool,
    pub has_attachments: bool,
    pub threat_level: String,
    pub rspamd_score: Option<f64>,
    pub e2ee_status: String,
    pub thread_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MessageSpamMetadataRow {
    pub id: String,
    pub from_address: String,
    pub subject: String,
    pub raw_eml_blob_id: Option<String>,
    pub security_report_json: String,
    pub date_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountThreatRow {
    pub message_id: String,
    pub account_id: String,
    pub folder_id: String,
    pub folder_imap_name: String,
    pub folder_display_name: String,
    pub folder_role: String,
    pub imap_uid: u32,
    pub subject: String,
    pub from_display: String,
    pub from_address: String,
    pub date_unix: i64,
    pub snippet: String,
    pub threat_level: String,
    pub rspamd_score: Option<f64>,
    pub has_attachments: bool,
    pub has_raw_blob: bool,
    pub security_report_json: String,
}

#[derive(Debug, Clone)]
pub struct CachedRawBlobRow {
    pub message_id: String,
    pub folder_id: String,
    pub folder_imap_name: String,
    pub folder_display_name: String,
    pub folder_role: String,
    pub imap_uid: u32,
    pub is_read: bool,
    pub is_starred: bool,
    pub date_unix: i64,
    pub raw_eml_blob_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageFullDetailRow {
    pub id: String,
    pub account_id: String,
    pub folder_id: String,
    pub imap_uid: u32,
    pub subject: String,
    pub from_display: String,
    pub from_address: String,
    pub reply_to: Option<String>,
    pub to_json: String,
    pub cc_json: String,
    pub body_text: String,
    pub safe_ast_json: String,
    pub security_report_json: String,
    pub raw_eml_blob_id: Option<String>,
    pub is_read: bool,
    pub is_starred: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailRuleRow {
    pub id: String,
    pub account_id: String,
    pub name: String,
    pub enabled: bool,
    pub match_from: String,
    pub match_to: String,
    pub match_subject: String,
    pub match_body: String,
    pub only_with_attachments: bool,
    pub action_move_folder: Option<String>,
    pub action_mark_read: bool,
    pub action_star: bool,
    pub action_mark_spam: bool,
    pub action_delete: bool,
    pub priority: i64,
}

#[derive(Debug, Clone)]
pub struct RuleCandidateRow {
    pub id: String,
    pub imap_uid: u32,
    pub from_display: String,
    pub from_address: String,
    pub to_json: String,
    pub cc_json: String,
    pub subject: String,
    pub body_text: String,
    pub snippet: String,
    pub has_attachments: bool,
}

impl MailRuleRow {
    /// Evaluate whether `msg` matches all non-empty conditions of this rule (AND semantics, case-insensitive).
    pub fn matches(&self, msg: &RuleCandidateRow) -> bool {
        let has_any_condition = !self.match_from.trim().is_empty()
            || !self.match_to.trim().is_empty()
            || !self.match_subject.trim().is_empty()
            || !self.match_body.trim().is_empty()
            || self.only_with_attachments;
        if !has_any_condition {
            return false;
        }
        if !self.match_from.trim().is_empty() {
            let needle = self.match_from.trim().to_ascii_lowercase();
            let hay_addr = msg.from_address.to_ascii_lowercase();
            let hay_disp = msg.from_display.to_ascii_lowercase();
            if !hay_addr.contains(&needle) && !hay_disp.contains(&needle) {
                return false;
            }
        }
        if !self.match_to.trim().is_empty() {
            let needle = self.match_to.trim().to_ascii_lowercase();
            let hay_to = msg.to_json.to_ascii_lowercase();
            let hay_cc = msg.cc_json.to_ascii_lowercase();
            if !hay_to.contains(&needle) && !hay_cc.contains(&needle) {
                return false;
            }
        }
        if !self.match_subject.trim().is_empty() {
            let needle = self.match_subject.trim().to_ascii_lowercase();
            if !msg.subject.to_ascii_lowercase().contains(&needle) {
                return false;
            }
        }
        if !self.match_body.trim().is_empty() {
            let needle = self.match_body.trim().to_ascii_lowercase();
            let hay_body = msg.body_text.to_ascii_lowercase();
            let hay_snip = msg.snippet.to_ascii_lowercase();
            if !hay_body.contains(&needle) && !hay_snip.contains(&needle) {
                return false;
            }
        }
        if self.only_with_attachments && !msg.has_attachments {
            return false;
        }
        true
    }
}

pub struct EncryptedStore {
    db: Mutex<SqlCipherConn>,
    /// Dedicated WAL-mode read-only SQLCipher handle so UI reads (`list_folder_messages`,
    /// `get_message_full_detail`, `list_folders`, `search_messages`) execute concurrently
    /// with zero lock contention while background sync writes incoming mail to `db`.
    read_db: Mutex<SqlCipherConn>,
    vault: EncryptedBlobVault,
    master_key: MasterKey,
    data_dir: PathBuf,
}

impl EncryptedStore {
    /// Open or initialize the encrypted database and blob quarantine vault inside `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>, master_key: MasterKey) -> Result<Self, StorageError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let db_path = data_dir.join("mailmaster.sqlcipher.db");
        let conn = SqlCipherConn::open(&db_path, &master_key)?;
        conn.exec_batch(schema::SCHEMA_V1)?;
        Self::ensure_oauth_columns(&conn);
        Self::ensure_messages_fts_map(&conn)?;
        Self::heal_outbound_folder_threat_levels(&conn);
        let read_conn = SqlCipherConn::open_read_only(&db_path, &master_key)?;
        let vault = EncryptedBlobVault::open(data_dir.join("vault"))?;
        Ok(Self {
            db: Mutex::new(conn),
            read_db: Mutex::new(read_conn),
            vault,
            master_key,
            data_dir,
        })
    }

    /// One-time idempotent migration populating `messages_fts_map(fts_rowid, message_id)` so
    /// FTS5 row deletions resolve via indexed `rowid` lookups instead of scanning `UNINDEXED`
    /// `message_id` across every email body in SQLCipher.
    fn ensure_messages_fts_map(conn: &SqlCipherConn) -> Result<(), StorageError> {
        let already = conn
            .query(
                "SELECT value FROM schema_meta WHERE key = 'messages_fts_map_v1' LIMIT 1",
                &[],
            )
            .ok()
            .and_then(|rows| rows.first().and_then(|r| r.get_text(0).ok()));
        if already.as_deref() == Some("1") {
            return Ok(());
        }
        conn.exec_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), StorageError> {
            conn.execute("DELETE FROM messages_fts_map", &[])?;
            conn.execute(
                "INSERT INTO messages_fts_map (fts_rowid, message_id) SELECT rowid, message_id FROM messages_fts",
                &[],
            )?;
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('messages_fts_map_v1', '1')",
                &[],
            )?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                conn.exec_batch("COMMIT;")?;
                Ok(())
            }
            Err(e) => {
                let _ = conn.exec_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    fn sql_placeholders(start_idx: usize, count: usize) -> String {
        let mut s = String::with_capacity(count * 4);
        for i in 0..count {
            if i > 0 {
                s.push(',');
            }
            use std::fmt::Write as _;
            let _ = write!(&mut s, "?{}", start_idx + i);
        }
        s
    }

    fn delete_fts_for_message_ids_in_tx(
        db: &SqlCipherConn,
        message_ids: &[&str],
    ) -> Result<(), StorageError> {
        const CHUNK: usize = 400;
        for chunk in message_ids.chunks(CHUNK) {
            let ph = Self::sql_placeholders(1, chunk.len());
            let params: Vec<SqlValue> = chunk.iter().map(|&id| id.into()).collect();
            let select_sql =
                format!("SELECT fts_rowid FROM messages_fts_map WHERE message_id IN ({ph})");
            let rows = db.query(&select_sql, &params)?;
            let mut rowids: Vec<i64> = Vec::with_capacity(rows.len());
            for r in rows {
                if let Ok(rid) = r.get_i64(0) {
                    rowids.push(rid);
                }
            }
            for rid_chunk in rowids.chunks(CHUNK) {
                let rph = Self::sql_placeholders(1, rid_chunk.len());
                let rparams: Vec<SqlValue> = rid_chunk.iter().map(|&rid| rid.into()).collect();
                let del_fts = format!("DELETE FROM messages_fts WHERE rowid IN ({rph})");
                db.execute(&del_fts, &rparams)?;
            }
            let del_map = format!("DELETE FROM messages_fts_map WHERE message_id IN ({ph})");
            db.execute(&del_map, &params)?;
        }
        Ok(())
    }

    /// Idempotent self-heal for vaults containing Sent/Drafts messages previously flagged
    /// as `critical` / `high` / `medium` (e.g. legacy `SELF_SENDER_SPOOF` / `OWN_DOMAIN_SPOOF`
    /// findings before outbound folders were exempted from inbound spoofing checks).
    fn heal_outbound_folder_threat_levels(conn: &SqlCipherConn) {
        const INBOUND_ONLY_CODES: &[&str] = &[
            "SELF_SENDER_SPOOF",
            "OWN_DOMAIN_SPOOF",
            "AUTH_DMARC_FAIL",
            "AUTH_SPF_FAIL",
            "AUTH_DKIM_FAIL",
            "AUTH_UNTRUSTED_BOUNDARY",
            "RSPAMD_HIGH_SCORE",
            "RSPAMD_ELEVATED_SCORE",
            "UPSTREAM_SPAM_FLAG",
            "SUBJECT_SPAM_TAG",
            "QUOTED_SPAM_SUBJECT",
            "LOCAL_CLIENT_MDN_RECEIPT",
            "FIRST_TIME_SENDER",
            "REPLY_TO_MISMATCH",
            "RETURN_PATH_DIFFERENT",
            "DISPLAY_NAME_SPOOF",
            "HOMOGRAPH_DOMAIN",
            "LOOKALIKE_DOMAIN",
            "MISSING_FROM",
        ];
        let Ok(rows) = conn.query(
            r#"SELECT m.id, m.threat_level, m.security_report_json, f.role, f.imap_name
               FROM messages m
               JOIN folders f ON f.id = m.folder_id
               WHERE (
                   lower(f.role) IN ('sent', 'drafts')
                   OR lower(f.imap_name) IN (
                       'sent', 'sent items', 'sent messages', 'sent mail',
                       '[gmail]/sent mail', 'inbox.sent', 'inbox/sent',
                       'drafts', 'draft', 'outbox'
                   )
               )
               AND (
                   m.threat_level IN ('critical', 'high', 'medium')
                   OR m.security_report_json LIKE '%SELF_SENDER_SPOOF%'
                   OR m.security_report_json LIKE '%OWN_DOMAIN_SPOOF%'
                   OR m.security_report_json LIKE '%FIRST_TIME_SENDER%'
               )"#,
            &[],
        ) else {
            return;
        };

        for r in rows {
            let (Ok(msg_id), Ok(report_json)) = (r.get_text(0), r.get_text(2)) else {
                continue;
            };
            let (new_level, new_json) =
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&report_json) {
                    let mut remaining_findings = false;
                    if let Some(arr) = val.get_mut("findings").and_then(|v| v.as_array_mut()) {
                        arr.retain(|item| {
                            let code = item.get("code").and_then(|c| c.as_str()).unwrap_or("");
                            !INBOUND_ONLY_CODES.contains(&code)
                        });
                        for item in arr.iter_mut() {
                            if let Some(obj) = item.as_object_mut() {
                                if matches!(
                                    obj.get("severity").and_then(|s| s.as_str()),
                                    Some("critical" | "high" | "medium")
                                ) {
                                    obj.insert(
                                        "severity".into(),
                                        serde_json::Value::String("low".into()),
                                    );
                                }
                            }
                        }
                        remaining_findings = !arr.is_empty();
                    }
                    let lvl = if remaining_findings { "low" } else { "safe" };
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert(
                            "overall_level".into(),
                            serde_json::Value::String(lvl.into()),
                        );
                        obj.insert(
                            "default_render_tier".into(),
                            serde_json::Value::String("safe_ast".into()),
                        );
                    }
                    (
                        lvl.to_owned(),
                        serde_json::to_string(&val).unwrap_or(report_json),
                    )
                } else {
                    ("safe".to_owned(), report_json)
                };

            let _ = conn.execute(
                "UPDATE messages SET threat_level = ?1, security_report_json = ?2 WHERE id = ?3",
                &[new_level.into(), new_json.into(), msg_id.into()],
            );
        }
    }

    /// Idempotent schema migrations for vaults created on earlier versions.
    fn ensure_oauth_columns(conn: &SqlCipherConn) {
        let alters = [
            "ALTER TABLE accounts ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password'",
            "ALTER TABLE accounts ADD COLUMN oauth_provider TEXT",
            "ALTER TABLE accounts ADD COLUMN oauth_auth_url TEXT",
            "ALTER TABLE accounts ADD COLUMN oauth_token_url TEXT",
            "ALTER TABLE accounts ADD COLUMN oauth_userinfo_url TEXT",
            "ALTER TABLE accounts ADD COLUMN oauth_client_id TEXT",
            "ALTER TABLE accounts ADD COLUMN sealed_oauth_client_secret TEXT",
            "ALTER TABLE accounts ADD COLUMN oauth_scopes TEXT",
            "ALTER TABLE accounts ADD COLUMN oauth_sasl_mechanism TEXT NOT NULL DEFAULT 'xoauth2'",
            "ALTER TABLE accounts ADD COLUMN sealed_oauth_access TEXT",
            "ALTER TABLE accounts ADD COLUMN oauth_expires_at INTEGER",
            "CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            r#"CREATE TABLE IF NOT EXISTS mail_rules (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                match_from TEXT NOT NULL DEFAULT '',
                match_to TEXT NOT NULL DEFAULT '',
                match_subject TEXT NOT NULL DEFAULT '',
                match_body TEXT NOT NULL DEFAULT '',
                only_with_attachments INTEGER NOT NULL DEFAULT 0,
                action_move_folder TEXT,
                action_mark_read INTEGER NOT NULL DEFAULT 0,
                action_star INTEGER NOT NULL DEFAULT 0,
                action_mark_spam INTEGER NOT NULL DEFAULT 0,
                action_delete INTEGER NOT NULL DEFAULT 0,
                priority INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )"#,
        ];
        for sql in alters {
            let _ = conn.exec_batch(sql);
        }
        pim::ensure_pim_schema(conn);
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT value FROM app_settings WHERE key = ?1 LIMIT 1",
            &[key.into()],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some(r.get_text(0)?));
        }
        Ok(None)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            "INSERT INTO app_settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            &[key.into(), value.into()],
        )?;
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute("DELETE FROM app_settings WHERE key = ?1", &[key.into()])?;
        Ok(())
    }

    /// Store an XChaCha20-Poly1305 sealed secret inside encrypted `app_settings`
    /// (e.g., opt-in AbuseIPDB API key). Empty string deletes the secret cleanly.
    pub fn set_sealed_setting(&self, key: &str, secret: &str) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        if secret.trim().is_empty() {
            db.execute("DELETE FROM app_settings WHERE key = ?1", &[key.into()])?;
            return Ok(());
        }
        let sealed = core_crypto::seal_secret(&self.master_key, key, secret.trim())?;
        db.execute(
            "INSERT INTO app_settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            &[key.into(), sealed.as_str().into()],
        )?;
        Ok(())
    }

    /// Unseal a secret from `app_settings` inside Rust memory (never pass back to Dart!).
    pub fn get_sealed_setting(&self, key: &str) -> Result<Option<Zeroizing<String>>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT value FROM app_settings WHERE key = ?1 LIMIT 1",
            &[key.into()],
        )?;
        let Some(r) = rows.first() else {
            return Ok(None);
        };
        let sealed = r.get_text(0)?;
        if sealed.trim().is_empty() {
            return Ok(None);
        }
        let plain = core_crypto::unseal_secret(&self.master_key, key, &sealed)?;
        Ok(Some(plain))
    }

    /// Return all IMAP UIDs in `folder_id` that already have a downloaded full body in SQLCipher.
    pub fn list_folder_uids_with_body(
        &self,
        folder_id: &str,
    ) -> Result<std::collections::HashSet<u32>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT imap_uid FROM messages WHERE folder_id = ?1 AND length(trim(body_text)) > 0",
            &[folder_id.into()],
        )?;
        let mut out = std::collections::HashSet::with_capacity(rows.len());
        for r in rows {
            out.insert(r.get_i64(0)? as u32);
        }
        Ok(out)
    }

    /// Return all IMAP UIDs already cached (header or full body) in `folder_id` for fast incremental sync.
    pub fn list_folder_all_uids(
        &self,
        folder_id: &str,
    ) -> Result<std::collections::HashSet<u32>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT imap_uid FROM messages WHERE folder_id = ?1",
            &[folder_id.into()],
        )?;
        let mut out = std::collections::HashSet::with_capacity(rows.len());
        for r in rows {
            out.insert(r.get_i64(0)? as u32);
        }
        Ok(out)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Look up an existing account ID by case-insensitive email address so re-authenticating
    /// or upgrading an existing account to OAuth2 updates it cleanly instead of failing UNIQUE(email).
    pub fn find_account_id_by_email(&self, email: &str) -> Result<Option<String>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT id FROM accounts WHERE lower(email) = lower(?1) LIMIT 1",
            &[email.trim().into()],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some(r.get_text(0)?));
        }
        Ok(None)
    }

    pub fn upsert_account(
        &self,
        acc: &AccountRecord,
        secrets: AccountSecretsInput<'_>,
    ) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let seal_opt = |suffix: &str, val: Option<&str>| -> Result<Option<String>, StorageError> {
            match val {
                Some(v) if !v.is_empty() => Ok(Some(core_crypto::seal_secret(
                    &self.master_key,
                    &format!("acc:{}:{suffix}", acc.id),
                    v,
                )?)),
                _ => Ok(None),
            }
        };

        let sealed_pw = seal_opt("pw", secrets.password)?;
        let sealed_api = seal_opt("mailcow_api", secrets.mailcow_api_key)?;
        let sealed_client_secret = seal_opt("oauth_client_secret", secrets.oauth_client_secret)?;
        let sealed_access = seal_opt("oauth_access", secrets.oauth_access_token)?;
        let sealed_refresh = seal_opt("oauth_refresh", secrets.oauth_refresh_token)?;

        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO accounts (
                id, display_name, email, account_kind, auth_method,
                imap_host, imap_port, imap_tls_mode,
                smtp_host, smtp_port, smtp_tls_mode,
                username, sealed_password,
                oauth_provider, oauth_auth_url, oauth_token_url, oauth_userinfo_url,
                oauth_client_id, sealed_oauth_client_secret, oauth_scopes, oauth_sasl_mechanism,
                sealed_oauth_access, sealed_oauth_refresh, oauth_expires_at,
                mailcow_base_url, sealed_mailcow_api_key,
                sieve_host, sieve_port, caldav_url, carddav_url,
                pinned_spki_sha256, trusted_authserv_id, created_at, updated_at
            ) VALUES (
                ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,
                ?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,
                ?25,?26,?27,?28,?29,?30,?31,?32,?33,?34
            )
            ON CONFLICT(id) DO UPDATE SET
                display_name=excluded.display_name,
                account_kind=excluded.account_kind,
                auth_method=excluded.auth_method,
                imap_host=excluded.imap_host,
                imap_port=excluded.imap_port,
                imap_tls_mode=excluded.imap_tls_mode,
                smtp_host=excluded.smtp_host,
                smtp_port=excluded.smtp_port,
                smtp_tls_mode=excluded.smtp_tls_mode,
                username=excluded.username,
                sealed_password=CASE
                    WHEN excluded.auth_method = 'oauth2' THEN excluded.sealed_password
                    ELSE COALESCE(excluded.sealed_password, accounts.sealed_password)
                END,
                oauth_provider=excluded.oauth_provider,
                oauth_auth_url=excluded.oauth_auth_url,
                oauth_token_url=excluded.oauth_token_url,
                oauth_userinfo_url=excluded.oauth_userinfo_url,
                oauth_client_id=excluded.oauth_client_id,
                sealed_oauth_client_secret=COALESCE(excluded.sealed_oauth_client_secret, accounts.sealed_oauth_client_secret),
                oauth_scopes=excluded.oauth_scopes,
                oauth_sasl_mechanism=excluded.oauth_sasl_mechanism,
                sealed_oauth_access=COALESCE(excluded.sealed_oauth_access, accounts.sealed_oauth_access),
                sealed_oauth_refresh=COALESCE(excluded.sealed_oauth_refresh, accounts.sealed_oauth_refresh),
                oauth_expires_at=COALESCE(excluded.oauth_expires_at, accounts.oauth_expires_at),
                mailcow_base_url=excluded.mailcow_base_url,
                sealed_mailcow_api_key=COALESCE(excluded.sealed_mailcow_api_key, accounts.sealed_mailcow_api_key),
                sieve_host=excluded.sieve_host,
                sieve_port=excluded.sieve_port,
                caldav_url=excluded.caldav_url,
                carddav_url=excluded.carddav_url,
                pinned_spki_sha256=excluded.pinned_spki_sha256,
                trusted_authserv_id=excluded.trusted_authserv_id,
                updated_at=excluded.updated_at"#,
            &[
                acc.id.clone().into(),
                acc.display_name.clone().into(),
                acc.email.clone().into(),
                acc.account_kind.clone().into(),
                acc.auth_method.clone().into(),
                acc.imap_host.clone().into(),
                (acc.imap_port as i64).into(),
                acc.imap_tls_mode.clone().into(),
                acc.smtp_host.clone().into(),
                (acc.smtp_port as i64).into(),
                acc.smtp_tls_mode.clone().into(),
                acc.username.clone().into(),
                sealed_pw.into(),
                acc.oauth_provider.clone().into(),
                acc.oauth_auth_url.clone().into(),
                acc.oauth_token_url.clone().into(),
                acc.oauth_userinfo_url.clone().into(),
                acc.oauth_client_id.clone().into(),
                sealed_client_secret.into(),
                acc.oauth_scopes.clone().into(),
                acc.oauth_sasl_mechanism.clone().into(),
                sealed_access.into(),
                sealed_refresh.into(),
                acc.oauth_expires_at.into(),
                acc.mailcow_base_url.clone().into(),
                sealed_api.into(),
                acc.sieve_host.clone().into(),
                acc.sieve_port.map(|p| p as i64).into(),
                acc.caldav_url.clone().into(),
                acc.carddav_url.clone().into(),
                acc.pinned_spki_sha256.clone().into(),
                acc.trusted_authserv_id.clone().into(),
                now.into(),
                now.into(),
            ],
        )?;
        Ok(())
    }

    pub fn update_oauth_tokens(
        &self,
        account_id: &str,
        access_token: &str,
        rotated_refresh_token: Option<&str>,
        expires_at_unix: i64,
    ) -> Result<(), StorageError> {
        let sealed_access = core_crypto::seal_secret(
            &self.master_key,
            &format!("acc:{account_id}:oauth_access"),
            access_token,
        )?;
        let sealed_refresh = match rotated_refresh_token {
            Some(rt) if !rt.is_empty() => Some(core_crypto::seal_secret(
                &self.master_key,
                &format!("acc:{account_id}:oauth_refresh"),
                rt,
            )?),
            _ => None,
        };
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"UPDATE accounts
               SET sealed_oauth_access = ?1,
                   sealed_oauth_refresh = COALESCE(?2, sealed_oauth_refresh),
                   oauth_expires_at = ?3,
                   updated_at = ?4
               WHERE id = ?5"#,
            &[
                sealed_access.into(),
                sealed_refresh.into(),
                expires_at_unix.into(),
                now.into(),
                account_id.into(),
            ],
        )?;
        Ok(())
    }

    /// Update editable account settings in place while preserving existing OAuth2 config/tokens
    /// and keeping existing sealed password / Mailcow API key whenever new values are blank.
    pub fn update_account_settings(
        &self,
        upd: &AccountUpdateInput<'_>,
    ) -> Result<bool, StorageError> {
        let now = chrono::Utc::now().timestamp();
        let sealed_pw = match upd.new_password {
            Some(v) if !v.is_empty() => Some(core_crypto::seal_secret(
                &self.master_key,
                &format!("acc:{}:pw", upd.account_id),
                v,
            )?),
            _ => None,
        };
        let sealed_api = match upd.new_mailcow_api_key {
            Some(v) if !v.is_empty() => Some(core_crypto::seal_secret(
                &self.master_key,
                &format!("acc:{}:mailcow_api", upd.account_id),
                v,
            )?),
            _ => None,
        };

        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let changed = db.execute(
            r#"UPDATE accounts
               SET display_name = ?1,
                   email = ?2,
                   imap_host = ?3,
                   imap_port = ?4,
                   imap_tls_mode = ?5,
                   smtp_host = ?6,
                   smtp_port = ?7,
                   smtp_tls_mode = ?8,
                   username = ?9,
                   sealed_password = COALESCE(?10, sealed_password),
                   mailcow_base_url = ?11,
                   sealed_mailcow_api_key = COALESCE(?12, sealed_mailcow_api_key),
                   sieve_host = ?13,
                   sieve_port = ?14,
                   caldav_url = ?15,
                   carddav_url = ?16,
                   pinned_spki_sha256 = ?17,
                   trusted_authserv_id = ?18,
                   updated_at = ?19
               WHERE id = ?20"#,
            &[
                upd.display_name.into(),
                upd.email.into(),
                upd.imap_host.into(),
                (upd.imap_port as i64).into(),
                upd.imap_tls_mode.into(),
                upd.smtp_host.into(),
                (upd.smtp_port as i64).into(),
                upd.smtp_tls_mode.into(),
                upd.username.into(),
                sealed_pw.into(),
                upd.mailcow_base_url.into(),
                sealed_api.into(),
                upd.sieve_host.into(),
                upd.sieve_port.map(|p| p as i64).into(),
                upd.caldav_url.into(),
                upd.carddav_url.into(),
                upd.pinned_spki_sha256.into(),
                upd.trusted_authserv_id.into(),
                now.into(),
                upd.account_id.into(),
            ],
        )?;
        Ok(changed > 0)
    }

    /// Permanently remove an account from SQLCipher (cascading folders, messages, attachments,
    /// rules, aliases, calendars, and contacts), clean FTS5 indexes, and shred all associated
    /// encrypted `.eml` / attachment blobs from disk. Does NOT delete mail on the remote server.
    pub fn delete_account(&self, account_id: &str) -> Result<bool, StorageError> {
        let mut blob_ids: Vec<String> = Vec::new();
        let deleted = {
            let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;

            if let Ok(rows) = db.query(
                "SELECT raw_eml_blob_id FROM messages WHERE account_id = ?1 AND raw_eml_blob_id IS NOT NULL",
                &[account_id.into()],
            ) {
                for r in rows {
                    if let Ok(Some(bid)) = r.get_opt_text(0) {
                        if !bid.is_empty() {
                            blob_ids.push(bid);
                        }
                    }
                }
            }
            if let Ok(rows) = db.query(
                "SELECT a.blob_id FROM attachments a JOIN messages m ON m.id = a.message_id WHERE m.account_id = ?1",
                &[account_id.into()],
            ) {
                for r in rows {
                    if let Ok(bid) = r.get_text(0) {
                        if !bid.is_empty() {
                            blob_ids.push(bid);
                        }
                    }
                }
            }

            // Virtual FTS5 tables do not support FK cascades — prune via indexed rowid map first.
            if let Ok(rows) = db.query(
                "SELECT attachments_json FROM compose_drafts WHERE account_id = ?1",
                &[account_id.into()],
            ) {
                for r in rows {
                    if let Ok(raw_json) = r.get_text(0) {
                        if let Ok(atts) =
                            serde_json::from_str::<Vec<ComposeDraftAttachmentRecord>>(&raw_json)
                        {
                            for a in atts {
                                if !a.blob_id.is_empty() {
                                    blob_ids.push(a.blob_id);
                                }
                            }
                        }
                    }
                }
            }

            let _ = db.execute(
                "DELETE FROM messages_fts WHERE rowid IN (SELECT fts_rowid FROM messages_fts_map WHERE message_id IN (SELECT id FROM messages WHERE account_id = ?1))",
                &[account_id.into()],
            );
            let _ = db.execute(
                "DELETE FROM messages_fts_map WHERE message_id IN (SELECT id FROM messages WHERE account_id = ?1)",
                &[account_id.into()],
            );
            let _ = db.execute(
                "DELETE FROM contacts_fts WHERE contact_id IN (SELECT id FROM contacts WHERE account_id = ?1)",
                &[account_id.into()],
            );

            let affected = db.execute("DELETE FROM accounts WHERE id = ?1", &[account_id.into()])?;
            affected > 0
        };

        for bid in blob_ids {
            let _ = self.vault.shred(&bid);
        }
        Ok(deleted)
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountRecord>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, display_name, email, account_kind, auth_method,
                      imap_host, imap_port, imap_tls_mode,
                      smtp_host, smtp_port, smtp_tls_mode,
                      username, oauth_provider, oauth_auth_url, oauth_token_url,
                      oauth_userinfo_url, oauth_client_id, oauth_scopes,
                      oauth_sasl_mechanism, oauth_expires_at,
                      mailcow_base_url, sieve_host, sieve_port,
                      caldav_url, carddav_url, pinned_spki_sha256,
                      trusted_authserv_id,
                      (sealed_mailcow_api_key IS NOT NULL),
                      (sealed_oauth_access IS NOT NULL OR sealed_oauth_refresh IS NOT NULL)
               FROM accounts ORDER BY created_at ASC"#,
            &[],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AccountRecord {
                id: r.get_text(0)?,
                display_name: r.get_text(1)?,
                email: r.get_text(2)?,
                account_kind: r.get_text(3)?,
                auth_method: r.get_text(4)?,
                imap_host: r.get_text(5)?,
                imap_port: r.get_i64(6)? as u16,
                imap_tls_mode: r.get_text(7)?,
                smtp_host: r.get_text(8)?,
                smtp_port: r.get_i64(9)? as u16,
                smtp_tls_mode: r.get_text(10)?,
                username: r.get_text(11)?,
                oauth_provider: r.get_opt_text(12)?,
                oauth_auth_url: r.get_opt_text(13)?,
                oauth_token_url: r.get_opt_text(14)?,
                oauth_userinfo_url: r.get_opt_text(15)?,
                oauth_client_id: r.get_opt_text(16)?,
                oauth_scopes: r.get_opt_text(17)?,
                oauth_sasl_mechanism: r.get_text(18)?,
                oauth_expires_at: r.get_opt_i64(19)?,
                mailcow_base_url: r.get_opt_text(20)?,
                sieve_host: r.get_opt_text(21)?,
                sieve_port: r.get_opt_i64(22)?.map(|v| v as u16),
                caldav_url: r.get_opt_text(23)?,
                carddav_url: r.get_opt_text(24)?,
                pinned_spki_sha256: r.get_opt_text(25)?,
                trusted_authserv_id: r.get_opt_text(26)?,
                has_mailcow_api_key: r.get_bool(27)?,
                has_oauth_tokens: r.get_bool(28)?,
            });
        }
        Ok(out)
    }

    /// Map of `account_id -> updated_at` timestamps for cross-device account vault conflict merging.
    pub fn list_account_updated_timestamps(
        &self,
    ) -> Result<std::collections::HashMap<String, i64>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query("SELECT id, updated_at FROM accounts", &[])?;
        let mut out = std::collections::HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(r.get_text(0)?, r.get_i64(1)?);
        }
        Ok(out)
    }

    pub fn get_account_password(&self, account_id: &str) -> Result<Option<Zeroizing<String>>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT sealed_password FROM accounts WHERE id = ?1",
            &[account_id.into()],
        )?;
        if let Some(row) = rows.first() {
            if let Some(sealed) = row.get_opt_text(0)? {
                return Ok(Some(core_crypto::unseal_secret(
                    &self.master_key,
                    &format!("acc:{account_id}:pw"),
                    &sealed,
                )?));
            }
        }
        Ok(None)
    }

    pub fn get_oauth_credentials(&self, account_id: &str) -> Result<StoredOAuthCredentials, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT sealed_oauth_access, sealed_oauth_refresh, sealed_oauth_client_secret, oauth_expires_at FROM accounts WHERE id = ?1",
            &[account_id.into()],
        )?;
        let Some(row) = rows.first() else {
            return Ok(StoredOAuthCredentials {
                access_token: None,
                refresh_token: None,
                client_secret: None,
                expires_at: None,
            });
        };
        let unseal = |col: usize, suffix: &str| -> Result<Option<Zeroizing<String>>, StorageError> {
            match row.get_opt_text(col)? {
                Some(s) => Ok(Some(core_crypto::unseal_secret(
                    &self.master_key,
                    &format!("acc:{account_id}:{suffix}"),
                    &s,
                )?)),
                None => Ok(None),
            }
        };
        Ok(StoredOAuthCredentials {
            access_token: unseal(0, "oauth_access")?,
            refresh_token: unseal(1, "oauth_refresh")?,
            client_secret: unseal(2, "oauth_client_secret")?,
            expires_at: row.get_opt_i64(3)?,
        })
    }

    pub fn get_mailcow_api_key(&self, account_id: &str) -> Result<Option<Zeroizing<String>>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT sealed_mailcow_api_key FROM accounts WHERE id = ?1",
            &[account_id.into()],
        )?;
        if let Some(row) = rows.first() {
            if let Some(sealed) = row.get_opt_text(0)? {
                return Ok(Some(core_crypto::unseal_secret(
                    &self.master_key,
                    &format!("acc:{account_id}:mailcow_api"),
                    &sealed,
                )?));
            }
        }
        Ok(None)
    }

    pub fn upsert_folder(
        &self,
        id: &str,
        account_id: &str,
        imap_name: &str,
        display_name: &str,
        role: &str,
        unread: i64,
        total: i64,
    ) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO folders (id, account_id, imap_name, display_name, role, unread_count, total_count)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
               ON CONFLICT(account_id, imap_name) DO UPDATE SET
                   display_name=excluded.display_name,
                   role=excluded.role,
                   unread_count=excluded.unread_count,
                   total_count=excluded.total_count"#,
            &[
                id.into(),
                account_id.into(),
                imap_name.into(),
                display_name.into(),
                role.into(),
                unread.into(),
                total.into(),
            ],
        )?;
        Ok(())
    }

    pub fn list_folders(&self, account_id: &str) -> Result<Vec<FolderRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, imap_name, display_name, role, unread_count, total_count
               FROM folders
               WHERE account_id = ?1
               ORDER BY CASE role
                   WHEN 'inbox' THEN 0
                   WHEN 'sent' THEN 1
                   WHEN 'drafts' THEN 2
                   WHEN 'archive' THEN 3
                   WHEN 'junk' THEN 4
                   WHEN 'trash' THEN 5
                   ELSE 6
               END, display_name ASC"#,
            &[account_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(FolderRow {
                id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                imap_name: r.get_text(2)?,
                display_name: r.get_text(3)?,
                role: r.get_text(4)?,
                unread_count: r.get_i64(5)?,
                total_count: r.get_i64(6)?,
            });
        }
        Ok(out)
    }

    pub fn get_folder_role(&self, folder_id: &str) -> Result<Option<String>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT role FROM folders WHERE id = ?1 LIMIT 1",
            &[folder_id.into()],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some(r.get_text(0)?));
        }
        Ok(None)
    }

    /// Prune cached folders for `account_id` that no longer exist in the authoritative
    /// `live_imap_names` list returned by an IMAP `LIST "" "*"` response.
    ///
    /// Safety guarantees:
    /// - No-op if `live_imap_names` is empty (protects cached folders against broken/empty responses).
    /// - Preserves `INBOX` if a partial server response omitted `INBOX` altogether.
    /// - Atomically deletes stale `messages_fts` entries and `folders` rows (cascading `messages`
    ///   and `attachments` via `PRAGMA foreign_keys = ON` + `PRAGMA secure_delete = ON`), then
    ///   securely shreds any orphaned encrypted raw `.eml` and attachment blobs from the vault.
    pub fn prune_missing_folders(
        &self,
        account_id: &str,
        live_imap_names: &[String],
    ) -> Result<usize, StorageError> {
        if live_imap_names.is_empty() {
            return Ok(0);
        }
        let live_set: std::collections::HashSet<&str> =
            live_imap_names.iter().map(|s| s.as_str()).collect();
        let has_inbox = live_imap_names
            .iter()
            .any(|s| s.eq_ignore_ascii_case("INBOX"));

        let (pruned_count, blobs_to_shred) = {
            let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
            let existing = db.query(
                "SELECT id, imap_name FROM folders WHERE account_id = ?1",
                &[account_id.into()],
            )?;
            let mut stale_ids = Vec::new();
            for row in existing {
                let fid = row.get_text(0)?;
                let imap_name = row.get_text(1)?;
                let is_live = live_set.contains(imap_name.as_str())
                    || (!has_inbox && imap_name.eq_ignore_ascii_case("INBOX"));
                if !is_live {
                    stale_ids.push(fid);
                }
            }
            if stale_ids.is_empty() {
                return Ok(0);
            }

            let mut blobs = Vec::new();
            db.exec_batch("BEGIN IMMEDIATE;")?;
            let tx_res = (|| -> Result<(), StorageError> {
                for fid in &stale_ids {
                    let raw_rows = db.query(
                        "SELECT raw_eml_blob_id FROM messages WHERE folder_id = ?1 AND raw_eml_blob_id IS NOT NULL",
                        &[fid.as_str().into()],
                    )?;
                    for r in raw_rows {
                        if let Some(blob_id) = r.get_opt_text(0)? {
                            if !blob_id.is_empty() {
                                blobs.push(blob_id);
                            }
                        }
                    }
                    let att_rows = db.query(
                        r#"SELECT a.blob_id
                           FROM attachments a
                           JOIN messages m ON m.id = a.message_id
                           WHERE m.folder_id = ?1"#,
                        &[fid.as_str().into()],
                    )?;
                    for r in att_rows {
                        let blob_id = r.get_text(0)?;
                        if !blob_id.is_empty() {
                            blobs.push(blob_id);
                        }
                    }
                    db.execute(
                        "DELETE FROM messages_fts WHERE rowid IN (SELECT fts_rowid FROM messages_fts_map WHERE message_id IN (SELECT id FROM messages WHERE folder_id = ?1))",
                        &[fid.as_str().into()],
                    )?;
                    db.execute(
                        "DELETE FROM messages_fts_map WHERE message_id IN (SELECT id FROM messages WHERE folder_id = ?1)",
                        &[fid.as_str().into()],
                    )?;
                    db.execute("DELETE FROM folders WHERE id = ?1", &[fid.as_str().into()])?;
                }
                Ok(())
            })();

            match tx_res {
                Ok(()) => {
                    db.exec_batch("COMMIT;")?;
                    (stale_ids.len(), blobs)
                }
                Err(e) => {
                    let _ = db.exec_batch("ROLLBACK;");
                    return Err(e);
                }
            }
        };

        for blob_id in blobs_to_shred {
            let _ = self.vault.shred(&blob_id);
        }
        Ok(pruned_count)
    }

    /// Look up `(account_id, imap_folder_name, imap_uid)` for on-demand full body download.
    pub fn get_message_imap_locator(
        &self,
        message_id: &str,
    ) -> Result<Option<(String, String, u32)>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT m.account_id, f.imap_name, m.imap_uid
               FROM messages m
               JOIN folders f ON f.id = m.folder_id
               WHERE m.id = ?1 LIMIT 1"#,
            &[message_id.into()],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some((
                r.get_text(0)?,
                r.get_text(1)?,
                r.get_i64(2)? as u32,
            )));
        }
        Ok(None)
    }

    /// Batch lookup of `(message_id, imap_folder_name, imap_uid)` on the concurrent read handle.
    pub fn get_messages_imap_locators(
        &self,
        message_ids: &[String],
    ) -> Result<Vec<(String, String, u32)>, StorageError> {
        if message_ids.is_empty() {
            return Ok(Vec::new());
        }
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut out = Vec::with_capacity(message_ids.len());
        for chunk in message_ids.chunks(400) {
            let ph = Self::sql_placeholders(1, chunk.len());
            let params: Vec<SqlValue> = chunk.iter().map(|id| id.as_str().into()).collect();
            let sql = format!(
                r#"SELECT m.id, f.imap_name, m.imap_uid
                   FROM messages m
                   JOIN folders f ON f.id = m.folder_id
                   WHERE m.id IN ({ph})"#
            );
            let rows = db.query(&sql, &params)?;
            for r in rows {
                out.push((r.get_text(0)?, r.get_text(1)?, r.get_i64(2)? as u32));
            }
        }
        Ok(out)
    }

    /// Lightweight batch metadata read for spam reporting / bulk blocking (omits heavy `body_text`
    /// and `safe_ast_json`), sorted newest-first so capped external reporting picks the newest emails.
    pub fn list_messages_spam_metadata(
        &self,
        message_ids: &[String],
    ) -> Result<Vec<MessageSpamMetadataRow>, StorageError> {
        if message_ids.is_empty() {
            return Ok(Vec::new());
        }
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut out = Vec::with_capacity(message_ids.len());
        for chunk in message_ids.chunks(400) {
            let ph = Self::sql_placeholders(1, chunk.len());
            let params: Vec<SqlValue> = chunk.iter().map(|id| id.as_str().into()).collect();
            let sql = format!(
                r#"SELECT id, from_address, subject, raw_eml_blob_id, security_report_json, date_unix
                   FROM messages
                   WHERE id IN ({ph})"#
            );
            let rows = db.query(&sql, &params)?;
            for r in rows {
                out.push(MessageSpamMetadataRow {
                    id: r.get_text(0)?,
                    from_address: r.get_text(1)?,
                    subject: r.get_text(2)?,
                    raw_eml_blob_id: r.get_opt_text(3)?,
                    security_report_json: r.get_text(4)?,
                    date_unix: r.get_i64(5)?,
                });
            }
        }
        out.sort_by(|a, b| b.date_unix.cmp(&a.date_unix));
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_message(
        &self,
        id: &str,
        account_id: &str,
        folder_id: &str,
        imap_uid: u32,
        subject: &str,
        from_display: &str,
        from_address: &str,
        reply_to: Option<&str>,
        to_json: &str,
        cc_json: &str,
        date_unix: i64,
        snippet: &str,
        body_text: &str,
        safe_ast_json: &str,
        raw_eml_blob_id: Option<&str>,
        is_read: bool,
        has_attachments: bool,
        has_blocked_remote: bool,
        tracker_count: i64,
        threat_level: &str,
        security_report_json: &str,
        rspamd_score: Option<f64>,
    ) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.exec_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), StorageError> {
            db.execute(
                r#"INSERT INTO messages (
                    id, account_id, folder_id, imap_uid, subject,
                    from_display, from_address, reply_to, to_json, cc_json,
                    date_unix, snippet, body_text, safe_ast_json, raw_eml_blob_id,
                    is_read, has_attachments, has_blocked_remote, tracker_count,
                    threat_level, security_report_json, rspamd_score
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
                ON CONFLICT(folder_id, imap_uid) DO UPDATE SET
                    subject=excluded.subject,
                    date_unix=CASE WHEN excluded.date_unix > 0 THEN excluded.date_unix ELSE messages.date_unix END,
                    snippet=CASE WHEN length(excluded.snippet) > 0 THEN excluded.snippet ELSE messages.snippet END,
                    body_text=CASE WHEN length(excluded.body_text) > 0 THEN excluded.body_text ELSE messages.body_text END,
                    safe_ast_json=CASE WHEN excluded.raw_eml_blob_id IS NOT NULL OR length(excluded.body_text) > 0 THEN excluded.safe_ast_json ELSE messages.safe_ast_json END,
                    raw_eml_blob_id=COALESCE(excluded.raw_eml_blob_id, messages.raw_eml_blob_id),
                    is_read=excluded.is_read,
                    has_attachments=CASE WHEN excluded.raw_eml_blob_id IS NOT NULL OR length(excluded.body_text) > 0 THEN excluded.has_attachments ELSE messages.has_attachments END,
                    has_blocked_remote=CASE WHEN excluded.raw_eml_blob_id IS NOT NULL OR length(excluded.body_text) > 0 THEN excluded.has_blocked_remote ELSE messages.has_blocked_remote END,
                    tracker_count=CASE WHEN excluded.raw_eml_blob_id IS NOT NULL OR length(excluded.body_text) > 0 THEN excluded.tracker_count ELSE messages.tracker_count END,
                    threat_level=CASE WHEN excluded.raw_eml_blob_id IS NOT NULL OR length(excluded.body_text) > 0 THEN excluded.threat_level ELSE messages.threat_level END,
                    security_report_json=CASE WHEN excluded.raw_eml_blob_id IS NOT NULL OR length(excluded.body_text) > 0 THEN excluded.security_report_json ELSE messages.security_report_json END,
                    rspamd_score=COALESCE(excluded.rspamd_score, messages.rspamd_score)"#,
                &[
                    id.into(),
                    account_id.into(),
                    folder_id.into(),
                    (imap_uid as i64).into(),
                    subject.into(),
                    from_display.into(),
                    from_address.into(),
                    reply_to.map(|s| s.to_owned()).into(),
                    to_json.into(),
                    cc_json.into(),
                    date_unix.into(),
                    snippet.into(),
                    body_text.into(),
                    safe_ast_json.into(),
                    raw_eml_blob_id.map(|s| s.to_owned()).into(),
                    is_read.into(),
                    has_attachments.into(),
                    has_blocked_remote.into(),
                    tracker_count.into(),
                    threat_level.into(),
                    security_report_json.into(),
                    rspamd_score.into(),
                ],
            )?;
            Self::delete_fts_for_message_ids_in_tx(&db, &[id])?;
            db.execute(
                "INSERT INTO messages_fts (message_id, subject, from_display, from_address, body_text) VALUES (?1,?2,?3,?4,?5)",
                &[
                    id.into(),
                    subject.into(),
                    from_display.into(),
                    from_address.into(),
                    body_text.into(),
                ],
            )?;
            let fts_rowid = db.last_insert_rowid();
            db.execute(
                "INSERT OR REPLACE INTO messages_fts_map (fts_rowid, message_id) VALUES (?1, ?2)",
                &[fts_rowid.into(), id.into()],
            )?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                db.exec_batch("COMMIT;")?;
                Ok(())
            }
            Err(e) => {
                let _ = db.exec_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Persist RFC 5322 `message_id_header` and resolve a unified `thread_id` across replies
    /// within the same account (inheriting an existing parent's `thread_id` when a client omits
    /// `References:` and only sets `In-Reply-To:`, and re-parenting earlier child rows if the
    /// root arrives later during streaming sync).
    pub fn set_message_thread_metadata(
        &self,
        account_id: &str,
        message_id: &str,
        message_id_header: Option<&str>,
        in_reply_to: Option<&str>,
        references: &[String],
        computed_thread_id: Option<&str>,
    ) -> Result<Option<String>, StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut resolved = computed_thread_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        // If any referenced ancestor already exists in this account with a thread_id, adopt it.
        let mut lookup_ids: Vec<&str> = Vec::with_capacity(references.len() + 1);
        for r in references {
            if !r.is_empty() {
                lookup_ids.push(r.as_str());
            }
        }
        if let Some(irt) = in_reply_to.filter(|s| !s.is_empty()) {
            if !lookup_ids.contains(&irt) {
                lookup_ids.push(irt);
            }
        }
        for anc_mid in lookup_ids {
            if let Ok(rows) = db.query(
                "SELECT thread_id FROM messages WHERE account_id = ?1 AND lower(message_id_header) = lower(?2) AND thread_id IS NOT NULL AND length(thread_id) > 0 LIMIT 1",
                &[account_id.into(), anc_mid.into()],
            ) {
                if let Some(r) = rows.first() {
                    if let Ok(existing_tid) = r.get_text(0) {
                        if !existing_tid.is_empty() {
                            resolved = Some(existing_tid);
                            break;
                        }
                    }
                }
            }
        }

        let clean_mid = message_id_header
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());

        db.execute(
            "UPDATE messages SET message_id_header = COALESCE(?1, message_id_header), thread_id = COALESCE(?2, thread_id) WHERE id = ?3",
            &[clean_mid.clone().into(), resolved.clone().into(), message_id.into()],
        )?;

        // If this message itself has a message_id_header and an even earlier root thread_id,
        // unify any previously ingested replies that pointed at `ref:<this_mid>`.
        if let (Some(mid), Some(tid)) = (&clean_mid, &resolved) {
            let child_key = format!("ref:{mid}");
            if &child_key != tid {
                let _ = db.execute(
                    "UPDATE messages SET thread_id = ?1 WHERE account_id = ?2 AND thread_id = ?3",
                    &[tid.clone().into(), account_id.into(), child_key.into()],
                );
            }
        }

        Ok(resolved)
    }

    pub fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<MessageSummaryRow>, StorageError> {
        let tokens: Vec<String> = query
            .split_whitespace()
            .filter_map(|tok| {
                let cleaned = tok.replace('"', "");
                if cleaned.is_empty() {
                    None
                } else {
                    Some(format!("\"{cleaned}\"*"))
                }
            })
            .collect();
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let fts_query = tokens.join(" ");
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT m.id, m.account_id, m.folder_id, m.imap_uid, m.subject,
                      m.from_display, m.from_address, m.date_unix, m.snippet,
                      m.is_read, m.is_starred, m.has_attachments, m.threat_level,
                      m.rspamd_score, m.e2ee_status, m.thread_id
               FROM messages_fts f
               JOIN messages m ON m.id = f.message_id
               WHERE messages_fts MATCH ?1
               ORDER BY m.date_unix DESC
               LIMIT ?2"#,
            &[fts_query.into(), (limit as i64).into()],
        )?;
        Self::rows_to_summaries(rows)
    }

    pub fn list_folder_messages(
        &self,
        folder_id: &str,
        limit: usize,
    ) -> Result<Vec<MessageSummaryRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, folder_id, imap_uid, subject,
                      from_display, from_address, date_unix, snippet,
                      is_read, is_starred, has_attachments, threat_level,
                      rspamd_score, e2ee_status, thread_id
               FROM messages
               WHERE folder_id = ?1
               ORDER BY date_unix DESC
               LIMIT ?2"#,
            &[folder_id.into(), (limit as i64).into()],
        )?;
        Self::rows_to_summaries(rows)
    }

    /// List all cached messages across `account_id` flagged `critical`, `high`, or `medium`,
    /// ordered highest severity first then newest first.
    pub fn list_account_flagged_threats(
        &self,
        account_id: &str,
        include_junk_and_trash: bool,
        limit: usize,
    ) -> Result<Vec<AccountThreatRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let sql = if include_junk_and_trash {
            r#"SELECT m.id, m.account_id, m.folder_id, f.imap_name, f.display_name, f.role,
                      m.imap_uid, m.subject, m.from_display, m.from_address, m.date_unix,
                      m.snippet, m.threat_level, m.rspamd_score, m.has_attachments,
                      CASE WHEN m.raw_eml_blob_id IS NOT NULL AND length(m.raw_eml_blob_id) > 0 THEN 1 ELSE 0 END,
                      m.security_report_json
               FROM messages m
               JOIN folders f ON f.id = m.folder_id
               WHERE m.account_id = ?1
                 AND m.threat_level IN ('critical', 'high', 'medium')
               ORDER BY CASE m.threat_level
                   WHEN 'critical' THEN 0
                   WHEN 'high' THEN 1
                   WHEN 'medium' THEN 2
                   ELSE 3
               END, m.date_unix DESC
               LIMIT ?2"#
        } else {
            r#"SELECT m.id, m.account_id, m.folder_id, f.imap_name, f.display_name, f.role,
                      m.imap_uid, m.subject, m.from_display, m.from_address, m.date_unix,
                      m.snippet, m.threat_level, m.rspamd_score, m.has_attachments,
                      CASE WHEN m.raw_eml_blob_id IS NOT NULL AND length(m.raw_eml_blob_id) > 0 THEN 1 ELSE 0 END,
                      m.security_report_json
               FROM messages m
               JOIN folders f ON f.id = m.folder_id
               WHERE m.account_id = ?1
                 AND m.threat_level IN ('critical', 'high', 'medium')
                 AND f.role NOT IN ('junk', 'trash')
               ORDER BY CASE m.threat_level
                   WHEN 'critical' THEN 0
                   WHEN 'high' THEN 1
                   WHEN 'medium' THEN 2
                   ELSE 3
               END, m.date_unix DESC
               LIMIT ?2"#
        };
        let rows = db.query(sql, &[account_id.into(), (limit as i64).into()])?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AccountThreatRow {
                message_id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                folder_id: r.get_text(2)?,
                folder_imap_name: r.get_text(3)?,
                folder_display_name: r.get_text(4)?,
                folder_role: r.get_text(5)?,
                imap_uid: r.get_i64(6)? as u32,
                subject: r.get_text(7)?,
                from_display: r.get_text(8)?,
                from_address: r.get_text(9)?,
                date_unix: r.get_i64(10)?,
                snippet: r.get_text(11)?,
                threat_level: r.get_text(12)?,
                rspamd_score: r.get_f64(13).ok(),
                has_attachments: r.get_bool(14)?,
                has_raw_blob: r.get_bool(15)?,
                security_report_json: r.get_text(16)?,
            });
        }
        Ok(out)
    }

    /// Return all locally cached messages for `account_id` that already have an encrypted raw
    /// `.eml` blob in `EncryptedBlobVault`, so full-account threat scans can re-evaluate them
    /// locally with zero IMAP network overhead.
    pub fn list_account_cached_raw_blobs(
        &self,
        account_id: &str,
        single_folder: Option<&str>,
        include_junk_and_trash: bool,
        since_unix: Option<i64>,
    ) -> Result<Vec<CachedRawBlobRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT m.id, m.folder_id, f.imap_name, f.display_name, f.role,
                      m.imap_uid, m.is_read, m.is_starred, m.date_unix, m.raw_eml_blob_id
               FROM messages m
               JOIN folders f ON f.id = m.folder_id
               WHERE m.account_id = ?1
                 AND m.raw_eml_blob_id IS NOT NULL
                 AND length(m.raw_eml_blob_id) > 0
               ORDER BY m.date_unix DESC"#,
            &[account_id.into()],
        )?;
        let mut out = Vec::new();
        for r in rows {
            let imap_name = r.get_text(2)?;
            let role = r.get_text(4)?;
            let date_unix = r.get_i64(8)?;
            if let Some(target) = single_folder {
                let matches_folder = imap_name == target
                    || (target.eq_ignore_ascii_case("INBOX") && imap_name.eq_ignore_ascii_case("INBOX"));
                if !matches_folder {
                    continue;
                }
            } else {
                if role == "drafts" {
                    continue;
                }
                if !include_junk_and_trash && (role == "junk" || role == "trash") {
                    continue;
                }
            }
            if let Some(cutoff) = since_unix {
                if date_unix > 0 && date_unix < cutoff {
                    continue;
                }
            }
            out.push(CachedRawBlobRow {
                message_id: r.get_text(0)?,
                folder_id: r.get_text(1)?,
                folder_imap_name: imap_name,
                folder_display_name: r.get_text(3)?,
                folder_role: role,
                imap_uid: r.get_i64(5)? as u32,
                is_read: r.get_bool(6)?,
                is_starred: r.get_bool(7)?,
                date_unix,
                raw_eml_blob_id: r.get_text(9)?,
            });
        }
        Ok(out)
    }

    fn rows_to_summaries(rows: Vec<sqlcipher::SqlRow>) -> Result<Vec<MessageSummaryRow>, StorageError> {
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(MessageSummaryRow {
                id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                folder_id: r.get_text(2)?,
                imap_uid: r.get_i64(3)? as u32,
                subject: r.get_text(4)?,
                from_display: r.get_text(5)?,
                from_address: r.get_text(6)?,
                date_unix: r.get_i64(7)?,
                snippet: r.get_text(8)?,
                is_read: r.get_bool(9)?,
                is_starred: r.get_bool(10)?,
                has_attachments: r.get_bool(11)?,
                threat_level: r.get_text(12)?,
                rspamd_score: match r.get_f64(13) {
                    Ok(v) => Some(v),
                    Err(_) => None,
                },
                e2ee_status: r.get_text(14)?,
                thread_id: match r.get_text(15) {
                    Ok(v) if !v.is_empty() => Some(v),
                    _ => None,
                },
            });
        }
        Ok(out)
    }

    pub fn store_quarantine_blob(
        &self,
        purpose: &str,
        bytes: &[u8],
    ) -> Result<StoredBlobMeta, StorageError> {
        Ok(self.vault.store(&self.master_key, purpose, bytes)?)
    }

    pub fn read_quarantine_blob(
        &self,
        blob_id: &str,
        purpose: &str,
    ) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        Ok(self.vault.read(&self.master_key, blob_id, purpose)?)
    }

    pub fn shred_quarantine_blob(&self, blob_id: &str) -> Result<(), StorageError> {
        Ok(self.vault.shred(blob_id)?)
    }

    fn parse_compose_draft_row(r: &sqlcipher::SqlRow) -> Result<ComposeDraftRow, StorageError> {
        let to_json = r.get_text(4)?;
        let cc_json = r.get_text(5)?;
        let bcc_json = r.get_text(6)?;
        let att_json = r.get_text(11)?;
        Ok(ComposeDraftRow {
            id: r.get_text(0)?,
            account_id: r.get_text(1)?,
            from_address: r.get_opt_text(2)?,
            from_name: r.get_opt_text(3)?,
            to_addresses: serde_json::from_str(&to_json).unwrap_or_default(),
            cc_addresses: serde_json::from_str(&cc_json).unwrap_or_default(),
            bcc_addresses: serde_json::from_str(&bcc_json).unwrap_or_default(),
            subject: r.get_text(7)?,
            body_plain: r.get_text(8)?,
            body_html: r.get_opt_text(9)?,
            reply_to_message_id: r.get_opt_text(10)?,
            attachments: serde_json::from_str(&att_json).unwrap_or_default(),
            imap_folder: r.get_opt_text(12)?,
            imap_uid: r.get_opt_i64(13)?.map(|v| v as u32),
            imap_message_id: r.get_opt_text(14)?,
            updated_at: r.get_i64(15)?,
        })
    }

    /// Upsert an encrypted compose draft in SQLCipher and securely shred any attachment blobs
    /// that were removed since the prior save.
    pub fn upsert_compose_draft(&self, draft: &ComposeDraftRow) -> Result<(), StorageError> {
        let to_json = serde_json::to_string(&draft.to_addresses)?;
        let cc_json = serde_json::to_string(&draft.cc_addresses)?;
        let bcc_json = serde_json::to_string(&draft.bcc_addresses)?;
        let att_json = serde_json::to_string(&draft.attachments)?;

        let keep_blobs: std::collections::HashSet<&str> = draft
            .attachments
            .iter()
            .map(|a| a.blob_id.as_str())
            .filter(|s| !s.is_empty())
            .collect();
        let mut stale_blobs: Vec<String> = Vec::new();

        {
            let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
            if let Ok(rows) = db.query(
                "SELECT attachments_json FROM compose_drafts WHERE id = ?1 LIMIT 1",
                &[draft.id.as_str().into()],
            ) {
                if let Some(first) = rows.first() {
                    if let Ok(prev_json) = first.get_text(0) {
                        if let Ok(prev_atts) =
                            serde_json::from_str::<Vec<ComposeDraftAttachmentRecord>>(&prev_json)
                        {
                            for prev in prev_atts {
                                if !prev.blob_id.is_empty() && !keep_blobs.contains(prev.blob_id.as_str()) {
                                    stale_blobs.push(prev.blob_id);
                                }
                            }
                        }
                    }
                }
            }

            db.execute(
                r#"INSERT INTO compose_drafts (
                    id, account_id, from_address, from_name, to_json, cc_json, bcc_json,
                    subject, body_plain, body_html, reply_to_message_id, attachments_json,
                    imap_folder, imap_uid, imap_message_id, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                ON CONFLICT(id) DO UPDATE SET
                    account_id = excluded.account_id,
                    from_address = excluded.from_address,
                    from_name = excluded.from_name,
                    to_json = excluded.to_json,
                    cc_json = excluded.cc_json,
                    bcc_json = excluded.bcc_json,
                    subject = excluded.subject,
                    body_plain = excluded.body_plain,
                    body_html = excluded.body_html,
                    reply_to_message_id = excluded.reply_to_message_id,
                    attachments_json = excluded.attachments_json,
                    imap_folder = COALESCE(excluded.imap_folder, compose_drafts.imap_folder),
                    imap_uid = COALESCE(excluded.imap_uid, compose_drafts.imap_uid),
                    imap_message_id = COALESCE(excluded.imap_message_id, compose_drafts.imap_message_id),
                    updated_at = excluded.updated_at"#,
                &[
                    draft.id.as_str().into(),
                    draft.account_id.as_str().into(),
                    draft.from_address.as_deref().map(str::to_owned).into(),
                    draft.from_name.as_deref().map(str::to_owned).into(),
                    to_json.into(),
                    cc_json.into(),
                    bcc_json.into(),
                    draft.subject.as_str().into(),
                    draft.body_plain.as_str().into(),
                    draft.body_html.as_deref().map(str::to_owned).into(),
                    draft.reply_to_message_id.as_deref().map(str::to_owned).into(),
                    att_json.into(),
                    draft.imap_folder.as_deref().map(str::to_owned).into(),
                    draft.imap_uid.map(|u| u as i64).into(),
                    draft.imap_message_id.as_deref().map(str::to_owned).into(),
                    draft.updated_at.into(),
                ],
            )?;
        }

        for bid in stale_blobs {
            let _ = self.vault.shred(&bid);
        }
        Ok(())
    }

    pub fn update_compose_draft_imap_meta(
        &self,
        draft_id: &str,
        imap_folder: &str,
        imap_message_id: &str,
    ) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            "UPDATE compose_drafts SET imap_folder = ?2, imap_message_id = ?3 WHERE id = ?1",
            &[draft_id.into(), imap_folder.into(), imap_message_id.into()],
        )?;
        Ok(())
    }

    pub fn get_compose_draft(&self, draft_id: &str) -> Result<Option<ComposeDraftRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, from_address, from_name, to_json, cc_json, bcc_json,
                      subject, body_plain, body_html, reply_to_message_id, attachments_json,
                      imap_folder, imap_uid, imap_message_id, updated_at
               FROM compose_drafts WHERE id = ?1 LIMIT 1"#,
            &[draft_id.into()],
        )?;
        match rows.first() {
            Some(r) => Ok(Some(Self::parse_compose_draft_row(r)?)),
            None => Ok(None),
        }
    }

    pub fn list_compose_drafts(&self, account_id: &str) -> Result<Vec<ComposeDraftRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, from_address, from_name, to_json, cc_json, bcc_json,
                      subject, body_plain, body_html, reply_to_message_id, attachments_json,
                      imap_folder, imap_uid, imap_message_id, updated_at
               FROM compose_drafts WHERE account_id = ?1
               ORDER BY updated_at DESC"#,
            &[account_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Self::parse_compose_draft_row(&r)?);
        }
        Ok(out)
    }

    /// Delete a compose draft from SQLCipher and securely shred all of its encrypted attachment blobs.
    /// Returns the deleted draft row (so callers can also remove its synced copy from IMAP `\Drafts`).
    pub fn delete_compose_draft(
        &self,
        draft_id: &str,
    ) -> Result<Option<ComposeDraftRow>, StorageError> {
        let existing = self.get_compose_draft(draft_id)?;
        {
            let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
            db.execute("DELETE FROM compose_drafts WHERE id = ?1", &[draft_id.into()])?;
        }
        if let Some(ref d) = existing {
            for att in &d.attachments {
                if !att.blob_id.is_empty() {
                    let _ = self.vault.shred(&att.blob_id);
                }
            }
        }
        Ok(existing)
    }

    pub fn is_known_contact(&self, email: &str) -> Result<bool, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT 1 FROM trusted_contacts WHERE lower(email) = lower(?1)
               UNION
               SELECT 1 FROM contacts WHERE lower(email) = lower(?1) AND tier = 'saved' AND suppressed = 0
               LIMIT 1"#,
            &[email.into()],
        )?;
        Ok(!rows.is_empty())
    }

    pub fn add_trusted_contact(&self, email: &str, display_name: Option<&str>, source: &str) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO trusted_contacts (email, display_name, first_seen_at, source)
               VALUES (lower(?1), ?2, ?3, ?4)
               ON CONFLICT(email) DO UPDATE SET display_name=COALESCE(excluded.display_name, trusted_contacts.display_name)"#,
            &[
                email.into(),
                display_name.map(|s| s.to_owned()).into(),
                now.into(),
                source.into(),
            ],
        )?;
        Ok(())
    }

    pub fn add_trusted_contacts_batch(
        &self,
        emails: &[String],
        source: &str,
    ) -> Result<(), StorageError> {
        if emails.is_empty() {
            return Ok(());
        }
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.exec_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), StorageError> {
            for email in emails {
                db.execute(
                    r#"INSERT OR IGNORE INTO trusted_contacts (email, display_name, trust_level, first_seen_at, source)
                       VALUES (lower(?1), NULL, 'known', ?2, ?3)"#,
                    &[email.as_str().into(), now.into(), source.into()],
                )?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                db.exec_batch("COMMIT;")?;
                Ok(())
            }
            Err(e) => {
                let _ = db.exec_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn get_message_detail(&self, message_id: &str) -> Result<Option<(String, String, String, String, String)>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT subject, from_address, body_text, safe_ast_json, security_report_json FROM messages WHERE id = ?1",
            &[SqlValue::Text(message_id.to_owned())],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some((
                r.get_text(0)?,
                r.get_text(1)?,
                r.get_text(2)?,
                r.get_text(3)?,
                r.get_text(4)?,
            )));
        }
        Ok(None)
    }

    pub fn get_message_full_detail(
        &self,
        message_id: &str,
    ) -> Result<Option<MessageFullDetailRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, folder_id, imap_uid, subject, from_display, from_address,
                      reply_to, to_json, cc_json, body_text, safe_ast_json, security_report_json,
                      raw_eml_blob_id, is_read, is_starred
               FROM messages WHERE id = ?1 LIMIT 1"#,
            &[message_id.into()],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some(MessageFullDetailRow {
                id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                folder_id: r.get_text(2)?,
                imap_uid: r.get_i64(3)? as u32,
                subject: r.get_text(4)?,
                from_display: r.get_text(5)?,
                from_address: r.get_text(6)?,
                reply_to: r.get_opt_text(7)?,
                to_json: r.get_text(8)?,
                cc_json: r.get_text(9)?,
                body_text: r.get_text(10)?,
                safe_ast_json: r.get_text(11)?,
                security_report_json: r.get_text(12)?,
                raw_eml_blob_id: r.get_opt_text(13)?,
                is_read: r.get_bool(14)?,
                is_starred: r.get_bool(15)?,
            }));
        }
        Ok(None)
    }

    /// Look up `(message_id_header, raw_eml_blob_id)` for constructing RFC 5322
    /// `In-Reply-To` and `References` headers when replying to a cached message.
    pub fn get_message_reply_metadata(
        &self,
        message_id: &str,
    ) -> Result<Option<(Option<String>, Option<String>)>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT message_id_header, raw_eml_blob_id FROM messages WHERE id = ?1 LIMIT 1",
            &[message_id.into()],
        )?;
        if let Some(r) = rows.first() {
            return Ok(Some((r.get_opt_text(0)?, r.get_opt_text(1)?)));
        }
        Ok(None)
    }

    pub fn is_sender_remote_images_allowed(&self, email: &str) -> Result<bool, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            "SELECT 1 FROM trusted_contacts WHERE lower(email) = lower(?1) AND trust_level = 'allow_remote_images' LIMIT 1",
            &[email.into()],
        )?;
        Ok(!rows.is_empty())
    }

    pub fn set_sender_remote_images_allowed(
        &self,
        email: &str,
        allow: bool,
    ) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let level = if allow { "allow_remote_images" } else { "known" };
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO trusted_contacts (email, display_name, trust_level, first_seen_at, source)
               VALUES (lower(?1), NULL, ?2, ?3, 'manual')
               ON CONFLICT(email) DO UPDATE SET trust_level = excluded.trust_level"#,
            &[email.into(), level.into(), now.into()],
        )?;
        Ok(())
    }

    /// Repair cached messages whose stored `date_unix` is missing (`<= 0`) or >24h ahead
    /// of the authoritative IMAP `INTERNALDATE` (fixes dateless automated emails that were
    /// stamped with `Utc::now()` in earlier versions, as well as future-dated spam).
    pub fn repair_folder_dates_from_internal_dates(
        &self,
        folder_id: &str,
        uid_dates: &[(u32, i64)],
    ) -> Result<u32, StorageError> {
        if uid_dates.is_empty() {
            return Ok(0);
        }
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.exec_batch("BEGIN IMMEDIATE;")?;
        let mut updated = 0u32;
        let res = (|| -> Result<(), StorageError> {
            for &(uid, internal_ts) in uid_dates {
                if internal_ts <= 0 {
                    continue;
                }
                let changed = db.execute(
                    r#"UPDATE messages
                       SET date_unix = ?1
                       WHERE folder_id = ?2
                         AND imap_uid = ?3
                         AND (date_unix <= 0 OR date_unix > ?4)"#,
                    &[
                        internal_ts.into(),
                        folder_id.into(),
                        (uid as i64).into(),
                        (internal_ts + 86_400).into(),
                    ],
                )?;
                updated += changed as u32;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                db.exec_batch("COMMIT;")?;
                Ok(updated)
            }
            Err(e) => {
                let _ = db.exec_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Apply server-reported `(imap_uid, is_read, is_starred)` updates to cached messages in
    /// `folder_id`, writing ONLY rows whose flags actually changed and returning ONLY the changed
    /// `MessageSummaryRow`s. Performs zero SQLite writes when no flags changed.
    pub fn sync_folder_flags_diff(
        &self,
        folder_id: &str,
        uid_flags: &[(u32, bool, bool)],
    ) -> Result<Vec<MessageSummaryRow>, StorageError> {
        if uid_flags.is_empty() {
            return Ok(Vec::new());
        }
        let mut changed: Vec<(u32, bool, bool)> = Vec::new();
        {
            let rdb = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
            for &(uid, is_read, is_starred) in uid_flags {
                let rows = rdb.query(
                    "SELECT is_read, is_starred FROM messages WHERE folder_id = ?1 AND imap_uid = ?2 LIMIT 1",
                    &[folder_id.into(), (uid as i64).into()],
                )?;
                if let Some(r) = rows.first() {
                    let cur_read = r.get_bool(0)?;
                    let cur_star = r.get_bool(1)?;
                    if cur_read != is_read || cur_star != is_starred {
                        changed.push((uid, is_read, is_starred));
                    }
                }
            }
        }
        if changed.is_empty() {
            return Ok(Vec::new());
        }
        {
            let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
            db.exec_batch("BEGIN IMMEDIATE;")?;
            let res: Result<(), StorageError> = (|| {
                for &(uid, is_read, is_starred) in &changed {
                    db.execute(
                        "UPDATE messages SET is_read = ?1, is_starred = ?2 WHERE folder_id = ?3 AND imap_uid = ?4",
                        &[
                            (if is_read { 1i64 } else { 0i64 }).into(),
                            (if is_starred { 1i64 } else { 0i64 }).into(),
                            folder_id.into(),
                            (uid as i64).into(),
                        ],
                    )?;
                }
                Ok(())
            })();
            match res {
                Ok(()) => db.exec_batch("COMMIT;")?,
                Err(e) => {
                    let _ = db.exec_batch("ROLLBACK;");
                    return Err(e);
                }
            }
        }
        let rdb = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let mut out = Vec::with_capacity(changed.len());
        for &(uid, _, _) in &changed {
            let rows = rdb.query(
                r#"SELECT id, account_id, folder_id, imap_uid, subject,
                          from_display, from_address, date_unix, snippet,
                          is_read, is_starred, has_attachments, threat_level,
                          rspamd_score, e2ee_status, thread_id
                   FROM messages
                   WHERE folder_id = ?1 AND imap_uid = ?2
                   LIMIT 1"#,
                &[folder_id.into(), (uid as i64).into()],
            )?;
            out.extend(Self::rows_to_summaries(rows)?);
        }
        Ok(out)
    }

    pub fn update_local_message_flags(
        &self,
        message_ids: &[String],
        is_read: Option<bool>,
        is_starred: Option<bool>,
    ) -> Result<(), StorageError> {
        if message_ids.is_empty() || (is_read.is_none() && is_starred.is_none()) {
            return Ok(());
        }
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.exec_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), StorageError> {
            for chunk in message_ids.chunks(400) {
                match (is_read, is_starred) {
                    (Some(r), Some(s)) => {
                        let ph = Self::sql_placeholders(3, chunk.len());
                        let mut params: Vec<SqlValue> = Vec::with_capacity(chunk.len() + 2);
                        params.push((if r { 1i64 } else { 0i64 }).into());
                        params.push((if s { 1i64 } else { 0i64 }).into());
                        params.extend(chunk.iter().map(|id| id.as_str().into()));
                        db.execute(
                            &format!("UPDATE messages SET is_read = ?1, is_starred = ?2 WHERE id IN ({ph})"),
                            &params,
                        )?;
                    }
                    (Some(r), None) => {
                        let ph = Self::sql_placeholders(2, chunk.len());
                        let mut params: Vec<SqlValue> = Vec::with_capacity(chunk.len() + 1);
                        params.push((if r { 1i64 } else { 0i64 }).into());
                        params.extend(chunk.iter().map(|id| id.as_str().into()));
                        db.execute(
                            &format!("UPDATE messages SET is_read = ?1 WHERE id IN ({ph})"),
                            &params,
                        )?;
                    }
                    (None, Some(s)) => {
                        let ph = Self::sql_placeholders(2, chunk.len());
                        let mut params: Vec<SqlValue> = Vec::with_capacity(chunk.len() + 1);
                        params.push((if s { 1i64 } else { 0i64 }).into());
                        params.extend(chunk.iter().map(|id| id.as_str().into()));
                        db.execute(
                            &format!("UPDATE messages SET is_starred = ?1 WHERE id IN ({ph})"),
                            &params,
                        )?;
                    }
                    (None, None) => {}
                }
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                db.exec_batch("COMMIT;")?;
                Ok(())
            }
            Err(e) => {
                let _ = db.exec_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn delete_local_messages(&self, message_ids: &[String]) -> Result<(), StorageError> {
        if message_ids.is_empty() {
            return Ok(());
        }
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.exec_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), StorageError> {
            let id_refs: Vec<&str> = message_ids.iter().map(String::as_str).collect();
            Self::delete_fts_for_message_ids_in_tx(&db, &id_refs)?;
            for chunk in message_ids.chunks(400) {
                let ph = Self::sql_placeholders(1, chunk.len());
                let params: Vec<SqlValue> = chunk.iter().map(|id| id.as_str().into()).collect();
                db.execute(&format!("DELETE FROM messages WHERE id IN ({ph})"), &params)?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                db.exec_batch("COMMIT;")?;
                Ok(())
            }
            Err(e) => {
                let _ = db.exec_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn list_mail_rules(&self, account_id: &str) -> Result<Vec<MailRuleRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, account_id, name, enabled, match_from, match_to, match_subject,
                      match_body, only_with_attachments, action_move_folder, action_mark_read,
                      action_star, action_mark_spam, action_delete, priority
               FROM mail_rules
               WHERE account_id = ?1
               ORDER BY priority ASC, created_at ASC"#,
            &[account_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(MailRuleRow {
                id: r.get_text(0)?,
                account_id: r.get_text(1)?,
                name: r.get_text(2)?,
                enabled: r.get_bool(3)?,
                match_from: r.get_text(4)?,
                match_to: r.get_text(5)?,
                match_subject: r.get_text(6)?,
                match_body: r.get_text(7)?,
                only_with_attachments: r.get_bool(8)?,
                action_move_folder: r.get_opt_text(9)?,
                action_mark_read: r.get_bool(10)?,
                action_star: r.get_bool(11)?,
                action_mark_spam: r.get_bool(12)?,
                action_delete: r.get_bool(13)?,
                priority: r.get_i64(14)?,
            });
        }
        Ok(out)
    }

    pub fn upsert_mail_rule(&self, rule: &MailRuleRow) -> Result<(), StorageError> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute(
            r#"INSERT INTO mail_rules (
                id, account_id, name, enabled, match_from, match_to, match_subject,
                match_body, only_with_attachments, action_move_folder, action_mark_read,
                action_star, action_mark_spam, action_delete, priority, created_at
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
            ON CONFLICT(id) DO UPDATE SET
                name=excluded.name,
                enabled=excluded.enabled,
                match_from=excluded.match_from,
                match_to=excluded.match_to,
                match_subject=excluded.match_subject,
                match_body=excluded.match_body,
                only_with_attachments=excluded.only_with_attachments,
                action_move_folder=excluded.action_move_folder,
                action_mark_read=excluded.action_mark_read,
                action_star=excluded.action_star,
                action_mark_spam=excluded.action_mark_spam,
                action_delete=excluded.action_delete,
                priority=excluded.priority"#,
            &[
                rule.id.as_str().into(),
                rule.account_id.as_str().into(),
                rule.name.as_str().into(),
                (if rule.enabled { 1i64 } else { 0i64 }).into(),
                rule.match_from.as_str().into(),
                rule.match_to.as_str().into(),
                rule.match_subject.as_str().into(),
                rule.match_body.as_str().into(),
                (if rule.only_with_attachments { 1i64 } else { 0i64 }).into(),
                rule.action_move_folder.clone().into(),
                (if rule.action_mark_read { 1i64 } else { 0i64 }).into(),
                (if rule.action_star { 1i64 } else { 0i64 }).into(),
                (if rule.action_mark_spam { 1i64 } else { 0i64 }).into(),
                (if rule.action_delete { 1i64 } else { 0i64 }).into(),
                rule.priority.into(),
                now.into(),
            ],
        )?;
        Ok(())
    }

    /// Atomically upsert multiple mail rules in a single SQLCipher transaction.
    pub fn upsert_mail_rules_batch(&self, rules: &[MailRuleRow]) -> Result<usize, StorageError> {
        if rules.is_empty() {
            return Ok(0);
        }
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.exec_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<usize, StorageError> {
            let mut count = 0usize;
            for rule in rules {
                db.execute(
                    r#"INSERT INTO mail_rules (
                        id, account_id, name, enabled, match_from, match_to, match_subject,
                        match_body, only_with_attachments, action_move_folder, action_mark_read,
                        action_star, action_mark_spam, action_delete, priority, created_at
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        enabled=excluded.enabled,
                        match_from=excluded.match_from,
                        match_to=excluded.match_to,
                        match_subject=excluded.match_subject,
                        match_body=excluded.match_body,
                        only_with_attachments=excluded.only_with_attachments,
                        action_move_folder=excluded.action_move_folder,
                        action_mark_read=excluded.action_mark_read,
                        action_star=excluded.action_star,
                        action_mark_spam=excluded.action_mark_spam,
                        action_delete=excluded.action_delete,
                        priority=excluded.priority"#,
                    &[
                        rule.id.as_str().into(),
                        rule.account_id.as_str().into(),
                        rule.name.as_str().into(),
                        (if rule.enabled { 1i64 } else { 0i64 }).into(),
                        rule.match_from.as_str().into(),
                        rule.match_to.as_str().into(),
                        rule.match_subject.as_str().into(),
                        rule.match_body.as_str().into(),
                        (if rule.only_with_attachments { 1i64 } else { 0i64 }).into(),
                        rule.action_move_folder.clone().into(),
                        (if rule.action_mark_read { 1i64 } else { 0i64 }).into(),
                        (if rule.action_star { 1i64 } else { 0i64 }).into(),
                        (if rule.action_mark_spam { 1i64 } else { 0i64 }).into(),
                        (if rule.action_delete { 1i64 } else { 0i64 }).into(),
                        rule.priority.into(),
                        now.into(),
                    ],
                )?;
                count += 1;
            }
            Ok(count)
        })();
        match res {
            Ok(n) => {
                db.exec_batch("COMMIT;")?;
                Ok(n)
            }
            Err(e) => {
                let _ = db.exec_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn delete_mail_rule(&self, rule_id: &str) -> Result<(), StorageError> {
        let db = self.db.lock().map_err(|_| StorageError::LockPoisoned)?;
        db.execute("DELETE FROM mail_rules WHERE id = ?1", &[rule_id.into()])?;
        Ok(())
    }

    pub fn list_rule_candidates_in_folder(
        &self,
        folder_id: &str,
    ) -> Result<Vec<RuleCandidateRow>, StorageError> {
        let db = self.read_db.lock().map_err(|_| StorageError::LockPoisoned)?;
        let rows = db.query(
            r#"SELECT id, imap_uid, from_display, from_address, to_json, cc_json,
                      subject, body_text, snippet, has_attachments
               FROM messages
               WHERE folder_id = ?1
               ORDER BY date_unix DESC"#,
            &[folder_id.into()],
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(RuleCandidateRow {
                id: r.get_text(0)?,
                imap_uid: r.get_i64(1)? as u32,
                from_display: r.get_text(2)?,
                from_address: r.get_text(3)?,
                to_json: r.get_text(4)?,
                cc_json: r.get_text(5)?,
                subject: r.get_text(6)?,
                body_text: r.get_text(7)?,
                snippet: r.get_text(8)?,
                has_attachments: r.get_bool(9)?,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlcipher_zero_plaintext_and_fts5_search() {
        let dir = std::env::temp_dir().join(format!("mailmaster_test_{}", uuid::Uuid::new_v4()));
        let mk = MasterKey::generate();
        let secret_phrase = "SUPER_SECRET_CANARY_991122";

        {
            let store = EncryptedStore::open(&dir, mk.clone()).expect("open encrypted store");
            let acc = AccountRecord {
                id: "acc-1".into(),
                display_name: "Test User".into(),
                email: "user@example.com".into(),
                account_kind: "oauth_google".into(),
                auth_method: "oauth2".into(),
                imap_host: "imap.gmail.com".into(),
                imap_port: 993,
                imap_tls_mode: "implicit_tls".into(),
                smtp_host: "smtp.gmail.com".into(),
                smtp_port: 465,
                smtp_tls_mode: "implicit_tls".into(),
                username: "user@example.com".into(),
                oauth_provider: Some("google".into()),
                oauth_auth_url: Some("https://accounts.google.com/o/oauth2/v2/auth".into()),
                oauth_token_url: Some("https://oauth2.googleapis.com/token".into()),
                oauth_userinfo_url: Some("https://openidconnect.googleapis.com/v1/userinfo".into()),
                oauth_client_id: Some("client-123".into()),
                oauth_scopes: Some("https://mail.google.com/".into()),
                oauth_sasl_mechanism: "xoauth2".into(),
                oauth_expires_at: Some(1_900_000_000),
                mailcow_base_url: None,
                sieve_host: None,
                sieve_port: None,
                caldav_url: None,
                carddav_url: None,
                pinned_spki_sha256: None,
                trusted_authserv_id: Some("imap.gmail.com".into()),
                has_mailcow_api_key: false,
                has_oauth_tokens: true,
            };
            store
                .upsert_account(
                    &acc,
                    AccountSecretsInput {
                        oauth_access_token: Some("ya29.access_secret_token"),
                        oauth_refresh_token: Some("1//refresh_secret_token"),
                        ..Default::default()
                    },
                )
                .expect("upsert acc");

            let creds = store.get_oauth_credentials("acc-1").expect("oauth creds");
            assert_eq!(creds.access_token.unwrap().as_str(), "ya29.access_secret_token");
            assert_eq!(creds.refresh_token.unwrap().as_str(), "1//refresh_secret_token");

            store.upsert_folder("f-inbox", "acc-1", "INBOX", "Inbox", "inbox", 1, 1).expect("folder");
            store
                .upsert_message(
                    "m-1",
                    "acc-1",
                    "f-inbox",
                    101,
                    "Confidential Encrypted Subject",
                    "Security Bot",
                    "sec@example.com",
                    None,
                    "[\"user@example.com\"]",
                    "[]",
                    1_796_150_000,
                    secret_phrase,
                    secret_phrase,
                    "[]",
                    None,
                    false,
                    false,
                    false,
                    0,
                    "safe",
                    "{}",
                    Some(-1.2),
                )
                .expect("upsert msg");

            let hits = store.search_messages("CANARY", 10).expect("fts5 search");
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, "m-1");
        }

        // Verify raw SQLite bytes on disk contain ZERO plaintext or OAuth tokens!
        let raw_db = std::fs::read(dir.join("mailmaster.sqlcipher.db")).expect("read raw db");
        assert!(!raw_db.windows(secret_phrase.len()).any(|w| w == secret_phrase.as_bytes()));
        assert!(!raw_db.windows(b"ya29.access".len()).any(|w| w == b"ya29.access"));
        assert!(!raw_db.starts_with(b"SQLite format 3\0"));

        let wrong_key = MasterKey::generate();
        assert!(EncryptedStore::open(&dir, wrong_key).is_err());

        let reopened = EncryptedStore::open(&dir, mk.clone()).expect("reopen");
        let list = reopened.list_accounts().expect("list");
        assert_eq!(list.len(), 1);
        assert!(list[0].has_oauth_tokens);

        // Regression test for SQLCipher error 19: re-authenticating same email (different case)
        // must reuse existing account ID and update cleanly without UNIQUE constraint failure.
        let found_id = reopened
            .find_account_id_by_email("USER@Example.com")
            .expect("find")
            .expect("existing id");
        assert_eq!(found_id, "acc-1");

        let mut updated = list[0].clone();
        updated.id = found_id;
        updated.display_name = "Updated User".into();
        updated.auth_method = "oauth2".into();
        reopened
            .upsert_account(
                &updated,
                AccountSecretsInput {
                    oauth_access_token: Some("ya29.rotated_token"),
                    oauth_refresh_token: Some("1//rotated_refresh"),
                    ..Default::default()
                },
            )
            .expect("re-auth upsert must succeed without SQLITE_CONSTRAINT");
        assert_eq!(reopened.list_accounts().expect("list2").len(), 1);
        assert_eq!(
            reopened.get_oauth_credentials("acc-1").expect("creds2").access_token.unwrap().as_str(),
            "ya29.rotated_token"
        );

        // Mail rules CRUD & matching + remote image trust
        assert!(!reopened.is_sender_remote_images_allowed("alice@example.com").expect("check img"));
        reopened
            .set_sender_remote_images_allowed("alice@example.com", true)
            .expect("allow img");
        assert!(reopened.is_sender_remote_images_allowed("ALICE@example.com").expect("check img2"));

        let rule = MailRuleRow {
            id: "rule-1".into(),
            account_id: "acc-1".into(),
            name: "Move Security Alerts".into(),
            enabled: true,
            match_from: "sec@example.com".into(),
            match_to: "".into(),
            match_subject: "confidential".into(),
            match_body: "".into(),
            only_with_attachments: false,
            action_move_folder: Some("Archive".into()),
            action_mark_read: true,
            action_star: false,
            action_mark_spam: false,
            action_delete: false,
            priority: 0,
        };
        reopened.upsert_mail_rule(&rule).expect("upsert rule");
        let rules = reopened.list_mail_rules("acc-1").expect("list rules");
        assert_eq!(rules.len(), 1);
        let candidates = reopened
            .list_rule_candidates_in_folder("f-inbox")
            .expect("candidates");
        assert_eq!(candidates.len(), 1);
        assert!(rules[0].matches(&candidates[0]));

        // Verify INTERNALDATE repair fixes old emails mistakenly stamped far ahead of INTERNALDATE
        let repaired = reopened
            .repair_folder_dates_from_internal_dates("f-inbox", &[(101, 1_788_346_812)])
            .expect("repair dates");
        assert_eq!(repaired, 1);
        let after = reopened.list_folder_messages("f-inbox", 10).expect("list after");
        assert_eq!(after[0].date_unix, 1_788_346_812);

        // Verify Calendar + Contacts + Outlook-style Remembered Contacts (auto-memory list)
        reopened
            .upsert_folder("f-sent", "acc-1", "Sent", "Sent", "sent", 0, 1)
            .expect("sent folder");
        reopened
            .upsert_message(
                "m-sent-1",
                "acc-1",
                "f-sent",
                201,
                "Project Follow-up",
                "Updated User",
                "user@example.com",
                None,
                r#"[{"display_name":"Casey Ops","address":"casey@partner.example"}]"#,
                r#"[{"display_name":"Dana Legal","address":"dana@partner.example"}]"#,
                1_796_200_000,
                "Thanks",
                "Thanks",
                "[]",
                None,
                true,
                false,
                false,
                0,
                "safe",
                "{}",
                None,
            )
            .expect("sent msg");

        let backfilled = reopened
            .backfill_remembered_contacts_from_sent("acc-1", "user@example.com", "collected")
            .expect("backfill");
        assert_eq!(backfilled.len(), 2);

        let suggestions = reopened
            .autocomplete_contacts("acc-1", "casey", 10)
            .expect("autocomplete");
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].email, "casey@partner.example");
        assert_eq!(suggestions[0].tier, "remembered");

        // Forgetting a remembered contact suppresses it even across future Sent-folder backfills
        let suppressed_id = suggestions[0].contact_id.clone();
        reopened
            .suppress_remembered_contact(&suppressed_id)
            .expect("suppress");
        let backfilled2 = reopened
            .backfill_remembered_contacts_from_sent("acc-1", "user@example.com", "collected")
            .expect("backfill2");
        assert!(backfilled2.iter().all(|c| c.email != "casey@partner.example"));
        assert!(reopened.autocomplete_contacts("acc-1", "casey", 10).expect("ac2").is_empty());

        // Explicitly emailing them again cleanly unsuppresses and boosts interaction count
        let relearned = reopened
            .record_contact_interaction("acc-1", "collected", "casey@partner.example", Some("Casey Ops"), 1_796_300_000, true)
            .expect("relearn")
            .expect("row");
        assert_eq!(relearned.interaction_count, 2);

        // Promote remembered contact to Saved Contact -> recognized by is_known_contact
        let (promoted, _) = reopened
            .promote_remembered_contact(&relearned.id, "personal")
            .expect("promote")
            .expect("promoted");
        assert_eq!(promoted.tier, "saved");
        assert!(reopened.is_known_contact("casey@partner.example").expect("known"));

        // Calendar & Event CRUD
        reopened
            .upsert_calendar(&CalendarRow {
                id: "acc-1::personal".into(),
                account_id: "acc-1".into(),
                href: "/SOGo/dav/user@example.com/Calendar/personal/".into(),
                display_name: "Personal".into(),
                color_hex: "#4F8CFF".into(),
                is_read_only: false,
                is_default: true,
                ctag: Some("ctag-1".into()),
            })
            .expect("upsert cal");
        reopened
            .upsert_calendar_event(&CalendarEventRow {
                id: "acc-1::evt-1".into(),
                account_id: "acc-1".into(),
                calendar_href: "/SOGo/dav/user@example.com/Calendar/personal/".into(),
                calendar_name: "Personal".into(),
                event_uid: "evt-1".into(),
                resource_href: Some("/SOGo/dav/user@example.com/Calendar/personal/evt-1.ics".into()),
                etag: Some("etag-1".into()),
                summary: "Architecture Review".into(),
                description: "Agenda".into(),
                location: "Room 4".into(),
                start_unix: 1_796_300_000,
                end_unix: 1_796_303_600,
                all_day: false,
                organizer: Some("user@example.com".into()),
                attendees_json: "[]".into(),
                rrule: None,
                status: "CONFIRMED".into(),
                raw_ics: "BEGIN:VCALENDAR\r\nEND:VCALENDAR".into(),
            })
            .expect("upsert evt");
        assert_eq!(reopened.list_calendars("acc-1").expect("cals").len(), 1);
        assert_eq!(reopened.list_calendar_events("acc-1").expect("evts").len(), 1);

        // Verify prune_missing_folders removes server-deleted folders, cascades messages/FTS5,
        // shreds orphaned encrypted blobs, guards against empty/partial responses, and isolates accounts.
        let stale_blob = reopened
            .store_quarantine_blob("raw_eml", b"From: spam@example.invalid\r\n\r\nstale spam")
            .expect("stale blob");
        reopened
            .upsert_folder("acc-1:spam", "acc-1", "spam", "spam", "junk", 1, 1)
            .expect("stale spam folder");
        reopened
            .upsert_folder("acc-1:INBOX.Trash", "acc-1", "INBOX.Trash", "Trash", "trash", 0, 0)
            .expect("stale inbox.trash folder");
        reopened
            .upsert_message(
                "m-stale-1",
                "acc-1",
                "acc-1:spam",
                301,
                "PRUNE_ME_CANARY_8841",
                "Spammer",
                "spam@example.invalid",
                None,
                "[]",
                "[]",
                1_796_250_000,
                "stale",
                "PRUNE_ME_CANARY_8841 body",
                "[]",
                Some(&stale_blob.blob_id),
                false,
                false,
                false,
                0,
                "high",
                "{}",
                Some(9.5),
            )
            .expect("stale msg");
        assert_eq!(
            reopened.search_messages("PRUNE_ME_CANARY_8841", 10).expect("fts before").len(),
            1
        );

        // Separate account's folder must never be touched when pruning acc-1
        let mut acc2 = updated.clone();
        acc2.id = "acc-2".into();
        acc2.email = "second@example.com".into();
        acc2.username = "second@example.com".into();
        reopened
            .upsert_account(&acc2, AccountSecretsInput::default())
            .expect("acc2");
        reopened
            .upsert_folder("acc-2:spam", "acc-2", "spam", "spam", "junk", 0, 0)
            .expect("acc2 spam");

        // Empty server response is a safe no-op
        assert_eq!(reopened.prune_missing_folders("acc-1", &[]).expect("empty prune"), 0);
        assert_eq!(reopened.list_folders("acc-1").expect("folders before").len(), 4);

        // Partial response missing INBOX still preserves INBOX while pruning stale duplicates
        let pruned = reopened
            .prune_missing_folders("acc-1", &["Sent".to_owned()])
            .expect("prune");
        assert_eq!(pruned, 2);
        let remaining_names: Vec<String> = reopened
            .list_folders("acc-1")
            .expect("folders after")
            .into_iter()
            .map(|f| f.imap_name)
            .collect();
        assert_eq!(remaining_names, vec!["INBOX".to_owned(), "Sent".to_owned()]);
        assert!(reopened.list_folder_messages("acc-1:spam", 10).expect("stale msgs").is_empty());
        assert!(
            reopened
                .search_messages("PRUNE_ME_CANARY_8841", 10)
                .expect("fts after")
                .is_empty()
        );
        assert!(reopened.read_quarantine_blob(&stale_blob.blob_id, "raw_eml").is_err());
        // Live INBOX message & FTS5 entry + acc-2's folder remain intact
        assert_eq!(reopened.search_messages("CANARY", 10).expect("live fts").len(), 1);
        assert_eq!(reopened.list_folders("acc-2").expect("acc2 folders").len(), 1);

        // Verify list_account_flagged_threats sorts critical > high > medium and respects Junk toggle
        reopened
            .upsert_folder("acc-1:Junk", "acc-1", "Junk", "Junk", "junk", 1, 1)
            .expect("junk folder");
        reopened
            .upsert_message(
                "m-threat-med",
                "acc-1",
                "f-inbox",
                401,
                "Suspicious Link",
                "Alert",
                "alert@example.invalid",
                None,
                "[]",
                "[]",
                1_796_260_000,
                "med",
                "med",
                "[]",
                None,
                false,
                false,
                false,
                0,
                "medium",
                r#"{"findings":[{"title":"Deceptive link"}]}"#,
                Some(4.0),
            )
            .expect("med threat");
        reopened
            .upsert_message(
                "m-threat-crit",
                "acc-1",
                "f-inbox",
                402,
                "Wire Fraud Attempt",
                "CEO",
                "ceo@spoof.invalid",
                None,
                "[]",
                "[]",
                1_796_255_000,
                "crit",
                "crit",
                "[]",
                None,
                false,
                true,
                false,
                0,
                "critical",
                r#"{"findings":[{"title":"Homograph domain"}]}"#,
                Some(12.0),
            )
            .expect("crit threat");
        reopened
            .upsert_message(
                "m-threat-junk",
                "acc-1",
                "acc-1:Junk",
                403,
                "Already In Junk",
                "Spam",
                "spam@junk.invalid",
                None,
                "[]",
                "[]",
                1_796_265_000,
                "junk",
                "junk",
                "[]",
                None,
                false,
                false,
                false,
                0,
                "high",
                "{}",
                Some(9.0),
            )
            .expect("junk threat");

        let no_junk = reopened
            .list_account_flagged_threats("acc-1", false, 50)
            .expect("threats no junk");
        assert_eq!(no_junk.len(), 2);
        assert_eq!(no_junk[0].message_id, "m-threat-crit");
        assert_eq!(no_junk[1].message_id, "m-threat-med");

        let with_junk = reopened
            .list_account_flagged_threats("acc-1", true, 50)
            .expect("threats with junk");
        assert_eq!(with_junk.len(), 3);
        assert_eq!(with_junk[0].message_id, "m-threat-crit");
        assert_eq!(with_junk[1].message_id, "m-threat-junk");
        assert_eq!(with_junk[2].message_id, "m-threat-med");

        // Verify self-healing of legacy Critical Sent-folder messages on vault reopen
        reopened
            .upsert_folder("f-sent", "acc-1", "Sent", "Sent", "sent", 0, 3)
            .expect("sent folder");
        reopened
            .upsert_message(
                "m-sent-legacy-crit",
                "acc-1",
                "f-sent",
                501,
                "Outbound Hello",
                "Me",
                "me@example.com",
                None,
                "[]",
                "[]",
                1_796_270_000,
                "hi",
                "hi",
                "[]",
                None,
                true,
                false,
                false,
                0,
                "critical",
                r#"{"overall_level":"critical","default_render_tier":"plain_text","findings":[{"code":"SELF_SENDER_SPOOF","severity":"critical","title":"Spoofed self-sender"},{"code":"FIRST_TIME_SENDER","severity":"low","title":"First time"}]}"#,
                None,
            )
            .expect("legacy sent crit");
        reopened
            .upsert_message(
                "m-sent-quoted-link",
                "acc-1",
                "f-sent",
                502,
                "Fwd: link",
                "Me",
                "me@example.com",
                None,
                "[]",
                "[]",
                1_796_270_100,
                "link",
                "link",
                "[]",
                None,
                true,
                false,
                false,
                0,
                "critical",
                r#"{"overall_level":"critical","default_render_tier":"plain_text","findings":[{"code":"SELF_SENDER_SPOOF","severity":"critical","title":"Spoof"},{"code":"SUSPICIOUS_LINK","severity":"critical","title":"Deceptive link"}]}"#,
                None,
            )
            .expect("legacy sent link");
        drop(reopened);

        let healed = EncryptedStore::open(&dir, mk.clone()).expect("reopen heal");
        assert_eq!(
            healed.get_folder_role("f-sent").expect("role").as_deref(),
            Some("sent")
        );
        let sent_msgs = healed.list_folder_messages("f-sent", 10).expect("sent list");
        let sent_clean = sent_msgs.iter().find(|m| m.id == "m-sent-legacy-crit").expect("clean");
        assert_eq!(sent_clean.threat_level, "safe");
        let sent_link = sent_msgs.iter().find(|m| m.id == "m-sent-quoted-link").expect("link");
        assert_eq!(sent_link.threat_level, "low");

        let clean_detail = healed
            .get_message_full_detail("m-sent-legacy-crit")
            .expect("detail")
            .expect("present");
        assert!(!clean_detail.security_report_json.contains("SELF_SENDER_SPOOF"));
        assert!(clean_detail.security_report_json.contains("\"overall_level\":\"safe\""));
        assert!(clean_detail.security_report_json.contains("\"default_render_tier\":\"safe_ast\""));

        // Inbox critical threat must remain untouched!
        let inbox_threats = healed
            .list_account_flagged_threats("acc-1", false, 50)
            .expect("inbox threats");
        assert_eq!(inbox_threats.len(), 2);
        assert!(inbox_threats.iter().any(|t| t.message_id == "m-threat-crit"));
        assert!(!inbox_threats.iter().any(|t| t.folder_role == "sent"));

        // Verify RFC 5322 thread metadata persistence & parent/child unification across out-of-order sync
        let t_reply = healed
            .set_message_thread_metadata(
                "acc-1",
                "m-threat-med",
                Some("reply-2@example.com"),
                Some("reply-1@example.com"),
                &[],
                Some("ref:reply-1@example.com"),
            )
            .expect("reply thread");
        assert_eq!(t_reply.as_deref(), Some("ref:reply-1@example.com"));

        // Now reply-1 arrives pointing back to root-0 -> reply-2 should automatically unify to ref:root-0!
        let t_mid = healed
            .set_message_thread_metadata(
                "acc-1",
                "m-threat-crit",
                Some("reply-1@example.com"),
                Some("root-0@example.com"),
                &["root-0@example.com".into()],
                Some("ref:root-0@example.com"),
            )
            .expect("mid thread");
        assert_eq!(t_mid.as_deref(), Some("ref:root-0@example.com"));
        let listed = healed.list_folder_messages("f-inbox", 20).expect("list with threads");
        let med_row = listed.iter().find(|m| m.id == "m-threat-med").expect("med row");
        let crit_row = listed.iter().find(|m| m.id == "m-threat-crit").expect("crit row");
        assert_eq!(med_row.thread_id.as_deref(), Some("ref:root-0@example.com"));
        assert_eq!(crit_row.thread_id.as_deref(), Some("ref:root-0@example.com"));

        // Verify updating account settings preserves sealed secrets/OAuth tokens while applying edits
        let updated = healed
            .update_account_settings(&AccountUpdateInput {
                account_id: "acc-1",
                display_name: "Updated Name".into(),
                email: "renamed@example.com".into(),
                imap_host: "imap.example.com",
                imap_port: 993,
                imap_tls_mode: "implicit_tls",
                smtp_host: "smtp.example.com",
                smtp_port: 465,
                smtp_tls_mode: "implicit_tls",
                username: "renamed@example.com",
                mailcow_base_url: None,
                sieve_host: None,
                sieve_port: None,
                caldav_url: None,
                carddav_url: None,
                pinned_spki_sha256: None,
                trusted_authserv_id: Some("imap.example.com"),
                new_password: None,
                new_mailcow_api_key: None,
            })
            .expect("update account settings");
        assert!(updated);
        let acc_after = healed
            .list_accounts()
            .expect("list after update")
            .into_iter()
            .find(|a| a.id == "acc-1")
            .expect("acc-1 present");
        assert_eq!(acc_after.display_name, "Updated Name");
        assert_eq!(acc_after.email, "renamed@example.com");
        assert_eq!(acc_after.imap_host, "imap.example.com");
        assert!(acc_after.has_oauth_tokens);

        // Verify concurrent WAL reads via read_db never block while writer mutex is held,
        // and sync_folder_flags_diff updates ONLY changed rows.
        {
            let _write_lock = healed.db.lock().expect("hold writer mutex");
            let concurrent = healed
                .list_folder_messages("f-inbox", 10)
                .expect("read_db must succeed concurrently while writer lock is held");
            assert!(!concurrent.is_empty());
        }
        let no_diff = healed
            .sync_folder_flags_diff("f-inbox", &[(999, false, false)])
            .expect("flag diff before upsert");
        assert!(no_diff.is_empty());

        // Verify deleting an account cascades folders/messages/FTS and shreds encrypted blobs
        let raw_blob_meta = healed
            .store_quarantine_blob("raw_eml", b"From: a@example.com\r\nSubject: Bye\r\n\r\nBody")
            .expect("store raw blob");
        let _ = healed.upsert_message(
            "m-shred-test",
            "acc-1",
            "f-inbox",
            999,
            "Shred me",
            "Alice",
            "alice@example.com",
            None,
            "[]",
            "[]",
            1700000999,
            "Body",
            "Body",
            "{}",
            Some(&raw_blob_meta.blob_id),
            false,
            false,
            false,
            0,
            "low",
            "{}",
            None,
        );
        assert!(healed
            .read_quarantine_blob(&raw_blob_meta.blob_id, "raw_eml")
            .is_ok());

        assert!(healed.delete_account("acc-1").expect("delete account"));
        assert!(!healed.delete_account("acc-1").expect("second delete is false"));
        assert!(healed
            .list_accounts()
            .expect("accounts after delete")
            .into_iter()
            .all(|a| a.id != "acc-1"));
        assert!(healed.list_folders("acc-1").expect("folders cascaded").is_empty());
        assert!(healed.list_folder_messages("f-inbox", 10).expect("msgs cascaded").is_empty());
        assert!(healed
            .read_quarantine_blob(&raw_blob_meta.blob_id, "raw_eml")
            .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bulk_delete_local_messages_uses_indexed_fts_map_and_batches_605_rows() {
        let dir = std::env::temp_dir().join(format!("mailmaster_bulk_test_{}", uuid::Uuid::new_v4()));
        let mk = MasterKey::generate();
        let store = EncryptedStore::open(&dir, mk.clone()).expect("open store");
        let acc = AccountRecord {
            id: "acc-bulk".into(),
            display_name: "Bulk Tester".into(),
            email: "bulk@example.com".into(),
            account_kind: "mailcow".into(),
            auth_method: "oauth2".into(),
            imap_host: "mail.example.com".into(),
            imap_port: 993,
            imap_tls_mode: "implicit_tls".into(),
            smtp_host: "mail.example.com".into(),
            smtp_port: 465,
            smtp_tls_mode: "implicit_tls".into(),
            username: "bulk@example.com".into(),
            oauth_provider: None,
            oauth_auth_url: None,
            oauth_token_url: None,
            oauth_userinfo_url: None,
            oauth_client_id: None,
            oauth_scopes: None,
            oauth_sasl_mechanism: "oauthbearer".into(),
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
        };
        store
            .upsert_account(&acc, AccountSecretsInput::default())
            .expect("upsert acc");
        store
            .upsert_folder("f-inbox", "acc-bulk", "INBOX", "Inbox", "inbox", 0, 0)
            .expect("upsert folder");

        let mut spam_ids = Vec::with_capacity(605);
        for i in 0..650u32 {
            let mid = format!("f-inbox:{}", i + 1);
            let is_spam = i < 605;
            if is_spam {
                spam_ids.push(mid.clone());
            }
            let body = if is_spam {
                format!("BULK_SPAM_CANARY_{i} unwanted promo")
            } else {
                format!("KEEP_LEGIT_CANARY_{i} important update")
            };
            store
                .upsert_message(
                    &mid,
                    "acc-bulk",
                    "f-inbox",
                    i + 1,
                    &format!("Subject {i}"),
                    "Sender",
                    &format!("sender{i}@spam.test"),
                    None,
                    "[]",
                    "[]",
                    1_700_000_000 + (i as i64),
                    &body,
                    &body,
                    "{}",
                    None,
                    false,
                    false,
                    false,
                    0,
                    "low",
                    "{}",
                    None,
                )
                .expect("upsert msg");
        }

        // Verify batched locators & metadata lookup across >400 rows (chunks of 400)
        let locators = store
            .get_messages_imap_locators(&spam_ids)
            .expect("batch locators");
        assert_eq!(locators.len(), 605);
        let meta = store
            .list_messages_spam_metadata(&spam_ids)
            .expect("batch spam metadata");
        assert_eq!(meta.len(), 605);
        assert!(meta[0].date_unix >= meta[604].date_unix);

        // Verify batched flag updates across >400 rows
        store
            .update_local_message_flags(&spam_ids, Some(true), Some(true))
            .expect("batch flag update");

        // Verify batched rule inserts
        let rules: Vec<MailRuleRow> = (0..12)
            .map(|i| MailRuleRow {
                id: format!("rule-{i}"),
                account_id: "acc-bulk".into(),
                name: format!("Block sender{i}@spam.test"),
                enabled: true,
                match_from: format!("sender{i}@spam.test"),
                match_to: String::new(),
                match_subject: String::new(),
                match_body: String::new(),
                only_with_attachments: false,
                action_move_folder: None,
                action_mark_read: true,
                action_star: false,
                action_mark_spam: true,
                action_delete: false,
                priority: 0,
            })
            .collect();
        assert_eq!(
            store.upsert_mail_rules_batch(&rules).expect("batch rules"),
            12
        );
        assert_eq!(store.list_mail_rules("acc-bulk").expect("list rules").len(), 12);

        // Delete 605 messages in one indexed transaction — must clean both `messages` & `messages_fts`
        let started = std::time::Instant::now();
        store
            .delete_local_messages(&spam_ids)
            .expect("bulk delete 605");
        let elapsed = started.elapsed();
        assert!(
            elapsed.as_secs() < 5,
            "Bulk delete of 605 messages took unexpectedly long: {elapsed:?}"
        );

        let remaining = store
            .list_folder_messages("f-inbox", 1000)
            .expect("remaining msgs");
        assert_eq!(remaining.len(), 45);
        assert!(
            store
                .search_messages("BULK_SPAM_CANARY_42", 10)
                .expect("fts search deleted")
                .is_empty()
        );
        assert_eq!(
            store
                .search_messages("KEEP_LEGIT_CANARY_640", 10)
                .expect("fts search kept")
                .len(),
            1
        );

        // Simulate upgrading a legacy vault where `messages_fts_map` was not yet backfilled
        {
            let db = store.db.lock().expect("lock db");
            db.execute("DELETE FROM messages_fts_map", &[])
                .expect("clear map");
            db.execute(
                "DELETE FROM schema_meta WHERE key = 'messages_fts_map_v1'",
                &[],
            )
            .expect("clear meta");
        }
        drop(store);

        let reopened = EncryptedStore::open(&dir, mk).expect("reopen triggers backfill");
        reopened
            .delete_local_messages(&["f-inbox:641".to_owned()])
            .expect("delete after migration backfill");
        assert!(
            reopened
                .search_messages("KEEP_LEGIT_CANARY_640", 10)
                .expect("fts search post-migration delete")
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compose_drafts_roundtrip_and_shred_orphaned_attachment_blobs() {
        let dir = std::env::temp_dir().join(format!("mailmaster_drafts_test_{}", uuid::Uuid::new_v4()));
        let mk = MasterKey::generate();
        let store = EncryptedStore::open(&dir, mk).expect("open store");
        let acc = AccountRecord {
            id: "acc-draft".into(),
            display_name: "Jason Russell".into(),
            email: "jrussell@xtremission.com".into(),
            account_kind: "mailcow".into(),
            auth_method: "password".into(),
            imap_host: "mail.xtremission.com".into(),
            imap_port: 993,
            imap_tls_mode: "implicit_tls".into(),
            smtp_host: "mail.xtremission.com".into(),
            smtp_port: 465,
            smtp_tls_mode: "implicit_tls".into(),
            username: "jrussell@xtremission.com".into(),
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
        };
        store
            .upsert_account(&acc, AccountSecretsInput::default())
            .expect("insert account");

        let b1 = store
            .store_quarantine_blob("draft_att", b"%PDF-1.7 first")
            .expect("store b1");
        let b2 = store
            .store_quarantine_blob("draft_att", b"\x89PNG\r\n\x1a\n second")
            .expect("store b2");

        let mut draft = ComposeDraftRow {
            id: "draft-1".into(),
            account_id: "acc-draft".into(),
            from_address: Some("burner1@xtremission.com".into()),
            from_name: Some(String::new()),
            to_addresses: vec!["friend@example.org".into()],
            cc_addresses: vec![],
            bcc_addresses: vec!["audit@example.org".into()],
            subject: "Draft with media".into(),
            body_plain: "Hello draft".into(),
            body_html: Some("<p>Hello <strong>draft</strong></p>".into()),
            reply_to_message_id: None,
            attachments: vec![
                ComposeDraftAttachmentRecord {
                    filename: "doc.pdf".into(),
                    content_type: "application/pdf".into(),
                    size_bytes: 14,
                    blob_id: b1.blob_id.clone(),
                    inline: false,
                },
                ComposeDraftAttachmentRecord {
                    filename: "pic.png".into(),
                    content_type: "image/png".into(),
                    size_bytes: 15,
                    blob_id: b2.blob_id.clone(),
                    inline: true,
                },
            ],
            imap_folder: None,
            imap_uid: None,
            imap_message_id: None,
            updated_at: 1_700_000_010,
        };
        store.upsert_compose_draft(&draft).expect("upsert draft");

        let listed = store.list_compose_drafts("acc-draft").expect("list drafts");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].attachments.len(), 2);
        assert_eq!(listed[0].from_address.as_deref(), Some("burner1@xtremission.com"));

        // Removing b1 from draft shreds b1 on disk while keeping b2 intact
        draft.attachments.remove(0);
        draft.updated_at = 1_700_000_020;
        store.upsert_compose_draft(&draft).expect("update draft");
        assert!(store.read_quarantine_blob(&b1.blob_id, "draft_att").is_err());
        assert!(store.read_quarantine_blob(&b2.blob_id, "draft_att").is_ok());

        // Deleting draft removes row and shreds remaining b2 blob
        let removed = store
            .delete_compose_draft("draft-1")
            .expect("delete draft")
            .expect("draft existed");
        assert_eq!(removed.id, "draft-1");
        assert!(store.get_compose_draft("draft-1").expect("get").is_none());
        assert!(store.read_quarantine_blob(&b2.blob_id, "draft_att").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
