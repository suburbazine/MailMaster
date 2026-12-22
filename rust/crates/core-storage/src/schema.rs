//! Encrypted MailMaster SQLite schema & versioned migrations.

pub const SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    account_kind TEXT NOT NULL,          -- 'mailcow' | 'oauth_google' | 'standard_imap' | 'oauth_imap'
    auth_method TEXT NOT NULL DEFAULT 'password', -- 'password' | 'oauth2'
    imap_host TEXT NOT NULL,
    imap_port INTEGER NOT NULL,
    imap_tls_mode TEXT NOT NULL,         -- 'implicit_tls' | 'starttls'
    smtp_host TEXT NOT NULL,
    smtp_port INTEGER NOT NULL,
    smtp_tls_mode TEXT NOT NULL,
    username TEXT NOT NULL,
    sealed_password TEXT,                -- XChaCha20-Poly1305 sealed App Password / secret
    oauth_provider TEXT,                 -- 'google' | 'xtremission' | 'mailcow_oauth' | 'custom_oidc'
    oauth_auth_url TEXT,
    oauth_token_url TEXT,
    oauth_userinfo_url TEXT,
    oauth_client_id TEXT,
    sealed_oauth_client_secret TEXT,
    oauth_scopes TEXT,
    oauth_sasl_mechanism TEXT NOT NULL DEFAULT 'xoauth2',
    sealed_oauth_access TEXT,
    sealed_oauth_refresh TEXT,
    oauth_expires_at INTEGER,
    mailcow_base_url TEXT,
    sealed_mailcow_api_key TEXT,
    sieve_host TEXT,
    sieve_port INTEGER,
    caldav_url TEXT,
    carddav_url TEXT,
    pinned_spki_sha256 TEXT,
    trusted_authserv_id TEXT,            -- e.g. 'mail.xtremission.com' for Authentication-Results trust
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    imap_name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,                  -- 'inbox'|'sent'|'drafts'|'junk'|'trash'|'archive'|'custom'
    uid_validity INTEGER,
    highest_modseq INTEGER,
    unread_count INTEGER NOT NULL DEFAULT 0,
    total_count INTEGER NOT NULL DEFAULT 0,
    UNIQUE(account_id, imap_name)
);

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    imap_uid INTEGER NOT NULL,
    message_id_header TEXT,
    thread_id TEXT,
    subject TEXT NOT NULL,
    from_display TEXT NOT NULL,
    from_address TEXT NOT NULL,
    reply_to TEXT,
    to_json TEXT NOT NULL,
    cc_json TEXT NOT NULL,
    date_unix INTEGER NOT NULL,
    snippet TEXT NOT NULL,
    body_text TEXT NOT NULL,
    safe_ast_json TEXT NOT NULL,         -- Pre-sanitized Safe Document AST JSON
    raw_eml_blob_id TEXT,                -- UUID in EncryptedBlobVault
    is_read INTEGER NOT NULL DEFAULT 0,
    is_starred INTEGER NOT NULL DEFAULT 0,
    has_attachments INTEGER NOT NULL DEFAULT 0,
    has_blocked_remote INTEGER NOT NULL DEFAULT 0,
    tracker_count INTEGER NOT NULL DEFAULT 0,
    threat_level TEXT NOT NULL DEFAULT 'low', -- 'safe'|'low'|'medium'|'high'|'critical'
    security_report_json TEXT NOT NULL,
    rspamd_score REAL,
    e2ee_status TEXT NOT NULL DEFAULT 'none',
    UNIQUE(folder_id, imap_uid)
);

CREATE INDEX IF NOT EXISTS idx_messages_folder_date ON messages(folder_id, date_unix DESC);
CREATE INDEX IF NOT EXISTS idx_messages_account_date ON messages(account_id, date_unix DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    message_id UNINDEXED,
    subject,
    from_display,
    from_address,
    body_text,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS messages_fts_map (
    fts_rowid INTEGER PRIMARY KEY,
    message_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_fts_map_mid ON messages_fts_map(message_id);

CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    declared_mime TEXT NOT NULL,
    detected_mime TEXT,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    blob_id TEXT NOT NULL,               -- UUID in EncryptedBlobVault (quarantined)
    risk_level TEXT NOT NULL,            -- 'safe'|'low'|'medium'|'high'|'blocked'
    findings_json TEXT NOT NULL,
    is_inline INTEGER NOT NULL DEFAULT 0,
    content_id TEXT
);

CREATE TABLE IF NOT EXISTS trusted_contacts (
    email TEXT PRIMARY KEY,
    display_name TEXT,
    trust_level TEXT NOT NULL DEFAULT 'known', -- 'known'|'verified'|'allow_remote_images'
    first_seen_at INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'local'       -- 'local'|'carddav'|'manual'
);

CREATE TABLE IF NOT EXISTS mailcow_aliases (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    goto_target TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    is_temporary INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER,
    comment TEXT
);

CREATE TABLE IF NOT EXISTS outbox_queue (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    from_address TEXT NOT NULL,
    to_json TEXT NOT NULL,
    cc_json TEXT NOT NULL,
    bcc_json TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    last_error TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pgp_keys (
    fingerprint TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    is_secret INTEGER NOT NULL DEFAULT 0,
    sealed_armored_key TEXT NOT NULL,
    trust_state TEXT NOT NULL DEFAULT 'unverified',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS caldav_events (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    calendar_href TEXT NOT NULL,
    event_uid TEXT NOT NULL,
    etag TEXT,
    summary TEXT NOT NULL,
    start_unix INTEGER NOT NULL,
    end_unix INTEGER NOT NULL,
    location TEXT,
    raw_ics TEXT NOT NULL,
    UNIQUE(account_id, event_uid)
);

CREATE TABLE IF NOT EXISTS compose_drafts (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    from_address TEXT,
    from_name TEXT,
    to_json TEXT NOT NULL,
    cc_json TEXT NOT NULL,
    bcc_json TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_plain TEXT NOT NULL,
    body_html TEXT,
    reply_to_message_id TEXT,
    attachments_json TEXT NOT NULL DEFAULT '[]',
    imap_folder TEXT,
    imap_uid INTEGER,
    imap_message_id TEXT,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_compose_drafts_account ON compose_drafts(account_id, updated_at DESC);

INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '1');
"#;
