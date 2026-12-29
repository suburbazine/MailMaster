//! Public Flutter Rust Bridge (FRB v2) API surface for MailMaster (`com.xtremission.mailmaster`).
//!
//! Security boundary rule:
//! - Master keys, sealed passwords, OAuth access/refresh tokens, and Mailcow API keys
//!   NEVER cross back to Flutter. Even during OAuth2 onboarding, tokens stay strictly
//!   inside Rust memory under an ephemeral `pending_oauth_id` until sealed into SQLCipher.

use crate::account_sync;
use crate::frb_generated::StreamSink;
use core_crypto::MasterKey;
use core_mailcow::{discover_mailcow_endpoints, run_live_diagnostics, MailcowApiClient, MailcowError};
use core_mime::{html_to_plain_fallback, parse_email_bounded, preview_safe_document, sanitize_outgoing_html};
use core_protocols::dav::{self, DavAuth, ParsedCalendarEvent, ParsedVCard};
use core_protocols::imap::{
    self, FetchedRawMessage, IdleWatchEvent, ImapAuth, ImapStreamChunk, ThreatScanChunk,
    DEFAULT_IDLE_KEEPALIVE_SECS,
};
use core_protocols::oauth2::{
    self, OAuthProviderConfig, OAuthTokenBundle,
};
use core_protocols::remote_media;
use core_protocols::smtp::{self, SmtpAuth};
use core_protocols::spam_report::{self, SpamReportConfig};
use core_protocols::updater;
use core_security::analyze_message;
use core_security::attachments::{cdr_transcode_image, export_with_motw, inspect_attachment};
use core_storage::{
    split_name_and_email, AccountRecord, AccountSecretsInput, AccountThreatRow, AccountUpdateInput,
    AddressBookRow, CalendarEventRow, CalendarRow, ComposeDraftAttachmentRecord, ComposeDraftRow,
    ContactRow, ContactSuggestionRow, EncryptedStore, FolderRow, MailRuleRow, MessageSummaryRow,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

static STORE: OnceLock<RwLock<Option<Arc<EncryptedStore>>>> = OnceLock::new();
static OAUTH_SESSIONS: OnceLock<Mutex<HashMap<String, PendingAuthSession>>> = OnceLock::new();
static OAUTH_COMPLETED: OnceLock<Mutex<HashMap<String, CompletedOAuthMemory>>> = OnceLock::new();
static IDLE_WATCHERS: OnceLock<Mutex<HashMap<(String, String), (u64, watch::Sender<bool>)>>> =
    OnceLock::new();
static IDLE_GEN_COUNTER: AtomicU64 = AtomicU64::new(1);
static SPAM_BURST_STATE: OnceLock<Mutex<HashMap<String, SpamBurstTracker>>> = OnceLock::new();

#[derive(Debug, Clone)]
struct SpamBurstTracker {
    window_start: std::time::Instant,
    recent_messages: usize,
    consecutive_waves: u32,
}

/// Pure exponential limiter policy for back-to-back spam reporting on the same account.
/// Returns `(pre_move_cooldown_secs, imap_chunk_burst_level)`.
fn compute_spam_burst_pacing(
    recent_messages: usize,
    consecutive_waves: u32,
    incoming_count: usize,
) -> (u64, u32) {
    let total = recent_messages.saturating_add(incoming_count);
    if incoming_count < 25 && total <= 50 {
        return (0, 0);
    }
    let cooldown_secs = if consecutive_waves == 0 {
        0
    } else {
        (2u64 << (consecutive_waves - 1).min(4)).min(30)
    };
    let burst_level = consecutive_waves.min(4);
    (cooldown_secs, burst_level)
}

fn reserve_spam_burst_pacing(account_id: &str, incoming_count: usize) -> (u64, u32) {
    const WINDOW_SECS: u64 = 300;
    let map = SPAM_BURST_STATE.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut guard) = map.lock() else {
        return (0, 0);
    };
    let now = std::time::Instant::now();
    let entry = guard
        .entry(account_id.to_owned())
        .or_insert_with(|| SpamBurstTracker {
            window_start: now,
            recent_messages: 0,
            consecutive_waves: 0,
        });
    if now.duration_since(entry.window_start).as_secs() >= WINDOW_SECS {
        entry.window_start = now;
        entry.recent_messages = 0;
        entry.consecutive_waves = 0;
    }
    let (cooldown, burst_level) =
        compute_spam_burst_pacing(entry.recent_messages, entry.consecutive_waves, incoming_count);
    entry.recent_messages = entry.recent_messages.saturating_add(incoming_count);
    if incoming_count >= 25 || entry.recent_messages > 50 {
        entry.consecutive_waves = entry.consecutive_waves.saturating_add(1).min(6);
    }
    (cooldown, burst_level)
}

struct PendingAuthSession {
    cfg: OAuthProviderConfig,
    verifier: String,
    state: String,
    listener: Option<TcpListener>,
}

struct CompletedOAuthMemory {
    cfg: OAuthProviderConfig,
    tokens: OAuthTokenBundle,
}

fn store_cell() -> &'static RwLock<Option<Arc<EncryptedStore>>> {
    STORE.get_or_init(|| RwLock::new(None))
}

fn sessions_map() -> &'static Mutex<HashMap<String, PendingAuthSession>> {
    OAUTH_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn completed_map() -> &'static Mutex<HashMap<String, CompletedOAuthMemory>> {
    OAUTH_COMPLETED.get_or_init(|| Mutex::new(HashMap::new()))
}

fn idle_watchers_map() -> &'static Mutex<HashMap<(String, String), (u64, watch::Sender<bool>)>> {
    IDLE_WATCHERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn idle_backoff_secs(attempt: u32) -> u64 {
    let shift = attempt.min(5);
    (3u64.saturating_mul(1u64 << shift)).min(60)
}

fn get_store() -> Result<Arc<EncryptedStore>, String> {
    let guard = store_cell()
        .read()
        .map_err(|_| "Vault state lock poisoned".to_owned())?;
    guard
        .as_ref()
        .cloned()
        .ok_or_else(|| "Encrypted vault is locked. Call init_vault() first.".to_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineHealthDto {
    pub app_id: String,
    pub engine_version: String,
    pub cipher_engine: String,
    pub tls_engine: String,
    pub vault_unlocked: bool,
    pub account_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDto {
    pub id: String,
    pub display_name: String,
    pub email: String,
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

impl From<AccountRecord> for AccountDto {
    fn from(r: AccountRecord) -> Self {
        Self {
            id: r.id,
            display_name: r.display_name,
            email: r.email,
            account_kind: r.account_kind,
            auth_method: r.auth_method,
            imap_host: r.imap_host,
            imap_port: r.imap_port,
            imap_tls_mode: r.imap_tls_mode,
            smtp_host: r.smtp_host,
            smtp_port: r.smtp_port,
            smtp_tls_mode: r.smtp_tls_mode,
            username: r.username,
            oauth_provider: r.oauth_provider,
            mailcow_base_url: r.mailcow_base_url,
            sieve_host: r.sieve_host,
            sieve_port: r.sieve_port,
            caldav_url: r.caldav_url,
            carddav_url: r.carddav_url,
            pinned_spki_sha256: r.pinned_spki_sha256,
            trusted_authserv_id: r.trusted_authserv_id,
            has_mailcow_api_key: r.has_mailcow_api_key,
            has_oauth_tokens: r.has_oauth_tokens,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSummaryDto {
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

impl From<MessageSummaryRow> for MessageSummaryDto {
    fn from(r: MessageSummaryRow) -> Self {
        Self {
            id: r.id,
            account_id: r.account_id,
            folder_id: r.folder_id,
            imap_uid: r.imap_uid,
            subject: r.subject,
            from_display: r.from_display,
            from_address: r.from_address,
            date_unix: r.date_unix,
            snippet: r.snippet,
            is_read: r.is_read,
            is_starred: r.is_starred,
            has_attachments: r.has_attachments,
            threat_level: r.threat_level,
            rspamd_score: r.rspamd_score,
            e2ee_status: r.e2ee_status,
            thread_id: r.thread_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountThreatHitDto {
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
    pub finding_titles: Vec<String>,
    pub is_deep_scanned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatScanEventDto {
    pub event_kind: String, // "status" | "folder" | "progress" | "hit" | "done" | "error"
    pub status_text: Option<String>,
    pub current_folder: Option<String>,
    pub folders_done: u32,
    pub folders_total: u32,
    pub scanned_count: u32,
    pub total_discovered: u32,
    pub critical_count: u32,
    pub high_count: u32,
    pub medium_count: u32,
    pub safe_low_count: u32,
    pub hit: Option<AccountThreatHitDto>,
}

fn extract_finding_titles(security_report_json: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(security_report_json) else {
        return Vec::new();
    };
    val.get("findings")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f.get("title").and_then(|t| t.as_str()).map(str::to_owned))
                .take(4)
                .collect()
        })
        .unwrap_or_default()
}

impl From<AccountThreatRow> for AccountThreatHitDto {
    fn from(r: AccountThreatRow) -> Self {
        let finding_titles = extract_finding_titles(&r.security_report_json);
        Self {
            message_id: r.message_id,
            account_id: r.account_id,
            folder_id: r.folder_id,
            folder_imap_name: r.folder_imap_name,
            folder_display_name: r.folder_display_name,
            folder_role: r.folder_role,
            imap_uid: r.imap_uid,
            subject: r.subject,
            from_display: r.from_display,
            from_address: r.from_address,
            date_unix: r.date_unix,
            snippet: r.snippet,
            threat_level: r.threat_level,
            rspamd_score: r.rspamd_score,
            has_attachments: r.has_attachments,
            finding_titles,
            is_deep_scanned: r.has_raw_blob,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageDetailDto {
    pub id: String,
    pub account_id: String,
    pub folder_id: String,
    pub imap_uid: u32,
    pub subject: String,
    pub from_display: String,
    pub from_address: String,
    pub reply_to: Option<String>,
    pub to_addresses: Vec<String>,
    pub cc_addresses: Vec<String>,
    pub body_text: String,
    pub safe_ast_json: String,
    pub security_report_json: String,
    pub is_read: bool,
    pub is_starred: bool,
    pub sender_images_allowed: bool,
    pub has_raw_blob: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInfoDto {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub is_dismissed: bool,
    pub release_name: String,
    pub release_url: String,
    pub download_url: Option<String>,
    pub download_filename: Option<String>,
    pub published_at: Option<String>,
    pub summary_markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailRuleDto {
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

impl From<MailRuleRow> for MailRuleDto {
    fn from(r: MailRuleRow) -> Self {
        Self {
            id: r.id,
            account_id: r.account_id,
            name: r.name,
            enabled: r.enabled,
            match_from: r.match_from,
            match_to: r.match_to,
            match_subject: r.match_subject,
            match_body: r.match_body,
            only_with_attachments: r.only_with_attachments,
            action_move_folder: r.action_move_folder,
            action_mark_read: r.action_mark_read,
            action_star: r.action_star,
            action_mark_spam: r.action_mark_spam,
            action_delete: r.action_delete,
            priority: r.priority,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleExecutionDto {
    pub matched_count: u32,
    pub moved_count: u32,
    pub flagged_count: u32,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentPreviewDto {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    /// `"image_png"` | `"text"` | `"binary"`
    pub preview_kind: String,
    pub png_bytes: Option<Vec<u8>>,
    pub text_content: Option<String>,
    pub risk_level: String,
    pub blocked_by_default: bool,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedAttachmentDto {
    pub file_path: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub motw_tagged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderDto {
    pub id: String,
    pub account_id: String,
    pub imap_name: String,
    pub display_name: String,
    pub role: String,
    pub unread_count: i64,
    pub total_count: i64,
}

impl From<FolderRow> for FolderDto {
    fn from(f: FolderRow) -> Self {
        Self {
            id: f.id,
            account_id: f.account_id,
            imap_name: f.imap_name,
            display_name: f.display_name,
            role: f.role,
            unread_count: f.unread_count,
            total_count: f.total_count,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStreamEventDto {
    pub event_kind: String, // "status" | "folders" | "message" | "done" | "error"
    pub status_text: Option<String>,
    pub message: Option<MessageSummaryDto>,
    pub folders_count: u32,
    pub headers_synced: u32,
    pub bodies_synced: u32,
    pub high_risk_flagged: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncOutcomeDto {
    pub folders_synced: u32,
    pub messages_synced: u32,
    pub high_risk_flagged: u32,
    pub inbox_folder_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthStartResultDto {
    pub session_id: String,
    pub authorize_url: String,
    pub redirect_uri: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthCompletedDto {
    pub pending_oauth_id: String,
    pub profile_email: Option<String>,
    pub profile_name: Option<String>,
    pub has_refresh_token: bool,
    pub expires_at_unix: i64,
}

/// Return current Rust security engine status and vault lock state.
pub fn health_check() -> EngineHealthDto {
    let store_opt = store_cell().read().ok().and_then(|g| g.clone());
    let (unlocked, count) = match store_opt {
        Some(s) => (true, s.list_accounts().map(|a| a.len() as u32).unwrap_or(0)),
        None => (false, 0),
    };
    EngineHealthDto {
        app_id: "com.xtremission.mailmaster".into(),
        engine_version: env!("CARGO_PKG_VERSION").into(),
        cipher_engine: "SQLCipher 4.21 (LibTomCrypt) + XChaCha20-Poly1305 Vault".into(),
        tls_engine: "rustls 0.23 (TLS 1.3/1.2 + ring + OAuth2 PKCE)".into(),
        vault_unlocked: unlocked,
        account_count: count,
    }
}

/// Initialize or unlock the encrypted MailMaster vault inside `data_dir`.
pub fn init_vault(
    data_dir: String,
    keystore_hex_key: Option<String>,
    passphrase: Option<String>,
) -> Result<EngineHealthDto, String> {
    let root = PathBuf::from(&data_dir);
    std::fs::create_dir_all(&root).map_err(|e| format!("Failed creating vault dir: {e}"))?;

    let master_key = if let Some(hex_key) = keystore_hex_key.filter(|s| s.trim().len() == 64) {
        let bytes = hex::decode(hex_key.trim()).map_err(|_| "Invalid hex keystore key".to_owned())?;
        MasterKey::from_slice(&bytes).map_err(|e| e.to_string())?
    } else if let Some(pw) = passphrase.filter(|s| !s.is_empty()) {
        let salt_path = root.join("vault.salt");
        let salt = if salt_path.is_file() {
            std::fs::read(&salt_path).map_err(|e| e.to_string())?
        } else {
            let s = core_crypto::random_bytes(32);
            std::fs::write(&salt_path, &s).map_err(|e| e.to_string())?;
            s
        };
        MasterKey::derive_from_passphrase(pw.as_bytes(), &salt).map_err(|e| e.to_string())?
    } else {
        load_or_create_platform_key(&root)?
    };

    let store = EncryptedStore::open(&root, master_key).map_err(|e| e.to_string())?;
    let mut guard = store_cell()
        .write()
        .map_err(|_| "Vault state lock poisoned".to_owned())?;
    *guard = Some(Arc::new(store));
    drop(guard);

    Ok(health_check())
}

fn load_or_create_platform_key(root: &PathBuf) -> Result<MasterKey, String> {
    #[cfg(windows)]
    {
        let dpapi_path = root.join("master.dpapi");
        if dpapi_path.is_file() {
            let protected = std::fs::read(&dpapi_path).map_err(|e| e.to_string())?;
            let raw = core_crypto::platform_keystore::dpapi_unprotect(&protected)
                .map_err(|e| e.to_string())?;
            MasterKey::from_slice(&raw).map_err(|e| e.to_string())
        } else {
            let mk = MasterKey::generate();
            let protected = core_crypto::platform_keystore::dpapi_protect(mk.as_bytes())
                .map_err(|e| e.to_string())?;
            std::fs::write(&dpapi_path, protected).map_err(|e| e.to_string())?;
            Ok(mk)
        }
    }
    #[cfg(not(windows))]
    {
        let key_path = root.join("master.key.hex");
        if key_path.is_file() {
            let hex_s = std::fs::read_to_string(&key_path).map_err(|e| e.to_string())?;
            let bytes = hex::decode(hex_s.trim()).map_err(|e| e.to_string())?;
            MasterKey::from_slice(&bytes).map_err(|e| e.to_string())
        } else {
            let mk = MasterKey::generate();
            std::fs::write(&key_path, hex::encode(mk.as_bytes())).map_err(|e| e.to_string())?;
            Ok(mk)
        }
    }
}

/// Return optional quick-setup service bookmarks (Google, Xtremission Portal, Custom Mailcow, Standard IMAP).
/// Never includes personal user PII.
pub fn get_service_bookmarks_json() -> String {
    let presets = oauth2::service_bookmarks();
    serde_json::to_string(&presets).unwrap_or_else(|_| "[]".into())
}

/// Auto-discover IMAP/SMTP settings for any email address via HTTPS Mozilla/RFC autoconfig XML.
pub async fn discover_email_autoconfig_json(email: String) -> String {
    let res = core_protocols::autoconfig::discover_email_autoconfig(&email).await;
    serde_json::to_string(&res).unwrap_or_else(|_| "{}".into())
}

/// Discover OAuth2/OIDC endpoints for a portal URL (checks `/.well-known/openid-configuration`,
/// falls back to Mailcow `/oauth/authorize`, `/oauth/token`, `/oauth/profile`).
pub async fn discover_oauth_portal_json(base_url: String) -> Result<String, String> {
    let (auth_url, token_url, userinfo_url) = oauth2::discover_oauth_portal(&base_url).await?;
    let val = serde_json::json!({
        "auth_url": auth_url,
        "token_url": token_url,
        "userinfo_url": userinfo_url,
    });
    Ok(val.to_string())
}

/// Start an RFC 8252 Desktop OAuth2 PKCE flow by binding a local `127.0.0.1` loopback callback server.
#[allow(clippy::too_many_arguments)]
pub async fn oauth_start_desktop_flow(
    provider_id: String,
    auth_url: String,
    token_url: String,
    userinfo_url: Option<String>,
    client_id: String,
    client_secret: Option<String>,
    scopes: String,
    sasl_mechanism: String,
    login_hint: Option<String>,
    preferred_port: Option<u16>,
) -> Result<OAuthStartResultDto, String> {
    // Release any abandoned desktop loopback listeners from earlier unfinished attempts
    // so retrying Sign In immediately never self-collides on the callback port.
    if let Ok(mut map) = sessions_map().lock() {
        map.retain(|_, s| s.listener.is_none());
    }
    let (listener, redirect_uri) = oauth2::bind_loopback_listener(preferred_port).await?;
    let cfg = OAuthProviderConfig {
        provider_id,
        label: String::new(),
        auth_url,
        token_url,
        userinfo_url,
        client_id,
        client_secret,
        scopes,
        redirect_uri: redirect_uri.clone(),
        use_pkce: true,
        sasl_mechanism,
    };
    let pkce = oauth2::build_authorize_session(&cfg, login_hint.as_deref())?;
    let session_id = Uuid::new_v4().to_string();

    let mut map = sessions_map()
        .lock()
        .map_err(|_| "OAuth session map poisoned".to_owned())?;
    map.insert(
        session_id.clone(),
        PendingAuthSession {
            cfg,
            verifier: pkce.verifier,
            state: pkce.state.clone(),
            listener: Some(listener),
        },
    );

    Ok(OAuthStartResultDto {
        session_id,
        authorize_url: pkce.authorize_url,
        redirect_uri,
        state: pkce.state,
    })
}

/// Wait for the browser redirect on the loopback server started by `oauth_start_desktop_flow`,
/// exchange the code + PKCE verifier, fetch profile info, and hold tokens strictly in Rust memory.
pub async fn oauth_await_desktop_flow(session_id: String) -> Result<OAuthCompletedDto, String> {
    let pending = {
        let mut map = sessions_map()
            .lock()
            .map_err(|_| "OAuth session map poisoned".to_owned())?;
        map.remove(&session_id)
            .ok_or_else(|| "OAuth session not found or already completed".to_owned())?
    };

    let listener = pending
        .listener
        .ok_or_else(|| "Session has no desktop loopback listener".to_owned())?;
    let code = oauth2::await_loopback_code(listener, &pending.state, 180).await?;
    let tokens = oauth2::exchange_authorization_code(&pending.cfg, &code, &pending.verifier).await?;
    store_completed_oauth(pending.cfg, tokens)
}

/// Start an Android / custom-scheme (`com.xtremission.mailmaster:/oauth2redirect`) or manual OAuth2 PKCE flow.
#[allow(clippy::too_many_arguments)]
pub fn oauth_start_mobile_flow(
    provider_id: String,
    auth_url: String,
    token_url: String,
    userinfo_url: Option<String>,
    client_id: String,
    client_secret: Option<String>,
    scopes: String,
    sasl_mechanism: String,
    redirect_uri: Option<String>,
    login_hint: Option<String>,
) -> Result<OAuthStartResultDto, String> {
    let ruri = redirect_uri
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| oauth2::ANDROID_OAUTH_REDIRECT_URI.to_owned());
    let cfg = OAuthProviderConfig {
        provider_id,
        label: String::new(),
        auth_url,
        token_url,
        userinfo_url,
        client_id,
        client_secret,
        scopes,
        redirect_uri: ruri.clone(),
        use_pkce: true,
        sasl_mechanism,
    };
    let pkce = oauth2::build_authorize_session(&cfg, login_hint.as_deref())?;
    let session_id = Uuid::new_v4().to_string();

    let mut map = sessions_map()
        .lock()
        .map_err(|_| "OAuth session map poisoned".to_owned())?;
    map.insert(
        session_id.clone(),
        PendingAuthSession {
            cfg,
            verifier: pkce.verifier,
            state: pkce.state.clone(),
            listener: None,
        },
    );

    Ok(OAuthStartResultDto {
        session_id,
        authorize_url: pkce.authorize_url,
        redirect_uri: ruri,
        state: pkce.state,
    })
}

/// Complete an Android deep-link or manually pasted OAuth2 callback URI.
pub async fn oauth_complete_callback_flow(
    session_id: String,
    callback_uri: String,
) -> Result<OAuthCompletedDto, String> {
    let pending = {
        let mut map = sessions_map()
            .lock()
            .map_err(|_| "OAuth session map poisoned".to_owned())?;
        map.remove(&session_id)
            .ok_or_else(|| "OAuth session not found or already completed".to_owned())?
    };

    let code = oauth2::extract_code_from_callback(&callback_uri, &pending.state)?;
    let tokens = oauth2::exchange_authorization_code(&pending.cfg, &code, &pending.verifier).await?;
    store_completed_oauth(pending.cfg, tokens)
}

fn store_completed_oauth(
    cfg: OAuthProviderConfig,
    tokens: OAuthTokenBundle,
) -> Result<OAuthCompletedDto, String> {
    let dto = OAuthCompletedDto {
        pending_oauth_id: Uuid::new_v4().to_string(),
        profile_email: tokens.profile_email.clone(),
        profile_name: tokens.profile_name.clone(),
        has_refresh_token: tokens.refresh_token.is_some(),
        expires_at_unix: tokens.expires_at_unix,
    };
    let mut cmap = completed_map()
        .lock()
        .map_err(|_| "OAuth completed map poisoned".to_owned())?;
    cmap.insert(dto.pending_oauth_id.clone(), CompletedOAuthMemory { cfg, tokens });
    Ok(dto)
}

/// Auto-discover Mailcow endpoints from hostname & email (returns JSON DTO).
pub fn discover_mailcow_json(hostname: String, email: String) -> String {
    let cfg = discover_mailcow_endpoints(&hostname, &email);
    serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into())
}

/// Run live TLS + HTTPS 443 + IMAPS 993 + SMTPS 465 + ManageSieve 4190 diagnostics (returns JSON).
pub async fn run_live_mailcow_diagnostics_json(
    hostname: String,
    username: Option<String>,
    password: Option<String>,
    pinned_cert_sha256: Option<String>,
) -> String {
    let diag = run_live_diagnostics(
        &hostname,
        username.as_deref(),
        password.as_deref(),
        pinned_cert_sha256,
    )
    .await;
    serde_json::to_string(&diag).unwrap_or_else(|_| "{}".into())
}

/// Save a Mailcow, Google OAuth2, Xtremission OAuth2, or standard IMAP account into SQLCipher.
/// If `pending_oauth_id` is supplied, its Rust-held OAuth tokens are sealed straight into the DB.
#[allow(clippy::too_many_arguments)]
pub fn save_account(
    display_name: String,
    email: String,
    account_kind: String,
    auth_method: String,
    imap_host: String,
    imap_port: u16,
    imap_tls_mode: String,
    smtp_host: String,
    smtp_port: u16,
    smtp_tls_mode: String,
    username: String,
    password: String,
    mailcow_base_url: Option<String>,
    mailcow_api_key: Option<String>,
    pinned_spki_sha256: Option<String>,
    pending_oauth_id: Option<String>,
) -> Result<AccountDto, String> {
    let store = get_store()?;
    let clean_email = email.trim().to_ascii_lowercase();
    let id = store
        .find_account_id_by_email(&clean_email)
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let trusted_auth = Some(imap_host.trim().to_ascii_lowercase());
    let (sieve_host, sieve_port, caldav, carddav) = if account_kind == "mailcow" {
        let d = discover_mailcow_endpoints(&imap_host, &clean_email);
        (
            Some(d.sieve_host),
            Some(d.sieve_port),
            Some(d.caldav_url),
            Some(d.carddav_url),
        )
    } else {
        (None, None, None, None)
    };

    let completed_oauth = if let Some(pid) = pending_oauth_id.filter(|s| !s.trim().is_empty()) {
        let mut cmap = completed_map()
            .lock()
            .map_err(|_| "OAuth completed map poisoned".to_owned())?;
        cmap.remove(&pid)
    } else {
        None
    };

    let has_oauth_tokens = completed_oauth.is_some();
    let rec = AccountRecord {
        id: id.clone(),
        display_name,
        email: clean_email,
        account_kind,
        auth_method,
        imap_host: imap_host.trim().to_owned(),
        imap_port,
        imap_tls_mode,
        smtp_host: smtp_host.trim().to_owned(),
        smtp_port,
        smtp_tls_mode,
        username: username.trim().to_owned(),
        oauth_provider: completed_oauth.as_ref().map(|o| o.cfg.provider_id.clone()),
        oauth_auth_url: completed_oauth.as_ref().map(|o| o.cfg.auth_url.clone()),
        oauth_token_url: completed_oauth.as_ref().map(|o| o.cfg.token_url.clone()),
        oauth_userinfo_url: completed_oauth.as_ref().and_then(|o| o.cfg.userinfo_url.clone()),
        oauth_client_id: completed_oauth.as_ref().map(|o| o.cfg.client_id.clone()),
        oauth_scopes: completed_oauth.as_ref().map(|o| o.cfg.scopes.clone()),
        oauth_sasl_mechanism: completed_oauth
            .as_ref()
            .map(|o| o.cfg.sasl_mechanism.clone())
            .unwrap_or_else(|| "xoauth2".into()),
        oauth_expires_at: completed_oauth.as_ref().map(|o| o.tokens.expires_at_unix),
        mailcow_base_url,
        sieve_host,
        sieve_port,
        caldav_url: caldav,
        carddav_url: carddav,
        pinned_spki_sha256,
        trusted_authserv_id: trusted_auth,
        has_mailcow_api_key: mailcow_api_key.as_ref().is_some_and(|k| !k.trim().is_empty()),
        has_oauth_tokens,
    };

    store
        .upsert_account(
            &rec,
            AccountSecretsInput {
                password: if password.is_empty() { None } else { Some(&password) },
                mailcow_api_key: mailcow_api_key.as_deref(),
                oauth_client_secret: completed_oauth
                    .as_ref()
                    .and_then(|o| o.cfg.client_secret.as_deref()),
                oauth_access_token: completed_oauth
                    .as_ref()
                    .map(|o| o.tokens.access_token.as_str()),
                oauth_refresh_token: completed_oauth
                    .as_ref()
                    .and_then(|o| o.tokens.refresh_token.as_deref()),
            },
        )
        .map_err(|e| e.to_string())?;

    let inbox_id = format!("{id}:INBOX");
    store
        .upsert_folder(&inbox_id, &id, "INBOX", "Inbox", "inbox", 0, 0)
        .map_err(|e| e.to_string())?;

    Ok(rec.into())
}

pub fn list_accounts() -> Result<Vec<AccountDto>, String> {
    let store = get_store()?;
    let accounts = store.list_accounts().map_err(|e| e.to_string())?;
    Ok(accounts.into_iter().map(Into::into).collect())
}

/// Update an existing account's display name, email, IMAP/SMTP settings, or optional new password/API key.
/// Preserves existing sealed passwords, Mailcow API keys, and OAuth2 tokens when omitted.
#[allow(clippy::too_many_arguments)]
pub fn update_account(
    account_id: String,
    display_name: String,
    email: String,
    imap_host: String,
    imap_port: u16,
    imap_tls_mode: String,
    smtp_host: String,
    smtp_port: u16,
    smtp_tls_mode: String,
    username: String,
    new_password: Option<String>,
    mailcow_base_url: Option<String>,
    new_mailcow_api_key: Option<String>,
    pinned_spki_sha256: Option<String>,
) -> Result<AccountDto, String> {
    let store = get_store()?;
    let existing = find_account_record(&store, &account_id)?;
    let clean_email = email.trim().to_ascii_lowercase();
    if !clean_email.contains('@') {
        return Err("Please enter a valid email address.".into());
    }
    let clean_imap = imap_host.trim().to_owned();
    let clean_smtp = if smtp_host.trim().is_empty() {
        clean_imap.clone()
    } else {
        smtp_host.trim().to_owned()
    };
    if clean_imap.is_empty() {
        return Err("IMAP hostname is required.".into());
    }
    if let Some(other_id) = store
        .find_account_id_by_email(&clean_email)
        .map_err(|e| e.to_string())?
    {
        if other_id != account_id {
            return Err(format!("Another account already uses {clean_email}."));
        }
    }

    let clean_display = if display_name.trim().is_empty() {
        clean_email.clone()
    } else {
        display_name.trim().to_owned()
    };
    let clean_user = if username.trim().is_empty() {
        clean_email.clone()
    } else {
        username.trim().to_owned()
    };
    let trusted_auth = Some(clean_imap.to_ascii_lowercase());
    let (sieve_host, sieve_port, caldav, carddav) = if existing.account_kind == "mailcow" {
        let d = discover_mailcow_endpoints(&clean_imap, &clean_email);
        (
            Some(d.sieve_host),
            Some(d.sieve_port),
            Some(d.caldav_url),
            Some(d.carddav_url),
        )
    } else {
        (
            existing.sieve_host.clone(),
            existing.sieve_port,
            existing.caldav_url.clone(),
            existing.carddav_url.clone(),
        )
    };
    let clean_pin = pinned_spki_sha256
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let clean_mc_url = mailcow_base_url
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if existing.account_kind == "mailcow" {
                Some(format!("https://{clean_imap}"))
            } else {
                None
            }
        });

    let updated = store
        .update_account_settings(&AccountUpdateInput {
            account_id: &account_id,
            display_name: &clean_display,
            email: &clean_email,
            imap_host: &clean_imap,
            imap_port,
            imap_tls_mode: imap_tls_mode.trim(),
            smtp_host: &clean_smtp,
            smtp_port,
            smtp_tls_mode: smtp_tls_mode.trim(),
            username: &clean_user,
            mailcow_base_url: clean_mc_url.as_deref(),
            sieve_host: sieve_host.as_deref(),
            sieve_port,
            caldav_url: caldav.as_deref(),
            carddav_url: carddav.as_deref(),
            pinned_spki_sha256: clean_pin.as_deref(),
            trusted_authserv_id: trusted_auth.as_deref(),
            new_password: new_password.as_deref().filter(|s| !s.is_empty()),
            new_mailcow_api_key: new_mailcow_api_key.as_deref().filter(|s| !s.trim().is_empty()),
        })
        .map_err(|e| e.to_string())?;
    if !updated {
        return Err("Account not found".into());
    }
    Ok(find_account_record(&store, &account_id)?.into())
}

/// Permanently remove an account and its local encrypted cache from MailMaster
/// (cascades folders, messages, FTS indexes, rules, PIM data, and shreds encrypted blobs).
/// Does NOT delete messages on the remote mail server.
pub fn delete_account(account_id: String) -> Result<bool, String> {
    let _ = stop_account_idle_watch(Some(account_id.clone()), None);
    let store = get_store()?;
    let removed_email = store
        .list_accounts()
        .ok()
        .and_then(|list| list.into_iter().find(|a| a.id == account_id))
        .map(|a| a.email);
    let deleted = store.delete_account(&account_id).map_err(|e| e.to_string())?;
    if deleted {
        if let Some(email) = removed_email {
            account_sync::record_local_account_deletion_tombstone(&store, &account_id, &email);
        }
    }
    Ok(deleted)
}

pub fn list_account_folders(account_id: String) -> Result<Vec<FolderDto>, String> {
    let store = get_store()?;
    let folders = store.list_folders(&account_id).map_err(|e| e.to_string())?;
    Ok(folders.into_iter().map(Into::into).collect())
}

/// Helper that parses a raw RFC 5322 (or header-only) message, runs threat analysis,
/// persists into SQLCipher + EncryptedBlobVault, and returns the live `MessageSummaryDto`.
fn ingest_raw_message(
    store: &EncryptedStore,
    acc: &AccountRecord,
    folder_name: &str,
    folder_id: &str,
    protected_domains: &[String],
    raw: &FetchedRawMessage,
    store_raw_blob: bool,
) -> Result<(MessageSummaryDto, bool), String> {
    ingest_raw_message_with_existing_blob(
        store,
        acc,
        folder_name,
        folder_id,
        protected_domains,
        raw,
        store_raw_blob,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn ingest_raw_message_with_existing_blob(
    store: &EncryptedStore,
    acc: &AccountRecord,
    folder_name: &str,
    folder_id: &str,
    protected_domains: &[String],
    raw: &FetchedRawMessage,
    store_raw_blob: bool,
    existing_raw_blob_id: Option<&str>,
) -> Result<(MessageSummaryDto, bool), String> {
    let parsed = parse_email_bounded(&raw.raw_rfc822).map_err(|e| e.to_string())?;
    let from_addr = parsed
        .from
        .first()
        .map(|a| a.address.as_str())
        .unwrap_or("");
    let from_disp = parsed
        .from
        .first()
        .map(|a| a.display_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(from_addr);
    let known = store.is_known_contact(from_addr).unwrap_or(false);
    let folder_role = store.get_folder_role(folder_id).ok().flatten();
    let outbound = core_security::is_outbound_folder(folder_role.as_deref(), Some(folder_name));
    let report = analyze_message(
        &parsed,
        acc.trusted_authserv_id.as_deref(),
        known,
        protected_domains,
        Some(&acc.email),
        outbound,
    );
    let e2ee = core_e2ee::inspect_e2ee(&parsed);
    let is_high_risk = report.overall_level >= core_security::ThreatLevel::High;

    let raw_blob = if store_raw_blob {
        store
            .store_quarantine_blob("raw_eml", &raw.raw_rfc822)
            .ok()
            .map(|m| m.blob_id)
    } else {
        existing_raw_blob_id.map(|s| s.to_owned())
    };

    let msg_id = format!("{}:{}:{}", acc.id, folder_name, raw.uid);
    let safe_ast_json = serde_json::to_string(&parsed.safe_doc).unwrap_or_else(|_| "{}".into());
    let report_json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
    let to_json = serde_json::to_string(&parsed.to).unwrap_or_else(|_| "[]".into());
    let cc_json = serde_json::to_string(&parsed.cc).unwrap_or_else(|_| "[]".into());
    let reply_to = parsed.reply_to.first().map(|a| a.address.as_str());
    let rspamd_score = report.rspamd.as_ref().map(|r| r.score);

    let effective_date_unix = match (parsed.has_date_header, parsed.date_unix, raw.internal_date_unix) {
        // Clamp wildly future-dated spam Date: headers (>24h ahead of server INTERNALDATE)
        (true, d, Some(internal)) if d > internal + 86_400 => internal,
        (true, d, _) if d > 0 => d,
        // Missing Date: header (e.g. automated UniFi Access digests) -> authoritative IMAP INTERNALDATE
        (false, _, Some(internal)) => internal,
        // Offline / raw EML fallback to Received: header timestamp (or 0, never Utc::now())
        (false, d, None) => d,
        (_, _, Some(internal)) => internal,
        _ => 0,
    };

    store
        .upsert_message(
            &msg_id,
            &acc.id,
            folder_id,
            raw.uid,
            &parsed.subject,
            from_disp,
            from_addr,
            reply_to,
            &to_json,
            &cc_json,
            effective_date_unix,
            &parsed.snippet,
            &parsed.plain_text,
            &safe_ast_json,
            raw_blob.as_deref(),
            raw.is_read,
            !parsed.attachments.is_empty(),
            !parsed.safe_doc.blocked_remote_urls.is_empty(),
            parsed.safe_doc.trackers.len() as i64,
            report.overall_level.as_str(),
            &report_json,
            rspamd_score,
        )
        .map_err(|e| e.to_string())?;

    let computed_thread_id = parsed.compute_thread_key();
    let resolved_thread_id = store
        .set_message_thread_metadata(
            &acc.id,
            &msg_id,
            parsed.message_id.as_deref(),
            parsed.in_reply_to.as_deref(),
            &parsed.references,
            computed_thread_id.as_deref(),
        )
        .ok()
        .flatten()
        .or(computed_thread_id);

    let summary = MessageSummaryDto {
        id: msg_id,
        account_id: acc.id.clone(),
        folder_id: folder_id.to_owned(),
        imap_uid: raw.uid,
        subject: parsed.subject,
        from_display: from_disp.to_owned(),
        from_address: from_addr.to_owned(),
        date_unix: effective_date_unix,
        snippet: if parsed.snippet.is_empty() && !store_raw_blob {
            "Loading full body…".into()
        } else {
            parsed.snippet
        },
        is_read: raw.is_read,
        is_starred: raw.is_flagged,
        has_attachments: !parsed.attachments.is_empty(),
        threat_level: report.overall_level.as_str().to_owned(),
        rspamd_score,
        e2ee_status: e2ee.protocol,
        thread_id: resolved_thread_id,
    };
    Ok((summary, is_high_risk))
}

/// Read the user's persisted mailbox sync window in days (`0` = Entire Mailbox, default `90` = 3 Months).
pub fn get_sync_window_days() -> Result<u32, String> {
    let store = get_store()?;
    let val = store
        .get_setting("sync_window_days")
        .map_err(|e| e.to_string())?;
    Ok(val.and_then(|s| s.parse::<u32>().ok()).unwrap_or(90))
}

/// Persist the user's mailbox sync window in days (`0` = Entire Mailbox, `30`/`90`/`180`/`365` = rolling window).
pub fn set_sync_window_days(days: u32) -> Result<u32, String> {
    let store = get_store()?;
    store
        .set_setting("sync_window_days", &days.to_string())
        .map_err(|e| e.to_string())?;
    Ok(days)
}

/// Read the user's persisted theme, typography, and layout preferences JSON from encrypted `app_settings`.
pub fn get_ui_preferences_json() -> Result<String, String> {
    let store = get_store()?;
    let val = store
        .get_setting("ui_preferences_v1")
        .map_err(|e| e.to_string())?;
    Ok(val.unwrap_or_else(|| "{}".to_owned()))
}

/// Validate and persist the user's theme, typography, and layout preferences JSON in encrypted `app_settings`.
pub fn set_ui_preferences_json(json: String) -> Result<String, String> {
    if json.len() > 16_384 {
        return Err("UI preferences payload exceeds 16 KiB limit".into());
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&json).map_err(|e| format!("Invalid UI preferences JSON: {e}"))?;
    if !parsed.is_object() {
        return Err("UI preferences JSON must be an object".into());
    }
    let canonical = serde_json::to_string(&parsed).map_err(|e| e.to_string())?;
    let store = get_store()?;
    store
        .set_setting("ui_preferences_v1", &canonical)
        .map_err(|e| e.to_string())?;
    Ok(canonical)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdlePushEventDto {
    pub account_id: String,
    pub folder_name: String,
    /// `"connected"` | `"mailbox_changed"` | `"reconnecting"` | `"unsupported"` | `"stopped"`
    pub event_kind: String,
    pub detail: Option<String>,
}

/// Immediately signal any active RFC 2177 IMAP IDLE watchers to send `DONE` + `LOGOUT` and exit.
/// - `account_id = None` stops all watchers across all accounts.
/// - `folder_name = None` stops all watchers for `account_id`.
pub fn stop_account_idle_watch(account_id: Option<String>, folder_name: Option<String>) -> u32 {
    let mut stopped = 0u32;
    if let Ok(mut map) = idle_watchers_map().lock() {
        let keys: Vec<(String, String)> = map
            .keys()
            .filter(|(aid, fname)| {
                let acc_match = account_id.as_deref().map(|a| a == aid).unwrap_or(true);
                let folder_match = folder_name.as_deref().map(|f| f == fname).unwrap_or(true);
                acc_match && folder_match
            })
            .cloned()
            .collect();
        for k in keys {
            if let Some((_, tx)) = map.remove(&k) {
                let _ = tx.send(true);
                stopped += 1;
            }
        }
    }
    stopped
}

/// Maintain a reconnecting, encrypted RFC 2177 IMAP `IDLE` push stream for `(account_id, folder_name)`.
/// Refreshes OAuth2 tokens automatically before reconnecting, replaces any prior watcher for the
/// same `(account_id, folder_name)`, and shuts down cleanly on `stop_account_idle_watch` or sink close.
pub async fn watch_account_idle(
    account_id: String,
    folder_name: String,
    sink: StreamSink<IdlePushEventDto>,
) -> Result<(), String> {
    let key = (account_id.clone(), folder_name.clone());
    let gen_id = IDLE_GEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);

    if let Ok(mut map) = idle_watchers_map().lock() {
        if let Some((_, old_tx)) = map.insert(key.clone(), (gen_id, cancel_tx)) {
            let _ = old_tx.send(true);
        }
    }

    struct IdleRegistryGuard {
        key: (String, String),
        gen_id: u64,
    }
    impl Drop for IdleRegistryGuard {
        fn drop(&mut self) {
            if let Ok(mut map) = idle_watchers_map().lock() {
                if let Some((cur_gen, _)) = map.get(&self.key) {
                    if *cur_gen == self.gen_id {
                        map.remove(&self.key);
                    }
                }
            }
        }
    }
    let _guard = IdleRegistryGuard { key, gen_id };

    let mut attempt: u32 = 0;

    loop {
        if *cancel_rx.borrow() {
            let _ = sink.add(IdlePushEventDto {
                account_id: account_id.clone(),
                folder_name: folder_name.clone(),
                event_kind: "stopped".into(),
                detail: None,
            });
            return Ok(());
        }

        let store = match get_store() {
            Ok(s) => s,
            Err(e) => {
                let _ = sink.add(IdlePushEventDto {
                    account_id,
                    folder_name,
                    event_kind: "stopped".into(),
                    detail: Some(e),
                });
                return Ok(());
            }
        };

        let acc = match store
            .list_accounts()
            .ok()
            .and_then(|list| list.into_iter().find(|a| a.id == account_id))
        {
            Some(a) => a,
            None => {
                let _ = sink.add(IdlePushEventDto {
                    account_id,
                    folder_name,
                    event_kind: "stopped".into(),
                    detail: Some("Account removed".into()),
                });
                return Ok(());
            }
        };

        let imap_auth = match resolve_imap_and_smtp_auth(&store, &acc).await {
            Ok((auth, _)) => auth,
            Err(err) => {
                if sink
                    .add(IdlePushEventDto {
                        account_id: account_id.clone(),
                        folder_name: folder_name.clone(),
                        event_kind: "reconnecting".into(),
                        detail: Some(err),
                    })
                    .is_err()
                {
                    return Ok(());
                }
                let delay = idle_backoff_secs(attempt);
                attempt = attempt.saturating_add(1);
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(delay)) => continue,
                    _ = cancel_rx.changed() => return Ok(()),
                }
            }
        };

        let (tx, mut rx) = tokio::sync::mpsc::channel::<IdleWatchEvent>(16);
        let host_s = acc.imap_host.clone();
        let port = acc.imap_port;
        let user_s = acc.username.clone();
        let folder_s = folder_name.clone();
        let pin = acc.pinned_spki_sha256.clone();
        let watcher_cancel = cancel_rx.clone();

        let worker = tokio::spawn(async move {
            imap::watch_folder_idle(
                &host_s,
                port,
                &user_s,
                &imap_auth,
                &folder_s,
                pin,
                DEFAULT_IDLE_KEEPALIVE_SECS,
                tx,
                watcher_cancel,
            )
            .await
        });

        let mut unsupported = false;
        while let Some(ev) = rx.recv().await {
            match ev {
                IdleWatchEvent::Connected => {
                    attempt = 0;
                    if sink
                        .add(IdlePushEventDto {
                            account_id: account_id.clone(),
                            folder_name: folder_name.clone(),
                            event_kind: "connected".into(),
                            detail: Some(format!("{}:{}", acc.imap_host, acc.imap_port)),
                        })
                        .is_err()
                    {
                        drop(rx);
                        let _ = worker.await;
                        return Ok(());
                    }
                }
                IdleWatchEvent::MailboxChanged { reason } => {
                    if sink
                        .add(IdlePushEventDto {
                            account_id: account_id.clone(),
                            folder_name: folder_name.clone(),
                            event_kind: "mailbox_changed".into(),
                            detail: Some(reason),
                        })
                        .is_err()
                    {
                        drop(rx);
                        let _ = worker.await;
                        return Ok(());
                    }
                }
                IdleWatchEvent::Unsupported => {
                    unsupported = true;
                    let _ = sink.add(IdlePushEventDto {
                        account_id: account_id.clone(),
                        folder_name: folder_name.clone(),
                        event_kind: "unsupported".into(),
                        detail: Some("Server does not advertise RFC 2177 IDLE".into()),
                    });
                }
            }
        }

        let worker_res = worker.await;
        if unsupported || *cancel_rx.borrow() {
            return Ok(());
        }

        let detail = match worker_res {
            Ok(Ok(())) => Some("Connection closed; reconnecting".to_owned()),
            Ok(Err(e)) => Some(e),
            Err(join_err) => Some(format!("IDLE task error: {join_err}")),
        };
        if sink
            .add(IdlePushEventDto {
                account_id: account_id.clone(),
                folder_name: folder_name.clone(),
                event_kind: "reconnecting".into(),
                detail,
            })
            .is_err()
        {
            return Ok(());
        }

        let delay = idle_backoff_secs(attempt);
        attempt = attempt.saturating_add(1);
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(delay)) => {}
            _ = cancel_rx.changed() => return Ok(()),
        }
    }
}

/// Real-time 2-pass streaming IMAP sync pushing folders, sub-second headers (for either a time window
/// like 90 days or `0` = Entire Mailbox), and newest-first threat-scanned bodies via `StreamSink`.
pub async fn stream_sync_account_folder(
    account_id: String,
    folder_name: String,
    sync_window_days: u32,
    body_limit: u32,
    sink: StreamSink<SyncStreamEventDto>,
) -> Result<(), String> {
    let store = get_store()?;
    let accounts = store.list_accounts().map_err(|e| e.to_string())?;
    let acc = accounts
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| format!("Account not found: {account_id}"))?;
    let (imap_auth, _) = resolve_imap_and_smtp_auth(&store, &acc).await?;

    let folder_id = format!("{}:{}", acc.id, folder_name);
    let skip_header_uids = store
        .list_folder_all_uids(&folder_id)
        .unwrap_or_default();

    // One-time ultra-fast `(UID INTERNALDATE)` repair for already-cached rows created by earlier versions
    // where dateless emails (e.g. UniFi Access digests) had been stamped with `Utc::now()`.
    let repair_key = format!("date_repair_v1:{folder_id}");
    if !skip_header_uids.is_empty()
        && store.get_setting(&repair_key).ok().flatten().is_none()
    {
        let _ = sink.add(SyncStreamEventDto {
            event_kind: "status".into(),
            status_text: Some(format!("Repairing timestamps in {folder_name} via IMAP INTERNALDATE…")),
            message: None,
            folders_count: 0,
            headers_synced: 0,
            bodies_synced: 0,
            high_risk_flagged: 0,
        });
        let cached_uids: Vec<u32> = skip_header_uids.iter().copied().collect();
        if let Ok(uid_dates) = imap::fetch_uid_internal_dates(
            &acc.imap_host,
            acc.imap_port,
            &acc.username,
            &imap_auth,
            &folder_name,
            &cached_uids,
            acc.pinned_spki_sha256.clone(),
        )
        .await
        {
            let store_c = Arc::clone(&store);
            let folder_id_c = folder_id.clone();
            let repair_key_c = repair_key.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store_c.repair_folder_dates_from_internal_dates(&folder_id_c, &uid_dates);
                let _ = store_c.set_setting(&repair_key_c, "1");
            })
            .await;
        }
    }

    let skip_body_uids = store
        .list_folder_uids_with_body(&folder_id)
        .unwrap_or_default();
    let own_domain = acc
        .email
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default();
    let protected_domains = if own_domain.is_empty() {
        vec![]
    } else {
        vec![own_domain]
    };

    let (tx, mut rx) = tokio::sync::mpsc::channel(128);
    let host_s = acc.imap_host.clone();
    let port = acc.imap_port;
    let user_s = acc.username.clone();
    let folder_s = folder_name.clone();
    let pin = acc.pinned_spki_sha256.clone();

    let producer = tokio::spawn(async move {
        imap::stream_folder_sync(
            &host_s,
            port,
            &user_s,
            &imap_auth,
            &folder_s,
            sync_window_days,
            body_limit,
            skip_header_uids,
            skip_body_uids,
            pin,
            tx,
        )
        .await
    });

    let mut folders_count = 0u32;
    let mut headers_synced = 0u32;
    let mut bodies_synced = 0u32;
    let mut high_risk_flagged = 0u32;
    let mut last_status_sent = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .unwrap_or_else(std::time::Instant::now);

    while let Some(chunk) = rx.recv().await {
        match chunk {
            ImapStreamChunk::Status(text) => {
                // Throttle progress text to ≤4 updates/sec so Flutter never churns on status ticks.
                if last_status_sent.elapsed() >= std::time::Duration::from_millis(250) {
                    last_status_sent = std::time::Instant::now();
                    let _ = sink.add(SyncStreamEventDto {
                        event_kind: "status".into(),
                        status_text: Some(text),
                        message: None,
                        folders_count,
                        headers_synced,
                        bodies_synced,
                        high_risk_flagged,
                    });
                }
            }
            ImapStreamChunk::Folders(folders) => {
                folders_count = folders.len() as u32;
                let store_c = Arc::clone(&store);
                let acc_id_c = acc.id.clone();
                let pruned = tokio::task::spawn_blocking(move || {
                    let mut live_names = Vec::with_capacity(folders.len());
                    for f in &folders {
                        let fid = format!("{}:{}", acc_id_c, f.imap_name);
                        let _ = store_c.upsert_folder(
                            &fid,
                            &acc_id_c,
                            &f.imap_name,
                            &f.display_name,
                            &f.role,
                            0,
                            0,
                        );
                        live_names.push(f.imap_name.clone());
                    }
                    store_c
                        .prune_missing_folders(&acc_id_c, &live_names)
                        .unwrap_or(0)
                })
                .await
                .unwrap_or(0);
                let status_text = if pruned > 0 {
                    format!("Synced {folders_count} folders (removed {pruned} deleted)")
                } else {
                    format!("Synced {folders_count} folders")
                };
                let _ = sink.add(SyncStreamEventDto {
                    event_kind: "folders".into(),
                    status_text: Some(status_text),
                    message: None,
                    folders_count,
                    headers_synced,
                    bodies_synced,
                    high_risk_flagged,
                });
            }
            ImapStreamChunk::FlagUpdates(updates) => {
                let store_c = Arc::clone(&store);
                let folder_id_c = folder_id.clone();
                let changed_rows = tokio::task::spawn_blocking(move || {
                    store_c
                        .sync_folder_flags_diff(&folder_id_c, &updates)
                        .unwrap_or_default()
                })
                .await
                .unwrap_or_default();
                for row in changed_rows {
                    let summary: MessageSummaryDto = row.into();
                    let _ = sink.add(SyncStreamEventDto {
                        event_kind: "message".into(),
                        status_text: None,
                        message: Some(summary),
                        folders_count,
                        headers_synced,
                        bodies_synced,
                        high_risk_flagged,
                    });
                }
            }
            ImapStreamChunk::HeaderMessage(raw) => {
                let store_c = Arc::clone(&store);
                let acc_c = acc.clone();
                let folder_name_c = folder_name.clone();
                let folder_id_c = folder_id.clone();
                let prot_c = protected_domains.clone();
                let res = tokio::task::spawn_blocking(move || {
                    ingest_raw_message(
                        &store_c,
                        &acc_c,
                        &folder_name_c,
                        &folder_id_c,
                        &prot_c,
                        &raw,
                        false,
                    )
                })
                .await;
                if let Ok(Ok((summary, _))) = res {
                    headers_synced += 1;
                    let _ = sink.add(SyncStreamEventDto {
                        event_kind: "message".into(),
                        status_text: None,
                        message: Some(summary),
                        folders_count,
                        headers_synced,
                        bodies_synced,
                        high_risk_flagged,
                    });
                }
            }
            ImapStreamChunk::FullMessage(raw) => {
                let store_c = Arc::clone(&store);
                let acc_c = acc.clone();
                let folder_name_c = folder_name.clone();
                let folder_id_c = folder_id.clone();
                let prot_c = protected_domains.clone();
                let res = tokio::task::spawn_blocking(move || {
                    ingest_raw_message(
                        &store_c,
                        &acc_c,
                        &folder_name_c,
                        &folder_id_c,
                        &prot_c,
                        &raw,
                        true,
                    )
                })
                .await;
                if let Ok(Ok((summary, high))) = res {
                    bodies_synced += 1;
                    if high {
                        high_risk_flagged += 1;
                    }
                    let _ = sink.add(SyncStreamEventDto {
                        event_kind: "message".into(),
                        status_text: None,
                        message: Some(summary),
                        folders_count,
                        headers_synced,
                        bodies_synced,
                        high_risk_flagged,
                    });
                }
            }
        }
    }

    match producer.await {
        Ok(Ok(())) => {
            let _ = sink.add(SyncStreamEventDto {
                event_kind: "done".into(),
                status_text: Some(format!(
                    "Synced {headers_synced} headers, scanned {bodies_synced} full messages ({high_risk_flagged} high-risk)"
                )),
                message: None,
                folders_count,
                headers_synced,
                bodies_synced,
                high_risk_flagged,
            });
            Ok(())
        }
        Ok(Err(err)) => {
            let _ = sink.add(SyncStreamEventDto {
                event_kind: "error".into(),
                status_text: Some(err.clone()),
                message: None,
                folders_count,
                headers_synced,
                bodies_synced,
                high_risk_flagged,
            });
            Err(err)
        }
        Err(join_err) => Err(format!("Sync task crashed: {join_err}")),
    }
}

/// High-speed server-side IMAP `UID SEARCH` for finding older messages outside the local sync
/// window on the fly, streaming headers live and caching them in SQLCipher so tapping any hit
/// downloads and threat-scans its full body immediately.
pub async fn stream_search_account_server(
    account_id: String,
    folder_name: String,
    query: String,
    limit: u32,
    sink: StreamSink<SyncStreamEventDto>,
) -> Result<(), String> {
    let store = get_store()?;
    let accounts = store.list_accounts().map_err(|e| e.to_string())?;
    let acc = accounts
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| format!("Account not found: {account_id}"))?;
    let (imap_auth, _) = resolve_imap_and_smtp_auth(&store, &acc).await?;

    let folder_id = format!("{}:{}", acc.id, folder_name);
    let display = folder_name
        .rsplit(['/', '.'])
        .next()
        .unwrap_or(&folder_name);
    let role = if folder_name.eq_ignore_ascii_case("INBOX") {
        "inbox"
    } else {
        "custom"
    };
    let _ = store.upsert_folder(&folder_id, &acc.id, &folder_name, display, role, 0, 0);

    let own_domain = acc
        .email
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default();
    let protected_domains = if own_domain.is_empty() {
        vec![]
    } else {
        vec![own_domain]
    };

    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let host_s = acc.imap_host.clone();
    let port = acc.imap_port;
    let user_s = acc.username.clone();
    let folder_s = folder_name.clone();
    let query_s = query.clone();
    let pin = acc.pinned_spki_sha256.clone();

    let producer = tokio::spawn(async move {
        imap::stream_server_search(
            &host_s,
            port,
            &user_s,
            &imap_auth,
            &folder_s,
            &query_s,
            limit,
            pin,
            tx,
        )
        .await
    });

    let mut headers_synced = 0u32;
    while let Some(chunk) = rx.recv().await {
        match chunk {
            ImapStreamChunk::Status(text) => {
                let _ = sink.add(SyncStreamEventDto {
                    event_kind: "status".into(),
                    status_text: Some(text),
                    message: None,
                    folders_count: 0,
                    headers_synced,
                    bodies_synced: 0,
                    high_risk_flagged: 0,
                });
            }
            ImapStreamChunk::HeaderMessage(raw) => {
                let store_c = Arc::clone(&store);
                let acc_c = acc.clone();
                let folder_name_c = folder_name.clone();
                let folder_id_c = folder_id.clone();
                let protected_c = protected_domains.clone();
                let ingested = tokio::task::spawn_blocking(move || {
                    ingest_raw_message(
                        &store_c,
                        &acc_c,
                        &folder_name_c,
                        &folder_id_c,
                        &protected_c,
                        &raw,
                        false,
                    )
                })
                .await
                .ok()
                .and_then(|r| r.ok());
                if let Some((summary, _)) = ingested {
                    headers_synced += 1;
                    let _ = sink.add(SyncStreamEventDto {
                        event_kind: "message".into(),
                        status_text: None,
                        message: Some(summary),
                        folders_count: 0,
                        headers_synced,
                        bodies_synced: 0,
                        high_risk_flagged: 0,
                    });
                }
            }
            _ => {}
        }
    }

    match producer.await {
        Ok(Ok(total_hits)) => {
            let _ = sink.add(SyncStreamEventDto {
                event_kind: "done".into(),
                status_text: Some(if total_hits > headers_synced as usize {
                    format!("Server search: showing {headers_synced} newest of {total_hits} matches in {folder_name}")
                } else {
                    format!("Server search: {total_hits} match(es) in {folder_name}")
                }),
                message: None,
                folders_count: 0,
                headers_synced,
                bodies_synced: 0,
                high_risk_flagged: 0,
            });
            Ok(())
        }
        Ok(Err(err)) => {
            let _ = sink.add(SyncStreamEventDto {
                event_kind: "error".into(),
                status_text: Some(err.clone()),
                message: None,
                folders_count: 0,
                headers_synced,
                bodies_synced: 0,
                high_risk_flagged: 0,
            });
            Err(err)
        }
        Err(join_err) => Err(format!("Server search task crashed: {join_err}")),
    }
}

/// On-demand full body fetch for a message tapped before Pass 2 finished downloading it.
pub async fn fetch_message_body_on_demand(message_id: String) -> Result<MessageDetailDto, String> {
    let store = get_store()?;
    let (account_id, folder_name, uid) = store
        .get_message_imap_locator(&message_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Message not found: {message_id}"))?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let (imap_auth, _) = resolve_imap_and_smtp_auth(&store, &acc).await?;

    let raw = imap::fetch_single_message_by_uid(
        &acc.imap_host,
        acc.imap_port,
        &acc.username,
        &imap_auth,
        &folder_name,
        uid,
        acc.pinned_spki_sha256.clone(),
    )
    .await?;

    let folder_id = format!("{}:{folder_name}", acc.id);
    let own_domain = acc
        .email
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default();
    let protected_domains = if own_domain.is_empty() {
        vec![]
    } else {
        vec![own_domain]
    };
    let store_c = Arc::clone(&store);
    let acc_c = acc.clone();
    let folder_name_c = folder_name.clone();
    let folder_id_c = folder_id.clone();
    let protected_c = protected_domains.clone();
    let msg_id_c = message_id.clone();
    tokio::task::spawn_blocking(move || -> Result<MessageDetailDto, String> {
        let _ = ingest_raw_message(
            &store_c,
            &acc_c,
            &folder_name_c,
            &folder_id_c,
            &protected_c,
            &raw,
            true,
        )?;
        get_message_detail(msg_id_c)
    })
    .await
    .map_err(|e| format!("Body ingest task crashed: {e}"))?
}

/// Resolve fresh IMAP/SMTP authentication for an account:
/// - For `oauth2` accounts, automatically refreshes expired access tokens via sealed `refresh_token`.
/// - Falls back cleanly to a stored App Password if present and `auth_method == "password"`.
async fn resolve_imap_and_smtp_auth(
    store: &EncryptedStore,
    acc: &AccountRecord,
) -> Result<(ImapAuth, SmtpAuth), String> {
    if acc.auth_method == "oauth2" && acc.has_oauth_tokens {
        let creds = store
            .get_oauth_credentials(&acc.id)
            .map_err(|e| e.to_string())?;
        let now = chrono::Utc::now().timestamp();
        let needs_refresh = creds.expires_at.map(|e| e <= now + 120).unwrap_or(false)
            || creds.access_token.is_none();

        let access = if needs_refresh {
            let refresh = creds
                .refresh_token
                .as_ref()
                .ok_or_else(|| "OAuth2 access token expired and no refresh token is stored — please sign in again".to_owned())?;
            let token_url = acc
                .oauth_token_url
                .as_deref()
                .ok_or_else(|| "Missing OAuth2 token URL on account".to_owned())?;
            let client_id = acc
                .oauth_client_id
                .as_deref()
                .ok_or_else(|| "Missing OAuth2 client ID on account".to_owned())?;
            let refreshed = oauth2::refresh_access_token(
                token_url,
                client_id,
                creds.client_secret.as_deref().map(|s| s.as_str()),
                refresh,
            )
            .await?;
            let rotated_rt = refreshed.refresh_token.is_some();
            store
                .update_oauth_tokens(
                    &acc.id,
                    &refreshed.access_token,
                    refreshed.refresh_token.as_deref(),
                    refreshed.expires_at_unix,
                )
                .map_err(|e| e.to_string())?;
            if rotated_rt {
                // Propagate rotated external OAuth2 refresh tokens to other devices if E2EE Account Sync is active.
                if let Some(meta) = account_sync::load_local_sync_meta(store) {
                    if meta.hub_account_id != acc.id
                        && !meta.hub_email.eq_ignore_ascii_case(acc.email.trim())
                    {
                        let hub_id = meta.hub_account_id;
                        tokio::spawn(async move {
                            let _ = sync_account_vault_now(
                                Some(hub_id),
                                "Token Rotation Sync".to_owned(),
                            )
                            .await;
                        });
                    }
                }
            }
            refreshed.access_token
        } else {
            creds
                .access_token
                .ok_or_else(|| "Missing sealed OAuth2 access token".to_owned())?
                .to_string()
        };

        return Ok((
            ImapAuth::OAuth2 {
                access_token: access.clone(),
                mechanism: acc.oauth_sasl_mechanism.clone(),
            },
            SmtpAuth::OAuth2 {
                access_token: access,
            },
        ));
    }

    let password = store
        .get_account_password(&acc.id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "No password / App Password or OAuth token stored for this account".to_owned())?;
    Ok((
        ImapAuth::Password(password.to_string()),
        SmtpAuth::Password(password.to_string()),
    ))
}

/// Sync live IMAP folders and newest messages for `account_id`, running every message through
/// MailMaster's bounded MIME parser, Safe AST sanitizer, threat engine, and encrypted vault!
pub async fn sync_account_folder(
    account_id: String,
    folder_name: String,
    limit: u32,
) -> Result<SyncOutcomeDto, String> {
    let store = get_store()?;
    let accounts = store.list_accounts().map_err(|e| e.to_string())?;
    let acc = accounts
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| format!("Account not found: {account_id}"))?;
    let (imap_auth, _) = resolve_imap_and_smtp_auth(&store, &acc).await?;

    let folder_id = format!("{}:{}", acc.id, folder_name);
    let skip_header_uids = store
        .list_folder_all_uids(&folder_id)
        .unwrap_or_default();
    let skip_body_uids = store
        .list_folder_uids_with_body(&folder_id)
        .unwrap_or_default();

    let (folders, raw_msgs, flag_updates) = imap::sync_folder_messages_incremental(
        &acc.imap_host,
        acc.imap_port,
        &acc.username,
        &imap_auth,
        &folder_name,
        limit,
        skip_header_uids,
        skip_body_uids,
        acc.pinned_spki_sha256.clone(),
    )
    .await?;

    let own_domain = acc
        .email
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default();
    let protected_domains = if own_domain.is_empty() {
        vec![]
    } else {
        vec![own_domain]
    };

    let folders_len = folders.len() as u32;
    let store_c = Arc::clone(&store);
    let folder_id_out = folder_id.clone();
    let (synced, high_risk_flagged) = tokio::task::spawn_blocking(move || -> Result<(u32, u32), String> {
        let mut live_names = Vec::with_capacity(folders.len());
        for f in &folders {
            let fid = format!("{}:{}", acc.id, f.imap_name);
            store_c
                .upsert_folder(&fid, &acc.id, &f.imap_name, &f.display_name, &f.role, 0, 0)
                .map_err(|e| e.to_string())?;
            live_names.push(f.imap_name.clone());
        }
        let _ = store_c.prune_missing_folders(&acc.id, &live_names);
        let _ = store_c.sync_folder_flags_diff(&folder_id, &flag_updates);

        let mut high_risk_flagged = 0u32;
        let mut synced = 0u32;
        for raw in &raw_msgs {
            if let Ok((_summary, is_high)) = ingest_raw_message(
                &store_c,
                &acc,
                &folder_name,
                &folder_id,
                &protected_domains,
                raw,
                true,
            ) {
                if is_high {
                    high_risk_flagged += 1;
                }
                synced += 1;
            }
        }
        Ok((synced, high_risk_flagged))
    })
    .await
    .map_err(|e| format!("Background sync task crashed: {e}"))??;

    Ok(SyncOutcomeDto {
        folders_synced: folders_len,
        messages_synced: synced,
        high_risk_flagged,
        inbox_folder_id: folder_id_out,
    })
}

/// List already-detected threats (`critical`, `high`, `medium`) across all folders on `account_id`
/// from encrypted SQLCipher storage (highest severity first, then newest first).
pub fn list_account_threats(
    account_id: String,
    include_junk_and_trash: bool,
    limit: u32,
) -> Result<Vec<AccountThreatHitDto>, String> {
    let store = get_store()?;
    let rows = store
        .list_account_flagged_threats(&account_id, include_junk_and_trash, limit as usize)
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(Into::into).collect())
}

/// Stream a real full-account security threat scan across every selected IMAP folder on `account_id`.
///
/// - Phase 1: Re-analyzes already-cached encrypted `.eml` blobs locally (zero network cost).
/// - Phase 2: Streams every remaining message on the IMAP server (`window_days == 0` = all time)
///   through MailMaster's Rust MIME + security threat engine, persisting flagged threats into
///   SQLCipher so they can be inspected, reported as spam, or deleted in 1 click without bloating
///   local storage with safe historical mail.
/// - Phase 3 (Smart Hybrid mode): Automatically deep-fetches full bodies + attachments for
///   header-flagged hits to inspect deceptive links, HTML XSS/forms, and risky attachments.
pub async fn stream_scan_account_threats(
    account_id: String,
    single_folder: Option<String>,
    include_junk_and_trash: bool,
    window_days: u32,
    deep_body_scan: bool,
    sink: StreamSink<ThreatScanEventDto>,
) -> Result<(), String> {
    let store = get_store()?;
    let accounts = store.list_accounts().map_err(|e| e.to_string())?;
    let acc = accounts
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| format!("Account not found: {account_id}"))?;
    let (imap_auth, _) = resolve_imap_and_smtp_auth(&store, &acc).await?;

    let own_domain = acc
        .email
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default();
    let protected_domains = if own_domain.is_empty() {
        vec![]
    } else {
        vec![own_domain]
    };

    let since_unix = if window_days > 0 {
        Some(chrono::Utc::now().timestamp() - (window_days as i64 * 86_400))
    } else {
        None
    };

    let mut scanned_count = 0u32;
    let mut total_discovered = 0u32;
    let mut folders_done = 0u32;
    let mut folders_total = 0u32;
    let mut current_folder: Option<String> = None;
    let mut critical_count = 0u32;
    let mut high_count = 0u32;
    let mut medium_count = 0u32;
    let mut safe_low_count = 0u32;
    let mut hit_levels: HashMap<String, String> = HashMap::new();
    let mut skip_uids_by_folder: HashMap<String, std::collections::HashSet<u32>> = HashMap::new();
    let mut pending_deep_uids: HashMap<String, (String, String, Vec<u32>)> = HashMap::new();

    let mut record_level = |msg_id: &str,
                            level: &str,
                            crit: &mut u32,
                            high: &mut u32,
                            med: &mut u32,
                            safe_low: &mut u32| {
        if let Some(prev) = hit_levels.insert(msg_id.to_owned(), level.to_owned()) {
            match prev.as_str() {
                "critical" => *crit = crit.saturating_sub(1),
                "high" => *high = high.saturating_sub(1),
                "medium" => *med = med.saturating_sub(1),
                _ => *safe_low = safe_low.saturating_sub(1),
            }
        }
        match level {
            "critical" => *crit += 1,
            "high" => *high += 1,
            "medium" => *med += 1,
            _ => *safe_low += 1,
        }
    };

    // Phase 1: Re-scan already-cached encrypted raw `.eml` blobs locally (instant, full body + attachments).
    let cached_blobs = store
        .list_account_cached_raw_blobs(
            &acc.id,
            single_folder.as_deref(),
            include_junk_and_trash,
            since_unix,
        )
        .unwrap_or_default();
    if !cached_blobs.is_empty() {
        total_discovered += cached_blobs.len() as u32;
        let _ = sink.add(ThreatScanEventDto {
            event_kind: "status".into(),
            status_text: Some(format!(
                "Re-analyzing {} locally cached encrypted messages…",
                cached_blobs.len()
            )),
            current_folder: Some("Local Vault".into()),
            folders_done,
            folders_total,
            scanned_count,
            total_discovered,
            critical_count,
            high_count,
            medium_count,
            safe_low_count,
            hit: None,
        });

        for row in cached_blobs {
            let Ok(raw_bytes) = store.read_quarantine_blob(&row.raw_eml_blob_id, "raw_eml") else {
                continue;
            };
            let raw = FetchedRawMessage {
                uid: row.imap_uid,
                is_read: row.is_read,
                is_flagged: row.is_starred,
                internal_date_unix: if row.date_unix > 0 { Some(row.date_unix) } else { None },
                raw_rfc822: raw_bytes.to_vec(),
            };
            let Ok(parsed) = parse_email_bounded(&raw.raw_rfc822) else {
                continue;
            };
            let from_addr = parsed.from.first().map(|a| a.address.as_str()).unwrap_or("");
            let known = store.is_known_contact(from_addr).unwrap_or(false);
            let outbound = core_security::is_outbound_folder(
                Some(&row.folder_role),
                Some(&row.folder_imap_name),
            );
            let report = analyze_message(
                &parsed,
                acc.trusted_authserv_id.as_deref(),
                known,
                &protected_domains,
                Some(&acc.email),
                outbound,
            );
            let lvl = report.overall_level.as_str().to_owned();
            skip_uids_by_folder
                .entry(row.folder_imap_name.clone())
                .or_default()
                .insert(row.imap_uid);
            scanned_count += 1;
            record_level(
                &row.message_id,
                &lvl,
                &mut critical_count,
                &mut high_count,
                &mut medium_count,
                &mut safe_low_count,
            );

            // Refresh stored threat metadata (preserving existing encrypted blob ID so empty-body attachments update too).
            let _ = ingest_raw_message_with_existing_blob(
                &store,
                &acc,
                &row.folder_imap_name,
                &row.folder_id,
                &protected_domains,
                &raw,
                false,
                Some(&row.raw_eml_blob_id),
            );

            if report.overall_level >= core_security::ThreatLevel::Medium {
                let from_disp = parsed
                    .from
                    .first()
                    .map(|a| a.display_name.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(from_addr)
                    .to_owned();
                let finding_titles: Vec<String> = report
                    .findings
                    .iter()
                    .map(|f| f.title.clone())
                    .take(4)
                    .collect();
                let hit = AccountThreatHitDto {
                    message_id: row.message_id,
                    account_id: acc.id.clone(),
                    folder_id: row.folder_id,
                    folder_imap_name: row.folder_imap_name,
                    folder_display_name: row.folder_display_name,
                    folder_role: row.folder_role,
                    imap_uid: row.imap_uid,
                    subject: parsed.subject,
                    from_display: from_disp,
                    from_address: from_addr.to_owned(),
                    date_unix: row.date_unix,
                    snippet: parsed.snippet,
                    threat_level: lvl,
                    rspamd_score: report.rspamd.as_ref().map(|r| r.score),
                    has_attachments: !parsed.attachments.is_empty(),
                    finding_titles,
                    is_deep_scanned: true,
                };
                if sink
                    .add(ThreatScanEventDto {
                        event_kind: "hit".into(),
                        status_text: None,
                        current_folder: Some("Local Vault".into()),
                        folders_done,
                        folders_total,
                        scanned_count,
                        total_discovered,
                        critical_count,
                        high_count,
                        medium_count,
                        safe_low_count,
                        hit: Some(hit),
                    })
                    .is_err()
                {
                    return Ok(());
                }
            }
        }
    }

    // Phase 2: Stream every remaining message across all selected IMAP folders on the server.
    let (tx, mut rx) = tokio::sync::mpsc::channel(128);
    let host_s = acc.imap_host.clone();
    let port = acc.imap_port;
    let user_s = acc.username.clone();
    let imap_auth_p = imap_auth.clone();
    let single_folder_p = single_folder.clone();
    let pin_p = acc.pinned_spki_sha256.clone();

    let producer = tokio::spawn(async move {
        imap::stream_account_threat_scan(
            &host_s,
            port,
            &user_s,
            &imap_auth_p,
            single_folder_p.as_deref(),
            include_junk_and_trash,
            window_days,
            deep_body_scan,
            skip_uids_by_folder,
            pin_p,
            tx,
        )
        .await
    });

    let mut cancelled = false;
    while let Some(chunk) = rx.recv().await {
        match chunk {
            ThreatScanChunk::Status(text) => {
                if sink
                    .add(ThreatScanEventDto {
                        event_kind: "status".into(),
                        status_text: Some(text),
                        current_folder: current_folder.clone(),
                        folders_done,
                        folders_total,
                        scanned_count,
                        total_discovered,
                        critical_count,
                        high_count,
                        medium_count,
                        safe_low_count,
                        hit: None,
                    })
                    .is_err()
                {
                    cancelled = true;
                    break;
                }
            }
            ThreatScanChunk::Folders(folders) => {
                let mut live_names = Vec::with_capacity(folders.len());
                for f in &folders {
                    let fid = format!("{}:{}", acc.id, f.imap_name);
                    let _ = store.upsert_folder(
                        &fid,
                        &acc.id,
                        &f.imap_name,
                        &f.display_name,
                        &f.role,
                        0,
                        0,
                    );
                    live_names.push(f.imap_name.clone());
                }
                let _ = store.prune_missing_folders(&acc.id, &live_names);
            }
            ThreatScanChunk::FolderStarted {
                folder_name,
                folder_display_name,
                folder_role: _,
                folder_index,
                total_folders: tf,
                total_messages,
            } => {
                folders_total = tf;
                folders_done = folder_index.saturating_sub(1);
                total_discovered += total_messages;
                current_folder = Some(folder_display_name.clone());
                if sink
                    .add(ThreatScanEventDto {
                        event_kind: "folder".into(),
                        status_text: Some(format!(
                            "Scanning {folder_display_name} ({folder_index}/{tf} — {total_messages} messages)…"
                        )),
                        current_folder: Some(folder_name),
                        folders_done: folder_index,
                        folders_total: tf,
                        scanned_count,
                        total_discovered,
                        critical_count,
                        high_count,
                        medium_count,
                        safe_low_count,
                        hit: None,
                    })
                    .is_err()
                {
                    cancelled = true;
                    break;
                }
            }
            ThreatScanChunk::Message {
                folder_name,
                folder_display_name,
                folder_role,
                raw,
                is_full_body,
            } => {
                let Ok(parsed) = parse_email_bounded(&raw.raw_rfc822) else {
                    continue;
                };
                let from_addr = parsed.from.first().map(|a| a.address.as_str()).unwrap_or("");
                let known = store.is_known_contact(from_addr).unwrap_or(false);
                let outbound = core_security::is_outbound_folder(
                    Some(&folder_role),
                    Some(&folder_name),
                );
                let report = analyze_message(
                    &parsed,
                    acc.trusted_authserv_id.as_deref(),
                    known,
                    &protected_domains,
                    Some(&acc.email),
                    outbound,
                );
                let lvl = report.overall_level.as_str().to_owned();
                let folder_id = format!("{}:{folder_name}", acc.id);
                let msg_id = format!("{}:{folder_name}:{}", acc.id, raw.uid);
                scanned_count += 1;
                record_level(
                    &msg_id,
                    &lvl,
                    &mut critical_count,
                    &mut high_count,
                    &mut medium_count,
                    &mut safe_low_count,
                );

                if report.overall_level >= core_security::ThreatLevel::Medium {
                    // Persist flagged message into SQLCipher so Inspect / Spam / Delete work immediately.
                    if let Ok((summary, _)) = ingest_raw_message(
                        &store,
                        &acc,
                        &folder_name,
                        &folder_id,
                        &protected_domains,
                        &raw,
                        is_full_body,
                    ) {
                        if !is_full_body && !deep_body_scan {
                            let entry = pending_deep_uids
                                .entry(folder_name.clone())
                                .or_insert_with(|| {
                                    (folder_display_name.clone(), folder_role.clone(), Vec::new())
                                });
                            if entry.2.len() < 50 {
                                entry.2.push(raw.uid);
                            }
                        }
                        let finding_titles: Vec<String> = report
                            .findings
                            .iter()
                            .map(|f| f.title.clone())
                            .take(4)
                            .collect();
                        let hit = AccountThreatHitDto {
                            message_id: summary.id,
                            account_id: acc.id.clone(),
                            folder_id,
                            folder_imap_name: folder_name,
                            folder_display_name,
                            folder_role,
                            imap_uid: raw.uid,
                            subject: summary.subject,
                            from_display: summary.from_display,
                            from_address: summary.from_address,
                            date_unix: summary.date_unix,
                            snippet: summary.snippet,
                            threat_level: lvl,
                            rspamd_score: summary.rspamd_score,
                            has_attachments: summary.has_attachments,
                            finding_titles,
                            is_deep_scanned: is_full_body,
                        };
                        if sink
                            .add(ThreatScanEventDto {
                                event_kind: "hit".into(),
                                status_text: None,
                                current_folder: current_folder.clone(),
                                folders_done,
                                folders_total,
                                scanned_count,
                                total_discovered,
                                critical_count,
                                high_count,
                                medium_count,
                                safe_low_count,
                                hit: Some(hit),
                            })
                            .is_err()
                        {
                            cancelled = true;
                            break;
                        }
                    }
                } else if scanned_count % 25 == 0 {
                    if sink
                        .add(ThreatScanEventDto {
                            event_kind: "progress".into(),
                            status_text: None,
                            current_folder: current_folder.clone(),
                            folders_done,
                            folders_total,
                            scanned_count,
                            total_discovered,
                            critical_count,
                            high_count,
                            medium_count,
                            safe_low_count,
                            hit: None,
                        })
                        .is_err()
                    {
                        cancelled = true;
                        break;
                    }
                }
            }
        }
    }

    drop(rx);
    if !cancelled {
        match producer.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = sink.add(ThreatScanEventDto {
                    event_kind: "error".into(),
                    status_text: Some(e.clone()),
                    current_folder,
                    folders_done,
                    folders_total,
                    scanned_count,
                    total_discovered,
                    critical_count,
                    high_count,
                    medium_count,
                    safe_low_count,
                    hit: None,
                });
                return Err(e);
            }
            Err(e) => {
                let msg = format!("Threat scan task panicked: {e}");
                let _ = sink.add(ThreatScanEventDto {
                    event_kind: "error".into(),
                    status_text: Some(msg.clone()),
                    current_folder,
                    folders_done,
                    folders_total,
                    scanned_count,
                    total_discovered,
                    critical_count,
                    high_count,
                    medium_count,
                    safe_low_count,
                    hit: None,
                });
                return Err(msg);
            }
        }

        // Phase 3 (Smart Hybrid): Deep-inspect full bodies + attachments for header-flagged hits.
        if !deep_body_scan && !pending_deep_uids.is_empty() {
            let total_deep: usize = pending_deep_uids.values().map(|v| v.2.len()).sum();
            let _ = sink.add(ThreatScanEventDto {
                event_kind: "status".into(),
                status_text: Some(format!(
                    "Deep-inspecting links & attachments on {total_deep} flagged messages…"
                )),
                current_folder: Some("Deep Inspection".into()),
                folders_done: folders_total,
                folders_total,
                scanned_count,
                total_discovered,
                critical_count,
                high_count,
                medium_count,
                safe_low_count,
                hit: None,
            });

            for (folder_name, (folder_display_name, folder_role, uids)) in pending_deep_uids {
                let Ok(full_msgs) = imap::fetch_full_messages_by_uids(
                    &acc.imap_host,
                    acc.imap_port,
                    &acc.username,
                    &imap_auth,
                    &folder_name,
                    &uids,
                    acc.pinned_spki_sha256.clone(),
                )
                .await
                else {
                    continue;
                };
                let folder_id = format!("{}:{folder_name}", acc.id);
                for raw in full_msgs {
                    let Ok(parsed) = parse_email_bounded(&raw.raw_rfc822) else {
                        continue;
                    };
                    let from_addr = parsed.from.first().map(|a| a.address.as_str()).unwrap_or("");
                    let known = store.is_known_contact(from_addr).unwrap_or(false);
                    let outbound = core_security::is_outbound_folder(
                        Some(&folder_role),
                        Some(&folder_name),
                    );
                    let report = analyze_message(
                        &parsed,
                        acc.trusted_authserv_id.as_deref(),
                        known,
                        &protected_domains,
                        Some(&acc.email),
                        outbound,
                    );
                    let lvl = report.overall_level.as_str().to_owned();
                    let Ok((summary, _)) = ingest_raw_message(
                        &store,
                        &acc,
                        &folder_name,
                        &folder_id,
                        &protected_domains,
                        &raw,
                        true,
                    ) else {
                        continue;
                    };
                    record_level(
                        &summary.id,
                        &lvl,
                        &mut critical_count,
                        &mut high_count,
                        &mut medium_count,
                        &mut safe_low_count,
                    );
                    let finding_titles: Vec<String> = report
                        .findings
                        .iter()
                        .map(|f| f.title.clone())
                        .take(4)
                        .collect();
                    let hit = AccountThreatHitDto {
                        message_id: summary.id,
                        account_id: acc.id.clone(),
                        folder_id: folder_id.clone(),
                        folder_imap_name: folder_name.clone(),
                        folder_display_name: folder_display_name.clone(),
                        folder_role: folder_role.clone(),
                        imap_uid: raw.uid,
                        subject: summary.subject,
                        from_display: summary.from_display,
                        from_address: summary.from_address,
                        date_unix: summary.date_unix,
                        snippet: summary.snippet,
                        threat_level: lvl,
                        rspamd_score: summary.rspamd_score,
                        has_attachments: summary.has_attachments,
                        finding_titles,
                        is_deep_scanned: true,
                    };
                    if sink
                        .add(ThreatScanEventDto {
                            event_kind: "hit".into(),
                            status_text: None,
                            current_folder: Some(folder_display_name.clone()),
                            folders_done: folders_total,
                            folders_total,
                            scanned_count,
                            total_discovered,
                            critical_count,
                            high_count,
                            medium_count,
                            safe_low_count,
                            hit: Some(hit),
                        })
                        .is_err()
                    {
                        return Ok(());
                    }
                }
            }
        }

        let _ = sink.add(ThreatScanEventDto {
            event_kind: "done".into(),
            status_text: Some(format!(
                "Scanned {scanned_count} messages across {folders_total} folder(s): {critical_count} critical, {high_count} high, {medium_count} medium"
            )),
            current_folder: None,
            folders_done: folders_total,
            folders_total,
            scanned_count,
            total_discovered,
            critical_count,
            high_count,
            medium_count,
            safe_low_count,
            hit: None,
        });
    }

    Ok(())
}

pub fn list_folder_messages(folder_id: String, limit: u32) -> Result<Vec<MessageSummaryDto>, String> {
    let store = get_store()?;
    let mut rows = store
        .list_folder_messages(&folder_id, limit as usize)
        .map_err(|e| e.to_string())?;

    // Self-heal legacy cached internal Secure Mail Portal replies that were previously flagged
    // Critical (`SELF_SENDER_SPOOF` / `DISPLAY_NAME_SPOOF`) before `VERIFIED_PORTAL_REPLY` support.
    let stale_portal_ids: Vec<String> = rows
        .iter()
        .filter(|r| r.threat_level == "critical" && r.from_display.contains(" via "))
        .map(|r| r.id.clone())
        .collect();
    if !stale_portal_ids.is_empty() {
        let mut healed_any = false;
        if let Ok(accounts) = store.list_accounts() {
            for msg_id in stale_portal_ids {
                if let Ok(Some(detail)) = store.get_message_full_detail(&msg_id) {
                    if let Some(ref blob_id) = detail.raw_eml_blob_id {
                        if let (Ok(raw_bytes), Some(acc)) = (
                            store.read_quarantine_blob(blob_id, "raw_eml"),
                            accounts.iter().find(|a| a.id == detail.account_id),
                        ) {
                            let has_portal_hdr = raw_bytes
                                .windows(b"x-securemail-portal-reply".len())
                                .any(|w| w.eq_ignore_ascii_case(b"x-securemail-portal-reply"));
                            if !has_portal_hdr {
                                continue;
                            }
                            let folder_name = detail
                                .folder_id
                                .strip_prefix(&format!("{}:", acc.id))
                                .unwrap_or("INBOX")
                                .to_owned();
                            let own_domain = acc
                                .email
                                .rsplit_once('@')
                                .map(|(_, d)| d.to_ascii_lowercase())
                                .unwrap_or_default();
                            let protected_domains = if own_domain.is_empty() {
                                vec![]
                            } else {
                                vec![own_domain]
                            };
                            let raw = FetchedRawMessage {
                                uid: detail.imap_uid,
                                is_read: detail.is_read,
                                is_flagged: detail.is_starred,
                                internal_date_unix: None,
                                raw_rfc822: raw_bytes.to_vec(),
                            };
                            if ingest_raw_message_with_existing_blob(
                                &store,
                                acc,
                                &folder_name,
                                &detail.folder_id,
                                &protected_domains,
                                &raw,
                                false,
                                Some(blob_id),
                            )
                            .is_ok()
                            {
                                healed_any = true;
                            }
                        }
                    }
                }
            }
        }
        if healed_any {
            rows = store
                .list_folder_messages(&folder_id, limit as usize)
                .map_err(|e| e.to_string())?;
        }
    }

    Ok(rows.into_iter().map(Into::into).collect())
}

pub fn search_encrypted_messages(query: String, limit: u32) -> Result<Vec<MessageSummaryDto>, String> {
    let store = get_store()?;
    let rows = store
        .search_messages(&query, limit as usize)
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(Into::into).collect())
}

fn parse_email_addresses_json(json_str: &str) -> Vec<String> {
    serde_json::from_str::<Vec<core_mime::EmailAddress>>(json_str)
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.address)
        .filter(|a| !a.trim().is_empty())
        .collect()
}

pub fn get_message_detail(message_id: String) -> Result<MessageDetailDto, String> {
    let store = get_store()?;
    let mut row = store
        .get_message_full_detail(&message_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Message not found: {message_id}"))?;

    // Self-heal legacy cached messages whose encrypted full `.eml` blob is already on disk
    // but whose security report stayed stuck on a Pass-1 header-only `0 B` / unparsed TNEF stub,
    // whose SafeDocument AST predates v2 (which preserves exact inline image placement & linked images),
    // or whose Sent/Drafts copy still carries a legacy inbound spoofing/critical verdict.
    let folder_role = store.get_folder_role(&row.folder_id).ok().flatten();
    let folder_name_hint = row
        .folder_id
        .strip_prefix(&format!("{}:", row.account_id))
        .unwrap_or("INBOX");
    let outbound_stale_flag = core_security::is_outbound_folder(
        folder_role.as_deref(),
        Some(folder_name_hint),
    ) && (row.security_report_json.contains("\"overall_level\":\"critical\"")
        || row.security_report_json.contains("\"overall_level\":\"high\"")
        || row.security_report_json.contains("\"overall_level\":\"medium\"")
        || row.security_report_json.contains("SELF_SENDER_SPOOF")
        || row.security_report_json.contains("OWN_DOMAIN_SPOOF"));
    let portal_reply_stale_flag = row.from_display.contains(" via ")
        && !row.security_report_json.contains("VERIFIED_PORTAL_REPLY")
        && (row.security_report_json.contains("SELF_SENDER_SPOOF")
            || row.security_report_json.contains("DISPLAY_NAME_SPOOF"));
    let needs_local_reanalysis = row.raw_eml_blob_id.is_some()
        && (outbound_stale_flag
            || portal_reply_stale_flag
            || !row.safe_ast_json.contains("\"ast_version\":2")
            || row.security_report_json.contains("\"size_bytes\":0")
            || (row.security_report_json.contains("application/ms-tnef")
                && row.security_report_json.contains("\"detected_mime\":null")));
    if needs_local_reanalysis {
        if let Some(ref blob_id) = row.raw_eml_blob_id {
            if let Ok(raw_bytes) = store.read_quarantine_blob(blob_id, "raw_eml") {
                if let Ok(accounts) = store.list_accounts() {
                    if let Some(acc) = accounts.into_iter().find(|a| a.id == row.account_id) {
                        let folder_name = row
                            .folder_id
                            .strip_prefix(&format!("{}:", acc.id))
                            .unwrap_or("INBOX")
                            .to_owned();
                        let own_domain = acc
                            .email
                            .rsplit_once('@')
                            .map(|(_, d)| d.to_ascii_lowercase())
                            .unwrap_or_default();
                        let protected_domains = if own_domain.is_empty() {
                            vec![]
                        } else {
                            vec![own_domain]
                        };
                        let raw = FetchedRawMessage {
                            uid: row.imap_uid,
                            is_read: row.is_read,
                            is_flagged: row.is_starred,
                            internal_date_unix: None,
                            raw_rfc822: raw_bytes.to_vec(),
                        };
                        if ingest_raw_message_with_existing_blob(
                            &store,
                            &acc,
                            &folder_name,
                            &row.folder_id,
                            &protected_domains,
                            &raw,
                            false,
                            Some(blob_id),
                        )
                        .is_ok()
                        {
                            if let Ok(Some(refreshed)) = store.get_message_full_detail(&message_id) {
                                row = refreshed;
                            }
                        }
                    }
                }
            }
        }
    }

    let sender_images_allowed = store
        .is_sender_remote_images_allowed(&row.from_address)
        .unwrap_or(false);
    let has_raw_blob = row.raw_eml_blob_id.is_some();
    Ok(MessageDetailDto {
        id: row.id,
        account_id: row.account_id,
        folder_id: row.folder_id,
        imap_uid: row.imap_uid,
        subject: row.subject,
        from_display: row.from_display,
        from_address: row.from_address,
        reply_to: row.reply_to,
        to_addresses: parse_email_addresses_json(&row.to_json),
        cc_addresses: parse_email_addresses_json(&row.cc_json),
        body_text: row.body_text,
        safe_ast_json: row.safe_ast_json,
        security_report_json: row.security_report_json,
        is_read: row.is_read,
        is_starred: row.is_starred,
        sender_images_allowed,
        has_raw_blob,
    })
}

/// Check GitHub Releases (`suburbazine/MailMaster`) over TLS 1.3 for a newer official release.
pub async fn check_for_app_update() -> Result<AppUpdateInfoDto, String> {
    let current = env!("CARGO_PKG_VERSION");
    let info = updater::check_github_latest_release(current).await?;
    let dismissed = get_store()
        .ok()
        .and_then(|s| s.get_setting("dismissed_update_tag").ok().flatten())
        .unwrap_or_default();
    let is_dismissed = !dismissed.is_empty() && dismissed.eq_ignore_ascii_case(&info.latest_tag);
    Ok(AppUpdateInfoDto {
        current_version: info.current_version,
        latest_version: info.latest_version,
        latest_tag: info.latest_tag,
        update_available: info.update_available,
        is_dismissed,
        release_name: info.release_name,
        release_url: info.release_url,
        download_url: info.download_url,
        download_filename: info.download_filename,
        published_at: info.published_at,
        summary_markdown: info.summary_markdown,
    })
}

/// Dismiss the update notification banner for a specific release tag (e.g. `"v0.2.6"`).
/// Automatically shows again when a newer tag is published.
pub fn dismiss_app_update_tag(tag: String) -> Result<(), String> {
    let store = get_store()?;
    store
        .set_setting("dismissed_update_tag", tag.trim())
        .map_err(|e| e.to_string())
}

/// Allow or revoke automatic remote image loading for a specific sender email address.
pub fn set_sender_allow_remote_images(sender_email: String, allow: bool) -> Result<bool, String> {
    let store = get_store()?;
    store
        .set_sender_remote_images_allowed(&sender_email, allow)
        .map_err(|e| e.to_string())?;
    Ok(allow)
}

/// Privacy-preserving opt-in remote image fetch through Rust (no cookies, no Referer,
/// SSRF IP blocking, 10 MiB cap) + pure-Rust Image CDR PNG transcoding.
pub async fn fetch_remote_image_safe_png(url: String) -> Result<Vec<u8>, String> {
    let raw = remote_media::fetch_remote_image_safe(&url).await?;
    match cdr_transcode_image(&raw) {
        Ok(png) => Ok(png),
        Err(e) => Err(format!(
            "Remote image blocked by Rust CDR sanitizer (unsupported or malformed image): {e}"
        )),
    }
}

/// Load decrypted raw RFC 5322 bytes for `message_id` from `EncryptedBlobVault`,
/// fetching on demand from IMAP if the full message hasn't been cached yet.
async fn load_or_fetch_raw_eml(store: &EncryptedStore, message_id: &str) -> Result<Vec<u8>, String> {
    let row = store
        .get_message_full_detail(message_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Message not found: {message_id}"))?;
    if let Some(blob_id) = row.raw_eml_blob_id {
        if let Ok(bytes) = store.read_quarantine_blob(&blob_id, "raw_eml") {
            return Ok(bytes.to_vec());
        }
    }
    // Fetch full message on demand via IMAP and re-read its newly vaulted blob
    let _ = fetch_message_body_on_demand(message_id.to_owned()).await?;
    let updated = store
        .get_message_full_detail(message_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Message not found after fetch: {message_id}"))?;
    let blob_id = updated
        .raw_eml_blob_id
        .ok_or_else(|| "Full raw email payload is unavailable in local vault".to_owned())?;
    let bytes = store
        .read_quarantine_blob(&blob_id, "raw_eml")
        .map_err(|e| e.to_string())?;
    Ok(bytes.to_vec())
}

/// Extract an embedded `cid:` inline image from the message's encrypted raw EML and transcode via Rust CDR.
pub async fn get_inline_cid_image_png(
    message_id: String,
    content_id: String,
) -> Result<Vec<u8>, String> {
    let store = get_store()?;
    let raw = load_or_fetch_raw_eml(&store, &message_id).await?;
    let parsed = parse_email_bounded(&raw).map_err(|e| e.to_string())?;
    let target_cid = content_id
        .trim()
        .trim_start_matches("cid:")
        .trim_start_matches("CID:")
        .trim_matches(['<', '>'])
        .replace("%40", "@")
        .replace("%20", " ")
        .to_ascii_lowercase();

    let att = parsed
        .attachments
        .iter()
        .find(|a| {
            a.content_id
                .as_deref()
                .map(|c| {
                    let norm = c.trim().trim_matches(['<', '>']).to_ascii_lowercase();
                    norm == target_cid || norm.starts_with(&format!("{target_cid}@"))
                })
                .unwrap_or(false)
        })
        .or_else(|| {
            parsed
                .attachments
                .iter()
                .find(|a| a.filename.trim().eq_ignore_ascii_case(&target_cid))
        })
        .ok_or_else(|| format!("Inline image cid:{target_cid} not found in message"))?;

    cdr_transcode_image(&att.bytes).map_err(|e| format!("Inline image CDR failed: {e}"))
}

/// Safely preview an attachment inside MailMaster without writing untrusted bytes to disk:
/// - Images -> pure-Rust CDR transcoded PNG bytes
/// - Text/JSON/CSV/Log/ICS/VCF -> bounded UTF-8 text preview
/// - Other binary/PDF/Office -> metadata & risk report so UI can invoke safe OS export/open
pub async fn preview_message_attachment(
    message_id: String,
    attachment_index: u32,
) -> Result<AttachmentPreviewDto, String> {
    let store = get_store()?;
    let raw = load_or_fetch_raw_eml(&store, &message_id).await?;
    let parsed = parse_email_bounded(&raw).map_err(|e| e.to_string())?;
    let att = parsed
        .attachments
        .get(attachment_index as usize)
        .ok_or_else(|| format!("Attachment index {attachment_index} not found"))?;

    let rep = inspect_attachment(&att.filename, &att.declared_mime, &att.bytes);
    let mime = rep
        .detected_mime
        .clone()
        .unwrap_or_else(|| rep.declared_mime.clone());

    if rep.can_safe_preview_cdr {
        if let Ok(png) = cdr_transcode_image(&att.bytes) {
            return Ok(AttachmentPreviewDto {
                filename: rep.filename,
                mime_type: "image/png".into(),
                size_bytes: rep.size_bytes as u64,
                preview_kind: "image_png".into(),
                png_bytes: Some(png),
                text_content: None,
                risk_level: rep.risk_level.as_str().into(),
                blocked_by_default: rep.blocked_by_default,
                findings: rep.findings,
            });
        }
    }

    let lower = rep.filename.to_ascii_lowercase();
    let is_safe_text_ext = [
        ".txt", ".csv", ".tsv", ".json", ".log", ".md", ".xml", ".ics", ".vcf", ".yaml", ".yml",
        ".ini", ".conf",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext));
    let is_safe_text_mime = mime.starts_with("text/plain")
        || mime == "text/csv"
        || mime == "application/json"
        || mime == "text/calendar"
        || mime == "text/vcard";

    if !rep.blocked_by_default && (is_safe_text_ext || is_safe_text_mime) {
        let slice = &att.bytes[..att.bytes.len().min(128 * 1024)];
        let txt = String::from_utf8_lossy(slice).into_owned();
        return Ok(AttachmentPreviewDto {
            filename: rep.filename,
            mime_type: mime,
            size_bytes: rep.size_bytes as u64,
            preview_kind: "text".into(),
            png_bytes: None,
            text_content: Some(txt),
            risk_level: rep.risk_level.as_str().into(),
            blocked_by_default: rep.blocked_by_default,
            findings: rep.findings,
        });
    }

    Ok(AttachmentPreviewDto {
        filename: rep.filename,
        mime_type: mime,
        size_bytes: rep.size_bytes as u64,
        preview_kind: "binary".into(),
        png_bytes: None,
        text_content: None,
        risk_level: rep.risk_level.as_str().into(),
        blocked_by_default: rep.blocked_by_default,
        findings: rep.findings,
    })
}

fn sanitize_export_filename(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment.bin")
        .trim();
    let mut clean: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
        .take(120)
        .collect();
    clean = clean.trim_start_matches('.').trim().to_owned();
    if clean.is_empty() {
        "attachment.bin".into()
    } else {
        clean
    }
}

/// Safely export a decrypted attachment to `dest_dir` (applying Windows Mark-of-the-Web ADS)
/// so Android `FileProvider` or Windows Shell can open it. Blocks high-risk payloads unless
/// `allow_risky` is explicitly confirmed by the user.
pub async fn export_message_attachment(
    message_id: String,
    attachment_index: u32,
    dest_dir: String,
    allow_risky: bool,
) -> Result<ExportedAttachmentDto, String> {
    let store = get_store()?;
    let raw = load_or_fetch_raw_eml(&store, &message_id).await?;
    let parsed = parse_email_bounded(&raw).map_err(|e| e.to_string())?;
    let att = parsed
        .attachments
        .get(attachment_index as usize)
        .ok_or_else(|| format!("Attachment index {attachment_index} not found"))?;

    let rep = inspect_attachment(&att.filename, &att.declared_mime, &att.bytes);
    if rep.blocked_by_default && !allow_risky {
        return Err(format!(
            "Attachment blocked by MailMaster security policy ({}): {}",
            rep.risk_level.as_str().to_uppercase(),
            rep.findings.join("; ")
        ));
    }

    let safe_name = sanitize_export_filename(&rep.filename);
    let dir = PathBuf::from(&dest_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("Failed creating export directory: {e}"))?;

    let mut dest_path = dir.join(&safe_name);
    if dest_path.exists() {
        let stem = dest_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment");
        let ext = dest_path.extension().and_then(|e| e.to_str());
        let suffix = &Uuid::new_v4().to_string()[..6];
        dest_path = match ext {
            Some(e) => dir.join(format!("{stem}_{suffix}.{e}")),
            None => dir.join(format!("{stem}_{suffix}")),
        };
    }

    let origin = parsed
        .from
        .first()
        .map(|a| a.address.as_str())
        .unwrap_or("unknown");
    export_with_motw(&dest_path, &att.bytes, origin).map_err(|e| e.to_string())?;

    let mime = rep
        .detected_mime
        .unwrap_or_else(|| rep.declared_mime);
    Ok(ExportedAttachmentDto {
        file_path: dest_path.to_string_lossy().into_owned(),
        filename: dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&safe_name)
            .to_owned(),
        mime_type: mime,
        size_bytes: att.bytes.len() as u64,
        motw_tagged: cfg!(windows),
    })
}

/// Group selected message IDs by their IMAP folder name and return `(folder_name, Vec<(msg_id, uid)>)`.
fn group_messages_by_folder(
    store: &EncryptedStore,
    message_ids: &[String],
) -> Result<HashMap<String, Vec<(String, u32)>>, String> {
    let locators = store
        .get_messages_imap_locators(message_ids)
        .map_err(|e| e.to_string())?;
    let mut grouped: HashMap<String, Vec<(String, u32)>> = HashMap::new();
    for (id, folder_name, uid) in locators {
        grouped.entry(folder_name).or_default().push((id, uid));
    }
    Ok(grouped)
}

/// Move one or more messages to `target_folder_imap_name` on the live IMAP server and update local vault.
pub async fn move_messages_to_folder(
    account_id: String,
    message_ids: Vec<String>,
    target_folder_imap_name: String,
) -> Result<u32, String> {
    move_messages_to_folder_internal(account_id, message_ids, target_folder_imap_name, 0).await
}

async fn move_messages_to_folder_internal(
    account_id: String,
    message_ids: Vec<String>,
    target_folder_imap_name: String,
    spam_burst_level: u32,
) -> Result<u32, String> {
    if message_ids.is_empty() {
        return Ok(0);
    }
    let store = get_store()?;
    let (acc, grouped) = {
        let store_bg = Arc::clone(&store);
        let acc_id = account_id.clone();
        let ids_bg = message_ids.clone();
        tokio::task::spawn_blocking(move || -> Result<(AccountRecord, HashMap<String, Vec<(String, u32)>>), String> {
            let acc = store_bg
                .list_accounts()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|a| a.id == acc_id)
                .ok_or_else(|| "Account not found".to_owned())?;
            let grouped = group_messages_by_folder(&store_bg, &ids_bg)?;
            Ok((acc, grouped))
        })
        .await
        .map_err(|e| format!("Bulk move preparation task failed: {e}"))??
    };

    let is_live = acc.has_oauth_tokens || acc.imap_host != "mail.example.com";
    let imap_auth = if is_live {
        Some(resolve_imap_and_smtp_auth(&store, &acc).await?.0)
    } else {
        None
    };

    let mut moved_total = 0u32;
    let mut moved_ids = Vec::new();
    for (src_folder, items) in grouped {
        if src_folder.eq_ignore_ascii_case(&target_folder_imap_name) {
            continue;
        }
        let uids: Vec<u32> = items.iter().map(|(_, u)| *u).collect();
        if let Some(ref auth) = imap_auth {
            imap::move_messages_by_uid_with_backoff(
                &acc.imap_host,
                acc.imap_port,
                &acc.username,
                auth,
                &src_folder,
                &target_folder_imap_name,
                &uids,
                acc.pinned_spki_sha256.clone(),
                spam_burst_level,
            )
            .await?;
        }
        moved_total += uids.len() as u32;
        moved_ids.extend(items.into_iter().map(|(id, _)| id));
    }

    if !moved_ids.is_empty() {
        let store_bg = Arc::clone(&store);
        tokio::task::spawn_blocking(move || {
            store_bg
                .delete_local_messages(&moved_ids)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("Local delete task failed: {e}"))??;
    }
    Ok(moved_total)
}

/// Report message(s) as spam by moving them to the account's real Junk/Spam IMAP folder
/// (`[Gmail]/Spam` on Gmail, `Junk` on Mailcow -> Rspamd `learn_spam`), plus any opt-in
/// external feedback configured in `SpamReportConfig`.
pub async fn report_messages_as_spam(
    account_id: String,
    message_ids: Vec<String>,
) -> Result<String, String> {
    report_messages_as_spam_with_options(account_id, message_ids, "none".into(), None).await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpamReportConfigDto {
    pub spamcop_enabled: bool,
    pub spamcop_submit_email: String,
    pub arf_enabled: bool,
    pub arf_recipient_email: String,
    pub arf_redact_recipient: bool,
    pub abuseipdb_enabled: bool,
    pub has_abuseipdb_api_key: bool,
    pub auto_report_on_spam: bool,
}

const SPAM_REPORT_CONFIG_KEY: &str = "spam_report_config_v1";
const ABUSEIPDB_KEY_SETTING: &str = "sealed_abuseipdb_api_key";

fn load_spam_report_config_internal(store: &EncryptedStore) -> SpamReportConfig {
    store
        .get_setting(SPAM_REPORT_CONFIG_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<SpamReportConfig>(&raw).ok())
        .unwrap_or_default()
}

pub fn get_spam_report_config() -> Result<SpamReportConfigDto, String> {
    let store = get_store()?;
    let cfg = load_spam_report_config_internal(&store);
    let has_key = store
        .get_sealed_setting(ABUSEIPDB_KEY_SETTING)
        .map_err(|e| e.to_string())?
        .is_some();
    Ok(SpamReportConfigDto {
        spamcop_enabled: cfg.spamcop_enabled,
        spamcop_submit_email: cfg.spamcop_submit_email,
        arf_enabled: cfg.arf_enabled,
        arf_recipient_email: cfg.arf_recipient_email,
        arf_redact_recipient: cfg.arf_redact_recipient,
        abuseipdb_enabled: cfg.abuseipdb_enabled,
        has_abuseipdb_api_key: has_key,
        auto_report_on_spam: cfg.auto_report_on_spam,
    })
}

/// Save opt-in SpamCop, RFC 5965 ARF, and AbuseIPDB settings into SQLCipher.
/// AbuseIPDB API key is sealed with XChaCha20-Poly1305 and never returned to Flutter.
pub fn save_spam_report_config(
    config: SpamReportConfigDto,
    abuseipdb_api_key: Option<String>,
    clear_abuseipdb_key: bool,
) -> Result<SpamReportConfigDto, String> {
    let store = get_store()?;
    let clean_sc = config.spamcop_submit_email.trim().to_owned();
    let clean_arf = config.arf_recipient_email.trim().to_owned();
    if config.spamcop_enabled && !clean_sc.contains('@') {
        return Err("Enter a valid SpamCop submit address (e.g. submit.<id>@spam.spamcop.net)".into());
    }
    if config.arf_enabled && !clean_arf.contains('@') {
        return Err("Enter a valid ARF abuse reporting email address".into());
    }
    let stored = SpamReportConfig {
        spamcop_enabled: config.spamcop_enabled,
        spamcop_submit_email: clean_sc,
        arf_enabled: config.arf_enabled,
        arf_recipient_email: clean_arf,
        arf_redact_recipient: config.arf_redact_recipient,
        abuseipdb_enabled: config.abuseipdb_enabled,
        auto_report_on_spam: config.auto_report_on_spam,
    };
    let json = serde_json::to_string(&stored).map_err(|e| e.to_string())?;
    store
        .set_setting(SPAM_REPORT_CONFIG_KEY, &json)
        .map_err(|e| e.to_string())?;
    if clear_abuseipdb_key {
        store
            .set_sealed_setting(ABUSEIPDB_KEY_SETTING, "")
            .map_err(|e| e.to_string())?;
    } else if let Some(key) = abuseipdb_api_key.filter(|k| !k.trim().is_empty()) {
        store
            .set_sealed_setting(ABUSEIPDB_KEY_SETTING, &key)
            .map_err(|e| e.to_string())?;
    }
    get_spam_report_config()
}

/// Full spam reporting pipeline:
/// 1. Resolves the true provider spam folder (`[Gmail]/Spam` on Gmail, `Junk` on Mailcow/IMAP).
/// 2. Optionally dispatches opt-in external feedback (SpamCop `message/rfc822`, RFC 5965 ARF,
///    and/or AbuseIPDB public IP report) using verbatim `.eml` bytes from `EncryptedBlobVault`.
/// 3. Moves message(s) via IMAP `UID MOVE` (triggering Gmail spam training / Mailcow Rspamd `learn_spam`).
/// 4. Optionally blocks the sender (`block_mode = "sender"`), domain (`"domain"`), or
///    server-wide Mailcow domain policy (`"domain_server_wide"`), falling back to a local auto-spam rule.
pub async fn report_messages_as_spam_with_options(
    account_id: String,
    message_ids: Vec<String>,
    block_mode: String,
    send_external_reports: Option<bool>,
) -> Result<String, String> {
    const MAX_EXTERNAL_REPORTS: usize = 10;
    const MAX_SERVER_BLOCK_POLICIES: usize = 150;
    const MAILCOW_POLICY_CONCURRENCY: usize = 4;

    if message_ids.is_empty() {
        return Ok("No messages selected".into());
    }
    let store = get_store()?;

    // Offload initial metadata & config reads to a blocking worker thread so the Tokio runtime
    // stays responsive even when 500–5,000+ messages are selected at once.
    let (acc, folders, cfg, meta_rows) = {
        let store_bg = Arc::clone(&store);
        let acc_id = account_id.clone();
        let ids_bg = message_ids.clone();
        tokio::task::spawn_blocking(move || {
            let acc = find_account_record(&store_bg, &acc_id)?;
            let folders = store_bg.list_folders(&acc_id).map_err(|e| e.to_string())?;
            let cfg = load_spam_report_config_internal(&store_bg);
            let meta_rows = store_bg
                .list_messages_spam_metadata(&ids_bg)
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((acc, folders, cfg, meta_rows))
        })
        .await
        .map_err(|e| format!("Spam metadata lookup failed: {e}"))??
    };

    let is_gmail = acc.account_kind == "oauth_google"
        || acc.imap_host.to_ascii_lowercase().contains("gmail.com");

    let junk_folder = folders
        .iter()
        .find(|f| f.role == "junk")
        .or_else(|| {
            folders.iter().find(|f| {
                let l = f.imap_name.to_ascii_lowercase();
                l.contains("spam") || l.contains("junk")
            })
        })
        .map(|f| f.imap_name.clone())
        .unwrap_or_else(|| {
            if is_gmail {
                "[Gmail]/Spam".into()
            } else {
                "Junk".into()
            }
        });

    let do_external = send_external_reports.unwrap_or(cfg.auto_report_on_spam)
        && (cfg.spamcop_enabled || cfg.arf_enabled || cfg.abuseipdb_enabled);

    // Collect raw .eml snapshots ONLY for the newest MAX_EXTERNAL_REPORTS (10) messages BEFORE
    // moving (since UIDs change after UID MOVE). Never fetch 600+ bodies sequentially when only
    // 10 external reports are ever dispatched!
    struct ExternalSpamSnapshot {
        from_addr: String,
        subject: String,
        threat_level: String,
        auth_summary: Option<String>,
        raw_eml: Vec<u8>,
    }
    let mut external_snapshots = Vec::new();
    if do_external {
        for row in meta_rows.iter().take(MAX_EXTERNAL_REPORTS) {
            let mut blob_id = row.raw_eml_blob_id.clone();
            if blob_id.is_none() {
                if tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    fetch_message_body_on_demand(row.id.clone()),
                )
                .await
                .is_ok()
                {
                    let store_bg = Arc::clone(&store);
                    let mid = row.id.clone();
                    if let Ok(Ok(Some((_, refreshed_blob)))) = tokio::task::spawn_blocking(move || {
                        store_bg.get_message_reply_metadata(&mid)
                    })
                    .await
                    {
                        blob_id = refreshed_blob;
                    }
                }
            }
            let Some(bid) = blob_id else {
                continue;
            };
            let raw_eml_opt = {
                let store_bg = Arc::clone(&store);
                tokio::task::spawn_blocking(move || {
                    store_bg
                        .read_quarantine_blob(&bid, "raw_eml")
                        .ok()
                        .map(|z| z.to_vec())
                })
                .await
                .ok()
                .flatten()
            };
            let Some(raw_eml) = raw_eml_opt else {
                continue;
            };
            let sec: serde_json::Value =
                serde_json::from_str(&row.security_report_json).unwrap_or_default();
            let threat_level = sec
                .get("overall_level")
                .and_then(|v| v.as_str())
                .unwrap_or("medium")
                .to_owned();
            let auth_summary = sec.get("auth").map(|a| {
                format!(
                    "spf={} dkim={} dmarc={}",
                    a.get("spf").and_then(|v| v.as_str()).unwrap_or("none"),
                    a.get("dkim").and_then(|v| v.as_str()).unwrap_or("none"),
                    a.get("dmarc").and_then(|v| v.as_str()).unwrap_or("none")
                )
            });
            external_snapshots.push(ExternalSpamSnapshot {
                from_addr: row.from_address.clone(),
                subject: row.subject.clone(),
                threat_level,
                auth_summary,
                raw_eml,
            });
        }
    }

    // Apply per-account exponential pacing when back-to-back bulk spam reports happen
    // within 5 minutes so rapid consecutive waves never saturate server Rspamd training.
    let (cooldown_secs, burst_level) = reserve_spam_burst_pacing(&account_id, message_ids.len());
    if cooldown_secs > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(cooldown_secs)).await;
    }

    // 1. Move to provider's real Junk/Spam folder (chunked IMAP UID MOVE + batched indexed FTS/SQL delete)
    let moved = move_messages_to_folder_internal(
        account_id.clone(),
        message_ids,
        junk_folder.clone(),
        burst_level,
    )
    .await?;
    let mut notes = vec![format!(
        "Moved {moved} message(s) to {junk_folder} ({})",
        if is_gmail { "Gmail Spam training" } else { "server Rspamd/Junk training" }
    )];
    if cooldown_secs > 0 {
        notes.push(format!("Paced with {cooldown_secs}s back-to-back cooldown"));
    }

    // 2. Optional Block Sender / Block Domain (Mailcow server-side policy + local auto-spam rule)
    let norm_block = block_mode.trim().to_ascii_lowercase();
    if matches!(norm_block.as_str(), "sender" | "domain" | "domain_server_wide") {
        let mut patterns = std::collections::BTreeSet::new();
        let own_email_lower = acc.email.to_ascii_lowercase();
        for row in &meta_rows {
            let sender = row.from_address.trim().to_ascii_lowercase();
            if !sender.contains('@') || sender == own_email_lower {
                continue;
            }
            if norm_block == "sender" {
                patterns.insert(sender);
            } else if let Some((_, dom)) = sender.split_once('@') {
                if !dom.is_empty() && !own_email_lower.ends_with(&format!("@{dom}")) {
                    patterns.insert(format!("*@{dom}"));
                }
            }
        }

        // 2a. Batch-create any missing local auto-spam rules in ONE SQLCipher transaction
        let patterns_vec: Vec<String> = patterns.iter().cloned().collect();
        let rule_blocked = {
            let store_bg = Arc::clone(&store);
            let acc_id = account_id.clone();
            let pats_bg = patterns_vec.clone();
            tokio::task::spawn_blocking(move || -> usize {
                let existing_rules = store_bg.list_mail_rules(&acc_id).unwrap_or_default();
                let existing_matches: std::collections::HashSet<String> = existing_rules
                    .into_iter()
                    .filter(|r| r.action_mark_spam)
                    .map(|r| r.match_from.to_ascii_lowercase())
                    .collect();
                let mut to_insert = Vec::new();
                for pat in &pats_bg {
                    let rule_match = pat.trim_start_matches('*').to_owned();
                    if !existing_matches.contains(&rule_match.to_ascii_lowercase()) {
                        to_insert.push(MailRuleRow {
                            id: format!("block-{}", Uuid::new_v4()),
                            account_id: acc_id.clone(),
                            name: format!("Block {pat}"),
                            enabled: true,
                            match_from: rule_match,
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
                        });
                    }
                }
                store_bg.upsert_mail_rules_batch(&to_insert).unwrap_or(0)
            })
            .await
            .unwrap_or(0)
        };

        // 2b. Sync missing blacklist patterns to Mailcow Rspamd with deduplication,
        // bounded concurrency (4), per-bulk cap (150), and rate-limit/auth circuit-breaker.
        let mut server_blocked = 0u32;
        let mut server_capped = false;
        let mut server_stopped_early = false;
        if let Ok(client) = build_mailcow_client(&account_id).await {
            let existing_bl: std::collections::HashSet<String> = client
                .list_mailbox_policies(&acc.email)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|p| p.is_blacklist)
                .map(|p| p.value.trim().to_ascii_lowercase())
                .collect();

            let mut to_sync: Vec<String> = patterns_vec
                .into_iter()
                .filter(|p| !existing_bl.contains(&p.to_ascii_lowercase()))
                .collect();
            if to_sync.len() > MAX_SERVER_BLOCK_POLICIES {
                to_sync.truncate(MAX_SERVER_BLOCK_POLICIES);
                server_capped = true;
            }

            let client_arc = Arc::new(client);
            let own_domain = acc.email.split_once('@').map(|(_, d)| d.to_owned());
            let mailbox = acc.email.clone();

            for batch in to_sync.chunks(MAILCOW_POLICY_CONCURRENCY) {
                let mut set = tokio::task::JoinSet::new();
                for pat in batch {
                    let c = Arc::clone(&client_arc);
                    let mbox = mailbox.clone();
                    let dom = own_domain.clone();
                    let mode = norm_block.clone();
                    let p = pat.clone();
                    set.spawn(async move {
                        if mode == "domain_server_wide" {
                            if let Some(ref d) = dom {
                                c.add_domain_policy(d, true, &p).await
                            } else {
                                c.add_mailbox_policy(&mbox, true, &p).await
                            }
                        } else {
                            c.add_mailbox_policy(&mbox, true, &p).await
                        }
                    });
                }
                while let Some(joined) = set.join_next().await {
                    match joined {
                        Ok(Ok(_)) => server_blocked += 1,
                        Ok(Err(MailcowError::ApiError { status, .. }))
                            if matches!(status, 401 | 403 | 429) =>
                        {
                            server_stopped_early = true;
                        }
                        _ => {}
                    }
                }
                if server_stopped_early {
                    break;
                }
            }
        }

        if server_blocked > 0 {
            if server_capped {
                notes.push(format!(
                    "Added {server_blocked} entry(s) to Mailcow Rspamd blacklist (capped at {MAX_SERVER_BLOCK_POLICIES} per bulk action; rest covered locally)"
                ));
            } else {
                notes.push(format!("Added {server_blocked} entry(s) to Mailcow Rspamd blacklist"));
            }
        }
        if server_stopped_early {
            notes.push("Stopped server blacklist sync early due to server rate/auth response".into());
        }
        if rule_blocked > 0 {
            notes.push(format!("Created {rule_blocked} auto-spam filter rule(s)"));
        }
    }

    // 3. Opt-in external feedback reporting (SpamCop, RFC 5965 ARF, AbuseIPDB — capped at 10 newest)
    if do_external && !external_snapshots.is_empty() {
        let smtp_auth_opt = resolve_imap_and_smtp_auth(&store, &acc).await.ok().map(|(_, s)| s);
        let abuse_key = {
            let store_bg = Arc::clone(&store);
            tokio::task::spawn_blocking(move || {
                store_bg
                    .get_sealed_setting(ABUSEIPDB_KEY_SETTING)
                    .ok()
                    .flatten()
            })
            .await
            .ok()
            .flatten()
        };
        let mut sc_sent = 0u32;
        let mut arf_sent = 0u32;
        let mut ab_sent = 0u32;
        let mut reported_ips = std::collections::HashSet::new();

        for snap in &external_snapshots {
            let raw_eml = &snap.raw_eml;
            let source_ip = spam_report::extract_originating_source_ip(raw_eml);
            let reported_domain = snap
                .from_addr
                .split_once('@')
                .map(|(_, d)| d.to_owned())
                .unwrap_or_default();

            if cfg.spamcop_enabled && cfg.spamcop_submit_email.contains('@') {
                if let Some(ref smtp_auth) = smtp_auth_opt {
                    if let Ok(raw_msg) = spam_report::build_spamcop_raw_rfc822(
                        &acc.display_name,
                        &acc.email,
                        &cfg.spamcop_submit_email,
                        &snap.subject,
                        raw_eml,
                    ) {
                        if smtp::send_raw_rfc5322(
                            &acc.smtp_host,
                            acc.smtp_port,
                            &acc.smtp_tls_mode,
                            &acc.username,
                            smtp_auth,
                            &acc.email,
                            &cfg.spamcop_submit_email,
                            &raw_msg,
                        )
                        .await
                        .is_ok()
                        {
                            sc_sent += 1;
                        }
                    }
                }
            }

            if cfg.arf_enabled && cfg.arf_recipient_email.contains('@') {
                if let Some(ref smtp_auth) = smtp_auth_opt {
                    if let Ok(raw_msg) = spam_report::build_arf_raw_rfc822(
                        &acc.display_name,
                        &acc.email,
                        &cfg.arf_recipient_email,
                        source_ip.as_deref(),
                        &snap.from_addr,
                        &reported_domain,
                        snap.auth_summary.as_deref(),
                        chrono::Utc::now().timestamp(),
                        raw_eml,
                        cfg.arf_redact_recipient,
                    ) {
                        if smtp::send_raw_rfc5322(
                            &acc.smtp_host,
                            acc.smtp_port,
                            &acc.smtp_tls_mode,
                            &acc.username,
                            smtp_auth,
                            &acc.email,
                            &cfg.arf_recipient_email,
                            &raw_msg,
                        )
                        .await
                        .is_ok()
                        {
                            arf_sent += 1;
                        }
                    }
                }
            }

            if cfg.abuseipdb_enabled {
                if let (Some(key), Some(ip)) = (&abuse_key, &source_ip) {
                    if reported_ips.insert(ip.clone()) {
                        let is_phish = snap.threat_level == "high" || snap.threat_level == "critical";
                        if spam_report::submit_abuseipdb_report(
                            key.as_str(),
                            ip,
                            is_phish,
                            &reported_domain,
                        )
                        .await
                        .is_ok()
                        {
                            ab_sent += 1;
                        }
                    }
                }
            }
        }

        if sc_sent > 0 {
            notes.push(format!("Submitted {sc_sent} raw .eml to SpamCop"));
        }
        if arf_sent > 0 {
            notes.push(format!("Sent {arf_sent} RFC 5965 ARF report(s)"));
        }
        if ab_sent > 0 {
            notes.push(format!("Reported {ab_sent} public IP(s) to AbuseIPDB"));
        }
    }

    Ok(notes.join(" • "))
}

/// Mark false-positive message(s) in Junk / `[Gmail]/Spam` as **Not Spam** (`Learn Ham`):
/// moves them back to `INBOX` (retraining Mailcow Rspamd `learn_ham` / Gmail classifier) and
/// optionally whitelists the sender in Mailcow + `trusted_contacts`.
pub async fn mark_messages_as_not_spam(
    account_id: String,
    message_ids: Vec<String>,
    whitelist_sender: bool,
) -> Result<String, String> {
    if message_ids.is_empty() {
        return Ok("No messages selected".into());
    }
    let store = get_store()?;
    let (acc, senders) = {
        let store_bg = Arc::clone(&store);
        let acc_id = account_id.clone();
        let ids_bg = message_ids.clone();
        tokio::task::spawn_blocking(move || -> Result<(AccountRecord, Vec<String>), String> {
            let acc = find_account_record(&store_bg, &acc_id)?;
            let mut set = std::collections::BTreeSet::new();
            if whitelist_sender {
                for row in store_bg
                    .list_messages_spam_metadata(&ids_bg)
                    .map_err(|e| e.to_string())?
                {
                    let s = row.from_address.trim().to_ascii_lowercase();
                    if s.contains('@') {
                        set.insert(s);
                    }
                }
            }
            Ok((acc, set.into_iter().collect()))
        })
        .await
        .map_err(|e| format!("Not-spam metadata lookup failed: {e}"))??
    };

    let moved = move_messages_to_folder(account_id.clone(), message_ids, "INBOX".into()).await?;
    let is_gmail = acc.account_kind == "oauth_google"
        || acc.imap_host.to_ascii_lowercase().contains("gmail.com");
    let mut notes = vec![format!(
        "Moved {moved} message(s) back to INBOX ({})",
        if is_gmail { "Gmail Not Spam" } else { "Rspamd learn_ham" }
    )];

    if whitelist_sender && !senders.is_empty() {
        {
            let store_bg = Arc::clone(&store);
            let senders_bg = senders.clone();
            let _ = tokio::task::spawn_blocking(move || {
                store_bg.add_trusted_contacts_batch(&senders_bg, "manual")
            })
            .await;
        }
        let mut wl_count = 0u32;
        if let Ok(client) = build_mailcow_client(&account_id).await {
            let existing_wl: std::collections::HashSet<String> = client
                .list_mailbox_policies(&acc.email)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|p| !p.is_blacklist)
                .map(|p| p.value.trim().to_ascii_lowercase())
                .collect();
            let to_wl: Vec<String> = senders
                .iter()
                .filter(|s| !existing_wl.contains(&s.to_ascii_lowercase()))
                .take(150)
                .cloned()
                .collect();
            let client_arc = Arc::new(client);
            let mut stop_early = false;
            for batch in to_wl.chunks(4) {
                let mut set = tokio::task::JoinSet::new();
                for sender in batch {
                    let c = Arc::clone(&client_arc);
                    let mbox = acc.email.clone();
                    let s = sender.clone();
                    set.spawn(async move { c.add_mailbox_policy(&mbox, false, &s).await });
                }
                while let Some(joined) = set.join_next().await {
                    match joined {
                        Ok(Ok(_)) => wl_count += 1,
                        Ok(Err(MailcowError::ApiError { status, .. }))
                            if matches!(status, 401 | 403 | 429) =>
                        {
                            stop_early = true;
                        }
                        _ => {}
                    }
                }
                if stop_early {
                    break;
                }
            }
        }
        if wl_count > 0 {
            notes.push(format!("Whitelisted {wl_count} sender(s) in Mailcow"));
        } else {
            notes.push(format!("Marked {} sender(s) as trusted locally", senders.len()));
        }
    }

    Ok(notes.join(" • "))
}

/// Delete message(s) (moves to Trash folder, or permanently expunges if already in Trash).
pub async fn delete_messages(
    account_id: String,
    message_ids: Vec<String>,
) -> Result<u32, String> {
    if message_ids.is_empty() {
        return Ok(0);
    }
    let store = get_store()?;
    let (acc, trash_folder, grouped) = {
        let store_bg = Arc::clone(&store);
        let acc_id = account_id.clone();
        let ids_bg = message_ids.clone();
        tokio::task::spawn_blocking(move || -> Result<(AccountRecord, Option<String>, HashMap<String, Vec<(String, u32)>>), String> {
            let acc = store_bg
                .list_accounts()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|a| a.id == acc_id)
                .ok_or_else(|| "Account not found".to_owned())?;
            let folders = store_bg.list_folders(&acc_id).map_err(|e| e.to_string())?;
            let trash_folder = folders
                .iter()
                .find(|f| f.role == "trash")
                .map(|f| f.imap_name.clone());
            let grouped = group_messages_by_folder(&store_bg, &ids_bg)?;
            Ok((acc, trash_folder, grouped))
        })
        .await
        .map_err(|e| format!("Bulk delete preparation failed: {e}"))??
    };

    let is_live = acc.has_oauth_tokens || acc.imap_host != "mail.example.com";
    let imap_auth = if is_live {
        Some(resolve_imap_and_smtp_auth(&store, &acc).await?.0)
    } else {
        None
    };

    let mut deleted_total = 0u32;
    let mut deleted_ids = Vec::new();
    for (src_folder, items) in grouped {
        let uids: Vec<u32> = items.iter().map(|(_, u)| *u).collect();
        if let Some(ref auth) = imap_auth {
            imap::delete_messages_by_uid(
                &acc.imap_host,
                acc.imap_port,
                &acc.username,
                auth,
                &src_folder,
                trash_folder.as_deref(),
                &uids,
                acc.pinned_spki_sha256.clone(),
            )
            .await?;
        }
        deleted_total += uids.len() as u32;
        deleted_ids.extend(items.into_iter().map(|(id, _)| id));
    }

    if !deleted_ids.is_empty() {
        let store_bg = Arc::clone(&store);
        tokio::task::spawn_blocking(move || {
            store_bg
                .delete_local_messages(&deleted_ids)
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("Local delete task failed: {e}"))??;
    }
    Ok(deleted_total)
}

/// Update read (`\Seen`) and/or starred (`\Flagged`) flags on live IMAP and local SQLCipher.
pub async fn set_messages_flags(
    account_id: String,
    message_ids: Vec<String>,
    is_read: Option<bool>,
    is_starred: Option<bool>,
) -> Result<u32, String> {
    if message_ids.is_empty() {
        return Ok(0);
    }
    let store = get_store()?;
    let (acc, grouped) = {
        let store_bg = Arc::clone(&store);
        let acc_id = account_id.clone();
        let ids_bg = message_ids.clone();
        tokio::task::spawn_blocking(move || -> Result<(AccountRecord, HashMap<String, Vec<(String, u32)>>), String> {
            let acc = store_bg
                .list_accounts()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|a| a.id == acc_id)
                .ok_or_else(|| "Account not found".to_owned())?;
            let grouped = group_messages_by_folder(&store_bg, &ids_bg)?;
            Ok((acc, grouped))
        })
        .await
        .map_err(|e| format!("Flag update preparation failed: {e}"))??
    };

    let is_live = acc.has_oauth_tokens || acc.imap_host != "mail.example.com";
    if is_live {
        let (imap_auth, _) = resolve_imap_and_smtp_auth(&store, &acc).await?;
        for (src_folder, items) in &grouped {
            let uids: Vec<u32> = items.iter().map(|(_, u)| *u).collect();
            imap::set_message_flags_by_uid(
                &acc.imap_host,
                acc.imap_port,
                &acc.username,
                &imap_auth,
                src_folder,
                &uids,
                is_read,
                is_starred,
                acc.pinned_spki_sha256.clone(),
            )
            .await?;
        }
    }

    let count = message_ids.len() as u32;
    let store_bg = Arc::clone(&store);
    tokio::task::spawn_blocking(move || {
        store_bg
            .update_local_message_flags(&message_ids, is_read, is_starred)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Local flag update task failed: {e}"))??;
    Ok(count)
}

/// Create a new folder on the live IMAP server and persist it in local SQLCipher.
pub async fn create_account_folder(
    account_id: String,
    folder_name: String,
) -> Result<FolderDto, String> {
    let clean = folder_name.trim().to_owned();
    if clean.is_empty() {
        return Err("Folder name cannot be empty".into());
    }
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;

    let is_live = acc.has_oauth_tokens || acc.imap_host != "mail.example.com";
    if is_live {
        let (imap_auth, _) = resolve_imap_and_smtp_auth(&store, &acc).await?;
        imap::create_imap_folder(
            &acc.imap_host,
            acc.imap_port,
            &acc.username,
            &imap_auth,
            &clean,
            acc.pinned_spki_sha256.clone(),
        )
        .await?;
    }

    let fid = format!("{account_id}:{clean}");
    let display = clean.rsplit(['/', '.']).next().unwrap_or(&clean).to_owned();
    store
        .upsert_folder(&fid, &account_id, &clean, &display, "custom", 0, 0)
        .map_err(|e| e.to_string())?;
    Ok(FolderDto {
        id: fid,
        account_id,
        imap_name: clean,
        display_name: display,
        role: "custom".into(),
        unread_count: 0,
        total_count: 0,
    })
}

pub fn list_mail_rules(account_id: String) -> Result<Vec<MailRuleDto>, String> {
    let store = get_store()?;
    let rules = store.list_mail_rules(&account_id).map_err(|e| e.to_string())?;
    Ok(rules.into_iter().map(Into::into).collect())
}

pub fn save_mail_rule(rule: MailRuleDto) -> Result<MailRuleDto, String> {
    let store = get_store()?;
    let id = if rule.id.trim().is_empty() {
        Uuid::new_v4().to_string()
    } else {
        rule.id
    };
    let row = MailRuleRow {
        id,
        account_id: rule.account_id,
        name: if rule.name.trim().is_empty() {
            "Untitled Mail Rule".into()
        } else {
            rule.name.trim().to_owned()
        },
        enabled: rule.enabled,
        match_from: rule.match_from.trim().to_owned(),
        match_to: rule.match_to.trim().to_owned(),
        match_subject: rule.match_subject.trim().to_owned(),
        match_body: rule.match_body.trim().to_owned(),
        only_with_attachments: rule.only_with_attachments,
        action_move_folder: rule
            .action_move_folder
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        action_mark_read: rule.action_mark_read,
        action_star: rule.action_star,
        action_mark_spam: rule.action_mark_spam,
        action_delete: rule.action_delete,
        priority: rule.priority,
    };
    store.upsert_mail_rule(&row).map_err(|e| e.to_string())?;
    Ok(row.into())
}

pub fn delete_mail_rule(rule_id: String) -> Result<(), String> {
    let store = get_store()?;
    store.delete_mail_rule(&rule_id).map_err(|e| e.to_string())
}

/// Preview how many currently synced messages in `folder_imap_name` match `rule`.
pub fn preview_mail_rule_matches(
    account_id: String,
    folder_imap_name: String,
    rule: MailRuleDto,
) -> Result<u32, String> {
    let store = get_store()?;
    let folder_id = format!("{account_id}:{folder_imap_name}");
    let candidates = store
        .list_rule_candidates_in_folder(&folder_id)
        .map_err(|e| e.to_string())?;
    let row = MailRuleRow {
        id: rule.id,
        account_id: rule.account_id,
        name: rule.name,
        enabled: true,
        match_from: rule.match_from,
        match_to: rule.match_to,
        match_subject: rule.match_subject,
        match_body: rule.match_body,
        only_with_attachments: rule.only_with_attachments,
        action_move_folder: rule.action_move_folder,
        action_mark_read: rule.action_mark_read,
        action_star: rule.action_star,
        action_mark_spam: rule.action_mark_spam,
        action_delete: rule.action_delete,
        priority: rule.priority,
    };
    let count = candidates.iter().filter(|c| row.matches(c)).count() as u32;
    Ok(count)
}

/// Execute a single mail rule against all matching messages in `folder_imap_name`
/// (applying flags, moves, spam reports, or trash deletion on the live IMAP server & SQLCipher).
pub async fn run_mail_rule_on_folder(
    account_id: String,
    folder_imap_name: String,
    rule_id: String,
) -> Result<RuleExecutionDto, String> {
    let store = get_store()?;
    let rule = store
        .list_mail_rules(&account_id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|r| r.id == rule_id)
        .ok_or_else(|| "Mail rule not found".to_owned())?;
    execute_rule_internal(&store, &account_id, &folder_imap_name, &rule).await
}

/// Execute ALL enabled mail rules for `account_id` against `folder_imap_name`.
pub async fn run_all_mail_rules_on_folder(
    account_id: String,
    folder_imap_name: String,
) -> Result<RuleExecutionDto, String> {
    let store = get_store()?;
    let rules: Vec<MailRuleRow> = store
        .list_mail_rules(&account_id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|r| r.enabled)
        .collect();
    if rules.is_empty() {
        return Ok(RuleExecutionDto {
            matched_count: 0,
            moved_count: 0,
            flagged_count: 0,
            summary: "No enabled rules for this account".into(),
        });
    }
    let mut total_matched = 0u32;
    let mut total_moved = 0u32;
    let mut total_flagged = 0u32;
    for r in &rules {
        let res = execute_rule_internal(&store, &account_id, &folder_imap_name, r).await?;
        total_matched += res.matched_count;
        total_moved += res.moved_count;
        total_flagged += res.flagged_count;
    }
    Ok(RuleExecutionDto {
        matched_count: total_matched,
        moved_count: total_moved,
        flagged_count: total_flagged,
        summary: format!(
            "Ran {} rule(s) on {folder_imap_name}: {total_matched} matched, {total_moved} moved, {total_flagged} flagged",
            rules.len()
        ),
    })
}

async fn execute_rule_internal(
    store: &EncryptedStore,
    account_id: &str,
    folder_imap_name: &str,
    rule: &MailRuleRow,
) -> Result<RuleExecutionDto, String> {
    let folder_id = format!("{account_id}:{folder_imap_name}");
    let candidates = store
        .list_rule_candidates_in_folder(&folder_id)
        .map_err(|e| e.to_string())?;
    let matched_ids: Vec<String> = candidates
        .into_iter()
        .filter(|c| rule.matches(c))
        .map(|c| c.id)
        .collect();

    if matched_ids.is_empty() {
        return Ok(RuleExecutionDto {
            matched_count: 0,
            moved_count: 0,
            flagged_count: 0,
            summary: format!("Rule \"{}\": 0 matches in {folder_imap_name}", rule.name),
        });
    }

    let matched_count = matched_ids.len() as u32;
    let mut flagged_count = 0u32;
    let mut moved_count = 0u32;

    if rule.action_mark_read || rule.action_star {
        let seen = if rule.action_mark_read { Some(true) } else { None };
        let star = if rule.action_star { Some(true) } else { None };
        flagged_count = set_messages_flags(account_id.to_owned(), matched_ids.clone(), seen, star).await?;
    }

    if rule.action_mark_spam {
        let _ = report_messages_as_spam(account_id.to_owned(), matched_ids.clone()).await?;
        moved_count = matched_count;
    } else if rule.action_delete {
        moved_count = delete_messages(account_id.to_owned(), matched_ids.clone()).await?;
    } else if let Some(ref target) = rule.action_move_folder {
        if !target.eq_ignore_ascii_case(folder_imap_name) {
            moved_count =
                move_messages_to_folder(account_id.to_owned(), matched_ids.clone(), target.clone())
                    .await?;
        }
    }

    Ok(RuleExecutionDto {
        matched_count,
        moved_count,
        flagged_count,
        summary: format!(
            "Rule \"{}\": {matched_count} matched, {moved_count} moved, {flagged_count} flagged",
            rule.name
        ),
    })
}

/// Inspect a clicked link before launching an external browser (returns JSON `InspectedLink`).
pub fn inspect_link_json(visible_text: String, raw_href: String) -> String {
    let rep = core_security::links::inspect_link(&visible_text, &raw_href);
    serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into())
}

/// Sanitize outgoing rich HTML and return JSON (`sanitized_html`, `plain_text`, `safe_ast`)
/// for the zero-WebView Composer Live Preview tab.
pub fn preview_outgoing_html_json(raw_html: String) -> String {
    let sanitized = sanitize_outgoing_html(&raw_html);
    let plain = html_to_plain_fallback(&sanitized);
    let ast = preview_safe_document(&sanitized);
    serde_json::json!({
        "sanitized_html": sanitized,
        "plain_text": plain,
        "safe_ast": ast,
    })
    .to_string()
}

/// Submit an outgoing email over SMTP and, for servers that do not auto-save SMTP mail
/// (Mailcow / Postfix / standard IMAP — skipping Gmail & Microsoft 365 to avoid duplicates),
/// append a `\Seen` copy to the account's canonical `\Sent` IMAP folder.
async fn send_email_and_archive_sent(
    store: &EncryptedStore,
    acc: &AccountRecord,
    imap_auth: &ImapAuth,
    smtp_auth: &SmtpAuth,
    email: &smtp::OutgoingEmail,
) -> Result<String, String> {
    let receipt = smtp::send_email_with_copy(
        &acc.smtp_host,
        acc.smtp_port,
        &acc.smtp_tls_mode,
        &acc.username,
        smtp_auth,
        email,
    )
    .await?;

    if smtp::provider_auto_saves_sent(&acc.account_kind, &acc.smtp_host) {
        return Ok(receipt.smtp_response);
    }

    let preferred_sent = store
        .list_folders(&acc.id)
        .ok()
        .and_then(|folders| {
            folders
                .into_iter()
                .find(|f| f.role == "sent")
                .map(|f| f.imap_name)
        });
    let sent_copy_bytes =
        smtp::prepare_sent_copy_bytes(&receipt.raw_rfc5322, &email.bcc_addresses);

    match imap::append_sent_message(
        &acc.imap_host,
        acc.imap_port,
        &acc.username,
        imap_auth,
        preferred_sent.as_deref(),
        &sent_copy_bytes,
        acc.pinned_spki_sha256.clone(),
    )
    .await
    {
        Ok(folder) => Ok(format!("{} (saved to {folder})", receipt.smtp_response)),
        Err(err) => Ok(format!(
            "{} (delivered, but could not save copy to Sent: {err})",
            receipt.smtp_response
        )),
    }
}

const MAX_OUTGOING_ATTACHMENT_COUNT: usize = 25;
const MAX_OUTGOING_SINGLE_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;
const MAX_OUTGOING_TOTAL_ATTACHMENTS_BYTES: usize = 25 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutgoingAttachmentInputDto {
    pub filename: String,
    /// Local filesystem path (preferred on desktop & Android cached paths to avoid copying large buffers over FFI).
    pub file_path: Option<String>,
    /// Optional raw bytes (used when platform pickers return in-memory buffers without a readable disk path).
    pub bytes: Option<Vec<u8>>,
    /// Optional encrypted `EncryptedBlobVault` blob ID from a previously auto-saved draft.
    pub blob_id: Option<String>,
    /// Optional MIME hint; Rust detects the authoritative MIME type from magic bytes + filename extension.
    pub content_type: Option<String>,
    /// When `true` and the file is a raster image, embeds inline via RFC 2387 `multipart/related` `cid:`.
    pub inline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeDraftAttachmentDto {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub blob_id: String,
    pub inline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeDraftDto {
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
    pub attachments: Vec<ComposeDraftAttachmentDto>,
    pub imap_folder: Option<String>,
    pub imap_uid: Option<u32>,
    pub imap_message_id: Option<String>,
    pub updated_at: i64,
}

impl From<ComposeDraftRow> for ComposeDraftDto {
    fn from(r: ComposeDraftRow) -> Self {
        Self {
            id: r.id,
            account_id: r.account_id,
            from_address: r.from_address,
            from_name: r.from_name,
            to_addresses: r.to_addresses,
            cc_addresses: r.cc_addresses,
            bcc_addresses: r.bcc_addresses,
            subject: r.subject,
            body_plain: r.body_plain,
            body_html: r.body_html,
            reply_to_message_id: r.reply_to_message_id,
            attachments: r
                .attachments
                .into_iter()
                .map(|a| ComposeDraftAttachmentDto {
                    filename: a.filename,
                    content_type: a.content_type,
                    size_bytes: a.size_bytes,
                    blob_id: a.blob_id,
                    inline: a.inline,
                })
                .collect(),
            imap_folder: r.imap_folder,
            imap_uid: r.imap_uid,
            imap_message_id: r.imap_message_id,
            updated_at: r.updated_at,
        }
    }
}

fn sanitize_outgoing_filename(raw: &str) -> String {
    let base = std::path::Path::new(raw.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(raw.trim());
    let cleaned: String = base
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\' && c != '"' && c != '\r' && c != '\n')
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "attachment.bin".to_owned()
    } else {
        trimmed.chars().take(180).collect()
    }
}

fn detect_outgoing_mime_type(filename: &str, bytes: &[u8], hint: Option<&str>) -> String {
    if let Some(kind) = infer::get(bytes) {
        return kind.mime_type().to_owned();
    }
    let ext = std::path::Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let by_ext = match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "bmp" => Some("image/bmp"),
        "heic" | "heif" => Some("image/heic"),
        "svg" => Some("image/svg+xml"),
        "pdf" => Some("application/pdf"),
        "txt" | "log" | "ini" | "cfg" => Some("text/plain"),
        "md" => Some("text/markdown"),
        "csv" => Some("text/csv"),
        "json" => Some("application/json"),
        "xml" => Some("application/xml"),
        "html" | "htm" => Some("text/html"),
        "zip" => Some("application/zip"),
        "gz" | "tgz" => Some("application/gzip"),
        "tar" => Some("application/x-tar"),
        "7z" => Some("application/x-7z-compressed"),
        "mp4" | "m4v" => Some("video/mp4"),
        "mov" => Some("video/quicktime"),
        "webm" => Some("video/webm"),
        "mkv" => Some("video/x-matroska"),
        "mp3" => Some("audio/mpeg"),
        "m4a" => Some("audio/mp4"),
        "wav" => Some("audio/wav"),
        "ogg" | "opus" => Some("audio/ogg"),
        "flac" => Some("audio/flac"),
        "doc" => Some("application/msword"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "xls" => Some("application/vnd.ms-excel"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "ppt" => Some("application/vnd.ms-powerpoint"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        "ics" => Some("text/calendar"),
        "vcf" => Some("text/vcard"),
        _ => None,
    };
    if let Some(m) = by_ext {
        return m.to_owned();
    }
    if let Some(h) = hint.map(str::trim).filter(|s| s.contains('/') && !s.contains('\r') && !s.contains('\n')) {
        return h.to_owned();
    }
    "application/octet-stream".to_owned()
}

fn is_inline_embeddable_image_mime(mime: &str) -> bool {
    matches!(
        mime.trim().to_ascii_lowercase().as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp"
    )
}

fn load_single_attachment_bytes(
    store: Option<&EncryptedStore>,
    item: &OutgoingAttachmentInputDto,
) -> Result<Vec<u8>, String> {
    if let Some(ref raw) = item.bytes {
        if raw.len() > MAX_OUTGOING_SINGLE_ATTACHMENT_BYTES {
            return Err(format!(
                "Attachment '{}' exceeds the 25 MB per-file limit.",
                item.filename
            ));
        }
        return Ok(raw.clone());
    }
    if let Some(ref bid) = item.blob_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(st) = store {
            let buf = st
                .read_quarantine_blob(bid, "draft_att")
                .or_else(|_| st.read_quarantine_blob(bid, "attachment"))
                .map_err(|e| format!("Failed reading saved attachment '{}': {e}", item.filename))?;
            if buf.len() > MAX_OUTGOING_SINGLE_ATTACHMENT_BYTES {
                return Err(format!(
                    "Attachment '{}' exceeds the 25 MB per-file limit.",
                    item.filename
                ));
            }
            return Ok(buf.to_vec());
        }
    }
    if let Some(path) = item.file_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("Cannot read attachment '{}': {e}", item.filename))?;
        if !meta.is_file() {
            return Err(format!("Attachment '{}' is not a readable file.", item.filename));
        }
        if meta.len() as usize > MAX_OUTGOING_SINGLE_ATTACHMENT_BYTES {
            return Err(format!(
                "Attachment '{}' ({:.1} MB) exceeds the 25 MB per-file limit.",
                item.filename,
                meta.len() as f64 / (1024.0 * 1024.0)
            ));
        }
        return std::fs::read(path)
            .map_err(|e| format!("Failed reading attachment '{}': {e}", item.filename));
    }
    Err(format!(
        "Attachment '{}' has no file path, inline bytes, or saved draft blob.",
        item.filename
    ))
}

fn prepare_outgoing_attachments(
    store: Option<&EncryptedStore>,
    inputs: &[OutgoingAttachmentInputDto],
    sender_domain: &str,
) -> Result<Vec<smtp::OutgoingAttachment>, String> {
    if inputs.len() > MAX_OUTGOING_ATTACHMENT_COUNT {
        return Err(format!(
            "Too many attachments ({}; maximum is {MAX_OUTGOING_ATTACHMENT_COUNT}).",
            inputs.len()
        ));
    }
    let clean_domain = if sender_domain.trim().is_empty() {
        "mailmaster.local"
    } else {
        sender_domain.trim()
    };
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(inputs.len());
    for item in inputs {
        let safe_name = sanitize_outgoing_filename(&item.filename);
        let data = load_single_attachment_bytes(store, item)?;
        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > MAX_OUTGOING_TOTAL_ATTACHMENTS_BYTES {
            return Err(format!(
                "Total attachments ({:.1} MB) exceed the 25 MB email size limit.",
                total_bytes as f64 / (1024.0 * 1024.0)
            ));
        }
        let mime = detect_outgoing_mime_type(&safe_name, &data, item.content_type.as_deref());
        let inline_cid = if item.inline && is_inline_embeddable_image_mime(&mime) {
            Some(format!("mm-{}@{clean_domain}", Uuid::new_v4()))
        } else {
            None
        };
        out.push(smtp::OutgoingAttachment {
            filename: safe_name,
            content_type: mime,
            data,
            inline_content_id: inline_cid,
        });
    }
    Ok(out)
}

/// Resolve and validate the outgoing `From` display name and address for SMTP submission.
///
/// Allows sending as a verified burner `spamalias` or permanent alias owned by the account while
/// keeping SMTP SASL authentication bound to the primary account credentials. Passing
/// `from_name_override = Some("")` omits the user's real display name for burner privacy.
fn resolve_outgoing_sender(
    account_display_name: &str,
    account_email: &str,
    from_address_override: Option<&str>,
    from_name_override: Option<&str>,
) -> Result<(String, String), String> {
    let effective_addr = match from_address_override.map(str::trim).filter(|s| !s.is_empty()) {
        None => account_email.trim().to_owned(),
        Some(raw) => {
            if raw.chars().any(|c| c == '\r' || c == '\n' || c.is_control() || c.is_whitespace()) {
                return Err("Invalid From alias address: contains whitespace or control characters".into());
            }
            let bare = raw
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .unwrap_or(raw)
                .trim();
            let mut parts = bare.split('@');
            let (local, domain, extra) = (parts.next(), parts.next(), parts.next());
            if local.unwrap_or("").is_empty()
                || domain.unwrap_or("").is_empty()
                || !domain.unwrap_or("").contains('.')
                || extra.is_some()
            {
                return Err(format!("Invalid From alias address '{bare}'"));
            }
            bare.to_owned()
        }
    };

    let effective_name = match from_name_override {
        Some(name) => name
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .collect::<String>()
            .trim()
            .to_owned(),
        None => account_display_name.trim().to_owned(),
    };

    Ok((effective_name, effective_addr))
}

/// Send an email through hardened Rust SMTPS/STARTTLS (`EHLO [127.0.0.1]`),
/// supporting both Password/App Password and OAuth2 (`XOAUTH2`) accounts, Bcc,
/// burner/alias `From` identities, file/media attachments, inline CID images,
/// draft cleanup, and RFC 2046 `multipart/alternative` rich HTML + plain-text fallback.
#[allow(clippy::too_many_arguments)]
pub async fn send_email_message(
    account_id: String,
    to_addresses: Vec<String>,
    cc_addresses: Vec<String>,
    bcc_addresses: Vec<String>,
    subject: String,
    body_plain: String,
    body_html: Option<String>,
    reply_to_message_id: Option<String>,
    from_address_override: Option<String>,
    from_name_override: Option<String>,
    attachments: Option<Vec<OutgoingAttachmentInputDto>>,
    draft_id: Option<String>,
) -> Result<String, String> {
    let store = get_store()?;
    let accounts = store.list_accounts().map_err(|e| e.to_string())?;
    let acc = accounts
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let (imap_auth, smtp_auth) = resolve_imap_and_smtp_auth(&store, &acc).await?;

    let clean_html = body_html
        .as_deref()
        .map(sanitize_outgoing_html)
        .filter(|h| !h.trim().is_empty());
    let effective_plain = if body_plain.trim().is_empty() {
        clean_html
            .as_deref()
            .map(html_to_plain_fallback)
            .unwrap_or_default()
    } else {
        body_plain
    };

    // Reconstruct exact RFC 5322 `In-Reply-To` and `References` ancestor chain when replying.
    let mut in_reply_to: Option<String> = None;
    let mut references: Vec<String> = Vec::new();
    if let Some(parent_id) = reply_to_message_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(Some((stored_mid, blob_id))) = store.get_message_reply_metadata(parent_id) {
            if let Some(bid) = blob_id.as_deref() {
                if let Ok(raw_bytes) = store.read_quarantine_blob(bid, "raw_eml") {
                    if let Ok(parsed_parent) = parse_email_bounded(&raw_bytes) {
                        references = parsed_parent.references;
                        if let Some(parent_irt) = parsed_parent.in_reply_to {
                            if !references.iter().any(|r| r.eq_ignore_ascii_case(&parent_irt)) {
                                references.push(parent_irt);
                            }
                        }
                        in_reply_to = parsed_parent.message_id.or(stored_mid.clone());
                    }
                }
            }
            if in_reply_to.is_none() {
                in_reply_to = stored_mid;
            }
        }
    }

    let all_recipients: Vec<String> = to_addresses
        .iter()
        .chain(cc_addresses.iter())
        .chain(bcc_addresses.iter())
        .cloned()
        .collect();

    let (effective_from_name, effective_from_address) = resolve_outgoing_sender(
        &acc.display_name,
        &acc.email,
        from_address_override.as_deref(),
        from_name_override.as_deref(),
    )?;

    let sender_domain = effective_from_address
        .split('@')
        .nth(1)
        .unwrap_or("mailmaster.local")
        .to_owned();
    let raw_att_inputs = attachments.unwrap_or_default();
    let prepared_attachments = if raw_att_inputs.is_empty() {
        Vec::new()
    } else {
        let store_bg = store.clone();
        tokio::task::spawn_blocking(move || {
            prepare_outgoing_attachments(Some(&store_bg), &raw_att_inputs, &sender_domain)
        })
        .await
        .map_err(|e| format!("Attachment worker failed: {e}"))??
    };

    let email = smtp::OutgoingEmail {
        from_name: effective_from_name,
        from_address: effective_from_address.clone(),
        to_addresses,
        cc_addresses,
        bcc_addresses,
        subject,
        body_plain: effective_plain,
        body_html: clean_html,
        calendar_ics: None,
        in_reply_to,
        references,
        attachments: prepared_attachments,
    };
    let send_res =
        send_email_and_archive_sent(&store, &acc, &imap_auth, &smtp_auth, &email).await?;

    // If sent from a saved draft, remove the local encrypted draft & shred its blobs + clean IMAP Drafts.
    if let Some(did) = draft_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(Some(removed)) = store.delete_compose_draft(did) {
            if removed.imap_message_id.is_some() || removed.imap_uid.is_some() {
                let _ = imap::delete_draft_from_imap(
                    &acc.imap_host,
                    acc.imap_port,
                    &acc.username,
                    &imap_auth,
                    removed.imap_folder.as_deref(),
                    removed.imap_message_id.as_deref(),
                    removed.imap_uid,
                    acc.pinned_spki_sha256.clone(),
                )
                .await;
            }
        }
    }

    // Outlook-style memory list: automatically remember every recipient we explicitly sent to
    // and best-effort sync to our CardDAV `mailmaster-collected/` address book across devices.
    let now = chrono::Utc::now().timestamp();
    let collected_href = store
        .list_address_books(&acc.id)
        .ok()
        .and_then(|books| books.into_iter().find(|b| b.kind == "collected").map(|b| b.href))
        .unwrap_or_else(|| "collected".to_owned());
    let mut newly_remembered = Vec::new();
    for raw_rcpt in all_recipients {
        let (disp, addr) = split_name_and_email(&raw_rcpt);
        if addr.is_empty()
            || addr.eq_ignore_ascii_case(&acc.email)
            || addr.eq_ignore_ascii_case(&effective_from_address)
        {
            continue;
        }
        if let Ok(Some(row)) = store.record_contact_interaction(
            &acc.id,
            &collected_href,
            &addr,
            disp.as_deref(),
            now,
            true,
        ) {
            newly_remembered.push(row);
        }
    }
    if !newly_remembered.is_empty() {
        let _ = push_remembered_contacts_best_effort(&store, &acc, &newly_remembered).await;
    }

    Ok(send_res)
}

/// Auto-save or manually save a compose draft into encrypted SQLCipher (storing any new
/// attachments securely in `EncryptedBlobVault` so drafts survive app restarts and Android
/// cache eviction), with optional best-effort sync to the account's IMAP `\Drafts` folder.
#[allow(clippy::too_many_arguments)]
pub async fn save_compose_draft(
    draft_id: Option<String>,
    account_id: String,
    from_address: Option<String>,
    from_name: Option<String>,
    to_addresses: Vec<String>,
    cc_addresses: Vec<String>,
    bcc_addresses: Vec<String>,
    subject: String,
    body_plain: String,
    body_html: Option<String>,
    reply_to_message_id: Option<String>,
    attachments: Option<Vec<OutgoingAttachmentInputDto>>,
    sync_to_imap: bool,
) -> Result<ComposeDraftDto, String> {
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;

    let effective_id = draft_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let existing = store
        .get_compose_draft(&effective_id)
        .map_err(|e| e.to_string())?;
    let existing_by_blob: HashMap<String, ComposeDraftAttachmentRecord> = existing
        .as_ref()
        .map(|d| {
            d.attachments
                .iter()
                .map(|a| (a.blob_id.clone(), a.clone()))
                .collect()
        })
        .unwrap_or_default();

    let raw_inputs = attachments.unwrap_or_default();
    let store_bg = store.clone();
    let stored_attachments = tokio::task::spawn_blocking(move || -> Result<Vec<ComposeDraftAttachmentRecord>, String> {
        if raw_inputs.len() > MAX_OUTGOING_ATTACHMENT_COUNT {
            return Err(format!(
                "Too many attachments ({}; maximum is {MAX_OUTGOING_ATTACHMENT_COUNT}).",
                raw_inputs.len()
            ));
        }
        let mut total = 0usize;
        let mut out = Vec::with_capacity(raw_inputs.len());
        for item in &raw_inputs {
            let safe_name = sanitize_outgoing_filename(&item.filename);
            // Reuse existing encrypted blob if already persisted in this draft (zero redundant disk I/O on keystrokes!)
            if let Some(bid) = item.blob_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(prev) = existing_by_blob.get(bid) {
                    total = total.saturating_add(prev.size_bytes as usize);
                    if total > MAX_OUTGOING_TOTAL_ATTACHMENTS_BYTES {
                        return Err("Total draft attachments exceed the 25 MB limit.".into());
                    }
                    out.push(ComposeDraftAttachmentRecord {
                        filename: safe_name,
                        content_type: prev.content_type.clone(),
                        size_bytes: prev.size_bytes,
                        blob_id: prev.blob_id.clone(),
                        inline: item.inline && is_inline_embeddable_image_mime(&prev.content_type),
                    });
                    continue;
                }
            }
            let data = load_single_attachment_bytes(Some(&store_bg), item)?;
            total = total.saturating_add(data.len());
            if total > MAX_OUTGOING_TOTAL_ATTACHMENTS_BYTES {
                return Err(format!(
                    "Total attachments ({:.1} MB) exceed the 25 MB limit.",
                    total as f64 / (1024.0 * 1024.0)
                ));
            }
            let mime = detect_outgoing_mime_type(&safe_name, &data, item.content_type.as_deref());
            let meta = store_bg
                .store_quarantine_blob("draft_att", &data)
                .map_err(|e| format!("Failed encrypting draft attachment '{safe_name}': {e}"))?;
            out.push(ComposeDraftAttachmentRecord {
                filename: safe_name,
                content_type: mime.clone(),
                size_bytes: meta.plaintext_size as u64,
                blob_id: meta.blob_id,
                inline: item.inline && is_inline_embeddable_image_mime(&mime),
            });
        }
        Ok(out)
    })
    .await
    .map_err(|e| format!("Draft attachment worker failed: {e}"))??;

    let clean_html = body_html
        .as_deref()
        .map(sanitize_outgoing_html)
        .filter(|h| !h.trim().is_empty());
    let now = chrono::Utc::now().timestamp();

    let mut row = ComposeDraftRow {
        id: effective_id.clone(),
        account_id: acc.id.clone(),
        from_address: from_address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        from_name,
        to_addresses,
        cc_addresses,
        bcc_addresses,
        subject,
        body_plain,
        body_html: clean_html,
        reply_to_message_id: reply_to_message_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        attachments: stored_attachments,
        imap_folder: existing.as_ref().and_then(|e| e.imap_folder.clone()),
        imap_uid: existing.as_ref().and_then(|e| e.imap_uid),
        imap_message_id: existing.as_ref().and_then(|e| e.imap_message_id.clone()),
        updated_at: now,
    };

    let store_save = store.clone();
    let row_clone = row.clone();
    tokio::task::spawn_blocking(move || store_save.upsert_compose_draft(&row_clone))
        .await
        .map_err(|e| format!("Draft DB write failed: {e}"))?
        .map_err(|e| e.to_string())?;

    // Best-effort IMAP `\Drafts` sync when requested on real accounts (replaces prior server copy).
    if sync_to_imap && acc.imap_host != "mail.example.com" {
        if let Ok((imap_auth, _)) = resolve_imap_and_smtp_auth(&store, &acc).await {
            let (eff_name, eff_addr) = resolve_outgoing_sender(
                &acc.display_name,
                &acc.email,
                row.from_address.as_deref(),
                row.from_name.as_deref(),
            )
            .unwrap_or_else(|_| (acc.display_name.clone(), acc.email.clone()));
            let sender_dom = eff_addr
                .split('@')
                .nth(1)
                .unwrap_or("mailmaster.local")
                .to_owned();
            let store_read = store.clone();
            let draft_atts = row.attachments.clone();
            let smtp_atts = tokio::task::spawn_blocking(move || {
                let mut v = Vec::with_capacity(draft_atts.len());
                for a in draft_atts {
                    if let Ok(bytes) = store_read.read_quarantine_blob(&a.blob_id, "draft_att") {
                        let cid = if a.inline && is_inline_embeddable_image_mime(&a.content_type) {
                            Some(format!("mm-{}@{sender_dom}", Uuid::new_v4()))
                        } else {
                            None
                        };
                        v.push(smtp::OutgoingAttachment {
                            filename: a.filename,
                            content_type: a.content_type,
                            data: bytes.to_vec(),
                            inline_content_id: cid,
                        });
                    }
                }
                v
            })
            .await
            .unwrap_or_default();

            let draft_email = smtp::OutgoingEmail {
                from_name: eff_name,
                from_address: eff_addr,
                to_addresses: row.to_addresses.clone(),
                cc_addresses: row.cc_addresses.clone(),
                bcc_addresses: row.bcc_addresses.clone(),
                subject: row.subject.clone(),
                body_plain: row.body_plain.clone(),
                body_html: row.body_html.clone(),
                calendar_ics: None,
                in_reply_to: None,
                references: Vec::new(),
                attachments: smtp_atts,
            };
            if let Ok((raw_bytes, new_mid)) = smtp::build_draft_rfc5322_bytes(&draft_email) {
                let pref_folder = row.imap_folder.clone().or_else(|| {
                    store
                        .list_folders(&acc.id)
                        .ok()
                        .and_then(|fs| fs.into_iter().find(|f| f.role == "drafts").map(|f| f.imap_name))
                });
                if let Ok(synced_folder) = imap::sync_draft_to_imap(
                    &acc.imap_host,
                    acc.imap_port,
                    &acc.username,
                    &imap_auth,
                    pref_folder.as_deref(),
                    row.imap_message_id.as_deref(),
                    &raw_bytes,
                    acc.pinned_spki_sha256.clone(),
                )
                .await
                {
                    let _ = store.update_compose_draft_imap_meta(&row.id, &synced_folder, &new_mid);
                    row.imap_folder = Some(synced_folder);
                    row.imap_message_id = Some(new_mid);
                }
            }
        }
    }

    Ok(ComposeDraftDto::from(row))
}

/// List all locally saved encrypted compose drafts for an account (newest first).
pub async fn list_account_drafts(account_id: String) -> Result<Vec<ComposeDraftDto>, String> {
    let store = get_store()?;
    let rows = tokio::task::spawn_blocking(move || store.list_compose_drafts(&account_id))
        .await
        .map_err(|e| format!("Draft list worker failed: {e}"))?
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(ComposeDraftDto::from).collect())
}

/// Fetch a single saved compose draft by ID.
pub async fn get_compose_draft(draft_id: String) -> Result<Option<ComposeDraftDto>, String> {
    let store = get_store()?;
    let row = tokio::task::spawn_blocking(move || store.get_compose_draft(&draft_id))
        .await
        .map_err(|e| format!("Draft fetch worker failed: {e}"))?
        .map_err(|e| e.to_string())?;
    Ok(row.map(ComposeDraftDto::from))
}

/// Read decrypted bytes of a saved draft attachment (used for inline image thumbnails in Compose).
pub async fn read_draft_attachment_bytes(blob_id: String) -> Result<Vec<u8>, String> {
    let store = get_store()?;
    tokio::task::spawn_blocking(move || {
        store
            .read_quarantine_blob(&blob_id, "draft_att")
            .or_else(|_| store.read_quarantine_blob(&blob_id, "attachment"))
            .map(|z| z.to_vec())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Attachment preview worker failed: {e}"))?
}

/// Permanently discard a saved compose draft (shreds encrypted blobs and optionally removes its
/// synced copy from the server's IMAP `\Drafts` folder).
pub async fn delete_compose_draft(
    draft_id: String,
    delete_from_imap: bool,
) -> Result<bool, String> {
    let store = get_store()?;
    let store_bg = store.clone();
    let did = draft_id.clone();
    let removed = tokio::task::spawn_blocking(move || store_bg.delete_compose_draft(&did))
        .await
        .map_err(|e| format!("Draft delete worker failed: {e}"))?
        .map_err(|e| e.to_string())?;

    let Some(draft) = removed else {
        return Ok(false);
    };

    if delete_from_imap && (draft.imap_message_id.is_some() || draft.imap_uid.is_some()) {
        if let Ok(accounts) = store.list_accounts() {
            if let Some(acc) = accounts.into_iter().find(|a| a.id == draft.account_id) {
                if acc.imap_host != "mail.example.com" {
                    if let Ok((imap_auth, _)) = resolve_imap_and_smtp_auth(&store, &acc).await {
                        let _ = imap::delete_draft_from_imap(
                            &acc.imap_host,
                            acc.imap_port,
                            &acc.username,
                            &imap_auth,
                            draft.imap_folder.as_deref(),
                            draft.imap_message_id.as_deref(),
                            draft.imap_uid,
                            acc.pinned_spki_sha256.clone(),
                        )
                        .await;
                    }
                }
            }
        }
    }

    Ok(true)
}

/// Open a server-synced IMAP message from the `Drafts` folder as an editable `ComposeDraftDto`
/// (reusing an existing linked local draft if one matches by `Message-ID`, or importing its
/// recipients, body, and attachments into a new editable draft).
pub async fn load_imap_message_as_draft(message_id: String) -> Result<ComposeDraftDto, String> {
    let store = get_store()?;
    let detail = get_message_detail(message_id.clone())?;
    let locator = store
        .get_message_imap_locator(&message_id)
        .map_err(|e| e.to_string())?;
    let (acc_id, imap_folder, imap_uid) = locator.ok_or_else(|| "Draft message not found".to_owned())?;

    let mut raw_body_html: Option<String> = None;
    let mut raw_msg_id: Option<String> = None;
    let mut copied_atts = Vec::new();
    if let Ok(Some(full_row)) = store.get_message_full_detail(&message_id) {
        if let Some(ref bid) = full_row.raw_eml_blob_id {
            if let Ok(raw_bytes) = store.read_quarantine_blob(bid, "raw_eml") {
                if let Ok(parsed) = parse_email_bounded(&raw_bytes) {
                    raw_msg_id = parsed.message_id;
                    raw_body_html = parsed
                        .safe_doc
                        .sanitized_html_fallback
                        .as_deref()
                        .map(sanitize_outgoing_html)
                        .filter(|h| !h.trim().is_empty());
                    for att in parsed.attachments {
                        if att.bytes.len() > MAX_OUTGOING_SINGLE_ATTACHMENT_BYTES {
                            continue;
                        }
                        if let Ok(meta) = store.store_quarantine_blob("draft_att", &att.bytes) {
                            copied_atts.push(ComposeDraftAttachmentRecord {
                                filename: sanitize_outgoing_filename(&att.filename),
                                content_type: att.declared_mime,
                                size_bytes: meta.plaintext_size as u64,
                                blob_id: meta.blob_id,
                                inline: att.is_inline,
                            });
                        }
                    }
                }
            }
        }
    }

    let existing_list = store
        .list_compose_drafts(&acc_id)
        .map_err(|e| e.to_string())?;
    if let Some(found) = existing_list.into_iter().find(|d| {
        (d.imap_uid == Some(imap_uid) && d.imap_folder.as_deref() == Some(imap_folder.as_str()))
            || (raw_msg_id.is_some() && d.imap_message_id == raw_msg_id)
    }) {
        for att in &copied_atts {
            let _ = store.shred_quarantine_blob(&att.blob_id);
        }
        return Ok(ComposeDraftDto::from(found));
    }

    let draft_row = ComposeDraftRow {
        id: Uuid::new_v4().to_string(),
        account_id: acc_id,
        from_address: if detail.from_address.trim().is_empty() {
            None
        } else {
            Some(detail.from_address)
        },
        from_name: if detail.from_display.trim().is_empty() {
            None
        } else {
            Some(detail.from_display)
        },
        to_addresses: detail.to_addresses,
        cc_addresses: detail.cc_addresses,
        bcc_addresses: Vec::new(),
        subject: detail.subject,
        body_plain: detail.body_text,
        body_html: raw_body_html,
        reply_to_message_id: None,
        attachments: copied_atts,
        imap_folder: Some(imap_folder),
        imap_uid: Some(imap_uid),
        imap_message_id: raw_msg_id,
        updated_at: chrono::Utc::now().timestamp(),
    };
    store
        .upsert_compose_draft(&draft_row)
        .map_err(|e| e.to_string())?;
    Ok(ComposeDraftDto::from(draft_row))
}

/// List Mailcow Quarantine items (JSON array) using OAuth2 per-mailbox Bearer auth (zero API keys)
/// or an optional sealed Mailcow admin API key.
pub async fn mailcow_list_quarantine_json(account_id: String) -> Result<String, String> {
    let client = build_mailcow_client(&account_id).await?;
    let items = client.list_quarantine().await.map_err(|e| e.to_string())?;
    serde_json::to_string(&items).map_err(|e| e.to_string())
}

/// Release, whitelist, or delete quarantined Mailcow items.
pub async fn mailcow_quarantine_action(
    account_id: String,
    ids: Vec<String>,
    action: String,
) -> Result<String, String> {
    let client = build_mailcow_client(&account_id).await?;
    client
        .quarantine_action(&ids, &action)
        .await
        .map_err(|e| e.to_string())
}

/// Fetch Mailcow Rspamd history logs (JSON array) — strictly per-mailbox scoped under OAuth2 Bearer auth.
pub async fn mailcow_rspamd_history_json(account_id: String, count: u32) -> Result<String, String> {
    let client = build_mailcow_client(&account_id).await?;
    let logs = client
        .get_rspamd_history(count as usize)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&logs).map_err(|e| e.to_string())
}

/// List Mailcow burner `spamalias` and permanent aliases (JSON array).
pub async fn mailcow_list_aliases_json(account_id: String) -> Result<String, String> {
    let client = build_mailcow_client(&account_id).await?;
    let aliases = client.list_aliases().await.map_err(|e| e.to_string())?;
    serde_json::to_string(&aliases).map_err(|e| e.to_string())
}

/// Create a temporary Mailcow `spamalias` address for the authenticated mailbox.
pub async fn mailcow_create_temp_alias(
    account_id: String,
    domain: String,
    validity_hours: u32,
) -> Result<String, String> {
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let client = build_mailcow_client(&account_id).await?;
    client
        .create_temp_alias(&acc.email, &domain, validity_hours)
        .await
        .map_err(|e| e.to_string())
}

/// Extend, make permanent, or delete a disposable Mailcow `spamalias` address.
pub async fn mailcow_manage_temp_alias(
    account_id: String,
    address: String,
    action: String,
    validity_hours: u32,
) -> Result<String, String> {
    let client = build_mailcow_client(&account_id).await?;
    match action.trim().to_ascii_lowercase().as_str() {
        "delete" => client
            .delete_temp_alias(&address)
            .await
            .map_err(|e| e.to_string()),
        "permanent" => client
            .extend_temp_alias(&address, validity_hours.max(24), true)
            .await
            .map_err(|e| e.to_string()),
        _ => client
            .extend_temp_alias(&address, validity_hours.clamp(1, 87600), false)
            .await
            .map_err(|e| e.to_string()),
    }
}

/// Fetch per-account Rspamd spam score profile (thresholds, server defaults, quarantine category & digest).
pub async fn mailcow_get_rspamd_profile_json(account_id: String) -> Result<String, String> {
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let client = build_mailcow_client(&account_id).await?;
    let profile = client
        .get_rspamd_profile(&acc.email)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&profile).map_err(|e| e.to_string())
}

/// Save per-account Rspamd spam thresholds (`low_score` = Mark Spam/Junk, `high_score` = Reject/Quarantine)
/// or reset back to server defaults (`use_default = true`).
pub async fn mailcow_set_rspamd_score(
    account_id: String,
    use_default: bool,
    low_score: f64,
    high_score: f64,
) -> Result<String, String> {
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let client = build_mailcow_client(&account_id).await?;
    client
        .set_rspamd_score(&acc.email, use_default, low_score, high_score)
        .await
        .map_err(|e| e.to_string())
}

/// Update per-account Quarantine capture category (`reject` / `add_header` / `all`)
/// and/or Quarantine digest notification frequency (`never` / `hourly` / `daily` / `weekly`).
pub async fn mailcow_set_quarantine_settings(
    account_id: String,
    category: Option<String>,
    notification: Option<String>,
) -> Result<String, String> {
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let client = build_mailcow_client(&account_id).await?;
    let mut results = Vec::new();
    if let Some(cat) = category.filter(|s| !s.trim().is_empty()) {
        results.push(
            client
                .set_quarantine_category(&acc.email, &cat)
                .await
                .map_err(|e| e.to_string())?,
        );
    }
    if let Some(notif) = notification.filter(|s| !s.trim().is_empty()) {
        results.push(
            client
                .set_quarantine_notification(&acc.email, &notif)
                .await
                .map_err(|e| e.to_string())?,
        );
    }
    Ok(results.join("\n"))
}

/// List per-account (and inherited domain) Mailcow Rspamd whitelist and blacklist rules (JSON array).
pub async fn mailcow_list_mailbox_policies_json(account_id: String) -> Result<String, String> {
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let client = build_mailcow_client(&account_id).await?;
    let entries = client
        .list_mailbox_policies(&acc.email)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&entries).map_err(|e| e.to_string())
}

/// Add a sender (`user@example.com`) or domain wildcard (`*@example.com`) to this account's
/// Mailcow Rspamd whitelist (`is_blacklist = false`) or blacklist (`is_blacklist = true`).
pub async fn mailcow_add_mailbox_policy(
    account_id: String,
    is_blacklist: bool,
    pattern: String,
) -> Result<String, String> {
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let client = build_mailcow_client(&account_id).await?;
    client
        .add_mailbox_policy(&acc.email, is_blacklist, &pattern)
        .await
        .map_err(|e| e.to_string())
}

/// Delete a user-owned Mailcow Rspamd whitelist/blacklist rule by its `prefid`.
pub async fn mailcow_delete_mailbox_policy(
    account_id: String,
    prefid: i64,
) -> Result<String, String> {
    let client = build_mailcow_client(&account_id).await?;
    client
        .delete_mailbox_policy(prefid)
        .await
        .map_err(|e| e.to_string())
}

/// Build an authenticated `MailcowApiClient`:
/// 1. Uses an explicitly configured sealed `X-API-Key` if present (admin/domain-wide scope).
/// 2. Otherwise automatically authenticates OAuth2 Mailcow accounts via fresh OAuth2 Bearer token
///    against the upgrade-safe per-mailbox `/mailmaster-user-api/v1/` bridge (zero API keys!).
async fn build_mailcow_client(account_id: &str) -> Result<MailcowApiClient, String> {
    let store = get_store()?;
    let acc = store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())?;
    let base_url = acc
        .mailcow_base_url
        .clone()
        .filter(|u| !u.trim().is_empty())
        .or_else(|| {
            if acc.account_kind == "mailcow" && !acc.imap_host.trim().is_empty() {
                Some(format!("https://{}", acc.imap_host.trim()))
            } else {
                None
            }
        })
        .ok_or_else(|| "This account is not configured with a Mailcow Base URL".to_owned())?;

    if let Some(api_key) = store
        .get_mailcow_api_key(account_id)
        .map_err(|e| e.to_string())?
        .filter(|k| !k.trim().is_empty())
    {
        return MailcowApiClient::new(&base_url, &api_key).map_err(|e| e.to_string());
    }

    if acc.auth_method == "oauth2" && acc.has_oauth_tokens {
        let (imap_auth, _) = resolve_imap_and_smtp_auth(&store, &acc).await?;
        if let ImapAuth::OAuth2 { access_token, .. } = imap_auth {
            return MailcowApiClient::new_oauth(&base_url, &access_token)
                .map_err(|e| e.to_string());
        }
    }

    Err(
        "Sign in via Mailcow OAuth2 (zero-key per-mailbox access) or add an optional Mailcow API key in Account Settings."
            .to_owned(),
    )
}


// =============================================================================
// Calendar (CalDAV), Contacts (CardDAV), Synced Memory List & Email .ics RSVP
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookDto {
    pub id: String,
    pub account_id: String,
    pub href: String,
    pub display_name: String,
    pub kind: String,
    pub is_read_only: bool,
}

impl From<AddressBookRow> for AddressBookDto {
    fn from(r: AddressBookRow) -> Self {
        Self {
            id: r.id,
            account_id: r.account_id,
            href: r.href,
            display_name: r.display_name,
            kind: r.kind,
            is_read_only: r.is_read_only,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactDto {
    pub id: String,
    pub account_id: String,
    pub address_book_href: String,
    pub contact_uid: String,
    pub tier: String,
    pub display_name: String,
    pub email: String,
    pub additional_emails: Vec<String>,
    pub phones: Vec<String>,
    pub organization: String,
    pub title: String,
    pub notes: String,
    pub interaction_count: i64,
    pub last_interacted_at: i64,
    pub is_synced: bool,
}

impl From<ContactRow> for ContactDto {
    fn from(r: ContactRow) -> Self {
        let additional_emails: Vec<String> =
            serde_json::from_str(&r.additional_emails_json).unwrap_or_default();
        let phones: Vec<String> = serde_json::from_str(&r.phones_json).unwrap_or_default();
        let is_synced = r
            .resource_href
            .as_deref()
            .map(|h| !h.trim().is_empty())
            .unwrap_or(false);
        Self {
            id: r.id,
            account_id: r.account_id,
            address_book_href: r.address_book_href,
            contact_uid: r.contact_uid,
            tier: r.tier,
            display_name: r.display_name,
            email: r.email,
            additional_emails,
            phones,
            organization: r.organization,
            title: r.title,
            notes: r.notes,
            interaction_count: r.interaction_count,
            last_interacted_at: r.last_interacted_at,
            is_synced,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactSuggestionDto {
    pub contact_id: String,
    pub display_name: String,
    pub email: String,
    pub tier: String,
    pub organization: String,
    pub interaction_count: i64,
    pub last_interacted_at: i64,
}

impl From<ContactSuggestionRow> for ContactSuggestionDto {
    fn from(r: ContactSuggestionRow) -> Self {
        Self {
            contact_id: r.contact_id,
            display_name: r.display_name,
            email: r.email,
            tier: r.tier,
            organization: r.organization,
            interaction_count: r.interaction_count,
            last_interacted_at: r.last_interacted_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactsSyncOutcomeDto {
    pub address_books_synced: u32,
    pub contacts_pulled: u32,
    pub remembered_pushed: u32,
    pub sent_backfilled: u32,
    pub auth_mode: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarDto {
    pub id: String,
    pub account_id: String,
    pub href: String,
    pub display_name: String,
    pub color_hex: String,
    pub is_read_only: bool,
    pub is_default: bool,
}

impl From<CalendarRow> for CalendarDto {
    fn from(r: CalendarRow) -> Self {
        Self {
            id: r.id,
            account_id: r.account_id,
            href: r.href,
            display_name: r.display_name,
            color_hex: r.color_hex,
            is_read_only: r.is_read_only,
            is_default: r.is_default,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarEventDto {
    pub id: String,
    pub account_id: String,
    pub calendar_href: String,
    pub calendar_name: String,
    pub event_uid: String,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub start_unix: i64,
    pub end_unix: i64,
    pub all_day: bool,
    pub organizer: Option<String>,
    pub attendees_json: String,
    pub rrule: Option<String>,
    pub status: String,
    pub meeting_urls: Vec<String>,
    pub is_synced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarSyncOutcomeDto {
    pub calendars_synced: u32,
    pub events_pulled: u32,
    pub auth_mode: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageCalendarInviteDto {
    pub uid: String,
    pub summary: String,
    pub description: String,
    pub location: String,
    pub start_unix: i64,
    pub end_unix: i64,
    pub all_day: bool,
    pub organizer_email: Option<String>,
    pub organizer_name: Option<String>,
    pub method: String,
    pub meeting_urls: Vec<String>,
}

fn find_account_record(store: &EncryptedStore, account_id: &str) -> Result<AccountRecord, String> {
    store
        .list_accounts()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| "Account not found".to_owned())
}

/// Resolve DAV auth (OAuth2 Bearer when account uses OAuth2, otherwise Basic Auth)
/// so Mailcow/SOGo accounts require ZERO static App Passwords.
async fn resolve_dav_auth(
    store: &EncryptedStore,
    acc: &AccountRecord,
) -> Result<(DavAuth, String), String> {
    let (_, smtp_auth) = resolve_imap_and_smtp_auth(store, acc).await?;
    match smtp_auth {
        SmtpAuth::OAuth2 { access_token } => Ok((DavAuth::Bearer(access_token), "oauth2_bearer".into())),
        SmtpAuth::Password(pw) => Ok((
            DavAuth::Basic {
                username: acc.username.clone(),
                password: pw,
            },
            "basic".into(),
        )),
    }
}

fn effective_dav_home_urls(acc: &AccountRecord) -> (Option<String>, Option<String>) {
    let cal = acc.caldav_url.clone().filter(|s| !s.trim().is_empty());
    let card = acc.carddav_url.clone().filter(|s| !s.trim().is_empty());
    if cal.is_some() || card.is_some() {
        return (cal, card);
    }
    if acc.account_kind == "mailcow" || acc.mailcow_base_url.is_some() {
        let host = acc
            .mailcow_base_url
            .as_deref()
            .unwrap_or(&acc.imap_host);
        let cfg = discover_mailcow_endpoints(host, &acc.email);
        return (Some(cfg.caldav_url), Some(cfg.carddav_url));
    }
    (None, None)
}

fn contact_row_to_vcard(row: &ContactRow) -> ParsedVCard {
    let additional_emails: Vec<String> =
        serde_json::from_str(&row.additional_emails_json).unwrap_or_default();
    let phones: Vec<String> = serde_json::from_str(&row.phones_json).unwrap_or_default();
    ParsedVCard {
        uid: row.contact_uid.clone(),
        display_name: row.display_name.clone(),
        email: row.email.clone(),
        additional_emails,
        phones,
        organization: row.organization.clone(),
        title: row.title.clone(),
        notes: row.notes.clone(),
        interaction_count: row.interaction_count,
        last_interacted_at: row.last_interacted_at,
        tier: row.tier.clone(),
    }
}

async fn push_remembered_contacts_best_effort(
    store: &EncryptedStore,
    acc: &AccountRecord,
    rows: &[ContactRow],
) -> Result<u32, String> {
    let (_, Some(carddav_home)) = effective_dav_home_urls(acc) else {
        return Ok(0);
    };
    let (auth, _) = resolve_dav_auth(store, acc).await?;
    let books = store.list_address_books(&acc.id).unwrap_or_default();
    let collected_href = if let Some(b) = books.iter().find(|b| b.kind == "collected" && !b.is_read_only) {
        b.href.clone()
    } else {
        let discovered = dav::discover_collections(&carddav_home, false, &auth).await?;
        let Some(col) = dav::ensure_collected_address_book(&carddav_home, &discovered, &auth).await? else {
            return Ok(0);
        };
        let _ = store.upsert_address_book(&AddressBookRow {
            id: format!("{}::{}", acc.id, col.href),
            account_id: acc.id.clone(),
            href: col.href.clone(),
            display_name: col.display_name.clone(),
            kind: col.kind.clone(),
            is_read_only: col.is_read_only,
            ctag: col.ctag.clone(),
        });
        col.href
    };

    let col_url = dav::resolve_dav_url(&carddav_home, &collected_href)?;
    let mut pushed = 0u32;
    for row in rows {
        let vcard = contact_row_to_vcard(row);
        let body = dav::serialize_vcard(&vcard);
        let filename = format!("{}.vcf", row.contact_uid);
        let res_href = if collected_href.ends_with('/') {
            format!("{collected_href}{filename}")
        } else {
            format!("{collected_href}/{filename}")
        };
        let res_url = dav::resolve_dav_url(&col_url, &res_href)?;
        if let Ok(new_etag) = dav::put_dav_resource(
            &res_url,
            "text/vcard; charset=utf-8",
            &body,
            row.etag.as_deref(),
            &auth,
        )
        .await
        {
            let _ = store.mark_contact_synced(
                &row.id,
                &collected_href,
                &res_href,
                new_etag.as_deref(),
                &body,
            );
            pushed += 1;
        }
    }
    Ok(pushed)
}

/// Two-way CardDAV sync for Saved Contacts, Domain Directory, AND Outlook-style Remembered Contacts
/// (`mailmaster-collected/`), using OAuth2 Bearer auth (zero App Passwords on OAuth-enabled SOGo)
/// or Basic Auth fallback.
pub async fn sync_account_contacts(account_id: String) -> Result<ContactsSyncOutcomeDto, String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    let (_, carddav_home_opt) = effective_dav_home_urls(&acc);

    // Always run encrypted Sent-folder backfill on a blocking thread so it never stalls Tokio I/O.
    let store_c = Arc::clone(&store);
    let acc_id_c = acc.id.clone();
    let acc_email_c = acc.email.clone();
    let sent_backfilled_rows = tokio::task::spawn_blocking(move || {
        let existing_books = store_c.list_address_books(&acc_id_c).unwrap_or_default();
        let initial_collected_href = existing_books
            .iter()
            .find(|b| b.kind == "collected")
            .map(|b| b.href.clone())
            .unwrap_or_else(|| "collected".to_owned());
        store_c
            .backfill_remembered_contacts_from_sent(&acc_id_c, &acc_email_c, &initial_collected_href)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Contact backfill task crashed: {e}"))??;
    let sent_backfilled = sent_backfilled_rows.len() as u32;

    let Some(carddav_home) = carddav_home_opt else {
        return Ok(ContactsSyncOutcomeDto {
            address_books_synced: 0,
            contacts_pulled: 0,
            remembered_pushed: 0,
            sent_backfilled,
            auth_mode: "local_only".into(),
            note: "No CardDAV server URL configured for this account — using local encrypted Contacts & Sent-folder memory list.".into(),
        });
    };

    let (auth, auth_mode) = resolve_dav_auth(&store, &acc).await?;
    let mut collections = dav::discover_collections(&carddav_home, false, &auth).await?;
    if let Ok(Some(collected_col)) =
        dav::ensure_collected_address_book(&carddav_home, &collections, &auth).await
    {
        if !collections.iter().any(|c| c.href == collected_col.href) {
            collections.push(collected_col);
        }
    }

    let mut books_synced = 0u32;
    let mut contacts_pulled = 0u32;

    for col in &collections {
        store
            .upsert_address_book(&AddressBookRow {
                id: format!("{}::{}", acc.id, col.href),
                account_id: acc.id.clone(),
                href: col.href.clone(),
                display_name: col.display_name.clone(),
                kind: col.kind.clone(),
                is_read_only: col.is_read_only,
                ctag: col.ctag.clone(),
            })
            .map_err(|e| e.to_string())?;

        let col_url = dav::resolve_dav_url(&carddav_home, &col.href)?;
        let remote_metas = match dav::list_collection_etags(&col_url, &auth).await {
            Ok(m) => m,
            Err(_) => continue,
        };
        let local_etags = store
            .list_address_book_etags(&acc.id, &col.href)
            .unwrap_or_default();

        // Remove local entries deleted on another device
        let remote_href_set: std::collections::HashSet<&str> =
            remote_metas.iter().map(|m| m.href.as_str()).collect();
        for local_href in local_etags.keys() {
            if !remote_href_set.contains(local_href.as_str()) {
                let _ = store.delete_contact_by_href(&acc.id, local_href);
            }
        }

        // Delta-fetch only new or ETag-changed vCards
        let mut to_fetch = Vec::new();
        for meta in &remote_metas {
            let unchanged = local_etags
                .get(&meta.href)
                .map(|loc_etag| loc_etag.is_some() && loc_etag == &meta.etag)
                .unwrap_or(false);
            if !unchanged {
                to_fetch.push(meta.href.clone());
            }
        }

        let fetched = dav::fetch_dav_resources(&col_url, &to_fetch, false, &auth).await?;
        for res in fetched {
            let Some(parsed) = dav::parse_vcard(&res.body) else {
                continue;
            };
            let tier = if col.kind == "collected" {
                "remembered".to_owned()
            } else if col.kind == "directory" {
                "directory".to_owned()
            } else {
                "saved".to_owned()
            };
            let row = ContactRow {
                id: format!("{}::{}::{}", acc.id, col.href, parsed.uid),
                account_id: acc.id.clone(),
                address_book_href: col.href.clone(),
                contact_uid: parsed.uid,
                resource_href: Some(res.href),
                etag: res.etag,
                tier,
                display_name: parsed.display_name,
                email: parsed.email,
                additional_emails_json: serde_json::to_string(&parsed.additional_emails)
                    .unwrap_or_else(|_| "[]".into()),
                phones_json: serde_json::to_string(&parsed.phones).unwrap_or_else(|_| "[]".into()),
                organization: parsed.organization,
                title: parsed.title,
                notes: parsed.notes,
                interaction_count: parsed.interaction_count,
                last_interacted_at: parsed.last_interacted_at,
                suppressed: false,
                raw_vcard: res.body,
            };
            store.upsert_contact(&row).map_err(|e| e.to_string())?;
            contacts_pulled += 1;
        }
        books_synced += 1;
    }

    // Push any local unsynced remembered contacts to `mailmaster-collected/` so all devices share them!
    let unsynced = store
        .list_unsynced_remembered_contacts(&acc.id)
        .unwrap_or_default();
    let remembered_pushed = push_remembered_contacts_best_effort(&store, &acc, &unsynced)
        .await
        .unwrap_or(0);

    Ok(ContactsSyncOutcomeDto {
        address_books_synced: books_synced,
        contacts_pulled,
        remembered_pushed,
        sent_backfilled,
        auth_mode: auth_mode.clone(),
        note: format!(
            "Synced {books_synced} address book(s) via {auth_mode}: {contacts_pulled} pulled, {remembered_pushed} remembered pushed."
        ),
    })
}

pub fn list_account_address_books(account_id: String) -> Result<Vec<AddressBookDto>, String> {
    let store = get_store()?;
    let books = store
        .list_address_books(&account_id)
        .map_err(|e| e.to_string())?;
    Ok(books.into_iter().map(Into::into).collect())
}

pub fn list_contacts(
    account_id: String,
    tier_filter: Option<String>,
    query: Option<String>,
    limit: u32,
) -> Result<Vec<ContactDto>, String> {
    let store = get_store()?;
    let rows = store
        .list_contacts(
            &account_id,
            tier_filter.as_deref(),
            query.as_deref(),
            limit.clamp(1, 500) as usize,
        )
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(Into::into).collect())
}

pub fn autocomplete_contacts(
    account_id: String,
    query: String,
    limit: u32,
) -> Result<Vec<ContactSuggestionDto>, String> {
    let store = get_store()?;
    let rows = store
        .autocomplete_contacts(&account_id, &query, limit.clamp(1, 30) as usize)
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(Into::into).collect())
}

/// Create or update a Saved Contact in SQLCipher AND sync via CardDAV `PUT` to the server.
pub async fn save_contact(account_id: String, contact: ContactDto) -> Result<ContactDto, String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    let existing = if !contact.id.trim().is_empty() {
        store.get_contact(&contact.id).map_err(|e| e.to_string())?
    } else {
        None
    };

    let books = store.list_address_books(&account_id).unwrap_or_default();
    let target_book_href = if !contact.address_book_href.trim().is_empty() {
        contact.address_book_href.clone()
    } else if let Some(b) = books.iter().find(|b| b.kind == "personal" && !b.is_read_only) {
        b.href.clone()
    } else {
        "local".to_owned()
    };

    let uid = if !contact.contact_uid.trim().is_empty() {
        contact.contact_uid.clone()
    } else if let Some(ref ex) = existing {
        ex.contact_uid.clone()
    } else {
        format!("mm-contact-{}", Uuid::new_v4())
    };
    let id = existing
        .as_ref()
        .map(|e| e.id.clone())
        .unwrap_or_else(|| format!("{account_id}::{target_book_href}::{uid}"));

    let vcard = ParsedVCard {
        uid: uid.clone(),
        display_name: contact.display_name.trim().to_owned(),
        email: contact.email.trim().to_ascii_lowercase(),
        additional_emails: contact.additional_emails.clone(),
        phones: contact.phones.clone(),
        organization: contact.organization.trim().to_owned(),
        title: contact.title.trim().to_owned(),
        notes: contact.notes.trim().to_owned(),
        interaction_count: existing
            .as_ref()
            .map(|e| e.interaction_count)
            .unwrap_or(contact.interaction_count),
        last_interacted_at: existing
            .as_ref()
            .map(|e| e.last_interacted_at)
            .unwrap_or(contact.last_interacted_at),
        tier: "saved".to_owned(),
    };
    let raw_vcard = dav::serialize_vcard(&vcard);

    let mut resource_href = existing.as_ref().and_then(|e| e.resource_href.clone());
    let mut etag = existing.as_ref().and_then(|e| e.etag.clone());

    if let (_, Some(carddav_home)) = effective_dav_home_urls(&acc) {
        if target_book_href != "local" {
            if let Ok((auth, _)) = resolve_dav_auth(&store, &acc).await {
                let res_href = resource_href.clone().unwrap_or_else(|| {
                    if target_book_href.ends_with('/') {
                        format!("{target_book_href}{uid}.vcf")
                    } else {
                        format!("{target_book_href}/{uid}.vcf")
                    }
                });
                let res_url = dav::resolve_dav_url(&carddav_home, &res_href)?;
                let new_etag = dav::put_dav_resource(
                    &res_url,
                    "text/vcard; charset=utf-8",
                    &raw_vcard,
                    etag.as_deref(),
                    &auth,
                )
                .await?;
                resource_href = Some(res_href);
                if new_etag.is_some() {
                    etag = new_etag;
                }
            }
        }
    }

    let row = ContactRow {
        id: id.clone(),
        account_id,
        address_book_href: target_book_href,
        contact_uid: uid,
        resource_href,
        etag,
        tier: "saved".to_owned(),
        display_name: vcard.display_name,
        email: vcard.email,
        additional_emails_json: serde_json::to_string(&vcard.additional_emails)
            .unwrap_or_else(|_| "[]".into()),
        phones_json: serde_json::to_string(&vcard.phones).unwrap_or_else(|_| "[]".into()),
        organization: vcard.organization,
        title: vcard.title,
        notes: vcard.notes,
        interaction_count: vcard.interaction_count,
        last_interacted_at: vcard.last_interacted_at,
        suppressed: false,
        raw_vcard,
    };
    store.upsert_contact(&row).map_err(|e| e.to_string())?;
    Ok(row.into())
}

pub async fn delete_contact(account_id: String, contact_id: String) -> Result<(), String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    if let Some(row) = store.get_contact(&contact_id).map_err(|e| e.to_string())? {
        if let (Some(res_href), (_, Some(carddav_home))) =
            (row.resource_href.as_deref(), effective_dav_home_urls(&acc))
        {
            if let Ok((auth, _)) = resolve_dav_auth(&store, &acc).await {
                if let Ok(url) = dav::resolve_dav_url(&carddav_home, res_href) {
                    let _ = dav::delete_dav_resource(&url, &auth).await;
                }
            }
        }
    }
    store.delete_contact(&contact_id).map_err(|e| e.to_string())
}

/// Forget a remembered address (Outlook-style `×`): suppresses locally AND removes from
/// server `mailmaster-collected/` so it stays forgotten across all connected devices.
pub async fn forget_remembered_contact(
    account_id: String,
    contact_id: String,
) -> Result<(), String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    if let Some(old) = store
        .suppress_remembered_contact(&contact_id)
        .map_err(|e| e.to_string())?
    {
        if let (Some(res_href), (_, Some(carddav_home))) =
            (old.resource_href.as_deref(), effective_dav_home_urls(&acc))
        {
            if let Ok((auth, _)) = resolve_dav_auth(&store, &acc).await {
                if let Ok(url) = dav::resolve_dav_url(&carddav_home, res_href) {
                    let _ = dav::delete_dav_resource(&url, &auth).await;
                }
            }
        }
    }
    Ok(())
}

/// Promote a remembered contact into the Personal Saved Address Book (local + CardDAV server).
pub async fn promote_remembered_contact(
    account_id: String,
    contact_id: String,
) -> Result<ContactDto, String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    let books = store.list_address_books(&account_id).unwrap_or_default();
    let personal_href = books
        .iter()
        .find(|b| b.kind == "personal" && !b.is_read_only)
        .map(|b| b.href.clone())
        .unwrap_or_else(|| "local".to_owned());

    let Some((promoted, old_href)) = store
        .promote_remembered_contact(&contact_id, &personal_href)
        .map_err(|e| e.to_string())?
    else {
        return Err("Contact not found".into());
    };

    if let (Some(rem_href), (_, Some(carddav_home))) =
        (old_href.as_deref(), effective_dav_home_urls(&acc))
    {
        if let Ok((auth, _)) = resolve_dav_auth(&store, &acc).await {
            if let Ok(url) = dav::resolve_dav_url(&carddav_home, rem_href) {
                let _ = dav::delete_dav_resource(&url, &auth).await;
            }
        }
    }

    save_contact(account_id, promoted.into()).await
}

/// Scan the encrypted Sent folder to populate Remembered Contacts and push them to CardDAV.
pub async fn backfill_remembered_contacts(account_id: String) -> Result<u32, String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    let books = store.list_address_books(&account_id).unwrap_or_default();
    let collected_href = books
        .iter()
        .find(|b| b.kind == "collected")
        .map(|b| b.href.clone())
        .unwrap_or_else(|| "collected".to_owned());
    let rows = store
        .backfill_remembered_contacts_from_sent(&acc.id, &acc.email, &collected_href)
        .map_err(|e| e.to_string())?;
    let count = rows.len() as u32;
    if !rows.is_empty() {
        let _ = push_remembered_contacts_best_effort(&store, &acc, &rows).await;
    }
    Ok(count)
}

/// Two-way CalDAV sync using OAuth2 Bearer auth (zero App Password on OAuth-enabled SOGo)
/// or Basic Auth fallback.
pub async fn sync_account_calendars(account_id: String) -> Result<CalendarSyncOutcomeDto, String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    let (caldav_home_opt, _) = effective_dav_home_urls(&acc);
    let Some(caldav_home) = caldav_home_opt else {
        return Ok(CalendarSyncOutcomeDto {
            calendars_synced: 0,
            events_pulled: 0,
            auth_mode: "local_only".into(),
            note: "No CalDAV server URL configured for this account — using local encrypted Calendar.".into(),
        });
    };

    let (auth, auth_mode) = resolve_dav_auth(&store, &acc).await?;
    let collections = dav::discover_collections(&caldav_home, true, &auth).await?;

    let mut calendars_synced = 0u32;
    let mut events_pulled = 0u32;
    let default_palette = ["#4F8CFF", "#22C55E", "#F59E0B", "#EC4899", "#8B5CF6"];

    for (idx, col) in collections.iter().enumerate() {
        let color = col
            .color_hex
            .clone()
            .unwrap_or_else(|| default_palette[idx % default_palette.len()].to_owned());
        let is_default = col.href.to_ascii_lowercase().contains("/personal/") || idx == 0;
        store
            .upsert_calendar(&CalendarRow {
                id: format!("{}::{}", acc.id, col.href),
                account_id: acc.id.clone(),
                href: col.href.clone(),
                display_name: col.display_name.clone(),
                color_hex: color,
                is_read_only: col.is_read_only,
                is_default,
                ctag: col.ctag.clone(),
            })
            .map_err(|e| e.to_string())?;

        let col_url = dav::resolve_dav_url(&caldav_home, &col.href)?;
        let remote_metas = match dav::list_collection_etags(&col_url, &auth).await {
            Ok(m) => m,
            Err(_) => continue,
        };
        let local_etags = store
            .list_calendar_event_etags(&acc.id, &col.href)
            .unwrap_or_default();

        let remote_href_set: std::collections::HashSet<&str> =
            remote_metas.iter().map(|m| m.href.as_str()).collect();
        for local_href in local_etags.keys() {
            if !remote_href_set.contains(local_href.as_str()) {
                let _ = store.delete_calendar_event_by_href(&acc.id, local_href);
            }
        }

        let mut to_fetch = Vec::new();
        for meta in &remote_metas {
            let unchanged = local_etags
                .get(&meta.href)
                .map(|loc_etag| loc_etag.is_some() && loc_etag == &meta.etag)
                .unwrap_or(false);
            if !unchanged {
                to_fetch.push(meta.href.clone());
            }
        }

        let fetched = dav::fetch_dav_resources(&col_url, &to_fetch, true, &auth).await?;
        for res in fetched {
            for ev in dav::parse_ics_events(&res.body) {
                let attendees_json =
                    serde_json::to_string(&ev.attendees).unwrap_or_else(|_| "[]".into());
                let row = CalendarEventRow {
                    id: format!("{}::{}", acc.id, ev.uid),
                    account_id: acc.id.clone(),
                    calendar_href: col.href.clone(),
                    calendar_name: col.display_name.clone(),
                    event_uid: ev.uid,
                    resource_href: Some(res.href.clone()),
                    etag: res.etag.clone(),
                    summary: ev.summary,
                    description: ev.description,
                    location: ev.location,
                    start_unix: ev.start_unix,
                    end_unix: ev.end_unix,
                    all_day: ev.all_day,
                    organizer: ev.organizer_email,
                    attendees_json,
                    rrule: ev.rrule,
                    status: ev.status,
                    raw_ics: res.body.clone(),
                };
                store
                    .upsert_calendar_event(&row)
                    .map_err(|e| e.to_string())?;
                events_pulled += 1;
            }
        }
        calendars_synced += 1;
    }

    Ok(CalendarSyncOutcomeDto {
        calendars_synced,
        events_pulled,
        auth_mode: auth_mode.clone(),
        note: format!(
            "Synced {calendars_synced} calendar(s) via {auth_mode}: {events_pulled} event(s) updated."
        ),
    })
}

pub fn list_account_calendars(account_id: String) -> Result<Vec<CalendarDto>, String> {
    let store = get_store()?;
    let cals = store.list_calendars(&account_id).map_err(|e| e.to_string())?;
    Ok(cals.into_iter().map(Into::into).collect())
}

/// List calendar events within `[window_start_unix, window_end_unix]`, expanding bounded `RRULE`
/// recurrences cleanly and extracting meeting URLs for Link Security Interstitial handling.
pub fn list_calendar_events(
    account_id: String,
    window_start_unix: i64,
    window_end_unix: i64,
) -> Result<Vec<CalendarEventDto>, String> {
    let store = get_store()?;
    let rows = store
        .list_calendar_events(&account_id)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        let occs = dav::expand_event_occurrences(
            r.start_unix,
            r.end_unix,
            r.rrule.as_deref(),
            window_start_unix,
            window_end_unix,
        );
        if occs.is_empty() {
            continue;
        }
        let mut urls = dav::extract_urls_from_text(&r.location);
        for u in dav::extract_urls_from_text(&r.description) {
            if !urls.contains(&u) {
                urls.push(u);
            }
        }
        let is_synced = r
            .resource_href
            .as_deref()
            .map(|h| !h.trim().is_empty())
            .unwrap_or(false);
        for occ in occs {
            out.push(CalendarEventDto {
                id: r.id.clone(),
                account_id: r.account_id.clone(),
                calendar_href: r.calendar_href.clone(),
                calendar_name: r.calendar_name.clone(),
                event_uid: r.event_uid.clone(),
                summary: r.summary.clone(),
                description: r.description.clone(),
                location: r.location.clone(),
                start_unix: occ.start_unix,
                end_unix: occ.end_unix,
                all_day: r.all_day,
                organizer: r.organizer.clone(),
                attendees_json: r.attendees_json.clone(),
                rrule: r.rrule.clone(),
                status: r.status.clone(),
                meeting_urls: urls.clone(),
                is_synced,
            });
        }
    }
    out.sort_by_key(|e| (e.start_unix, e.summary.clone()));
    Ok(out)
}

/// Create or update a calendar event in encrypted SQLCipher AND sync via CalDAV `PUT`.
pub async fn save_calendar_event(
    account_id: String,
    event: CalendarEventDto,
) -> Result<CalendarEventDto, String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    let existing = if !event.id.trim().is_empty() {
        store
            .get_calendar_event(&event.id)
            .map_err(|e| e.to_string())?
    } else {
        None
    };

    let cals = store.list_calendars(&account_id).unwrap_or_default();
    let (target_cal_href, target_cal_name) = if !event.calendar_href.trim().is_empty() {
        let name = cals
            .iter()
            .find(|c| c.href == event.calendar_href)
            .map(|c| c.display_name.clone())
            .unwrap_or_else(|| {
                if event.calendar_name.is_empty() {
                    "Personal".into()
                } else {
                    event.calendar_name.clone()
                }
            });
        (event.calendar_href.clone(), name)
    } else if let Some(c) = cals.iter().find(|c| c.is_default && !c.is_read_only).or_else(|| cals.iter().find(|c| !c.is_read_only)) {
        (c.href.clone(), c.display_name.clone())
    } else {
        ("local".to_owned(), "Personal".to_owned())
    };

    let uid = if !event.event_uid.trim().is_empty() {
        event.event_uid.clone()
    } else if let Some(ref ex) = existing {
        ex.event_uid.clone()
    } else {
        format!("mm-evt-{}", Uuid::new_v4())
    };
    let id = existing
        .as_ref()
        .map(|e| e.id.clone())
        .unwrap_or_else(|| format!("{account_id}::{uid}"));

    let attendees: Vec<dav::CalendarAttendee> =
        serde_json::from_str(&event.attendees_json).unwrap_or_default();
    let parsed_ev = ParsedCalendarEvent {
        uid: uid.clone(),
        summary: event.summary.trim().to_owned(),
        description: event.description.trim().to_owned(),
        location: event.location.trim().to_owned(),
        start_unix: event.start_unix,
        end_unix: event.end_unix.max(event.start_unix + 900),
        all_day: event.all_day,
        organizer_email: event.organizer.clone().or_else(|| Some(acc.email.clone())),
        organizer_name: Some(acc.display_name.clone()),
        attendees,
        rrule: event.rrule.clone().filter(|r| !r.trim().is_empty()),
        status: if event.status.trim().is_empty() {
            "CONFIRMED".to_owned()
        } else {
            event.status.trim().to_ascii_uppercase()
        },
        method: None,
        raw_ics: String::new(),
    };
    let raw_ics = dav::serialize_ics_event(&parsed_ev);

    let mut resource_href = existing.as_ref().and_then(|e| e.resource_href.clone());
    let mut etag = existing.as_ref().and_then(|e| e.etag.clone());

    if let (Some(caldav_home), _) = effective_dav_home_urls(&acc) {
        if target_cal_href != "local" {
            if let Ok((auth, _)) = resolve_dav_auth(&store, &acc).await {
                let res_href = resource_href.clone().unwrap_or_else(|| {
                    if target_cal_href.ends_with('/') {
                        format!("{target_cal_href}{uid}.ics")
                    } else {
                        format!("{target_cal_href}/{uid}.ics")
                    }
                });
                let res_url = dav::resolve_dav_url(&caldav_home, &res_href)?;
                let new_etag = dav::put_dav_resource(
                    &res_url,
                    "text/calendar; charset=utf-8",
                    &raw_ics,
                    etag.as_deref(),
                    &auth,
                )
                .await?;
                resource_href = Some(res_href);
                if new_etag.is_some() {
                    etag = new_etag;
                }
            }
        }
    }

    let is_synced = resource_href
        .as_deref()
        .map(|h| !h.trim().is_empty())
        .unwrap_or(false);
    let mut urls = dav::extract_urls_from_text(&parsed_ev.location);
    for u in dav::extract_urls_from_text(&parsed_ev.description) {
        if !urls.contains(&u) {
            urls.push(u);
        }
    }

    let row = CalendarEventRow {
        id: id.clone(),
        account_id: account_id.clone(),
        calendar_href: target_cal_href.clone(),
        calendar_name: target_cal_name.clone(),
        event_uid: uid.clone(),
        resource_href,
        etag,
        summary: parsed_ev.summary.clone(),
        description: parsed_ev.description.clone(),
        location: parsed_ev.location.clone(),
        start_unix: parsed_ev.start_unix,
        end_unix: parsed_ev.end_unix,
        all_day: parsed_ev.all_day,
        organizer: parsed_ev.organizer_email.clone(),
        attendees_json: event.attendees_json.clone(),
        rrule: parsed_ev.rrule.clone(),
        status: parsed_ev.status.clone(),
        raw_ics,
    };
    store
        .upsert_calendar_event(&row)
        .map_err(|e| e.to_string())?;

    Ok(CalendarEventDto {
        id,
        account_id,
        calendar_href: target_cal_href,
        calendar_name: target_cal_name,
        event_uid: uid,
        summary: parsed_ev.summary,
        description: parsed_ev.description,
        location: parsed_ev.location,
        start_unix: parsed_ev.start_unix,
        end_unix: parsed_ev.end_unix,
        all_day: parsed_ev.all_day,
        organizer: parsed_ev.organizer_email,
        attendees_json: event.attendees_json,
        rrule: parsed_ev.rrule,
        status: parsed_ev.status,
        meeting_urls: urls,
        is_synced,
    })
}

pub async fn delete_calendar_event(account_id: String, event_id: String) -> Result<(), String> {
    let store = get_store()?;
    let acc = find_account_record(&store, &account_id)?;
    if let Some(row) = store
        .get_calendar_event(&event_id)
        .map_err(|e| e.to_string())?
    {
        if let (Some(res_href), (Some(caldav_home), _)) =
            (row.resource_href.as_deref(), effective_dav_home_urls(&acc))
        {
            if let Ok((auth, _)) = resolve_dav_auth(&store, &acc).await {
                if let Ok(url) = dav::resolve_dav_url(&caldav_home, res_href) {
                    let _ = dav::delete_dav_resource(&url, &auth).await;
                }
            }
        }
    }
    store
        .delete_calendar_event(&event_id)
        .map_err(|e| e.to_string())
}

/// Extract an `.ics` / `text/calendar` invitation from a decrypted message inside `EncryptedBlobVault`.
/// Never auto-adds events to the calendar — requires explicit user RSVP action.
pub fn get_message_calendar_invite(
    message_id: String,
) -> Result<Option<MessageCalendarInviteDto>, String> {
    let store = get_store()?;
    let Some(detail) = store
        .get_message_full_detail(&message_id)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let Some(blob_id) = detail.raw_eml_blob_id.as_deref() else {
        return Ok(None);
    };
    let raw_bytes = match store.read_quarantine_blob(blob_id, "raw_eml") {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    let parsed = parse_email_bounded(&raw_bytes).map_err(|e| e.to_string())?;
    let ics_text = parsed.attachments.iter().find_map(|att| {
        let mime_l = att.declared_mime.to_ascii_lowercase();
        let name_l = att.filename.to_ascii_lowercase();
        if mime_l.contains("text/calendar")
            || mime_l.contains("application/ics")
            || name_l.ends_with(".ics")
        {
            String::from_utf8(att.bytes.clone()).ok()
        } else {
            None
        }
    });
    let Some(ics) = ics_text else {
        return Ok(None);
    };
    let Some(ev) = dav::parse_ics_events(&ics).into_iter().next() else {
        return Ok(None);
    };
    let mut urls = dav::extract_urls_from_text(&ev.location);
    for u in dav::extract_urls_from_text(&ev.description) {
        if !urls.contains(&u) {
            urls.push(u);
        }
    }
    Ok(Some(MessageCalendarInviteDto {
        uid: ev.uid,
        summary: ev.summary,
        description: ev.description,
        location: ev.location,
        start_unix: ev.start_unix,
        end_unix: ev.end_unix,
        all_day: ev.all_day,
        organizer_email: ev.organizer_email,
        organizer_name: ev.organizer_name,
        method: ev.method.unwrap_or_else(|| "REQUEST".into()),
        meeting_urls: urls,
    }))
}

/// Explicitly respond (`ACCEPTED` / `TENTATIVE` / `DECLINED`) to an email `.ics` invitation:
/// 1. If Accepted or Tentative, saves the event into the user's CalDAV calendar (synced to server).
/// 2. Sends an RFC 5546 iTIP `METHOD:REPLY` (`text/calendar; method=REPLY`) to the organizer via SMTP.
pub async fn respond_to_calendar_invite(
    message_id: String,
    partstat: String,
) -> Result<String, String> {
    let store = get_store()?;
    let detail = store
        .get_message_full_detail(&message_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Message not found".to_owned())?;
    let acc = find_account_record(&store, &detail.account_id)?;
    let invite = get_message_calendar_invite(message_id)?
        .ok_or_else(|| "No calendar invite found in this message".to_owned())?;

    let norm_stat = match partstat.trim().to_ascii_uppercase().as_str() {
        "ACCEPTED" | "ACCEPT" => "ACCEPTED",
        "TENTATIVE" | "MAYBE" => "TENTATIVE",
        "DECLINED" | "DECLINE" => "DECLINED",
        _ => return Err("Invalid RSVP status (use ACCEPTED, TENTATIVE, or DECLINED)".into()),
    };

    if norm_stat != "DECLINED" {
        let dto = CalendarEventDto {
            id: format!("{}::{}", acc.id, invite.uid),
            account_id: acc.id.clone(),
            calendar_href: String::new(),
            calendar_name: String::new(),
            event_uid: invite.uid.clone(),
            summary: invite.summary.clone(),
            description: invite.description.clone(),
            location: invite.location.clone(),
            start_unix: invite.start_unix,
            end_unix: invite.end_unix,
            all_day: invite.all_day,
            organizer: invite.organizer_email.clone(),
            attendees_json: "[]".into(),
            rrule: None,
            status: if norm_stat == "TENTATIVE" {
                "TENTATIVE".into()
            } else {
                "CONFIRMED".into()
            },
            meeting_urls: invite.meeting_urls.clone(),
            is_synced: false,
        };
        let _ = save_calendar_event(acc.id.clone(), dto).await?;
    }

    let organizer = invite
        .organizer_email
        .clone()
        .filter(|e| e.contains('@'))
        .unwrap_or_else(|| detail.from_address.clone());

    if organizer.contains('@') && !organizer.eq_ignore_ascii_case(&acc.email) {
        let (imap_auth, smtp_auth) = resolve_imap_and_smtp_auth(&store, &acc).await?;
        let parsed_inv = ParsedCalendarEvent {
            uid: invite.uid,
            summary: invite.summary.clone(),
            description: invite.description,
            location: invite.location,
            start_unix: invite.start_unix,
            end_unix: invite.end_unix,
            all_day: invite.all_day,
            organizer_email: Some(organizer.clone()),
            organizer_name: invite.organizer_name,
            attendees: Vec::new(),
            rrule: None,
            status: "CONFIRMED".into(),
            method: Some("REQUEST".into()),
            raw_ics: String::new(),
        };
        let reply_ics = dav::build_itip_reply_ics(&parsed_inv, &acc.email, &acc.display_name, norm_stat);
        let label = match norm_stat {
            "ACCEPTED" => "Accepted",
            "TENTATIVE" => "Tentatively accepted",
            _ => "Declined",
        };
        let email = smtp::OutgoingEmail {
            from_name: acc.display_name.clone(),
            from_address: acc.email.clone(),
            to_addresses: vec![organizer.clone()],
            cc_addresses: Vec::new(),
            bcc_addresses: Vec::new(),
            subject: format!("{label}: {}", invite.summary),
            body_plain: format!("{} has {label} the invitation: {}.", acc.display_name, invite.summary),
            body_html: None,
            calendar_ics: Some(("REPLY".into(), reply_ics)),
            in_reply_to: None,
            references: Vec::new(),
            attachments: Vec::new(),
        };
        send_email_and_archive_sent(&store, &acc, &imap_auth, &smtp_auth, &email).await?;
        return Ok(format!("{label} and sent RSVP reply to {organizer}"));
    }

    Ok(format!("Updated event status to {norm_stat}"))
}

// ============================================================================
// Zero-Knowledge End-to-End Encrypted (E2EE) Cross-Device Account Vault Sync
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountVaultSyncStatusDto {
    pub hub_available: bool,
    pub hub_account_id: Option<String>,
    pub hub_email: Option<String>,
    pub hub_host: Option<String>,
    pub enabled_locally: bool,
    pub remote_exists: Option<bool>,
    pub remote_revision: i64,
    pub local_revision: i64,
    pub last_synced_at: Option<i64>,
    pub synced_account_count: u32,
    pub local_syncable_account_count: u32,
    pub remote_updated_by_device: Option<String>,
    pub remote_updated_at: Option<i64>,
    pub status_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountVaultSyncResultDto {
    pub revision: i64,
    pub imported_count: u32,
    pub updated_count: u32,
    pub removed_count: u32,
    pub pushed_remote: bool,
    pub total_synced_accounts: u32,
    pub summary: String,
}

async fn resolve_hub_oauth_access_token(
    store: &EncryptedStore,
    hub_acc: &AccountRecord,
) -> Result<String, String> {
    let creds = store
        .get_oauth_credentials(&hub_acc.id)
        .map_err(|e| e.to_string())?;
    let now = chrono::Utc::now().timestamp();
    let needs_refresh = creds.expires_at.map(|e| e <= now + 120).unwrap_or(false)
        || creds.access_token.is_none();

    if needs_refresh {
        let refresh = creds
            .refresh_token
            .as_ref()
            .ok_or_else(|| {
                "Hub OAuth2 token expired and no refresh token is stored — please sign in again"
                    .to_owned()
            })?;
        let token_url = hub_acc
            .oauth_token_url
            .as_deref()
            .ok_or_else(|| "Missing OAuth2 token URL on sync hub account".to_owned())?;
        let client_id = hub_acc
            .oauth_client_id
            .as_deref()
            .ok_or_else(|| "Missing OAuth2 client ID on sync hub account".to_owned())?;
        let refreshed = oauth2::refresh_access_token(
            token_url,
            client_id,
            creds.client_secret.as_deref().map(|s| s.as_str()),
            refresh,
        )
        .await?;
        store
            .update_oauth_tokens(
                &hub_acc.id,
                &refreshed.access_token,
                refreshed.refresh_token.as_deref(),
                refreshed.expires_at_unix,
            )
            .map_err(|e| e.to_string())?;
        Ok(refreshed.access_token)
    } else {
        Ok(creds
            .access_token
            .ok_or_else(|| "Missing sealed OAuth2 access token on sync hub account".to_owned())?
            .to_string())
    }
}

async fn build_account_sync_oauth_client(
    store: &EncryptedStore,
    hub_acc: &AccountRecord,
) -> Result<MailcowApiClient, String> {
    if !account_sync::is_eligible_sync_hub(hub_acc) {
        return Err(
            "Cross-device Encrypted Account Sync requires an OAuth2 Mailcow mailbox (e.g. Xtremission)."
                .to_owned(),
        );
    }
    let base_url = hub_acc
        .mailcow_base_url
        .clone()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| format!("https://{}", hub_acc.imap_host.trim()));
    let access_token = resolve_hub_oauth_access_token(store, hub_acc).await?;
    MailcowApiClient::new_oauth(&base_url, &access_token).map_err(|e| e.to_string())
}

fn format_sync_summary(
    rev: i64,
    imported: u32,
    updated: u32,
    removed: u32,
    pushed: bool,
    total: u32,
) -> String {
    let mut parts = Vec::new();
    if imported > 0 {
        parts.push(format!("{imported} imported"));
    }
    if updated > 0 {
        parts.push(format!("{updated} updated"));
    }
    if removed > 0 {
        parts.push(format!("{removed} removed"));
    }
    if pushed {
        parts.push(format!("pushed rev {rev}"));
    }
    if parts.is_empty() {
        format!("Up to date (rev {rev} · {total} synced account{})", if total == 1 { "" } else { "s" })
    } else {
        format!(
            "Synced ({}) · {total} account{} in vault",
            parts.join(", "),
            if total == 1 { "" } else { "s" }
        )
    }
}

/// Generate a high-entropy 120-bit recovery passphrase (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`)
/// from the OS CSPRNG for Zero-Knowledge Account Vault Sync.
pub fn generate_strong_sync_passphrase() -> String {
    account_sync::generate_strong_passphrase()
}

/// Inspect local and (optionally) remote Zero-Knowledge Account Vault Sync status.
/// When `check_remote` is `true`, probes `GET /mailmaster-user-api/v1/get/account-vault/self`
/// so newly signed-in devices automatically detect an existing encrypted vault.
pub async fn get_account_vault_sync_status(
    hub_account_id: Option<String>,
    check_remote: bool,
) -> Result<AccountVaultSyncStatusDto, String> {
    let store = get_store()?;
    let hub_opt = account_sync::resolve_hub_account(&store, hub_account_id.as_deref())?;
    let local_meta = account_sync::load_local_sync_meta(&store);
    let has_local_key = account_sync::load_local_sync_key(&store)?.is_some();

    let Some(hub) = hub_opt else {
        return Ok(AccountVaultSyncStatusDto {
            hub_available: false,
            hub_account_id: None,
            hub_email: None,
            hub_host: None,
            enabled_locally: false,
            remote_exists: None,
            remote_revision: 0,
            local_revision: 0,
            last_synced_at: None,
            synced_account_count: 0,
            local_syncable_account_count: 0,
            remote_updated_by_device: None,
            remote_updated_at: None,
            status_note: Some(
                "Sign in to your Xtremission / Mailcow OAuth2 account first to enable cross-device account sync."
                    .to_owned(),
            ),
        });
    };

    let local_syncable = account_sync::export_local_syncable_accounts(
        &store,
        &hub.id,
        &hub.email,
        local_meta.as_ref(),
    )
    .map(|v| v.len() as u32)
    .unwrap_or(0);

    let enabled_locally = has_local_key
        && local_meta
            .as_ref()
            .map(|m| m.hub_account_id == hub.id || m.hub_email.eq_ignore_ascii_case(&hub.email))
            .unwrap_or(false);

    let mut remote_exists = None;
    let mut remote_revision = 0;
    let mut remote_updated_by_device = None;
    let mut remote_updated_at = None;
    let mut status_note = None;

    if check_remote {
        match build_account_sync_oauth_client(&store, &hub).await {
            Ok(client) => match client.get_account_vault().await {
                Ok(env) => {
                    remote_exists = Some(env.exists);
                    if env.exists {
                        remote_revision = env.revision;
                        if !env.updated_by_device.trim().is_empty() {
                            remote_updated_by_device = Some(env.updated_by_device);
                        }
                        if env.updated_at > 0 {
                            remote_updated_at = Some(env.updated_at);
                        }
                    }
                }
                Err(e) => {
                    status_note = Some(format!("Could not check server vault: {e}"));
                }
            },
            Err(e) => {
                status_note = Some(e);
            }
        }
    }

    Ok(AccountVaultSyncStatusDto {
        hub_available: true,
        hub_account_id: Some(hub.id),
        hub_email: Some(hub.email),
        hub_host: Some(hub.imap_host),
        enabled_locally,
        remote_exists,
        remote_revision,
        local_revision: local_meta.as_ref().map(|m| m.last_revision).unwrap_or(0),
        last_synced_at: local_meta.as_ref().map(|m| m.last_synced_at),
        synced_account_count: local_meta.as_ref().map(|m| m.synced_account_count).unwrap_or(0),
        local_syncable_account_count: local_syncable,
        remote_updated_by_device,
        remote_updated_at,
        status_note,
    })
}

/// Enable Zero-Knowledge E2EE Account Vault Sync (on the first device) OR unlock & import
/// an existing encrypted sync vault (on additional devices) using the user's Sync Passphrase.
/// The passphrase never leaves Rust; only the Argon2id-derived key is sealed inside SQLCipher.
pub async fn setup_or_unlock_account_vault_sync(
    hub_account_id: String,
    passphrase: String,
    device_name: String,
) -> Result<AccountVaultSyncResultDto, String> {
    account_sync::validate_passphrase(&passphrase)?;
    let store = get_store()?;
    let hub = account_sync::resolve_hub_account(&store, Some(&hub_account_id))?
        .ok_or_else(|| "Sync hub Mailcow OAuth2 account not found.".to_owned())?;
    let client = build_account_sync_oauth_client(&store, &hub).await?;

    let remote_env = client.get_account_vault().await.map_err(|e| e.to_string())?;
    let (salt_b64, mem_kib, iters, lanes) = if remote_env.exists {
        (
            remote_env.kdf_salt_b64.clone(),
            remote_env.kdf_mem_kib.max(16_384),
            remote_env.kdf_iters.max(1),
            remote_env.kdf_lanes.max(1),
        )
    } else {
        use base64::Engine as _;
        let salt = core_crypto::random_bytes(32);
        (
            base64::engine::general_purpose::STANDARD.encode(salt),
            account_sync::DEFAULT_KDF_MEM_KIB,
            account_sync::DEFAULT_KDF_ITERS,
            account_sync::DEFAULT_KDF_LANES,
        )
    };

    let pass_owned = passphrase;
    let salt_for_kdf = salt_b64.clone();
    let sync_key = tokio::task::spawn_blocking(move || {
        account_sync::derive_sync_key(&pass_owned, &salt_for_kdf, mem_kib, iters, lanes)
    })
    .await
    .map_err(|e| format!("KDF worker error: {e}"))??;

    // Verify decryption BEFORE saving sync_key locally when unlocking an existing server vault!
    if remote_env.exists {
        let _ = account_sync::decrypt_vault_envelope(&sync_key, &hub.email, &remote_env)?;
    }

    let (rev, imported, updated, removed, pushed, total) = account_sync::run_sync_loop(
        &client,
        &store,
        &hub,
        &sync_key,
        &salt_b64,
        mem_kib,
        iters,
        lanes,
        &device_name,
        !remote_env.exists,
    )
    .await?;

    account_sync::save_local_sync_key(&store, &sync_key)?;
    let summary = format_sync_summary(rev, imported, updated, removed, pushed, total);
    Ok(AccountVaultSyncResultDto {
        revision: rev,
        imported_count: imported,
        updated_count: updated,
        removed_count: removed,
        pushed_remote: pushed,
        total_synced_accounts: total,
        summary,
    })
}

/// Run a bidirectional E2EE Account Vault Sync using the locally unlocked key in SQLCipher.
pub async fn sync_account_vault_now(
    hub_account_id: Option<String>,
    device_name: String,
) -> Result<AccountVaultSyncResultDto, String> {
    let store = get_store()?;
    let meta = account_sync::load_local_sync_meta(&store).ok_or_else(|| {
        "Encrypted Account Vault Sync is not enabled on this device yet.".to_owned()
    })?;
    let sync_key = account_sync::load_local_sync_key(&store)?.ok_or_else(|| {
        "Encrypted Account Vault Sync is locked on this device — please unlock with your Sync Passphrase."
            .to_owned()
    })?;
    let target_hub = hub_account_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&meta.hub_account_id);
    let hub = account_sync::resolve_hub_account(&store, Some(target_hub))?
        .ok_or_else(|| "Sync hub account not found.".to_owned())?;
    let client = build_account_sync_oauth_client(&store, &hub).await?;

    let (rev, imported, updated, removed, pushed, total) = account_sync::run_sync_loop(
        &client,
        &store,
        &hub,
        &sync_key,
        &meta.kdf_salt_b64,
        meta.kdf_mem_kib,
        meta.kdf_iters,
        meta.kdf_lanes,
        &device_name,
        false,
    )
    .await?;

    let summary = format_sync_summary(rev, imported, updated, removed, pushed, total);
    Ok(AccountVaultSyncResultDto {
        revision: rev,
        imported_count: imported,
        updated_count: updated,
        removed_count: removed,
        pushed_remote: pushed,
        total_synced_accounts: total,
        summary,
    })
}

/// Wipe the locally cached E2EE Account Vault Sync key from this device without touching
/// local email accounts or the remote encrypted server vault.
pub fn lock_account_vault_sync_locally() -> Result<bool, String> {
    let store = get_store()?;
    account_sync::clear_local_sync_state(&store)?;
    Ok(true)
}

/// Atomically rotate the user's Zero-Knowledge Account Vault Sync passphrase (fresh 32-byte salt +
/// re-encrypted ciphertext uploaded via CAS). Other devices will prompt for the new passphrase.
pub async fn rotate_account_vault_passphrase(
    hub_account_id: String,
    new_passphrase: String,
    device_name: String,
) -> Result<AccountVaultSyncResultDto, String> {
    account_sync::validate_passphrase(&new_passphrase)?;
    let store = get_store()?;
    let hub = account_sync::resolve_hub_account(&store, Some(&hub_account_id))?
        .ok_or_else(|| "Sync hub Mailcow OAuth2 account not found.".to_owned())?;
    let client = build_account_sync_oauth_client(&store, &hub).await?;

    // Pull & merge latest revision with the OLD key first if unlocked locally, so zero accounts are lost.
    if let (Some(meta), Some(old_key)) = (
        account_sync::load_local_sync_meta(&store),
        account_sync::load_local_sync_key(&store)?,
    ) {
        let _ = account_sync::run_sync_loop(
            &client,
            &store,
            &hub,
            &old_key,
            &meta.kdf_salt_b64,
            meta.kdf_mem_kib,
            meta.kdf_iters,
            meta.kdf_lanes,
            &device_name,
            false,
        )
        .await;
    }

    use base64::Engine as _;
    let new_salt_b64 =
        base64::engine::general_purpose::STANDARD.encode(core_crypto::random_bytes(32));
    let mem_kib = account_sync::DEFAULT_KDF_MEM_KIB;
    let iters = account_sync::DEFAULT_KDF_ITERS;
    let lanes = account_sync::DEFAULT_KDF_LANES;
    let salt_for_kdf = new_salt_b64.clone();
    let new_key = tokio::task::spawn_blocking(move || {
        account_sync::derive_sync_key(&new_passphrase, &salt_for_kdf, mem_kib, iters, lanes)
    })
    .await
    .map_err(|e| format!("KDF worker error: {e}"))??;

    let remote_env = client.get_account_vault().await.map_err(|e| e.to_string())?;
    let expected_rev = if remote_env.exists {
        remote_env.revision
    } else {
        0
    };
    let next_rev = expected_rev + 1;
    let now_unix = chrono::Utc::now().timestamp();
    let local_meta = account_sync::load_local_sync_meta(&store);
    let merged_accounts = account_sync::export_local_syncable_accounts(
        &store,
        &hub.id,
        &hub.email,
        local_meta.as_ref(),
    )?;
    let clean_device = if device_name.trim().is_empty() {
        "MailMaster Device".to_owned()
    } else {
        device_name.trim().chars().take(120).collect()
    };
    let payload = account_sync::SyncedAccountVaultPayload {
        schema_version: account_sync::VAULT_SCHEMA_VERSION,
        revision: next_rev,
        updated_at: now_unix,
        updated_by_device: clean_device,
        accounts: merged_accounts.clone(),
        deleted_emails: Vec::new(),
    };
    let put_req = account_sync::encrypt_vault_payload(
        &new_key,
        &hub.email,
        &new_salt_b64,
        mem_kib,
        iters,
        lanes,
        expected_rev,
        &payload,
    )?;

    let saved = match client
        .put_account_vault(&put_req)
        .await
        .map_err(|e| e.to_string())?
    {
        core_mailcow::AccountVaultPutOutcome::Saved(env) => env,
        core_mailcow::AccountVaultPutOutcome::Conflict { .. } => {
            return Err("Vault changed concurrently during passphrase rotation; please retry.".to_owned());
        }
    };

    account_sync::save_local_sync_key(&store, &new_key)?;
    let mut ts_map = HashMap::with_capacity(merged_accounts.len());
    for a in &merged_accounts {
        ts_map.insert(a.email.trim().to_ascii_lowercase(), a.updated_at);
    }
    account_sync::save_local_sync_meta(
        &store,
        &account_sync::LocalSyncMeta {
            hub_account_id: hub.id,
            hub_email: hub.email,
            kdf_alg: account_sync::KDF_ALG_ARGON2ID.to_owned(),
            kdf_salt_b64: new_salt_b64,
            kdf_mem_kib: mem_kib,
            kdf_iters: iters,
            kdf_lanes: lanes,
            last_revision: saved.revision,
            last_synced_at: chrono::Utc::now().timestamp(),
            synced_account_count: merged_accounts.len() as u32,
            synced_emails_updated_at: ts_map,
            pending_tombstones: Vec::new(),
        },
    )?;

    let total = merged_accounts.len() as u32;
    Ok(AccountVaultSyncResultDto {
        revision: saved.revision,
        imported_count: 0,
        updated_count: 0,
        removed_count: 0,
        pushed_remote: true,
        total_synced_accounts: total,
        summary: format!(
            "Rotated Sync Passphrase and re-encrypted {total} account{} (rev {})",
            if total == 1 { "" } else { "s" },
            saved.revision
        ),
    })
}

/// Permanently delete the user's encrypted sync vault blob from the server and clear local sync state.
/// Does NOT remove any email accounts already saved locally on devices.
pub async fn delete_remote_account_vault(hub_account_id: String) -> Result<bool, String> {
    let store = get_store()?;
    let hub = account_sync::resolve_hub_account(&store, Some(&hub_account_id))?
        .ok_or_else(|| "Sync hub Mailcow OAuth2 account not found.".to_owned())?;
    let client = build_account_sync_oauth_client(&store, &hub).await?;
    let deleted = client
        .delete_account_vault()
        .await
        .map_err(|e| e.to_string())?;
    account_sync::clear_local_sync_state(&store)?;
    Ok(deleted)
}

#[cfg(test)]
mod idle_tests {
    use super::*;

    #[test]
    fn idle_backoff_scales_and_caps_at_60s() {
        assert_eq!(idle_backoff_secs(0), 3);
        assert_eq!(idle_backoff_secs(1), 6);
        assert_eq!(idle_backoff_secs(2), 12);
        assert_eq!(idle_backoff_secs(3), 24);
        assert_eq!(idle_backoff_secs(4), 48);
        assert_eq!(idle_backoff_secs(5), 60);
        assert_eq!(idle_backoff_secs(20), 60);
    }

    #[test]
    fn stop_account_idle_watch_cancels_matching_entries() {
        let (tx1, rx1) = watch::channel(false);
        let (tx2, rx2) = watch::channel(false);
        let (tx3, rx3) = watch::channel(false);
        {
            let mut map = idle_watchers_map().lock().unwrap();
            map.insert(("acc-test-1".into(), "INBOX".into()), (9001, tx1));
            map.insert(("acc-test-1".into(), "Alerts".into()), (9002, tx2));
            map.insert(("acc-test-2".into(), "INBOX".into()), (9003, tx3));
        }

        assert_eq!(
            stop_account_idle_watch(Some("acc-test-1".into()), Some("Alerts".into())),
            1
        );
        assert!(!*rx1.borrow());
        assert!(*rx2.borrow());
        assert!(!*rx3.borrow());

        assert_eq!(stop_account_idle_watch(Some("acc-test-1".into()), None), 1);
        assert!(*rx1.borrow());
        assert!(!*rx3.borrow());

        assert_eq!(stop_account_idle_watch(Some("acc-test-2".into()), None), 1);
        assert!(*rx3.borrow());
    }

    #[test]
    fn spam_burst_pacing_scales_exponentially_for_back_to_back_waves() {
        // Everyday small spam reports incur zero cooldown or burst shift
        assert_eq!(compute_spam_burst_pacing(0, 0, 1), (0, 0));
        assert_eq!(compute_spam_burst_pacing(20, 0, 10), (0, 0));
        // First large bulk wave: 0s pre-cooldown, burst_level 0
        assert_eq!(compute_spam_burst_pacing(0, 0, 605), (0, 0));
        // Consecutive back-to-back bulk waves scale 2s -> 4s -> 8s -> 16s -> 30s cap
        assert_eq!(compute_spam_burst_pacing(605, 1, 200), (2, 1));
        assert_eq!(compute_spam_burst_pacing(805, 2, 200), (4, 2));
        assert_eq!(compute_spam_burst_pacing(1005, 3, 200), (8, 3));
        assert_eq!(compute_spam_burst_pacing(1205, 4, 200), (16, 4));
        assert_eq!(compute_spam_burst_pacing(1405, 5, 200), (30, 4));
        assert_eq!(compute_spam_burst_pacing(1605, 9, 200), (30, 4));
    }

    #[test]
    fn resolve_outgoing_sender_supports_burner_privacy_and_blocks_header_injection() {
        // Default primary account
        let (n0, a0) = resolve_outgoing_sender("Jason Russell", "jrussell@xtremission.com", None, None)
            .expect("default sender");
        assert_eq!(n0, "Jason Russell");
        assert_eq!(a0, "jrussell@xtremission.com");

        // Burner alias with blank name override omits real identity
        let (n1, a1) = resolve_outgoing_sender(
            "Jason Russell",
            "jrussell@xtremission.com",
            Some("  burner99@xtremission.com "),
            Some(""),
        )
        .expect("burner sender");
        assert_eq!(n1, "");
        assert_eq!(a1, "burner99@xtremission.com");

        // Regular alias inherits display name when override is None
        let (n2, a2) = resolve_outgoing_sender(
            "Jason Russell",
            "jrussell@xtremission.com",
            Some("<sales@xtremission.com>"),
            None,
        )
        .expect("named alias sender");
        assert_eq!(n2, "Jason Russell");
        assert_eq!(a2, "sales@xtremission.com");

        // Rejects header injection / malformed addresses
        assert!(resolve_outgoing_sender(
            "Jason Russell",
            "jrussell@xtremission.com",
            Some("evil@xtremission.com\r\nBcc: leak@attacker.test"),
            Some(""),
        )
        .is_err());
        assert!(resolve_outgoing_sender(
            "Jason Russell",
            "jrussell@xtremission.com",
            Some("not-an-email"),
            Some(""),
        )
        .is_err());
    }

    #[test]
    fn prepare_outgoing_attachments_detects_mime_sanitizes_names_and_enforces_limits() {
        let png_bytes = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
            b'D', b'R',
        ];
        let inputs = vec![
            OutgoingAttachmentInputDto {
                filename: "../../secret/photo.png".into(),
                file_path: None,
                bytes: Some(png_bytes),
                blob_id: None,
                content_type: None,
                inline: true,
            },
            OutgoingAttachmentInputDto {
                filename: "notes.pdf".into(),
                file_path: None,
                bytes: Some(b"%PDF-1.7\nbody".to_vec()),
                blob_id: None,
                content_type: None,
                inline: true, // Non-image must NEVER become inline CID
            },
        ];
        let prepared =
            prepare_outgoing_attachments(None, &inputs, "xtremission.com").expect("prepared");
        assert_eq!(prepared.len(), 2);
        assert_eq!(prepared[0].filename, "photo.png");
        assert_eq!(prepared[0].content_type, "image/png");
        assert!(prepared[0]
            .inline_content_id
            .as_deref()
            .is_some_and(|c| c.ends_with("@xtremission.com")));
        assert_eq!(prepared[1].filename, "notes.pdf");
        assert_eq!(prepared[1].content_type, "application/pdf");
        assert!(prepared[1].inline_content_id.is_none());

        // Over-limit single attachment is rejected cleanly
        let huge = vec![OutgoingAttachmentInputDto {
            filename: "huge.bin".into(),
            file_path: None,
            bytes: Some(vec![0u8; MAX_OUTGOING_SINGLE_ATTACHMENT_BYTES + 1]),
            blob_id: None,
            content_type: None,
            inline: false,
        }];
        assert!(prepare_outgoing_attachments(None, &huge, "xtremission.com").is_err());
    }
}
