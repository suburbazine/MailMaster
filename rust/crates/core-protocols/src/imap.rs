//! Hardened async IMAP4rev1/rev2 client over `tokio-rustls` (`async-imap`).
//!
//! Features:
//! - Properly consumes the initial `* OK` server greeting before `LOGIN` or `AUTHENTICATE`
//!   (prevents SASL continuation deadlocks with `OAUTHBEARER` / `XOAUTH2`).
//! - True 2-pass streaming sync:
//!   1. Fast header/envelope stream (`BODY.PEEK[HEADER.FIELDS (...)]`) delivers newest messages in <1s.
//!   2. Streaming full-body (`BODY.PEEK[]`) newest-first fetch updates Safe AST, threat scores & attachments live.
//! - On-demand single-UID fetch when the user taps an email whose full body is not yet downloaded.

use crate::oauth2::{build_oauthbearer_payload, build_xoauth2_payload};
use crate::tls::{connect_implicit_tls, TlsHandshakeInfo};
use async_imap::extensions::idle::IdleResponse;
use async_imap::imap_proto::{MailboxDatum, Response};
use chrono::{Datelike, Duration, Utc};
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::client::TlsStream;

#[derive(Debug, Clone)]
pub enum ImapAuth {
    Password(String),
    OAuth2 {
        access_token: String,
        /// `"xoauth2"` (Google / Microsoft) or `"oauthbearer"` (RFC 7628 / Dovecot OAuth2)
        mechanism: String,
    },
}

struct SaslOAuthAuthenticator {
    response: String,
}

impl async_imap::Authenticator for SaslOAuthAuthenticator {
    type Response = String;

    fn process(&mut self, _challenge: &[u8]) -> Self::Response {
        self.response.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImapFolderInfo {
    pub imap_name: String,
    pub display_name: String,
    pub role: String,
}

#[derive(Debug, Clone)]
pub struct FetchedRawMessage {
    pub uid: u32,
    pub is_read: bool,
    pub is_flagged: bool,
    /// Server-assigned IMAP `INTERNALDATE` Unix timestamp (authoritative fallback when RFC 5322 `Date:` is missing/forged).
    pub internal_date_unix: Option<i64>,
    pub raw_rfc822: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum ImapStreamChunk {
    Folders(Vec<ImapFolderInfo>),
    /// Fast lightweight header-only message (arrives in sub-second Pass 1).
    HeaderMessage(FetchedRawMessage),
    /// Full RFC 5322 message including HTML/plain body & attachments (arrives newest-first in Pass 2).
    FullMessage(FetchedRawMessage),
    /// Lightweight `(uid, is_read, is_flagged)` updates for already-cached messages (zero header re-parse).
    FlagUpdates(Vec<(u32, bool, bool)>),
    Status(String),
}

#[derive(Debug, Clone)]
pub enum ThreatScanChunk {
    Folders(Vec<ImapFolderInfo>),
    FolderStarted {
        folder_name: String,
        folder_display_name: String,
        folder_role: String,
        folder_index: u32,
        total_folders: u32,
        total_messages: u32,
    },
    Message {
        folder_name: String,
        folder_display_name: String,
        folder_role: String,
        raw: FetchedRawMessage,
        is_full_body: bool,
    },
    Status(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImapProbeResult {
    pub ok: bool,
    pub tls: Option<TlsHandshakeInfo>,
    pub folder_count: usize,
    pub error: Option<String>,
}

/// Connect over implicit TLS, consume the initial `* OK` IMAP greeting, and authenticate.
async fn connect_and_login(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    pinned_cert_sha256: Option<String>,
    timeout_secs: u64,
) -> Result<(async_imap::Session<TlsStream<TcpStream>>, TlsHandshakeInfo), String> {
    let (tls_stream, tls_info) =
        connect_implicit_tls(host, port, pinned_cert_sha256, timeout_secs).await?;
    let mut client = async_imap::Client::new(tls_stream);

    // CRITICAL: Consume the server's initial `* OK [...] ready` greeting BEFORE sending
    // `AUTHENTICATE` or `LOGIN`, otherwise `async_imap::Client::authenticate` reads the
    // greeting instead of the `+ ` SASL continuation challenge and deadlocks!
    let greeting = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        client.read_response(),
    )
    .await
    .map_err(|_| format!("Timed out waiting for IMAP greeting from {host}:{port}"))?
    .map_err(|e| format!("Failed reading IMAP greeting: {e}"))?;
    if greeting.is_none() {
        return Err(format!("IMAP server {host}:{port} closed connection before greeting"));
    }

    let session = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        login_with_auth(client, host, port, username, auth),
    )
    .await
    .map_err(|_| format!("IMAP authentication to {host}:{port} timed out after {timeout_secs}s"))??;

    Ok((session, tls_info))
}

async fn login_with_auth(
    client: async_imap::Client<TlsStream<TcpStream>>,
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
) -> Result<async_imap::Session<TlsStream<TcpStream>>, String> {
    match auth {
        ImapAuth::Password(pass) => client
            .login(username, pass)
            .await
            .map_err(|(e, _)| format!("IMAP login failed: {e}")),
        ImapAuth::OAuth2 {
            access_token,
            mechanism,
        } => {
            let mech_upper = if mechanism.eq_ignore_ascii_case("oauthbearer") {
                "OAUTHBEARER"
            } else {
                "XOAUTH2"
            };
            let payload = if mech_upper == "OAUTHBEARER" {
                build_oauthbearer_payload(username, host, port, access_token)
            } else {
                build_xoauth2_payload(username, access_token)
            };
            let authenticator = SaslOAuthAuthenticator { response: payload };
            client
                .authenticate(mech_upper, authenticator)
                .await
                .map_err(|(e, _)| format!("IMAP {mech_upper} authentication failed: {e}"))
        }
    }
}

/// Probe IMAPS connectivity, TLS 1.3/1.2 certificate, and optional login credentials.
pub async fn probe_imap(
    host: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    pinned_cert_sha256: Option<String>,
) -> ImapProbeResult {
    let auth = password.map(|p| ImapAuth::Password(p.to_owned()));
    probe_imap_with_auth(host, port, username, auth.as_ref(), pinned_cert_sha256).await
}

/// Probe IMAPS connectivity with either password or OAuth2 (`XOAUTH2`/`OAUTHBEARER`) auth.
pub async fn probe_imap_with_auth(
    host: &str,
    port: u16,
    username: Option<&str>,
    auth: Option<&ImapAuth>,
    pinned_cert_sha256: Option<String>,
) -> ImapProbeResult {
    if let (Some(user), Some(a)) = (username, auth) {
        match connect_and_login(host, port, user, a, pinned_cert_sha256, 15).await {
            Ok((mut session, tls_info)) => {
                let folders = list_folders_on_session(&mut session).await.unwrap_or_default();
                let count = folders.len();
                let _ = session.logout().await;
                ImapProbeResult {
                    ok: true,
                    tls: Some(tls_info),
                    folder_count: count,
                    error: None,
                }
            }
            Err(err) => ImapProbeResult {
                ok: false,
                tls: None,
                folder_count: 0,
                error: Some(err),
            },
        }
    } else {
        match connect_implicit_tls(host, port, pinned_cert_sha256, 12).await {
            Ok((_stream, tls_info)) => ImapProbeResult {
                ok: true,
                tls: Some(tls_info),
                folder_count: 0,
                error: None,
            },
            Err(e) => ImapProbeResult {
                ok: false,
                tls: None,
                folder_count: 0,
                error: Some(e),
            },
        }
    }
}

/// Format an RFC 3501 IMAP `SINCE` date string (`DD-Mon-YYYY`, English month names).
pub fn format_imap_since_date(days_ago: u32) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let dt = Utc::now() - Duration::days(days_ago as i64);
    let mon = MONTHS[(dt.month().saturating_sub(1) as usize).min(11)];
    format!("{:02}-{mon}-{:04}", dt.day(), dt.year())
}

/// Compress a slice of UIDs into a compact RFC 3501 UID sequence set (e.g. `10:12,15,20:21`).
pub fn compress_uid_ranges(uids: &[u32]) -> String {
    if uids.is_empty() {
        return String::new();
    }
    let mut sorted: Vec<u32> = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &u in &sorted[1..] {
        if u == prev.saturating_add(1) {
            prev = u;
        } else {
            if start == prev {
                parts.push(start.to_string());
            } else {
                parts.push(format!("{start}:{prev}"));
            }
            start = u;
            prev = u;
        }
    }
    if start == prev {
        parts.push(start.to_string());
    } else {
        parts.push(format!("{start}:{prev}"));
    }
    parts.join(",")
}

/// Sanitize and escape a search query for an RFC 3501 quoted string (`"..."`).
pub fn escape_imap_quoted(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars().take(256) {
        if ch.is_control() {
            continue;
        }
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

/// True 2-pass streaming IMAP folder sync supporting either a time window (`sync_window_days > 0`,
/// e.g. 90 days = 3 months via server-side `UID SEARCH SINCE`) OR the entire mailbox (`sync_window_days == 0`).
///
/// - Streams folders immediately.
/// - Pass 1: Streams lightweight headers (`BODY.PEEK[HEADER]`) newest-first in fast 100-message chunks
///   so the top of the inbox populates in <1s while the rest of the window / entire mailbox streams live.
/// - Pass 2: Streams full raw RFC 5322 bodies (`BODY.PEEK[]`) newest-first for up to `full_body_limit`
///   uncached messages (skipping UIDs already cached in `skip_body_uids` and >12 MiB messages, which fetch on tap).
#[allow(clippy::too_many_arguments)]
pub async fn stream_folder_sync(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    sync_window_days: u32,
    full_body_limit: u32,
    skip_header_uids: HashSet<u32>,
    skip_body_uids: HashSet<u32>,
    pinned_cert_sha256: Option<String>,
    tx: mpsc::Sender<ImapStreamChunk>,
) -> Result<(), String> {
    let _ = tx
        .send(ImapStreamChunk::Status(format!(
            "Connecting over TLS to {host}:{port}…"
        )))
        .await;
    let (mut session, tls_info) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    let _ = tx
        .send(ImapStreamChunk::Status(format!(
            "Authenticated ({}) — listing folders…",
            tls_info.protocol_version
        )))
        .await;

    let folders = list_folders_on_session(&mut session).await?;
    let _ = tx.send(ImapStreamChunk::Folders(folders)).await;

    let mailbox = session
        .select(folder_name)
        .await
        .map_err(|e| format!("IMAP SELECT {folder_name} failed: {e}"))?;

    let total = mailbox.exists;
    if total == 0 {
        let _ = session.logout().await;
        return Ok(());
    }

    const HEADER_CHUNK_SIZE: usize = 100;
    const ALWAYS_REFRESH_NEWEST: usize = 25;
    let mut uids_newest_first: Vec<(u32, u32)> = Vec::new(); // (uid, rfc822_size)

    // Discover target UIDs via high-speed server UID SEARCH (either SINCE window or ALL for entire mailbox)
    let search_query = if sync_window_days > 0 {
        let since_date = format_imap_since_date(sync_window_days);
        let _ = tx
            .send(ImapStreamChunk::Status(format!(
                "Querying {folder_name} since {since_date} ({sync_window_days}d window)…"
            )))
            .await;
        format!("SINCE {since_date}")
    } else {
        let _ = tx
            .send(ImapStreamChunk::Status(format!(
                "Indexing entire {folder_name} ({total} messages)…"
            )))
            .await;
        "ALL".to_owned()
    };

    let matched = session
        .uid_search(&search_query)
        .await
        .map_err(|e| format!("IMAP UID SEARCH {search_query} failed: {e}"))?;
    let mut all_target_uids: Vec<u32> = matched.into_iter().collect();
    all_target_uids.sort_unstable_by(|a, b| b.cmp(a)); // newest UIDs first!

    if all_target_uids.is_empty() {
        let _ = tx
            .send(ImapStreamChunk::Status(format!(
                "No messages in {folder_name} within the selected window (use Server Search or Entire Mailbox for older mail)"
            )))
            .await;
        let _ = session.logout().await;
        return Ok(());
    }

    // Incremental sync: fetch full headers ONLY for uncached UIDs; for already-cached newest 25 UIDs
    // fetch only lightweight `(UID FLAGS)` (~200 bytes) so idle/periodic checks never re-parse cached mail!
    let mut uids_to_fetch_headers: Vec<u32> = Vec::new();
    let mut cached_flag_refresh_uids: Vec<u32> = Vec::new();
    for (idx, &uid) in all_target_uids.iter().enumerate() {
        if !skip_header_uids.contains(&uid) {
            uids_to_fetch_headers.push(uid);
        } else {
            if idx < ALWAYS_REFRESH_NEWEST {
                cached_flag_refresh_uids.push(uid);
            }
            // Already cached header; keep in list so Pass 2 can still scan body if missing
            uids_newest_first.push((uid, 0));
        }
    }

    if !cached_flag_refresh_uids.is_empty() && !tx.is_closed() {
        let uid_set = compress_uid_ranges(&cached_flag_refresh_uids);
        let mut flag_updates: Vec<(u32, bool, bool)> = Vec::with_capacity(cached_flag_refresh_uids.len());
        {
            let mut stream = session
                .uid_fetch(&uid_set, "(UID FLAGS)")
                .await
                .map_err(|e| format!("IMAP UID FLAGS refresh failed: {e}"))?;
            while let Some(item) = stream
                .try_next()
                .await
                .map_err(|e| format!("IMAP flag stream error: {e}"))?
            {
                let uid = item.uid.unwrap_or(item.message);
                let (is_read, is_flagged) = extract_flags(&item);
                flag_updates.push((uid, is_read, is_flagged));
            }
        }
        if !flag_updates.is_empty() {
            let _ = tx.send(ImapStreamChunk::FlagUpdates(flag_updates)).await;
        }
    }

    let fetch_total = uids_to_fetch_headers.len();
    let window_desc = if sync_window_days > 0 {
        format!("{sync_window_days}d window")
    } else {
        "entire mailbox".to_owned()
    };

    let mut streamed = 0usize;
    for chunk in uids_to_fetch_headers.chunks(HEADER_CHUNK_SIZE) {
        if tx.is_closed() {
            break;
        }
        let _ = tx
            .send(ImapStreamChunk::Status(format!(
                "Streaming headers {}/{} ({window_desc} in {folder_name})…",
                (streamed + chunk.len()).min(fetch_total),
                fetch_total
            )))
            .await;

        let uid_set = compress_uid_ranges(chunk);
        let mut batch: Vec<(u32, u32, FetchedRawMessage)> = Vec::with_capacity(chunk.len());
        {
            let mut stream = session
                .uid_fetch(&uid_set, "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])")
                .await
                .map_err(|e| format!("IMAP UID FETCH failed: {e}"))?;

            while let Some(item) = stream
                .try_next()
                .await
                .map_err(|e| format!("IMAP header stream error: {e}"))?
            {
                let uid = item.uid.unwrap_or(item.message);
                let size = item.size.unwrap_or(0);
                let internal_date_unix = item.internal_date().map(|dt| dt.timestamp());
                let (is_read, is_flagged) = extract_flags(&item);
                if let Some(hdr_bytes) = item.header() {
                    let mut raw = hdr_bytes.to_vec();
                    if !raw.ends_with(b"\r\n\r\n") {
                        raw.extend_from_slice(b"\r\n\r\n");
                    }
                    batch.push((
                        uid,
                        size,
                        FetchedRawMessage {
                            uid,
                            is_read,
                            is_flagged,
                            internal_date_unix,
                            raw_rfc822: raw,
                        },
                    ));
                }
            }
        }
        // Emit each chunk newest-first so the top of the list updates instantaneously!
        batch.sort_by(|a, b| b.0.cmp(&a.0));
        for (uid, size, msg) in batch {
            uids_newest_first.push((uid, size));
            streamed += 1;
            if tx.send(ImapStreamChunk::HeaderMessage(msg)).await.is_err() {
                break;
            }
        }
    }

    if tx.is_closed() {
        let _ = session.logout().await;
        return Ok(());
    }

    // Sort newest UIDs first so the top of the user's folder gets full bodies & threat reports first!
    uids_newest_first.sort_by(|a, b| b.0.cmp(&a.0));

    // Pass 2: Stream full bodies newest-first for uncached messages (cap auto-fetch at 12 MiB; larger fetch on tap)
    const MAX_AUTO_BODY_BYTES: u32 = 12 * 1024 * 1024;
    let body_targets: Vec<u32> = uids_newest_first
        .into_iter()
        .filter(|(uid, sz)| {
            !skip_body_uids.contains(uid) && (*sz == 0 || *sz <= MAX_AUTO_BODY_BYTES)
        })
        .take(full_body_limit as usize)
        .map(|(uid, _)| uid)
        .collect();

    let body_total = body_targets.len();
    for (idx, uid) in body_targets.into_iter().enumerate() {
        if tx.is_closed() {
            break;
        }
        let _ = tx
            .send(ImapStreamChunk::Status(format!(
                "Scanning message {}/{body_total} (UID {uid})…",
                idx + 1
            )))
            .await;

        let mut stream = session
            .uid_fetch(uid.to_string(), "(UID FLAGS INTERNALDATE BODY.PEEK[])")
            .await
            .map_err(|e| format!("IMAP UID FETCH {uid} failed: {e}"))?;

        while let Some(item) = stream
            .try_next()
            .await
            .map_err(|e| format!("IMAP body stream error: {e}"))?
        {
            let internal_date_unix = item.internal_date().map(|dt| dt.timestamp());
            let (is_read, is_flagged) = extract_flags(&item);
            if let Some(body) = item.body() {
                let _ = tx
                    .send(ImapStreamChunk::FullMessage(FetchedRawMessage {
                        uid: item.uid.unwrap_or(uid),
                        is_read,
                        is_flagged,
                        internal_date_unix,
                        raw_rfc822: body.to_vec(),
                    }))
                    .await;
            }
        }
    }

    let _ = session.logout().await;
    Ok(())
}

/// High-speed server-side IMAP `UID SEARCH` for finding older messages on the fly (even outside
/// the local sync time window), streaming matching message headers newest-first!
#[allow(clippy::too_many_arguments)]
pub async fn stream_server_search(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    query: &str,
    limit: u32,
    pinned_cert_sha256: Option<String>,
    tx: mpsc::Sender<ImapStreamChunk>,
) -> Result<usize, String> {
    let escaped = escape_imap_quoted(query);
    if escaped.is_empty() {
        return Ok(0);
    }

    let _ = tx
        .send(ImapStreamChunk::Status(format!(
            "Searching server {host} ({folder_name}) for \"{escaped}\"…"
        )))
        .await;

    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    session
        .select(folder_name)
        .await
        .map_err(|e| format!("IMAP SELECT {folder_name} failed: {e}"))?;

    // RFC 3501 `TEXT "..."` searches both all headers AND full body via Dovecot/server index.
    let utf8_cmd = format!("CHARSET UTF-8 TEXT \"{escaped}\"");
    let matched = match session.uid_search(&utf8_cmd).await {
        Ok(uids) => uids,
        Err(_) => session
            .uid_search(format!("TEXT \"{escaped}\""))
            .await
            .map_err(|e| format!("IMAP server search failed: {e}"))?,
    };

    let mut uids: Vec<u32> = matched.into_iter().collect();
    uids.sort_unstable_by(|a, b| b.cmp(a)); // newest hits first
    let total_hits = uids.len();
    let take_count = (limit.max(1) as usize).min(total_hits);
    uids.truncate(take_count);

    if uids.is_empty() {
        let _ = tx
            .send(ImapStreamChunk::Status(format!(
                "Server search in {folder_name}: 0 matches for \"{escaped}\""
            )))
            .await;
        let _ = session.logout().await;
        return Ok(0);
    }

    let _ = tx
        .send(ImapStreamChunk::Status(format!(
            "Found {total_hits} server match(es) — streaming top {take_count}…"
        )))
        .await;

    for chunk in uids.chunks(50) {
        if tx.is_closed() {
            break;
        }
        let uid_set = compress_uid_ranges(chunk);
        let mut batch: Vec<(u32, FetchedRawMessage)> = Vec::with_capacity(chunk.len());
        {
            let mut stream = session
                .uid_fetch(&uid_set, "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])")
                .await
                .map_err(|e| format!("IMAP search header FETCH failed: {e}"))?;

            while let Some(item) = stream
                .try_next()
                .await
                .map_err(|e| format!("IMAP search stream error: {e}"))?
            {
                let uid = item.uid.unwrap_or(item.message);
                let internal_date_unix = item.internal_date().map(|dt| dt.timestamp());
                let (is_read, is_flagged) = extract_flags(&item);
                if let Some(hdr_bytes) = item.header() {
                    let mut raw = hdr_bytes.to_vec();
                    if !raw.ends_with(b"\r\n\r\n") {
                        raw.extend_from_slice(b"\r\n\r\n");
                    }
                    batch.push((
                        uid,
                        FetchedRawMessage {
                            uid,
                            is_read,
                            is_flagged,
                            internal_date_unix,
                            raw_rfc822: raw,
                        },
                    ));
                }
            }
        }
        batch.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, msg) in batch {
            if tx.send(ImapStreamChunk::HeaderMessage(msg)).await.is_err() {
                break;
            }
        }
    }

    let _ = session.logout().await;
    Ok(total_hits)
}

/// Fetch a single message's full RFC 5322 payload on demand by IMAP UID (used when tapping an email
/// whose body hasn't streamed yet or exceeded the auto-download size cap).
#[allow(clippy::too_many_arguments)]
pub async fn fetch_single_message_by_uid(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    uid: u32,
    pinned_cert_sha256: Option<String>,
) -> Result<FetchedRawMessage, String> {
    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    session
        .select(folder_name)
        .await
        .map_err(|e| format!("IMAP SELECT {folder_name} failed: {e}"))?;

    let mut found = None;
    {
        let mut stream = session
            .uid_fetch(uid.to_string(), "(UID FLAGS INTERNALDATE BODY.PEEK[])")
            .await
            .map_err(|e| format!("IMAP UID FETCH {uid} failed: {e}"))?;

        while let Some(item) = stream
            .try_next()
            .await
            .map_err(|e| format!("IMAP fetch error: {e}"))?
        {
            let internal_date_unix = item.internal_date().map(|dt| dt.timestamp());
            let (is_read, is_flagged) = extract_flags(&item);
            if let Some(body) = item.body() {
                found = Some(FetchedRawMessage {
                    uid: item.uid.unwrap_or(uid),
                    is_read,
                    is_flagged,
                    internal_date_unix,
                    raw_rfc822: body.to_vec(),
                });
                break;
            }
        }
    }
    let _ = session.logout().await;
    found.ok_or_else(|| format!("Message UID {uid} not found in {folder_name}"))
}

/// Ultra-fast batch fetch of `(UID INTERNALDATE)` for already-cached UIDs (used for one-time
/// repair of older dateless messages previously stamped with `Utc::now()`).
#[allow(clippy::too_many_arguments)]
pub async fn fetch_uid_internal_dates(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    uids: &[u32],
    pinned_cert_sha256: Option<String>,
) -> Result<Vec<(u32, i64)>, String> {
    if uids.is_empty() {
        return Ok(Vec::new());
    }
    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    session
        .select(folder_name)
        .await
        .map_err(|e| format!("IMAP SELECT {folder_name} failed: {e}"))?;

    let mut out = Vec::with_capacity(uids.len());
    for chunk in uids.chunks(1000) {
        let uid_set = compress_uid_ranges(chunk);
        let mut stream = session
            .uid_fetch(&uid_set, "(UID INTERNALDATE)")
            .await
            .map_err(|e| format!("IMAP UID INTERNALDATE fetch failed: {e}"))?;
        while let Some(item) = stream
            .try_next()
            .await
            .map_err(|e| format!("IMAP INTERNALDATE stream error: {e}"))?
        {
            if let (Some(uid), Some(dt)) = (item.uid, item.internal_date()) {
                out.push((uid, dt.timestamp()));
            }
        }
    }

    let _ = session.logout().await;
    Ok(out)
}

/// Choose a safe per-command IMAP UID chunk size for `UID MOVE`.
/// Junk/Spam moves trigger synchronous server-side Bayesian/fuzzy training (`imapsieve` -> Rspamd),
/// so we use smaller chunks (50) to keep latency predictable and avoid exhausting server Rspamd FDs.
pub fn bulk_move_chunk_size(dst_folder: &str) -> usize {
    let lower = dst_folder.to_ascii_lowercase();
    if lower.contains("junk") || lower.contains("spam") {
        50
    } else {
        200
    }
}

/// Exponential inter-chunk pacing (in milliseconds) for bulk `Junk`/`Spam` IMAP moves so
/// large selections and immediate back-to-back spam reports cannot saturate server `imapsieve` / Rspamd.
pub fn spam_chunk_backoff_ms(completed_chunks: usize, burst_level: u32) -> u64 {
    if completed_chunks == 0 && burst_level == 0 {
        return 0;
    }
    let chunk_step = (completed_chunks.saturating_sub(1) / 2) as u32;
    let exp = burst_level.saturating_add(chunk_step).min(4);
    (150u64 << exp).min(2_000)
}

/// Move one or more messages by UID from `src_folder` to `dst_folder` on the live IMAP server.
/// Prefers RFC 6851 `UID MOVE`, with automatic fallback to `UID COPY` + `\Deleted` + `EXPUNGE`.
/// Processes large selections in bounded UID chunks with per-chunk timeouts so bulk moves
/// never exceed IMAP command limits, hang indefinitely, or overwhelm server `imapsieve` workers.
#[allow(clippy::too_many_arguments)]
pub async fn move_messages_by_uid(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    src_folder: &str,
    dst_folder: &str,
    uids: &[u32],
    pinned_cert_sha256: Option<String>,
) -> Result<usize, String> {
    move_messages_by_uid_with_backoff(
        host,
        port,
        username,
        auth,
        src_folder,
        dst_folder,
        uids,
        pinned_cert_sha256,
        0,
    )
    .await
}

/// Like [`move_messages_by_uid`], with an optional exponential `spam_burst_level` (`0..=4`)
/// applied to inter-chunk pacing when back-to-back bulk spam reports occur on the same account.
#[allow(clippy::too_many_arguments)]
pub async fn move_messages_by_uid_with_backoff(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    src_folder: &str,
    dst_folder: &str,
    uids: &[u32],
    pinned_cert_sha256: Option<String>,
    spam_burst_level: u32,
) -> Result<usize, String> {
    if uids.is_empty() || src_folder == dst_folder {
        return Ok(0);
    }
    let mut sorted: Vec<u32> = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        session.select(src_folder),
    )
    .await
    .map_err(|_| format!("IMAP SELECT {src_folder} timed out after 20s"))?
    .map_err(|e| format!("IMAP SELECT {src_folder} failed: {e}"))?;

    let chunk_size = bulk_move_chunk_size(dst_folder);
    let is_spam_move = chunk_size <= 50;
    let total_chunks = sorted.len().div_ceil(chunk_size);
    let mut use_copy_fallback = false;
    let mut moved_total = 0usize;

    for (idx, chunk) in sorted.chunks(chunk_size).enumerate() {
        let uid_set = compress_uid_ranges(chunk);
        if !use_copy_fallback {
            let mv_res = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                session.uid_mv(&uid_set, dst_folder),
            )
            .await;
            match mv_res {
                Ok(Ok(())) => {
                    moved_total += chunk.len();
                }
                Ok(Err(_)) => {
                    // Server likely lacks RFC 6851 MOVE capability — switch to COPY+STORE+EXPUNGE.
                    use_copy_fallback = true;
                }
                Err(_) => {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        session.logout(),
                    )
                    .await;
                    return Err(format!(
                        "IMAP UID MOVE chunk {}/{} to {dst_folder} timed out after 60s ({moved_total}/{} moved)",
                        idx + 1,
                        total_chunks,
                        sorted.len()
                    ));
                }
            }
        }

        if use_copy_fallback {
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                session.uid_copy(&uid_set, dst_folder),
            )
            .await
            .map_err(|_| {
                format!(
                    "IMAP UID COPY chunk {}/{} to {dst_folder} timed out after 60s",
                    idx + 1,
                    total_chunks
                )
            })?
            .map_err(|e| format!("IMAP UID COPY to {dst_folder} failed: {e}"))?;

            tokio::time::timeout(std::time::Duration::from_secs(45), async {
                let mut store_stream = session
                    .uid_store(&uid_set, "+FLAGS.SILENT (\\Deleted)")
                    .await
                    .map_err(|e| format!("IMAP UID STORE \\Deleted failed: {e}"))?;
                while store_stream.try_next().await.ok().flatten().is_some() {}
                Ok::<(), String>(())
            })
            .await
            .map_err(|_| format!("IMAP UID STORE \\Deleted timed out on chunk {}/{}", idx + 1, total_chunks))??;

            let _ = tokio::time::timeout(std::time::Duration::from_secs(45), async {
                if let Ok(exp) = session.uid_expunge(&uid_set).await {
                    tokio::pin!(exp);
                    while exp.try_next().await.ok().flatten().is_some() {}
                } else if let Ok(exp) = session.expunge().await {
                    tokio::pin!(exp);
                    while exp.try_next().await.ok().flatten().is_some() {}
                }
            })
            .await;
            moved_total += chunk.len();
        }

        // Exponential inter-chunk pacing on spam-training moves so Dovecot imapsieve / Rspamd
        // drain smoothly without saturating file descriptors on large or back-to-back reports.
        if is_spam_move && idx + 1 < total_chunks {
            let pause_ms = spam_chunk_backoff_ms(idx + 1, spam_burst_level);
            if pause_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(pause_ms)).await;
            }
        }
    }

    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), session.logout()).await;
    Ok(moved_total)
}

/// Update `\Seen` (read/unread) and/or `\Flagged` (starred) flags on the live IMAP server.
#[allow(clippy::too_many_arguments)]
pub async fn set_message_flags_by_uid(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    uids: &[u32],
    seen: Option<bool>,
    flagged: Option<bool>,
    pinned_cert_sha256: Option<String>,
) -> Result<usize, String> {
    if uids.is_empty() || (seen.is_none() && flagged.is_none()) {
        return Ok(0);
    }
    let mut sorted: Vec<u32> = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        session.select(folder_name),
    )
    .await
    .map_err(|_| format!("IMAP SELECT {folder_name} timed out after 20s"))?
    .map_err(|e| format!("IMAP SELECT {folder_name} failed: {e}"))?;

    for chunk in sorted.chunks(250) {
        let uid_set = compress_uid_ranges(chunk);
        if let Some(is_seen) = seen {
            let cmd = if is_seen {
                "+FLAGS.SILENT (\\Seen)"
            } else {
                "-FLAGS.SILENT (\\Seen)"
            };
            tokio::time::timeout(std::time::Duration::from_secs(45), async {
                let mut st = session
                    .uid_store(&uid_set, cmd)
                    .await
                    .map_err(|e| format!("IMAP UID STORE Seen failed: {e}"))?;
                while st.try_next().await.ok().flatten().is_some() {}
                Ok::<(), String>(())
            })
            .await
            .map_err(|_| "IMAP UID STORE Seen timed out after 45s".to_owned())??;
        }
        if let Some(is_flagged) = flagged {
            let cmd = if is_flagged {
                "+FLAGS.SILENT (\\Flagged)"
            } else {
                "-FLAGS.SILENT (\\Flagged)"
            };
            tokio::time::timeout(std::time::Duration::from_secs(45), async {
                let mut st = session
                    .uid_store(&uid_set, cmd)
                    .await
                    .map_err(|e| format!("IMAP UID STORE Flagged failed: {e}"))?;
                while st.try_next().await.ok().flatten().is_some() {}
                Ok::<(), String>(())
            })
            .await
            .map_err(|_| "IMAP UID STORE Flagged timed out after 45s".to_owned())??;
        }
    }

    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), session.logout()).await;
    Ok(sorted.len())
}

/// Delete messages by moving to `trash_folder` (if provided and not already in Trash),
/// or permanently marking `\Deleted` + expunging when already in Trash.
#[allow(clippy::too_many_arguments)]
pub async fn delete_messages_by_uid(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    src_folder: &str,
    trash_folder: Option<&str>,
    uids: &[u32],
    pinned_cert_sha256: Option<String>,
) -> Result<usize, String> {
    if uids.is_empty() {
        return Ok(0);
    }
    if let Some(trash) = trash_folder {
        if !trash.is_empty() && !src_folder.eq_ignore_ascii_case(trash) {
            return move_messages_by_uid(
                host,
                port,
                username,
                auth,
                src_folder,
                trash,
                uids,
                pinned_cert_sha256,
            )
            .await;
        }
    }

    let mut sorted: Vec<u32> = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        session.select(src_folder),
    )
    .await
    .map_err(|_| format!("IMAP SELECT {src_folder} timed out after 20s"))?
    .map_err(|e| format!("IMAP SELECT {src_folder} failed: {e}"))?;

    for chunk in sorted.chunks(200) {
        let uid_set = compress_uid_ranges(chunk);
        tokio::time::timeout(std::time::Duration::from_secs(45), async {
            let mut st = session
                .uid_store(&uid_set, "+FLAGS.SILENT (\\Deleted)")
                .await
                .map_err(|e| format!("IMAP UID STORE \\Deleted failed: {e}"))?;
            while st.try_next().await.ok().flatten().is_some() {}
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "IMAP UID STORE \\Deleted timed out after 45s".to_owned())??;

        let _ = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            if let Ok(exp) = session.uid_expunge(&uid_set).await {
                tokio::pin!(exp);
                while exp.try_next().await.ok().flatten().is_some() {}
            } else if let Ok(exp) = session.expunge().await {
                tokio::pin!(exp);
                while exp.try_next().await.ok().flatten().is_some() {}
            }
        })
        .await;
    }

    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), session.logout()).await;
    Ok(sorted.len())
}

/// Create a new folder/mailbox on the IMAP server (`CREATE`).
pub async fn create_imap_folder(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    pinned_cert_sha256: Option<String>,
) -> Result<(), String> {
    let clean = folder_name.trim();
    if clean.is_empty() {
        return Err("Folder name cannot be empty".into());
    }
    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    session
        .create(clean)
        .await
        .map_err(|e| format!("IMAP CREATE {clean} failed: {e}"))?;
    let _ = session.logout().await;
    Ok(())
}

/// Batch helper kept for backwards compatibility (collects from `stream_folder_sync`).
#[allow(clippy::too_many_arguments)]
pub async fn sync_folder_messages(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    limit: u32,
    pinned_cert_sha256: Option<String>,
) -> Result<(Vec<ImapFolderInfo>, Vec<FetchedRawMessage>), String> {
    let (folders, full_msgs, _flags) = sync_folder_messages_incremental(
        host,
        port,
        username,
        auth,
        folder_name,
        limit,
        HashSet::new(),
        HashSet::new(),
        pinned_cert_sha256,
    )
    .await?;
    Ok((folders, full_msgs))
}

/// Incremental non-streaming folder sync used for background account refreshes: skips already-cached
/// headers and bodies and only fetches brand-new messages + lightweight flag diffs for recent UIDs.
#[allow(clippy::too_many_arguments)]
pub async fn sync_folder_messages_incremental(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    limit: u32,
    skip_header_uids: HashSet<u32>,
    skip_body_uids: HashSet<u32>,
    pinned_cert_sha256: Option<String>,
) -> Result<(Vec<ImapFolderInfo>, Vec<FetchedRawMessage>, Vec<(u32, bool, bool)>), String> {
    let (tx, mut rx) = mpsc::channel(64);
    let host_s = host.to_owned();
    let user_s = username.to_owned();
    let auth_c = auth.clone();
    let folder_s = folder_name.to_owned();

    let producer = tokio::spawn(async move {
        stream_folder_sync(
            &host_s,
            port,
            &user_s,
            &auth_c,
            &folder_s,
            90,
            limit,
            skip_header_uids,
            skip_body_uids,
            pinned_cert_sha256,
            tx,
        )
        .await
    });

    let mut folders = Vec::new();
    let mut full_msgs = Vec::new();
    let mut flag_updates = Vec::new();
    while let Some(chunk) = rx.recv().await {
        match chunk {
            ImapStreamChunk::Folders(f) => folders = f,
            ImapStreamChunk::FullMessage(m) => full_msgs.push(m),
            ImapStreamChunk::FlagUpdates(u) => flag_updates.extend(u),
            _ => {}
        }
    }
    producer
        .await
        .map_err(|e| format!("Sync task join error: {e}"))??;
    Ok((folders, full_msgs, flag_updates))
}

fn extract_flags(item: &async_imap::types::Fetch) -> (bool, bool) {
    let mut is_read = false;
    let mut is_flagged = false;
    for f in item.flags() {
        match f {
            async_imap::types::Flag::Seen => is_read = true,
            async_imap::types::Flag::Flagged => is_flagged = true,
            _ => {}
        }
    }
    (is_read, is_flagged)
}

async fn list_folders_on_session(
    session: &mut async_imap::Session<TlsStream<TcpStream>>,
) -> Result<Vec<ImapFolderInfo>, String> {
    let mut stream = session
        .list(Some(""), Some("*"))
        .await
        .map_err(|e| format!("IMAP LIST failed: {e}"))?;
    let mut out = Vec::new();
    while let Some(name) = stream
        .try_next()
        .await
        .map_err(|e| format!("IMAP LIST stream error: {e}"))?
    {
        let imap_name = name.name().to_owned();
        let attrs_lower: Vec<String> = name
            .attributes()
            .iter()
            .map(|a| format!("{a:?}").to_ascii_lowercase())
            .collect();
        // Skip non-selectable container nodes (e.g., Gmail's `[Gmail]` parent folder)
        if attrs_lower.iter().any(|a| a.contains("noselect")) && !imap_name.eq_ignore_ascii_case("INBOX") {
            continue;
        }
        let lower = imap_name.to_ascii_lowercase();
        // Prefer RFC 6154 SPECIAL-USE attributes (\Junk, \Sent, \Drafts, \Trash, \Archive)
        // so Gmail's `[Gmail]/Spam` (including non-English locales) always maps to `junk`.
        let attr_role = if attrs_lower.iter().any(|a| a.contains("junk")) {
            Some("junk")
        } else if attrs_lower.iter().any(|a| a.contains("sent")) {
            Some("sent")
        } else if attrs_lower.iter().any(|a| a.contains("draft")) {
            Some("drafts")
        } else if attrs_lower.iter().any(|a| a.contains("trash")) {
            Some("trash")
        } else if attrs_lower.iter().any(|a| a.contains("archive") || a.contains("all")) {
            Some("archive")
        } else {
            None
        };
        let role = if lower == "inbox" {
            "inbox"
        } else if let Some(r) = attr_role {
            r
        } else if lower.contains("sent") {
            "sent"
        } else if lower.contains("draft") {
            "drafts"
        } else if lower.contains("junk") || lower.contains("spam") {
            "junk"
        } else if lower.contains("trash") || lower.contains("deleted") {
            "trash"
        } else if lower.contains("archive") {
            "archive"
        } else {
            "custom"
        };
        let display_name = imap_name
            .rsplit(['/', '.'])
            .next()
            .unwrap_or(&imap_name)
            .to_owned();
        out.push(ImapFolderInfo {
            imap_name,
            display_name,
            role: role.into(),
        });
    }
    Ok(out)
}

/// Append a sent RFC 5322 message to the account's canonical `\Sent` IMAP folder with the `\Seen`
/// flag (required for Postfix/Mailcow and standard IMAP servers that do not auto-copy SMTP mail).
#[allow(clippy::too_many_arguments)]
pub async fn append_sent_message(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    preferred_sent_folder: Option<&str>,
    raw_rfc5322: &[u8],
    pinned_cert_sha256: Option<String>,
) -> Result<String, String> {
    let (mut session, _tls) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;

    let mut target = preferred_sent_folder
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if let Some(ref folder) = target {
        let append_res = tokio::time::timeout(
            std::time::Duration::from_secs(25),
            session.append(folder, Some("(\\Seen)"), None, raw_rfc5322),
        )
        .await;
        if matches!(append_res, Ok(Ok(()))) {
            let _ = session.logout().await;
            return Ok(folder.clone());
        }
    }

    // Discover the authoritative RFC 6154 `\Sent` folder from the server (or create `Sent`).
    let discovered = list_folders_on_session(&mut session)
        .await
        .ok()
        .and_then(|list| {
            list.into_iter()
                .find(|f| f.role == "sent")
                .map(|f| f.imap_name)
        });
    let resolved = match discovered {
        Some(name) => name,
        None => {
            let fallback = target.take().unwrap_or_else(|| "Sent".to_owned());
            let _ = session.create(&fallback).await;
            let _ = session.subscribe(&fallback).await;
            fallback
        }
    };

    tokio::time::timeout(
        std::time::Duration::from_secs(25),
        session.append(&resolved, Some("(\\Seen)"), None, raw_rfc5322),
    )
    .await
    .map_err(|_| format!("Timed out appending sent copy to {resolved}"))?
    .map_err(|e| format!("IMAP APPEND to {resolved} failed: {e}"))?;

    let _ = session.logout().await;
    Ok(resolved)
}

async fn resolve_drafts_folder(
    session: &mut async_imap::Session<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    preferred_drafts_folder: Option<&str>,
) -> String {
    if let Some(pref) = preferred_drafts_folder
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return pref.to_owned();
    }
    if let Ok(list) = list_folders_on_session(session).await {
        if let Some(found) = list.into_iter().find(|f| f.role == "drafts") {
            return found.imap_name;
        }
    }
    let fallback = "Drafts".to_owned();
    let _ = session.create(&fallback).await;
    let _ = session.subscribe(&fallback).await;
    fallback
}

async fn delete_drafts_by_msgid_on_session(
    session: &mut async_imap::Session<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    folder: &str,
    message_id: &str,
) -> u32 {
    let clean_mid = message_id
        .trim()
        .replace(['\r', '\n', '"', '\\'], "");
    if clean_mid.is_empty() {
        return 0;
    }
    if session.select(folder).await.is_err() {
        return 0;
    }
    let query = format!("HEADER Message-ID \"{clean_mid}\"");
    let uids = match tokio::time::timeout(
        std::time::Duration::from_secs(12),
        session.uid_search(&query),
    )
    .await
    {
        Ok(Ok(set)) => set,
        _ => return 0,
    };
    if uids.is_empty() {
        return 0;
    }
    let uid_list: Vec<u32> = uids.into_iter().collect();
    let seq = compress_uid_ranges(&uid_list);
    if let Ok(mut st) = session.uid_store(&seq, "+FLAGS.SILENT (\\Deleted)").await {
        while st.try_next().await.ok().flatten().is_some() {}
    }
    if let Ok(exp) = session.uid_expunge(&seq).await {
        tokio::pin!(exp);
        while exp.try_next().await.ok().flatten().is_some() {}
    } else if let Ok(exp) = session.expunge().await {
        tokio::pin!(exp);
        while exp.try_next().await.ok().flatten().is_some() {}
    }
    uid_list.len() as u32
}

/// Persist or replace a work-in-progress draft inside the account's canonical `\Drafts` IMAP folder
/// with `(\Draft \Seen)` flags. When `previous_message_id` is provided, expunges the superseded
/// server draft first so periodic auto-save never leaves duplicate drafts behind.
#[allow(clippy::too_many_arguments)]
pub async fn sync_draft_to_imap(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    preferred_drafts_folder: Option<&str>,
    previous_message_id: Option<&str>,
    raw_rfc5322: &[u8],
    pinned_cert_sha256: Option<String>,
) -> Result<String, String> {
    let (mut session, _tls) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;

    let folder = resolve_drafts_folder(&mut session, preferred_drafts_folder).await;
    if let Some(prev_mid) = previous_message_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = delete_drafts_by_msgid_on_session(&mut session, &folder, prev_mid).await;
    }

    let append_first = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        session.append(&folder, Some("(\\Draft \\Seen)"), None, raw_rfc5322),
    )
    .await;

    let final_folder = match append_first {
        Ok(Ok(())) => folder,
        _ => {
            let discovered = resolve_drafts_folder(&mut session, None).await;
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                session.append(&discovered, Some("(\\Draft \\Seen)"), None, raw_rfc5322),
            )
            .await
            .map_err(|_| format!("Timed out appending draft to {discovered}"))?
            .map_err(|e| format!("IMAP APPEND draft to {discovered} failed: {e}"))?;
            discovered
        }
    };

    let _ = session.logout().await;
    Ok(final_folder)
}

/// Remove a previously synced draft from the account's IMAP `\Drafts` folder (called on Send or Discard).
#[allow(clippy::too_many_arguments)]
pub async fn delete_draft_from_imap(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    drafts_folder: Option<&str>,
    message_id: Option<&str>,
    imap_uid: Option<u32>,
    pinned_cert_sha256: Option<String>,
) -> Result<u32, String> {
    let (mut session, _tls) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    let folder = resolve_drafts_folder(&mut session, drafts_folder).await;
    let mut removed = 0u32;

    if let Some(mid) = message_id.map(str::trim).filter(|s| !s.is_empty()) {
        removed = delete_drafts_by_msgid_on_session(&mut session, &folder, mid).await;
    }
    if removed == 0 {
        if let Some(uid) = imap_uid.filter(|&u| u > 0) {
            if session.select(&folder).await.is_ok() {
                let seq = uid.to_string();
                if let Ok(mut st) = session.uid_store(&seq, "+FLAGS.SILENT (\\Deleted)").await {
                    while st.try_next().await.ok().flatten().is_some() {}
                }
                if let Ok(exp) = session.uid_expunge(&seq).await {
                    tokio::pin!(exp);
                    while exp.try_next().await.ok().flatten().is_some() {}
                } else if let Ok(exp) = session.expunge().await {
                    tokio::pin!(exp);
                    while exp.try_next().await.ok().flatten().is_some() {}
                }
                removed = 1;
            }
        }
    }

    let _ = session.logout().await;
    Ok(removed)
}

/// Stream every message across all selected IMAP folders on an account over a single reused TLS
/// session so the caller's threat engine can audit the entire mailbox cleanly.
///
/// - When `deep_body_scan == false` (Smart Hybrid), fetches `BODY.PEEK[HEADER]` in high-speed
///   150-message chunks across every message in scope (caller then deep-fetches flagged hits).
/// - When `deep_body_scan == true`, fetches `BODY.PEEK[]` in 15-message chunks (safely falling
///   back to `BODY.PEEK[HEADER]` for messages larger than 12 MiB).
#[allow(clippy::too_many_arguments)]
pub async fn stream_account_threat_scan(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    single_folder: Option<&str>,
    include_junk_and_trash: bool,
    window_days: u32,
    deep_body_scan: bool,
    skip_uids_by_folder: std::collections::HashMap<String, HashSet<u32>>,
    pinned_cert_sha256: Option<String>,
    tx: mpsc::Sender<ThreatScanChunk>,
) -> Result<(), String> {
    let _ = tx
        .send(ThreatScanChunk::Status(format!(
            "Connecting over TLS to {host}:{port}…"
        )))
        .await;
    let (mut session, tls_info) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    let _ = tx
        .send(ThreatScanChunk::Status(format!(
            "Authenticated ({}) — discovering folders to scan…",
            tls_info.protocol_version
        )))
        .await;

    let all_folders = list_folders_on_session(&mut session).await?;
    let _ = tx
        .send(ThreatScanChunk::Folders(all_folders.clone()))
        .await;

    let mut targets: Vec<ImapFolderInfo> = all_folders
        .into_iter()
        .filter(|f| {
            if let Some(only) = single_folder {
                f.imap_name == only
                    || (only.eq_ignore_ascii_case("INBOX") && f.imap_name.eq_ignore_ascii_case("INBOX"))
            } else {
                if f.role == "drafts" {
                    return false;
                }
                if !include_junk_and_trash && (f.role == "junk" || f.role == "trash") {
                    return false;
                }
                true
            }
        })
        .collect();

    // Scan INBOX first, then custom folders, then Archive / Sent / Junk / Trash.
    targets.sort_by_key(|f| match f.role.as_str() {
        "inbox" => 0,
        "custom" => 1,
        "archive" => 2,
        "sent" => 3,
        "junk" => 4,
        "trash" => 5,
        _ => 6,
    });

    let total_folders = targets.len() as u32;
    let search_query = if window_days > 0 {
        format!("SINCE {}", format_imap_since_date(window_days))
    } else {
        "ALL".to_owned()
    };

    const HEADER_CHUNK_SIZE: usize = 150;
    const BODY_CHUNK_SIZE: usize = 15;
    const SIZE_CHUNK_SIZE: usize = 500;
    const MAX_DEEP_BODY_BYTES: u32 = 12 * 1024 * 1024;

    for (f_idx, folder) in targets.into_iter().enumerate() {
        if tx.is_closed() {
            break;
        }
        let mailbox = match session.select(&folder.imap_name).await {
            Ok(mb) => mb,
            Err(_) => continue,
        };
        if mailbox.exists == 0 {
            let _ = tx
                .send(ThreatScanChunk::FolderStarted {
                    folder_name: folder.imap_name.clone(),
                    folder_display_name: folder.display_name.clone(),
                    folder_role: folder.role.clone(),
                    folder_index: (f_idx + 1) as u32,
                    total_folders,
                    total_messages: 0,
                })
                .await;
            continue;
        }

        let matched = match session.uid_search(&search_query).await {
            Ok(uids) => uids,
            Err(_) => continue,
        };
        let skip_set = skip_uids_by_folder.get(&folder.imap_name);
        let mut uids: Vec<u32> = matched
            .into_iter()
            .filter(|uid| skip_set.map(|s| !s.contains(uid)).unwrap_or(true))
            .collect();
        uids.sort_unstable_by(|a, b| b.cmp(a)); // newest first

        let _ = tx
            .send(ThreatScanChunk::FolderStarted {
                folder_name: folder.imap_name.clone(),
                folder_display_name: folder.display_name.clone(),
                folder_role: folder.role.clone(),
                folder_index: (f_idx + 1) as u32,
                total_folders,
                total_messages: uids.len() as u32,
            })
            .await;

        if uids.is_empty() {
            continue;
        }

        if !deep_body_scan {
            for chunk in uids.chunks(HEADER_CHUNK_SIZE) {
                if tx.is_closed() {
                    break;
                }
                let uid_set = compress_uid_ranges(chunk);
                let mut stream = session
                    .uid_fetch(&uid_set, "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])")
                    .await
                    .map_err(|e| format!("IMAP threat scan fetch failed in {}: {e}", folder.imap_name))?;

                while let Some(item) = stream
                    .try_next()
                    .await
                    .map_err(|e| format!("IMAP threat scan stream error: {e}"))?
                {
                    let uid = item.uid.unwrap_or(item.message);
                    let internal_date_unix = item.internal_date().map(|dt| dt.timestamp());
                    let (is_read, is_flagged) = extract_flags(&item);
                    if let Some(hdr_bytes) = item.header() {
                        let mut raw = hdr_bytes.to_vec();
                        if !raw.ends_with(b"\r\n\r\n") {
                            raw.extend_from_slice(b"\r\n\r\n");
                        }
                        let msg = ThreatScanChunk::Message {
                            folder_name: folder.imap_name.clone(),
                            folder_display_name: folder.display_name.clone(),
                            folder_role: folder.role.clone(),
                            raw: FetchedRawMessage {
                                uid,
                                is_read,
                                is_flagged,
                                internal_date_unix,
                                raw_rfc822: raw,
                            },
                            is_full_body: false,
                        };
                        if tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                }
            }
        } else {
            // Deep scan: probe sizes first so >12 MiB messages safely fall back to headers.
            let mut body_uids = Vec::new();
            let mut header_only_uids = Vec::new();
            for chunk in uids.chunks(SIZE_CHUNK_SIZE) {
                if tx.is_closed() {
                    break;
                }
                let uid_set = compress_uid_ranges(chunk);
                let mut stream = session
                    .uid_fetch(&uid_set, "(UID RFC822.SIZE)")
                    .await
                    .map_err(|e| format!("IMAP size probe failed in {}: {e}", folder.imap_name))?;
                while let Some(item) = stream
                    .try_next()
                    .await
                    .map_err(|e| format!("IMAP size stream error: {e}"))?
                {
                    let uid = item.uid.unwrap_or(item.message);
                    let sz = item.size.unwrap_or(0);
                    if sz == 0 || sz <= MAX_DEEP_BODY_BYTES {
                        body_uids.push(uid);
                    } else {
                        header_only_uids.push(uid);
                    }
                }
            }
            body_uids.sort_unstable_by(|a, b| b.cmp(a));
            header_only_uids.sort_unstable_by(|a, b| b.cmp(a));

            for chunk in body_uids.chunks(BODY_CHUNK_SIZE) {
                if tx.is_closed() {
                    break;
                }
                let uid_set = compress_uid_ranges(chunk);
                let mut stream = session
                    .uid_fetch(&uid_set, "(UID FLAGS INTERNALDATE BODY.PEEK[])")
                    .await
                    .map_err(|e| format!("IMAP deep scan fetch failed in {}: {e}", folder.imap_name))?;
                while let Some(item) = stream
                    .try_next()
                    .await
                    .map_err(|e| format!("IMAP deep scan stream error: {e}"))?
                {
                    let uid = item.uid.unwrap_or(item.message);
                    let internal_date_unix = item.internal_date().map(|dt| dt.timestamp());
                    let (is_read, is_flagged) = extract_flags(&item);
                    if let Some(body) = item.body() {
                        let msg = ThreatScanChunk::Message {
                            folder_name: folder.imap_name.clone(),
                            folder_display_name: folder.display_name.clone(),
                            folder_role: folder.role.clone(),
                            raw: FetchedRawMessage {
                                uid,
                                is_read,
                                is_flagged,
                                internal_date_unix,
                                raw_rfc822: body.to_vec(),
                            },
                            is_full_body: true,
                        };
                        if tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                }
            }

            for chunk in header_only_uids.chunks(HEADER_CHUNK_SIZE) {
                if tx.is_closed() {
                    break;
                }
                let uid_set = compress_uid_ranges(chunk);
                let mut stream = session
                    .uid_fetch(&uid_set, "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER])")
                    .await
                    .map_err(|e| format!("IMAP fallback header fetch failed in {}: {e}", folder.imap_name))?;
                while let Some(item) = stream
                    .try_next()
                    .await
                    .map_err(|e| format!("IMAP fallback stream error: {e}"))?
                {
                    let uid = item.uid.unwrap_or(item.message);
                    let internal_date_unix = item.internal_date().map(|dt| dt.timestamp());
                    let (is_read, is_flagged) = extract_flags(&item);
                    if let Some(hdr_bytes) = item.header() {
                        let mut raw = hdr_bytes.to_vec();
                        if !raw.ends_with(b"\r\n\r\n") {
                            raw.extend_from_slice(b"\r\n\r\n");
                        }
                        let msg = ThreatScanChunk::Message {
                            folder_name: folder.imap_name.clone(),
                            folder_display_name: folder.display_name.clone(),
                            folder_role: folder.role.clone(),
                            raw: FetchedRawMessage {
                                uid,
                                is_read,
                                is_flagged,
                                internal_date_unix,
                                raw_rfc822: raw,
                            },
                            is_full_body: false,
                        };
                        if tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = session.logout().await;
    Ok(())
}

/// Fetch full RFC 5322 bodies (`<= 12 MiB`) for a targeted list of flagged UIDs in `folder_name`
/// (Stage 2 deep inspection during Smart Hybrid account threat scans).
#[allow(clippy::too_many_arguments)]
pub async fn fetch_full_messages_by_uids(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    uids: &[u32],
    pinned_cert_sha256: Option<String>,
) -> Result<Vec<FetchedRawMessage>, String> {
    if uids.is_empty() {
        return Ok(Vec::new());
    }
    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;
    session
        .select(folder_name)
        .await
        .map_err(|e| format!("IMAP SELECT {folder_name} failed: {e}"))?;

    const MAX_BODY_BYTES: u32 = 12 * 1024 * 1024;
    let uid_set = compress_uid_ranges(uids);
    let mut allowed_uids = Vec::new();
    {
        let mut sz_stream = session
            .uid_fetch(&uid_set, "(UID RFC822.SIZE)")
            .await
            .map_err(|e| format!("IMAP size check failed: {e}"))?;
        while let Some(item) = sz_stream
            .try_next()
            .await
            .map_err(|e| format!("IMAP size stream error: {e}"))?
        {
            let uid = item.uid.unwrap_or(item.message);
            if item.size.unwrap_or(0) <= MAX_BODY_BYTES {
                allowed_uids.push(uid);
            }
        }
    }

    let mut out = Vec::new();
    for chunk in allowed_uids.chunks(10) {
        let cs = compress_uid_ranges(chunk);
        let mut stream = session
            .uid_fetch(&cs, "(UID FLAGS INTERNALDATE BODY.PEEK[])")
            .await
            .map_err(|e| format!("IMAP targeted body fetch failed: {e}"))?;
        while let Some(item) = stream
            .try_next()
            .await
            .map_err(|e| format!("IMAP targeted body stream error: {e}"))?
        {
            let uid = item.uid.unwrap_or(item.message);
            let internal_date_unix = item.internal_date().map(|dt| dt.timestamp());
            let (is_read, is_flagged) = extract_flags(&item);
            if let Some(body) = item.body() {
                out.push(FetchedRawMessage {
                    uid,
                    is_read,
                    is_flagged,
                    internal_date_unix,
                    raw_rfc822: body.to_vec(),
                });
            }
        }
    }

    let _ = session.logout().await;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdleWatchEvent {
    /// Persistent RFC 2177 IMAP IDLE connection is live on the selected folder.
    Connected,
    /// Server pushed a mailbox change (`new_mail`, `recent`, `expunge`, `flags_changed`).
    MailboxChanged { reason: String },
    /// Server does not advertise RFC 2177 `IDLE`; caller should rely on periodic polling.
    Unsupported,
}

/// Default RFC 2177 IDLE renewal interval (14 minutes — well under the 29-minute RFC limit
/// and typical 15-minute NAT/firewall idle socket timeouts).
pub const DEFAULT_IDLE_KEEPALIVE_SECS: u64 = 14 * 60;

/// Classify an unsolicited IMAP `Response` received during `IDLE` into a push reason.
/// Returns `None` for benign keepalives/status notices (`* OK Still here`, continuations, etc.).
pub fn classify_idle_response(resp: &Response<'_>) -> Option<&'static str> {
    match resp {
        Response::MailboxData(MailboxDatum::Exists(_)) => Some("new_mail"),
        Response::MailboxData(MailboxDatum::Recent(_)) => Some("recent"),
        Response::Expunge(_) | Response::Vanished { .. } => Some("expunge"),
        Response::Fetch(_, _) | Response::MailboxData(MailboxDatum::GmailLabels(_)) => {
            Some("flags_changed")
        }
        _ => None,
    }
}

async fn wait_for_cancel(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow_and_update() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Maintain an encrypted RFC 2177 IMAP `IDLE` session on `folder_name`, forwarding server-pushed
/// mailbox updates immediately over `tx`. Renews `IDLE` with `DONE` + `NOOP` every
/// `keepalive_secs` and shuts down politely when `cancel_rx` signals `true` or `tx` closes.
#[allow(clippy::too_many_arguments)]
pub async fn watch_folder_idle(
    host: &str,
    port: u16,
    username: &str,
    auth: &ImapAuth,
    folder_name: &str,
    pinned_cert_sha256: Option<String>,
    keepalive_secs: u64,
    tx: mpsc::Sender<IdleWatchEvent>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    if *cancel_rx.borrow() || tx.is_closed() {
        return Ok(());
    }

    let (mut session, _) =
        connect_and_login(host, port, username, auth, pinned_cert_sha256, 20).await?;

    let caps = tokio::time::timeout(std::time::Duration::from_secs(15), session.capabilities())
        .await
        .map_err(|_| format!("IMAP CAPABILITY timed out on {host}:{port}"))?
        .map_err(|e| format!("IMAP CAPABILITY failed: {e}"))?;
    if !caps.has_str("IDLE") {
        let _ = tx.send(IdleWatchEvent::Unsupported).await;
        let _ = session.logout().await;
        return Ok(());
    }

    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        session.select(folder_name),
    )
    .await
    .map_err(|_| format!("IMAP SELECT {folder_name} timed out"))?
    .map_err(|e| format!("IMAP SELECT {folder_name} failed: {e}"))?;

    if tx.send(IdleWatchEvent::Connected).await.is_err() {
        let _ = session.logout().await;
        return Ok(());
    }

    let effective_keepalive = keepalive_secs.clamp(60, 28 * 60);

    loop {
        if *cancel_rx.borrow() || tx.is_closed() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), session.logout()).await;
            return Ok(());
        }

        let mut idle = session.idle();
        tokio::time::timeout(std::time::Duration::from_secs(20), idle.init())
            .await
            .map_err(|_| format!("IMAP IDLE init timed out on {host}:{port}"))?
            .map_err(|e| format!("IMAP IDLE init failed: {e}"))?;

        enum IdleStep {
            Event(Result<IdleResponse, async_imap::error::Error>),
            Cancelled,
        }

        let step = {
            let (wait_fut, stop_src) =
                idle.wait_with_timeout(std::time::Duration::from_secs(effective_keepalive));
            let mut stop_opt = Some(stop_src);
            tokio::select! {
                res = wait_fut => IdleStep::Event(res),
                _ = wait_for_cancel(&mut cancel_rx) => {
                    drop(stop_opt.take());
                    IdleStep::Cancelled
                }
                _ = tx.closed() => {
                    drop(stop_opt.take());
                    IdleStep::Cancelled
                }
            }
        };

        match step {
            IdleStep::Cancelled | IdleStep::Event(Ok(IdleResponse::ManualInterrupt)) => {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    if let Ok(mut s) = idle.done().await {
                        let _ = s.logout().await;
                    }
                })
                .await;
                return Ok(());
            }
            IdleStep::Event(Ok(IdleResponse::NewData(resp))) => {
                let reason = classify_idle_response(resp.parsed());
                session = tokio::time::timeout(std::time::Duration::from_secs(15), idle.done())
                    .await
                    .map_err(|_| "IMAP IDLE DONE timed out".to_owned())?
                    .map_err(|e| format!("IMAP IDLE DONE failed: {e}"))?;
                if let Some(reason_str) = reason {
                    if tx
                        .send(IdleWatchEvent::MailboxChanged {
                            reason: reason_str.to_owned(),
                        })
                        .await
                        .is_err()
                    {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            session.logout(),
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
            IdleStep::Event(Ok(IdleResponse::Timeout)) => {
                // Keepalive renewal: exit IDLE, verify TCP socket with NOOP, then re-enter IDLE.
                session = tokio::time::timeout(std::time::Duration::from_secs(15), idle.done())
                    .await
                    .map_err(|_| "IMAP IDLE keepalive DONE timed out".to_owned())?
                    .map_err(|e| format!("IMAP IDLE keepalive DONE failed: {e}"))?;
                tokio::time::timeout(std::time::Duration::from_secs(15), session.noop())
                    .await
                    .map_err(|_| "IMAP IDLE keepalive NOOP timed out".to_owned())?
                    .map_err(|e| format!("IMAP IDLE keepalive NOOP failed: {e}"))?;
            }
            IdleStep::Event(Err(e)) => {
                return Err(format!("IMAP IDLE connection lost: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_imap::imap_proto::Status;

    #[test]
    fn classifies_imap_idle_responses_accurately() {
        assert_eq!(
            classify_idle_response(&Response::MailboxData(MailboxDatum::Exists(42))),
            Some("new_mail")
        );
        assert_eq!(
            classify_idle_response(&Response::MailboxData(MailboxDatum::Recent(1))),
            Some("recent")
        );
        assert_eq!(
            classify_idle_response(&Response::Expunge(7)),
            Some("expunge")
        );
        assert_eq!(
            classify_idle_response(&Response::Vanished {
                earlier: false,
                uids: vec![10..=12],
            }),
            Some("expunge")
        );
        assert_eq!(
            classify_idle_response(&Response::Fetch(9, vec![])),
            Some("flags_changed")
        );
        assert_eq!(
            classify_idle_response(&Response::Data {
                status: Status::Ok,
                code: None,
                information: Some("Still here".into()),
            }),
            None
        );
        assert_eq!(
            classify_idle_response(&Response::Capabilities(vec![])),
            None
        );
    }

    #[test]
    fn compresses_uid_ranges_and_escapes_search_queries() {
        assert_eq!(compress_uid_ranges(&[21, 10, 11, 12, 15, 20, 12]), "10:12,15,20:21");
        assert_eq!(compress_uid_ranges(&[42]), "42");
        assert_eq!(compress_uid_ranges(&[]), "");

        assert_eq!(escape_imap_quoted("  invoice \"2025\"\r\n\\test "), "invoice \\\"2025\\\"\\\\test");

        let since = format_imap_since_date(90);
        let parts: Vec<&str> = since.split('-').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].len(), 2);
        assert_eq!(parts[1].len(), 3);
        assert_eq!(parts[2].len(), 4);
    }

    /// Env-gated end-to-end streaming + server search test (`MAILMASTER_LIVE_OAUTH_HOST`, `_USER`, `_TOKEN`).
    /// Prints counts & timing only — never logs private message contents or tokens.
    #[tokio::test]
    async fn live_oauthbearer_streaming_sync_when_env_set() {
        let Ok(token) = std::env::var("MAILMASTER_LIVE_OAUTH_TOKEN") else {
            return;
        };
        let host = std::env::var("MAILMASTER_LIVE_OAUTH_HOST")
            .unwrap_or_else(|_| "mail.xtremission.com".into());
        let user = std::env::var("MAILMASTER_LIVE_OAUTH_USER").expect("MAILMASTER_LIVE_OAUTH_USER");

        let started = std::time::Instant::now();
        let (tx, mut rx) = mpsc::channel(128);
        let auth = ImapAuth::OAuth2 {
            access_token: token,
            mechanism: "oauthbearer".into(),
        };

        let host_c = host.clone();
        let user_c = user.clone();
        let auth_c = auth.clone();
        let handle = tokio::spawn(async move {
            stream_folder_sync(
                &host_c,
                993,
                &user_c,
                &auth_c,
                "INBOX",
                90,
                2,
                HashSet::new(),
                HashSet::new(),
                None,
                tx,
            )
            .await
        });

        let mut folders = 0usize;
        let mut headers = 0usize;
        let mut bodies = 0usize;
        let mut first_header_ms = None;

        while let Some(chunk) = rx.recv().await {
            match chunk {
                ImapStreamChunk::Folders(f) => folders = f.len(),
                ImapStreamChunk::HeaderMessage(_) => {
                    headers += 1;
                    if first_header_ms.is_none() {
                        first_header_ms = Some(started.elapsed().as_millis());
                    }
                }
                ImapStreamChunk::FullMessage(_) => bodies += 1,
                ImapStreamChunk::FlagUpdates(_) | ImapStreamChunk::Status(_) => {}
            }
        }
        handle.await.expect("join").expect("stream_folder_sync succeeded");

        // Also test high-speed server-side IMAP search on the fly!
        let search_started = std::time::Instant::now();
        let (stx, mut srx) = mpsc::channel(64);
        let host_s = host.clone();
        let user_s = user.clone();
        let auth_s = auth.clone();
        let search_handle = tokio::spawn(async move {
            stream_server_search(&host_s, 993, &user_s, &auth_s, "INBOX", "mail", 10, None, stx).await
        });
        let mut search_streamed = 0usize;
        while let Some(chunk) = srx.recv().await {
            if matches!(chunk, ImapStreamChunk::HeaderMessage(_)) {
                search_streamed += 1;
            }
        }
        let search_total = search_handle
            .await
            .expect("search join")
            .expect("stream_server_search succeeded");

        println!(
            "LIVE RUST OAUTHBEARER 90D STREAM + SERVER SEARCH OK: folders={folders} headers_90d={headers} bodies={bodies} first_header_ms={:?} sync_ms={} search_total={search_total} search_streamed={search_streamed} search_ms={}",
            first_header_ms,
            started.elapsed().as_millis(),
            search_started.elapsed().as_millis()
        );
        assert!(folders >= 1);
        assert!(headers >= 1);
        assert!(bodies >= 1);
    }

    #[test]
    fn bulk_move_chunk_size_paces_spam_folders() {
        assert_eq!(bulk_move_chunk_size("Junk"), 50);
        assert_eq!(bulk_move_chunk_size("[Gmail]/Spam"), 50);
        assert_eq!(bulk_move_chunk_size("INBOX.Junk"), 50);
        assert_eq!(bulk_move_chunk_size("INBOX"), 200);
        assert_eq!(bulk_move_chunk_size("Archive"), 200);
        assert_eq!(bulk_move_chunk_size("Trash"), 200);
        assert_eq!(spam_chunk_backoff_ms(0, 0), 0);
        assert_eq!(spam_chunk_backoff_ms(1, 0), 150);
        assert_eq!(spam_chunk_backoff_ms(3, 0), 300);
        assert_eq!(spam_chunk_backoff_ms(5, 0), 600);
        assert_eq!(spam_chunk_backoff_ms(7, 0), 1200);
        assert_eq!(spam_chunk_backoff_ms(9, 0), 2000);
        assert_eq!(spam_chunk_backoff_ms(1, 2), 600);
        assert_eq!(spam_chunk_backoff_ms(1, 4), 2000);
    }
}
