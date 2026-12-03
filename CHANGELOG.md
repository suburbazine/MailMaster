# Changelog

All notable changes to MailMaster are documented in this file.

## [0.2.2] - 2026-12-02

*Collated signed release incorporating all changes since `v0.1.6` (`v0.2.0` Encrypted Calendar/Contacts/Memory List, `v0.2.1` Provider Spam/Ham Feedback & Mailcow Blocklists, and the `v0.2.2` fixes below).*

### Fixed
- **Windows Desktop OAuth2 Port Conflict (`WSAEACCES` / `os error 10013`):** Moved the default desktop OAuth2 loopback listener out of Windows's Hyper-V/WSL2/WinNAT dynamic excluded port range (`49152–65535`) to a resilient multi-port fallback pool (`38210–38214`, with automatic fallback if a port is occupied or excluded).
- **Desktop OAuth2 Callback Resilience:** Release abandoned loopback listeners before restarting sign-in and ignore browser `/favicon.ico` and speculative preconnect probes on the local callback listener instead of aborting sign-in.
- **Automatic Server-Deleted IMAP Folder Pruning:** Folder sync now atomically prunes folders deleted on the IMAP server from local SQLCipher storage (cascading messages/attachments, cleaning FTS5 index rows, shredding orphaned encrypted blobs, and automatically returning to `INBOX` if the active folder was removed).

## [0.2.1] - 2026-12-02

### Added
- **Provider-Accurate Spam & Ham Training (`[Gmail]/Spam`, RFC 6154 `\Junk`, and `Not Spam` / `Learn Ham`):**
  - IMAP folder discovery now prioritizes RFC 6154 `SPECIAL-USE` attributes (`\Junk`, `\Sent`, `\Drafts`, `\Trash`, `\Archive`), and Gmail accounts default directly to `[Gmail]/Spam` (preventing bogus `Junk` label creation).
  - Added **Not Spam** (`Learn Ham`) and **Not Spam + Whitelist Sender** actions when viewing messages in Spam/Junk to move false positives back to `INBOX` and retrain Gmail / Mailcow Rspamd.
- **Opt-In Automated External Spam Feedback (`SpamReportingSettingsDialog` + `core-protocols/spam_report.rs`):**
  - **SpamCop:** Submits intact raw RFC 5322 `.eml` (`message/rfc822`) from `EncryptedBlobVault` to your personal SpamCop submit address.
  - **RFC 5965 ARF:** Builds standards-compliant `multipart/report; report-type=feedback-report` abuse reports with trusted `Source-IP`, `Authentication-Results`, and optional recipient header redaction.
  - **AbuseIPDB v2:** Reports verified public originating spammer IPs using an XChaCha20-Poly1305 sealed API key (strictly blocking private/loopback/RFC 1918 IPs).
- **One-Click Block Sender / Block Domain / Server-Wide Mailcow Blacklist:**
  - Enhanced **Report Spam** dialog offers immediate blocking via Mailcow's `/api/v1/add/mailbox-policy` and `/api/v1/add/domain-policy` APIs alongside encrypted local auto-spam rules for all IMAP/Gmail accounts.

## [0.2.0] - 2026-12-02

### Added
- **Encrypted Calendar & CalDAV Sync (`CalendarView` + `core-protocols/dav.rs`):** Two-way CalDAV (`PROPFIND`, `calendar-multiget` `REPORT`, `PUT`, `DELETE`) supporting OAuth2 `Bearer` tokens (zero App Passwords on OAuth-enabled Mailcow SOGo) and Basic Auth fallback, interactive Month Grid + Agenda views, bounded RFC 5545 `RRULE` recurrence expansion, and Link Security Interstitial protection on all meeting URLs.
- **Encrypted Contacts, CardDAV Sync & Outlook-Style Remembered Contacts (`ContactsView`):**
  - Two-way CardDAV sync for Saved Contacts (`personal/`) and Read-Only Domain Directories.
  - **Synced Remembered Contacts (Memory List):** Automatically remembers every outgoing recipient (`To` / `Cc` / `Bcc`) and backfills from the encrypted Sent folder (never auto-learning from unsolicited inbound spam), syncing across connected devices via a dedicated `mailmaster-collected/` CardDAV address book.
  - Frecency-ranked recipient autocomplete inside the Composer (`To` / `Cc` / `Bcc`) with 1-tap **Forget (`×`)** synced across devices and 1-tap **Promote to Saved Contacts**.
- **Explicit Email `.ics` Calendar Invite RSVP:** Detects `text/calendar` / `.ics` invites in decrypted emails and renders an explicit `Accept` / `Tentative` / `Decline` banner with sender authentication warnings (never auto-injecting spam invites into your calendar) and RFC 5546 iTIP `METHOD:REPLY` responses via SMTP.

### Security
- Zero-DTD WebDAV XML parser rejects `<!DOCTYPE` / `<!ENTITY` (immune to XXE / Billion Laughs), enforces hard size/recurrence bounds, blocks remote vCard `PHOTO` & iCal `ATTACH` URIs, and strips Unicode BiDi override controls across all calendar and contact fields.

## [0.1.6] - 2026-12-01

### Added
- Public open-source release under the **GNU General Public License v3.0 (GPL-3.0)** (`suburbazine/MailMaster`).
- Full GitHub Actions cross-platform CI & signed release pipeline:
  - **Windows x64:** Authenticode-signed `mailmaster.exe`, `mailmaster_core.dll`, portable ZIP, and signed Velopack `Setup.exe` installer via Azure Artifact Signing (OIDC federated credentials, RFC 3161 SHA-256 timestamped).
  - **Android:** Release-signed universal APK & Google Play App Bundle (`.aab`) with V1/V2/V3 signatures and SHA-256 certificate verification.
  - **Linux x64 & macOS arm64:** Release desktop bundles with embedded `libmailmaster_core` shared library.
- Local Windows release & signing helper (`scripts/build_windows_release.ps1` and `signing.example.json`).
- Release & signature verification documentation (`docs/RELEASING.md`) and automated changelog release gating (`scripts/changelog-section.sh`).

### Changed
- Android Gradle release configuration (`app/android/app/build.gradle.kts`) now loads release signing credentials from `key.properties` or CI environment variables and enforces signing when `-PrequireReleaseSigning=true` is set.
- Improved Linux and macOS native FFI library resolution (`libmailmaster_core.so` / `libmailmaster_core.dylib`) relative to the application bundle.
- Gated live Mailcow network integration tests behind `MAILMASTER_LIVE_MAILCOW_HOST` so offline and public CI test suites are fully deterministic.

## [0.1.5] - 2026-12-01

### Fixed
- Request IMAP `INTERNALDATE` on all envelope and body fetches and fall back to `Received:` header timestamps before clamping future dates, preventing dateless alerts from stacking at the top of the inbox.
- Added automatic one-time SQLCipher timestamp repair (`date_repair_v1`) for previously cached dateless messages.

## [0.1.4] - 2026-12-01

### Changed
- Redesigned top toolbars across Inbox, Message Viewer, Composer, and Rules into compact single-row bars with collapsible dropdown tool trays for mobile screens.

## [0.1.3] - 2026-12-01

### Added
- Mail filtering and auto-organization rules engine (`mail_rules` encrypted SQLCipher table, live IMAP `UID MOVE` / `UID STORE` / `CREATE`, quick filter chips, multi-select bulk actions).
- Smart `Reply All` default on group threads, `Forward`, and `Report Spam` (moves to Junk for Mailcow Rspamd learning).
- Safe attachment preview, native open/export (Android `FileProvider` & Windows Mark-of-the-Web ADS), inline `cid:` rendering, and opt-in SSRF-hardened cookie-free Rust CDR remote image display.

## [0.1.2] - 2026-12-01

### Added
- Configurable rolling IMAP sync windows (`30d`, `3 Months`, `6 Months`, `1 Year`, `Entire Mailbox`) with incremental UID caching and batched streaming UI updates.
- Hybrid instant encrypted SQLCipher FTS5 search + live IMAP server search across older mailbox history.
- Native zero-WebView Rich Text & HTML Composer with WYSIWYG, HTML Source, and Safe Preview modes (`multipart/alternative` SMTP with `Bcc`).
- Doubled subject-line typography in message lists and reader headers.

## [0.1.0] - 2026-12-01

### Added
- Initial release of MailMaster (`com.xtremission.mailmaster`): 8-crate Rust security/protocol core (`core-crypto`, `core-storage` SQLCipher 4 + LibTomCrypt, `core-mime`, `core-security`, `core-protocols`, `core-mailcow`, `core-e2ee`, `core-ffi`) with zero-WebView Flutter UI and zero-key browser OAuth2 PKCE + RFC autoconfig discovery.
