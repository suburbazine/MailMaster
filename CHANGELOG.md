# Changelog

All notable changes to MailMaster are documented in this file.

## [0.2.15] - 2026-12-29

### Added
- **Zero-Knowledge E2EE Cross-Device Account Vault Sync (`core-crypto` + `core-storage` + `core-mailcow` + `core-ffi` + `AccountVaultSyncCard` + `SettingsView` + `HomeShell`):**
  - Added client-side zero-knowledge encrypted sync (`Argon2id` 64 MiB / 3-iteration KDF + `XChaCha20-Poly1305` `MMV1` envelope with AAD bound to the owner mailbox & KDF salt + signed revision rollback checks) so external IMAP/SMTP and Gmail OAuth2 accounts authenticated once on one device relay automatically to all signed-in MailMaster devices through the user's primary Mailcow OAuth2 hub without the server ever seeing plaintext passwords or tokens.
  - Added optimistic Compare-And-Swap (`expected_revision`) conflict merging, deletion tombstone propagation, automatic propagation of rotated external OAuth2 refresh tokens, hub-session isolation (never overwriting each device's own Xtremission OAuth2 session), atomic passphrase rotation, and an OS-CSPRNG 120-bit recovery passphrase generator.
  - Added the **Cross-Device Encrypted Account Sync** card in **Settings** plus automatic background sync on launch/account edits and a one-click **Unlock** discovery banner on newly signed-in devices.

### Fixed
- **RFC 5322 `Reply-To:` Superseding `From:` in Replies & Group Detection (`reply_helpers.dart` + `MessageViewer` + `HomeShell`):**
  - Shared RFC 5322 §3.6.2 reply-recipient helpers now ensure `Reply-To:` cleanly replaces `From:` (instead of counting both), preventing 1-on-1 emails from transactional `noreply@...` senders with portal `Reply-To:` addresses from being misclassified as group conversations or accidentally sending a bounced copy to `noreply@...` on Reply All.
  - Normalized display names (`"Name" <user@domain>`) and filtered owned burner/permanent aliases consistently during group-conversation detection and Reply All recipient construction.

## [0.2.14] - 2026-12-22

### Added
- **Outgoing File, Media & Inline CID Image Attachments (`core-mime` + `core-protocols/smtp.rs` + `core-ffi` + `ComposeDialog`):**
  - Added cross-platform native file, photo/video media, and inline image pickers (`file_picker` 13.6.3 supporting Windows Win32 dialogs and zero-permission Android SAF streams) with an interactive **Attach** menu and formatting toolbar shortcuts.
  - Upgraded Rust's RFC 5322/2046/2387 MIME builder to compose authentic `multipart/mixed` file attachments and `multipart/related` inline `cid:` images alongside `multipart/alternative` sanitized HTML + plain text, with magic-byte MIME detection (`infer`), filename sanitization, 25 MB / 25-file caps, inline-vs-file toggling, thumbnail previews, zero-WebView safe preview rendering, and full `Sent` archiving.
  - Updated outgoing HTML sanitization (`core-mime`) to permit `<img src="cid:...">` inline references while stripping remote `http(s):` and `data:` tracking URLs.
- **Automatic Encrypted Draft Saving & Resuming (`core-storage` + `core-protocols/imap.rs` + `core-ffi` + `ComposeDialog` + `HomeShell` + `MessageViewer`):**
  - Added an encrypted SQLCipher `compose_drafts` table and `EncryptedBlobVault` persistence for draft attachments with automatic secure blob shredding when attachments are removed or drafts are discarded/sent.
  - Added debounced local auto-save while composing (~1.5s), periodic and save-on-close IMAP `\Drafts` syncing (`APPEND (\Draft \Seen)` replacing superseded drafts by `Message-ID` so auto-save never duplicates server drafts), a live footer draft status indicator, unsent-draft close confirmation, and automatic local + IMAP draft cleanup on Send or Discard.
  - Added a **Saved Drafts** section and count badge in the `Drafts` folder for instant tap-to-resume (even offline) plus a **Continue Editing** button in `MessageViewer` for resuming server-synced IMAP drafts via `loadImapMessageAsDraft`.

## [0.2.13] - 2026-12-19

### Added
- **Send Mail As Burner (`spamalias`) & Permanent Aliases (`core-mailcow` + `core-ffi` + `ComposeDialog` + `MailcowToolsView` + `HomeShell`):**
  - Added validated `from_address_override` and `from_name_override` support in `send_email_message` (keeping SMTP SASL authentication bound to the primary account credentials while sending `From:` and SMTP `MAIL FROM:` as the chosen alias, omitting the user's real display name on disposable burner aliases for privacy, blocking CR/LF header injection, and excluding owned aliases from remembered contacts).
  - Upgraded the Compose `From` identity selector to automatically list active, send-allowed Mailcow burner (`spamalias`) and permanent aliases alongside configured accounts (filtering out expired burners and receive-only aliases) with a burner privacy indicator banner.
  - Added one-click **Compose As** actions on active burner aliases and sendable permanent alias chips inside **Mailcow Security Center**.
  - Added smart **Reply** and **Reply All** identity preservation that automatically selects the matching burner or permanent alias as `From` when replying to messages sent to an alias, and strips owned aliases from Reply-All recipients.

## [0.2.12] - 2026-12-13

### Fixed & Improved
- **High-Speed Bulk Spam Reporting, Indexed FTS5 Deletes, & Exponential Saturation Protection (`core-storage` + `core-protocols` + `core-ffi` + `HomeShell`):**
  - Added an indexed `messages_fts_map(fts_rowid, message_id)` table with automatic one-time migration backfill on vault open, eliminating O(N) full-table SQLCipher FTS5 scans when deleting or upserting messages (cutting 605-message bulk local deletion from ~9 minutes to milliseconds) and batching `delete_local_messages`, `update_local_message_flags`, `upsert_mail_rules_batch`, and `add_trusted_contacts_batch` into single `BEGIN IMMEDIATE ... COMMIT` transactions.
  - Chunked bulk IMAP `UID MOVE` (`50` UIDs for `Junk`/`Spam`, `200` for normal folders), `UID STORE`, and `UID EXPUNGE` operations with per-chunk timeouts and exponential inter-chunk pacing (`150ms → 2000ms`), plus a per-account exponential back-to-back bulk spam cooldown (`2s → 30s`) so rapid repeated bulk reports cannot saturate server `imapsieve` / Rspamd training.
  - Strictly capped raw `.eml` snapshots and on-demand IMAP body fetches during spam reporting to the newest `10` messages when external SpamCop/ARF/AbuseIPDB reporting is enabled (instead of fetching all selected messages), offloaded bulk DB operations to `tokio::task::spawn_blocking`, deduplicated against existing Mailcow policies before posting, and added bounded concurrency (`4`) with a `401`/`403`/`429` circuit-breaker.
  - Added a non-blocking bulk-action progress banner and duplicate-submission lock in `HomeShell`, plus clear bulk-batch and 10-message external-report notices in `ReportSpamActionDialog`.

## [0.2.11] - 2026-12-05

### Fixed & Improved
- **Non-Blocking Mail Sync & Responsive UI on Windows and Android (`core-storage` + `core-protocols` + `core-ffi` + `HomeShell`):**
  - Added a dedicated concurrent read-only SQLCipher 4 WAL connection (`read_db`) in `EncryptedStore` so foreground UI reads (opening messages, listing folders/messages, FTS5 search, contacts autocomplete, and calendar views) never block behind background IMAP sync writes.
  - Offloaded synchronous MIME parsing, threat scanning, contact backfill, and SQLCipher ingestion onto `tokio::task::spawn_blocking` across streaming sync, background account refresh, server search, and on-demand body fetches, and throttled status stream emissions to ≤1 per 250ms.
  - Eliminated redundant full header/body re-downloads on periodic checks and IMAP IDLE push wakes: cached recent UIDs now use lightweight `UID FETCH (UID FLAGS)` + batched `sync_folder_flags_diff` instead of re-fetching and re-parsing `BODY.PEEK[HEADER]`, and background account refreshes skip already-cached headers and bodies.
  - Isolated Flutter sync spinners, status lines, last-checked timestamps, and IMAP IDLE indicators into scoped `ValueNotifier` / `ListenableBuilder` widgets so mail checks trigger zero full-screen `HomeShell` rebuilds.
  - Memoized `_visibleMessages`, `buildThreadGroups`, and `buildSenderGroups` by `(_messagesVersion, _activeFilter)` and removed the redundant 50,000-row FFI vault reload on every sync completion.
- **CI & Release Pipeline Modernization:**
  - Upgraded GitHub Actions workflow actions (`setup-java@v6` with Gradle dependency caching, `upload-artifact@v7`, `download-artifact@v8`, `action-gh-release@v3`) to native Node 24 runtimes.

## [0.2.10] - 2026-12-05

### Added
- **Real-Time IMAP IDLE Live Push & Controllable Auto-Refresh (`core-protocols/imap.rs` + `core-ffi` + `UiPreferences` + `HomeShell` + `SettingsView`):**
  - Added native RFC 2177 IMAP `IDLE` server-push watchers per connected account (watching `INBOX` on every real account plus the active non-INBOX folder) over rustls TLS 1.3/1.2 with 14-minute `DONE` + `NOOP` + `IDLE` keepalive renewal, automatic OAuth2 token refresh on reconnect, exponential backoff (`3s → 60s`), automatic fallback when a server lacks `IDLE`, and clean `DONE` + `LOGOUT` socket shutdown on disable or account removal.
  - Added user-controllable **Live Push Updates (IMAP IDLE)** toggle and **Auto-Refresh Interval** selector (`Manual Only`, `Every 30 sec`, `Every 1 min`, `Every 3 min`, `Every 5 min`, `Every 10 min`, `Every 15 min`, `Every 30 min`), persisted in encrypted SQLCipher `ui_preferences_v1` and accessible both from a live status pill in the top toolbar / options tray and under **Settings → Live Push & Mailbox Refresh**.
  - Added quiet multi-account background sync (no snackbar spam on automatic checks), 450ms burst coalescing, live green IDLE status dots and new-mail indicator badges on sidebar accounts, and app lifecycle-aware timer pause/resume.

### Fixed & Improved
- **Full RFC 5322 / 2045 / 5321 Outbound Message Spec Alignment (`core-protocols/smtp.rs` + `core-ffi` + `ComposeDialog`):**
  - Always generates an explicit RFC 5322 `Message-ID` (`<uuid@sender-domain>`), `Date`, and `User-Agent` header on every outgoing email so strict receiving filters (such as SpamAssassin `MISSING_MID` / `DOS_BODY_HIGH_NO_MID`) never penalize MailMaster mail.
  - Added full RFC 5322 `In-Reply-To` and `References` reply-chain header reconstruction so replies thread cleanly across every mail client.
  - Switched outgoing text/HTML body encoding to RFC 2045 `quoted-printable` (`≤998`-octet line guarantee), added smart plain-vs-HTML encoding, switched SMTP client greeting to RFC 5321-compliant `EHLO [127.0.0.1]`, and added an empty-subject send confirmation guardrail.

## [0.2.9] - 2026-12-04

### Added
- **Right-Click Context Menus & Always-Accessible Selectors (`mail_context_menu.dart` + `HomeShell`):**
  - Added native right-click context menus (plus hover/active `⋮` quick-menu triggers for trackpad/touch users) across individual emails, conversation threads, nested sender threads, entire sender group blocks, sidebar folders, and connected accounts.
  - Added one-action bulk sender operations (**`Delete all N from <sender>`** and **`Select all N from <sender>`**) both on Sender Group cards in **`By Sender`** mode and directly from any single email in **`List`** or **`Threads`** mode, paired with a bulk delete confirmation dialog whenever deleting more than 1 message.
  - Added a 1-click **Select Mode** toggle in the view-mode bar, hover-revealed inline tri-state checkboxes across messages/threads/sender groups, smart multi-selection right-click targeting, and desktop `Ctrl`/`Cmd`+Click & `Shift`+Click range selection.
- **Compose `From:` Account Selector (`ComposeDialog` + `HomeShell`):**
  - Added an interactive **`From:`** account dropdown right above **`To:`** when multiple accounts are connected (re-scoping recipient autocomplete to the selected sender account) and a clean read-only `From:` display when a single account is connected.
- **Account Edit & Remove Management (`core-storage` + `core-ffi` + `AccountSetupDialog` + `HomeShell` + `SettingsView`):**
  - Added `update_account` and `delete_account` Rust/FFI APIs: editing updates Display Name, Email, Username, IMAP/SMTP hosts/ports/TLS modes, TLS certificate pin, and optional new Password or Mailcow API Key while preserving sealed passwords, API keys, and OAuth2 tokens when left blank; removing an account cascades SQLCipher tables, prunes FTS5 indexes, and shreds all local encrypted `.eml`/attachment blobs on disk without touching server mail.
  - Accessible via right-click or `⋮` menu on sidebar accounts, via **Settings → Connected Email Accounts**, and directly inside the **Edit Account** dialog.

### Fixed
- **Gmail / Auto-Detect IMAP `"Invalid From address"` Send Error (`core-protocols/smtp.rs`):**
  - Replaced unquoted string concatenation (`"{name} <{addr}>".parse()`) with `lettre::message::Mailbox::new(...)` so accounts whose Display Name defaulted to their email address (e.g., Gmail added via Auto-Detect IMAP) or contains RFC 5322 special characters (`.`, `,`, `(`, `)`, `@`, `"`, Unicode) encode cleanly instead of failing with `Invalid From address`.
  - Applied the same safe mailbox parser to `To`, `Cc`, and `Bcc` recipients containing dots, commas, or parentheses in contact display names.

## [0.2.8] - 2026-12-03

### Added
- **Thread View & Sender Grouping with Nested Threads (`core-mime` + `core-storage` + `core-ffi` + `HomeShell` + `SettingsView`):**
  - Added full RFC 5322 `Message-ID`, `In-Reply-To`, and `References` thread extraction and out-of-order parent/child thread unification in encrypted SQLCipher storage (`thread_id` exposed on `MessageSummaryDto`), with smart `Re:`/`Fwd:`/`[Secure]` normalized-subject bridging for legacy messages and broken clients while keeping distinct fresh digests separate.
  - Added a 1-click **`List` | `Threads` | `By Sender`** view switcher bar at the top of the message list (persisted in encrypted `ui_preferences_v1` and mirrored under **Settings → Message List & Density**) with live thread/sender counts, Expand All / Collapse All, and bulk selection across whole threads and sender groups.
  - In **`By Sender`** mode, each sender group highlights the sender's latest email across any thread right on top, with every conversation thread from that sender nested underneath ordered most-recent first (and expandable down to individual messages ordered most-recent first).

## [0.2.7] - 2026-12-03

### Fixed
- **Sent & Drafts Folder Severity Exemption (`core-security` + `core-storage` + `core-ffi`):**
  - Added `is_outbound_folder` detection (RFC 6154 `sent`/`drafts` roles across all locales plus standard IMAP folder name fallbacks) so client-saved copies in `Sent` and `Drafts` never trigger false `SELF_SENDER_SPOOF` (`Critical`), `OWN_DOMAIN_SPOOF` (`High`), or `FIRST_TIME_SENDER` warnings and default cleanly to `Safe` / `safe_ast` while keeping link unwrapping and attachment inspection active.
  - Added automatic vault self-healing on startup (`heal_outbound_folder_threat_levels`) so previously cached `Sent` / `Drafts` messages immediately clear stale `Critical`/`High`/`Medium` badges in both the folder list and Threat Scanner while preserving all real `INBOX` threat alerts.
- **Verified Internal Secure Mail Portal Replies (`core-security/auth.rs` + `core-ffi`):**
  - Added topological internal-hop verification (`has_verified_internal_portal_reply`) requiring `X-SecureMail-Portal-Reply: true`, an internal `@secure-portal.local` `Message-ID`, a trusted-server private-IP hop, and **zero** external/public IPs anywhere in the `Received:` chain — allowing authentic OTP-verified portal replies to score `Safe` (`VERIFIED_PORTAL_REPLY`) while external spoofs attempting to forge the header remain flagged `Critical` and malicious links/attachments in replies remain strictly enforced.
  - Added automatic self-healing for already-synced portal replies in `list_folder_messages` and `get_message_detail`.
- **Single Left-Menu Burger Dropdown (`HomeShell`):**
  - Removed the duplicate desktop `AppBar` burger button so desktop displays a single clean burger dropdown at the top of the left sidebar and mobile shows the active section icon inside the drawer instead of a second burger icon.

## [0.2.6] - 2026-12-03

### Fixed
- **Exact Image Placement & Linked Images in Safe Document AST v2 (`core-mime` + `core-ffi` + `MessageViewer`):**
  - Fixed HTML table (`<tr>`/`<td>`) and paragraph AST walking so text runs always flush *before* emitting `<img>` blocks, preserving exact document order (`Text → Image → Text`) instead of hoisting approved images above preceding text.
  - Preserved clickable images wrapped in `<a href="..."><img src="..."></a>` (retaining `link_href`, `width`, and `height` hints with `LinkInterstitialDialog` protection) and raised `MAX_AST_DEPTH` from `24` to `64` for deeply nested marketing newsletters.
  - Added automatic local AST v2 self-healing so previously cached messages re-parse from their encrypted local `.eml` blob on open with zero IMAP re-download.
- **Anonymized Remote Image Proxy & CDR Transcoding Reliability (`core-protocols/remote_media.rs` + `core-security/attachments.rs`):**
  - Replaced the custom bot-flagged `User-Agent` with a generic browser UA (keeping zero cookies, zero `Referer`, and strict per-hop SSRF private-IP blocking), increased redirect hops (`3 → 8`), enabled `deflate` decoding, and cleaned wrapped/entity-encoded image URLs.
  - Normalized decoded images to 8-bit RGBA before PNG re-encoding in `cdr_transcode_image` (fixing CMYK JPEGs common in retail newsletters), added pure-Rust `bmp`/`ico` support, improved `cid:` inline image matching, and surfaced clear errors when hosts return HTML or blocked SVG.
- **Windows Velopack Installer Mid-Upgrade Write Lock (`app/windows/runner/main.cpp`):**
  - Intercepted Velopack / Squirrel lifecycle hook flags (`--veloapp-install`, `--veloapp-updated`, `--veloapp-obsolete`, `--veloapp-uninstall` and `--squirrel-*`) at the start of `wWinMain` so hook invocations exit cleanly in milliseconds before starting Flutter or locking files/DLLs in `current\`, while still launching normally on `--veloapp-firstrun`.

## [0.2.5] - 2026-12-03

### Added
- **Pure-Rust Microsoft TNEF (`winmail.dat` / `application/ms-tnef`) Container Inspector (`core-security/attachments.rs`):**
  - Detects Microsoft TNEF magic (`0x223E9F78`), validates bounded TLV attributes & checksums, extracts MAPI long filenames (`PidTagAttachLongFilename`), and recursively scans every file hidden inside `winmail.dat` (flagging disguised non-TNEF payloads or smuggled executables/scripts/macros as **High/Critical** and blocking them by default).
  - Clearly identifies benign Outlook delivery/read receipts (`REPORT.IPM.Note.IPNNRN`) while alerting on opaque or malformed TNEF containers instead of blindly marking them `SAFE`.
- **Unauthenticated Self-Sender Spoofing & Upstream Spam Flag Detection (`core-security`):**
  - Flags external/unauthenticated emails impersonating your own mailbox address as **Critical** (`SELF_SENDER_SPOOF`) and your own protected domain as **High** (`OWN_DOMAIN_SPOOF`), while distinguishing legitimate local authenticated (`ESMTPSA`) Outlook `Not read:` / `Read:` receipts cleanly without bogus first-time-sender warnings.
  - Detects upstream `X-Spam-Flag: YES`, `X-Spam: Yes`, `X-Rspamd-Action`, and `***SPAM***` subject markers even when `X-Spamd-Result` is absent.
- **GitHub Releases Auto-Update Notifier (`core-protocols/updater.rs` + `UpdateAvailableBanner` + `SettingsView`):**
  - Privately checks `https://api.github.com/repos/suburbazine/MailMaster/releases/latest` over rustls TLS 1.3 (zero cookies, zero telemetry, strict `github.com/suburbazine/MailMaster/releases/` URL allowlist) on startup and via a manual **Check for Updates** button in **Settings**.
  - Displays a non-intrusive top update banner with **What's New** release notes, platform-matched signed installer/APK download links, and per-version dismissal persisted in encrypted SQLCipher.

### Fixed
- **Attachment-Only / Single-Part Email `0 B` Report Bug (`core-storage` + `core-ffi` + `MessageViewer`):** Fixed SQLCipher `upsert_message` so full-body (`BODY.PEEK[]`) downloads and local vault rescans always update `security_report_json`, `threat_level`, and `has_attachments` even when an email has an empty plain-text body (such as single-part `winmail.dat` or image-only mail), and added automatic local self-healing when opening previously cached `0 B` attachment reports.

## [0.2.4] - 2026-12-02

### Added
- **Per-Account Rspamd Spam Profile Controls (`RspamdProfileCard` + `core-mailcow` + `core-ffi`):**
  - Each authenticated Mailcow user can tune their own spam restrictiveness inside **Mailcow Security** without affecting any other mailbox on the server (working seamlessly over zero-key OAuth2 Bearer tokens or an optional Admin API key).
  - Includes 4 one-click strictness presets (**Permissive `10/20`**, **Server Default `8/15`**, **Strict `5/11`**, **Maximum `3.5/8`**), a 3-zone visual score spectrum bar, fine-tune Spam/Junk and Reject/Quarantine sliders (showing derived Greylist score), and one-click reset to server defaults.
  - Exposes per-mailbox **Quarantine Capture Mode** (`Rejected Only` / `Flagged Spam` / `All Spam + Rejected`) and **Quarantine Digest Email** cadence (`Never` / `Hourly` / `Daily` / `Weekly`).
  - Adds a full **Per-Account Allowlist (`-999`) & Blocklist (`+999`)** manager for exact senders or domain wildcards (`*@domain.tld`), clearly labeling read-only domain-inherited rules while allowing instant removal of user-owned rules.

### Changed
- **Collapsible Hamburger Sidebar Menu (`HomeShell`):** Collapsed the 7-item left navigation menu behind a compact burger (`☰`) header bar and desktop AppBar toggle (auto-collapsing after selecting a view) and unified **Accounts** and **Folders** into a single scrollable list right below it so accounts and folders stay immediately visible.
- **Account-Scoped View Preservation:** Switching accounts in the left sidebar while viewing **Mailcow Security**, **Calendar**, **Contacts**, **Rules**, or **Threat Scanner** now keeps you on that view and reloads it for the selected account.
- **Release Pipeline Notes Reliability:** Updated `.github/workflows/release.yml` to build `dist/RELEASE_NOTES.md` directly in the `publish` job (`body_path`) so GitHub Actions never strips changelog sections via job-output masking.

## [0.2.3] - 2026-12-02

### Added
- **Appearance & Layout Settings Pane (`SettingsView` + encrypted SQLCipher persistence):**
  - Choose from 4 live themes (**Midnight Slate**, **OLED True Black**, **Nordic Dusk**, **Daylight Clean** light mode) and 6 accent colors with an interactive live preview card.
  - Platform-calibrated typography defaults (`15.5px` list subject / `20px` reader subject on desktop, `19px` / `24px` on mobile) with live sliders for List Subject, Reader Subject, and Email Body text sizes plus 1-click presets.
  - Controls for row density (`Compact` / `Comfortable` / `Spacious`), subject & preview snippet line counts, inline security badge visibility, desktop reading pane position (`Right Split` / `Bottom Split` / `Full-Width List`), and sidebar/list pane widths.
- **Full-Account Live Threat Scanner (`ThreatScannerView`, replacing the static demo Threat Lab):**
  - Audits every message across all selected IMAP folders (re-analyzing cached encrypted `.eml` blobs locally first, then streaming all remaining messages on the server over a single reused TLS 1.3 connection without bloating local storage with safe historical mail).
  - Supports **Smart Hybrid** mode (fast header audit of every message + automatic deep body/link/attachment inspection on flagged hits) and **Deep Full-Body** mode (`<= 12 MiB` bounded), with live progress, Stop Scan, severity filters (`Critical` / `High` / `Medium`), and single or bulk **Inspect**, **Report Spam**, and **Delete** actions.
- **Zero-Key Per-Mailbox OAuth2 Mailcow Security Center (`core-mailcow` + `MailcowToolsView`):**
  - OAuth2-authenticated Mailcow accounts automatically authenticate via refreshable Bearer tokens against the per-mailbox `/mailmaster-user-api/v1/` bridge (never issuing or storing global admin API keys).
  - Auto-loads each user's own **Quarantine** (Release / Whitelist / Delete), per-user filtered **Rspamd Evaluation History**, **Disposable Burner Spam Aliases** (1h / 24h / 7d / 30d create, copy, +24h extend, keep permanent, delete), and **Mailbox Blacklist/Whitelist Policies** straight from MailMaster.

### Fixed
- **Sent Mail Archiving on Mailcow & Standard IMAP Servers:** Automatically saves a `\Seen` copy of every outgoing email and calendar RSVP reply to the server's RFC 6154 `\Sent` folder via client-side IMAP `APPEND` (restoring `Bcc:` privately in the archived copy while auto-skipping Gmail and Microsoft 365 to prevent duplicates).
- **Windows Title Bar Encoding:** Fixed UTF-16 em-dash mojibake (`â€”`) in the native Win32 window title bar (`L"MailMaster \u2014 Secure Email Client"`).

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
