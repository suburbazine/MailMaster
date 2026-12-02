# MailMaster (`com.xtremission.mailmaster`)

A high-security, cross-platform **Mailcow** and **multi-IMAP/SMTP** email client engineered with a memory-safe **Rust** core and a native zero-WebView **Flutter** UI for **Windows, Android, Linux, and macOS**.

[![CI](https://github.com/suburbazine/MailMaster/actions/workflows/ci.yml/badge.svg)](https://github.com/suburbazine/MailMaster/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

## Highlights

- **Zero-WebView Native Reader & Rich HTML Composer:** Incoming HTML is parsed in Rust into a sanitized **Safe Document AST** — no Chromium/WebView attack surface. Remote images are blocked by default and fetched only via an opt-in, cookie-free, SSRF-hardened pure-Rust image CDR pixel transcoder.
- **Zero-Key Browser OAuth2 & Autoconfig:** 1-click browser sign-in (`Continue with Xtremission`, `Continue with Google`) supporting MFA/Passkeys and Mozilla/RFC autoconfig XML discovery, with zero pre-populated personal/server fields.
- **Encrypted Local Vault:** Authentic **SQLCipher 4 + LibTomCrypt** encrypted SQLite database with encrypted FTS5 search, rolling sync windows (`30d`, `3 Months`, `6 Months`, `1 Year`, `Entire Mailbox`), live IMAP server search, and XChaCha20-Poly1305 AEAD attachment quarantine storage.
- **Mail Organization & Mailcow Security Center:** Encrypted mail filtering/move rules, smart `Reply All`, `Report Spam` (Junk move for Rspamd training), safe attachment scanning & preview, plus Mailcow Quarantine, Rspamd history, and disposable `spamalias` tools.

## Architecture

- **Memory-Safe Rust Security & Protocol Core (`rust/`):**
  - `core-crypto` — 256-bit `MasterKey` with `ZeroizeOnDrop`, Argon2id KDF, HKDF-SHA256 subkeys, XChaCha20-Poly1305 AEAD encryption, and native Windows DPAPI wrapping.
  - `core-storage` — SQLCipher 4.21 + LibTomCrypt encrypted database (zero plaintext pages, memory-only temp store, encrypted FTS5 search) and `EncryptedBlobVault`.
  - `core-mime` — Resource-bounded RFC 5322/MIME parser, Unicode BiDi override (`U+202A–U+202E`) sanitizer, tracker blocker, and Safe Document AST builder.
  - `core-security` — `Authentication-Results` (`SPF`/`DKIM`/`DMARC`/`ARC`), `X-Spamd-Result`, spoofing/homograph detection, link unwrapper & tracking stripper, attachment static scanner (ZIP/OOXML/PDF), pure-Rust image CDR, and Windows Mark-of-the-Web (`Zone.Identifier`) safe export.
  - `core-protocols` — Pure-Rust `rustls` (TLS 1.3/1.2 + cert pinning), async IMAPS (`async-imap` with `OAUTHBEARER`/`XOAUTH2`), hardened SMTPS/STARTTLS (`lettre` with IPv6/NAT64-safe `EHLO mailmaster.client`), ManageSieve probe, OAuth2 PKCE (`S256`), and SOGo CalDAV/CardDAV discovery.
  - `core-mailcow` — Mailcow auto-discovery, diagnostics, Quarantine Center, Rspamd history, and Alias / `spamalias` management.
  - `core-e2ee` — OpenPGP (PGP/MIME, inline, Autocrypt, WKD) & S/MIME inspection layer.
  - `core-ffi` — `flutter_rust_bridge` v2 typed FFI bridge (`mailmaster_core`).
- **Native Flutter UI (`app/`):**
  - Adaptive 3-pane desktop layout (Windows/Linux/macOS) and compact mobile layout (Android with `FLAG_SECURE`, `allowBackup=false`, `usesCleartextTraffic=false`, and `AndroidKeyStore` AES-256-GCM wrapping).

## Building from Source

```powershell
# Run Rust crypto, SQLCipher 4, and security scanner test suite
cd rust
cargo test --workspace --locked

# Run Flutter static analysis and widget tests
cd ..\app
flutter pub get
flutter analyze
flutter test

# Build Windows Desktop + Android APK (Windows PowerShell)
cd ..
.\scripts\build_all.ps1 -RunTests
```

For signed Windows installers, Android release APKs/AABs, and signature verification instructions, see [docs/RELEASING.md](docs/RELEASING.md).

## Documentation

- [docs/SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md)
- [docs/MAILCOW_LIVE_INTEGRATION.md](docs/MAILCOW_LIVE_INTEGRATION.md)
- [docs/RELEASING.md](docs/RELEASING.md)
- [CHANGELOG.md](CHANGELOG.md)

## License

Copyright (C) 2026 suburbazine / Xtremission LLC.
Licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE).
