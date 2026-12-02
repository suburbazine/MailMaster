# MailMaster Live Mailcow Integration Profile (`mail.xtremission.com`)

This document captures the non-secret connection topology and compatibility requirements verified against the live **Xtremission Mailcow** deployment (`mail.xtremission.com`).

## Verified Live Endpoints

| Service | Host | Port | Transport | Verified Reachable |
| :--- | :--- | :--- | :--- | :--- |
| HTTPS / Mailcow API / SOGo DAV | `mail.xtremission.com` | `443` | TLS 1.3 (Let's Encrypt) | Yes |
| IMAPS (Dovecot) | `mail.xtremission.com` | `993` | Implicit TLS 1.3 | Yes |
| SMTPS (Postfix Submission) | `mail.xtremission.com` | `465` | Implicit TLS 1.3 | Yes |
| SMTP Submission (Postfix) | `mail.xtremission.com` | `587` | Mandatory STARTTLS | Yes |
| ManageSieve (Dovecot Sieve) | `mail.xtremission.com` | `4190` | Mandatory STARTTLS | Firewalled (UFW) — graceful fallback |

## Server Policies & Client Design Requirements

1. **Mailcow App Passwords & MFA:**
   - Human mailboxes use TOTP/WebAuthn MFA on the web UI and per-device revocable **Mailcow App Passwords** for IMAP/SMTP/DAV.
   - MailMaster stores App Passwords exclusively in OS hardware-backed secret storage (Windows DPAPI / Android Keystore / macOS Keychain / Linux Secret Service) — never in plaintext files or logs.
2. **Sender Alignment (`reject_authenticated_sender_login_mismatch`):**
   - Postfix enforces strict `MAIL FROM` ownership against the authenticated mailbox and its authorized aliases.
   - MailMaster always sets the SMTP envelope sender to the authenticated account or a verified alias belonging to that mailbox.
3. **IPv6 / NAT64 / T-Mobile 5G Clean EHLO:**
   - Unlike legacy `libetpan`/MailCore2 clients that fail on Android IPv6/NAT64 sockets when constructing `EHLO [local-ip]`, MailMaster's Rust SMTP engine uses dual-stack `tokio` + `rustls` and sends a privacy-preserving RFC-compliant `EHLO mailmaster.client` (zero local IP leakage into `Received:` headers).
4. **Least-Privilege Mailcow API Mode:**
   - Standard IMAP/SMTP/SOGo features work with mailbox App Passwords alone.
   - Enhanced Mailcow tools (Quarantine Center, Rspamd symbol logs, Alias & `spamalias` management) activate automatically when a scoped Mailcow API key is configured for the account, and degrade gracefully otherwise.
5. **ManageSieve Graceful Detection:**
   - Because port `4190` is currently closed on the host UFW policy, MailMaster probes ManageSieve with a short timeout and displays an informative status rather than failing account onboarding.
