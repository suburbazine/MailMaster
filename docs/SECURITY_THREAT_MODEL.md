# MailMaster Security Threat Model & Hardening Specification

**Application:** MailMaster (`com.xtremission.mailmaster`)
**Architecture:** Flutter Native UI + Memory-Safe Rust Core + OS-Isolated Sandbox Worker

---

## 1. Security Boundaries & Trust Zones

| Zone | Trust Level | Contents | Rules |
| :--- | :--- | :--- | :--- |
| **Zone 0 — Hostile Input** | Untrusted | Raw IMAP/SMTP bytes, RFC 5322 headers, MIME trees, HTML/CSS, remote URLs, attachments | Parsed exclusively in bounded Rust parsers; zero execution, zero network auto-fetch, zero plaintext disk writes |
| **Zone 1 — Isolated Sandbox** | Untrusted Processing | PDF rasterization, archive structural scan, image CDR decoding | Runs with zero network/filesystem write privileges (Windows Job Object / Restricted Token, Android `isolatedProcess`, Linux seccomp/bwrap) |
| **Zone 2 — Rust Core** | High Trust | `core-crypto`, `core-storage`, `core-protocols`, `core-security`, `core-e2ee`, `core-mailcow` | Holds decrypted session keys in `zeroize` buffers; enforces TLS/pinning, auth checks, encrypted DB/blob I/O |
| **Zone 3 — OS Hardware Keystore** | Root of Trust | Master vault wrapping key, OAuth2 refresh tokens, Mailcow App Passwords & API keys | Stored exclusively in Windows DPAPI/CredMan, Android Keystore (StrongBox/TEE), macOS Keychain, Linux Secret Service |
| **Zone 4 — Flutter UI** | Presentation | Safe Document AST, threat badges, sanitized pixels, user gestures | Zero WebView in app shell; never receives raw passwords or vault master keys |

---

## 2. Threat Matrix & Implemented Controls

### 2.1 Transport & Protocol Threats
- **STARTTLS downgrade / MitM:** Implicit TLS (`993`/`465`) preferred; mandatory STARTTLS (`587`/`4190`) aborts if TLS upgrade fails; TLS 1.2 minimum (TLS 1.3 preferred) via `rustls`.
- **Self-hosted / CA compromise:** Optional SPKI certificate pinning / TOFU per account.
- **IPv6 / NAT64 socket bugs & LAN IP leakage:** Pure-Rust `tokio` dual-stack sockets + fixed privacy-preserving `EHLO mailmaster.client`.
- **MIME / decompression bombs:** Hard recursion limit (`MAX_MIME_DEPTH = 16`), max parts (`MAX_MIME_PARTS = 128`), max decoded body bytes (`MAX_BODY_BYTES = 16 MiB`), streaming ZIP inflation ratio checks (`MAX_COMPRESSION_RATIO = 100.0`).

### 2.2 Rendering & Tracking Threats
- **XSS / WebView RCE / CSS Exfiltration:** Plain-text default for external/unknown senders; Rust HTML-to-Safe-AST renderer draws text, lists, tables, blockquotes, and Rust-transcoded images natively in Flutter with zero JS/CSS/WebView execution.
- **BiDi / Trojan Source spoofing:** Strips/flags Unicode bidirectional override characters (`U+202A–U+202E`, `U+2066–U+2069`) in subjects, sender names, filenames, and bodies.
- **Tracking pixels & IP harvesting:** Zero automatic remote loads; flags 1x1 beacons, known tracker hosts, and unique tracking query parameters; on-demand image loads strip `Referer`/cookies and transcode images in Rust.

### 2.3 Phishing & Identity Threats
- **Forged `Authentication-Results`:** Distinguishes headers injected by the account's trusted receiving boundary vs untrusted upstream hops; verifies SPF, DKIM, DMARC, and ARC results.
- **Display-name & `Reply-To` spoofing:** Full email address always displayed; prominent alerts when `Reply-To != From` or display name contains an email address differing from the actual sender.
- **IDN Homograph & Confusable Domains:** Punycode decoding (`xn--`), mixed-script detection (Cyrillic/Greek/Latin confusion), and lookalike domain warnings against known contacts & user domains.
- **Deceptive Links:** Mandatory Rust link interstitial showing decoded destination, Punycode expansion, stripped tracking params (`utm_*`, `fbclid`, `gclid`), unwrapped SafeLinks/Proofpoint wrappers, and anchor-text mismatch alerts.

### 2.4 Attachment Threat Vectors
- **Extension spoofing & polyglots:** Magic-byte signature detection (`infer`) cross-checked against filename extension and MIME `Content-Type`; double-extension detection (`*.pdf.exe`, `*.docx.lnk`).
- **Dangerous containers & scripts:** High-severity blocks on executables, scripts, disk images, HTML/SVG smuggling, LNK/HTA/JAR/APK.
- **Archive threats:** Zip-bomb ratio guard, `Zip Slip` (`..` / absolute path) rejection, encrypted archive warning, nested executable scanning.
- **Office & PDF threats:** Pure-Rust OOXML macro (`vbaProject.bin`), external template (`TargetMode="External"`), and PDF structural scanner (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/XFA`, UNC `/URI` NTLM leak).
- **Safe Export:** Encrypted quarantine vault with random UUID storage; Windows exports apply Mark-of-the-Web (`Zone.Identifier`, `ZoneId=3`).

### 2.5 Local Storage & Memory Hygiene
- **Zero plaintext mail on disk:** Encrypted SQLite database + XChaCha20-Poly1305 per-blob encrypted attachment/EML vault.
- **Zeroized secrets:** All keys, passphrases, and auth tokens wrapped in `Zeroizing<T>` / `SecretString`; structured logging redacts all sensitive fields.
- **Screen protection:** Optional Android `FLAG_SECURE` and auto-lock timeout.
