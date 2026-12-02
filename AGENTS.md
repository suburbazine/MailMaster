# MailMaster (`com.xtremission.mailmaster`) Workspace Rules

These workspace rules apply to the MailMaster repository.

## Revision Versioning & Build Parity (Mandatory)

- **Bump Version on Every Revision:** Before building or delivering any new MailMaster revision, increment both the semver patch (`0.1.x`) and Android `versionCode` (`+N`) strictly monotonically across:
  1. `app/pubspec.yaml` (`version: X.Y.Z+N`)
  2. `rust/Cargo.toml` (`[workspace.package] version = "X.Y.Z"`, inherited by all 8 workspace crates)
  3. `app/windows/runner/Runner.rc` fallback `#else` macros (`X,Y,Z,N` / `"X.Y.Z"`)
- **Verify Embedded Versions:** Confirm Android APK metadata via `aapt2 dump badging` (`versionName` and `versionCode`) and Windows EXE `VersionInfo` match before delivery.
- **Keep Signing Secrets Out of Git:** Never commit `.jks`, `.keystore`, `key.properties`, `signing.json`, `.pfx`, `.pem`, `.env`, or raw tokens/credentials. Official signed releases are built and signed via GitHub Actions (`release.yml`) using OIDC Azure Artifact Signing and repository `release` environment secrets.

## Account Onboarding & OAuth2 UX Invariants (Mandatory)

- **No Pre-Populated Connection or Identity Fields:** Never pre-fill server hostnames, ports, email addresses, API keys, or personal details in Account Setup or Mailcow Security Center forms. Only offer explicit quick-setup bookmark buttons (e.g., `Continue with Xtremission`, `Continue with Google`).
- **Zero-Key Browser OAuth2:** End users must never have to create API keys or enter OAuth Client IDs/Secrets. Browser OAuth2 flows must open the system browser, authenticate (including MFA/Passkeys), auto-discover IMAP/SMTP endpoints (Mozilla/RFC autoconfig XML), save/update the account cleanly (reusing existing account ID on email re-auth to avoid SQLCipher `UNIQUE` collisions), and auto-sync the inbox.

## Security & Mailcow Guardrails (Mandatory)

- **Rust Security Boundary & Zero WebView:** Keep all master keys, passwords, OAuth tokens, and Mailcow API keys strictly inside Rust memory / SQLCipher. Render email bodies strictly via the safe Document AST — never add a WebView.
- **Upgrade-Safe Mailcow Server Changes:** Never modify git-tracked files inside `/opt/mailcow-dockerized`. Keep all server customizations in `extra.conf`, untracked files, or `docker-compose.override.yml`, and never expose raw tokens, passwords, or private email contents in output or logs.
