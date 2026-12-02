# Releasing, Signing, and Verifying MailMaster

This document explains how to verify official MailMaster releases and how maintainers cut signed cross-platform releases from `suburbazine/MailMaster`.

---

## 1. Verifying a Downloaded Release

### SHA-256 Checksums (All Platforms)

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### Windows x64 (Authenticode — Xtremission LLC)

Both the Velopack installer (`MailMaster-v<ver>-windows-x64-Setup.exe`) and the binaries inside the portable archive (`mailmaster.exe` and `mailmaster_core.dll`) are Authenticode-signed with a SHA-256 digest and RFC 3161 timestamped (`http://timestamp.acs.microsoft.com`) via **Azure Artifact Signing**:

```powershell
Get-AuthenticodeSignature .\MailMaster-v0.1.6-windows-x64-Setup.exe |
  Format-List Status, SignerCertificate, TimeStamperCertificate
```

Confirm:
- `Status` is `Valid`
- `SignerCertificate.Subject` starts with `CN=Xtremission LLC`
- `TimeStamperCertificate` is populated (keeps the signature valid past certificate expiration)

### Android (APK / AAB Release Signature)

```bash
apksigner verify --verbose --print-certs MailMaster-v0.1.6-android-release.apk
```

Confirm the SHA-256 certificate digest matches the repository's published `ANDROID_SIGNING_CERT_SHA256`.

---

## 2. Signing Architecture (Zero Long-Lived Cloud Credentials)

All official releases are built and signed by [`.github/workflows/release.yml`](../.github/workflows/release.yml) inside the protected GitHub **`release`** environment (restricted via deployment policy to `v*` tags only).

### Windows — Azure Artifact Signing via Entra ID OIDC

No long-lived Azure client secret is stored in GitHub. Instead:
1. An Entra ID App Registration (`MailMaster`) holds a federated identity credential with exact subject:
   ```
   repo:suburbazine/MailMaster:environment:release
   ```
2. That App Registration is assigned the **`Artifact Signing Certificate Profile Signer`** role on the Azure Artifact Signing account (`Xtremission-LLC`).
3. GitHub `release` environment stores:
   - **Secrets (identifiers for `azure/login`):** `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`
   - **Variables:** `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT`, `AZURE_CERT_PROFILE`

### Android — Dedicated Release Keystore

GitHub `release` environment stores:
- **Secrets:** `ANDROID_KEYSTORE_B64`, `ANDROID_STORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`
- **Variable:** `ANDROID_SIGNING_CERT_SHA256` (asserted before build and after signing via `apksigner verify`)

Local development builds without `app/android/key.properties` fall back to Android debug signing; CI release builds pass `MAILMASTER_REQUIRE_RELEASE_SIGNING=true` so an unsigned or debug-signed release APK can never be produced.

---

## 3. Cutting a Release

1. Update version parity across all three manifests (`X.Y.Z+N`):
   - `app/pubspec.yaml` (`version: X.Y.Z+N`)
   - `rust/Cargo.toml` (`[workspace.package] version = "X.Y.Z"`)
   - `app/windows/runner/Runner.rc` (`VERSION_AS_NUMBER` & `VERSION_AS_STRING`)
2. Add a `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md` and verify:
   ```bash
   bash scripts/changelog-section.sh vX.Y.Z
   ```
3. Commit, push to `main`, verify CI is green, then tag and push:
   ```bash
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

The `release.yml` workflow verifies the changelog and version manifests, runs Rust + Flutter tests on Ubuntu and Windows, signs Windows and Android binaries inside `environment: release`, builds Linux and macOS bundles, generates `SHA256SUMS.txt`, and publishes the GitHub Release.

---

## 4. Local Windows Signed Builds

For authorized local builds on Windows (requires `az login`, `dotnet tool install -g --prerelease sign`, and optionally `dotnet tool install -g vpk`):

```powershell
Copy-Item signing.example.json signing.json   # gitignored
.\scripts\build_windows_release.ps1
```

Pass `-NoSign` for an unsigned local Windows build.
