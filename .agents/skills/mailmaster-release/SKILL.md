---
name: mailmaster-release
description: >-
  Use this skill when bumping versions, running Rust/Flutter tests, regenerating
  flutter_rust_bridge bindings, building Windows release or Android APKs/AABs,
  verifying APK/EXE version manifests, or cutting a signed GitHub release in
  the MailMaster repo.
---

# MailMaster Build, Verification & Release Runbook

Follow this runbook whenever producing a new MailMaster (`com.xtremission.mailmaster`) revision.

## 1. Windows PowerShell Toolchain Environment

Each fresh PowerShell session requires the MailMaster toolchain paths:

```powershell
$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\dev\flutter\bin;$env:USERPROFILE\.cargo\bin;$env:USERPROFILE\dev\jdk-17\bin;$env:LOCALAPPDATA\Android\Sdk\platform-tools;$env:PATH"
$env:JAVA_HOME = "$env:USERPROFILE\dev\jdk-17"
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$env:ANDROID_NDK_HOME = "$env:LOCALAPPDATA\Android\Sdk\ndk\28.2.13676358"
```

## 2. Version Bump & FFI Codegen

1. Read the current version from `app/pubspec.yaml` (`X.Y.Z+N`) and increment to `X.Y.(Z+1)+(N+1)` (or minor/major as appropriate, always strictly increasing `versionCode` `N`).
2. Update all three files to match:
   - `app/pubspec.yaml` (`version: X.Y.Z+N`)
   - `rust/Cargo.toml` (`[workspace.package] version = "X.Y.Z"`)
   - `app/windows/runner/Runner.rc` fallback `#else` lines (`X,Y,Z,N` and `"X.Y.Z"`)
3. Add or finalize the `## [X.Y.Z] - YYYY-MM-DD` section in `CHANGELOG.md` and check it with `bash scripts/changelog-section.sh vX.Y.Z`.
4. If any public Rust API in `rust/crates/core-ffi/src/api.rs` changed, regenerate bindings from the repo root:
   ```powershell
   flutter_rust_bridge_codegen generate
   ```

## 3. Test, Build & Verify Binaries

1. Run Rust and Flutter test suites:
   ```powershell
   Push-Location rust; cargo test --workspace; Pop-Location
   Push-Location app; flutter analyze; flutter test; Pop-Location
   ```
2. Build release Rust FFI libraries for Windows (`x64`) and Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`), then build Flutter Windows Release and Android APK/AAB:
   ```powershell
   Push-Location rust
   cargo build --release -p core-ffi
   cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o ..\app\android\app\src\main\jniLibs build --release -p core-ffi
   Pop-Location

   Push-Location app
   flutter build windows --release
   flutter build apk --release
   Pop-Location
   ```
3. Verify embedded binary versions before releasing:
   ```powershell
   $aapt2 = Get-ChildItem "$env:LOCALAPPDATA\Android\Sdk\build-tools\*\aapt2.exe" | Sort-Object FullName -Descending | Select-Object -First 1
   & $aapt2.FullName dump badging "app\build\app\outputs\flutter-apk\app-release.apk" | Select-String "^package:|^application-label:"
   (Get-Item "app\build\windows\x64\runner\Release\mailmaster.exe").VersionInfo | Select-Object FileVersion, ProductVersion
   ```
   Confirm `versionName` and `versionCode` match `app/pubspec.yaml` (`scripts/build_all.ps1` also enforces Flutter/Rust version parity).

## 4. Cutting a Signed GitHub Release

See `docs/RELEASING.md` for full Azure Artifact Signing (OIDC) and Android release keystore setup:

```bash
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

## 5. Platform/Crate Invariants & Live Test Notes

- **Opt-in Live Mailcow Tests:** Set `MAILMASTER_LIVE_MAILCOW_HOST=mail.xtremission.com` to run live TLS/IMAP/SMTP/Sieve probe tests in `core-mailcow`. Live OAuth2 IMAP tests in `core-protocols` (`live_oauthbearer_streaming_sync_when_env_set`) only run when their test env vars are set; never log raw tokens.
- **Platform/Crate Invariants:**
  - `async-imap 0.11`: Always consume the server's initial `* OK` greeting (`client.read_response().await`) immediately after `async_imap::Client::new` before calling `authenticate`/`login`, or SASL (`OAUTHBEARER`/`XOAUTH2`) will deadlock. `Fetch::header()` requires `BODY.PEEK[HEADER]` (not `HEADER.FIELDS`).
  - `sqlcipher-src` (`core-storage/build.rs`): Compiles pure-C SQLCipher + LibTomCrypt without OpenSSL; do not define `USE_LTM`/`LTM_DESC`.
  - Flutter `3.50.1`: Import `package:material_ui/material_ui.dart` instead of deprecated `package:flutter/material.dart`.
  - Android/Windows secure storage: Do not add `flutter_secure_storage` (Windows build requires ATL `atlstr.h`); use native Rust DPAPI on Windows and `AndroidKeyStore` AES-256-GCM in `MainActivity.kt`.
