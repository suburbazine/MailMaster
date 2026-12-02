# Enabling 1-Click Google OAuth2 in MailMaster Builds

MailMaster never asks end users to create API keys or enter OAuth Client IDs.

- **Xtremission Portal (`mail.xtremission.com`):** Ready out of the box (`mailmaster-xtremission`, public zero-secret PKCE `S256` client, native Dovecot/Postfix `OAUTHBEARER` + `XOAUTH2`).
- **Google / Gmail:** Requires one app-level OAuth 2.0 Client ID from Google Cloud Console injected at build time so every MailMaster user gets 1-click **"Continue with Google"**.

## One-Time Google Cloud Setup

1. Open [Google Cloud Console -> Credentials](https://console.cloud.google.com/apis/credentials).
2. Enable the **Gmail API** (or configure OAuth consent screen with scope `https://mail.google.com/`).
3. Create two OAuth 2.0 Client IDs (one for PC, one for Android):
   - **Desktop app** (Windows / macOS / Linux) -> copy Client ID (and optional Client Secret).
   - **Android** -> package name `com.xtremission.mailmaster` + your signing keystore SHA-1 -> copy Client ID (no secret required).
4. Pass them at build time:

```powershell
# Windows Release Build with 1-Click Google Sign-In
flutter build windows --release `
  --dart-define=GOOGLE_DESKTOP_CLIENT_ID=YOUR_ID.apps.googleusercontent.com `
  --dart-define=GOOGLE_DESKTOP_CLIENT_SECRET=YOUR_DESKTOP_SECRET

# Android APK Build with 1-Click Google Sign-In
flutter build apk --release `
  --dart-define=GOOGLE_ANDROID_CLIENT_ID=YOUR_ANDROID_ID.apps.googleusercontent.com
```
