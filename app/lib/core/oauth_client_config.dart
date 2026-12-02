import 'dart:io';

/// Compile-time OAuth2 public app client configuration.
///
/// End users NEVER enter OAuth Client IDs or API keys.
/// - Xtremission Portal (`mail.xtremission.com`) already ships ready out of the box
///   using the public zero-secret client `mailmaster-xtremission`.
/// - Google / Gmail OAuth2 Client IDs are injected at build time via `--dart-define`:
///   `--dart-define=GOOGLE_DESKTOP_CLIENT_ID=<desktop-id>.apps.googleusercontent.com`
///   `--dart-define=GOOGLE_DESKTOP_CLIENT_SECRET=<optional-desktop-secret>`
///   `--dart-define=GOOGLE_ANDROID_CLIENT_ID=<android-id>.apps.googleusercontent.com`
class OAuthClientConfig {
  static const String googleDesktopClientId = String.fromEnvironment(
    'GOOGLE_DESKTOP_CLIENT_ID',
    defaultValue: '',
  );

  static const String googleDesktopClientSecret = String.fromEnvironment(
    'GOOGLE_DESKTOP_CLIENT_SECRET',
    defaultValue: '',
  );

  static const String googleAndroidClientId = String.fromEnvironment(
    'GOOGLE_ANDROID_CLIENT_ID',
    defaultValue: '',
  );

  static String? googleClientIdForCurrentPlatform() {
    final id = Platform.isAndroid ? googleAndroidClientId : googleDesktopClientId;
    return id.trim().isEmpty ? null : id.trim();
  }

  static String? googleClientSecretForCurrentPlatform() {
    if (Platform.isAndroid) return null;
    final sec = googleDesktopClientSecret.trim();
    return sec.isEmpty ? null : sec;
  }

  /// For Android Google OAuth2 clients, Google requires the reversed client ID scheme:
  /// `com.googleusercontent.apps.<CLIENT_ID_PREFIX>:/oauth2redirect`.
  static String? googleAndroidRedirectUri() {
    final cid = googleAndroidClientId.trim();
    if (cid.isEmpty) return null;
    final suffix = '.apps.googleusercontent.com';
    final prefix = cid.endsWith(suffix) ? cid.substring(0, cid.length - suffix.length) : cid;
    return 'com.googleusercontent.apps.$prefix:/oauth2redirect';
  }
}
