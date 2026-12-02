import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:path_provider/path_provider.dart';

import '../src/rust/api.dart' as rust_api;
import '../src/rust/frb_generated.dart';

/// Manages Rust FFI initialization, hardware-backed keystore wrapping,
/// and Android OAuth2 deep-link callback events.
class VaultService {
  static const _securityChannel = MethodChannel('com.xtremission.mailmaster/security');
  static const _oauthEventsChannel = EventChannel('com.xtremission.mailmaster/oauth_callbacks');
  static bool _initialized = false;

  static Stream<String>? _androidOAuthStream;

  /// Stream of incoming `com.xtremission.mailmaster:/oauth2redirect?...` URIs on Android.
  static Stream<String> get androidOAuthCallbackStream {
    if (!Platform.isAndroid) {
      return const Stream<String>.empty();
    }
    _androidOAuthStream ??= _oauthEventsChannel
        .receiveBroadcastStream()
        .map((event) => event.toString())
        .asBroadcastStream();
    return _androidOAuthStream!;
  }

  static Future<rust_api.EngineHealthDto> initializeAndUnlock() async {
    if (!_initialized) {
      ExternalLibrary? lib;
      if (Platform.isWindows) {
        final exeDir = File(Platform.resolvedExecutable).parent.path;
        final nextToExe = '$exeDir\\mailmaster_core.dll';
        if (File(nextToExe).existsSync()) {
          lib = ExternalLibrary.open(nextToExe);
        } else {
          lib = ExternalLibrary.open('mailmaster_core.dll');
        }
      } else if (Platform.isAndroid) {
        lib = ExternalLibrary.open('libmailmaster_core.so');
      } else if (Platform.isLinux) {
        final exeDir = File(Platform.resolvedExecutable).parent.path;
        final bundledSo = '$exeDir/lib/libmailmaster_core.so';
        if (File(bundledSo).existsSync()) {
          lib = ExternalLibrary.open(bundledSo);
        } else {
          lib = ExternalLibrary.open('libmailmaster_core.so');
        }
      } else if (Platform.isMacOS) {
        final exeDir = File(Platform.resolvedExecutable).parent.path;
        final bundledDylib = '$exeDir/../Frameworks/libmailmaster_core.dylib';
        if (File(bundledDylib).existsSync()) {
          lib = ExternalLibrary.open(bundledDylib);
        } else {
          lib = ExternalLibrary.open('libmailmaster_core.dylib');
        }
      }
      await MailMasterBridge.init(externalLibrary: lib);
      _initialized = true;
    }

    final appDir = await getApplicationSupportDirectory();
    final vaultDir = '${appDir.path}${Platform.pathSeparator}mailmaster_vault';

    String? keystoreHex;
    if (Platform.isAndroid) {
      keystoreHex = await _securityChannel.invokeMethod<String>('getOrCreateHardwareKeyHex');
    }

    return rust_api.initVault(
      dataDir: vaultDir,
      keystoreHexKey: keystoreHex,
      passphrase: null,
    );
  }

  static Future<void> setAndroidScreenSecurity(bool enabled) async {
    if (!Platform.isAndroid) return;
    try {
      await _securityChannel.invokeMethod('setScreenSecurity', {'enabled': enabled});
    } catch (_) {}
  }
}
