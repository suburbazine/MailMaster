import 'dart:io';

import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';

/// Cross-platform helper for exporting and opening email attachments safely
/// (Android `FileProvider` chooser, Windows Shell with Mark-of-the-Web ADS, macOS/Linux open).
class FileOpenerService {
  static const _channel = MethodChannel('com.xtremission.mailmaster/security');

  /// Directory shared by Android `FileProvider` (`cache-path path="attachments/"`) and desktop temp cache.
  static Future<String> getAttachmentOpenCacheDir() async {
    final base = await getTemporaryDirectory();
    final dir = Directory('${base.path}${Platform.pathSeparator}attachments');
    if (!await dir.exists()) {
      await dir.create(recursive: true);
    }
    return dir.path;
  }

  /// Persistent save directory for "Save Copy" exports.
  static Future<String> getAttachmentSaveDir() async {
    Directory? base;
    if (Platform.isWindows || Platform.isLinux || Platform.isMacOS) {
      base = await getDownloadsDirectory();
    } else if (Platform.isAndroid) {
      base = await getExternalStorageDirectory();
    }
    base ??= await getApplicationDocumentsDirectory();
    final dir = Directory('${base.path}${Platform.pathSeparator}MailMaster_Attachments');
    if (!await dir.exists()) {
      await dir.create(recursive: true);
    }
    return dir.path;
  }

  static Future<void> openLocalFile({
    required String path,
    required String mimeType,
  }) async {
    if (Platform.isAndroid) {
      await _channel.invokeMethod<bool>('openLocalFile', {
        'path': path,
        'mimeType': mimeType.isEmpty ? '*/*' : mimeType,
      });
      return;
    }
    if (Platform.isWindows) {
      await Process.start('cmd', ['/c', 'start', '', path], runInShell: false);
      return;
    }
    if (Platform.isMacOS) {
      await Process.start('open', [path]);
      return;
    }
    await Process.start('xdg-open', [path]);
  }
}
