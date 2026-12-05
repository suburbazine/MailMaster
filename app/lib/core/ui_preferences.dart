import 'dart:async';
import 'dart:convert';
import 'dart:io' show Platform;

import 'package:material_ui/material_ui.dart';

import '../src/rust/api.dart' as rust_api;

enum MailThemePreset {
  midnight('Midnight Slate', 'Balanced deep dark slate (default)'),
  oled('OLED True Black', 'Pure black surfaces for maximum contrast'),
  nord('Nordic Dusk', 'Softer cool blue-gray dark palette'),
  daylight('Daylight Clean', 'Crisp high-readability light theme');

  const MailThemePreset(this.label, this.description);
  final String label;
  final String description;

  static MailThemePreset fromName(String? raw) {
    for (final v in values) {
      if (v.name == raw) return v;
    }
    return MailThemePreset.midnight;
  }
}

enum MailAccentPreset {
  cyan('Sky Cyan', Color(0xFF38BDF8), Color(0xFF0284C7)),
  indigo('Indigo', Color(0xFF818CF8), Color(0xFF4F46E5)),
  emerald('Emerald', Color(0xFF34D399), Color(0xFF059669)),
  amber('Amber', Color(0xFFFBBF24), Color(0xFFD97706)),
  rose('Rose', Color(0xFFFB7185), Color(0xFFE11D48)),
  violet('Violet', Color(0xFFA78BFA), Color(0xFF7C3AED));

  const MailAccentPreset(this.label, this.darkColor, this.lightColor);
  final String label;
  final Color darkColor;
  final Color lightColor;

  Color colorForBrightness(Brightness brightness) =>
      brightness == Brightness.dark ? darkColor : lightColor;

  static MailAccentPreset fromName(String? raw) {
    for (final v in values) {
      if (v.name == raw) return v;
    }
    return MailAccentPreset.cyan;
  }
}

enum MessageListDensity {
  compact('Compact', 6.0, 12.0, 3.0),
  comfortable('Comfortable', 10.0, 14.0, 5.0),
  spacious('Spacious', 14.0, 16.0, 7.0);

  const MessageListDensity(
    this.label,
    this.verticalPadding,
    this.horizontalPadding,
    this.itemSpacing,
  );
  final String label;
  final double verticalPadding;
  final double horizontalPadding;
  final double itemSpacing;

  static MessageListDensity fromName(String? raw) {
    for (final v in values) {
      if (v.name == raw) return v;
    }
    return MessageListDensity.comfortable;
  }
}

enum ReadingPanePosition {
  right('Right Split', 'Classic 3-column desktop view'),
  bottom('Bottom Split', 'Wide message list over reading pane'),
  hidden('Full-Width List', 'Click any message to open full-window');

  const ReadingPanePosition(this.label, this.description);
  final String label;
  final String description;

  static ReadingPanePosition fromName(String? raw) {
    for (final v in values) {
      if (v.name == raw) return v;
    }
    return ReadingPanePosition.right;
  }
}

enum MessageListViewMode {
  flat('Messages', 'Flat chronological list of individual emails'),
  threaded('Threads', 'Group replies into expandable conversation threads'),
  senderGrouped('By Sender', 'Latest email per sender on top with nested threads below');

  const MessageListViewMode(this.label, this.description);
  final String label;
  final String description;

  static MessageListViewMode fromName(String? raw) {
    for (final v in values) {
      if (v.name == raw) return v;
    }
    return MessageListViewMode.flat;
  }
}

/// User-controllable periodic mailbox refresh interval (seconds).
/// Works as a safety fallback alongside Live Push (IMAP IDLE) or as standalone polling.
enum SyncRefreshInterval {
  manual(0, 'Manual Only', 'Manual', 'Only refresh on demand (unless Live Push is enabled)'),
  every30s(30, 'Every 30 sec', '30s', 'High-frequency refresh for time-sensitive inboxes'),
  every1m(60, 'Every 1 min', '1m', 'Frequent periodic check'),
  every3m(180, 'Every 3 min', '3m', 'Responsive background check'),
  every5m(300, 'Every 5 min', '5m', 'Balanced default & Live Push fallback'),
  every10m(600, 'Every 10 min', '10m', 'Low-traffic periodic check'),
  every15m(900, 'Every 15 min', '15m', 'Battery-friendly interval'),
  every30m(1800, 'Every 30 min', '30m', 'Minimal background polling');

  const SyncRefreshInterval(
    this.seconds,
    this.label,
    this.shortLabel,
    this.description,
  );
  final int seconds;
  final String label;
  final String shortLabel;
  final String description;

  static SyncRefreshInterval fromName(String? raw) {
    for (final v in values) {
      if (v.name == raw) return v;
    }
    return SyncRefreshInterval.every5m;
  }

  static SyncRefreshInterval fromSeconds(int? secs) {
    if (secs == null) return SyncRefreshInterval.every5m;
    for (final v in values) {
      if (v.seconds == secs) return v;
    }
    return SyncRefreshInterval.every5m;
  }
}

/// Immutable thematic, typography, and layout preferences persisted in encrypted SQLCipher.
class UiPreferences {
  const UiPreferences({
    required this.themePreset,
    required this.accentPreset,
    required this.listSubjectSize,
    required this.readerSubjectSize,
    required this.bodyFontSize,
    required this.listSubjectMaxLines,
    required this.listSnippetLines,
    required this.density,
    required this.readingPanePosition,
    required this.viewMode,
    required this.sidebarWidth,
    required this.listPaneWidth,
    required this.showListBadges,
    required this.showHeaderSecurityBadge,
    required this.livePushEnabled,
    required this.refreshInterval,
  });

  final MailThemePreset themePreset;
  final MailAccentPreset accentPreset;
  final double listSubjectSize;
  final double readerSubjectSize;
  final double bodyFontSize;
  final int listSubjectMaxLines;
  final int listSnippetLines;
  final MessageListDensity density;
  final ReadingPanePosition readingPanePosition;
  final MessageListViewMode viewMode;
  final double sidebarWidth;
  final double listPaneWidth;
  final bool showListBadges;
  final bool showHeaderSecurityBadge;
  final bool livePushEnabled;
  final SyncRefreshInterval refreshInterval;

  static bool detectIsDesktop() {
    try {
      return Platform.isWindows || Platform.isLinux || Platform.isMacOS;
    } catch (_) {
      return true;
    }
  }

  /// Platform-calibrated defaults: crisp desktop typography (15.5px list subject, 20px reader
  /// subject) vs comfortable touch-friendly mobile typography (19px list, 24px reader).
  factory UiPreferences.defaults({bool? isDesktop}) {
    final desktop = isDesktop ?? detectIsDesktop();
    return UiPreferences(
      themePreset: MailThemePreset.midnight,
      accentPreset: MailAccentPreset.cyan,
      listSubjectSize: desktop ? 15.5 : 19.0,
      readerSubjectSize: desktop ? 20.0 : 24.0,
      bodyFontSize: 14.5,
      listSubjectMaxLines: 2,
      listSnippetLines: desktop ? 1 : 2,
      density: MessageListDensity.comfortable,
      readingPanePosition: ReadingPanePosition.right,
      viewMode: MessageListViewMode.flat,
      sidebarWidth: 240.0,
      listPaneWidth: 390.0,
      showListBadges: true,
      showHeaderSecurityBadge: true,
      livePushEnabled: true,
      refreshInterval: SyncRefreshInterval.every5m,
    );
  }

  factory UiPreferences.fromJsonMap(
    Map<String, dynamic> map, {
    bool? isDesktop,
  }) {
    final base = UiPreferences.defaults(isDesktop: isDesktop);
    double readDouble(String key, double fallback, double min, double max) {
      final v = map[key];
      if (v is num && v.isFinite) {
        return v.toDouble().clamp(min, max);
      }
      return fallback;
    }

    int readInt(String key, int fallback, int min, int max) {
      final v = map[key];
      if (v is num && v.isFinite) {
        return v.toInt().clamp(min, max);
      }
      return fallback;
    }

    bool readBool(String key, bool fallback) {
      final v = map[key];
      return v is bool ? v : fallback;
    }

    return UiPreferences(
      themePreset: MailThemePreset.fromName(map['themePreset'] as String?),
      accentPreset: MailAccentPreset.fromName(map['accentPreset'] as String?),
      listSubjectSize: readDouble('listSubjectSize', base.listSubjectSize, 12.0, 28.0),
      readerSubjectSize: readDouble('readerSubjectSize', base.readerSubjectSize, 15.0, 34.0),
      bodyFontSize: readDouble('bodyFontSize', base.bodyFontSize, 12.0, 22.0),
      listSubjectMaxLines: readInt('listSubjectMaxLines', base.listSubjectMaxLines, 1, 3),
      listSnippetLines: readInt('listSnippetLines', base.listSnippetLines, 0, 3),
      density: MessageListDensity.fromName(map['density'] as String?),
      readingPanePosition: ReadingPanePosition.fromName(map['readingPanePosition'] as String?),
      viewMode: MessageListViewMode.fromName(map['viewMode'] as String?),
      sidebarWidth: readDouble('sidebarWidth', base.sidebarWidth, 190.0, 320.0),
      listPaneWidth: readDouble('listPaneWidth', base.listPaneWidth, 300.0, 560.0),
      showListBadges: readBool('showListBadges', base.showListBadges),
      showHeaderSecurityBadge: readBool('showHeaderSecurityBadge', base.showHeaderSecurityBadge),
      livePushEnabled: readBool('livePushEnabled', base.livePushEnabled),
      refreshInterval: map['refreshIntervalSeconds'] is num
          ? SyncRefreshInterval.fromSeconds((map['refreshIntervalSeconds'] as num).toInt())
          : SyncRefreshInterval.fromName(map['refreshInterval'] as String?),
    );
  }

  factory UiPreferences.fromJsonString(String raw, {bool? isDesktop}) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        return UiPreferences.fromJsonMap(decoded, isDesktop: isDesktop);
      }
    } catch (_) {}
    return UiPreferences.defaults(isDesktop: isDesktop);
  }

  Map<String, dynamic> toJsonMap() => {
        'themePreset': themePreset.name,
        'accentPreset': accentPreset.name,
        'listSubjectSize': listSubjectSize,
        'readerSubjectSize': readerSubjectSize,
        'bodyFontSize': bodyFontSize,
        'listSubjectMaxLines': listSubjectMaxLines,
        'listSnippetLines': listSnippetLines,
        'density': density.name,
        'readingPanePosition': readingPanePosition.name,
        'viewMode': viewMode.name,
        'sidebarWidth': sidebarWidth,
        'listPaneWidth': listPaneWidth,
        'showListBadges': showListBadges,
        'showHeaderSecurityBadge': showHeaderSecurityBadge,
        'livePushEnabled': livePushEnabled,
        'refreshInterval': refreshInterval.name,
        'refreshIntervalSeconds': refreshInterval.seconds,
      };

  String toJsonString() => jsonEncode(toJsonMap());

  UiPreferences copyWith({
    MailThemePreset? themePreset,
    MailAccentPreset? accentPreset,
    double? listSubjectSize,
    double? readerSubjectSize,
    double? bodyFontSize,
    int? listSubjectMaxLines,
    int? listSnippetLines,
    MessageListDensity? density,
    ReadingPanePosition? readingPanePosition,
    MessageListViewMode? viewMode,
    double? sidebarWidth,
    double? listPaneWidth,
    bool? showListBadges,
    bool? showHeaderSecurityBadge,
    bool? livePushEnabled,
    SyncRefreshInterval? refreshInterval,
  }) {
    return UiPreferences(
      themePreset: themePreset ?? this.themePreset,
      accentPreset: accentPreset ?? this.accentPreset,
      listSubjectSize: (listSubjectSize ?? this.listSubjectSize).clamp(12.0, 28.0),
      readerSubjectSize: (readerSubjectSize ?? this.readerSubjectSize).clamp(15.0, 34.0),
      bodyFontSize: (bodyFontSize ?? this.bodyFontSize).clamp(12.0, 22.0),
      listSubjectMaxLines: (listSubjectMaxLines ?? this.listSubjectMaxLines).clamp(1, 3),
      listSnippetLines: (listSnippetLines ?? this.listSnippetLines).clamp(0, 3),
      density: density ?? this.density,
      readingPanePosition: readingPanePosition ?? this.readingPanePosition,
      viewMode: viewMode ?? this.viewMode,
      sidebarWidth: (sidebarWidth ?? this.sidebarWidth).clamp(190.0, 320.0),
      listPaneWidth: (listPaneWidth ?? this.listPaneWidth).clamp(300.0, 560.0),
      showListBadges: showListBadges ?? this.showListBadges,
      showHeaderSecurityBadge: showHeaderSecurityBadge ?? this.showHeaderSecurityBadge,
      livePushEnabled: livePushEnabled ?? this.livePushEnabled,
      refreshInterval: refreshInterval ?? this.refreshInterval,
    );
  }
}

/// Live ChangeNotifier coordinating UI preferences across MaterialApp, HomeShell, MessageViewer,
/// and SettingsView, with debounced persistence into Rust SQLCipher `app_settings`.
class UiPreferencesController extends ChangeNotifier {
  UiPreferencesController._();

  static final UiPreferencesController instance = UiPreferencesController._();

  UiPreferences _value = UiPreferences.defaults();
  Timer? _saveDebounce;

  UiPreferences get value => _value;

  Future<void> loadFromVault() async {
    try {
      final raw = await rust_api.getUiPreferencesJson();
      _value = UiPreferences.fromJsonString(raw);
      notifyListeners();
    } catch (_) {
      // Keep platform defaults if vault is not yet initialized.
    }
  }

  void update(UiPreferences next, {bool persist = true}) {
    _value = next;
    notifyListeners();
    if (!persist) return;
    _saveDebounce?.cancel();
    _saveDebounce = Timer(const Duration(milliseconds: 180), () {
      rust_api.setUiPreferencesJson(json: _value.toJsonString()).catchError((_) => '');
    });
  }

  Future<void> resetToDefaults({bool persist = true}) async {
    _value = UiPreferences.defaults();
    notifyListeners();
    if (!persist) return;
    _saveDebounce?.cancel();
    try {
      await rust_api.setUiPreferencesJson(json: _value.toJsonString());
    } catch (_) {}
  }
}
