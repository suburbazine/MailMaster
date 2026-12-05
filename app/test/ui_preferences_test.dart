import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/core/theme.dart';
import 'package:mailmaster/core/ui_preferences.dart';
import 'package:mailmaster/features/settings/settings_view.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  test('UiPreferences uses balanced desktop defaults and clamps JSON values', () {
    final desktop = UiPreferences.defaults(isDesktop: true);
    expect(desktop.listSubjectSize, 15.5);
    expect(desktop.readerSubjectSize, 20.0);
    expect(desktop.bodyFontSize, 14.5);
    expect(desktop.listSnippetLines, 1);
    expect(desktop.livePushEnabled, isTrue);
    expect(desktop.refreshInterval, SyncRefreshInterval.every5m);

    final mobile = UiPreferences.defaults(isDesktop: false);
    expect(mobile.listSubjectSize, 19.0);
    expect(mobile.readerSubjectSize, 24.0);
    expect(mobile.listSnippetLines, 2);

    final customized = desktop.copyWith(
      themePreset: MailThemePreset.daylight,
      accentPreset: MailAccentPreset.emerald,
      listSubjectSize: 14.0,
      readerSubjectSize: 18.5,
      bodyFontSize: 13.5,
      density: MessageListDensity.compact,
      readingPanePosition: ReadingPanePosition.bottom,
      viewMode: MessageListViewMode.senderGrouped,
      sidebarWidth: 215.0,
      listPaneWidth: 350.0,
      showListBadges: false,
      showHeaderSecurityBadge: false,
      livePushEnabled: false,
      refreshInterval: SyncRefreshInterval.every1m,
    );
    final restored = UiPreferences.fromJsonString(customized.toJsonString(), isDesktop: true);
    expect(restored.themePreset, MailThemePreset.daylight);
    expect(restored.accentPreset, MailAccentPreset.emerald);
    expect(restored.listSubjectSize, 14.0);
    expect(restored.readerSubjectSize, 18.5);
    expect(restored.bodyFontSize, 13.5);
    expect(restored.density, MessageListDensity.compact);
    expect(restored.readingPanePosition, ReadingPanePosition.bottom);
    expect(restored.viewMode, MessageListViewMode.senderGrouped);
    expect(restored.sidebarWidth, 215.0);
    expect(restored.listPaneWidth, 350.0);
    expect(restored.showListBadges, isFalse);
    expect(restored.showHeaderSecurityBadge, isFalse);
    expect(restored.livePushEnabled, isFalse);
    expect(restored.refreshInterval, SyncRefreshInterval.every1m);

    // Extreme or malformed values clamp safely into valid ranges.
    final clamped = UiPreferences.fromJsonMap(
      {
        'themePreset': 'unknown',
        'listSubjectSize': 999,
        'readerSubjectSize': 2,
        'sidebarWidth': 50,
        'refreshIntervalSeconds': 12345,
      },
      isDesktop: true,
    );
    expect(clamped.themePreset, MailThemePreset.midnight);
    expect(clamped.listSubjectSize, 28.0);
    expect(clamped.readerSubjectSize, 15.0);
    expect(clamped.sidebarWidth, 190.0);
    expect(clamped.refreshInterval, SyncRefreshInterval.every5m);
  });

  test('MailMasterTheme builds distinct dark and light palettes', () {
    final lightTheme = MailMasterTheme.buildTheme(
      UiPreferences.defaults(isDesktop: true).copyWith(
        themePreset: MailThemePreset.daylight,
        accentPreset: MailAccentPreset.indigo,
      ),
    );
    expect(lightTheme.brightness, Brightness.light);
    final lightPal = lightTheme.extension<MailMasterPalette>()!;
    expect(lightPal.accent, MailAccentPreset.indigo.lightColor);

    final oledTheme = MailMasterTheme.buildTheme(
      UiPreferences.defaults(isDesktop: true).copyWith(
        themePreset: MailThemePreset.oled,
        accentPreset: MailAccentPreset.rose,
      ),
    );
    expect(oledTheme.brightness, Brightness.dark);
    final oledPal = oledTheme.extension<MailMasterPalette>()!;
    expect(oledPal.bg, const Color(0xFF000000));
    expect(oledPal.accent, MailAccentPreset.rose.darkColor);
  });

  testWidgets('SettingsView renders controls and updates live preferences', (tester) async {
    UiPreferencesController.instance.update(
      UiPreferences.defaults(isDesktop: true),
      persist: false,
    );

    await tester.pumpWidget(
      ListenableBuilder(
        listenable: UiPreferencesController.instance,
        builder: (context, _) => MaterialApp(
          theme: MailMasterTheme.buildTheme(UiPreferencesController.instance.value),
          home: const Scaffold(
            body: SettingsView(persistChanges: false),
          ),
        ),
      ),
    );

    expect(find.text('Appearance & Layout Settings'), findsOneWidget);
    expect(find.text('LIVE PREVIEW'), findsOneWidget);

    await tester.scrollUntilVisible(find.text('Daylight Clean'), 200);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Daylight Clean'));
    await tester.pumpAndSettle();
    expect(UiPreferencesController.instance.value.themePreset, MailThemePreset.daylight);

    await tester.scrollUntilVisible(find.text('Compact Desktop (14 / 18 / 13.5)'), 200);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Compact Desktop (14 / 18 / 13.5)'));
    await tester.pumpAndSettle();
    expect(UiPreferencesController.instance.value.listSubjectSize, 14.0);
    expect(UiPreferencesController.instance.value.density, MessageListDensity.compact);

    await tester.scrollUntilVisible(find.text('By Sender'), 200);
    await tester.pumpAndSettle();
    await tester.tap(find.text('By Sender'));
    await tester.pumpAndSettle();
    expect(UiPreferencesController.instance.value.viewMode, MessageListViewMode.senderGrouped);

    await tester.scrollUntilVisible(find.text('Live Push Updates (IMAP IDLE)'), 250);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Live Push Updates (IMAP IDLE)'));
    await tester.pumpAndSettle();
    expect(UiPreferencesController.instance.value.livePushEnabled, isFalse);

    await tester.scrollUntilVisible(find.text('Every 1 min'), 200);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Every 1 min'));
    await tester.pumpAndSettle();
    expect(UiPreferencesController.instance.value.refreshInterval, SyncRefreshInterval.every1m);
  });
}
