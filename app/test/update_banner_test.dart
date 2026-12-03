import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/core/theme.dart';
import 'package:mailmaster/core/ui_preferences.dart';
import 'package:mailmaster/features/updates/update_banner.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('UpdateAvailableBanner opens release notes, launches download URL, and dismisses', (tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    String? launchedUrl;
    var dismissed = false;

    await tester.pumpWidget(
      MaterialApp(
        theme: MailMasterTheme.buildTheme(UiPreferences.defaults(isDesktop: true)),
        home: Scaffold(
          body: UpdateAvailableBanner(
            currentVersion: '0.2.4',
            latestTag: 'v0.2.5',
            releaseName: 'MailMaster v0.2.5',
            releaseUrl: 'https://github.com/suburbazine/MailMaster/releases/tag/v0.2.5',
            downloadUrl: 'https://github.com/suburbazine/MailMaster/releases/download/v0.2.5/MailMaster-v0.2.5-windows-x64-Setup.exe',
            downloadFilename: 'MailMaster-v0.2.5-windows-x64-Setup.exe',
            summaryMarkdown: '- Pure-Rust TNEF inspection\n- GitHub update notifier',
            onLaunchUrl: (url) async => launchedUrl = url,
            onDismiss: () => dismissed = true,
          ),
        ),
      ),
    );

    expect(find.textContaining('MailMaster v0.2.5'), findsOneWidget);
    expect(find.textContaining('installed v0.2.4'), findsOneWidget);

    // Open "What's New" dialog and verify summary renders
    await tester.tap(find.byKey(const Key('app_update_notes_btn')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Pure-Rust TNEF inspection'), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();

    // Tap Download button
    await tester.tap(find.byKey(const Key('app_update_download_btn')));
    await tester.pumpAndSettle();
    expect(
      launchedUrl,
      'https://github.com/suburbazine/MailMaster/releases/download/v0.2.5/MailMaster-v0.2.5-windows-x64-Setup.exe',
    );

    // Dismiss banner
    await tester.tap(find.byKey(const Key('app_update_dismiss_btn')));
    await tester.pumpAndSettle();
    expect(dismissed, isTrue);
  });
}
