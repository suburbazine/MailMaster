import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/core/theme.dart';
import 'package:mailmaster/core/ui_preferences.dart';
import 'package:mailmaster/features/mailcow_tools/rspamd_profile_card.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('RspamdProfileCard presets, quarantine settings, and allow/block policies work', (tester) async {
    tester.view.physicalSize = const Size(1280, 1200);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    bool? savedUseDefault;
    double? savedLow;
    double? savedHigh;
    String? savedCat;
    String? savedNotif;
    bool? addedIsBlacklist;
    String? addedPattern;
    int? deletedPrefid;

    await tester.pumpWidget(
      MaterialApp(
        theme: MailMasterTheme.buildTheme(UiPreferences.defaults(isDesktop: true)),
        home: Scaffold(
          body: SingleChildScrollView(
            child: RspamdProfileCard(
              accountEmail: 'alice@example.com',
              profile: const {
                'low_score': 8.0,
                'high_score': 15.0,
                'greylist_score': 7.0,
                'default_low_score': 8.0,
                'default_high_score': 15.0,
                'default_greylist_score': 7.0,
                'is_custom': false,
                'quarantine_category': 'reject',
                'quarantine_notification': 'hourly',
                'can_edit_spam_score': true,
                'can_edit_policy': true,
                'can_edit_quarantine_category': true,
                'can_edit_quarantine_notification': true,
              },
              policies: const [
                {
                  'prefid': 42,
                  'object': 'alice@example.com',
                  'value': 'trusted@partner.example',
                  'is_blacklist': false,
                  'is_domain_inherited': false,
                },
                {
                  'prefid': 77,
                  'object': 'example.com',
                  'value': '*@bad-domain.example',
                  'is_blacklist': true,
                  'is_domain_inherited': true,
                },
              ],
              saving: false,
              onSaveScore: ({required useDefault, required lowScore, required highScore}) async {
                savedUseDefault = useDefault;
                savedLow = lowScore;
                savedHigh = highScore;
              },
              onSaveQuarantine: ({category, notification}) async {
                if (category != null) savedCat = category;
                if (notification != null) savedNotif = notification;
              },
              onAddPolicy: ({required isBlacklist, required pattern}) async {
                addedIsBlacklist = isBlacklist;
                addedPattern = pattern;
              },
              onDeletePolicy: (prefid) async {
                deletedPrefid = prefid;
              },
            ),
          ),
        ),
      ),
    );

    expect(find.text('alice@example.com'), findsOneWidget);
    expect(find.text('Server Default'), findsWidgets);
    expect(find.text('trusted@partner.example'), findsOneWidget);
    expect(find.text('*@bad-domain.example (domain)'), findsOneWidget);

    // Select Strict preset (5.0 / 11.0) and save
    await tester.tap(find.byKey(const Key('rspamd_preset_strict')));
    await tester.pumpAndSettle();
    expect(find.text('Custom Thresholds'), findsOneWidget);

    await tester.tap(find.byKey(const Key('rspamd_save_profile_btn')));
    await tester.pumpAndSettle();
    expect(savedUseDefault, isFalse);
    expect(savedLow, closeTo(5.0, 0.01));
    expect(savedHigh, closeTo(11.0, 0.01));

    // Reset back to server default
    await tester.tap(find.byKey(const Key('rspamd_reset_default_btn')));
    await tester.pumpAndSettle();
    expect(savedUseDefault, isTrue);

    // Quarantine capture + digest callbacks
    await tester.tap(find.byKey(const Key('quarantine_cat_all')));
    await tester.pumpAndSettle();
    expect(savedCat, 'all');

    await tester.tap(find.byKey(const Key('quarantine_notif_daily')));
    await tester.pumpAndSettle();
    expect(savedNotif, 'daily');

    // Add a blacklist pattern
    await tester.enterText(find.byKey(const Key('rspamd_policy_input')), '*@Promo.Example');
    await tester.tap(find.byKey(const Key('rspamd_policy_block_btn')));
    await tester.pumpAndSettle();
    expect(addedIsBlacklist, isTrue);
    expect(addedPattern, '*@promo.example');

    // Delete user-owned allowlist rule (prefid 42); domain-inherited rule has no delete button
    final deleteButtons = find.byTooltip('Remove rule');
    expect(deleteButtons, findsOneWidget);
    await tester.tap(deleteButtons);
    await tester.pumpAndSettle();
    expect(deletedPrefid, 42);
  });
}
