import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/features/mail/compose_dialog.dart';
import 'package:mailmaster/features/mail/rich_html_editor.dart';
import 'package:mailmaster/src/rust/api.dart';
import 'package:material_ui/material_ui.dart';

AccountDto _account({
  required String id,
  required String displayName,
  required String email,
  String accountKind = 'standard_imap',
}) {
  return AccountDto(
    id: id,
    displayName: displayName,
    email: email,
    accountKind: accountKind,
    authMethod: 'oauth2',
    imapHost: 'imap.example.com',
    imapPort: 993,
    imapTlsMode: 'implicit_tls',
    smtpHost: 'smtp.example.com',
    smtpPort: 465,
    smtpTlsMode: 'implicit_tls',
    username: email,
    oauthProvider: null,
    mailcowBaseUrl: null,
    sieveHost: null,
    sievePort: null,
    caldavUrl: null,
    carddavUrl: null,
    pinnedSpkiSha256: null,
    trustedAuthservId: null,
    hasMailcowApiKey: false,
    hasOauthTokens: true,
  );
}

void main() {
  testWidgets('ComposeDialog shows read-only From display with clean email when only one account exists', (
    tester,
  ) async {
    final gmail = _account(
      id: 'acc-gmail',
      displayName: 'alice@gmail.com',
      email: 'alice@gmail.com',
      accountKind: 'oauth_google',
    );

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(account: gmail, accounts: [gmail]),
      ),
    );

    expect(find.byKey(const Key('compose_from_display')), findsOneWidget);
    expect(find.byKey(const Key('compose_from_selector')), findsNothing);
    // Avoids duplicating `alice@gmail.com <alice@gmail.com>` when displayName == email
    expect(find.text('alice@gmail.com'), findsOneWidget);
  });

  testWidgets('ComposeDialog shows interactive From dropdown when multiple accounts exist and switches active sender', (
    tester,
  ) async {
    final work = _account(
      id: 'acc-work',
      displayName: 'Justin Russell',
      email: 'justin@xtremission.com',
      accountKind: 'mailcow',
    );
    final gmail = _account(
      id: 'acc-gmail',
      displayName: 'justin.personal@gmail.com',
      email: 'justin.personal@gmail.com',
      accountKind: 'oauth_google',
    );

    await tester.binding.setSurfaceSize(const Size(1000, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(
          account: work,
          accounts: [work, gmail],
        ),
      ),
    );

    expect(find.byKey(const Key('compose_from_selector')), findsOneWidget);
    expect(find.text('Compose (justin@xtremission.com)'), findsOneWidget);

    await tester.tap(find.byKey(const Key('compose_from_selector')));
    await tester.pumpAndSettle();

    await tester.tap(find.text('justin.personal@gmail.com').last);
    await tester.pumpAndSettle();

    expect(find.text('Compose (justin.personal@gmail.com)'), findsOneWidget);
  });

  test('RichHtmlEditorController.hasRichFormatting detects plain vs formatted text accurately', () {
    final ctrl = RichHtmlEditorController(initialText: 'Plain follow-up message.');
    expect(ctrl.hasRichFormatting, isFalse);

    ctrl.selection = const TextSelection(baseOffset: 0, extentOffset: 5);
    ctrl.toggleBold();
    expect(ctrl.hasRichFormatting, isTrue);

    ctrl.dispose();
  });

  testWidgets('ComposeDialog prompts before sending an email with an empty subject', (tester) async {
    final acc = _account(
      id: 'acc-work',
      displayName: 'Justin Russell',
      email: 'justin@xtremission.com',
    );

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(
          account: acc,
          accounts: [acc],
          initialTo: 'client@example.org',
          initialBodyPlain: 'Quick check-in.',
        ),
      ),
    );

    await tester.tap(find.text('Send'));
    await tester.pumpAndSettle();

    expect(find.text('Send Without a Subject?'), findsOneWidget);
    await tester.tap(find.text('Add Subject'));
    await tester.pumpAndSettle();
    expect(find.text('Send Without a Subject?'), findsNothing);
  });

  testWidgets('ComposeDialog lists active burner & permanent aliases, filters expired/disallowed, and omits real name for burners', (
    tester,
  ) async {
    final work = _account(
      id: 'acc-work',
      displayName: 'Jason Russell',
      email: 'jrussell@xtremission.com',
      accountKind: 'mailcow',
    );
    final futureValidity = (DateTime.now().millisecondsSinceEpoch ~/ 1000) + 86400;
    final expiredValidity = (DateTime.now().millisecondsSinceEpoch ~/ 1000) - 3600;
    String? sentFromAddr;
    String? sentFromName;
    bool sentCalled = false;

    await tester.binding.setSurfaceSize(const Size(1000, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(
          account: work,
          accounts: [work],
          initialTo: 'vendor@example.org',
          initialSubject: 'Burner inquiry',
          initialBodyPlain: 'Testing burner outbound.',
          loadAliasesOverride: (_) async => [
            {
              'address': 'burner123@xtremission.com',
              'goto': 'jrussell@xtremission.com',
              'active': true,
              'is_temp': true,
              'permanent': false,
              'validity': futureValidity,
              'sender_allowed': true,
            },
            {
              'address': 'expired-burner@xtremission.com',
              'goto': 'jrussell@xtremission.com',
              'active': true,
              'is_temp': true,
              'permanent': false,
              'validity': expiredValidity,
              'sender_allowed': true,
            },
            {
              'address': 'team@xtremission.com',
              'goto': 'jrussell@xtremission.com',
              'active': true,
              'is_temp': false,
              'permanent': true,
              'sender_allowed': true,
            },
            {
              'address': 'receive-only@xtremission.com',
              'goto': 'jrussell@xtremission.com',
              'active': true,
              'is_temp': false,
              'permanent': true,
              'sender_allowed': false,
            },
          ],
          sendEmailOverride: ({
            required accountId,
            required toAddresses,
            required ccAddresses,
            required bccAddresses,
            required subject,
            required bodyPlain,
            bodyHtml,
            replyToMessageId,
            fromAddressOverride,
            fromNameOverride,
            attachments,
            draftId,
          }) async {
            sentCalled = true;
            sentFromAddr = fromAddressOverride;
            sentFromName = fromNameOverride;
            return '250 OK';
          },
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('compose_from_selector')), findsOneWidget);
    expect(find.byKey(const Key('compose_burner_privacy_note')), findsNothing);

    await tester.tap(find.byKey(const Key('compose_from_selector')));
    await tester.pumpAndSettle();

    expect(find.text('burner123@xtremission.com'), findsWidgets);
    expect(find.text('team@xtremission.com'), findsWidgets);
    expect(find.text('expired-burner@xtremission.com'), findsNothing);
    expect(find.text('receive-only@xtremission.com'), findsNothing);

    await tester.tap(find.text('burner123@xtremission.com').last);
    await tester.pumpAndSettle();

    expect(find.text('Compose (burner123@xtremission.com)'), findsOneWidget);
    expect(find.byKey(const Key('compose_burner_privacy_note')), findsOneWidget);

    await tester.tap(find.text('Send'));
    await tester.pumpAndSettle();

    expect(sentCalled, isTrue);
    expect(sentFromAddr, 'burner123@xtremission.com');
    expect(sentFromName, '');
  });

  testWidgets('ComposeDialog pre-selects initialFromAddress when opened from Burner Send-As or Reply', (
    tester,
  ) async {
    final work = _account(
      id: 'acc-work',
      displayName: 'Jason Russell',
      email: 'jrussell@xtremission.com',
      accountKind: 'mailcow',
    );
    final aliases = [
      {
        'address': 'shop-burner@xtremission.com',
        'goto': 'jrussell@xtremission.com',
        'active': true,
        'is_temp': true,
        'permanent': true,
        'sender_allowed': true,
      },
    ];

    await tester.binding.setSurfaceSize(const Size(1000, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(
          account: work,
          accounts: [work],
          initialFromAddress: 'shop-burner@xtremission.com',
          initialAliases: aliases,
          loadAliasesOverride: (_) async => aliases,
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Compose (shop-burner@xtremission.com)'), findsOneWidget);
    expect(find.byKey(const Key('compose_burner_privacy_note')), findsOneWidget);
  });
}
