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
}
