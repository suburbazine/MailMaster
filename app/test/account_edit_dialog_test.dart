import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/features/accounts/account_setup_dialog.dart';
import 'package:mailmaster/src/rust/api.dart';
import 'package:material_ui/material_ui.dart';

AccountDto _gmailImapAccount() {
  return const AccountDto(
    id: 'acc-gmail-imap',
    displayName: 'alice@gmail.com',
    email: 'alice@gmail.com',
    accountKind: 'standard_imap',
    authMethod: 'password',
    imapHost: 'imap.gmail.com',
    imapPort: 993,
    imapTlsMode: 'implicit_tls',
    smtpHost: 'smtp.gmail.com',
    smtpPort: 465,
    smtpTlsMode: 'implicit_tls',
    username: 'alice@gmail.com',
    oauthProvider: null,
    mailcowBaseUrl: null,
    sieveHost: null,
    sievePort: null,
    caldavUrl: null,
    carddavUrl: null,
    pinnedSpkiSha256: null,
    trustedAuthservId: 'imap.gmail.com',
    hasMailcowApiKey: false,
    hasOauthTokens: false,
  );
}

void main() {
  testWidgets('AccountSetupDialog Edit mode loads non-secret account fields and triggers Remove Account', (
    tester,
  ) async {
    String? deletedAccountId;
    final acc = _gmailImapAccount();

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: Scaffold(
          body: Builder(
            builder: (ctx) => ElevatedButton(
              onPressed: () {
                showDialog<void>(
                  context: ctx,
                  builder: (_) => AccountSetupDialog(
                    existingAccount: acc,
                    onDeleteAccount: (target) async {
                      deletedAccountId = target.id;
                      return true;
                    },
                  ),
                );
              },
              child: const Text('Open Edit'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Open Edit'));
    await tester.pumpAndSettle();

    expect(find.text('Edit Account'), findsOneWidget);
    expect(find.text('Save Changes'), findsOneWidget);
    expect(find.text('imap.gmail.com'), findsOneWidget);
    expect(find.text('smtp.gmail.com'), findsOneWidget);
    // Password field starts empty with clear keep-existing hint
    expect(find.text('Leave blank to keep existing sealed password'), findsOneWidget);
    // Display Name field is cleared to empty when stored displayName matched email
    final dispField = tester.widget<TextField>(find.byKey(const Key('account_display_name_field')));
    expect(dispField.controller?.text, isEmpty);

    await tester.tap(find.byKey(const Key('edit_account_delete_button')));
    await tester.pumpAndSettle();

    expect(deletedAccountId, 'acc-gmail-imap');
    expect(find.text('Edit Account'), findsNothing);
  });
}
