import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/features/mail/compose_dialog.dart';
import 'package:mailmaster/src/rust/api.dart';
import 'package:material_ui/material_ui.dart';

AccountDto _testAccount({
  String id = 'acc-primary',
  String displayName = 'Alex Rivera',
  String email = 'alex@example.org',
}) {
  return AccountDto(
    id: id,
    displayName: displayName,
    email: email,
    accountKind: 'mailcow',
    authMethod: 'oauth2',
    imapHost: 'mail.example.org',
    imapPort: 993,
    imapTlsMode: 'implicit_tls',
    smtpHost: 'mail.example.org',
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

// Valid 1x1 transparent PNG bytes so Image.memory decodes cleanly in widget tests.
final Uint8List _tinyPngBytes = Uint8List.fromList(<int>[
  0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
  0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
  0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
  0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
  0x42, 0x60, 0x82,
]);

void main() {
  testWidgets(
    'ComposeDialog attaches files and inline photos, toggles inline mode, removes items, and sends attachment DTOs',
    (tester) async {
      final acc = _testAccount();
      List<OutgoingAttachmentInputDto>? sentAttachments;
      String? sentDraftId;

      await tester.binding.setSurfaceSize(const Size(1000, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: ComposeDialog(
            account: acc,
            accounts: [acc],
            initialTo: 'recipient@example.net',
            initialSubject: 'Quarterly packet',
            initialBodyPlain: 'See attached report and chart.',
            imapDraftSyncInterval: Duration.zero,
            autoSaveDebounce: const Duration(seconds: 60),
            pickAttachmentsOverride: (mode) async {
              if (mode == 'files') {
                return [
                  OutgoingAttachmentInputDto(
                    filename: 'report.pdf',
                    bytes: Uint8List.fromList([0x25, 0x50, 0x44, 0x46, 0x2D, 0x31, 0x2E, 0x37]),
                    contentType: 'application/pdf',
                    inline: false,
                  ),
                  OutgoingAttachmentInputDto(
                    filename: 'temp.txt',
                    bytes: Uint8List.fromList([65, 66, 67]),
                    contentType: 'text/plain',
                    inline: false,
                  ),
                ];
              }
              if (mode == 'inline_image') {
                return [
                  OutgoingAttachmentInputDto(
                    filename: 'chart.png',
                    bytes: _tinyPngBytes,
                    contentType: 'image/png',
                    inline: true,
                  ),
                ];
              }
              return const [];
            },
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
              sentAttachments = attachments;
              sentDraftId = draftId;
              return '250 OK';
            },
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Open Attach menu -> Attach Files…
      await tester.tap(find.byKey(const Key('compose_attach_button')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Attach Files…'));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('compose_attachments_bar')), findsOneWidget);
      expect(find.byKey(const Key('compose_attachment_report.pdf')), findsOneWidget);
      expect(find.byKey(const Key('compose_attachment_temp.txt')), findsOneWidget);

      // Attach inline photo via Attach menu -> Insert Inline Photo…
      await tester.tap(find.byKey(const Key('compose_attach_button')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Insert Inline Photo…'));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('compose_attachment_chart.png')), findsOneWidget);
      expect(find.text('Inline'), findsOneWidget);

      // Toggle chart.png from Inline -> File -> Inline
      await tester.tap(find.byKey(const Key('compose_attachment_inline_toggle_chart.png')));
      await tester.pumpAndSettle();
      expect(find.text('File'), findsOneWidget);

      await tester.tap(find.byKey(const Key('compose_attachment_inline_toggle_chart.png')));
      await tester.pumpAndSettle();
      expect(find.text('Inline'), findsOneWidget);

      // Remove temp.txt
      await tester.tap(find.byKey(const Key('compose_attachment_remove_temp.txt')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('compose_attachment_temp.txt')), findsNothing);

      // Send email and verify exact DTO payload
      await tester.tap(find.text('Send'));
      await tester.pumpAndSettle();

      expect(sentDraftId, isNull);
      expect(sentAttachments, isNotNull);
      expect(sentAttachments!.length, 2);
      expect(sentAttachments![0].filename, 'report.pdf');
      expect(sentAttachments![0].inline, isFalse);
      expect(sentAttachments![1].filename, 'chart.png');
      expect(sentAttachments![1].inline, isTrue);
    },
  );

  testWidgets('ComposeDialog enforces 25 MB attachment size cap cleanly', (tester) async {
    final acc = _testAccount();
    final oversized = Uint8List(26 * 1024 * 1024);

    await tester.binding.setSurfaceSize(const Size(1000, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(
          account: acc,
          accounts: [acc],
          imapDraftSyncInterval: Duration.zero,
          pickAttachmentsOverride: (_) async => [
            OutgoingAttachmentInputDto(
              filename: 'huge.bin',
              bytes: oversized,
              contentType: 'application/octet-stream',
              inline: false,
            ),
          ],
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('compose_attach_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Attach Files…'));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('compose_attachments_bar')), findsNothing);
    expect(find.textContaining('exceeds 25 MB limit'), findsOneWidget);
  });

  testWidgets(
    'ComposeDialog automatically saves drafts while typing, passes draftId on send, and discards cleanly',
    (tester) async {
      final acc = _testAccount();
      var saveCount = 0;
      String? lastSavedSubject;
      String? sentDraftId;
      String? deletedDraftId;

      await tester.binding.setSurfaceSize(const Size(1000, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.dark(useMaterial3: true),
          home: ComposeDialog(
            account: acc,
            accounts: [acc],
            autoSaveDebounce: const Duration(milliseconds: 60),
            imapDraftSyncInterval: Duration.zero,
            saveDraftOverride: ({
              draftId,
              required accountId,
              fromAddress,
              fromName,
              required toAddresses,
              required ccAddresses,
              required bccAddresses,
              required subject,
              required bodyPlain,
              bodyHtml,
              replyToMessageId,
              attachments,
              required syncToImap,
            }) async {
              saveCount++;
              lastSavedSubject = subject;
              return ComposeDraftDto(
                id: draftId ?? 'draft-auto-1',
                accountId: accountId,
                fromAddress: fromAddress,
                fromName: fromName,
                toAddresses: toAddresses,
                ccAddresses: ccAddresses,
                bccAddresses: bccAddresses,
                subject: subject,
                bodyPlain: bodyPlain,
                bodyHtml: bodyHtml,
                replyToMessageId: replyToMessageId,
                attachments: const [],
                imapFolder: syncToImap ? 'Drafts' : null,
                imapUid: syncToImap ? 42 : null,
                imapMessageId: syncToImap ? '<draft-auto-1@mailmaster.local>' : null,
                updatedAt: DateTime.now().millisecondsSinceEpoch ~/ 1000,
              );
            },
            deleteDraftOverride: ({required draftId, required deleteFromImap}) async {
              deletedDraftId = draftId;
              return true;
            },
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
              sentDraftId = draftId;
              return '250 OK';
            },
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Type recipient & subject -> wait past 60ms debounce
      await tester.enterText(find.widgetWithText(TextField, 'To (comma-separated)'), 'team@example.net');
      await tester.enterText(find.widgetWithText(TextField, 'Subject'), 'Auto-draft milestone');
      await tester.pump(const Duration(milliseconds: 120));
      await tester.pumpAndSettle();

      expect(saveCount, greaterThanOrEqualTo(1));
      expect(lastSavedSubject, 'Auto-draft milestone');
      expect(find.byKey(const Key('compose_draft_status')), findsOneWidget);
      expect(find.textContaining('Draft saved'), findsOneWidget);

      // Test Discard Draft button flow
      await tester.tap(find.byKey(const Key('compose_discard_draft_button')));
      await tester.pumpAndSettle();
      expect(find.text('Discard Draft?'), findsOneWidget);
      await tester.tap(find.text('Keep Editing'));
      await tester.pumpAndSettle();
      expect(deletedDraftId, isNull);

      // Sending now passes the auto-saved draftId so Rust deletes the draft on send
      await tester.tap(find.text('Send'));
      await tester.pumpAndSettle();
      expect(sentDraftId, 'draft-auto-1');
    },
  );

  testWidgets('ComposeDialog Discard Draft button deletes local and IMAP draft on confirmation', (tester) async {
    final acc = _testAccount();
    String? deletedDraftId;
    bool? deletedFromImap;

    await tester.binding.setSurfaceSize(const Size(1000, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(
          account: acc,
          accounts: [acc],
          autoSaveDebounce: const Duration(milliseconds: 60),
          imapDraftSyncInterval: Duration.zero,
          initialDraft: ComposeDraftDto(
            id: 'draft-to-discard',
            accountId: acc.id,
            toAddresses: const ['drop@example.net'],
            ccAddresses: const [],
            bccAddresses: const [],
            subject: 'Throwaway',
            bodyPlain: 'Discard me',
            attachments: const [],
            updatedAt: DateTime.now().millisecondsSinceEpoch ~/ 1000,
          ),
          deleteDraftOverride: ({required draftId, required deleteFromImap}) async {
            deletedDraftId = draftId;
            deletedFromImap = deleteFromImap;
            return true;
          },
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('compose_discard_draft_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Discard Draft'));
    await tester.pumpAndSettle();

    expect(deletedDraftId, 'draft-to-discard');
    expect(deletedFromImap, isTrue);
  });

  testWidgets('ComposeDialog prompts to Save Draft & Close when closing with unsent content', (tester) async {
    final acc = _testAccount();
    bool? syncedOnClose;
    String? savedBody;

    await tester.binding.setSurfaceSize(const Size(1000, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(
          account: acc,
          accounts: [acc],
          autoSaveDebounce: const Duration(seconds: 60),
          imapDraftSyncInterval: Duration.zero,
          saveDraftOverride: ({
            draftId,
            required accountId,
            fromAddress,
            fromName,
            required toAddresses,
            required ccAddresses,
            required bccAddresses,
            required subject,
            required bodyPlain,
            bodyHtml,
            replyToMessageId,
            attachments,
            required syncToImap,
          }) async {
            syncedOnClose = syncToImap;
            savedBody = bodyPlain;
            return ComposeDraftDto(
              id: draftId ?? 'draft-close-1',
              accountId: accountId,
              toAddresses: toAddresses,
              ccAddresses: ccAddresses,
              bccAddresses: bccAddresses,
              subject: subject,
              bodyPlain: bodyPlain,
              bodyHtml: bodyHtml,
              attachments: const [],
              imapFolder: syncToImap ? 'Drafts' : null,
              imapUid: syncToImap ? 101 : null,
              updatedAt: DateTime.now().millisecondsSinceEpoch ~/ 1000,
            );
          },
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.enterText(find.widgetWithText(TextField, 'Subject'), 'Work in progress');
    await tester.enterText(
      find.byWidgetPredicate(
        (w) => w is TextField && (w.decoration?.hintText?.contains('Write your rich HTML email') ?? false),
      ),
      'Finish this tomorrow.',
    );
    await tester.pump();

    await tester.tap(find.byKey(const Key('compose_close_button')));
    await tester.pumpAndSettle();

    expect(find.text('Save Draft Before Closing?'), findsOneWidget);
    await tester.tap(find.text('Save Draft & Close'));
    await tester.pumpAndSettle();

    expect(syncedOnClose, isTrue);
    expect(savedBody, 'Finish this tomorrow.');
  });

  testWidgets('ComposeDialog resumes a saved ComposeDraftDto including Cc/Bcc, body, and sealed blob attachments', (
    tester,
  ) async {
    final acc = _testAccount();
    List<OutgoingAttachmentInputDto>? sentAttachments;
    List<String>? sentCc;
    List<String>? sentBcc;
    String? sentDraftId;

    await tester.binding.setSurfaceSize(const Size(1000, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    final resumedDraft = ComposeDraftDto(
      id: 'draft-resume-99',
      accountId: acc.id,
      toAddresses: const ['alice@example.org'],
      ccAddresses: const ['bob@example.org'],
      bccAddresses: const ['audit@example.org'],
      subject: 'Resumed Proposal',
      bodyPlain: 'Draft paragraph already written.',
      attachments: [
        ComposeDraftAttachmentDto(
          filename: 'proposal.pdf',
          contentType: 'application/pdf',
          sizeBytes: BigInt.from(4096),
          blobId: 'blob-sealed-xyz',
          inline: false,
        ),
      ],
      imapFolder: 'Drafts',
      imapUid: 77,
      imapMessageId: '<resume-99@mailmaster.local>',
      updatedAt: DateTime.now().millisecondsSinceEpoch ~/ 1000,
    );

    await tester.pumpWidget(
      MaterialApp(
        theme: ThemeData.dark(useMaterial3: true),
        home: ComposeDialog(
          account: acc,
          accounts: [acc],
          initialDraft: resumedDraft,
          imapDraftSyncInterval: Duration.zero,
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
            sentCc = ccAddresses;
            sentBcc = bccAddresses;
            sentAttachments = attachments;
            sentDraftId = draftId;
            return '250 OK';
          },
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Resumed Proposal'), findsOneWidget);
    expect(find.text('alice@example.org'), findsOneWidget);
    expect(find.text('bob@example.org'), findsOneWidget);
    expect(find.text('audit@example.org'), findsOneWidget);
    expect(find.byKey(const Key('compose_attachment_proposal.pdf')), findsOneWidget);
    expect(find.textContaining('Draft synced'), findsOneWidget);

    await tester.tap(find.text('Send'));
    await tester.pumpAndSettle();

    expect(sentDraftId, 'draft-resume-99');
    expect(sentCc, ['bob@example.org']);
    expect(sentBcc, ['audit@example.org']);
    expect(sentAttachments, isNotNull);
    expect(sentAttachments!.single.blobId, 'blob-sealed-xyz');
    expect(sentAttachments!.single.filename, 'proposal.pdf');
  });
}
