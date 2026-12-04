import 'package:flutter/gestures.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/core/theme.dart';
import 'package:mailmaster/features/mail/mail_context_menu.dart';
import 'package:mailmaster/src/rust/api.dart';
import 'package:material_ui/material_ui.dart';

const _palette = MailMasterPalette(
  bg: Color(0xFF0D1117),
  surface: Color(0xFF161B22),
  surfaceElevated: Color(0xFF1F2630),
  border: Color(0xFF2D3542),
  accent: Color(0xFF38BDF8),
  textPrimary: Color(0xFFF1F5F9),
  textSecondary: Color(0xFF94A3B8),
  textMuted: Color(0xFF64748B),
);

Widget _wrap(Widget child) {
  return MaterialApp(
    theme: ThemeData.dark(useMaterial3: true),
    home: Scaffold(body: child),
  );
}

void main() {
  testWidgets('HoverSelectableSurface tracks mouse hover and fires right-click callback', (tester) async {
    Offset? secondaryTapPos;
    var lastHovered = false;

    await tester.pumpWidget(
      _wrap(
        Center(
          child: HoverSelectableSurface(
            onSecondaryTap: (pos) => secondaryTapPos = pos,
            builder: (_, hovered) {
              lastHovered = hovered;
              return Container(
                key: const Key('surface_box'),
                width: 240,
                height: 60,
                alignment: Alignment.center,
                child: Text(hovered ? 'HOVERED' : 'IDLE'),
              );
            },
          ),
        ),
      ),
    );

    expect(find.text('IDLE'), findsOneWidget);
    expect(lastHovered, isFalse);

    final gesture = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await gesture.addPointer(location: Offset.zero);
    addTearDown(gesture.removePointer);

    final center = tester.getCenter(find.byKey(const Key('surface_box')));
    await gesture.moveTo(center);
    await tester.pump();
    expect(find.text('HOVERED'), findsOneWidget);
    expect(lastHovered, isTrue);

    await tester.tapAt(center, buttons: kSecondaryMouseButton);
    await tester.pump();
    expect(secondaryTapPos, isNotNull);
    expect((secondaryTapPos! - center).distance, lessThan(1.0));

    await gesture.moveTo(const Offset(5, 5));
    await tester.pump();
    expect(find.text('IDLE'), findsOneWidget);
  });

  testWidgets('showMailContextMenu exposes Delete all N from sender on single message from multi-mail sender', (
    tester,
  ) async {
    MailContextAction? picked;

    await tester.pumpWidget(
      _wrap(
        Builder(
          builder: (ctx) => Center(
            child: ElevatedButton(
              onPressed: () async {
                picked = await showMailContextMenu(
                  context: ctx,
                  globalPosition: const Offset(120, 120),
                  palette: _palette,
                  headerTitle: 'Message from PromoBot',
                  targetNoun: 'message',
                  targetCount: 1,
                  allTargetSelected: false,
                  hasUnread: true,
                  hasRead: false,
                  allStarred: false,
                  isInSpamFolder: false,
                  hasFolders: true,
                  senderDisplay: 'PromoBot',
                  senderAddress: 'news@promo.example',
                  sameSenderCount: 14,
                );
              },
              child: const Text('Open Menu'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Open Menu'));
    await tester.pumpAndSettle();

    expect(find.text('Message from PromoBot'), findsOneWidget);
    expect(find.text('Select message'), findsOneWidget);
    expect(find.text('Select all 14 from PromoBot'), findsOneWidget);
    expect(find.text('Mark Read'), findsOneWidget);
    expect(find.text('Mark Unread'), findsNothing);
    expect(find.text('Star'), findsOneWidget);
    expect(find.text('Move message to Folder…'), findsOneWidget);
    expect(find.text('Create Rule for Sender…'), findsOneWidget);
    expect(find.text('Report Spam…'), findsOneWidget);
    expect(find.text('Delete'), findsOneWidget);
    expect(find.text('Delete all 14 from PromoBot'), findsOneWidget);

    await tester.tap(find.text('Delete all 14 from PromoBot'));
    await tester.pumpAndSettle();

    expect(picked, MailContextAction.deleteAllFromSender);
  });

  testWidgets('showMailContextMenu on whole sender group avoids duplicate sender-block rows and deletes block', (
    tester,
  ) async {
    MailContextAction? picked;

    await tester.pumpWidget(
      _wrap(
        Builder(
          builder: (ctx) => Center(
            child: ElevatedButton(
              onPressed: () async {
                picked = await showMailContextMenu(
                  context: ctx,
                  globalPosition: const Offset(100, 100),
                  palette: _palette,
                  headerTitle: 'All from Alerts (9)',
                  targetNoun: 'all from Alerts',
                  targetCount: 9,
                  allTargetSelected: true,
                  hasUnread: true,
                  hasRead: true,
                  allStarred: true,
                  isInSpamFolder: true,
                  hasFolders: true,
                  senderDisplay: 'Alerts',
                  senderAddress: 'alerts@service.example',
                  sameSenderCount: 9,
                );
              },
              child: const Text('Open Sender Menu'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Open Sender Menu'));
    await tester.pumpAndSettle();

    expect(find.text('Deselect all from Alerts (9)'), findsOneWidget);
    expect(find.text('Select all 9 from Alerts'), findsNothing);
    expect(find.text('Delete all 9 from Alerts'), findsNothing);
    expect(find.text('Not Spam — Move to Inbox (9)'), findsOneWidget);
    expect(find.text('Not Spam & Allowlist Sender'), findsOneWidget);
    expect(find.text('Report Spam (9)…'), findsNothing);
    expect(find.text('Unstar all 9'), findsOneWidget);
    expect(find.text('Delete all from Alerts (9)'), findsOneWidget);

    await tester.tap(find.text('Delete all from Alerts (9)'));
    await tester.pumpAndSettle();

    expect(picked, MailContextAction.deleteTarget);
  });

  testWidgets('confirmBulkDeleteDialog bypasses prompt for 1 message and confirms multi-message blocks', (
    tester,
  ) async {
    bool? singleResult;
    bool? cancelResult;
    bool? confirmResult;

    await tester.pumpWidget(
      _wrap(
        Builder(
          builder: (ctx) => Column(
            children: [
              ElevatedButton(
                onPressed: () async {
                  singleResult = await confirmBulkDeleteDialog(
                    ctx,
                    count: 1,
                    description: 'one message',
                  );
                },
                child: const Text('Single'),
              ),
              ElevatedButton(
                onPressed: () async {
                  cancelResult = await confirmBulkDeleteDialog(
                    ctx,
                    count: 8,
                    description: 'all messages from Alerts',
                  );
                },
                child: const Text('BulkCancel'),
              ),
              ElevatedButton(
                onPressed: () async {
                  confirmResult = await confirmBulkDeleteDialog(
                    ctx,
                    count: 8,
                    description: 'all messages from Alerts',
                  );
                },
                child: const Text('BulkConfirm'),
              ),
            ],
          ),
        ),
      ),
    );

    await tester.tap(find.text('Single'));
    await tester.pumpAndSettle();
    expect(singleResult, isTrue);
    expect(find.byType(AlertDialog), findsNothing);

    await tester.tap(find.text('BulkCancel'));
    await tester.pumpAndSettle();
    expect(find.text('Delete 8 Messages?'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(cancelResult, isFalse);

    await tester.tap(find.text('BulkConfirm'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Delete 8'));
    await tester.pumpAndSettle();
    expect(confirmResult, isTrue);
  });

  testWidgets('showMoveToFolderDialog excludes active folder and returns selected destination', (tester) async {
    String? chosen;
    final folders = [
      const FolderDto(
        id: 'acc:INBOX',
        accountId: 'acc',
        imapName: 'INBOX',
        displayName: 'Inbox',
        role: 'inbox',
        unreadCount: 2,
        totalCount: 10,
      ),
      const FolderDto(
        id: 'acc:Archive',
        accountId: 'acc',
        imapName: 'Archive',
        displayName: 'Archive',
        role: 'archive',
        unreadCount: 0,
        totalCount: 40,
      ),
      const FolderDto(
        id: 'acc:INBOX.Receipts',
        accountId: 'acc',
        imapName: 'INBOX.Receipts',
        displayName: 'Receipts',
        role: 'custom',
        unreadCount: 0,
        totalCount: 12,
      ),
    ];

    await tester.pumpWidget(
      _wrap(
        Builder(
          builder: (ctx) => Center(
            child: ElevatedButton(
              onPressed: () async {
                chosen = await showMoveToFolderDialog(
                  ctx,
                  folders: folders,
                  activeFolderImapName: 'INBOX',
                  messageCount: 5,
                  iconForRole: (_) => Icons.folder_outlined,
                );
              },
              child: const Text('Move'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Move'));
    await tester.pumpAndSettle();

    expect(find.text('Move 5 Messages to…'), findsOneWidget);
    expect(find.text('Inbox'), findsNothing);
    expect(find.text('Archive'), findsOneWidget);
    expect(find.text('Receipts'), findsOneWidget);

    await tester.tap(find.text('Receipts'));
    await tester.pumpAndSettle();
    expect(chosen, 'INBOX.Receipts');
  });

  testWidgets('showFolderContextMenu returns selected folder action', (tester) async {
    FolderContextAction? action;

    await tester.pumpWidget(
      _wrap(
        Builder(
          builder: (ctx) => Center(
            child: ElevatedButton(
              onPressed: () async {
                action = await showFolderContextMenu(
                  context: ctx,
                  globalPosition: const Offset(80, 80),
                  palette: _palette,
                  folderDisplayName: 'Inbox',
                );
              },
              child: const Text('Folder Menu'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Folder Menu'));
    await tester.pumpAndSettle();

    expect(find.text('Inbox'), findsOneWidget);
    expect(find.text('Sync Folder Now'), findsOneWidget);
    expect(find.text('Select All Messages'), findsOneWidget);
    expect(find.text('Mark All Read'), findsOneWidget);
    expect(find.text('Run Mail Rules'), findsOneWidget);

    await tester.tap(find.text('Select All Messages'));
    await tester.pumpAndSettle();
    expect(action, FolderContextAction.selectAllInFolder);
  });

  testWidgets('showAccountContextMenu exposes Sync, Edit, and Remove Account actions', (tester) async {
    AccountContextAction? action;

    await tester.pumpWidget(
      _wrap(
        Builder(
          builder: (ctx) => Center(
            child: ElevatedButton(
              onPressed: () async {
                action = await showAccountContextMenu(
                  context: ctx,
                  globalPosition: const Offset(90, 90),
                  palette: _palette,
                  accountLabel: 'alice@gmail.com',
                );
              },
              child: const Text('Account Menu'),
            ),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Account Menu'));
    await tester.pumpAndSettle();

    expect(find.text('alice@gmail.com'), findsOneWidget);
    expect(find.text('Sync Account Now'), findsOneWidget);
    expect(find.text('Edit Account Settings…'), findsOneWidget);
    expect(find.text('Remove Account…'), findsOneWidget);

    await tester.tap(find.text('Edit Account Settings…'));
    await tester.pumpAndSettle();
    expect(action, AccountContextAction.editAccount);
  });

  testWidgets('confirmDeleteAccountDialog clarifies server mail is untouched and handles Cancel/Confirm', (
    tester,
  ) async {
    bool? cancelRes;
    bool? confirmRes;

    await tester.pumpWidget(
      _wrap(
        Builder(
          builder: (ctx) => Column(
            children: [
              ElevatedButton(
                onPressed: () async {
                  cancelRes = await confirmDeleteAccountDialog(ctx, accountLabel: 'alice@gmail.com');
                },
                child: const Text('PromptCancel'),
              ),
              ElevatedButton(
                onPressed: () async {
                  confirmRes = await confirmDeleteAccountDialog(ctx, accountLabel: 'alice@gmail.com');
                },
                child: const Text('PromptConfirm'),
              ),
            ],
          ),
        ),
      ),
    );

    await tester.tap(find.text('PromptCancel'));
    await tester.pumpAndSettle();
    expect(find.text('Remove Account?'), findsOneWidget);
    expect(find.textContaining('NOT be deleted'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(cancelRes, isFalse);

    await tester.tap(find.text('PromptConfirm'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Remove Account'));
    await tester.pumpAndSettle();
    expect(confirmRes, isTrue);
  });
}
