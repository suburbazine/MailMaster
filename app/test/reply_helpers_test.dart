import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/features/mail/reply_helpers.dart';

void main() {
  group('RFC 5322 Reply-To & Group Conversation helpers', () {
    test('1-on-1 email from noreply@ with distinct Reply-To is NOT a group thread and never includes noreply@', () {
      const fromAddr = 'noreply@mg.sleepytuned.com';
      const replyTo = 'tune-portal+tid6ab2f694385439ac3ee275fe@mg.sleepytuned.com';
      const toAddrs = ['jrussell@xtremission.com'];

      expect(
        isGroupConversation(
          fromAddress: fromAddr,
          replyTo: replyTo,
          toAddresses: toAddrs,
          ccAddresses: const [],
          activeAccountEmail: 'jrussell@xtremission.com',
        ),
        isFalse,
      );

      final replyAll = computeReplyAllRecipients(
        fromAddress: fromAddr,
        replyTo: replyTo,
        toAddresses: toAddrs,
        ccAddresses: const [],
        activeAccountEmail: 'jrussell@xtremission.com',
      );
      expect(replyAll.to, [replyTo]);
      expect(replyAll.cc, isEmpty);
      expect(replyAll.to.any((a) => a.contains('noreply@')), isFalse);
    });

    test('group thread with noreply@ From and Reply-To includes Reply-To and teammates, never noreply@', () {
      const fromAddr = 'noreply@portal.example.com';
      const replyTo = 'ticket+42@portal.example.com';
      const toAddrs = ['"Jason Russell" <jrussell@xtremission.com>', 'teammate@example.org'];
      const ccAddrs = ['manager@example.org', 'noreply@portal.example.com'];

      expect(
        isGroupConversation(
          fromAddress: fromAddr,
          replyTo: replyTo,
          toAddresses: toAddrs,
          ccAddresses: ccAddrs,
          activeAccountEmail: 'jrussell@xtremission.com',
        ),
        isTrue,
      );

      final replyAll = computeReplyAllRecipients(
        fromAddress: fromAddr,
        replyTo: replyTo,
        toAddresses: toAddrs,
        ccAddresses: ccAddrs,
        activeAccountEmail: 'jrussell@xtremission.com',
      );
      expect(replyAll.to, ['ticket+42@portal.example.com', 'teammate@example.org']);
      expect(replyAll.cc, ['manager@example.org']);
    });

    test('display name on own To address and owned burner aliases do not falsely trigger Reply All', () {
      expect(
        isGroupConversation(
          fromAddress: 'vendor@example.net',
          replyTo: null,
          toAddresses: const [
            '"Jason Russell" <jrussell@xtremission.com>',
            'burner123@xtremission.com',
          ],
          ccAddresses: const [],
          activeAccountEmail: 'jrussell@xtremission.com',
          ownedAliases: const {'burner123@xtremission.com'},
        ),
        isFalse,
      );

      final replyAll = computeReplyAllRecipients(
        fromAddress: 'vendor@example.net',
        replyTo: null,
        toAddresses: const [
          '"Jason Russell" <jrussell@xtremission.com>',
          'burner123@xtremission.com',
        ],
        ccAddresses: const [],
        activeAccountEmail: 'jrussell@xtremission.com',
        ownedAliases: const {'burner123@xtremission.com'},
      );
      expect(replyAll.to, ['vendor@example.net']);
      expect(replyAll.cc, isEmpty);
    });

    test('normal group conversation without Reply-To preserves sender, other To, and Cc', () {
      expect(
        isGroupConversation(
          fromAddress: 'alice@example.org',
          replyTo: null,
          toAddresses: const ['jrussell@xtremission.com', 'bob@example.org'],
          ccAddresses: const ['carol@example.org'],
          activeAccountEmail: 'jrussell@xtremission.com',
        ),
        isTrue,
      );

      final replyAll = computeReplyAllRecipients(
        fromAddress: 'alice@example.org',
        replyTo: null,
        toAddresses: const ['jrussell@xtremission.com', 'bob@example.org'],
        ccAddresses: const ['carol@example.org'],
        activeAccountEmail: 'jrussell@xtremission.com',
      );
      expect(replyAll.to, ['alice@example.org', 'bob@example.org']);
      expect(replyAll.cc, ['carol@example.org']);
    });

    test('splitRfc5322AddressList preserves commas inside quoted display names', () {
      final parsed = splitRfc5322AddressList(
        '"Doe, Jane" <jane@example.org>, "Support, Portal" <support@example.org>',
      );
      expect(parsed, [
        '"Doe, Jane" <jane@example.org>',
        '"Support, Portal" <support@example.org>',
      ]);
      expect(extractBareEmailAddress(parsed.first), 'jane@example.org');
    });
  });
}
