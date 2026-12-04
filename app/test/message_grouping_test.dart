import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/features/mail/message_grouping.dart';
import 'package:mailmaster/src/rust/api.dart';

MessageSummaryDto _msg({
  required String id,
  required int uid,
  required String subject,
  required String fromDisplay,
  required String fromAddress,
  required int dateUnix,
  String? threadId,
  bool isRead = true,
  bool isStarred = false,
  bool hasAttachments = false,
  String threatLevel = 'low',
}) {
  return MessageSummaryDto(
    id: id,
    accountId: 'acc-1',
    folderId: 'acc-1:INBOX',
    imapUid: uid,
    subject: subject,
    fromDisplay: fromDisplay,
    fromAddress: fromAddress,
    dateUnix: dateUnix,
    snippet: 'Snippet for $id',
    isRead: isRead,
    isStarred: isStarred,
    hasAttachments: hasAttachments,
    threatLevel: threatLevel,
    rspamdScore: null,
    e2EeStatus: 'none',
    threadId: threadId,
  );
}

void main() {
  test('buildThreadGroups clusters RFC 5322 threads, bridges replies, and keeps distinct digests separate', () {
    final msgs = [
      // Thread A (RFC 5322 thread_id links even after subject edit)
      _msg(
        id: 'a1',
        uid: 1,
        subject: 'Q4 Budget',
        fromDisplay: 'Alice',
        fromAddress: 'alice@acme.org',
        dateUnix: 1000,
        threadId: 'ref:root-a@acme.org',
      ),
      _msg(
        id: 'a2',
        uid: 2,
        subject: 'Re: Q4 Budget (Revised)',
        fromDisplay: 'Bob',
        fromAddress: 'bob@acme.org',
        dateUnix: 3000,
        threadId: 'ref:root-a@acme.org',
        isRead: false,
        hasAttachments: true,
        threatLevel: 'medium',
      ),
      // Legacy cached reply missing threadId bridges into Thread A via normalized subject
      _msg(
        id: 'a3',
        uid: 3,
        subject: 'Re: [Secure] Q4 Budget',
        fromDisplay: 'Alice',
        fromAddress: 'alice@acme.org',
        dateUnix: 2000,
        threadId: null,
      ),
      // Two distinct fresh non-reply digests with different RFC 5322 Message-IDs must NOT merge
      _msg(
        id: 'd1',
        uid: 4,
        subject: 'Daily Digest',
        fromDisplay: 'Reports',
        fromAddress: 'reports@acme.org',
        dateUnix: 1500,
        threadId: 'ref:digest-mon@acme.org',
      ),
      _msg(
        id: 'd2',
        uid: 5,
        subject: 'Daily Digest',
        fromDisplay: 'Reports',
        fromAddress: 'reports@acme.org',
        dateUnix: 2500,
        threadId: 'ref:digest-tue@acme.org',
      ),
      // Two blank-subject messages must NOT merge
      _msg(
        id: 'empty1',
        uid: 6,
        subject: '(No Subject)',
        fromDisplay: 'Carl',
        fromAddress: 'carl@acme.org',
        dateUnix: 1200,
        threadId: null,
      ),
      _msg(
        id: 'empty2',
        uid: 7,
        subject: '',
        fromDisplay: 'Carl',
        fromAddress: 'carl@acme.org',
        dateUnix: 1300,
        threadId: null,
      ),
    ];

    final threads = buildThreadGroups(msgs);
    expect(threads.length, 5);

    // Most recent thread first: Thread A (date 3000), then d2 (2500), d1 (1500), empty2 (1300), empty1 (1200)
    expect(threads.map((t) => t.latest.id).toList(), ['a2', 'd2', 'd1', 'empty2', 'empty1']);

    final threadA = threads.first;
    expect(threadA.displaySubject, 'Q4 Budget');
    expect(threadA.messages.map((m) => m.id).toList(), ['a2', 'a3', 'a1']); // most-recent first inside thread
    expect(threadA.unreadCount, 1);
    expect(threadA.hasAttachments, isTrue);
    expect(threadA.highestThreatLevel, 'medium');
    expect(threadA.participantLabels, ['Bob', 'Alice']);
  });

  test('buildSenderGroups places latest email across any thread on top and nests threads most-recent first', () {
    final msgs = [
      // Alice: Thread 1 ("Server Cutover") at t=1000 & t=5000 (Alice's overall latest!)
      _msg(
        id: 'al-t1-old',
        uid: 10,
        subject: 'Server Cutover',
        fromDisplay: 'Alice Smith',
        fromAddress: 'alice@partner.org',
        dateUnix: 1000,
        threadId: 'ref:cutover@partner.org',
      ),
      _msg(
        id: 'al-t1-new',
        uid: 15,
        subject: 'Re: Server Cutover',
        fromDisplay: 'Alice Smith',
        fromAddress: 'alice@partner.org',
        dateUnix: 5000,
        threadId: 'ref:cutover@partner.org',
        isRead: false,
      ),
      // Alice: Thread 2 ("Contract Review") at t=2000 & t=4000 (second most recent thread for Alice)
      _msg(
        id: 'al-t2-old',
        uid: 11,
        subject: 'Contract Review',
        fromDisplay: 'alice@partner.org',
        fromAddress: 'ALICE@partner.org',
        dateUnix: 2000,
        threadId: 'ref:contract@partner.org',
      ),
      _msg(
        id: 'al-t2-new',
        uid: 14,
        subject: 'Re: Contract Review',
        fromDisplay: 'Alice Smith',
        fromAddress: 'alice@partner.org',
        dateUnix: 4000,
        threadId: 'ref:contract@partner.org',
      ),
      // Alice: Thread 3 ("Onboarding Checklist") at t=3000 (third thread for Alice)
      _msg(
        id: 'al-t3-only',
        uid: 12,
        subject: 'Onboarding Checklist',
        fromDisplay: 'Alice Smith',
        fromAddress: 'alice@partner.org',
        dateUnix: 3000,
        threadId: 'ref:onboard@partner.org',
      ),
      // Bob: single newer thread at t=4500 (ranks between Alice's 5000 and Carl's 3500)
      _msg(
        id: 'bob-1',
        uid: 16,
        subject: 'Quick Question',
        fromDisplay: 'Bob',
        fromAddress: 'bob@vendor.io',
        dateUnix: 4500,
        threadId: 'ref:bob@vendor.io',
      ),
      // Portal reply from bob@vendor.io via secure portal groups cleanly under Bob!
      _msg(
        id: 'bob-portal-reply',
        uid: 17,
        subject: 'Re: [Secure] HIPAA Verification',
        fromDisplay: 'bob@vendor.io via Xtremission Secure Encryption',
        fromAddress: 'me@xtremission.com',
        dateUnix: 4600,
        threadId: 'ref:portal@secure-portal.local',
        threatLevel: 'safe',
      ),
      // Carl: older message at t=3500
      _msg(
        id: 'carl-1',
        uid: 13,
        subject: 'Invoice',
        fromDisplay: 'Carl',
        fromAddress: 'carl@billing.net',
        dateUnix: 3500,
        threadId: 'ref:carl@billing.net',
      ),
    ];

    final groups = buildSenderGroups(msgs);
    // Ordered by each sender's latest email across ANY thread: Alice (5000), Bob (4600), Carl (3500)
    expect(groups.map((g) => g.senderKey).toList(), [
      'alice@partner.org',
      'bob@vendor.io',
      'carl@billing.net',
    ]);

    final alice = groups[0];
    expect(alice.senderDisplay, 'Alice Smith');
    expect(alice.latestMessage.id, 'al-t1-new'); // Latest email from Alice across any thread!
    expect(alice.totalMessages, 5);
    expect(alice.threadCount, 3);
    expect(alice.unreadCount, 1);

    // Alice's nested threads ordered most-recent first: Cutover (5000), Contract (4000), Onboarding (3000)
    expect(alice.threads.map((t) => t.displaySubject).toList(), [
      'Server Cutover',
      'Contract Review',
      'Onboarding Checklist',
    ]);
    expect(alice.threads[0].messages.map((m) => m.id).toList(), ['al-t1-new', 'al-t1-old']);
    expect(alice.threads[1].messages.map((m) => m.id).toList(), ['al-t2-new', 'al-t2-old']);
    expect(alice.threads[2].messages.map((m) => m.id).toList(), ['al-t3-only']);

    // Bob's portal reply was merged into Bob's sender group and sits on top (t=4600)
    final bob = groups[1];
    expect(bob.senderDisplay, 'Bob');
    expect(bob.latestMessage.id, 'bob-portal-reply');
    expect(bob.threadCount, 2);
    expect(bob.threads.map((t) => t.displaySubject).toList(), [
      'HIPAA Verification',
      'Quick Question',
    ]);
  });
}
