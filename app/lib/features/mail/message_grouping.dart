import '../../src/rust/api.dart' as rust_api;

/// Threat severity ranking used to surface the highest risk badge across a thread or sender group.
int threatSeverityRank(String level) {
  switch (level.toLowerCase()) {
    case 'critical':
      return 4;
    case 'high':
      return 3;
    case 'medium':
      return 2;
    case 'low':
      return 1;
    case 'safe':
    default:
      return 0;
  }
}

final RegExp _leadingTagPrefixRe = RegExp(
  r'^(?:\s*(?:(?:\*{3}\s*spam\s*\*{3})|\[(?:external|secure|portal|encrypt-portal|spam)\])\s*)+',
  caseSensitive: false,
);

final RegExp _replyForwardPrefixRe = RegExp(
  r'^(?:re|fwd?|aw|wg|sv|vs|antwort)\s*(?:\[\d+\])?\s*:\s*',
  caseSensitive: false,
);

final RegExp _whitespaceRunRe = RegExp(r'\s+');

final RegExp _portalViaSenderRe = RegExp(
  r'^\s*([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})\s+via\s+.+$',
  caseSensitive: false,
);

/// Returns `true` when [rawSubject] begins with a reply or forward prefix (`Re:`, `Fwd:`, `Fw:`, etc.),
/// ignoring leading transport tags such as `[Secure]`, `[External]`, or `***SPAM***`.
bool hasReplyOrForwardPrefix(String rawSubject) {
  var s = rawSubject.trim();
  s = s.replaceFirst(_leadingTagPrefixRe, '').trim();
  return _replyForwardPrefixRe.hasMatch(s);
}

/// Strip repeated `Re:` / `Fwd:` / `[Secure]` / `***SPAM***` prefixes while preserving clean casing
/// for thread display titles.
String cleanThreadSubject(String rawSubject) {
  var s = rawSubject.trim();
  while (true) {
    final before = s;
    s = s.replaceFirst(_leadingTagPrefixRe, '').trim();
    s = s.replaceFirst(_replyForwardPrefixRe, '').trim();
    if (s == before) break;
  }
  s = s.replaceAll(_whitespaceRunRe, ' ').trim();
  return s.isEmpty ? '(No Subject)' : s;
}

/// Canonical lowercase subject key used as a threading fallback when RFC 5322 headers are absent
/// or when bridging broken-client `Re:`/`Fwd:` replies. Returns `""` for empty / `(No Subject)`.
String normalizeSubjectForThread(String rawSubject) {
  final cleaned = cleanThreadSubject(rawSubject).toLowerCase();
  if (cleaned.isEmpty || cleaned == '(no subject)') {
    return '';
  }
  return cleaned;
}

/// Effective normalized sender identity (`senderKey`, `senderDisplay`, `senderAddress`).
/// Recognizes verified Secure Mail Portal replies formatted as `"alice@example.com via <Brand>"`.
({String key, String display, String address}) extractEffectiveSender(
  rust_api.MessageSummaryDto message,
) {
  final rawDisp = message.fromDisplay.trim();
  final rawAddr = message.fromAddress.trim();

  final portalMatch = _portalViaSenderRe.firstMatch(rawDisp);
  if (portalMatch != null) {
    final portalAddr = portalMatch.group(1)!.trim().toLowerCase();
    return (key: portalAddr, display: rawDisp, address: portalAddr);
  }

  final normAddr = rawAddr.toLowerCase();
  if (normAddr.isNotEmpty) {
    return (
      key: normAddr,
      display: rawDisp.isNotEmpty ? rawDisp : rawAddr,
      address: rawAddr,
    );
  }
  final fallback = rawDisp.toLowerCase();
  return (
    key: fallback.isNotEmpty ? fallback : 'unknown',
    display: rawDisp.isNotEmpty ? rawDisp : '(Unknown Sender)',
    address: '',
  );
}

int _compareMessagesNewestFirst(
  rust_api.MessageSummaryDto a,
  rust_api.MessageSummaryDto b,
) {
  final byDate = b.dateUnix.compareTo(a.dateUnix);
  if (byDate != 0) return byDate;
  final byUid = b.imapUid.compareTo(a.imapUid);
  if (byUid != 0) return byUid;
  return b.id.compareTo(a.id);
}

/// A conversation thread containing one or more messages sorted most-recent first.
class MessageThreadGroup {
  const MessageThreadGroup({
    required this.threadKey,
    required this.displaySubject,
    required this.messages,
    required this.unreadCount,
    required this.hasAttachments,
    required this.hasStarred,
    required this.highestThreatLevel,
    required this.participantLabels,
  });

  final String threadKey;
  final String displaySubject;
  final List<rust_api.MessageSummaryDto> messages;
  final int unreadCount;
  final bool hasAttachments;
  final bool hasStarred;
  final String highestThreatLevel;
  final List<String> participantLabels;

  rust_api.MessageSummaryDto get latest => messages.first;
  int get latestDateUnix => latest.dateUnix.toInt();
  int get messageCount => messages.length;
  bool get isMultiMessage => messages.length > 1;
}

/// A sender group whose top card highlights the sender's single latest email across any thread,
/// with all of that sender's conversation threads nested below ordered most-recent first.
class SenderThreadGroup {
  const SenderThreadGroup({
    required this.senderKey,
    required this.senderDisplay,
    required this.senderAddress,
    required this.latestMessage,
    required this.threads,
    required this.totalMessages,
    required this.unreadCount,
    required this.hasAttachments,
    required this.hasStarred,
    required this.highestThreatLevel,
  });

  final String senderKey;
  final String senderDisplay;
  final String senderAddress;
  final rust_api.MessageSummaryDto latestMessage;
  final List<MessageThreadGroup> threads;
  final int totalMessages;
  final int unreadCount;
  final bool hasAttachments;
  final bool hasStarred;
  final String highestThreatLevel;

  int get latestDateUnix => latestMessage.dateUnix.toInt();
  int get threadCount => threads.length;
  bool get isExpandable => totalMessages > 1;
}

/// Group [messages] into conversation threads ordered most-recent first.
///
/// Thread matching strategy:
/// 1. RFC 5322 `threadId` (`ref:<root-message-id>`) when present.
/// 2. Replies/forwards (`Re:` / `Fwd:`) or legacy cached rows (`threadId == null`) bridge into
///    an existing cluster sharing the same normalized non-empty subject.
/// 3. Distinct fresh non-reply messages with different RFC 5322 `threadId`s remain separate threads
///    even when they reuse a generic subject line (e.g. `"Daily Digest"`).
List<MessageThreadGroup> buildThreadGroups(List<rust_api.MessageSummaryDto> messages) {
  if (messages.isEmpty) return const [];

  final n = messages.length;
  final parent = List<int>.generate(n, (i) => i);

  int find(int x) {
    while (parent[x] != x) {
      parent[x] = parent[parent[x]];
      x = parent[x];
    }
    return x;
  }

  void union(int a, int b) {
    final ra = find(a);
    final rb = find(b);
    if (ra != rb) parent[rb] = ra;
  }

  final byThreadId = <String, int>{};
  final bySubjectAnchor = <String, int>{};
  final byLegacySubject = <String, int>{};

  // Pass 1: union exact RFC 5322 threadIds & record subject anchors.
  for (var i = 0; i < n; i++) {
    final m = messages[i];
    final tid = m.threadId?.trim() ?? '';
    final normSubj = normalizeSubjectForThread(m.subject);

    if (tid.isNotEmpty) {
      final prev = byThreadId[tid];
      if (prev != null) {
        union(prev, i);
      } else {
        byThreadId[tid] = i;
      }
      if (normSubj.isNotEmpty) {
        bySubjectAnchor.putIfAbsent(normSubj, () => i);
      }
    } else if (normSubj.isNotEmpty) {
      final prev = byLegacySubject[normSubj];
      if (prev != null) {
        union(prev, i);
      } else {
        byLegacySubject[normSubj] = i;
      }
      bySubjectAnchor.putIfAbsent(normSubj, () => i);
    }
  }

  // Pass 2: bridge legacy null-threadId messages and reply/forward messages into their subject anchor.
  for (var i = 0; i < n; i++) {
    final m = messages[i];
    final normSubj = normalizeSubjectForThread(m.subject);
    if (normSubj.isEmpty) continue;
    final anchor = bySubjectAnchor[normSubj];
    if (anchor == null || anchor == i) continue;

    final tid = m.threadId?.trim() ?? '';
    if (tid.isEmpty || hasReplyOrForwardPrefix(m.subject)) {
      union(anchor, i);
    }
  }

  // Collect clusters.
  final clusters = <int, List<rust_api.MessageSummaryDto>>{};
  for (var i = 0; i < n; i++) {
    final root = find(i);
    clusters.putIfAbsent(root, () => <rust_api.MessageSummaryDto>[]).add(messages[i]);
  }

  final groups = <MessageThreadGroup>[];
  for (final entry in clusters.entries) {
    final list = entry.value..sort(_compareMessagesNewestFirst);
    final earliest = list.last;
    final latest = list.first;

    final displaySubject = cleanThreadSubject(
      earliest.subject.trim().isNotEmpty ? earliest.subject : latest.subject,
    );

    // Deterministic stable key for UI expansion state across refreshes.
    final explicitTid = list
        .map((m) => m.threadId?.trim() ?? '')
        .firstWhere((t) => t.isNotEmpty, orElse: () => '');
    final normSubj = normalizeSubjectForThread(displaySubject);
    final threadKey = explicitTid.isNotEmpty
        ? explicitTid
        : (normSubj.isNotEmpty ? 'subj:$normSubj' : 'msg:${earliest.id}');

    var unread = 0;
    var hasAtt = false;
    var hasStar = false;
    var topThreat = 'safe';
    var topRank = -1;
    final participants = <String>[];
    final seenParticipants = <String>{};

    for (final m in list) {
      if (!m.isRead) unread++;
      if (m.hasAttachments) hasAtt = true;
      if (m.isStarred) hasStar = true;
      final r = threatSeverityRank(m.threatLevel);
      if (r > topRank) {
        topRank = r;
        topThreat = m.threatLevel;
      }
      final sender = extractEffectiveSender(m);
      if (seenParticipants.add(sender.key)) {
        participants.add(sender.display);
      }
    }

    groups.add(
      MessageThreadGroup(
        threadKey: threadKey,
        displaySubject: displaySubject,
        messages: list,
        unreadCount: unread,
        hasAttachments: hasAtt,
        hasStarred: hasStar,
        highestThreatLevel: topThreat,
        participantLabels: participants,
      ),
    );
  }

  groups.sort((a, b) => _compareMessagesNewestFirst(a.latest, b.latest));
  return groups;
}

/// Group [messages] by sender, highlighting each sender's latest email across any thread on top
/// and nesting every thread from that sender underneath ordered most-recent first.
List<SenderThreadGroup> buildSenderGroups(List<rust_api.MessageSummaryDto> messages) {
  if (messages.isEmpty) return const [];

  final bySender = <String, List<rust_api.MessageSummaryDto>>{};
  final bestDisplay = <String, String>{};
  final bestAddress = <String, String>{};

  for (final m in messages) {
    final sender = extractEffectiveSender(m);
    bySender.putIfAbsent(sender.key, () => <rust_api.MessageSummaryDto>[]).add(m);

    // Prefer a human-friendly display name over bare email address when available.
    final currentDisp = bestDisplay[sender.key];
    final isHumanName = sender.display.isNotEmpty &&
        sender.display.toLowerCase() != sender.address.toLowerCase();
    if (currentDisp == null ||
        (isHumanName && currentDisp.toLowerCase() == sender.address.toLowerCase())) {
      bestDisplay[sender.key] = sender.display;
    }
    if (sender.address.isNotEmpty && (bestAddress[sender.key]?.isEmpty ?? true)) {
      bestAddress[sender.key] = sender.address;
    }
  }

  final senderGroups = <SenderThreadGroup>[];
  for (final entry in bySender.entries) {
    final key = entry.key;
    final threads = buildThreadGroups(entry.value);
    if (threads.isEmpty) continue;

    // `threads` is already sorted most-recent first, so `threads.first.latest` is the single
    // most-recent email from this sender across all of their threads.
    final latestMsg = threads.first.latest;
    var total = 0;
    var unread = 0;
    var hasAtt = false;
    var hasStar = false;
    var topThreat = 'safe';
    var topRank = -1;

    for (final t in threads) {
      total += t.messageCount;
      unread += t.unreadCount;
      if (t.hasAttachments) hasAtt = true;
      if (t.hasStarred) hasStar = true;
      final r = threatSeverityRank(t.highestThreatLevel);
      if (r > topRank) {
        topRank = r;
        topThreat = t.highestThreatLevel;
      }
    }

    senderGroups.add(
      SenderThreadGroup(
        senderKey: key,
        senderDisplay: bestDisplay[key] ?? latestMsg.fromDisplay,
        senderAddress: bestAddress[key] ?? latestMsg.fromAddress,
        latestMessage: latestMsg,
        threads: threads,
        totalMessages: total,
        unreadCount: unread,
        hasAttachments: hasAtt,
        hasStarred: hasStar,
        highestThreatLevel: topThreat,
      ),
    );
  }

  senderGroups.sort((a, b) => _compareMessagesNewestFirst(a.latestMessage, b.latestMessage));
  return senderGroups;
}
