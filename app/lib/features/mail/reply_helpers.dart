/// RFC 5322 §3.6.2 reply-recipient and group-conversation helpers shared by
/// `MessageViewer` and `HomeShell`.
///
/// Key invariants:
/// - When a `Reply-To:` header is present, it **replaces** `From:` as the sender's
///   reply target in both group-conversation detection and Reply All (never adding
///   a transactional `noreply@...` `From:` address alongside `Reply-To:`).
/// - Display names (`"Jane Doe" <jane@example.com>`) are stripped to bare lowercase
///   email addresses when deduplicating or filtering out the user's own account and
///   owned burner/permanent aliases.
library;

/// Extracts the bare lowercase email address from a raw RFC 5322 mailbox string
/// such as `"Jane Doe" <jane@example.com>`, `<jane@example.com>`, or `jane@example.com`.
String extractBareEmailAddress(String raw) {
  final trimmed = raw.trim();
  final open = trimmed.lastIndexOf('<');
  final close = trimmed.lastIndexOf('>');
  if (open != -1 && close > open) {
    return trimmed.substring(open + 1, close).trim().toLowerCase();
  }
  return trimmed.toLowerCase();
}

/// Splits a comma- or semicolon-separated RFC 5322 address header while respecting
/// quoted display names (e.g. `"Doe, Jane" <jane@example.com>, bob@example.com`).
List<String> splitRfc5322AddressList(String? raw) {
  if (raw == null || raw.trim().isEmpty) return const [];
  final out = <String>[];
  final buf = StringBuffer();
  var inQuotes = false;
  var escaped = false;
  var angleDepth = 0;

  for (var i = 0; i < raw.length; i++) {
    final ch = raw[i];
    if (escaped) {
      buf.write(ch);
      escaped = false;
      continue;
    }
    if (ch == '\\' && inQuotes) {
      buf.write(ch);
      escaped = true;
      continue;
    }
    if (ch == '"') {
      inQuotes = !inQuotes;
      buf.write(ch);
      continue;
    }
    if (!inQuotes) {
      if (ch == '<') {
        angleDepth++;
      } else if (ch == '>' && angleDepth > 0) {
        angleDepth--;
      } else if ((ch == ',' || ch == ';') && angleDepth == 0) {
        final item = buf.toString().trim();
        if (item.isNotEmpty) out.add(item);
        buf.clear();
        continue;
      }
    }
    buf.write(ch);
  }
  final tail = buf.toString().trim();
  if (tail.isNotEmpty) out.add(tail);
  return out;
}

Set<String> _normalizedOwnSet(String? activeAccountEmail, Iterable<String> ownedAliases) {
  final out = <String>{};
  final own = extractBareEmailAddress(activeAccountEmail ?? '');
  if (own.isNotEmpty) out.add(own);
  for (final alias in ownedAliases) {
    final bare = extractBareEmailAddress(alias);
    if (bare.isNotEmpty) out.add(bare);
  }
  return out;
}

/// Returns `true` when the message involves more than one other distinct participant,
/// making **Reply All** the right default action.
///
/// Per RFC 5322 §3.6.2, when `replyTo` is present it supersedes `fromAddress`, so a
/// 1-on-1 email from `noreply@example.com` with `Reply-To: support+123@example.com`
/// counts as 1 other participant (not a group thread).
bool isGroupConversation({
  required String fromAddress,
  String? replyTo,
  required Iterable<String> toAddresses,
  required Iterable<String> ccAddresses,
  String? activeAccountEmail,
  Iterable<String> ownedAliases = const [],
}) {
  final ownSet = _normalizedOwnSet(activeAccountEmail, ownedAliases);
  final replyToAddrs = splitRfc5322AddressList(replyTo);
  final hasReplyTo = replyToAddrs.any((a) => extractBareEmailAddress(a).isNotEmpty);
  final supersededFromBare = hasReplyTo ? extractBareEmailAddress(fromAddress) : '';

  final others = <String>{};
  void addOther(String raw) {
    final bare = extractBareEmailAddress(raw);
    if (bare.isEmpty || ownSet.contains(bare)) return;
    if (supersededFromBare.isNotEmpty && bare == supersededFromBare) return;
    others.add(bare);
  }

  if (hasReplyTo) {
    for (final a in replyToAddrs) {
      addOther(a);
    }
  } else {
    addOther(fromAddress);
  }

  for (final a in toAddresses) {
    addOther(a);
  }
  for (final a in ccAddresses) {
    addOther(a);
  }
  return others.length > 1;
}

class ReplyRecipients {
  final List<String> to;
  final List<String> cc;

  const ReplyRecipients({required this.to, required this.cc});
}

/// Computes `To:` for a single **Reply** per RFC 5322 (`Reply-To:` replaces `From:`).
List<String> computeReplyToAddresses({
  required String fromAddress,
  String? replyTo,
}) {
  final replyToAddrs = splitRfc5322AddressList(replyTo);
  if (replyToAddrs.isNotEmpty) {
    return replyToAddrs;
  }
  final cleanFrom = fromAddress.trim();
  return cleanFrom.isEmpty ? const [] : [cleanFrom];
}

/// Computes `To:` and `Cc:` for **Reply All** per RFC 5322 §3.6.2:
/// - When `Reply-To:` is present, it supersedes `From:` (never adding `noreply@...`
///   or an unmonitored sender address alongside `Reply-To:`).
/// - Excludes the active account email and all owned burner/permanent aliases,
///   stripping display names before comparing so `"Name <me@domain>"` is never echoed.
ReplyRecipients computeReplyAllRecipients({
  required String fromAddress,
  String? replyTo,
  required Iterable<String> toAddresses,
  required Iterable<String> ccAddresses,
  String? activeAccountEmail,
  Iterable<String> ownedAliases = const [],
}) {
  final ownSet = _normalizedOwnSet(activeAccountEmail, ownedAliases);
  final replyToAddrs = splitRfc5322AddressList(replyTo);
  final hasReplyTo = replyToAddrs.any((a) => extractBareEmailAddress(a).isNotEmpty);
  final supersededFromBare = hasReplyTo ? extractBareEmailAddress(fromAddress) : '';

  final seen = <String>{};
  final toList = <String>[];
  final ccList = <String>[];

  void addUnique(String raw, List<String> dest, {bool skipSupersededFrom = false}) {
    final clean = raw.trim();
    final bare = extractBareEmailAddress(clean);
    if (clean.isEmpty || bare.isEmpty || ownSet.contains(bare) || seen.contains(bare)) {
      return;
    }
    if (skipSupersededFrom && supersededFromBare.isNotEmpty && bare == supersededFromBare) {
      return;
    }
    seen.add(bare);
    dest.add(clean);
  }

  if (hasReplyTo) {
    for (final a in replyToAddrs) {
      addUnique(a, toList);
    }
  } else {
    addUnique(fromAddress, toList);
  }

  for (final a in toAddresses) {
    addUnique(a, toList, skipSupersededFrom: true);
  }
  for (final a in ccAddresses) {
    addUnique(a, ccList, skipSupersededFrom: true);
  }

  if (toList.isEmpty) {
    final fallback = hasReplyTo ? replyToAddrs.first.trim() : fromAddress.trim();
    if (fallback.isNotEmpty) {
      toList.add(fallback);
    }
  }

  return ReplyRecipients(to: toList, cc: ccList);
}
