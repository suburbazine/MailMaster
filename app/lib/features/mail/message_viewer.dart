import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/gestures.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/file_opener_service.dart';
import '../../core/theme.dart';
import '../../core/ui_preferences.dart';
import '../../src/rust/api.dart' as rust_api;
import 'link_interstitial_dialog.dart';

/// Zero-WebView Hardened Email Viewer + Security Threat Inspection Drawer.
///
/// Tier 1: Pure plain text (default for unknown / flagged senders).
/// Tier 2: Native Safe Document AST parsed & sanitized in Rust (zero JS, zero CSS exfil,
///         inline `cid:` + opt-in remote images proxied through pure-Rust Image CDR).
class MessageViewer extends StatefulWidget {
  final String messageId;
  final bool showBackButton;
  final bool isInSpamFolder;
  final bool isInDraftsFolder;
  final String? activeAccountEmail;
  final List<rust_api.FolderDto> folders;
  final void Function(rust_api.MessageDetailDto detail)? onReply;
  final void Function(rust_api.MessageDetailDto detail)? onReplyAll;
  final void Function(rust_api.MessageDetailDto detail)? onForward;
  final Future<void> Function(rust_api.MessageDetailDto detail)? onEditDraft;
  final Future<void> Function(rust_api.MessageDetailDto detail)? onReportSpam;
  final Future<void> Function(rust_api.MessageDetailDto detail, bool whitelistSender)? onNotSpam;
  final Future<void> Function(rust_api.MessageDetailDto detail, String targetFolderImapName)? onMoveToFolder;
  final Future<void> Function(rust_api.MessageDetailDto detail)? onDelete;
  final Future<void> Function(rust_api.MessageDetailDto detail, bool starred)? onToggleStar;
  final Future<void> Function(rust_api.MessageDetailDto detail)? onMarkUnread;
  final void Function(rust_api.MessageDetailDto detail)? onCreateRuleFromMessage;

  const MessageViewer({
    super.key,
    required this.messageId,
    this.showBackButton = false,
    this.isInSpamFolder = false,
    this.isInDraftsFolder = false,
    this.activeAccountEmail,
    this.folders = const [],
    this.onReply,
    this.onReplyAll,
    this.onForward,
    this.onEditDraft,
    this.onReportSpam,
    this.onNotSpam,
    this.onMoveToFolder,
    this.onDelete,
    this.onToggleStar,
    this.onMarkUnread,
    this.onCreateRuleFromMessage,
  });

  @override
  State<MessageViewer> createState() => _MessageViewerState();
}

class _MessageViewerState extends State<MessageViewer> {
  rust_api.MessageDetailDto? _detail;
  rust_api.MessageCalendarInviteDto? _calendarInvite;
  String? _rsvpStatusText;
  bool _sendingRsvp = false;
  Map<String, dynamic>? _safeAst;
  Map<String, dynamic>? _secReport;
  String _renderMode = 'plain_text';
  bool _showSecurityPanel = false;
  bool _actionsExpanded = false;
  bool _loading = true;
  bool _busyAction = false;
  String? _error;

  // Image loading state (always CDR-cleaned PNG bytes from Rust)
  bool _allowRemoteImages = false;
  bool _senderTrustedForImages = false;
  final Set<String> _individuallyAllowedUrls = {};
  final Map<String, Uint8List> _remoteImageCache = {};
  final Map<String, String> _remoteImageErrors = {};
  final Set<String> _loadingRemoteUrls = {};

  final Map<String, Uint8List> _cidImageCache = {};
  final Map<String, String> _cidImageErrors = {};
  final Set<String> _loadingCidIds = {};

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant MessageViewer oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.messageId != widget.messageId) {
      _load();
    }
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
      _calendarInvite = null;
      _rsvpStatusText = null;
      _sendingRsvp = false;
      _allowRemoteImages = false;
      _senderTrustedForImages = false;
      _individuallyAllowedUrls.clear();
      _remoteImageCache.clear();
      _remoteImageErrors.clear();
      _loadingRemoteUrls.clear();
      _cidImageCache.clear();
      _cidImageErrors.clear();
      _loadingCidIds.clear();
    });
    try {
      var d = await rust_api.getMessageDetail(messageId: widget.messageId);
      // If Pass 1 streamed headers only and Pass 2 hasn't cached the encrypted raw `.eml` yet, fetch on demand!
      if (!d.hasRawBlob) {
        try {
          d = await rust_api.fetchMessageBodyOnDemand(messageId: widget.messageId);
        } catch (_) {
          // Fall back cleanly to header-only detail if offline
        }
      }
      final ast = d.safeAstJson.isNotEmpty
          ? jsonDecode(d.safeAstJson) as Map<String, dynamic>
          : <String, dynamic>{};
      final sec = d.securityReportJson.isNotEmpty
          ? jsonDecode(d.securityReportJson) as Map<String, dynamic>
          : <String, dynamic>{};
      final defaultTier = (sec['default_render_tier'] ?? 'plain_text').toString();
      final overallLevel = (sec['overall_level'] ?? 'low').toString();
      final autoImages = d.senderImagesAllowed;
      rust_api.MessageCalendarInviteDto? invite;
      try {
        invite = await rust_api.getMessageCalendarInvite(messageId: d.id);
      } catch (_) {}
      if (!mounted) return;
      setState(() {
        _detail = d;
        _calendarInvite = invite;
        _safeAst = ast;
        _secReport = sec;
        _senderTrustedForImages = autoImages;
        _allowRemoteImages = autoImages;
        _renderMode = autoImages ? 'safe_ast' : defaultTier;
        // Auto-expand security details ONLY for high/critical threats; keep safe/low clean!
        _showSecurityPanel = overallLevel == 'high' || overallLevel == 'critical';
        _actionsExpanded = false;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  /// True when the email involves more than one other participant (group email),
  /// making **Reply All** the default primary action.
  bool _isGroupConversation(rust_api.MessageDetailDto detail) {
    final own = (widget.activeAccountEmail ?? '').trim().toLowerCase();
    final others = <String>{};
    void addAddr(String? raw) {
      final clean = (raw ?? '').trim().toLowerCase();
      if (clean.isNotEmpty && clean != own) {
        others.add(clean);
      }
    }

    addAddr(detail.replyTo ?? detail.fromAddress);
    addAddr(detail.fromAddress);
    for (final a in detail.toAddresses) {
      addAddr(a);
    }
    for (final a in detail.ccAddresses) {
      addAddr(a);
    }
    return others.length > 1;
  }

  Future<void> _loadRemoteImage(String url) async {
    if (_remoteImageCache.containsKey(url) || _loadingRemoteUrls.contains(url)) return;
    _loadingRemoteUrls.add(url);
    try {
      final png = await rust_api.fetchRemoteImageSafePng(url: url);
      if (!mounted) return;
      setState(() {
        _remoteImageCache[url] = png;
        _remoteImageErrors.remove(url);
        _loadingRemoteUrls.remove(url);
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _remoteImageErrors[url] = e.toString();
        _loadingRemoteUrls.remove(url);
      });
    }
  }

  Future<void> _loadCidImage(String cid) async {
    final detail = _detail;
    if (detail == null || _cidImageCache.containsKey(cid) || _loadingCidIds.contains(cid)) return;
    _loadingCidIds.add(cid);
    try {
      final png = await rust_api.getInlineCidImagePng(
        messageId: detail.id,
        contentId: cid,
      );
      if (!mounted) return;
      setState(() {
        _cidImageCache[cid] = png;
        _cidImageErrors.remove(cid);
        _loadingCidIds.remove(cid);
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _cidImageErrors[cid] = e.toString();
        _loadingCidIds.remove(cid);
      });
    }
  }

  Future<void> _allowImagesThisMessage() async {
    setState(() {
      _allowRemoteImages = true;
      _renderMode = 'safe_ast';
    });
  }

  Future<void> _toggleAlwaysAllowSenderImages(bool allow) async {
    final detail = _detail;
    if (detail == null || detail.fromAddress.trim().isEmpty) return;
    try {
      await rust_api.setSenderAllowRemoteImages(
        senderEmail: detail.fromAddress,
        allow: allow,
      );
      if (!mounted) return;
      setState(() {
        _senderTrustedForImages = allow;
        if (allow) {
          _allowRemoteImages = true;
          _renderMode = 'safe_ast';
        }
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            allow
                ? 'Images always allowed for ${detail.fromAddress} (still proxied through Rust CDR)'
                : 'Revoked automatic image loading for ${detail.fromAddress}',
          ),
        ),
      );
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Error: $e')),
      );
    }
  }

  Future<void> _handlePreviewAttachment(int index, Map<String, dynamic> att) async {
    final detail = _detail;
    if (detail == null) return;
    setState(() => _busyAction = true);
    try {
      final preview = await rust_api.previewMessageAttachment(
        messageId: detail.id,
        attachmentIndex: index,
      );
      if (!mounted) return;
      setState(() => _busyAction = false);

      if (preview.previewKind == 'image_png' && preview.pngBytes != null) {
        await showDialog<void>(
          context: context,
          builder: (ctx) => Dialog(
            backgroundColor: MailMasterTheme.surfaceDark,
            insetPadding: const EdgeInsets.all(16),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                AppBar(
                  automaticallyImplyLeading: false,
                  title: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(preview.filename, style: const TextStyle(fontSize: 15), overflow: TextOverflow.ellipsis),
                      const Text(
                        'Sanitized via Rust Image CDR (EXIF & polyglots stripped)',
                        style: TextStyle(fontSize: 11, color: MailMasterTheme.safeGreen),
                      ),
                    ],
                  ),
                  actions: [
                    IconButton(
                      tooltip: 'Save Copy',
                      onPressed: () {
                        Navigator.pop(ctx);
                        _handleOpenOrSaveAttachment(index, att, openAfterExport: false);
                      },
                      icon: const Icon(Icons.download_rounded),
                    ),
                    IconButton(
                      onPressed: () => Navigator.pop(ctx),
                      icon: const Icon(Icons.close),
                    ),
                  ],
                ),
                Flexible(
                  child: InteractiveViewer(
                    minScale: 0.5,
                    maxScale: 5.0,
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: Image.memory(preview.pngBytes!, fit: BoxFit.contain),
                    ),
                  ),
                ),
              ],
            ),
          ),
        );
      } else if (preview.previewKind == 'text' && preview.textContent != null) {
        await showDialog<void>(
          context: context,
          builder: (ctx) => AlertDialog(
            backgroundColor: MailMasterTheme.surfaceDark,
            title: Text(preview.filename, style: const TextStyle(fontFamily: 'monospace', fontSize: 15)),
            content: SizedBox(
              width: 680,
              height: 460,
              child: SingleChildScrollView(
                child: SelectableText(
                  preview.textContent!,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5, height: 1.45),
                ),
              ),
            ),
            actions: [
              TextButton(
                onPressed: () {
                  Navigator.pop(ctx);
                  _handleOpenOrSaveAttachment(index, att, openAfterExport: true);
                },
                child: const Text('Open in App'),
              ),
              FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
            ],
          ),
        );
      } else {
        await _handleOpenOrSaveAttachment(index, att, openAfterExport: true);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() => _busyAction = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Preview failed: $e')),
      );
    }
  }

  Future<void> _handleOpenOrSaveAttachment(
    int index,
    Map<String, dynamic> att, {
    required bool openAfterExport,
  }) async {
    final detail = _detail;
    if (detail == null) return;

    final blocked = att['blocked_by_default'] == true;
    final risk = (att['risk_level'] ?? 'low').toString();
    final filename = (att['filename'] ?? 'attachment').toString();
    final attFindings = (att['findings'] as List<dynamic>? ?? []).map((e) => e.toString()).toList();

    var allowRisky = false;
    if (blocked || risk == 'high' || risk == 'critical') {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: MailMasterTheme.surfaceDark,
          title: Row(
            children: [
              const Icon(Icons.gpp_bad, color: MailMasterTheme.criticalRed),
              const SizedBox(width: 8),
              Expanded(child: Text('Security Warning: ${risk.toUpperCase()} Risk')),
            ],
          ),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Attachment: $filename', style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.bold)),
              const SizedBox(height: 8),
              ...attFindings.map(
                (f) => Padding(
                  padding: const EdgeInsets.only(bottom: 4),
                  child: Text('• $f', style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 13)),
                ),
              ),
              const SizedBox(height: 10),
              const Text(
                'MailMaster quarantined this file because it exhibits dangerous traits. Are you certain you trust the sender and want to export/open it?',
                style: TextStyle(fontSize: 13, color: Colors.white70),
              ),
            ],
          ),
          actions: [
            FilledButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('Keep Quarantined'),
            ),
            TextButton(
              style: TextButton.styleFrom(foregroundColor: MailMasterTheme.criticalRed),
              onPressed: () => Navigator.pop(ctx, true),
              child: Text(openAfterExport ? 'Open Anyway' : 'Save Anyway'),
            ),
          ],
        ),
      );
      if (confirmed != true) return;
      allowRisky = true;
    }

    setState(() => _busyAction = true);
    try {
      final destDir = openAfterExport
          ? await FileOpenerService.getAttachmentOpenCacheDir()
          : await FileOpenerService.getAttachmentSaveDir();
      final exported = await rust_api.exportMessageAttachment(
        messageId: detail.id,
        attachmentIndex: index,
        destDir: destDir,
        allowRisky: allowRisky,
      );
      if (openAfterExport) {
        await FileOpenerService.openLocalFile(
          path: exported.filePath,
          mimeType: exported.mimeType,
        );
      }
      if (!mounted) return;
      setState(() => _busyAction = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            openAfterExport
                ? 'Opened ${exported.filename}${exported.motwTagged ? ' (MotW protected)' : ''}'
                : 'Saved ${exported.filename} to ${exported.filePath}',
          ),
        ),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() => _busyAction = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Attachment error: $e')),
      );
    }
  }

  Future<void> _showZoomableImage(Uint8List pngBytes, String caption) async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => Dialog(
        backgroundColor: MailMasterTheme.surfaceDark,
        insetPadding: const EdgeInsets.all(16),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            AppBar(
              automaticallyImplyLeading: false,
              title: Text(caption, style: const TextStyle(fontSize: 14), overflow: TextOverflow.ellipsis),
              actions: [
                IconButton(onPressed: () => Navigator.pop(ctx), icon: const Icon(Icons.close)),
              ],
            ),
            Flexible(
              child: InteractiveViewer(
                minScale: 0.5,
                maxScale: 5.0,
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Image.memory(pngBytes, fit: BoxFit.contain),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _respondInvite(String partstat) async {
    final detail = _detail;
    if (detail == null || _sendingRsvp) return;
    setState(() => _sendingRsvp = true);
    try {
      final msg = await rust_api.respondToCalendarInvite(
        messageId: detail.id,
        partstat: partstat,
      );
      if (!mounted) return;
      setState(() {
        _sendingRsvp = false;
        _rsvpStatusText = msg;
      });
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
    } catch (e) {
      if (!mounted) return;
      setState(() => _sendingRsvp = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('RSVP failed: $e')),
      );
    }
  }

  Widget _buildCalendarInviteCard(rust_api.MessageCalendarInviteDto inv, String threatLevel) {
    final start = DateTime.fromMillisecondsSinceEpoch(inv.startUnix * 1000).toLocal();
    final end = DateTime.fromMillisecondsSinceEpoch(inv.endUnix * 1000).toLocal();
    final whenStr = inv.allDay
        ? '${DateFormat.yMMMEd().format(start)} (All Day)'
        : '${DateFormat.yMMMEd().format(start)} · ${DateFormat.jm().format(start)} – ${DateFormat.jm().format(end)}';
    final riskySender = threatLevel == 'high' || threatLevel == 'critical';

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: MailMasterTheme.surfaceElevated,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: (riskySender ? MailMasterTheme.warnAmber : MailMasterTheme.accentCyan).withValues(alpha: 0.6),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                Icons.event_available_rounded,
                size: 18,
                color: riskySender ? MailMasterTheme.warnAmber : MailMasterTheme.accentCyan,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Calendar Invite: ${inv.summary}',
                  style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 14),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(whenStr, style: const TextStyle(fontSize: 12.5, color: MailMasterTheme.accentCyan)),
          if (inv.location.isNotEmpty) ...[
            const SizedBox(height: 3),
            Text('Location: ${inv.location}', style: const TextStyle(fontSize: 12, color: Colors.white70)),
          ],
          if (inv.organizerEmail != null && inv.organizerEmail!.isNotEmpty) ...[
            const SizedBox(height: 3),
            Text(
              'Organizer: ${inv.organizerName ?? inv.organizerEmail} <${inv.organizerEmail}>',
              style: const TextStyle(fontSize: 12, color: Colors.white60),
            ),
          ],
          if (riskySender) ...[
            const SizedBox(height: 6),
            const Text(
              'Warning: Sender failed or raised security checks — MailMaster did NOT auto-add this invite to your calendar.',
              style: TextStyle(fontSize: 11.5, color: MailMasterTheme.warnAmber, fontWeight: FontWeight.w600),
            ),
          ],
          if (inv.meetingUrls.isNotEmpty) ...[
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 4,
              children: inv.meetingUrls
                  .map(
                    (u) => ActionChip(
                      avatar: const Icon(Icons.shield_outlined, size: 14, color: MailMasterTheme.accentCyan),
                      label: Text(Uri.tryParse(u)?.host ?? u, style: const TextStyle(fontSize: 11.5)),
                      visualDensity: VisualDensity.compact,
                      onPressed: () => LinkInterstitialDialog.inspectAndShow(
                        context,
                        visibleText: u,
                        rawHref: u,
                      ),
                    ),
                  )
                  .toList(),
            ),
          ],
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: [
              FilledButton.icon(
                onPressed: _sendingRsvp ? null : () => _respondInvite('ACCEPTED'),
                icon: const Icon(Icons.check_rounded, size: 15),
                label: const Text('Accept', style: TextStyle(fontSize: 12)),
                style: FilledButton.styleFrom(
                  backgroundColor: MailMasterTheme.safeGreen,
                  foregroundColor: Colors.black,
                  visualDensity: VisualDensity.compact,
                ),
              ),
              OutlinedButton.icon(
                onPressed: _sendingRsvp ? null : () => _respondInvite('TENTATIVE'),
                icon: const Icon(Icons.help_outline_rounded, size: 15),
                label: const Text('Tentative', style: TextStyle(fontSize: 12)),
                style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
              ),
              OutlinedButton.icon(
                onPressed: _sendingRsvp ? null : () => _respondInvite('DECLINED'),
                icon: const Icon(Icons.close_rounded, size: 15),
                label: const Text('Decline', style: TextStyle(fontSize: 12)),
                style: OutlinedButton.styleFrom(
                  foregroundColor: MailMasterTheme.criticalRed,
                  visualDensity: VisualDensity.compact,
                ),
              ),
            ],
          ),
          if (_rsvpStatusText != null) ...[
            const SizedBox(height: 6),
            Text(_rsvpStatusText!, style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.safeGreen)),
          ],
        ],
      ),
    );
  }

  Future<void> _runAsyncAction(Future<void> Function() action) async {
    setState(() => _busyAction = true);
    try {
      await action();
    } finally {
      if (mounted) setState(() => _busyAction = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null || _detail == null) {
      return Center(child: Text(_error ?? 'Message unavailable'));
    }

    final detail = _detail!;
    final sec = _secReport ?? {};
    final overall = (sec['overall_level'] ?? 'low').toString();
    final threatColor = MailMasterTheme.threatColor(overall);
    final auth = (sec['auth'] as Map<String, dynamic>?) ?? {};
    final rspamd = sec['rspamd'] as Map<String, dynamic>?;
    final findings = (sec['findings'] as List<dynamic>? ?? []).cast<Map<String, dynamic>>();
    final attachments = (sec['attachment_reports'] as List<dynamic>? ?? []).cast<Map<String, dynamic>>();
    final blockedRemotes = (_safeAst?['blocked_remote_urls'] as List<dynamic>? ?? []);
    final trackers = (_safeAst?['trackers'] as List<dynamic>? ?? []);
    final isGroup = _isGroupConversation(detail);

    return ListenableBuilder(
      listenable: UiPreferencesController.instance,
      builder: (context, _) {
        final prefs = UiPreferencesController.instance.value;
        final palette = MailMasterTheme.paletteOf(context);

        return Column(
      children: [
        // Single Flat 48dp Top Bar (Zero stacked bars on mobile!)
        Container(
          height: 48,
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 6),
          decoration: BoxDecoration(
            color: palette.surface,
            border: Border(bottom: BorderSide(color: palette.border)),
          ),
          child: Row(
            children: [
              if (widget.showBackButton)
                IconButton(
                  tooltip: 'Back',
                  visualDensity: VisualDensity.compact,
                  onPressed: () => Navigator.of(context).pop(),
                  icon: const Icon(Icons.arrow_back_rounded, size: 21),
                ),
              // Compact Risk Shield Pill (tap to toggle Security Details drawer)
              InkWell(
                borderRadius: BorderRadius.circular(6),
                onTap: () => setState(() => _showSecurityPanel = !_showSecurityPanel),
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 4),
                  decoration: BoxDecoration(
                    color: threatColor.withValues(alpha: 0.16),
                    borderRadius: BorderRadius.circular(6),
                    border: Border.all(color: threatColor.withValues(alpha: 0.55)),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(MailMasterTheme.threatIcon(overall), size: 14, color: threatColor),
                      const SizedBox(width: 4),
                      Text(
                        overall.toUpperCase(),
                        style: TextStyle(
                          color: threatColor,
                          fontWeight: FontWeight.bold,
                          fontSize: 11,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(width: 8),
              // Primary Default Action: Continue Editing when viewing a Draft, else Reply All / Reply
              if (widget.isInDraftsFolder && widget.onEditDraft != null)
                FilledButton.icon(
                  key: const Key('message_viewer_edit_draft_button'),
                  onPressed: _busyAction ? null : () => _runAsyncAction(() => widget.onEditDraft!(detail)),
                  icon: const Icon(Icons.edit_note_rounded, size: 16),
                  label: const Text('Continue Editing', style: TextStyle(fontSize: 12)),
                  style: FilledButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  ),
                )
              else if (isGroup && widget.onReplyAll != null)
                FilledButton.icon(
                  onPressed: () => widget.onReplyAll!(detail),
                  icon: const Icon(Icons.reply_all_rounded, size: 15),
                  label: const Text('Reply All', style: TextStyle(fontSize: 12)),
                  style: FilledButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  ),
                )
              else if (widget.onReply != null)
                FilledButton.icon(
                  onPressed: () => widget.onReply!(detail),
                  icon: const Icon(Icons.reply_rounded, size: 15),
                  label: const Text('Reply', style: TextStyle(fontSize: 12)),
                  style: FilledButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  ),
                ),
              const Spacer(),
              if (widget.onForward != null)
                IconButton(
                  tooltip: 'Forward',
                  visualDensity: VisualDensity.compact,
                  onPressed: () => widget.onForward!(detail),
                  icon: const Icon(Icons.forward_rounded, size: 20),
                ),
              if (widget.isInSpamFolder && widget.onNotSpam != null)
                IconButton(
                  tooltip: 'Not Spam (Move to Inbox & Learn Ham)',
                  visualDensity: VisualDensity.compact,
                  onPressed: _busyAction ? null : () => _runAsyncAction(() => widget.onNotSpam!(detail, false)),
                  icon: const Icon(Icons.verified_user_outlined, size: 20, color: MailMasterTheme.safeGreen),
                )
              else if (widget.onReportSpam != null)
                IconButton(
                  tooltip: 'Report Spam',
                  visualDensity: VisualDensity.compact,
                  onPressed: _busyAction ? null : () => _runAsyncAction(() => widget.onReportSpam!(detail)),
                  icon: const Icon(Icons.report_gmailerrorred_rounded, size: 20, color: MailMasterTheme.warnAmber),
                ),
              if (widget.onDelete != null)
                IconButton(
                  tooltip: 'Delete',
                  visualDensity: VisualDensity.compact,
                  onPressed: _busyAction ? null : () => _runAsyncAction(() => widget.onDelete!(detail)),
                  icon: const Icon(Icons.delete_outline, size: 20, color: MailMasterTheme.criticalRed),
                ),
              // Drop-down toggle for ALL extra actions & display controls
              IconButton(
                tooltip: _actionsExpanded ? 'Hide Options' : 'More Actions & Options',
                visualDensity: VisualDensity.compact,
                onPressed: () => setState(() => _actionsExpanded = !_actionsExpanded),
                icon: Icon(
                  _actionsExpanded ? Icons.expand_less_rounded : Icons.expand_more_rounded,
                  size: 24,
                  color: _actionsExpanded ? MailMasterTheme.accentCyan : null,
                ),
              ),
            ],
          ),
        ),
        if (_busyAction) const LinearProgressIndicator(minHeight: 2),

        // On-Demand Collapsible Extra Actions Dropdown Tray (hidden until tapped!)
        AnimatedSize(
          duration: const Duration(milliseconds: 180),
          curve: Curves.easeOutCubic,
          child: _actionsExpanded
              ? Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: palette.surfaceElevated,
                    border: Border(bottom: BorderSide(color: palette.border)),
                  ),
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      SegmentedButton<String>(
                        segments: const [
                          ButtonSegment(value: 'plain_text', label: Text('Plain')),
                          ButtonSegment(value: 'safe_ast', label: Text('Safe AST')),
                        ],
                        selected: {_renderMode},
                        onSelectionChanged: (s) => setState(() => _renderMode = s.first),
                        style: const ButtonStyle(visualDensity: VisualDensity.compact),
                      ),
                      if (isGroup && widget.onReply != null)
                        OutlinedButton.icon(
                          onPressed: () => widget.onReply!(detail),
                          icon: const Icon(Icons.reply_rounded, size: 15),
                          label: const Text('Reply Only'),
                          style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                        ),
                      if (!isGroup &&
                          widget.onReplyAll != null &&
                          (detail.toAddresses.length + detail.ccAddresses.length) > 1)
                        OutlinedButton.icon(
                          onPressed: () => widget.onReplyAll!(detail),
                          icon: const Icon(Icons.reply_all_rounded, size: 15),
                          label: const Text('Reply All'),
                          style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                        ),
                      if (widget.isInSpamFolder && widget.onNotSpam != null)
                        OutlinedButton.icon(
                          onPressed: _busyAction
                              ? null
                              : () {
                                  setState(() => _actionsExpanded = false);
                                  _runAsyncAction(() => widget.onNotSpam!(detail, true));
                                },
                          icon: const Icon(Icons.verified_user_rounded, size: 15, color: MailMasterTheme.safeGreen),
                          label: const Text('Not Spam + Whitelist'),
                          style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                        ),
                      if (widget.onMoveToFolder != null && widget.folders.isNotEmpty)
                        PopupMenuButton<String>(
                          tooltip: 'Move to Folder',
                          onSelected: (target) {
                            setState(() => _actionsExpanded = false);
                            _runAsyncAction(() => widget.onMoveToFolder!(detail, target));
                          },
                          itemBuilder: (_) => widget.folders
                              .map(
                                (f) => PopupMenuItem<String>(
                                  value: f.imapName,
                                  child: Text(f.displayName),
                                ),
                              )
                              .toList(),
                          child: Container(
                            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                            decoration: BoxDecoration(
                              borderRadius: BorderRadius.circular(20),
                              border: Border.all(color: Colors.white30),
                            ),
                            child: const Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Icon(Icons.drive_file_move_outline, size: 15),
                                SizedBox(width: 5),
                                Text('Move Folder', style: TextStyle(fontSize: 12.5)),
                                Icon(Icons.arrow_drop_down, size: 15),
                              ],
                            ),
                          ),
                        ),
                      if (widget.onCreateRuleFromMessage != null)
                        OutlinedButton.icon(
                          onPressed: () {
                            setState(() => _actionsExpanded = false);
                            widget.onCreateRuleFromMessage!(detail);
                          },
                          icon: const Icon(Icons.rule_folder_outlined, size: 15, color: MailMasterTheme.accentCyan),
                          label: const Text('Create Filter'),
                          style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                        ),
                      if (widget.onToggleStar != null)
                        OutlinedButton.icon(
                          onPressed: _busyAction
                              ? null
                              : () => _runAsyncAction(() async {
                                    final next = !detail.isStarred;
                                    await widget.onToggleStar!(detail, next);
                                    await _load();
                                  }),
                          icon: Icon(
                            detail.isStarred ? Icons.star_rounded : Icons.star_border_rounded,
                            size: 15,
                            color: detail.isStarred ? MailMasterTheme.warnAmber : null,
                          ),
                          label: Text(detail.isStarred ? 'Unstar' : 'Star'),
                          style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                        ),
                      if (widget.onMarkUnread != null)
                        OutlinedButton.icon(
                          onPressed: _busyAction ? null : () => _runAsyncAction(() => widget.onMarkUnread!(detail)),
                          icon: const Icon(Icons.mark_email_unread_outlined, size: 15),
                          label: const Text('Mark Unread'),
                          style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                        ),
                      OutlinedButton.icon(
                        onPressed: () => setState(() => _showSecurityPanel = !_showSecurityPanel),
                        icon: Icon(
                          _showSecurityPanel ? Icons.security : Icons.security_outlined,
                          size: 15,
                          color: threatColor,
                        ),
                        label: Text(_showSecurityPanel ? 'Hide Security' : 'Security Info'),
                        style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                      ),
                      if (rspamd != null)
                        Chip(
                          visualDensity: VisualDensity.compact,
                          label: Text(
                            'Rspamd: ${(rspamd['score'] as num).toStringAsFixed(2)}',
                            style: const TextStyle(fontSize: 11.5, fontFamily: 'monospace'),
                          ),
                        ),
                      if (trackers.isNotEmpty)
                        Chip(
                          visualDensity: VisualDensity.compact,
                          avatar: const Icon(Icons.visibility_off, size: 13, color: MailMasterTheme.safeGreen),
                          label: Text(
                            '${trackers.length} tracker(s) blocked',
                            style: const TextStyle(fontSize: 11.5),
                          ),
                        ),
                    ],
                  ),
                )
              : const SizedBox.shrink(),
        ),

        // Full-Screen Scrollable Content: Subject, From/To/Cc, Security Drawer, Images, Attachments, Body
        Expanded(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                SelectableText(
                  detail.subject.isEmpty ? '(No Subject)' : detail.subject,
                  style: TextStyle(
                    fontSize: prefs.readerSubjectSize,
                    fontWeight: FontWeight.w800,
                    height: 1.2,
                    letterSpacing: -0.2,
                    color: palette.textPrimary,
                  ),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Text('From: ', style: TextStyle(color: palette.textSecondary, fontSize: 12.5)),
                    Expanded(
                      child: SelectableText(
                        detail.fromDisplay.trim().isNotEmpty &&
                                detail.fromDisplay.toLowerCase() != detail.fromAddress.toLowerCase()
                            ? '${detail.fromDisplay} <${detail.fromAddress}>'
                            : detail.fromAddress,
                        style: TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 12.5,
                          color: palette.accent,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
                if (detail.toAddresses.isNotEmpty) ...[
                  const SizedBox(height: 2),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('To: ', style: TextStyle(color: palette.textSecondary, fontSize: 12)),
                      Expanded(
                        child: SelectableText(
                          detail.toAddresses.join(', '),
                          style: TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: palette.textSecondary),
                        ),
                      ),
                    ],
                  ),
                ],
                if (detail.ccAddresses.isNotEmpty) ...[
                  const SizedBox(height: 2),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('Cc: ', style: TextStyle(color: palette.textSecondary, fontSize: 12)),
                      Expanded(
                        child: SelectableText(
                          detail.ccAddresses.join(', '),
                          style: TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: palette.textSecondary),
                        ),
                      ),
                    ],
                  ),
                ],
                Divider(height: 20, color: palette.border),

                if (_showSecurityPanel) ...[
                  _buildSecurityPanel(context, auth, rspamd, findings, blockedRemotes.length),
                  const SizedBox(height: 10),
                ],

                // Remote Images Opt-In Control Banner
                if (blockedRemotes.isNotEmpty) ...[
                  _buildRemoteImageControlBanner(detail, blockedRemotes.length, trackers.length),
                  const SizedBox(height: 10),
                ],

                // Explicit Calendar Invite RSVP Card (Never auto-injected into calendar!)
                if (_calendarInvite != null) ...[
                  _buildCalendarInviteCard(_calendarInvite!, overall),
                  const SizedBox(height: 10),
                ],

                if (attachments.isNotEmpty) ...[
                  _buildAttachmentsPanel(context, attachments),
                  const SizedBox(height: 12),
                ],

                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: _renderMode == 'safe_ast'
                        ? _buildSafeAstBody(context, _safeAst ?? {}, prefs, palette)
                        : SelectableText(
                            detail.bodyText.isEmpty ? '(Empty body)' : detail.bodyText,
                            style: TextStyle(
                              height: 1.55,
                              fontSize: prefs.bodyFontSize,
                              color: palette.textPrimary,
                            ),
                          ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
        );
      },
    );
  }

  Widget _buildRemoteImageControlBanner(
    rust_api.MessageDetailDto detail,
    int blockedCount,
    int trackerCount,
  ) {
    if (_allowRemoteImages) {
      return Container(
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        decoration: BoxDecoration(
          color: MailMasterTheme.safeGreen.withValues(alpha: 0.12),
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: MailMasterTheme.safeGreen.withValues(alpha: 0.45)),
        ),
        child: Wrap(
          spacing: 8,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            const Icon(Icons.image_outlined, size: 17, color: MailMasterTheme.safeGreen),
            Text(
              'Remote images enabled for this message (proxied via cookie-free Rust CDR)${trackerCount > 0 ? ' • $trackerCount tracker pixel(s) still blocked' : ''}',
              style: const TextStyle(fontSize: 12.5, color: MailMasterTheme.safeGreen),
            ),
            if (!_senderTrustedForImages)
              TextButton(
                onPressed: () => _toggleAlwaysAllowSenderImages(true),
                child: const Text('Always Allow Sender'),
              )
            else
              TextButton(
                onPressed: () => _toggleAlwaysAllowSenderImages(false),
                child: const Text('Revoke Sender Auto-Load'),
              ),
          ],
        ),
      );
    }

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: MailMasterTheme.warnAmber.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: MailMasterTheme.warnAmber.withValues(alpha: 0.5)),
      ),
      child: Wrap(
        spacing: 10,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          const Icon(Icons.hide_image_outlined, size: 18, color: MailMasterTheme.warnAmber),
          Text(
            '$blockedCount remote image(s) blocked for privacy${trackerCount > 0 ? ' ($trackerCount tracking pixel(s) detected)' : ''}.',
            style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
          ),
          FilledButton.icon(
            onPressed: _allowImagesThisMessage,
            icon: const Icon(Icons.image_rounded, size: 16),
            label: const Text('Show Images'),
            style: FilledButton.styleFrom(visualDensity: VisualDensity.compact),
          ),
          OutlinedButton.icon(
            onPressed: () => _toggleAlwaysAllowSenderImages(true),
            icon: const Icon(Icons.verified_user_outlined, size: 15),
            label: Text('Always Allow ${detail.fromAddress}'),
            style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
          ),
        ],
      ),
    );
  }

  Widget _buildSecurityPanel(
    BuildContext context,
    Map<String, dynamic> auth,
    Map<String, dynamic>? rspamd,
    List<Map<String, dynamic>> findings,
    int blockedRemoteCount,
  ) {
    return Card(
      color: MailMasterTheme.surfaceElevated,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                _authChip('SPF', (auth['spf'] ?? 'none').toString()),
                _authChip('DKIM', (auth['dkim'] ?? 'none').toString()),
                _authChip('DMARC', (auth['dmarc'] ?? 'none').toString()),
                _authChip('ARC', (auth['arc'] ?? 'none').toString()),
                if (auth['trusted_boundary_matched'] == true)
                  const Chip(
                    visualDensity: VisualDensity.compact,
                    avatar: Icon(Icons.verified, size: 15, color: MailMasterTheme.safeGreen),
                    label: Text('Trusted MX Boundary', style: TextStyle(fontSize: 11)),
                  ),
                if (blockedRemoteCount > 0 && !_allowRemoteImages)
                  Chip(
                    visualDensity: VisualDensity.compact,
                    avatar: const Icon(Icons.block, size: 15, color: MailMasterTheme.warnAmber),
                    label: Text(
                      '$blockedRemoteCount remote image(s) blocked',
                      style: const TextStyle(fontSize: 11),
                    ),
                  ),
              ],
            ),
            if (rspamd != null && (rspamd['symbols'] as List<dynamic>? ?? []).isNotEmpty) ...[
              const SizedBox(height: 10),
              Text(
                'Mailcow Rspamd Symbols: ${(rspamd['symbols'] as List<dynamic>).join('  ')}',
                style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 11.5,
                  color: Colors.white70,
                ),
              ),
            ],
            if (findings.isNotEmpty) ...[
              const SizedBox(height: 10),
              ...findings.map((f) {
                final sev = (f['severity'] ?? 'low').toString();
                final c = MailMasterTheme.threatColor(sev);
                return Container(
                  margin: const EdgeInsets.only(bottom: 6),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: c.withValues(alpha: 0.12),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: c.withValues(alpha: 0.45)),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(MailMasterTheme.threatIcon(sev), size: 17, color: c),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              (f['title'] ?? '').toString(),
                              style: TextStyle(fontWeight: FontWeight.bold, color: c, fontSize: 13),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              (f['detail'] ?? '').toString(),
                              style: const TextStyle(fontSize: 12.5, color: Colors.white70),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                );
              }),
            ],
          ],
        ),
      ),
    );
  }

  Widget _authChip(String name, String verdict) {
    final color = verdict == 'pass'
        ? MailMasterTheme.safeGreen
        : (verdict == 'fail' ? MailMasterTheme.criticalRed : Colors.white54);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: color.withValues(alpha: 0.5)),
      ),
      child: Text(
        '$name: ${verdict.toUpperCase()}',
        style: TextStyle(
          color: color,
          fontFamily: 'monospace',
          fontWeight: FontWeight.bold,
          fontSize: 11,
        ),
      ),
    );
  }

  Widget _buildAttachmentsPanel(
    BuildContext context,
    List<Map<String, dynamic>> attachments,
  ) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.attach_file_rounded, size: 18, color: MailMasterTheme.accentCyan),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Attachments (${attachments.length}) — Encrypted Vault Isolated',
                    style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13.5),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            ...List.generate(attachments.length, (idx) {
              final att = attachments[idx];
              final risk = (att['risk_level'] ?? 'low').toString();
              final blocked = att['blocked_by_default'] == true;
              final canCdrPreview = att['can_safe_preview_cdr'] == true;
              final filename = (att['filename'] ?? 'unnamed').toString();
              final lowerName = filename.toLowerCase();
              final canTextPreview = !blocked &&
                  ['.txt', '.csv', '.json', '.log', '.md', '.xml', '.ics', '.vcf', '.yaml', '.yml']
                      .any(lowerName.endsWith);
              final c = MailMasterTheme.threatColor(blocked ? 'critical' : risk);
              final attFindings =
                  (att['findings'] as List<dynamic>? ?? []).map((e) => e.toString()).toList();
              final bytes = (att['size_bytes'] as num?)?.toInt() ?? 0;
              final sizeLabel = bytes >= 1024 * 1024
                  ? '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB'
                  : bytes >= 1024
                      ? '${(bytes / 1024).toStringAsFixed(1)} KB'
                      : '$bytes B';

              return Container(
                margin: const EdgeInsets.only(bottom: 8),
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: MailMasterTheme.surfaceElevated,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: c.withValues(alpha: 0.55)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(blocked ? Icons.gpp_bad : Icons.insert_drive_file_outlined, color: c, size: 18),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            filename,
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                        ),
                        Container(
                          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                          decoration: BoxDecoration(
                            color: c.withValues(alpha: 0.16),
                            borderRadius: BorderRadius.circular(6),
                          ),
                          child: Text(
                            blocked ? 'BLOCKED' : risk.toUpperCase(),
                            style: TextStyle(color: c, fontWeight: FontWeight.bold, fontSize: 11),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Declared: ${att['declared_mime']}  •  Magic: ${att['detected_mime'] ?? 'unknown'}  •  $sizeLabel',
                      style: const TextStyle(fontSize: 11.5, color: Colors.white60, fontFamily: 'monospace'),
                    ),
                    if (attFindings.isNotEmpty) ...[
                      const SizedBox(height: 6),
                      ...attFindings.map(
                        (f) => Text('• $f', style: TextStyle(fontSize: 12, color: c)),
                      ),
                    ],
                    const SizedBox(height: 10),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: [
                        if (canCdrPreview || canTextPreview)
                          FilledButton.icon(
                            onPressed: _busyAction ? null : () => _handlePreviewAttachment(idx, att),
                            icon: Icon(
                              canCdrPreview ? Icons.image_search_rounded : Icons.preview_rounded,
                              size: 16,
                            ),
                            label: Text(canCdrPreview ? 'Safe Preview (CDR)' : 'Preview'),
                            style: FilledButton.styleFrom(visualDensity: VisualDensity.compact),
                          ),
                        OutlinedButton.icon(
                          onPressed: _busyAction
                              ? null
                              : () => _handleOpenOrSaveAttachment(idx, att, openAfterExport: true),
                          icon: const Icon(Icons.open_in_new_rounded, size: 15),
                          label: Text(blocked ? 'Open (Risky)…' : 'Open'),
                          style: OutlinedButton.styleFrom(
                            visualDensity: VisualDensity.compact,
                            foregroundColor: blocked ? MailMasterTheme.criticalRed : null,
                          ),
                        ),
                        OutlinedButton.icon(
                          onPressed: _busyAction
                              ? null
                              : () => _handleOpenOrSaveAttachment(idx, att, openAfterExport: false),
                          icon: const Icon(Icons.download_rounded, size: 15),
                          label: const Text('Save Copy'),
                          style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                        ),
                      ],
                    ),
                  ],
                ),
              );
            }),
          ],
        ),
      ),
    );
  }

  Widget _buildSafeAstBody(
    BuildContext context,
    Map<String, dynamic> ast,
    UiPreferences prefs,
    MailMasterPalette palette,
  ) {
    final blocks = (ast['blocks'] as List<dynamic>? ?? []).cast<Map<String, dynamic>>();
    if (blocks.isEmpty) {
      return SelectableText(
        _detail?.bodyText ?? '',
        style: TextStyle(fontSize: prefs.bodyFontSize, height: 1.55, color: palette.textPrimary),
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: blocks.map((b) => _renderBlock(context, b, prefs, palette)).toList(),
    );
  }

  Widget _renderBlock(
    BuildContext context,
    Map<String, dynamic> block,
    UiPreferences prefs,
    MailMasterPalette palette,
  ) {
    final kind = (block['kind'] ?? '').toString();
    switch (kind) {
      case 'heading':
        final level = (block['level'] as num?)?.toInt() ?? 2;
        final headingSize = level == 1
            ? prefs.bodyFontSize * 1.45
            : (level == 2 ? prefs.bodyFontSize * 1.25 : prefs.bodyFontSize * 1.1);
        return Padding(
          padding: const EdgeInsets.only(bottom: 10),
          child: SelectableText(
            (block['text'] ?? '').toString(),
            style: TextStyle(
              fontSize: headingSize,
              fontWeight: FontWeight.bold,
              color: palette.textPrimary,
            ),
          ),
        );
      case 'paragraph':
        final runs = (block['runs'] as List<dynamic>? ?? []).cast<Map<String, dynamic>>();
        return Padding(
          padding: const EdgeInsets.only(bottom: 10),
          child: SelectableText.rich(
            TextSpan(
              style: TextStyle(fontSize: prefs.bodyFontSize, height: 1.55, color: palette.textPrimary),
              children: runs.map((r) {
                final text = (r['text'] ?? '').toString();
                final href = r['link_href'] as String?;
                final isLink = href != null && href.isNotEmpty;
                return TextSpan(
                  text: '$text ',
                  style: TextStyle(
                    fontWeight: r['bold'] == true ? FontWeight.bold : FontWeight.normal,
                    fontStyle: r['italic'] == true ? FontStyle.italic : FontStyle.normal,
                    fontFamily: r['code'] == true ? 'monospace' : null,
                    color: isLink ? palette.accent : null,
                    decoration: isLink ? TextDecoration.underline : null,
                  ),
                  recognizer: isLink
                      ? (TapGestureRecognizer()
                        ..onTap = () => LinkInterstitialDialog.inspectAndShow(
                              context,
                              visibleText: text,
                              rawHref: href,
                            ))
                      : null,
                );
              }).toList(),
            ),
          ),
        );
      case 'quote':
        final inner = (block['blocks'] as List<dynamic>? ?? []).cast<Map<String, dynamic>>();
        return Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.only(left: 12, top: 4, bottom: 4),
          decoration: BoxDecoration(
            border: Border(left: BorderSide(color: palette.accent, width: 3)),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: inner.map((child) => _renderBlock(context, child, prefs, palette)).toList(),
          ),
        );
      case 'list':
        final ordered = block['ordered'] == true;
        final items = (block['items'] as List<dynamic>? ?? []).map((e) => e.toString()).toList();
        return Padding(
          padding: const EdgeInsets.only(bottom: 10, left: 10),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: List.generate(
              items.length,
              (i) => Padding(
                padding: const EdgeInsets.only(bottom: 4),
                child: SelectableText(
                  '${ordered ? "${i + 1}." : "•"}  ${items[i]}',
                  style: TextStyle(fontSize: prefs.bodyFontSize, height: 1.45, color: palette.textPrimary),
                ),
              ),
            ),
          ),
        );
      case 'code_block':
        return Container(
          width: double.infinity,
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: palette.bg,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: palette.border),
          ),
          child: SelectableText(
            (block['text'] ?? '').toString(),
            style: TextStyle(
              fontFamily: 'monospace',
              fontSize: (prefs.bodyFontSize - 1.5).clamp(11.0, 20.0),
              color: palette.textPrimary,
            ),
          ),
        );
      case 'inline_image':
        final cid = (block['content_id'] ?? '').toString();
        final alt = (block['alt'] ?? 'Inline Image').toString();
        final declW = (block['width'] as num?)?.toDouble();
        final declH = (block['height'] as num?)?.toDouble();
        final linkHref = (block['link_href'] as String?)?.trim();
        final cached = _cidImageCache[cid];
        final err = _cidImageErrors[cid];
        if (cached == null && err == null && !_loadingCidIds.contains(cid)) {
          WidgetsBinding.instance.addPostFrameCallback((_) => _loadCidImage(cid));
        }
        if (cached != null) {
          return _buildRenderedImageWidget(
            context,
            bytes: cached,
            label: alt.isEmpty ? 'Inline Image' : alt,
            declaredWidth: declW,
            declaredHeight: declH,
            linkHref: linkHref,
            palette: palette,
          );
        }
        return Container(
          margin: const EdgeInsets.only(bottom: 8),
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: palette.surfaceElevated,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: palette.border),
          ),
          child: Row(
            children: [
              if (err == null)
                const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
              else
                const Icon(Icons.broken_image_outlined, size: 16, color: MailMasterTheme.warnAmber),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  err == null ? 'Loading inline image ($alt)…' : 'Inline image unavailable: $err',
                  style: TextStyle(fontSize: 12, color: palette.textSecondary),
                ),
              ),
            ],
          ),
        );
      case 'image_blocked':
        final isTracker = block['is_tracker'] == true;
        final url = (block['remote_url'] ?? '').toString();
        final alt = (block['alt'] ?? '').toString();
        final declW = (block['width'] as num?)?.toDouble();
        final declH = (block['height'] as num?)?.toDouble();
        final linkHref = (block['link_href'] as String?)?.trim();
        final allowed = (_allowRemoteImages && !isTracker) || _individuallyAllowedUrls.contains(url);

        if (allowed) {
          final cached = _remoteImageCache[url];
          final err = _remoteImageErrors[url];
          if (cached == null && err == null && !_loadingRemoteUrls.contains(url)) {
            WidgetsBinding.instance.addPostFrameCallback((_) => _loadRemoteImage(url));
          }
          if (cached != null) {
            return _buildRenderedImageWidget(
              context,
              bytes: cached,
              label: alt.isNotEmpty ? alt : url,
              declaredWidth: declW,
              declaredHeight: declH,
              linkHref: linkHref,
              palette: palette,
            );
          }
          return Container(
            margin: const EdgeInsets.only(bottom: 8),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            decoration: BoxDecoration(
              color: palette.surfaceElevated,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: palette.border),
            ),
            child: Row(
              children: [
                if (err == null)
                  const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                else
                  const Icon(Icons.broken_image_outlined, size: 16, color: MailMasterTheme.warnAmber),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    err == null
                        ? 'Loading via Rust Safe Image CDR…'
                        : '${alt.isNotEmpty ? "[$alt] " : ""}Could not render image: $err',
                    style: TextStyle(fontSize: 12, color: palette.textSecondary),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                if (err != null)
                  TextButton(
                    onPressed: () {
                      setState(() => _remoteImageErrors.remove(url));
                      _loadRemoteImage(url);
                    },
                    child: const Text('Retry'),
                  ),
              ],
            ),
          );
        }

        return Container(
          margin: const EdgeInsets.only(bottom: 8),
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
          decoration: BoxDecoration(
            color: (isTracker ? MailMasterTheme.criticalRed : MailMasterTheme.warnAmber)
                .withValues(alpha: 0.12),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(
              color: (isTracker ? MailMasterTheme.criticalRed : MailMasterTheme.warnAmber)
                  .withValues(alpha: 0.4),
            ),
          ),
          child: Row(
            children: [
              Icon(
                isTracker ? Icons.visibility_off : Icons.hide_image_outlined,
                size: 16,
                color: isTracker ? MailMasterTheme.criticalRed : MailMasterTheme.warnAmber,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  isTracker
                      ? 'Blocked Tracking Pixel: $url'
                      : 'Blocked Remote Image${alt.isNotEmpty ? " ($alt)" : ""}: $url',
                  style: TextStyle(fontSize: 11.5, fontFamily: 'monospace', color: palette.textPrimary),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              const SizedBox(width: 6),
              TextButton(
                onPressed: () {
                  setState(() => _individuallyAllowedUrls.add(url));
                  _loadRemoteImage(url);
                },
                child: Text(isTracker ? 'Load Anyway' : 'Load Image'),
              ),
            ],
          ),
        );
      case 'divider':
        return const Padding(
          padding: EdgeInsets.symmetric(vertical: 8),
          child: Divider(),
        );
      default:
        return const SizedBox.shrink();
    }
  }

  Widget _buildRenderedImageWidget(
    BuildContext context, {
    required Uint8List bytes,
    required String label,
    required double? declaredWidth,
    required double? declaredHeight,
    required String? linkHref,
    required MailMasterPalette palette,
  }) {
    final maxW = (declaredWidth != null && declaredWidth >= 16 && declaredWidth <= 1200)
        ? declaredWidth
        : double.infinity;
    final maxH = (declaredHeight != null && declaredHeight >= 16 && declaredHeight <= 800)
        ? declaredHeight
        : 520.0;
    final hasLink = linkHref != null && linkHref.isNotEmpty;

    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          InkWell(
            borderRadius: BorderRadius.circular(8),
            onTap: () => _showZoomableImage(bytes, label),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(8),
              child: ConstrainedBox(
                constraints: BoxConstraints(maxWidth: maxW, maxHeight: maxH),
                child: Image.memory(
                  bytes,
                  fit: BoxFit.contain,
                  errorBuilder: (_, _, _) => Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: palette.surfaceElevated,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: palette.border),
                    ),
                    child: Text(
                      'Image decoded empty ($label)',
                      style: TextStyle(fontSize: 12, color: palette.textSecondary),
                    ),
                  ),
                ),
              ),
            ),
          ),
          if (hasLink) ...[
            const SizedBox(height: 4),
            InkWell(
              borderRadius: BorderRadius.circular(6),
              onTap: () => LinkInterstitialDialog.inspectAndShow(
                context,
                visibleText: label,
                rawHref: linkHref,
              ),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(Icons.link_rounded, size: 13, color: palette.accent),
                    const SizedBox(width: 4),
                    Flexible(
                      child: Text(
                        label.isNotEmpty && !label.startsWith('http') ? 'Open link: $label' : linkHref,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: palette.accent,
                          decoration: TextDecoration.underline,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
