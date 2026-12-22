import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;
import 'rich_html_editor.dart';

const int _maxAttachmentCount = 25;
const int _maxSingleAttachmentBytes = 25 * 1024 * 1024;
const int _maxTotalAttachmentBytes = 25 * 1024 * 1024;
const int _maxInlinePreviewLoadBytes = 8 * 1024 * 1024;

typedef ComposeSendCallback = Future<String> Function({
  required String accountId,
  required List<String> toAddresses,
  required List<String> ccAddresses,
  required List<String> bccAddresses,
  required String subject,
  required String bodyPlain,
  String? bodyHtml,
  String? replyToMessageId,
  String? fromAddressOverride,
  String? fromNameOverride,
  List<rust_api.OutgoingAttachmentInputDto>? attachments,
  String? draftId,
});

typedef ComposeSaveDraftCallback = Future<rust_api.ComposeDraftDto> Function({
  String? draftId,
  required String accountId,
  String? fromAddress,
  String? fromName,
  required List<String> toAddresses,
  required List<String> ccAddresses,
  required List<String> bccAddresses,
  required String subject,
  required String bodyPlain,
  String? bodyHtml,
  String? replyToMessageId,
  List<rust_api.OutgoingAttachmentInputDto>? attachments,
  required bool syncToImap,
});

typedef ComposeDeleteDraftCallback = Future<bool> Function({
  required String draftId,
  required bool deleteFromImap,
});

typedef ComposePickAttachmentsCallback = Future<List<rust_api.OutgoingAttachmentInputDto>> Function(
  String mode,
);

class _PendingAttachment {
  final String localId;
  final String filename;
  final String? filePath;
  final Uint8List? bytes;
  final String? blobId;
  final String contentType;
  final int sizeBytes;
  final bool inline;
  final Uint8List? previewBytes;

  const _PendingAttachment({
    required this.localId,
    required this.filename,
    this.filePath,
    this.bytes,
    this.blobId,
    required this.contentType,
    required this.sizeBytes,
    required this.inline,
    this.previewBytes,
  });

  bool get isInlineImageCandidate {
    final ct = contentType.toLowerCase();
    if (ct == 'image/png' ||
        ct == 'image/jpeg' ||
        ct == 'image/gif' ||
        ct == 'image/webp' ||
        ct == 'image/bmp') {
      return true;
    }
    final lower = filename.toLowerCase();
    return lower.endsWith('.png') ||
        lower.endsWith('.jpg') ||
        lower.endsWith('.jpeg') ||
        lower.endsWith('.gif') ||
        lower.endsWith('.webp') ||
        lower.endsWith('.bmp');
  }

  _PendingAttachment copyWith({
    String? blobId,
    String? contentType,
    int? sizeBytes,
    bool? inline,
    Uint8List? previewBytes,
    bool clearTransientBytes = false,
  }) {
    return _PendingAttachment(
      localId: localId,
      filename: filename,
      filePath: filePath,
      bytes: clearTransientBytes ? null : bytes,
      blobId: blobId ?? this.blobId,
      contentType: contentType ?? this.contentType,
      sizeBytes: sizeBytes ?? this.sizeBytes,
      inline: inline ?? this.inline,
      previewBytes: previewBytes ?? this.previewBytes,
    );
  }

  rust_api.OutgoingAttachmentInputDto toDto() {
    return rust_api.OutgoingAttachmentInputDto(
      filename: filename,
      filePath: blobId != null ? null : filePath,
      bytes: blobId != null ? null : bytes,
      blobId: blobId,
      contentType: contentType,
      inline: inline && isInlineImageCandidate,
    );
  }
}

String _inferMimeFromFilename(String filename) {
  final lower = filename.toLowerCase();
  if (lower.endsWith('.png')) return 'image/png';
  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
  if (lower.endsWith('.gif')) return 'image/gif';
  if (lower.endsWith('.webp')) return 'image/webp';
  if (lower.endsWith('.bmp')) return 'image/bmp';
  if (lower.endsWith('.heic')) return 'image/heic';
  if (lower.endsWith('.svg')) return 'image/svg+xml';
  if (lower.endsWith('.mp4')) return 'video/mp4';
  if (lower.endsWith('.mov')) return 'video/quicktime';
  if (lower.endsWith('.webm')) return 'video/webm';
  if (lower.endsWith('.mp3')) return 'audio/mpeg';
  if (lower.endsWith('.wav')) return 'audio/wav';
  if (lower.endsWith('.m4a')) return 'audio/mp4';
  if (lower.endsWith('.ogg')) return 'audio/ogg';
  if (lower.endsWith('.pdf')) return 'application/pdf';
  if (lower.endsWith('.zip')) return 'application/zip';
  if (lower.endsWith('.txt') || lower.endsWith('.log')) return 'text/plain';
  if (lower.endsWith('.csv')) return 'text/csv';
  if (lower.endsWith('.json')) return 'application/json';
  if (lower.endsWith('.doc') || lower.endsWith('.docx')) {
    return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  }
  if (lower.endsWith('.xls') || lower.endsWith('.xlsx')) {
    return 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
  }
  if (lower.endsWith('.ppt') || lower.endsWith('.pptx')) {
    return 'application/vnd.openxmlformats-officedocument.presentationml.presentation';
  }
  return 'application/octet-stream';
}

String _formatAttachmentBytes(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
}

IconData _iconForAttachment(_PendingAttachment att) {
  final ct = att.contentType.toLowerCase();
  if (ct.startsWith('image/')) return Icons.image_outlined;
  if (ct.startsWith('video/')) return Icons.videocam_outlined;
  if (ct.startsWith('audio/')) return Icons.audiotrack_rounded;
  if (ct == 'application/pdf') return Icons.picture_as_pdf_outlined;
  if (ct.contains('zip') || ct.contains('archive') || ct.contains('tar') || ct.contains('gzip')) {
    return Icons.folder_zip_outlined;
  }
  if (ct.contains('spreadsheet') || ct.contains('csv')) return Icons.table_chart_outlined;
  if (ct.startsWith('text/') || ct.contains('json') || ct.contains('wordprocessing')) {
    return Icons.description_outlined;
  }
  return Icons.attach_file_rounded;
}

class _ComposeSenderOption {
  final rust_api.AccountDto account;
  final String address;
  final bool isAlias;
  final bool isBurner;
  final String? badge;

  const _ComposeSenderOption({
    required this.account,
    required this.address,
    required this.isAlias,
    required this.isBurner,
    this.badge,
  });

  String get optionKey => '${account.id}::${address.toLowerCase()}';
}

/// Full-featured Rich Text & HTML Email Composer.
///
/// Features:
/// - Zero-WebView native WYSIWYG formatting toolbar (Undo/Redo, H1–H3, Font Family,
///   Font Size, Bold, Italic, Underline, Strikethrough, Text Color, Highlight, Alignment,
///   Bulleted/Numbered Lists, Blockquote, Code Block, Hyperlinks, Tables, Dividers, Clear).
/// - Synchronized HTML Source mode for direct HTML editing/pasting.
/// - Live Safe Preview tab backed by Rust `ammonia` HTML sanitization + plain-text fallback.
/// - Cross-platform file, photo/video media, and inline CID image attachments (`multipart/mixed`
///   & `multipart/related`), plus debounced encrypted SQLCipher & IMAP `\Drafts` auto-saving.
/// - Sends authentic RFC 2046 `multipart/alternative` (HTML + Plain Text) with To/Cc/Bcc
///   and optional Mailcow burner (`spamalias`) or permanent alias `From` identities.
class ComposeDialog extends StatefulWidget {
  final rust_api.AccountDto account;
  final List<rust_api.AccountDto> accounts;
  final String? initialFromAddress;
  final List<Map<String, dynamic>>? initialAliases;
  final rust_api.ComposeDraftDto? initialDraft;
  final Future<List<Map<String, dynamic>>> Function(String accountId)? loadAliasesOverride;
  final ComposeSendCallback? sendEmailOverride;
  final ComposePickAttachmentsCallback? pickAttachmentsOverride;
  final ComposeSaveDraftCallback? saveDraftOverride;
  final ComposeDeleteDraftCallback? deleteDraftOverride;
  final Duration autoSaveDebounce;
  final Duration imapDraftSyncInterval;
  final String? initialTo;
  final String? initialCc;
  final String? initialSubject;
  final String? initialBodyPlain;
  final String? replyToMessageId;

  const ComposeDialog({
    super.key,
    required this.account,
    this.accounts = const [],
    this.initialFromAddress,
    this.initialAliases,
    this.initialDraft,
    this.loadAliasesOverride,
    this.sendEmailOverride,
    this.pickAttachmentsOverride,
    this.saveDraftOverride,
    this.deleteDraftOverride,
    this.autoSaveDebounce = const Duration(milliseconds: 1500),
    this.imapDraftSyncInterval = const Duration(seconds: 15),
    this.initialTo,
    this.initialCc,
    this.initialSubject,
    this.initialBodyPlain,
    this.replyToMessageId,
  });

  @override
  State<ComposeDialog> createState() => _ComposeDialogState();
}

enum _EditorTab { rich, htmlSource, preview }

class _ComposeDialogState extends State<ComposeDialog> {
  late rust_api.AccountDto _selectedAccount;
  late String _selectedSenderKey;
  final Map<String, List<Map<String, dynamic>>> _aliasesByAccountId = {};
  late final TextEditingController _toCtrl;
  final _ccCtrl = TextEditingController();
  final _bccCtrl = TextEditingController();
  late final TextEditingController _subjectCtrl;
  late final RichHtmlEditorController _richCtrl;
  final _htmlSourceCtrl = TextEditingController();
  final _editorFocusNode = FocusNode();

  _EditorTab _activeTab = _EditorTab.rich;
  bool _showCcBcc = false;
  bool _htmlSourceModified = false;
  bool _sending = false;
  String? _error;

  // Outgoing attachments & inline CID photos
  final List<_PendingAttachment> _attachments = [];
  int _attachmentSeq = 0;

  // Automatic encrypted draft + IMAP \Drafts sync state
  String? _draftId;
  String? _replyToMessageId;
  bool _draftDirty = false;
  bool _imapSyncDirty = false;
  bool _savingDraft = false;
  bool _suppressDirtyTracking = false;
  DateTime? _lastSavedAt;
  bool _lastSaveSyncedImap = false;
  Timer? _autoSaveTimer;
  Timer? _imapSyncTimer;
  Future<bool>? _inFlightSave;
  int _draftMutationSeq = 0;
  String _lastRichText = '';
  String _lastRichHtml = '';

  Map<String, dynamic>? _previewData;
  bool _loadingPreview = false;

  // Outlook-style recipient autocomplete state (Saved + Synced Remembered Contacts)
  TextEditingController? _activeRecipientCtrl;
  List<rust_api.ContactSuggestionDto> _recipientSuggestions = [];
  Timer? _autocompleteDebounce;

  static const List<(String, Color?)> _textColors = [
    ('Default', null),
    ('White', Color(0xFFFFFFFF)),
    ('Cyan', Color(0xFF22D3EE)),
    ('Blue', Color(0xFF38BDF8)),
    ('Green', Color(0xFF34D399)),
    ('Amber', Color(0xFFFBBF24)),
    ('Orange', Color(0xFFFB923C)),
    ('Red', Color(0xFFF87171)),
    ('Purple', Color(0xFFC084FC)),
    ('Slate', Color(0xFF94A3B8)),
  ];

  static const List<(String, Color?)> _highlightColors = [
    ('None', null),
    ('Yellow', Color(0x66FACC15)),
    ('Cyan', Color(0x5522D3EE)),
    ('Green', Color(0x5534D399)),
    ('Pink', Color(0x55F472B6)),
    ('Orange', Color(0x55FB923C)),
  ];

  @override
  void initState() {
    super.initState();
    _suppressDirtyTracking = true;
    final draft = widget.initialDraft;

    _selectedAccount = widget.account;
    if (draft != null && widget.accounts.isNotEmpty) {
      for (final acc in widget.accounts) {
        if (acc.id == draft.accountId) {
          _selectedAccount = acc;
          break;
        }
      }
    }

    if (widget.initialAliases != null && widget.initialAliases!.isNotEmpty) {
      _aliasesByAccountId[widget.account.id] = List<Map<String, dynamic>>.from(widget.initialAliases!);
    }

    final cleanInitFrom = (draft?.fromAddress ?? widget.initialFromAddress)?.trim() ?? '';
    _selectedSenderKey = cleanInitFrom.isNotEmpty
        ? '${_selectedAccount.id}::${cleanInitFrom.toLowerCase()}'
        : '${_selectedAccount.id}::${_selectedAccount.email.trim().toLowerCase()}';

    _draftId = draft?.id;
    _replyToMessageId = draft?.replyToMessageId ?? widget.replyToMessageId;

    // Strictly blank on fresh compose; only populated when replying/forwarding or resuming a saved draft.
    final initTo = draft != null ? draft.toAddresses.join(', ') : (widget.initialTo ?? '');
    final initCc = draft != null ? draft.ccAddresses.join(', ') : (widget.initialCc ?? '');
    final initBcc = draft != null ? draft.bccAddresses.join(', ') : '';
    final initSubject = draft != null ? draft.subject : (widget.initialSubject ?? '');
    final initBodyPlain = draft != null ? draft.bodyPlain : (widget.initialBodyPlain ?? '');

    _toCtrl = TextEditingController(text: initTo);
    if (initCc.trim().isNotEmpty) {
      _ccCtrl.text = initCc;
      _showCcBcc = true;
    }
    if (initBcc.trim().isNotEmpty) {
      _bccCtrl.text = initBcc;
      _showCcBcc = true;
    }
    _subjectCtrl = TextEditingController(text: initSubject);
    _richCtrl = RichHtmlEditorController(initialText: initBodyPlain);
    if (draft?.bodyHtml != null && draft!.bodyHtml!.trim().isNotEmpty) {
      _richCtrl.loadHtml(draft.bodyHtml!);
      _htmlSourceCtrl.text = draft.bodyHtml!;
    }
    _lastRichText = _richCtrl.text;
    _lastRichHtml = _richCtrl.hasRichFormatting ? _richCtrl.toHtml() : '';

    if (draft != null) {
      _lastSavedAt = DateTime.fromMillisecondsSinceEpoch(draft.updatedAt.toInt() * 1000);
      _lastSaveSyncedImap = draft.imapUid != null || (draft.imapMessageId ?? '').isNotEmpty;
      for (final a in draft.attachments) {
        final item = _PendingAttachment(
          localId: 'att-${++_attachmentSeq}',
          filename: a.filename,
          blobId: a.blobId,
          contentType: a.contentType,
          sizeBytes: a.sizeBytes.toInt(),
          inline: a.inline,
        );
        _attachments.add(item);
        if (item.isInlineImageCandidate) {
          _hydrateDraftAttachmentPreview(item);
        }
      }
    }

    _toCtrl.addListener(_onEnvelopeFieldChanged);
    _ccCtrl.addListener(_onEnvelopeFieldChanged);
    _bccCtrl.addListener(_onEnvelopeFieldChanged);
    _subjectCtrl.addListener(_onEnvelopeFieldChanged);
    _richCtrl.addListener(_onRichChanged);
    _suppressDirtyTracking = false;

    if (widget.imapDraftSyncInterval > Duration.zero) {
      _imapSyncTimer = Timer.periodic(widget.imapDraftSyncInterval, (_) {
        if (!mounted || _sending || _savingDraft || !_imapSyncDirty || !_hasDraftContent) return;
        unawaited(_saveDraft(syncToImap: true, silent: true));
      });
    }

    _loadAliasesForAvailableAccounts();
  }

  bool _canFetchAliases(rust_api.AccountDto acc) {
    if (widget.loadAliasesOverride != null) return true;
    if (acc.hasMailcowApiKey) return true;
    final hasBase = (acc.mailcowBaseUrl ?? '').trim().isNotEmpty || acc.accountKind == 'mailcow';
    return hasBase && acc.authMethod == 'oauth2' && acc.hasOauthTokens;
  }

  Future<void> _loadAliasesForAvailableAccounts() async {
    final targets = _availableAccounts.where(_canFetchAliases).toList();
    if (targets.isEmpty) return;
    for (final acc in targets) {
      try {
        final List<Map<String, dynamic>> fetched;
        if (widget.loadAliasesOverride != null) {
          fetched = await widget.loadAliasesOverride!(acc.id);
        } else {
          final raw = await rust_api.mailcowListAliasesJson(accountId: acc.id);
          fetched = (jsonDecode(raw) as List<dynamic>).cast<Map<String, dynamic>>();
        }
        if (!mounted) return;
        setState(() {
          _aliasesByAccountId[acc.id] = fetched;
        });
      } catch (_) {
        // Non-blocking: Compose continues cleanly with primary account identity if offline/unavailable.
      }
    }
  }

  List<_ComposeSenderOption> get _senderOptions {
    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final options = <_ComposeSenderOption>[];
    final seenKeys = <String>{};

    for (final acc in _availableAccounts) {
      final primaryAddr = acc.email.trim();
      final primaryOpt = _ComposeSenderOption(
        account: acc,
        address: primaryAddr,
        isAlias: false,
        isBurner: false,
      );
      if (seenKeys.add(primaryOpt.optionKey)) {
        options.add(primaryOpt);
      }

      final aliases = _aliasesByAccountId[acc.id] ?? const [];
      for (final a in aliases) {
        final addr = (a['address'] ?? '').toString().trim();
        if (addr.isEmpty || !addr.contains('@') || addr.startsWith('@')) continue;
        if (addr.toLowerCase() == primaryAddr.toLowerCase()) continue;

        final activeRaw = a['active'];
        if (activeRaw == false || activeRaw == 0) continue;

        final senderAllowedRaw = a['sender_allowed'];
        if (senderAllowedRaw == false || senderAllowedRaw == 0) continue;

        final isTemp = a['is_temp'] == true;
        final isPermanent = a['permanent'] == true || a['permanent'] == 1;
        final validityRaw = a['validity'];
        if (isTemp && !isPermanent && validityRaw is num && validityRaw > 0 && validityRaw.toInt() <= nowSecs) {
          continue;
        }

        final badge = isTemp
            ? (isPermanent ? 'Burner · Perm' : 'Burner')
            : 'Alias';
        final opt = _ComposeSenderOption(
          account: acc,
          address: addr,
          isAlias: true,
          isBurner: isTemp,
          badge: badge,
        );
        if (seenKeys.add(opt.optionKey)) {
          options.add(opt);
        }
      }
    }

    // Preserve explicit initialFromAddress or resumed draft fromAddress while aliases finish loading.
    final cleanInitFrom = (widget.initialDraft?.fromAddress ?? widget.initialFromAddress)?.trim() ?? '';
    if (cleanInitFrom.isNotEmpty && cleanInitFrom.contains('@')) {
      final fallbackKey = '${_selectedAccount.id}::${cleanInitFrom.toLowerCase()}';
      if (!seenKeys.contains(fallbackKey)) {
        options.add(
          _ComposeSenderOption(
            account: _selectedAccount,
            address: cleanInitFrom,
            isAlias: true,
            isBurner: true,
            badge: 'Burner / Alias',
          ),
        );
      }
    }

    return options;
  }

  _ComposeSenderOption get _selectedSender {
    final opts = _senderOptions;
    for (final opt in opts) {
      if (opt.optionKey == _selectedSenderKey) return opt;
    }
    return opts.first;
  }

  bool get _hasDraftContent {
    if (_attachments.isNotEmpty) return true;
    if (_toCtrl.text.trim().isNotEmpty) return true;
    if (_ccCtrl.text.trim().isNotEmpty) return true;
    if (_bccCtrl.text.trim().isNotEmpty) return true;
    if (_subjectCtrl.text.trim().isNotEmpty) return true;
    if (_richCtrl.text.trim().isNotEmpty) return true;
    if (_htmlSourceModified && _htmlSourceCtrl.text.trim().isNotEmpty) return true;
    return false;
  }

  int get _totalAttachmentBytes =>
      _attachments.fold<int>(0, (sum, item) => sum + item.sizeBytes);

  bool get _hasInlineAttachments =>
      _attachments.any((a) => a.inline && a.isInlineImageCandidate);

  void _onEnvelopeFieldChanged() {
    if (_suppressDirtyTracking) return;
    _markDraftDirty();
  }

  void _onRichChanged() {
    if (!mounted) return;
    final curText = _richCtrl.text;
    final curHtml = _richCtrl.hasRichFormatting ? _richCtrl.toHtml() : '';
    final contentChanged = curText != _lastRichText || curHtml != _lastRichHtml;
    _lastRichText = curText;
    _lastRichHtml = curHtml;
    setState(() {});
    if (!_suppressDirtyTracking && contentChanged) {
      _markDraftDirty();
    }
  }

  void _markDraftDirty() {
    if (_suppressDirtyTracking || _sending) return;
    _draftMutationSeq++;
    _draftDirty = true;
    _imapSyncDirty = true;
    _autoSaveTimer?.cancel();
    if (!_hasDraftContent && _draftId == null) return;
    if (widget.autoSaveDebounce <= Duration.zero) {
      unawaited(_saveDraft(syncToImap: false, silent: true));
      return;
    }
    _autoSaveTimer = Timer(widget.autoSaveDebounce, () {
      if (!mounted || _sending || !_hasDraftContent) return;
      unawaited(_saveDraft(syncToImap: false, silent: true));
    });
  }

  Future<void> _hydrateDraftAttachmentPreview(_PendingAttachment item) async {
    final blobId = item.blobId;
    if (blobId == null || item.sizeBytes > _maxInlinePreviewLoadBytes) return;
    try {
      final raw = await rust_api.readDraftAttachmentBytes(blobId: blobId);
      if (!mounted) return;
      final idx = _attachments.indexWhere((a) => a.localId == item.localId);
      if (idx < 0) return;
      setState(() {
        _attachments[idx] = _attachments[idx].copyWith(previewBytes: raw);
      });
    } catch (_) {
      // Non-blocking: attachment still displays cleanly with an image icon fallback.
    }
  }

  Future<bool> _saveDraft({required bool syncToImap, bool silent = true}) async {
    if (_sending) return false;
    if (!_hasDraftContent) return false;
    if (_inFlightSave != null) {
      await _inFlightSave;
      if (!mounted || _sending) return false;
      if (!_draftDirty && (!syncToImap || !_imapSyncDirty)) return true;
    }

    final saveFuture = _performSaveDraft(syncToImap: syncToImap, silent: silent);
    _inFlightSave = saveFuture;
    try {
      return await saveFuture;
    } finally {
      if (identical(_inFlightSave, saveFuture)) {
        _inFlightSave = null;
      }
    }
  }

  Future<bool> _performSaveDraft({required bool syncToImap, required bool silent}) async {
    final startSeq = _draftMutationSeq;
    final snapshotAttachmentIds = _attachments.map((a) => a.localId).toList();
    final attachmentDtos = _attachments.map((a) => a.toDto()).toList();
    final sender = _selectedSender;
    final fromAddress = sender.isAlias ? sender.address : null;
    final fromName = sender.isBurner ? '' : null;
    final htmlPayload = _outgoingHtmlPayload();
    final plainPayload = _currentPlainPayload();

    if (mounted) {
      setState(() => _savingDraft = true);
    }

    try {
      final saveFn = widget.saveDraftOverride ?? rust_api.saveComposeDraft;
      final saved = await saveFn(
        draftId: _draftId,
        accountId: sender.account.id,
        fromAddress: fromAddress,
        fromName: fromName,
        toAddresses: _parseAddressList(_toCtrl.text),
        ccAddresses: _parseAddressList(_ccCtrl.text),
        bccAddresses: _parseAddressList(_bccCtrl.text),
        subject: _subjectCtrl.text.trim(),
        bodyPlain: plainPayload,
        bodyHtml: htmlPayload,
        replyToMessageId: _replyToMessageId,
        attachments: attachmentDtos,
        syncToImap: syncToImap,
      );
      if (!mounted) return true;
      setState(() {
        _draftId = saved.id;
        _savingDraft = false;
        _lastSavedAt = DateTime.fromMillisecondsSinceEpoch(saved.updatedAt.toInt() * 1000);
        if (syncToImap || saved.imapUid != null || (saved.imapMessageId ?? '').isNotEmpty) {
          _lastSaveSyncedImap = true;
        }
        // Adopt sealed EncryptedBlobVault blob IDs so subsequent auto-saves and Send avoid re-copying bytes.
        if (saved.attachments.length == snapshotAttachmentIds.length) {
          for (var i = 0; i < snapshotAttachmentIds.length; i++) {
            final localId = snapshotAttachmentIds[i];
            final idx = _attachments.indexWhere((a) => a.localId == localId);
            if (idx >= 0) {
              final savedAtt = saved.attachments[i];
              _attachments[idx] = _attachments[idx].copyWith(
                blobId: savedAtt.blobId,
                contentType: savedAtt.contentType,
                sizeBytes: savedAtt.sizeBytes.toInt(),
                inline: savedAtt.inline,
                clearTransientBytes: true,
              );
            }
          }
        }
        if (_draftMutationSeq == startSeq) {
          _draftDirty = false;
          if (syncToImap) {
            _imapSyncDirty = false;
          }
        }
      });
      return true;
    } catch (e) {
      if (!mounted) return false;
      setState(() {
        _savingDraft = false;
        if (!silent) {
          _error = 'Draft save failed: $e';
        }
      });
      return false;
    }
  }

  Future<void> _discardDraftAndClose({bool confirmFirst = false}) async {
    if (_sending) return;
    if (confirmFirst) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: MailMasterTheme.surfaceDark,
          title: const Text('Discard Draft?'),
          content: const Text(
            'This removes the draft and securely shreds any attached draft files from MailMaster and IMAP Drafts.',
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Keep Editing')),
            FilledButton(
              style: FilledButton.styleFrom(backgroundColor: MailMasterTheme.criticalRed),
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('Discard Draft'),
            ),
          ],
        ),
      );
      if (confirmed != true || !mounted) return;
    }

    _autoSaveTimer?.cancel();
    _imapSyncTimer?.cancel();
    if (_inFlightSave != null) {
      await _inFlightSave;
    }
    final existingId = _draftId;
    if (existingId != null) {
      try {
        final delFn = widget.deleteDraftOverride ?? rust_api.deleteComposeDraft;
        await delFn(draftId: existingId, deleteFromImap: true);
      } catch (_) {}
    }
    if (!mounted) return;
    Navigator.of(context).pop();
  }

  Future<void> _handleCloseRequested() async {
    if (_sending) return;
    if (!_hasDraftContent && _draftId == null) {
      Navigator.of(context).pop();
      return;
    }

    final action = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: MailMasterTheme.surfaceDark,
        title: const Text('Save Draft Before Closing?'),
        content: Text(
          _draftId != null
              ? 'Your message is automatically saved as an encrypted draft. Sync it to IMAP Drafts before closing, or discard it permanently?'
              : 'Save this unsent message to your encrypted Drafts folder so you can finish it later?',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, 'keep'),
            child: const Text('Keep Editing'),
          ),
          TextButton(
            style: TextButton.styleFrom(foregroundColor: MailMasterTheme.criticalRed),
            onPressed: () => Navigator.pop(ctx, 'discard'),
            child: const Text('Discard Draft'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, 'save'),
            child: const Text('Save Draft & Close'),
          ),
        ],
      ),
    );

    if (!mounted || action == null || action == 'keep') return;
    if (action == 'discard') {
      await _discardDraftAndClose(confirmFirst: false);
      return;
    }
    if (action == 'save') {
      _autoSaveTimer?.cancel();
      _imapSyncTimer?.cancel();
      await _saveDraft(syncToImap: true, silent: true);
      if (!mounted) return;
      Navigator.of(context).pop();
    }
  }

  Future<void> _pickAttachments(String mode) async {
    if (_sending) return;
    setState(() => _error = null);
    final forceInline = mode == 'inline_image';

    try {
      final additions = <_PendingAttachment>[];
      var runningCount = _attachments.length;
      var runningBytes = _totalAttachmentBytes;
      final skippedReasons = <String>[];

      if (widget.pickAttachmentsOverride != null) {
        final picked = await widget.pickAttachmentsOverride!(mode);
        for (final dto in picked) {
          if (runningCount >= _maxAttachmentCount) {
            skippedReasons.add('Maximum $_maxAttachmentCount attachments reached.');
            break;
          }
          var size = dto.bytes?.length ?? 0;
          if (size == 0 && dto.filePath != null && dto.filePath!.isNotEmpty) {
            final f = File(dto.filePath!);
            if (f.existsSync()) {
              size = f.lengthSync();
            }
          }
          if (size > _maxSingleAttachmentBytes) {
            skippedReasons.add('${dto.filename} exceeds 25 MB limit.');
            continue;
          }
          if (runningBytes + size > _maxTotalAttachmentBytes) {
            skippedReasons.add('${dto.filename} exceeds 25 MB total attachment limit.');
            continue;
          }
          final ct = (dto.contentType ?? '').trim().isNotEmpty
              ? dto.contentType!.trim()
              : _inferMimeFromFilename(dto.filename);
          final candidate = _PendingAttachment(
            localId: 'att-${++_attachmentSeq}',
            filename: dto.filename,
            filePath: dto.filePath,
            bytes: dto.bytes,
            blobId: dto.blobId,
            contentType: ct,
            sizeBytes: size,
            inline: forceInline || dto.inline,
            previewBytes: dto.bytes,
          );
          additions.add(
            candidate.copyWith(inline: candidate.inline && candidate.isInlineImageCandidate),
          );
          runningCount++;
          runningBytes += size;
        }
      } else {
        final fileType = switch (mode) {
          'media' => FileType.media,
          'inline_image' => FileType.image,
          _ => FileType.any,
        };
        final dialogTitle = switch (mode) {
          'media' => 'Attach Photos or Videos',
          'inline_image' => 'Insert Inline Photo',
          _ => 'Attach Files',
        };
        final pickedFiles = await FilePicker.pickFiles(
          dialogTitle: dialogTitle,
          type: fileType,
        );
        if (!mounted || pickedFiles.isEmpty) return;

        for (final pf in pickedFiles) {
          if (runningCount >= _maxAttachmentCount) {
            skippedReasons.add('Maximum $_maxAttachmentCount attachments reached.');
            break;
          }
          final diskPath = pf.path;
          final hasDiskFile = diskPath != null && diskPath.isNotEmpty && File(diskPath).existsSync();
          int? size = pf.lengthSync();
          size ??= hasDiskFile ? File(diskPath).lengthSync() : await pf.length();
          if (size != null && size > _maxSingleAttachmentBytes) {
            skippedReasons.add('${pf.name} exceeds 25 MB limit.');
            continue;
          }
          if (size != null && runningBytes + size > _maxTotalAttachmentBytes) {
            skippedReasons.add('${pf.name} exceeds 25 MB total attachment limit.');
            continue;
          }

          Uint8List? inMemoryBytes;
          if (!hasDiskFile) {
            inMemoryBytes = await pf.readAsBytes();
            size = inMemoryBytes.length;
            if (size > _maxSingleAttachmentBytes) {
              skippedReasons.add('${pf.name} exceeds 25 MB limit.');
              continue;
            }
            if (runningBytes + size > _maxTotalAttachmentBytes) {
              skippedReasons.add('${pf.name} exceeds 25 MB total attachment limit.');
              continue;
            }
          }

          final effectiveSize = size ?? 0;
          final ct = _inferMimeFromFilename(pf.name);
          final candidate = _PendingAttachment(
            localId: 'att-${++_attachmentSeq}',
            filename: pf.name,
            filePath: hasDiskFile ? diskPath : null,
            bytes: inMemoryBytes,
            contentType: ct,
            sizeBytes: effectiveSize,
            inline: forceInline,
            previewBytes: inMemoryBytes,
          );
          additions.add(
            candidate.copyWith(inline: candidate.inline && candidate.isInlineImageCandidate),
          );
          runningCount++;
          runningBytes += effectiveSize;
        }
      }

      if (!mounted) return;
      if (additions.isNotEmpty || skippedReasons.isNotEmpty) {
        setState(() {
          _attachments.addAll(additions);
          if (skippedReasons.isNotEmpty) {
            _error = skippedReasons.join(' ');
          }
        });
        if (additions.isNotEmpty) {
          _markDraftDirty();
        }
      }
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = 'Could not attach file(s): $e');
    }
  }

  void _toggleAttachmentInline(String localId) {
    final idx = _attachments.indexWhere((a) => a.localId == localId);
    if (idx < 0 || !_attachments[idx].isInlineImageCandidate) return;
    setState(() {
      _attachments[idx] = _attachments[idx].copyWith(inline: !_attachments[idx].inline);
    });
    _markDraftDirty();
  }

  void _removeAttachment(String localId) {
    setState(() {
      _attachments.removeWhere((a) => a.localId == localId);
      _error = null;
    });
    _markDraftDirty();
  }

  @override
  void dispose() {
    _autoSaveTimer?.cancel();
    _imapSyncTimer?.cancel();
    _autocompleteDebounce?.cancel();
    _toCtrl.removeListener(_onEnvelopeFieldChanged);
    _ccCtrl.removeListener(_onEnvelopeFieldChanged);
    _bccCtrl.removeListener(_onEnvelopeFieldChanged);
    _subjectCtrl.removeListener(_onEnvelopeFieldChanged);
    _richCtrl.removeListener(_onRichChanged);
    _toCtrl.dispose();
    _ccCtrl.dispose();
    _bccCtrl.dispose();
    _subjectCtrl.dispose();
    _richCtrl.dispose();
    _htmlSourceCtrl.dispose();
    _editorFocusNode.dispose();
    super.dispose();
  }

  List<rust_api.AccountDto> get _availableAccounts {
    if (widget.accounts.isEmpty) return [_selectedAccount];
    final hasSelected = widget.accounts.any((a) => a.id == _selectedAccount.id);
    return hasSelected ? widget.accounts : [_selectedAccount, ...widget.accounts];
  }

  String _formatAccountLabel(rust_api.AccountDto acc) {
    final name = acc.displayName.trim();
    final email = acc.email.trim();
    if (name.isEmpty || name.toLowerCase() == email.toLowerCase()) {
      return email;
    }
    return '$name <$email>';
  }

  void _onRecipientFieldChanged(TextEditingController ctrl, String value) {
    _activeRecipientCtrl = ctrl;
    final rawToken = value.split(',').last.trim();
    _autocompleteDebounce?.cancel();
    if (rawToken.isEmpty) {
      if (_recipientSuggestions.isNotEmpty) {
        setState(() => _recipientSuggestions = []);
      }
      return;
    }
    _autocompleteDebounce = Timer(const Duration(milliseconds: 110), () async {
      try {
        final hits = await rust_api.autocompleteContacts(
          accountId: _selectedAccount.id,
          query: rawToken,
          limit: 6,
        );
        if (!mounted || _activeRecipientCtrl != ctrl) return;
        setState(() => _recipientSuggestions = hits);
      } catch (_) {}
    });
  }

  void _applyRecipientSuggestion(rust_api.ContactSuggestionDto s) {
    final ctrl = _activeRecipientCtrl ?? _toCtrl;
    final parts = ctrl.text.split(',');
    final prefix = parts.length > 1
        ? '${parts.sublist(0, parts.length - 1).map((p) => p.trim()).where((p) => p.isNotEmpty).join(', ')}, '
        : '';
    final formatted = s.displayName.trim().isNotEmpty &&
            s.displayName.trim().toLowerCase() != s.email.trim().toLowerCase()
        ? '${s.displayName.trim()} <${s.email.trim()}>'
        : s.email.trim();
    final updated = '$prefix$formatted, ';
    ctrl.value = TextEditingValue(
      text: updated,
      selection: TextSelection.collapsed(offset: updated.length),
    );
    setState(() => _recipientSuggestions = []);
  }

  Future<void> _forgetSuggestion(rust_api.ContactSuggestionDto s) async {
    try {
      await rust_api.forgetRememberedContact(
        accountId: _selectedAccount.id,
        contactId: s.contactId,
      );
      if (!mounted) return;
      setState(() {
        _recipientSuggestions.removeWhere((item) => item.contactId == s.contactId);
      });
    } catch (_) {}
  }

  String _currentHtmlPayload() {
    if (_activeTab == _EditorTab.htmlSource || _htmlSourceModified) {
      return _htmlSourceCtrl.text;
    }
    return _richCtrl.toHtml();
  }

  /// Returns an HTML part ONLY when the user applied rich formatting or edited HTML source;
  /// pure unformatted messages send as clean `text/plain` (zero HTML spam-filter overhead).
  String? _outgoingHtmlPayload() {
    if (_activeTab == _EditorTab.htmlSource || _htmlSourceModified) {
      final raw = _htmlSourceCtrl.text.trim();
      return raw.isEmpty ? null : raw;
    }
    if (!_richCtrl.hasRichFormatting) return null;
    final html = _richCtrl.toHtml().trim();
    return html.isEmpty ? null : html;
  }

  String _currentPlainPayload() {
    if (_activeTab == _EditorTab.htmlSource || _htmlSourceModified) {
      return ''; // Rust auto-generates clean plain-text companion from sanitized HTML
    }
    return _richCtrl.toPlainText();
  }

  Future<void> _switchTab(_EditorTab next) async {
    if (next == _activeTab) return;

    if (_activeTab == _EditorTab.rich && next == _EditorTab.htmlSource) {
      _htmlSourceCtrl.text = _richCtrl.toHtml();
      _htmlSourceModified = false;
    } else if (_activeTab == _EditorTab.htmlSource && next == _EditorTab.rich) {
      if (_htmlSourceModified) {
        _richCtrl.loadHtml(_htmlSourceCtrl.text);
        _htmlSourceModified = false;
      }
    }

    setState(() => _activeTab = next);

    if (next == _EditorTab.preview) {
      await _refreshPreview();
    }
  }

  Future<void> _refreshPreview() async {
    setState(() => _loadingPreview = true);
    try {
      final rawHtml = _currentHtmlPayload();
      final jsonStr = await rust_api.previewOutgoingHtmlJson(rawHtml: rawHtml);
      final parsed = jsonDecode(jsonStr) as Map<String, dynamic>;
      if (!mounted) return;
      setState(() {
        _previewData = parsed;
        _loadingPreview = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = 'Preview failed: $e';
        _loadingPreview = false;
      });
    }
  }

  Future<void> _promptInsertLink() async {
    final urlCtrl = TextEditingController(text: 'https://');
    final sel = _richCtrl.selection;
    final selectedText = (sel.isValid && !sel.isCollapsed)
        ? _richCtrl.text.substring(sel.start.clamp(0, _richCtrl.text.length), sel.end.clamp(0, _richCtrl.text.length))
        : '';
    final labelCtrl = TextEditingController(text: selectedText);
    String? linkErr;

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlg) => AlertDialog(
          backgroundColor: MailMasterTheme.surfaceDark,
          title: const Text('Insert Hyperlink'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: labelCtrl,
                decoration: const InputDecoration(labelText: 'Display Text (optional)'),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: urlCtrl,
                keyboardType: TextInputType.url,
                decoration: const InputDecoration(labelText: 'Destination URL (https:// or mailto:)'),
              ),
              if (linkErr != null) ...[
                const SizedBox(height: 8),
                Text(linkErr!, style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 12)),
              ],
            ],
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
            FilledButton(
              onPressed: () {
                final u = urlCtrl.text.trim().toLowerCase();
                if (!u.startsWith('https://') && !u.startsWith('http://') && !u.startsWith('mailto:')) {
                  setDlg(() => linkErr = 'Only https://, http://, or mailto: links are allowed.');
                  return;
                }
                Navigator.pop(ctx, true);
              },
              child: const Text('Insert Link'),
            ),
          ],
        ),
      ),
    );

    if (confirmed == true) {
      _richCtrl.applyLink(urlCtrl.text.trim(), linkText: labelCtrl.text.trim());
      _editorFocusNode.requestFocus();
    }
    urlCtrl.dispose();
    labelCtrl.dispose();
  }

  Future<void> _promptInsertTable() async {
    int rows = 3;
    int cols = 3;
    bool header = true;

    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlg) => AlertDialog(
          backgroundColor: MailMasterTheme.surfaceDark,
          title: const Text('Insert HTML Table'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Row(
                children: [
                  const Text('Rows:'),
                  const Spacer(),
                  DropdownButton<int>(
                    value: rows,
                    items: [2, 3, 4, 5, 6]
                        .map((n) => DropdownMenuItem(value: n, child: Text('$n')))
                        .toList(),
                    onChanged: (v) => setDlg(() => rows = v ?? 3),
                  ),
                ],
              ),
              Row(
                children: [
                  const Text('Columns:'),
                  const Spacer(),
                  DropdownButton<int>(
                    value: cols,
                    items: [2, 3, 4, 5]
                        .map((n) => DropdownMenuItem(value: n, child: Text('$n')))
                        .toList(),
                    onChanged: (v) => setDlg(() => cols = v ?? 3),
                  ),
                ],
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Include Header Row'),
                value: header,
                onChanged: (v) => setDlg(() => header = v),
              ),
            ],
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Insert Table')),
          ],
        ),
      ),
    );

    if (ok == true) {
      _richCtrl.insertHtmlTable(rows: rows, cols: cols, withHeader: header);
      _editorFocusNode.requestFocus();
    }
  }

  Future<void> _send() async {
    final to = _parseAddressList(_toCtrl.text);
    final cc = _parseAddressList(_ccCtrl.text);
    final bcc = _parseAddressList(_bccCtrl.text);

    if (to.isEmpty) {
      setState(() => _error = 'Please enter at least one recipient in the To field.');
      return;
    }

    final cleanSubject = _subjectCtrl.text.trim();
    if (cleanSubject.isEmpty) {
      final proceed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('Send Without a Subject?'),
          content: const Text(
            'Messages without a subject line are more likely to be flagged by recipient spam filters.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('Add Subject'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: const Text('Send Anyway'),
            ),
          ],
        ),
      );
      if (proceed != true || !mounted) return;
    }

    setState(() {
      _sending = true;
      _error = null;
    });
    _autoSaveTimer?.cancel();
    _imapSyncTimer?.cancel();
    if (_inFlightSave != null) {
      await _inFlightSave;
    }

    try {
      final htmlPayload = _outgoingHtmlPayload();
      final plainPayload = _currentPlainPayload();
      final sender = _selectedSender;
      final fromAddressOverride = sender.isAlias ? sender.address : null;
      final fromNameOverride = sender.isBurner ? '' : null;
      final attachmentDtos = _attachments.isEmpty
          ? null
          : _attachments.map((a) => a.toDto()).toList();
      final sendFn = widget.sendEmailOverride ?? rust_api.sendEmailMessage;
      final resp = await sendFn(
        accountId: sender.account.id,
        toAddresses: to,
        ccAddresses: cc,
        bccAddresses: bcc,
        subject: cleanSubject,
        bodyPlain: plainPayload,
        bodyHtml: htmlPayload,
        replyToMessageId: _replyToMessageId,
        fromAddressOverride: fromAddressOverride,
        fromNameOverride: fromNameOverride,
        attachments: attachmentDtos,
        draftId: _draftId,
      );
      if (!mounted) return;
      Navigator.of(context).pop(resp);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _sending = false;
      });
    }
  }

  List<String> _parseAddressList(String raw) => raw
      .split(RegExp(r'[,;]'))
      .map((e) => e.trim())
      .where((e) => e.isNotEmpty)
      .toList();

  @override
  Widget build(BuildContext context) {
    final isWide = MediaQuery.of(context).size.width >= 760;
    final senderOptions = _senderOptions;
    final activeSender = _selectedSender;
    final canPopDirectly = !_sending && !_hasDraftContent && _draftId == null;

    return PopScope(
      canPop: canPopDirectly,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) {
          _handleCloseRequested();
        }
      },
      child: Scaffold(
      backgroundColor: MailMasterTheme.surfaceDark,
      appBar: AppBar(
        toolbarHeight: 50,
        elevation: 0,
        scrolledUnderElevation: 0,
        backgroundColor: MailMasterTheme.surfaceElevated,
        leading: IconButton(
          key: const Key('compose_close_button'),
          tooltip: 'Close Composer',
          onPressed: _sending ? null : _handleCloseRequested,
          icon: const Icon(Icons.close_rounded, size: 21),
        ),
        title: Text(
          isWide ? 'Compose (${activeSender.address})' : 'Compose',
          style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
          overflow: TextOverflow.ellipsis,
        ),
        actions: [
          PopupMenuButton<String>(
            key: const Key('compose_attach_button'),
            enabled: !_sending,
            tooltip: 'Attach files, photos, videos, or inline images',
            onSelected: _pickAttachments,
            itemBuilder: (_) => const [
              PopupMenuItem<String>(
                value: 'files',
                child: Row(
                  children: [
                    Icon(Icons.attach_file_rounded, size: 17),
                    SizedBox(width: 8),
                    Flexible(child: Text('Attach Files…', overflow: TextOverflow.ellipsis)),
                  ],
                ),
              ),
              PopupMenuItem<String>(
                value: 'media',
                child: Row(
                  children: [
                    Icon(Icons.perm_media_outlined, size: 17),
                    SizedBox(width: 8),
                    Flexible(child: Text('Attach Photos & Videos…', overflow: TextOverflow.ellipsis)),
                  ],
                ),
              ),
              PopupMenuItem<String>(
                value: 'inline_image',
                child: Row(
                  children: [
                    Icon(Icons.add_photo_alternate_outlined, size: 17, color: MailMasterTheme.accentCyan),
                    SizedBox(width: 8),
                    Flexible(child: Text('Insert Inline Photo…', overflow: TextOverflow.ellipsis)),
                  ],
                ),
              ),
            ],
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
              child: Badge(
                isLabelVisible: _attachments.isNotEmpty,
                label: Text('${_attachments.length}', style: const TextStyle(fontSize: 10)),
                backgroundColor: MailMasterTheme.accentCyan,
                child: const Icon(Icons.attach_file_rounded, size: 20),
              ),
            ),
          ),
          if (_draftId != null || _hasDraftContent)
            IconButton(
              key: const Key('compose_discard_draft_button'),
              tooltip: 'Discard Draft',
              onPressed: _sending ? null : () => _discardDraftAndClose(confirmFirst: true),
              icon: const Icon(Icons.delete_outline_rounded, size: 20, color: MailMasterTheme.criticalRed),
            ),
          if (isWide) ...[
            SegmentedButton<_EditorTab>(
              segments: const [
                ButtonSegment(value: _EditorTab.rich, icon: Icon(Icons.text_fields, size: 16), label: Text('Rich')),
                ButtonSegment(value: _EditorTab.htmlSource, icon: Icon(Icons.code, size: 16), label: Text('HTML')),
                ButtonSegment(value: _EditorTab.preview, icon: Icon(Icons.visibility, size: 16), label: Text('Preview')),
              ],
              selected: {_activeTab},
              onSelectionChanged: (s) => _switchTab(s.first),
              style: const ButtonStyle(visualDensity: VisualDensity.compact),
            ),
            const SizedBox(width: 10),
          ] else
            PopupMenuButton<_EditorTab>(
              tooltip: 'Switch Editor Mode',
              onSelected: _switchTab,
              itemBuilder: (_) => const [
                PopupMenuItem(value: _EditorTab.rich, child: Text('Rich Text Editor')),
                PopupMenuItem(value: _EditorTab.htmlSource, child: Text('HTML Source')),
                PopupMenuItem(value: _EditorTab.preview, child: Text('Safe Preview')),
              ],
              child: Container(
                margin: const EdgeInsets.only(right: 6),
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: MailMasterTheme.surfaceDark,
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: MailMasterTheme.borderDark),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      switch (_activeTab) {
                        _EditorTab.rich => 'Rich',
                        _EditorTab.htmlSource => 'HTML',
                        _EditorTab.preview => 'Preview',
                      },
                      style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                    ),
                    const Icon(Icons.arrow_drop_down, size: 16),
                  ],
                ),
              ),
            ),
          Padding(
            padding: const EdgeInsets.only(right: 8),
            child: FilledButton.icon(
              onPressed: _sending ? null : _send,
              icon: _sending
                  ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.send_rounded, size: 16),
              label: Text(_sending ? 'Sending…' : 'Send', style: const TextStyle(fontSize: 12.5)),
              style: FilledButton.styleFrom(
                visualDensity: VisualDensity.compact,
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
              ),
            ),
          ),
        ],
      ),
      body: Column(
        children: [
          // Compact Envelope Header Fields
          Container(
            padding: const EdgeInsets.fromLTRB(12, 6, 12, 8),
            decoration: const BoxDecoration(
              color: MailMasterTheme.surfaceDark,
              border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
            ),
            child: Column(
              children: [
                if (senderOptions.length > 1)
                  DropdownButtonFormField<String>(
                    key: const Key('compose_from_selector'),
                    initialValue: activeSender.optionKey,
                    isExpanded: true,
                    isDense: true,
                    decoration: const InputDecoration(
                      labelText: 'From',
                      isDense: true,
                    ),
                    items: senderOptions
                        .map(
                          (opt) => DropdownMenuItem<String>(
                            value: opt.optionKey,
                            child: opt.isAlias
                                ? Row(
                                    children: [
                                      Icon(
                                        opt.isBurner
                                            ? Icons.local_fire_department_rounded
                                            : Icons.alternate_email_rounded,
                                        size: 15,
                                        color: opt.isBurner
                                            ? MailMasterTheme.warnAmber
                                            : MailMasterTheme.accentCyan,
                                      ),
                                      const SizedBox(width: 6),
                                      Expanded(
                                        child: Text(
                                          opt.address,
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(fontSize: 13, fontFamily: 'monospace'),
                                        ),
                                      ),
                                      if (opt.badge != null)
                                        Container(
                                          margin: const EdgeInsets.only(left: 6),
                                          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
                                          decoration: BoxDecoration(
                                            color: (opt.isBurner
                                                    ? MailMasterTheme.warnAmber
                                                    : MailMasterTheme.accentCyan)
                                                .withValues(alpha: 0.16),
                                            borderRadius: BorderRadius.circular(4),
                                          ),
                                          child: Text(
                                            opt.badge!,
                                            style: TextStyle(
                                              fontSize: 10.5,
                                              fontWeight: FontWeight.w700,
                                              color: opt.isBurner
                                                  ? MailMasterTheme.warnAmber
                                                  : MailMasterTheme.accentCyan,
                                            ),
                                          ),
                                        ),
                                    ],
                                  )
                                : Text(
                                    _formatAccountLabel(opt.account),
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(fontSize: 13),
                                  ),
                          ),
                        )
                        .toList(),
                    onChanged: _sending
                        ? null
                        : (selectedKey) {
                            if (selectedKey == null) return;
                            final next = senderOptions.firstWhere(
                              (o) => o.optionKey == selectedKey,
                              orElse: () => activeSender,
                            );
                            final previousAccountId = _selectedAccount.id;
                            final switchedAccount = previousAccountId != next.account.id;
                            final priorDraftId = switchedAccount ? _draftId : null;
                            setState(() {
                              _selectedAccount = next.account;
                              _selectedSenderKey = next.optionKey;
                              _recipientSuggestions = [];
                              _error = null;
                              if (switchedAccount) {
                                _draftId = null;
                                _lastSaveSyncedImap = false;
                              }
                            });
                            if (priorDraftId != null) {
                              final delFn = widget.deleteDraftOverride ?? rust_api.deleteComposeDraft;
                              unawaited(
                                delFn(draftId: priorDraftId, deleteFromImap: true).catchError((_) => false),
                              );
                            }
                            _markDraftDirty();
                          },
                  )
                else
                  InputDecorator(
                    key: const Key('compose_from_display'),
                    decoration: const InputDecoration(
                      labelText: 'From',
                      isDense: true,
                    ),
                    child: Text(
                      _formatAccountLabel(activeSender.account),
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 13, color: Colors.white70),
                    ),
                  ),
                if (activeSender.isBurner) ...[
                  const SizedBox(height: 5),
                  Row(
                    key: const Key('compose_burner_privacy_note'),
                    children: const [
                      Icon(Icons.shield_outlined, size: 14, color: MailMasterTheme.warnAmber),
                      SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          'Sending as burner alias · Your real display name is omitted from From:',
                          style: TextStyle(fontSize: 11.5, color: MailMasterTheme.warnAmber),
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _toCtrl,
                        keyboardType: TextInputType.emailAddress,
                        onChanged: (v) => _onRecipientFieldChanged(_toCtrl, v),
                        decoration: const InputDecoration(
                          labelText: 'To (comma-separated)',
                          isDense: true,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    TextButton(
                      onPressed: () => setState(() => _showCcBcc = !_showCcBcc),
                      child: Text(_showCcBcc ? 'Hide Cc/Bcc' : '+ Cc / Bcc'),
                    ),
                  ],
                ),
                if (_showCcBcc) ...[
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _ccCtrl,
                          keyboardType: TextInputType.emailAddress,
                          onChanged: (v) => _onRecipientFieldChanged(_ccCtrl, v),
                          decoration: const InputDecoration(labelText: 'Cc', isDense: true),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: TextField(
                          controller: _bccCtrl,
                          keyboardType: TextInputType.emailAddress,
                          onChanged: (v) => _onRecipientFieldChanged(_bccCtrl, v),
                          decoration: const InputDecoration(labelText: 'Bcc', isDense: true),
                        ),
                      ),
                    ],
                  ),
                ],
                if (_recipientSuggestions.isNotEmpty) ...[
                  const SizedBox(height: 6),
                  Container(
                    constraints: const BoxConstraints(maxHeight: 190),
                    decoration: BoxDecoration(
                      color: MailMasterTheme.surfaceElevated,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: MailMasterTheme.accentCyan.withValues(alpha: 0.45)),
                    ),
                    child: ListView.separated(
                      shrinkWrap: true,
                      itemCount: _recipientSuggestions.length,
                      separatorBuilder: (_, _) => const Divider(height: 1, color: MailMasterTheme.borderDark),
                      itemBuilder: (ctx, i) {
                        final s = _recipientSuggestions[i];
                        final isRemembered = s.tier == 'remembered';
                        final badgeColor = isRemembered ? MailMasterTheme.warnAmber : MailMasterTheme.accentCyan;
                        return InkWell(
                          onTap: () => _applyRecipientSuggestion(s),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                            child: Row(
                              children: [
                                Icon(
                                  isRemembered ? Icons.history_rounded : Icons.person_rounded,
                                  size: 16,
                                  color: badgeColor,
                                ),
                                const SizedBox(width: 8),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        s.displayName,
                                        style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
                                        overflow: TextOverflow.ellipsis,
                                      ),
                                      Text(
                                        s.email,
                                        style: const TextStyle(
                                          fontFamily: 'monospace',
                                          fontSize: 11.5,
                                          color: Colors.white60,
                                        ),
                                        overflow: TextOverflow.ellipsis,
                                      ),
                                    ],
                                  ),
                                ),
                                Container(
                                  padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
                                  decoration: BoxDecoration(
                                    color: badgeColor.withValues(alpha: 0.14),
                                    borderRadius: BorderRadius.circular(4),
                                  ),
                                  child: Text(
                                    isRemembered
                                        ? 'Remembered${s.interactionCount > 0 ? ' · ${s.interactionCount}×' : ''}'
                                        : (s.tier == 'directory' ? 'Dir' : 'Saved'),
                                    style: TextStyle(fontSize: 10, color: badgeColor, fontWeight: FontWeight.w600),
                                  ),
                                ),
                                if (isRemembered)
                                  IconButton(
                                    tooltip: 'Forget this remembered address across devices',
                                    visualDensity: VisualDensity.compact,
                                    padding: EdgeInsets.zero,
                                    constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
                                    onPressed: () => _forgetSuggestion(s),
                                    icon: const Icon(Icons.close_rounded, size: 15, color: Colors.white54),
                                  ),
                              ],
                            ),
                          ),
                        );
                      },
                    ),
                  ),
                ],
                const SizedBox(height: 8),
                TextField(
                  controller: _subjectCtrl,
                  style: const TextStyle(fontSize: 20, fontWeight: FontWeight.w700),
                  decoration: const InputDecoration(
                    labelText: 'Subject',
                    isDense: true,
                  ),
                ),
                if (_error != null) ...[
                  const SizedBox(height: 8),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: Text(_error!, style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 12.5)),
                  ),
                ],
              ],
            ),
          ),

          // Rich Formatting Toolbar (visible in Rich mode)
          if (_activeTab == _EditorTab.rich) _buildFormattingToolbar(),

          // Outgoing Attachments & Inline Media Strip
          if (_attachments.isNotEmpty) _buildAttachmentsBar(),

          // Main Editor Body Area
          Expanded(
            child: switch (_activeTab) {
              _EditorTab.rich => _buildRichEditorSurface(),
              _EditorTab.htmlSource => _buildHtmlSourceSurface(),
              _EditorTab.preview => _buildPreviewSurface(),
            },
          ),
        ],
      ),
      ),
    );
  }

  Widget _buildFormattingToolbar() {
    final st = _richCtrl.activeStyle;
    final ln = _richCtrl.activeLineStyle;

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
      decoration: const BoxDecoration(
        color: MailMasterTheme.surfaceElevated,
        border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
      ),
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: Row(
          children: [
            _toolBtn(
              icon: Icons.undo_rounded,
              tooltip: 'Undo',
              onPressed: _richCtrl.canUndo ? _richCtrl.undo : null,
            ),
            _toolBtn(
              icon: Icons.redo_rounded,
              tooltip: 'Redo',
              onPressed: _richCtrl.canRedo ? _richCtrl.redo : null,
            ),
            _toolDivider(),
            // Block Heading Selector
            PopupMenuButton<RichBlockType>(
              tooltip: 'Paragraph / Heading Style',
              onSelected: _richCtrl.setBlockType,
              itemBuilder: (_) => const [
                PopupMenuItem(value: RichBlockType.paragraph, child: Text('Normal Text')),
                PopupMenuItem(
                  value: RichBlockType.h1,
                  child: Text('Heading 1', style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
                ),
                PopupMenuItem(
                  value: RichBlockType.h2,
                  child: Text('Heading 2', style: TextStyle(fontSize: 17, fontWeight: FontWeight.bold)),
                ),
                PopupMenuItem(
                  value: RichBlockType.h3,
                  child: Text('Heading 3', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600)),
                ),
              ],
              child: _dropdownChip(
                switch (ln.blockType) {
                  RichBlockType.h1 => 'H1',
                  RichBlockType.h2 => 'H2',
                  RichBlockType.h3 => 'H3',
                  _ => 'Normal',
                },
              ),
            ),
            const SizedBox(width: 4),
            // Font Family Picker
            PopupMenuButton<String>(
              tooltip: 'Font Family',
              onSelected: (f) => _richCtrl.setFontFamily(f == 'sans' ? null : f),
              itemBuilder: (_) => const [
                PopupMenuItem(value: 'sans', child: Text('Sans-Serif')),
                PopupMenuItem(value: 'serif', child: Text('Serif', style: TextStyle(fontFamily: 'serif'))),
                PopupMenuItem(value: 'monospace', child: Text('Monospace', style: TextStyle(fontFamily: 'monospace'))),
              ],
              child: _dropdownChip(
                switch (st.fontFamily) {
                  'serif' => 'Serif',
                  'monospace' => 'Mono',
                  _ => 'Sans',
                },
              ),
            ),
            const SizedBox(width: 4),
            // Font Size Picker
            PopupMenuButton<double>(
              tooltip: 'Font Size',
              onSelected: (sz) => _richCtrl.setFontSize(sz == 0 ? null : sz),
              itemBuilder: (_) => const [
                PopupMenuItem(value: 12, child: Text('Small (12px)')),
                PopupMenuItem(value: 0, child: Text('Normal (15px)')),
                PopupMenuItem(value: 20, child: Text('Large (20px)')),
                PopupMenuItem(value: 26, child: Text('Huge (26px)')),
              ],
              child: _dropdownChip(st.fontSize == null ? '15px' : '${st.fontSize!.round()}px'),
            ),
            _toolDivider(),
            // Inline Styles
            _toolBtn(
              icon: Icons.format_bold_rounded,
              tooltip: 'Bold',
              active: st.bold,
              onPressed: _richCtrl.toggleBold,
            ),
            _toolBtn(
              icon: Icons.format_italic_rounded,
              tooltip: 'Italic',
              active: st.italic,
              onPressed: _richCtrl.toggleItalic,
            ),
            _toolBtn(
              icon: Icons.format_underlined_rounded,
              tooltip: 'Underline',
              active: st.underline,
              onPressed: _richCtrl.toggleUnderline,
            ),
            _toolBtn(
              icon: Icons.format_strikethrough_rounded,
              tooltip: 'Strikethrough',
              active: st.strikethrough,
              onPressed: _richCtrl.toggleStrikethrough,
            ),
            _toolBtn(
              icon: Icons.code_rounded,
              tooltip: 'Inline Code',
              active: st.code,
              onPressed: _richCtrl.toggleCode,
            ),
            _toolDivider(),
            // Text Color Picker
            PopupMenuButton<int>(
              tooltip: 'Text Color',
              onSelected: (idx) => _richCtrl.setTextColor(_textColors[idx].$2),
              itemBuilder: (_) => List.generate(_textColors.length, (i) {
                final (label, c) = _textColors[i];
                return PopupMenuItem<int>(
                  value: i,
                  child: Row(
                    children: [
                      Container(
                        width: 16,
                        height: 16,
                        decoration: BoxDecoration(
                          color: c ?? Colors.white,
                          shape: BoxShape.circle,
                          border: Border.all(color: Colors.white54),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Text(label),
                    ],
                  ),
                );
              }),
              child: _colorSwatchButton(Icons.format_color_text_rounded, st.color ?? Colors.white),
            ),
            // Highlight Color Picker
            PopupMenuButton<int>(
              tooltip: 'Highlight Color',
              onSelected: (idx) => _richCtrl.setHighlightColor(_highlightColors[idx].$2),
              itemBuilder: (_) => List.generate(_highlightColors.length, (i) {
                final (label, c) = _highlightColors[i];
                return PopupMenuItem<int>(
                  value: i,
                  child: Row(
                    children: [
                      Container(
                        width: 16,
                        height: 16,
                        decoration: BoxDecoration(
                          color: c ?? Colors.transparent,
                          borderRadius: BorderRadius.circular(4),
                          border: Border.all(color: Colors.white54),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Text(label),
                    ],
                  ),
                );
              }),
              child: _colorSwatchButton(
                Icons.format_color_fill_rounded,
                st.backgroundColor ?? Colors.white54,
              ),
            ),
            _toolDivider(),
            // Alignment
            _toolBtn(
              icon: Icons.format_align_left_rounded,
              tooltip: 'Align Left',
              active: ln.align == RichTextAlign.left,
              onPressed: () => _richCtrl.setTextAlign(RichTextAlign.left),
            ),
            _toolBtn(
              icon: Icons.format_align_center_rounded,
              tooltip: 'Align Center',
              active: ln.align == RichTextAlign.center,
              onPressed: () => _richCtrl.setTextAlign(RichTextAlign.center),
            ),
            _toolBtn(
              icon: Icons.format_align_right_rounded,
              tooltip: 'Align Right',
              active: ln.align == RichTextAlign.right,
              onPressed: () => _richCtrl.setTextAlign(RichTextAlign.right),
            ),
            _toolDivider(),
            // Lists, Quote, Code Block
            _toolBtn(
              icon: Icons.format_list_bulleted_rounded,
              tooltip: 'Bulleted List',
              active: ln.blockType == RichBlockType.bulletList,
              onPressed: () => _richCtrl.setBlockType(RichBlockType.bulletList),
            ),
            _toolBtn(
              icon: Icons.format_list_numbered_rounded,
              tooltip: 'Numbered List',
              active: ln.blockType == RichBlockType.orderedList,
              onPressed: () => _richCtrl.setBlockType(RichBlockType.orderedList),
            ),
            _toolBtn(
              icon: Icons.format_quote_rounded,
              tooltip: 'Blockquote',
              active: ln.blockType == RichBlockType.blockquote,
              onPressed: () => _richCtrl.setBlockType(RichBlockType.blockquote),
            ),
            _toolBtn(
              icon: Icons.terminal_rounded,
              tooltip: 'Code Block',
              active: ln.blockType == RichBlockType.codeBlock,
              onPressed: () => _richCtrl.setBlockType(RichBlockType.codeBlock),
            ),
            _toolDivider(),
            // Insert Link, Table, Divider, Attachments, Inline Photo, Clear Formatting
            _toolBtn(
              icon: Icons.link_rounded,
              tooltip: 'Insert Hyperlink',
              active: st.linkUrl != null,
              onPressed: _promptInsertLink,
            ),
            _toolBtn(
              icon: Icons.add_photo_alternate_outlined,
              tooltip: 'Insert Inline Photo',
              onPressed: _sending ? null : () => _pickAttachments('inline_image'),
            ),
            _toolBtn(
              icon: Icons.attach_file_rounded,
              tooltip: 'Attach Files',
              onPressed: _sending ? null : () => _pickAttachments('files'),
            ),
            _toolBtn(
              icon: Icons.table_chart_outlined,
              tooltip: 'Insert HTML Table',
              onPressed: _promptInsertTable,
            ),
            _toolBtn(
              icon: Icons.horizontal_rule_rounded,
              tooltip: 'Insert Divider Line',
              onPressed: _richCtrl.insertHorizontalRule,
            ),
            _toolBtn(
              icon: Icons.format_clear_rounded,
              tooltip: 'Clear Formatting',
              onPressed: _richCtrl.clearFormatting,
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildAttachmentThumb(_PendingAttachment att, {double size = 28}) {
    if (att.isInlineImageCandidate) {
      if (att.previewBytes != null) {
        return ClipRRect(
          borderRadius: BorderRadius.circular(5),
          child: Image.memory(
            att.previewBytes!,
            width: size,
            height: size,
            fit: BoxFit.cover,
            errorBuilder: (_, _, _) => Icon(Icons.image_outlined, size: size * 0.72, color: MailMasterTheme.accentCyan),
          ),
        );
      }
      if (att.filePath != null && att.filePath!.isNotEmpty && File(att.filePath!).existsSync()) {
        return ClipRRect(
          borderRadius: BorderRadius.circular(5),
          child: Image.file(
            File(att.filePath!),
            width: size,
            height: size,
            fit: BoxFit.cover,
            errorBuilder: (_, _, _) => Icon(Icons.image_outlined, size: size * 0.72, color: MailMasterTheme.accentCyan),
          ),
        );
      }
    }
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: MailMasterTheme.accentCyan.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(5),
      ),
      child: Icon(_iconForAttachment(att), size: size * 0.62, color: MailMasterTheme.accentCyan),
    );
  }

  Widget _buildAttachmentsBar() {
    final totalBytes = _totalAttachmentBytes;
    return Container(
      key: const Key('compose_attachments_bar'),
      width: double.infinity,
      padding: const EdgeInsets.fromLTRB(12, 6, 12, 8),
      decoration: const BoxDecoration(
        color: MailMasterTheme.surfaceDark,
        border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.attach_file_rounded, size: 14, color: MailMasterTheme.accentCyan),
              const SizedBox(width: 5),
              Text(
                '${_attachments.length} ${_attachments.length == 1 ? 'attachment' : 'attachments'} · ${_formatAttachmentBytes(totalBytes)} / 25 MB',
                style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600, color: Colors.white70),
              ),
              const Spacer(),
              TextButton.icon(
                style: TextButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                  padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                  minimumSize: Size.zero,
                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                ),
                onPressed: _sending ? null : () => _pickAttachments('files'),
                icon: const Icon(Icons.add_rounded, size: 15),
                label: const Text('Add', style: TextStyle(fontSize: 11.5)),
              ),
            ],
          ),
          const SizedBox(height: 6),
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: _attachments.map((att) {
                return Container(
                  key: Key('compose_attachment_${att.filename}'),
                  margin: const EdgeInsets.only(right: 8),
                  padding: const EdgeInsets.fromLTRB(6, 5, 4, 5),
                  decoration: BoxDecoration(
                    color: MailMasterTheme.surfaceElevated,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(
                      color: att.inline
                          ? MailMasterTheme.accentCyan.withValues(alpha: 0.6)
                          : MailMasterTheme.borderDark,
                    ),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      _buildAttachmentThumb(att, size: 28),
                      const SizedBox(width: 7),
                      ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 165),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Text(
                              att.filename,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                            ),
                            Text(
                              _formatAttachmentBytes(att.sizeBytes),
                              style: const TextStyle(fontSize: 10.5, color: Colors.white54),
                            ),
                          ],
                        ),
                      ),
                      if (att.isInlineImageCandidate) ...[
                        const SizedBox(width: 6),
                        Tooltip(
                          message: att.inline
                              ? 'Embedded inline in email body (tap to switch to File attachment)'
                              : 'Sent as file attachment (tap to embed Inline in body)',
                          child: InkWell(
                            key: Key('compose_attachment_inline_toggle_${att.filename}'),
                            borderRadius: BorderRadius.circular(4),
                            onTap: _sending ? null : () => _toggleAttachmentInline(att.localId),
                            child: Container(
                              padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 2),
                              decoration: BoxDecoration(
                                color: (att.inline ? MailMasterTheme.accentCyan : Colors.white24)
                                    .withValues(alpha: att.inline ? 0.2 : 0.14),
                                borderRadius: BorderRadius.circular(4),
                              ),
                              child: Text(
                                att.inline ? 'Inline' : 'File',
                                style: TextStyle(
                                  fontSize: 10,
                                  fontWeight: FontWeight.w700,
                                  color: att.inline ? MailMasterTheme.accentCyan : Colors.white70,
                                ),
                              ),
                            ),
                          ),
                        ),
                      ],
                      const SizedBox(width: 2),
                      IconButton(
                        key: Key('compose_attachment_remove_${att.filename}'),
                        tooltip: 'Remove ${att.filename}',
                        visualDensity: VisualDensity.compact,
                        padding: const EdgeInsets.all(2),
                        constraints: const BoxConstraints(minWidth: 24, minHeight: 24),
                        onPressed: _sending ? null : () => _removeAttachment(att.localId),
                        icon: const Icon(Icons.close_rounded, size: 15, color: Colors.white60),
                      ),
                    ],
                  ),
                );
              }).toList(),
            ),
          ),
        ],
      ),
    );
  }

  String _mimeStructureSummary() {
    final hasRegularFiles = _attachments.any((a) => !a.inline || !a.isInlineImageCandidate);
    final hasInline = _hasInlineAttachments;
    final hasHtml = _outgoingHtmlPayload() != null || hasInline;
    if (hasRegularFiles && hasInline) {
      return 'RFC 2046 multipart/mixed + inline CID photos + plain text';
    }
    if (hasRegularFiles) {
      return hasHtml
          ? 'RFC 2046 multipart/mixed (HTML + Plain Text + ${_attachments.length} file${_attachments.length == 1 ? '' : 's'})'
          : 'RFC 2046 multipart/mixed (Plain Text + ${_attachments.length} file${_attachments.length == 1 ? '' : 's'})';
    }
    if (hasInline) {
      return 'RFC 2387 multipart/related (Inline CID photo + Plain Text)';
    }
    return hasHtml
        ? 'RFC 2046 multipart/alternative (Sanitized Rich HTML + Plain Text)'
        : 'Clean RFC 5322 text/plain (Rich formatting ready)';
  }

  Widget _buildDraftStatusBadge() {
    String? text;
    Color color = Colors.white54;
    IconData icon = Icons.cloud_done_outlined;

    if (_savingDraft) {
      text = 'Saving draft…';
      color = MailMasterTheme.accentCyan;
      icon = Icons.sync_rounded;
    } else if (_lastSavedAt != null) {
      final hhmm = DateFormat('HH:mm').format(_lastSavedAt!.toLocal());
      text = _lastSaveSyncedImap ? 'Draft synced · $hhmm' : 'Draft saved · $hhmm';
      color = _draftDirty ? MailMasterTheme.warnAmber : MailMasterTheme.safeGreen;
      icon = _lastSaveSyncedImap ? Icons.cloud_done_outlined : Icons.lock_outline_rounded;
    } else if (_draftDirty && _hasDraftContent) {
      text = 'Unsaved changes';
      color = MailMasterTheme.warnAmber;
      icon = Icons.edit_note_rounded;
    }

    if (text == null) return const SizedBox.shrink();
    return Container(
      key: const Key('compose_draft_status'),
      margin: const EdgeInsets.only(right: 10),
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(5),
        border: Border.all(color: color.withValues(alpha: 0.4)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 12, color: color),
          const SizedBox(width: 4),
          Text(
            text,
            style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w600, color: color),
          ),
        ],
      ),
    );
  }

  Widget _buildRichEditorSurface() {
    final textAlign = switch (_richCtrl.activeLineStyle.align) {
      RichTextAlign.center => TextAlign.center,
      RichTextAlign.right => TextAlign.right,
      RichTextAlign.left => TextAlign.left,
    };

    return Column(
      children: [
        Expanded(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: TextField(
              controller: _richCtrl,
              focusNode: _editorFocusNode,
              expands: true,
              maxLines: null,
              minLines: null,
              textAlign: textAlign,
              textAlignVertical: TextAlignVertical.top,
              keyboardType: TextInputType.multiline,
              style: const TextStyle(fontSize: 15, height: 1.5, color: Colors.white),
              decoration: const InputDecoration(
                hintText: 'Write your rich HTML email here… (select text or toggle toolbar buttons to format)',
                border: InputBorder.none,
                enabledBorder: InputBorder.none,
                focusedBorder: InputBorder.none,
                filled: false,
              ),
            ),
          ),
        ),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
          decoration: const BoxDecoration(
            color: MailMasterTheme.surfaceElevated,
            border: Border(top: BorderSide(color: MailMasterTheme.borderDark)),
          ),
          child: Row(
            children: [
              const Icon(Icons.verified_user_outlined, size: 14, color: MailMasterTheme.safeGreen),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  _mimeStructureSummary(),
                  style: const TextStyle(fontSize: 11.5, color: Colors.white60),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              _buildDraftStatusBadge(),
              Text(
                '${_richCtrl.text.length} chars',
                style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: Colors.white54),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildHtmlSourceSurface() {
    return Column(
      children: [
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          color: MailMasterTheme.surfaceElevated,
          child: const Text(
            'Direct HTML Source Editor — scripts, event handlers, and unsafe URLs are automatically stripped by Rust before send.',
            style: TextStyle(fontSize: 11.5, color: MailMasterTheme.accentCyan),
          ),
        ),
        Expanded(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: TextField(
              controller: _htmlSourceCtrl,
              expands: true,
              maxLines: null,
              minLines: null,
              textAlignVertical: TextAlignVertical.top,
              onChanged: (_) {
                _htmlSourceModified = true;
                _markDraftDirty();
              },
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 13.5,
                height: 1.5,
                color: Color(0xFF93C5FD),
              ),
              decoration: const InputDecoration(
                hintText: '<p>Write or paste HTML markup here…</p>',
                border: InputBorder.none,
                enabledBorder: InputBorder.none,
                focusedBorder: InputBorder.none,
                filled: false,
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildPreviewSurface() {
    if (_loadingPreview) {
      return const Center(child: CircularProgressIndicator());
    }
    final sanitizedHtml = (_previewData?['sanitized_html'] ?? '').toString();
    final plainFallback = (_previewData?['plain_text'] ?? '').toString();
    final ast = (_previewData?['safe_ast'] as Map<String, dynamic>?) ?? {};
    final blocks = (ast['blocks'] as List<dynamic>? ?? []).cast<Map<String, dynamic>>();

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.verified_user, size: 16, color: MailMasterTheme.safeGreen),
              const SizedBox(width: 6),
              Text(
                'Sanitized HTML Preview (${sanitizedHtml.length} bytes)',
                style: const TextStyle(fontWeight: FontWeight.bold, color: MailMasterTheme.safeGreen),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Card(
            color: MailMasterTheme.surfaceElevated,
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: (blocks.isEmpty && !_hasInlineAttachments)
                  ? const Text('(Empty email body)', style: TextStyle(color: Colors.white54))
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        ...blocks.map(_renderPreviewBlock),
                        for (final img in _attachments.where((a) => a.inline && a.isInlineImageCandidate)) ...[
                          const SizedBox(height: 10),
                          if (img.previewBytes != null)
                            ClipRRect(
                              borderRadius: BorderRadius.circular(8),
                              child: ConstrainedBox(
                                constraints: const BoxConstraints(maxHeight: 280),
                                child: Image.memory(img.previewBytes!, fit: BoxFit.contain),
                              ),
                            )
                          else if (img.filePath != null && File(img.filePath!).existsSync())
                            ClipRRect(
                              borderRadius: BorderRadius.circular(8),
                              child: ConstrainedBox(
                                constraints: const BoxConstraints(maxHeight: 280),
                                child: Image.file(File(img.filePath!), fit: BoxFit.contain),
                              ),
                            )
                          else
                            Text(
                              '[Inline Image: ${img.filename}]',
                              style: const TextStyle(color: MailMasterTheme.accentCyan, fontSize: 12.5),
                            ),
                        ],
                      ],
                    ),
            ),
          ),
          if (_attachments.any((a) => !a.inline || !a.isInlineImageCandidate)) ...[
            const SizedBox(height: 12),
            const Text(
              'Attached Files',
              style: TextStyle(fontWeight: FontWeight.bold, fontSize: 13, color: Colors.white70),
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: _attachments
                  .where((a) => !a.inline || !a.isInlineImageCandidate)
                  .map(
                    (a) => Chip(
                      avatar: Icon(_iconForAttachment(a), size: 16, color: MailMasterTheme.accentCyan),
                      label: Text('${a.filename} (${_formatAttachmentBytes(a.sizeBytes)})'),
                      visualDensity: VisualDensity.compact,
                    ),
                  )
                  .toList(),
            ),
          ],
          const SizedBox(height: 16),
          const Text(
            'Plain-Text Fallback (RFC 2046 multipart/alternative)',
            style: TextStyle(fontWeight: FontWeight.bold, fontSize: 13, color: Colors.white70),
          ),
          const SizedBox(height: 6),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: const Color(0xFF0F172A),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: MailMasterTheme.borderDark),
            ),
            child: SelectableText(
              plainFallback.isEmpty ? '(Empty)' : plainFallback,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5, color: Colors.white70),
            ),
          ),
        ],
      ),
    );
  }

  Widget _renderPreviewBlock(Map<String, dynamic> b) {
    final kind = (b['kind'] ?? '').toString();
    switch (kind) {
      case 'heading':
        final level = (b['level'] as num?)?.toInt() ?? 2;
        return Padding(
          padding: const EdgeInsets.only(bottom: 10),
          child: Text(
            (b['text'] ?? '').toString(),
            style: TextStyle(
              fontSize: level == 1 ? 26 : (level == 2 ? 21 : 17),
              fontWeight: FontWeight.bold,
            ),
          ),
        );
      case 'paragraph':
        final runs = (b['runs'] as List<dynamic>? ?? []).cast<Map<String, dynamic>>();
        return Padding(
          padding: const EdgeInsets.only(bottom: 10),
          child: RichText(
            text: TextSpan(
              style: const TextStyle(fontSize: 15, height: 1.5, color: Colors.white),
              children: runs.map((r) {
                final href = r['link_href'] as String?;
                return TextSpan(
                  text: (r['text'] ?? '').toString(),
                  style: TextStyle(
                    fontWeight: r['bold'] == true ? FontWeight.bold : FontWeight.normal,
                    fontStyle: r['italic'] == true ? FontStyle.italic : FontStyle.normal,
                    fontFamily: r['code'] == true ? 'monospace' : null,
                    color: href != null ? MailMasterTheme.accentCyan : Colors.white,
                    decoration: href != null ? TextDecoration.underline : null,
                  ),
                );
              }).toList(),
            ),
          ),
        );
      case 'list':
        final ordered = b['ordered'] == true;
        final items = (b['items'] as List<dynamic>? ?? []);
        return Padding(
          padding: const EdgeInsets.only(bottom: 10, left: 10),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: List.generate(items.length, (i) {
              return Padding(
                padding: const EdgeInsets.only(bottom: 4),
                child: Text('${ordered ? "${i + 1}." : "•"} ${items[i]}'),
              );
            }),
          ),
        );
      case 'quote':
        final inner = (b['blocks'] as List<dynamic>? ?? []).cast<Map<String, dynamic>>();
        return Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.only(left: 12, top: 4, bottom: 4),
          decoration: const BoxDecoration(
            border: Border(left: BorderSide(color: MailMasterTheme.accentCyan, width: 3)),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: inner.map(_renderPreviewBlock).toList(),
          ),
        );
      case 'code_block':
        return Container(
          width: double.infinity,
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: const Color(0xFF0F172A),
            borderRadius: BorderRadius.circular(6),
          ),
          child: Text(
            (b['text'] ?? '').toString(),
            style: const TextStyle(fontFamily: 'monospace', fontSize: 13, color: Color(0xFF93C5FD)),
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

  Widget _toolBtn({
    required IconData icon,
    required String tooltip,
    bool active = false,
    VoidCallback? onPressed,
  }) {
    return Tooltip(
      message: tooltip,
      child: InkWell(
        onTap: onPressed,
        borderRadius: BorderRadius.circular(6),
        child: Container(
          padding: const EdgeInsets.all(7),
          margin: const EdgeInsets.symmetric(horizontal: 1),
          decoration: BoxDecoration(
            color: active ? MailMasterTheme.accentCyan.withValues(alpha: 0.22) : Colors.transparent,
            borderRadius: BorderRadius.circular(6),
            border: active ? Border.all(color: MailMasterTheme.accentCyan.withValues(alpha: 0.6)) : null,
          ),
          child: Icon(
            icon,
            size: 19,
            color: onPressed == null
                ? Colors.white24
                : (active ? MailMasterTheme.accentCyan : Colors.white),
          ),
        ),
      ),
    );
  }

  Widget _dropdownChip(String label) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 5),
      decoration: BoxDecoration(
        color: MailMasterTheme.surfaceDark,
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: MailMasterTheme.borderDark),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(label, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
          const SizedBox(width: 2),
          const Icon(Icons.arrow_drop_down, size: 16),
        ],
      ),
    );
  }

  Widget _colorSwatchButton(IconData icon, Color indicatorColor) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 5),
      margin: const EdgeInsets.symmetric(horizontal: 1),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 17),
          Container(
            width: 16,
            height: 3,
            margin: const EdgeInsets.only(top: 1),
            decoration: BoxDecoration(
              color: indicatorColor,
              borderRadius: BorderRadius.circular(2),
            ),
          ),
        ],
      ),
    );
  }

  Widget _toolDivider() => Container(
        width: 1,
        height: 22,
        margin: const EdgeInsets.symmetric(horizontal: 5),
        color: MailMasterTheme.borderDark,
      );
}
