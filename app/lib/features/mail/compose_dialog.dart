import 'dart:async';
import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;
import 'rich_html_editor.dart';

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
});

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
/// - Sends authentic RFC 2046 `multipart/alternative` (HTML + Plain Text) with To/Cc/Bcc
///   and optional Mailcow burner (`spamalias`) or permanent alias `From` identities.
class ComposeDialog extends StatefulWidget {
  final rust_api.AccountDto account;
  final List<rust_api.AccountDto> accounts;
  final String? initialFromAddress;
  final List<Map<String, dynamic>>? initialAliases;
  final Future<List<Map<String, dynamic>>> Function(String accountId)? loadAliasesOverride;
  final ComposeSendCallback? sendEmailOverride;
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
    this.loadAliasesOverride,
    this.sendEmailOverride,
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
    _selectedAccount = widget.account;
    if (widget.initialAliases != null && widget.initialAliases!.isNotEmpty) {
      _aliasesByAccountId[widget.account.id] = List<Map<String, dynamic>>.from(widget.initialAliases!);
    }
    final cleanInitFrom = widget.initialFromAddress?.trim() ?? '';
    _selectedSenderKey = cleanInitFrom.isNotEmpty
        ? '${widget.account.id}::${cleanInitFrom.toLowerCase()}'
        : '${widget.account.id}::${widget.account.email.trim().toLowerCase()}';
    // Strictly blank on fresh compose; only populated when replying/forwarding an opened message.
    _toCtrl = TextEditingController(text: widget.initialTo ?? '');
    if (widget.initialCc != null && widget.initialCc!.trim().isNotEmpty) {
      _ccCtrl.text = widget.initialCc!;
      _showCcBcc = true;
    }
    _subjectCtrl = TextEditingController(text: widget.initialSubject ?? '');
    _richCtrl = RichHtmlEditorController(initialText: widget.initialBodyPlain ?? '');
    _richCtrl.addListener(_onRichChanged);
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

    // Preserve explicit initialFromAddress (e.g., while async alias metadata finishes loading)
    final cleanInitFrom = widget.initialFromAddress?.trim() ?? '';
    if (cleanInitFrom.isNotEmpty && cleanInitFrom.contains('@')) {
      final fallbackKey = '${widget.account.id}::${cleanInitFrom.toLowerCase()}';
      if (!seenKeys.contains(fallbackKey)) {
        options.add(
          _ComposeSenderOption(
            account: widget.account,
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

  void _onRichChanged() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _autocompleteDebounce?.cancel();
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

    try {
      final htmlPayload = _outgoingHtmlPayload();
      final plainPayload = _currentPlainPayload();
      final sender = _selectedSender;
      final fromAddressOverride = sender.isAlias ? sender.address : null;
      final fromNameOverride = sender.isBurner ? '' : null;
      final sendFn = widget.sendEmailOverride ?? rust_api.sendEmailMessage;
      final resp = await sendFn(
        accountId: sender.account.id,
        toAddresses: to,
        ccAddresses: cc,
        bccAddresses: bcc,
        subject: cleanSubject,
        bodyPlain: plainPayload,
        bodyHtml: htmlPayload,
        replyToMessageId: widget.replyToMessageId,
        fromAddressOverride: fromAddressOverride,
        fromNameOverride: fromNameOverride,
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

    return Scaffold(
      backgroundColor: MailMasterTheme.surfaceDark,
      appBar: AppBar(
        toolbarHeight: 50,
        elevation: 0,
        scrolledUnderElevation: 0,
        backgroundColor: MailMasterTheme.surfaceElevated,
        leading: IconButton(
          tooltip: 'Discard Draft',
          onPressed: _sending ? null : () => Navigator.of(context).pop(),
          icon: const Icon(Icons.close_rounded, size: 21),
        ),
        title: Text(
          isWide ? 'Compose (${activeSender.address})' : 'Compose',
          style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
          overflow: TextOverflow.ellipsis,
        ),
        actions: [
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
                            setState(() {
                              _selectedAccount = next.account;
                              _selectedSenderKey = next.optionKey;
                              _recipientSuggestions = [];
                              _error = null;
                            });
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
            // Insert Link, Table, Divider, Clear Formatting
            _toolBtn(
              icon: Icons.link_rounded,
              tooltip: 'Insert Hyperlink',
              active: st.linkUrl != null,
              onPressed: _promptInsertLink,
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
              const Expanded(
                child: Text(
                  'Sends RFC 2046 multipart/alternative (Sanitized Rich HTML + Plain Text)',
                  style: TextStyle(fontSize: 11.5, color: Colors.white60),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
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
              onChanged: (_) => _htmlSourceModified = true,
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
              child: blocks.isEmpty
                  ? const Text('(Empty email body)', style: TextStyle(color: Colors.white54))
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: blocks.map(_renderPreviewBlock).toList(),
                    ),
            ),
          ),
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
