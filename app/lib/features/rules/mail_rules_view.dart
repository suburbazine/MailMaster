import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;

/// Full Mail Filtering & Auto-Organization Rules Manager.
///
/// Lets users define match conditions (From, To, Subject, Body, Attachments) and actions
/// (Move to IMAP Folder, Mark Read, Star, Report Spam, Delete), preview match counts,
/// create new IMAP folders, and run rules retroactively across any synced folder.
class MailRulesView extends StatefulWidget {
  final rust_api.AccountDto? account;
  final List<rust_api.FolderDto> folders;
  final String activeFolderImapName;
  final Future<void> Function()? onFoldersChanged;
  final Future<void> Function()? onMessagesChanged;

  const MailRulesView({
    super.key,
    required this.account,
    required this.folders,
    required this.activeFolderImapName,
    this.onFoldersChanged,
    this.onMessagesChanged,
  });

  @override
  State<MailRulesView> createState() => _MailRulesViewState();
}

class _MailRulesViewState extends State<MailRulesView> {
  List<rust_api.MailRuleDto> _rules = [];
  String _targetRunFolder = 'INBOX';
  bool _loading = false;
  bool _running = false;
  String? _statusMsg;

  @override
  void initState() {
    super.initState();
    _targetRunFolder = widget.activeFolderImapName;
    _loadRules();
  }

  @override
  void didUpdateWidget(covariant MailRulesView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.account?.id != widget.account?.id) {
      _targetRunFolder = widget.activeFolderImapName;
      _loadRules();
    }
  }

  Future<void> _loadRules() async {
    final acc = widget.account;
    if (acc == null) {
      setState(() => _rules = []);
      return;
    }
    setState(() => _loading = true);
    try {
      final rules = await rust_api.listMailRules(accountId: acc.id);
      if (!mounted) return;
      setState(() {
        _rules = rules;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _statusMsg = 'Error loading rules: $e';
        _loading = false;
      });
    }
  }

  Future<void> _openEditor({rust_api.MailRuleDto? existing}) async {
    final acc = widget.account;
    if (acc == null) return;
    final result = await showDialog<MailRuleDialogResult>(
      context: context,
      builder: (_) => MailRuleEditorDialog(
        account: acc,
        folders: widget.folders,
        sourceFolderImapName: _targetRunFolder,
        existingRule: existing,
        onFolderCreated: widget.onFoldersChanged,
      ),
    );
    if (result == null) return;
    await _loadRules();
    if (result.runImmediately) {
      await _runSingleRule(result.savedRule);
    }
  }

  Future<void> _toggleEnabled(rust_api.MailRuleDto r, bool enabled) async {
    final updated = rust_api.MailRuleDto(
      id: r.id,
      accountId: r.accountId,
      name: r.name,
      enabled: enabled,
      matchFrom: r.matchFrom,
      matchTo: r.matchTo,
      matchSubject: r.matchSubject,
      matchBody: r.matchBody,
      onlyWithAttachments: r.onlyWithAttachments,
      actionMoveFolder: r.actionMoveFolder,
      actionMarkRead: r.actionMarkRead,
      actionStar: r.actionStar,
      actionMarkSpam: r.actionMarkSpam,
      actionDelete: r.actionDelete,
      priority: r.priority,
    );
    await rust_api.saveMailRule(rule: updated);
    await _loadRules();
  }

  Future<void> _deleteRule(rust_api.MailRuleDto r) async {
    await rust_api.deleteMailRule(ruleId: r.id);
    await _loadRules();
  }

  Future<void> _runSingleRule(rust_api.MailRuleDto r) async {
    final acc = widget.account;
    if (acc == null) return;
    setState(() {
      _running = true;
      _statusMsg = 'Running "${r.name}" on $_targetRunFolder…';
    });
    try {
      final res = await rust_api.runMailRuleOnFolder(
        accountId: acc.id,
        folderImapName: _targetRunFolder,
        ruleId: r.id,
      );
      if (widget.onMessagesChanged != null) {
        await widget.onMessagesChanged!();
      }
      if (!mounted) return;
      setState(() {
        _running = false;
        _statusMsg = res.summary;
      });
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(res.summary)));
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _running = false;
        _statusMsg = 'Rule execution error: $e';
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Rule error: $e')),
      );
    }
  }

  Future<void> _runAllRules() async {
    final acc = widget.account;
    if (acc == null) return;
    setState(() {
      _running = true;
      _statusMsg = 'Running all enabled rules on $_targetRunFolder…';
    });
    try {
      final res = await rust_api.runAllMailRulesOnFolder(
        accountId: acc.id,
        folderImapName: _targetRunFolder,
      );
      if (widget.onMessagesChanged != null) {
        await widget.onMessagesChanged!();
      }
      if (!mounted) return;
      setState(() {
        _running = false;
        _statusMsg = res.summary;
      });
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(res.summary)));
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _running = false;
        _statusMsg = 'Rules execution error: $e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final acc = widget.account;
    if (acc == null) {
      return const Center(
        child: Padding(
          padding: EdgeInsets.all(24),
          child: Text('Add an email account first to configure mail filtering & folder organization rules.'),
        ),
      );
    }

    final folderNames = widget.folders.isNotEmpty
        ? widget.folders.map((f) => f.imapName).toList()
        : ['INBOX'];
    if (!folderNames.contains(_targetRunFolder)) {
      _targetRunFolder = folderNames.first;
    }

    return Column(
      children: [
        if (_running || _loading) const LinearProgressIndicator(minHeight: 2),
        // Flat single-row top bar for Rules
        Container(
          height: 48,
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 10),
          decoration: const BoxDecoration(
            color: MailMasterTheme.surfaceDark,
            border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
          ),
          child: Row(
            children: [
              const Icon(Icons.rule_folder_rounded, color: MailMasterTheme.accentCyan, size: 19),
              const SizedBox(width: 8),
              DropdownButtonHideUnderline(
                child: DropdownButton<String>(
                  value: _targetRunFolder,
                  isDense: true,
                  style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: Colors.white),
                  items: folderNames
                      .map((name) => DropdownMenuItem(value: name, child: Text(name)))
                      .toList(),
                  onChanged: (v) {
                    if (v != null) setState(() => _targetRunFolder = v);
                  },
                ),
              ),
              const Spacer(),
              IconButton(
                tooltip: 'Run All Enabled Rules on $_targetRunFolder',
                visualDensity: VisualDensity.compact,
                onPressed: (_running || _rules.isEmpty) ? null : _runAllRules,
                icon: const Icon(Icons.play_arrow_rounded, size: 22, color: MailMasterTheme.accentCyan),
              ),
              FilledButton.icon(
                onPressed: _running ? null : () => _openEditor(),
                icon: const Icon(Icons.add_rounded, size: 16),
                label: const Text('Rule', style: TextStyle(fontSize: 12.5)),
                style: FilledButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                ),
              ),
            ],
          ),
        ),
        if (_statusMsg != null)
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            color: MailMasterTheme.surfaceElevated,
            child: Text(
              _statusMsg!,
              style: const TextStyle(fontSize: 12, color: MailMasterTheme.accentCyan, fontFamily: 'monospace'),
            ),
          ),
        Expanded(
          child: _rules.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(28),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Icon(Icons.filter_alt_outlined, size: 52, color: Colors.white38),
                        const SizedBox(height: 12),
                        const Text(
                          'No Mail Rules Yet',
                          style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
                        ),
                        const SizedBox(height: 6),
                        const Text(
                          'Create rules to match mail by sender, recipient, subject, body, or attachments and automatically move messages to folders, mark read, star, report spam, or delete.',
                          textAlign: TextAlign.center,
                          style: TextStyle(color: Colors.white60),
                        ),
                        const SizedBox(height: 16),
                        FilledButton.icon(
                          onPressed: () => _openEditor(),
                          icon: const Icon(Icons.add),
                          label: const Text('Create First Rule'),
                        ),
                      ],
                    ),
                  ),
                )
              : ListView.separated(
                  padding: const EdgeInsets.all(16),
                  itemCount: _rules.length,
                  separatorBuilder: (_, _) => const SizedBox(height: 10),
                  itemBuilder: (ctx, i) {
                    final r = _rules[i];
                    return Card(
                      color: MailMasterTheme.surfaceElevated,
                      child: Padding(
                        padding: const EdgeInsets.all(14),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              children: [
                                Expanded(
                                  child: Text(
                                    r.name,
                                    style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                                  ),
                                ),
                                Switch(
                                  value: r.enabled,
                                  onChanged: (v) => _toggleEnabled(r, v),
                                ),
                              ],
                            ),
                            const SizedBox(height: 6),
                            Wrap(
                              spacing: 6,
                              runSpacing: 6,
                              children: [
                                if (r.matchFrom.isNotEmpty) _pill('From: "${r.matchFrom}"', MailMasterTheme.accentCyan),
                                if (r.matchTo.isNotEmpty) _pill('To: "${r.matchTo}"', MailMasterTheme.accentCyan),
                                if (r.matchSubject.isNotEmpty) _pill('Subject: "${r.matchSubject}"', MailMasterTheme.accentCyan),
                                if (r.matchBody.isNotEmpty) _pill('Body: "${r.matchBody}"', MailMasterTheme.accentCyan),
                                if (r.onlyWithAttachments) _pill('Has Attachments', MailMasterTheme.accentCyan),
                              ],
                            ),
                            const SizedBox(height: 8),
                            Wrap(
                              spacing: 6,
                              runSpacing: 6,
                              children: [
                                if (r.actionMoveFolder != null && r.actionMoveFolder!.isNotEmpty)
                                  _pill('Move -> ${r.actionMoveFolder}', MailMasterTheme.safeGreen),
                                if (r.actionMarkRead) _pill('Mark Read', MailMasterTheme.safeGreen),
                                if (r.actionStar) _pill('Star', MailMasterTheme.warnAmber),
                                if (r.actionMarkSpam) _pill('Report Spam', MailMasterTheme.warnAmber),
                                if (r.actionDelete) _pill('Delete', MailMasterTheme.criticalRed),
                              ],
                            ),
                            const SizedBox(height: 10),
                            Wrap(
                              spacing: 8,
                              children: [
                                FilledButton.icon(
                                  onPressed: _running ? null : () => _runSingleRule(r),
                                  icon: const Icon(Icons.play_arrow_rounded, size: 16),
                                  label: Text('Run Now on $_targetRunFolder'),
                                  style: FilledButton.styleFrom(visualDensity: VisualDensity.compact),
                                ),
                                OutlinedButton.icon(
                                  onPressed: _running ? null : () => _openEditor(existing: r),
                                  icon: const Icon(Icons.edit_outlined, size: 15),
                                  label: const Text('Edit'),
                                  style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                                ),
                                TextButton.icon(
                                  onPressed: _running ? null : () => _deleteRule(r),
                                  icon: const Icon(Icons.delete_outline, size: 15, color: MailMasterTheme.criticalRed),
                                  label: const Text('Delete', style: TextStyle(color: MailMasterTheme.criticalRed)),
                                ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }

  Widget _pill(String label, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Text(
        label,
        style: TextStyle(color: color, fontSize: 11.5, fontFamily: 'monospace', fontWeight: FontWeight.w600),
      ),
    );
  }
}

class MailRuleDialogResult {
  final rust_api.MailRuleDto savedRule;
  final bool runImmediately;

  MailRuleDialogResult(this.savedRule, {required this.runImmediately});
}

/// Dialog for creating or editing a Mail Filter Rule (optionally seeded from an opened message).
class MailRuleEditorDialog extends StatefulWidget {
  final rust_api.AccountDto account;
  final List<rust_api.FolderDto> folders;
  final String sourceFolderImapName;
  final rust_api.MailRuleDto? existingRule;
  final String? seedFrom;
  final String? seedSubject;
  final Future<void> Function()? onFolderCreated;

  const MailRuleEditorDialog({
    super.key,
    required this.account,
    required this.folders,
    required this.sourceFolderImapName,
    this.existingRule,
    this.seedFrom,
    this.seedSubject,
    this.onFolderCreated,
  });

  @override
  State<MailRuleEditorDialog> createState() => _MailRuleEditorDialogState();
}

class _MailRuleEditorDialogState extends State<MailRuleEditorDialog> {
  late final TextEditingController _nameCtrl;
  late final TextEditingController _fromCtrl;
  late final TextEditingController _toCtrl;
  late final TextEditingController _subjectCtrl;
  late final TextEditingController _bodyCtrl;
  late List<rust_api.FolderDto> _folders;

  bool _onlyAttachments = false;
  String? _moveFolder;
  bool _markRead = false;
  bool _star = false;
  bool _markSpam = false;
  bool _delete = false;
  int? _previewCount;
  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _folders = List<rust_api.FolderDto>.from(widget.folders);
    final r = widget.existingRule;
    _nameCtrl = TextEditingController(
      text: r?.name ??
          (widget.seedFrom != null && widget.seedFrom!.isNotEmpty
              ? 'Organize ${widget.seedFrom}'
              : ''),
    );
    _fromCtrl = TextEditingController(text: r?.matchFrom ?? widget.seedFrom ?? '');
    _toCtrl = TextEditingController(text: r?.matchTo ?? '');
    _subjectCtrl = TextEditingController(text: r?.matchSubject ?? widget.seedSubject ?? '');
    _bodyCtrl = TextEditingController(text: r?.matchBody ?? '');
    _onlyAttachments = r?.onlyWithAttachments ?? false;
    _moveFolder = r?.actionMoveFolder;
    _markRead = r?.actionMarkRead ?? false;
    _star = r?.actionStar ?? false;
    _markSpam = r?.actionMarkSpam ?? false;
    _delete = r?.actionDelete ?? false;
  }

  @override
  void dispose() {
    _nameCtrl.dispose();
    _fromCtrl.dispose();
    _toCtrl.dispose();
    _subjectCtrl.dispose();
    _bodyCtrl.dispose();
    super.dispose();
  }

  rust_api.MailRuleDto _buildDraft() {
    return rust_api.MailRuleDto(
      id: widget.existingRule?.id ?? '',
      accountId: widget.account.id,
      name: _nameCtrl.text.trim().isEmpty ? 'Mail Organization Rule' : _nameCtrl.text.trim(),
      enabled: widget.existingRule?.enabled ?? true,
      matchFrom: _fromCtrl.text.trim(),
      matchTo: _toCtrl.text.trim(),
      matchSubject: _subjectCtrl.text.trim(),
      matchBody: _bodyCtrl.text.trim(),
      onlyWithAttachments: _onlyAttachments,
      actionMoveFolder: _moveFolder,
      actionMarkRead: _markRead,
      actionStar: _star,
      actionMarkSpam: _markSpam,
      actionDelete: _delete,
      priority: widget.existingRule?.priority ?? 0,
    );
  }

  Future<void> _previewMatches() async {
    try {
      final count = await rust_api.previewMailRuleMatches(
        accountId: widget.account.id,
        folderImapName: widget.sourceFolderImapName,
        rule: _buildDraft(),
      );
      if (!mounted) return;
      setState(() {
        _previewCount = count;
        _error = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e.toString());
    }
  }

  Future<void> _createNewFolderInline() async {
    final ctrl = TextEditingController();
    final name = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: MailMasterTheme.surfaceDark,
        title: const Text('Create New IMAP Folder'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(labelText: 'Folder Name (e.g. Receipts, Newsletters)'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, ctrl.text.trim()), child: const Text('Create')),
        ],
      ),
    );
    ctrl.dispose();
    if (name == null || name.isEmpty) return;

    try {
      final created = await rust_api.createAccountFolder(
        accountId: widget.account.id,
        folderName: name,
      );
      if (widget.onFolderCreated != null) {
        await widget.onFolderCreated!();
      }
      if (!mounted) return;
      setState(() {
        _folders.add(created);
        _moveFolder = created.imapName;
        _error = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = 'Failed creating folder: $e');
    }
  }

  Future<void> _save({required bool runNow}) async {
    final draft = _buildDraft();
    final hasCond = draft.matchFrom.isNotEmpty ||
        draft.matchTo.isNotEmpty ||
        draft.matchSubject.isNotEmpty ||
        draft.matchBody.isNotEmpty ||
        draft.onlyWithAttachments;
    if (!hasCond) {
      setState(() => _error = 'Enter at least one match condition (From, To, Subject, Body, or Attachments).');
      return;
    }
    final hasAction = (draft.actionMoveFolder != null && draft.actionMoveFolder!.isNotEmpty) ||
        draft.actionMarkRead ||
        draft.actionStar ||
        draft.actionMarkSpam ||
        draft.actionDelete;
    if (!hasAction) {
      setState(() => _error = 'Select at least one action (e.g. Move to Folder, Mark Read, Star, Spam, or Delete).');
      return;
    }

    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final saved = await rust_api.saveMailRule(rule: draft);
      if (!mounted) return;
      Navigator.pop(context, MailRuleDialogResult(saved, runImmediately: runNow));
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _saving = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final folderItems = <DropdownMenuItem<String?>>[
      const DropdownMenuItem<String?>(value: null, child: Text('(Do not move)')),
      ..._folders.map(
        (f) => DropdownMenuItem<String?>(
          value: f.imapName,
          child: Text('${f.displayName} (${f.imapName})'),
        ),
      ),
    ];
    if (_moveFolder != null && !_folders.any((f) => f.imapName == _moveFolder)) {
      folderItems.add(DropdownMenuItem<String?>(value: _moveFolder, child: Text(_moveFolder!)));
    }

    return AlertDialog(
      backgroundColor: MailMasterTheme.surfaceDark,
      title: Text(widget.existingRule == null ? 'Create Mail Filter Rule' : 'Edit Mail Filter Rule'),
      content: SizedBox(
        width: 540,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: _nameCtrl,
                decoration: const InputDecoration(labelText: 'Rule Name'),
              ),
              const SizedBox(height: 14),
              const Text('MATCH CONDITIONS (ALL NON-EMPTY MUST MATCH)', style: TextStyle(fontSize: 11, color: Colors.white54)),
              const SizedBox(height: 8),
              TextField(
                controller: _fromCtrl,
                decoration: const InputDecoration(labelText: 'From contains (email, name, or @domain)'),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _toCtrl,
                decoration: const InputDecoration(labelText: 'To / Cc contains'),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _subjectCtrl,
                decoration: const InputDecoration(labelText: 'Subject contains'),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _bodyCtrl,
                decoration: const InputDecoration(labelText: 'Body / snippet contains'),
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Only match messages with attachments'),
                value: _onlyAttachments,
                onChanged: (v) => setState(() => _onlyAttachments = v),
              ),
              Row(
                children: [
                  OutlinedButton.icon(
                    onPressed: _previewMatches,
                    icon: const Icon(Icons.search, size: 16),
                    label: Text('Preview Matches in ${widget.sourceFolderImapName}'),
                  ),
                  if (_previewCount != null) ...[
                    const SizedBox(width: 10),
                    Text(
                      '$_previewCount match(es)',
                      style: const TextStyle(color: MailMasterTheme.accentCyan, fontWeight: FontWeight.bold),
                    ),
                  ],
                ],
              ),
              const Divider(height: 22),
              const Text('ACTIONS', style: TextStyle(fontSize: 11, color: Colors.white54)),
              const SizedBox(height: 8),
              Row(
                children: [
                  Expanded(
                    child: DropdownButtonFormField<String?>(
                      initialValue: _moveFolder,
                      decoration: const InputDecoration(labelText: 'Move matching mail to folder'),
                      items: folderItems,
                      onChanged: (v) => setState(() => _moveFolder = v),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton.outlined(
                    tooltip: 'Create New IMAP Folder',
                    onPressed: _createNewFolderInline,
                    icon: const Icon(Icons.create_new_folder_outlined),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: const Text('Mark as Read'),
                value: _markRead,
                onChanged: (v) => setState(() => _markRead = v ?? false),
              ),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: const Text('Star / Flag'),
                value: _star,
                onChanged: (v) => setState(() => _star = v ?? false),
              ),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: const Text('Report as Spam (Move to Junk & train Rspamd)'),
                value: _markSpam,
                onChanged: (v) => setState(() {
                  _markSpam = v ?? false;
                  if (_markSpam) _delete = false;
                }),
              ),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: const Text('Delete (Move to Trash)'),
                value: _delete,
                onChanged: (v) => setState(() {
                  _delete = v ?? false;
                  if (_delete) _markSpam = false;
                }),
              ),
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(_error!, style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 12.5)),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _saving ? null : () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        OutlinedButton(
          onPressed: _saving ? null : () => _save(runNow: false),
          child: const Text('Save'),
        ),
        FilledButton.icon(
          onPressed: _saving ? null : () => _save(runNow: true),
          icon: const Icon(Icons.play_arrow_rounded, size: 17),
          label: Text('Save & Run on ${widget.sourceFolderImapName}'),
        ),
      ],
    );
  }
}
