import 'dart:async';

import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;

/// Encrypted Contacts & Outlook-Style Synced Remembered Contacts Manager.
///
/// Supports:
/// - Two-way CardDAV sync over OAuth2 Bearer (zero App Passwords on OAuth-enabled SOGo)
///   or Basic Auth fallback.
/// - Saved Contacts (`personal`), Synced Remembered Contacts (`mailmaster-collected/`),
///   and Read-Only Domain Directories.
/// - One-tap Promote (Remembered -> Saved), Forget (`×`, synced across devices), and Compose.
class ContactsView extends StatefulWidget {
  final rust_api.AccountDto? account;
  final void Function(String recipient)? onComposeTo;

  const ContactsView({
    super.key,
    required this.account,
    this.onComposeTo,
  });

  @override
  State<ContactsView> createState() => _ContactsViewState();
}

class _ContactsViewState extends State<ContactsView> {
  List<rust_api.AddressBookDto> _books = [];
  List<rust_api.ContactDto> _contacts = [];
  String _tierFilter = 'all'; // 'all' | 'saved' | 'remembered' | 'directory'
  bool _loading = false;
  bool _syncing = false;
  bool _trayExpanded = false;
  String? _statusText;
  String? _error;
  final _searchCtrl = TextEditingController();
  Timer? _searchDebounce;

  @override
  void initState() {
    super.initState();
    _loadLocal(autoBackfill: true);
  }

  @override
  void didUpdateWidget(covariant ContactsView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.account?.id != widget.account?.id) {
      _searchCtrl.clear();
      _statusText = null;
      _error = null;
      _loadLocal(autoBackfill: true);
    }
  }

  @override
  void dispose() {
    _searchDebounce?.cancel();
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadLocal({bool autoBackfill = false}) async {
    final acc = widget.account;
    if (acc == null) {
      setState(() {
        _books = [];
        _contacts = [];
        _loading = false;
      });
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final books = await rust_api.listAccountAddressBooks(accountId: acc.id);
      var contacts = await rust_api.listContacts(
        accountId: acc.id,
        tierFilter: _tierFilter == 'all' ? null : _tierFilter,
        query: _searchCtrl.text.trim().isEmpty ? null : _searchCtrl.text.trim(),
        limit: 300,
      );
      if (autoBackfill && contacts.isEmpty && _searchCtrl.text.trim().isEmpty) {
        final added = await rust_api.backfillRememberedContacts(accountId: acc.id);
        if (added > 0) {
          contacts = await rust_api.listContacts(
            accountId: acc.id,
            tierFilter: _tierFilter == 'all' ? null : _tierFilter,
            query: null,
            limit: 300,
          );
        }
      }
      if (!mounted) return;
      setState(() {
        _books = books;
        _contacts = contacts;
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

  Future<void> _syncNow() async {
    final acc = widget.account;
    if (acc == null || _syncing) return;
    setState(() {
      _syncing = true;
      _error = null;
      _statusText = 'Syncing CardDAV address books & remembered contacts…';
    });
    try {
      final outcome = await rust_api.syncAccountContacts(accountId: acc.id);
      if (!mounted) return;
      setState(() {
        _syncing = false;
        _statusText = outcome.note;
      });
      await _loadLocal();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _syncing = false;
        _error = e.toString();
        _statusText = null;
      });
    }
  }

  Future<void> _scanSentFolder() async {
    final acc = widget.account;
    if (acc == null) return;
    setState(() => _syncing = true);
    try {
      final added = await rust_api.backfillRememberedContacts(accountId: acc.id);
      if (!mounted) return;
      setState(() {
        _syncing = false;
        _statusText = added > 0
            ? 'Learned $added recipient(s) from Sent mail into Remembered Contacts.'
            : 'Sent-folder memory list is already up to date.';
      });
      await _loadLocal();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _syncing = false;
        _error = e.toString();
      });
    }
  }

  Future<void> _forgetRemembered(rust_api.ContactDto c) async {
    final acc = widget.account;
    if (acc == null) return;
    try {
      await rust_api.forgetRememberedContact(accountId: acc.id, contactId: c.id);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Forgot ${c.email} across synced devices')),
      );
      await _loadLocal();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Error: $e')),
      );
    }
  }

  Future<void> _promoteRemembered(rust_api.ContactDto c) async {
    final acc = widget.account;
    if (acc == null) return;
    try {
      await rust_api.promoteRememberedContact(accountId: acc.id, contactId: c.id);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Saved ${c.displayName} to Personal Contacts')),
      );
      await _loadLocal();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Error: $e')),
      );
    }
  }

  Future<void> _deleteContact(rust_api.ContactDto c) async {
    final acc = widget.account;
    if (acc == null) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: MailMasterTheme.surfaceDark,
        title: const Text('Delete Contact?'),
        content: Text('Delete "${c.displayName}" (${c.email}) from MailMaster and synced CardDAV?'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: MailMasterTheme.criticalRed),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await rust_api.deleteContact(accountId: acc.id, contactId: c.id);
      await _loadLocal();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Delete failed: $e')),
      );
    }
  }

  Future<void> _openEditor({rust_api.ContactDto? existing}) async {
    final acc = widget.account;
    if (acc == null) return;

    final nameCtrl = TextEditingController(text: existing?.displayName ?? '');
    final emailCtrl = TextEditingController(text: existing?.email ?? '');
    final extraEmailsCtrl = TextEditingController(text: (existing?.additionalEmails ?? []).join(', '));
    final phonesCtrl = TextEditingController(text: (existing?.phones ?? []).join(', '));
    final orgCtrl = TextEditingController(text: existing?.organization ?? '');
    final titleCtrl = TextEditingController(text: existing?.title ?? '');
    final notesCtrl = TextEditingController(text: existing?.notes ?? '');

    final writableBooks = _books.where((b) => !b.isReadOnly && b.kind != 'collected').toList();
    String selectedBookHref = existing?.addressBookHref ??
        (writableBooks.isNotEmpty ? writableBooks.first.href : 'local');
    bool saving = false;
    String? dlgErr;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlg) => AlertDialog(
          backgroundColor: MailMasterTheme.surfaceDark,
          title: Text(existing == null ? 'New Contact' : 'Edit Contact'),
          content: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  TextField(
                    controller: nameCtrl,
                    decoration: const InputDecoration(labelText: 'Full Name', isDense: true),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: emailCtrl,
                    keyboardType: TextInputType.emailAddress,
                    decoration: const InputDecoration(labelText: 'Primary Email', isDense: true),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: extraEmailsCtrl,
                    keyboardType: TextInputType.emailAddress,
                    decoration: const InputDecoration(
                      labelText: 'Additional Emails (comma-separated)',
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: phonesCtrl,
                    keyboardType: TextInputType.phone,
                    decoration: const InputDecoration(
                      labelText: 'Phone Numbers (comma-separated)',
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 10),
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: orgCtrl,
                          decoration: const InputDecoration(labelText: 'Organization', isDense: true),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: TextField(
                          controller: titleCtrl,
                          decoration: const InputDecoration(labelText: 'Title', isDense: true),
                        ),
                      ),
                    ],
                  ),
                  if (writableBooks.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    DropdownButtonFormField<String>(
                      initialValue: writableBooks.any((b) => b.href == selectedBookHref)
                          ? selectedBookHref
                          : writableBooks.first.href,
                      decoration: const InputDecoration(labelText: 'Address Book', isDense: true),
                      items: writableBooks
                          .map((b) => DropdownMenuItem(value: b.href, child: Text(b.displayName)))
                          .toList(),
                      onChanged: (v) {
                        if (v != null) setDlg(() => selectedBookHref = v);
                      },
                    ),
                  ],
                  const SizedBox(height: 10),
                  TextField(
                    controller: notesCtrl,
                    maxLines: 3,
                    decoration: const InputDecoration(labelText: 'Notes (Encrypted)', isDense: true),
                  ),
                  if (dlgErr != null) ...[
                    const SizedBox(height: 8),
                    Text(dlgErr!, style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 12)),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            TextButton(onPressed: saving ? null : () => Navigator.pop(ctx), child: const Text('Cancel')),
            FilledButton.icon(
              onPressed: saving
                  ? null
                  : () async {
                      final name = nameCtrl.text.trim();
                      final email = emailCtrl.text.trim();
                      if (name.isEmpty && email.isEmpty) {
                        setDlg(() => dlgErr = 'Enter at least a name or email address.');
                        return;
                      }
                      setDlg(() {
                        saving = true;
                        dlgErr = null;
                      });
                      try {
                        final extras = extraEmailsCtrl.text
                            .split(',')
                            .map((s) => s.trim())
                            .where((s) => s.isNotEmpty)
                            .toList();
                        final phones = phonesCtrl.text
                            .split(',')
                            .map((s) => s.trim())
                            .where((s) => s.isNotEmpty)
                            .toList();
                        final dto = rust_api.ContactDto(
                          id: existing?.id ?? '',
                          accountId: acc.id,
                          addressBookHref: selectedBookHref,
                          contactUid: existing?.contactUid ?? '',
                          tier: 'saved',
                          displayName: name.isEmpty ? email : name,
                          email: email,
                          additionalEmails: extras,
                          phones: phones,
                          organization: orgCtrl.text.trim(),
                          title: titleCtrl.text.trim(),
                          notes: notesCtrl.text.trim(),
                          interactionCount: existing?.interactionCount ?? 0,
                          lastInteractedAt: existing?.lastInteractedAt ?? 0,
                          isSynced: existing?.isSynced ?? false,
                        );
                        await rust_api.saveContact(accountId: acc.id, contact: dto);
                        if (ctx.mounted) Navigator.pop(ctx);
                        await _loadLocal();
                      } catch (e) {
                        setDlg(() {
                          saving = false;
                          dlgErr = e.toString();
                        });
                      }
                    },
              icon: saving
                  ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.save_rounded, size: 16),
              label: Text(saving ? 'Saving…' : 'Save & Sync'),
            ),
          ],
        ),
      ),
    );

    nameCtrl.dispose();
    emailCtrl.dispose();
    extraEmailsCtrl.dispose();
    phonesCtrl.dispose();
    orgCtrl.dispose();
    titleCtrl.dispose();
    notesCtrl.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final acc = widget.account;
    if (acc == null) {
      return const Center(
        child: Text('Add or select an account to manage encrypted Contacts.', style: TextStyle(color: Colors.white60)),
      );
    }

    return Column(
      children: [
        // Compact Flat Single-Row 48dp Top Bar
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
              const Icon(Icons.contacts_rounded, size: 18, color: MailMasterTheme.accentCyan),
              const SizedBox(width: 8),
              const Text('Contacts', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 15)),
              const SizedBox(width: 8),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                decoration: BoxDecoration(
                  color: MailMasterTheme.surfaceElevated,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  '${_contacts.length}',
                  style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: Colors.white60),
                ),
              ),
              const Spacer(),
              IconButton(
                tooltip: 'Sync CardDAV (OAuth2)',
                visualDensity: VisualDensity.compact,
                onPressed: _syncing ? null : _syncNow,
                icon: _syncing
                    ? const SizedBox(width: 15, height: 15, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.sync_rounded, size: 19),
              ),
              FilledButton.icon(
                onPressed: () => _openEditor(),
                icon: const Icon(Icons.person_add_alt_1_rounded, size: 15),
                label: const Text('Add', style: TextStyle(fontSize: 12)),
                style: FilledButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                ),
              ),
              IconButton(
                tooltip: _trayExpanded ? 'Hide Filters' : 'Filters & Memory List Tools',
                visualDensity: VisualDensity.compact,
                onPressed: () => setState(() => _trayExpanded = !_trayExpanded),
                icon: Icon(
                  _trayExpanded ? Icons.expand_less_rounded : Icons.expand_more_rounded,
                  size: 22,
                  color: (_trayExpanded || _tierFilter != 'all') ? MailMasterTheme.accentCyan : null,
                ),
              ),
            ],
          ),
        ),

        // Collapsible Dropdown Tray (Filter Chips + Sent Scan)
        if (_trayExpanded)
          Container(
            width: double.infinity,
            padding: const EdgeInsets.fromLTRB(12, 8, 12, 10),
            decoration: const BoxDecoration(
              color: MailMasterTheme.surfaceElevated,
              border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
            ),
            child: Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                for (final item in const [
                  ('all', 'All'),
                  ('saved', 'Saved'),
                  ('remembered', 'Remembered (Memory List)'),
                  ('directory', 'Directory'),
                ])
                  ChoiceChip(
                    label: Text(item.$2, style: const TextStyle(fontSize: 12)),
                    selected: _tierFilter == item.$1,
                    visualDensity: VisualDensity.compact,
                    onSelected: (_) {
                      setState(() => _tierFilter = item.$1);
                      _loadLocal();
                    },
                  ),
                OutlinedButton.icon(
                  onPressed: _syncing ? null : _scanSentFolder,
                  icon: const Icon(Icons.history_edu_rounded, size: 15),
                  label: const Text('Learn from Sent Mail', style: TextStyle(fontSize: 12)),
                  style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                ),
              ],
            ),
          ),

        // Encrypted Search Field
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 8, 12, 6),
          child: TextField(
            controller: _searchCtrl,
            onChanged: (_) {
              _searchDebounce?.cancel();
              _searchDebounce = Timer(const Duration(milliseconds: 180), () => _loadLocal());
            },
            decoration: InputDecoration(
              isDense: true,
              hintText: 'Search encrypted contacts, remembered people, or organizations…',
              prefixIcon: const Icon(Icons.search_rounded, size: 18),
              suffixIcon: _searchCtrl.text.isNotEmpty
                  ? IconButton(
                      icon: const Icon(Icons.close_rounded, size: 16),
                      onPressed: () {
                        _searchCtrl.clear();
                        _loadLocal();
                      },
                    )
                  : null,
            ),
          ),
        ),

        if (_statusText != null)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 2),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(_statusText!, style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.safeGreen)),
            ),
          ),
        if (_error != null)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 2),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(_error!, style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.criticalRed)),
            ),
          ),

        // Contacts List
        Expanded(
          child: _loading
              ? const Center(child: CircularProgressIndicator())
              : _contacts.isEmpty
                  ? Center(
                      child: Padding(
                        padding: const EdgeInsets.all(24),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(Icons.contacts_outlined, size: 42, color: Colors.white30),
                            const SizedBox(height: 10),
                            const Text(
                              'No contacts in this view yet',
                              style: TextStyle(fontWeight: FontWeight.w600, fontSize: 15),
                            ),
                            const SizedBox(height: 6),
                            const Text(
                              'Tap Sync to pull your Mailcow CardDAV address books via OAuth2, or send an email to automatically build your synced Remembered Contacts memory list.',
                              textAlign: TextAlign.center,
                              style: TextStyle(color: Colors.white60, fontSize: 12.5),
                            ),
                            const SizedBox(height: 14),
                            Wrap(
                              spacing: 8,
                              children: [
                                FilledButton.icon(
                                  onPressed: _syncNow,
                                  icon: const Icon(Icons.sync_rounded, size: 16),
                                  label: const Text('Sync CardDAV'),
                                ),
                                OutlinedButton.icon(
                                  onPressed: _scanSentFolder,
                                  icon: const Icon(Icons.history_edu_rounded, size: 16),
                                  label: const Text('Scan Sent Folder'),
                                ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    )
                  : ListView.separated(
                      padding: const EdgeInsets.fromLTRB(12, 4, 12, 20),
                      itemCount: _contacts.length,
                      separatorBuilder: (_, _) => const SizedBox(height: 6),
                      itemBuilder: (ctx, i) => _buildContactCard(_contacts[i]),
                    ),
        ),
      ],
    );
  }

  Widget _buildContactCard(rust_api.ContactDto c) {
    final isRemembered = c.tier == 'remembered';
    final isDirectory = c.tier == 'directory';
    final badgeColor = isRemembered
        ? MailMasterTheme.warnAmber
        : (isDirectory ? Colors.purpleAccent : MailMasterTheme.accentCyan);
    final badgeLabel = isRemembered
        ? 'Remembered${c.interactionCount > 0 ? ' · ${c.interactionCount}×' : ''}'
        : (isDirectory ? 'Directory' : 'Saved');
    final initial = (c.displayName.isNotEmpty ? c.displayName : c.email).trim();
    final letter = initial.isNotEmpty ? initial.characters.first.toUpperCase() : '?';

    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            CircleAvatar(
              radius: 19,
              backgroundColor: badgeColor.withValues(alpha: 0.18),
              child: Text(
                letter,
                style: TextStyle(color: badgeColor, fontWeight: FontWeight.bold, fontSize: 15),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Flexible(
                        child: Text(
                          c.displayName,
                          style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14.5),
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                      const SizedBox(width: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                        decoration: BoxDecoration(
                          color: badgeColor.withValues(alpha: 0.14),
                          borderRadius: BorderRadius.circular(5),
                          border: Border.all(color: badgeColor.withValues(alpha: 0.4)),
                        ),
                        child: Text(
                          badgeLabel,
                          style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w600, color: badgeColor),
                        ),
                      ),
                      if (c.isSynced) ...[
                        const SizedBox(width: 5),
                        const Tooltip(
                          message: 'Synced to CardDAV server',
                          child: Icon(Icons.cloud_done_outlined, size: 14, color: MailMasterTheme.safeGreen),
                        ),
                      ],
                    ],
                  ),
                  if (c.email.isNotEmpty) ...[
                    const SizedBox(height: 2),
                    SelectableText(
                      c.email,
                      style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5, color: Colors.white70),
                    ),
                  ],
                  if (c.organization.isNotEmpty || c.title.isNotEmpty || c.phones.isNotEmpty) ...[
                    const SizedBox(height: 3),
                    Text(
                      [
                        if (c.title.isNotEmpty) c.title,
                        if (c.organization.isNotEmpty) c.organization,
                        if (c.phones.isNotEmpty) c.phones.first,
                      ].join(' · '),
                      style: const TextStyle(fontSize: 12, color: Colors.white54),
                    ),
                  ],
                  if (isRemembered && c.lastInteractedAt > 0) ...[
                    const SizedBox(height: 2),
                    Text(
                      'Last emailed ${DateFormat.yMMMd().format(DateTime.fromMillisecondsSinceEpoch(c.lastInteractedAt * 1000))}',
                      style: const TextStyle(fontSize: 11, color: Colors.white38),
                    ),
                  ],
                ],
              ),
            ),
            Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (c.email.isNotEmpty && widget.onComposeTo != null)
                  IconButton(
                    tooltip: 'Compose Email',
                    visualDensity: VisualDensity.compact,
                    onPressed: () {
                      final formatted = c.displayName.isNotEmpty &&
                              c.displayName.toLowerCase() != c.email.toLowerCase()
                          ? '${c.displayName} <${c.email}>'
                          : c.email;
                      widget.onComposeTo!(formatted);
                    },
                    icon: const Icon(Icons.mail_outline_rounded, size: 18, color: MailMasterTheme.accentCyan),
                  ),
                if (isRemembered) ...[
                  IconButton(
                    tooltip: 'Save to Personal Contacts',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => _promoteRemembered(c),
                    icon: const Icon(Icons.person_add_rounded, size: 18, color: MailMasterTheme.safeGreen),
                  ),
                  IconButton(
                    tooltip: 'Forget Remembered Contact (all devices)',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => _forgetRemembered(c),
                    icon: const Icon(Icons.close_rounded, size: 18, color: MailMasterTheme.warnAmber),
                  ),
                ] else if (!isDirectory) ...[
                  IconButton(
                    tooltip: 'Edit Contact',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => _openEditor(existing: c),
                    icon: const Icon(Icons.edit_outlined, size: 18),
                  ),
                  IconButton(
                    tooltip: 'Delete Contact',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => _deleteContact(c),
                    icon: const Icon(Icons.delete_outline_rounded, size: 18, color: Colors.white54),
                  ),
                ],
              ],
            ),
          ],
        ),
      ),
    );
  }
}
