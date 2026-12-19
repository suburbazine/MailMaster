import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;
import '../mail/spam_reporting_dialogs.dart';
import 'rspamd_profile_card.dart';

/// Dedicated Mailcow Operations & Security Dashboard:
/// - Live Server Diagnostics (TLS 1.3 / IMAPS / SMTPS / ManageSieve) — zero pre-populated hostnames
/// - Automatic per-mailbox OAuth2 Bearer access (zero API keys) OR optional admin API key fallback
/// - Per-Account Rspamd Spam Profile (strictness presets, thresholds, quarantine capture/digest, allowlist/blocklist)
/// - Quarantine Center (list, release, whitelist, delete)
/// - Per-user Rspamd History (scores & symbols)
/// - Disposable Burner (`spamalias`) Creator & Manager (copy, extend, make permanent, delete)
class MailcowToolsView extends StatefulWidget {
  final rust_api.AccountDto? account;
  final void Function(String aliasAddress, List<Map<String, dynamic>> aliases)? onComposeAsAlias;

  const MailcowToolsView({
    super.key,
    required this.account,
    this.onComposeAsAlias,
  });

  @override
  State<MailcowToolsView> createState() => _MailcowToolsViewState();
}

class _MailcowToolsViewState extends State<MailcowToolsView> {
  final _probeHostCtrl = TextEditingController();
  Map<String, dynamic>? _liveDiag;
  Map<String, dynamic>? _rspamdProfile;
  List<Map<String, dynamic>> _policies = [];
  List<Map<String, dynamic>> _quarantine = [];
  List<Map<String, dynamic>> _rspamdLogs = [];
  List<Map<String, dynamic>> _aliases = [];
  bool _loadingDiag = false;
  bool _loadingApi = false;
  bool _hasFetchedApi = false;
  bool _busyAlias = false;
  bool _savingProfile = false;
  int _burnerValidityHours = 24;
  String? _apiStatus;

  bool _canUseMailcowApi(rust_api.AccountDto? acc) {
    if (acc == null) return false;
    if (acc.hasMailcowApiKey) return true;
    final hasBase = (acc.mailcowBaseUrl ?? '').trim().isNotEmpty || acc.accountKind == 'mailcow';
    return hasBase && acc.authMethod == 'oauth2' && acc.hasOauthTokens;
  }

  @override
  void initState() {
    super.initState();
    if (_canUseMailcowApi(widget.account)) {
      _refreshMailcowApi();
    }
  }

  @override
  void didUpdateWidget(covariant MailcowToolsView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.account?.id != widget.account?.id) {
      setState(() {
        _rspamdProfile = null;
        _policies = [];
        _quarantine = [];
        _rspamdLogs = [];
        _aliases = [];
        _hasFetchedApi = false;
        _apiStatus = null;
      });
      if (_canUseMailcowApi(widget.account)) {
        _refreshMailcowApi();
      }
    }
  }

  @override
  void dispose() {
    _probeHostCtrl.dispose();
    super.dispose();
  }

  Future<void> _runLiveServerCheck() async {
    final typed = _probeHostCtrl.text.trim();
    final host = typed.isNotEmpty ? typed : (widget.account?.imapHost ?? '');
    if (host.isEmpty) {
      setState(() => _apiStatus = 'Enter a Mailcow hostname (or click a bookmark) to probe.');
      return;
    }
    setState(() {
      _loadingDiag = true;
      _apiStatus = null;
    });
    try {
      final raw = await rust_api.runLiveMailcowDiagnosticsJson(
        hostname: host,
        username: null,
        password: null,
        pinnedCertSha256: widget.account?.pinnedSpkiSha256,
      );
      if (!mounted) return;
      setState(() {
        _liveDiag = jsonDecode(raw) as Map<String, dynamic>;
        _loadingDiag = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _apiStatus = e.toString();
        _loadingDiag = false;
      });
    }
  }

  Future<void> _refreshMailcowApi() async {
    final acc = widget.account;
    if (acc == null) return;
    setState(() {
      _loadingApi = true;
      _apiStatus = null;
    });
    final errs = <String>[];
    Map<String, dynamic>? nextProfile = _rspamdProfile;
    List<Map<String, dynamic>> nextPol = _policies;
    List<Map<String, dynamic>> nextQ = _quarantine;
    List<Map<String, dynamic>> nextR = _rspamdLogs;
    List<Map<String, dynamic>> nextA = _aliases;

    try {
      final pRaw = await rust_api.mailcowGetRspamdProfileJson(accountId: acc.id);
      nextProfile = jsonDecode(pRaw) as Map<String, dynamic>;
    } catch (e) {
      errs.add('Rspamd Profile: $e');
    }

    try {
      final polRaw = await rust_api.mailcowListMailboxPoliciesJson(accountId: acc.id);
      nextPol = (jsonDecode(polRaw) as List<dynamic>).cast<Map<String, dynamic>>();
    } catch (e) {
      errs.add('Policies: $e');
    }

    try {
      final qRaw = await rust_api.mailcowListQuarantineJson(accountId: acc.id);
      nextQ = (jsonDecode(qRaw) as List<dynamic>).cast<Map<String, dynamic>>();
    } catch (e) {
      errs.add('Quarantine: $e');
    }

    try {
      final rRaw = await rust_api.mailcowRspamdHistoryJson(accountId: acc.id, count: 30);
      nextR = (jsonDecode(rRaw) as List<dynamic>).cast<Map<String, dynamic>>();
    } catch (e) {
      errs.add('Rspamd: $e');
    }

    try {
      final aRaw = await rust_api.mailcowListAliasesJson(accountId: acc.id);
      nextA = (jsonDecode(aRaw) as List<dynamic>).cast<Map<String, dynamic>>();
    } catch (e) {
      errs.add('Aliases: $e');
    }

    if (!mounted) return;
    setState(() {
      _rspamdProfile = nextProfile;
      _policies = nextPol;
      _quarantine = nextQ;
      _rspamdLogs = nextR;
      _aliases = nextA;
      _hasFetchedApi = true;
      _loadingApi = false;
      _apiStatus = errs.isEmpty ? null : errs.join('\n');
    });
  }

  Future<void> _saveRspamdScore({
    required bool useDefault,
    required double lowScore,
    required double highScore,
  }) async {
    final acc = widget.account;
    if (acc == null || _savingProfile) return;
    setState(() => _savingProfile = true);
    try {
      await rust_api.mailcowSetRspamdScore(
        accountId: acc.id,
        useDefault: useDefault,
        lowScore: lowScore,
        highScore: highScore,
      );
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            useDefault
                ? 'Reset ${acc.email} to server default Rspamd thresholds'
                : 'Saved Rspamd thresholds for ${acc.email} (Junk >= ${lowScore.toStringAsFixed(1)}, Reject >= ${highScore.toStringAsFixed(1)})',
          ),
        ),
      );
      await _refreshMailcowApi();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Failed updating Rspamd profile: $e'),
        ),
      );
    } finally {
      if (mounted) setState(() => _savingProfile = false);
    }
  }

  Future<void> _saveQuarantineSettings({String? category, String? notification}) async {
    final acc = widget.account;
    if (acc == null || _savingProfile) return;
    setState(() => _savingProfile = true);
    try {
      await rust_api.mailcowSetQuarantineSettings(
        accountId: acc.id,
        category: category,
        notification: notification,
      );
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            category != null
                ? 'Updated Quarantine capture mode for ${acc.email}'
                : 'Updated Quarantine digest frequency for ${acc.email}',
          ),
        ),
      );
      await _refreshMailcowApi();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Failed updating Quarantine setting: $e'),
        ),
      );
    } finally {
      if (mounted) setState(() => _savingProfile = false);
    }
  }

  Future<void> _addMailboxPolicy({required bool isBlacklist, required String pattern}) async {
    final acc = widget.account;
    if (acc == null || _savingProfile) return;
    setState(() => _savingProfile = true);
    try {
      await rust_api.mailcowAddMailboxPolicy(
        accountId: acc.id,
        isBlacklist: isBlacklist,
        pattern: pattern,
      );
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            isBlacklist
                ? 'Blocked $pattern for ${acc.email}'
                : 'Allowed $pattern for ${acc.email}',
          ),
        ),
      );
      await _refreshMailcowApi();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Failed saving sender rule: $e'),
        ),
      );
    } finally {
      if (mounted) setState(() => _savingProfile = false);
    }
  }

  Future<void> _deleteMailboxPolicy(int prefid) async {
    final acc = widget.account;
    if (acc == null || _savingProfile) return;
    setState(() => _savingProfile = true);
    try {
      await rust_api.mailcowDeleteMailboxPolicy(accountId: acc.id, prefid: prefid);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Removed sender policy rule')),
      );
      await _refreshMailcowApi();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Failed removing sender rule: $e'),
        ),
      );
    } finally {
      if (mounted) setState(() => _savingProfile = false);
    }
  }

  Future<void> _createBurnerAlias() async {
    final acc = widget.account;
    if (acc == null || !acc.email.contains('@') || _busyAlias) return;
    final domain = acc.email.split('@').last;
    setState(() => _busyAlias = true);
    try {
      final res = await rust_api.mailcowCreateTempAlias(
        accountId: acc.id,
        domain: domain,
        validityHours: _burnerValidityHours,
      );
      String? createdAddr;
      try {
        final decoded = jsonDecode(res);
        if (decoded is Map<String, dynamic> && decoded['address'] is String) {
          createdAddr = (decoded['address'] as String).trim();
        }
      } catch (_) {}

      if (createdAddr != null && createdAddr.isNotEmpty) {
        await Clipboard.setData(ClipboardData(text: createdAddr));
      }
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            createdAddr != null && createdAddr.isNotEmpty
                ? 'Created & copied burner alias: $createdAddr'
                : 'Created temporary burner alias',
          ),
        ),
      );
      await _refreshMailcowApi();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Failed creating burner alias: $e'),
        ),
      );
    } finally {
      if (mounted) setState(() => _busyAlias = false);
    }
  }

  Future<void> _manageTempAlias(String address, String action, {int hours = 24}) async {
    final acc = widget.account;
    if (acc == null || _busyAlias) return;
    setState(() => _busyAlias = true);
    try {
      await rust_api.mailcowManageTempAlias(
        accountId: acc.id,
        address: address,
        action: action,
        validityHours: hours,
      );
      if (!mounted) return;
      final msg = switch (action) {
        'delete' => 'Deleted burner alias $address',
        'permanent' => 'Marked $address as permanent',
        _ => 'Extended $address by ${hours}h',
      };
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
      await _refreshMailcowApi();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Alias update failed: $e'),
        ),
      );
    } finally {
      if (mounted) setState(() => _busyAlias = false);
    }
  }

  String _formatValidity(dynamic validity, bool permanent) {
    if (permanent) return 'Permanent';
    if (validity is num && validity > 0) {
      final dt = DateTime.fromMillisecondsSinceEpoch(validity.toInt() * 1000);
      return 'Expires ${DateFormat('MMM d, HH:mm').format(dt)}';
    }
    return 'Temporary';
  }

  @override
  Widget build(BuildContext context) {
    final acc = widget.account;
    final palette = MailMasterTheme.paletteOf(context);
    final apiReady = _canUseMailcowApi(acc);
    final usingOAuthZeroKey = apiReady && acc != null && !acc.hasMailcowApiKey;
    final burnerAliases = _aliases.where((a) => a['is_temp'] == true).toList();
    final regularAliases = _aliases.where((a) => a['is_temp'] != true).toList();

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.dns_rounded, color: palette.accent, size: 26),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      acc != null
                          ? 'Mailcow Security Center — ${acc.imapHost}'
                          : 'Mailcow Security Center',
                      style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.bold),
                    ),
                    Text(
                      'Per-mailbox Quarantine, Rspamd score history, disposable spam aliases & TLS 1.3 diagnostics',
                      style: TextStyle(color: palette.textSecondary, fontSize: 13),
                    ),
                  ],
                ),
              ),
              if (apiReady)
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: MailMasterTheme.safeGreen.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: MailMasterTheme.safeGreen.withValues(alpha: 0.45)),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(Icons.verified_user_rounded, size: 15, color: MailMasterTheme.safeGreen),
                      const SizedBox(width: 6),
                      Text(
                        usingOAuthZeroKey
                            ? 'OAuth2 Scoped (Zero API Keys)'
                            : 'Admin API Key Connected',
                        style: const TextStyle(
                          fontSize: 11.5,
                          fontWeight: FontWeight.w700,
                          color: MailMasterTheme.safeGreen,
                        ),
                      ),
                    ],
                  ),
                ),
            ],
          ),
          const SizedBox(height: 14),

          // Manual probe bar + optional bookmark button (no pre-populated host)
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _probeHostCtrl,
                  decoration: InputDecoration(
                    labelText: 'Server Hostname to Probe',
                    hintText: acc?.imapHost ?? 'mail.example.com',
                    isDense: true,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              ActionChip(
                avatar: const Icon(Icons.bookmark_outline, size: 16),
                label: const Text('Xtremission'),
                onPressed: () => setState(() => _probeHostCtrl.text = 'mail.xtremission.com'),
              ),
              const SizedBox(width: 8),
              FilledButton.icon(
                onPressed: _loadingDiag ? null : _runLiveServerCheck,
                icon: _loadingDiag
                    ? const SizedBox(width: 15, height: 15, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.radar_rounded, size: 18),
                label: const Text('Probe Live Server'),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                onPressed: () => SpamReportingSettingsDialog.show(context),
                icon: const Icon(Icons.report_gmailerrorred_rounded, size: 16, color: MailMasterTheme.warnAmber),
                label: const Text('Spam Feedback'),
              ),
            ],
          ),

          if (_liveDiag != null) ...[
            const SizedBox(height: 16),
            _buildLiveDiagCard(_liveDiag!, palette),
          ],

          if (apiReady && acc != null && _rspamdProfile != null) ...[
            const SizedBox(height: 16),
            RspamdProfileCard(
              accountEmail: acc.email,
              profile: _rspamdProfile!,
              policies: _policies,
              saving: _savingProfile || _loadingApi,
              onSaveScore: _saveRspamdScore,
              onSaveQuarantine: _saveQuarantineSettings,
              onAddPolicy: _addMailboxPolicy,
              onDeletePolicy: _deleteMailboxPolicy,
            ),
          ],

          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Icon(Icons.shield_outlined, color: palette.accent),
                      Text(
                        'Quarantine, Rspamd & Burner Spam Aliases',
                        style: TextStyle(
                          fontWeight: FontWeight.bold,
                          fontSize: 15.5,
                          color: palette.textPrimary,
                        ),
                      ),
                      if (apiReady) ...[
                        const SizedBox(width: 8),
                        DropdownButton<int>(
                          isDense: true,
                          value: _burnerValidityHours,
                          items: const [
                            DropdownMenuItem(value: 1, child: Text('1h Burner')),
                            DropdownMenuItem(value: 24, child: Text('24h Burner')),
                            DropdownMenuItem(value: 168, child: Text('7d Burner')),
                            DropdownMenuItem(value: 720, child: Text('30d Burner')),
                          ],
                          onChanged: _busyAlias
                              ? null
                              : (v) {
                                  if (v != null) setState(() => _burnerValidityHours = v);
                                },
                        ),
                        FilledButton.icon(
                          onPressed: _busyAlias ? null : _createBurnerAlias,
                          icon: const Icon(Icons.add_circle_outline, size: 16),
                          label: const Text('New Burner Alias'),
                        ),
                        FilledButton.tonalIcon(
                          onPressed: _loadingApi ? null : _refreshMailcowApi,
                          icon: _loadingApi
                              ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                              : const Icon(Icons.refresh, size: 16),
                          label: const Text('Refresh'),
                        ),
                      ],
                    ],
                  ),
                  const SizedBox(height: 10),
                  if (!apiReady)
                    Text(
                      'Sign in with a Mailcow OAuth2 account (like Xtremission) to automatically manage your Quarantine, '
                      'per-mailbox Rspamd history, and disposable spamalias addresses with zero API keys — or add an optional Mailcow API key in Account Setup.',
                      style: TextStyle(color: palette.textSecondary, fontSize: 13),
                    ),
                  if (_apiStatus != null) ...[
                    const SizedBox(height: 8),
                    Text(_apiStatus!, style: const TextStyle(color: MailMasterTheme.warnAmber, fontSize: 12.5)),
                  ],
                  if (_loadingApi && !_hasFetchedApi) ...[
                    const SizedBox(height: 16),
                    const LinearProgressIndicator(minHeight: 2),
                  ],

                  // 1. Disposable Burner Spam Aliases
                  if (apiReady && _hasFetchedApi) ...[
                    const SizedBox(height: 16),
                    Text(
                      'Disposable Burner Spam Aliases (${burnerAliases.length})',
                      style: TextStyle(fontWeight: FontWeight.bold, color: palette.textPrimary),
                    ),
                    const SizedBox(height: 6),
                    if (burnerAliases.isEmpty)
                      Text(
                        'No active burner aliases yet. Click "New Burner Alias" to mint a disposable address that can receive and send mail via ${acc?.email ?? "your mailbox"}.',
                        style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                      )
                    else
                      ...burnerAliases.map((a) {
                        final addr = (a['address'] ?? '').toString();
                        final perm = a['permanent'] == true;
                        final validityText = _formatValidity(a['validity'], perm);
                        final canSend = a['sender_allowed'] != false && a['sender_allowed'] != 0;
                        return Container(
                          margin: const EdgeInsets.only(bottom: 6),
                          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                          decoration: BoxDecoration(
                            color: palette.surfaceElevated,
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: palette.border),
                          ),
                          child: Row(
                            children: [
                              Icon(Icons.alternate_email_rounded, size: 16, color: palette.accent),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    SelectableText(
                                      addr,
                                      style: TextStyle(
                                        fontFamily: 'monospace',
                                        fontSize: 12.5,
                                        fontWeight: FontWeight.w700,
                                        color: palette.textPrimary,
                                      ),
                                    ),
                                    Text(
                                      '$validityText • Receive & Send As -> ${a['goto'] ?? acc?.email ?? ''}',
                                      style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                                    ),
                                  ],
                                ),
                              ),
                              if (widget.onComposeAsAlias != null && canSend)
                                IconButton(
                                  tooltip: 'Compose as $addr',
                                  iconSize: 18,
                                  onPressed: () => widget.onComposeAsAlias!(
                                    addr,
                                    List<Map<String, dynamic>>.from(_aliases),
                                  ),
                                  icon: Icon(Icons.send_rounded, color: palette.accent),
                                ),
                              IconButton(
                                tooltip: 'Copy Address',
                                iconSize: 18,
                                onPressed: () async {
                                  await Clipboard.setData(ClipboardData(text: addr));
                                  if (!context.mounted) return;
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    SnackBar(content: Text('Copied $addr')),
                                  );
                                },
                                icon: const Icon(Icons.copy_rounded),
                              ),
                              if (!perm)
                                TextButton(
                                  onPressed: _busyAlias ? null : () => _manageTempAlias(addr, 'extend', hours: 24),
                                  child: const Text('+24h'),
                                ),
                              if (!perm)
                                TextButton(
                                  onPressed: _busyAlias ? null : () => _manageTempAlias(addr, 'permanent'),
                                  child: const Text('Keep'),
                                ),
                              IconButton(
                                tooltip: 'Delete Burner Alias',
                                iconSize: 18,
                                onPressed: _busyAlias ? null : () => _manageTempAlias(addr, 'delete'),
                                icon: const Icon(Icons.delete_outline, color: MailMasterTheme.criticalRed),
                              ),
                            ],
                          ),
                        );
                      }),

                    // 2. Quarantine Center
                    const SizedBox(height: 16),
                    Text(
                      'Quarantined Messages (${_quarantine.length})',
                      style: TextStyle(fontWeight: FontWeight.bold, color: palette.textPrimary),
                    ),
                    const SizedBox(height: 6),
                    if (_quarantine.isEmpty)
                      Text(
                        'Your Mailcow quarantine is currently clear.',
                        style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                      )
                    else
                      ..._quarantine.take(20).map(
                        (q) => Container(
                          margin: const EdgeInsets.only(bottom: 6),
                          decoration: BoxDecoration(
                            color: palette.surfaceElevated,
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: MailMasterTheme.warnAmber.withValues(alpha: 0.4)),
                          ),
                          child: ListTile(
                            dense: true,
                            title: Text(
                              (q['subject'] ?? '(No Subject)').toString(),
                              style: TextStyle(fontWeight: FontWeight.w600, color: palette.textPrimary),
                            ),
                            subtitle: Text(
                              '${q['sender']} -> ${q['recipient']} • Score: ${q['score']}',
                              style: TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: palette.textSecondary),
                            ),
                            trailing: Wrap(
                              spacing: 4,
                              children: [
                                TextButton(
                                  onPressed: () async {
                                    await rust_api.mailcowQuarantineAction(
                                      accountId: acc!.id,
                                      ids: [(q['id'] ?? '').toString()],
                                      action: 'deliver',
                                    );
                                    await _refreshMailcowApi();
                                  },
                                  child: const Text('Release'),
                                ),
                                TextButton(
                                  onPressed: () async {
                                    await rust_api.mailcowQuarantineAction(
                                      accountId: acc!.id,
                                      ids: [(q['id'] ?? '').toString()],
                                      action: 'whitelist',
                                    );
                                    await _refreshMailcowApi();
                                  },
                                  child: const Text('Whitelist'),
                                ),
                                TextButton(
                                  onPressed: () async {
                                    await rust_api.mailcowQuarantineAction(
                                      accountId: acc!.id,
                                      ids: [(q['id'] ?? '').toString()],
                                      action: 'delete',
                                    );
                                    await _refreshMailcowApi();
                                  },
                                  child: const Text('Delete', style: TextStyle(color: MailMasterTheme.criticalRed)),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),

                    // 3. Per-Mailbox Rspamd History
                    const SizedBox(height: 16),
                    Text(
                      'Recent Rspamd Evaluations (${_rspamdLogs.length})',
                      style: TextStyle(fontWeight: FontWeight.bold, color: palette.textPrimary),
                    ),
                    const SizedBox(height: 6),
                    if (_rspamdLogs.isEmpty)
                      Text(
                        'No recent Rspamd evaluations recorded for this mailbox yet.',
                        style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                      )
                    else
                      ..._rspamdLogs.take(20).map((l) {
                        final score = (l['score'] as num?)?.toDouble() ?? 0.0;
                        final scoreColor = score >= 6.0
                            ? MailMasterTheme.criticalRed
                            : (score >= 3.0 ? MailMasterTheme.warnAmber : MailMasterTheme.safeGreen);
                        final t = (l['time'] as num?)?.toInt() ?? 0;
                        final timeStr = t > 0
                            ? DateFormat('MMM d, HH:mm').format(DateTime.fromMillisecondsSinceEpoch(t * 1000))
                            : '';
                        return ListTile(
                          dense: true,
                          contentPadding: const EdgeInsets.symmetric(horizontal: 6),
                          title: Text(
                            (l['subject'] ?? '').toString().isEmpty
                                ? '(No Subject)'
                                : l['subject'].toString(),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontWeight: FontWeight.w600, color: palette.textPrimary),
                          ),
                          subtitle: Text(
                            '${timeStr.isNotEmpty ? "$timeStr • " : ""}${l['sender_smtp']} • ${(l['symbols'] as List<dynamic>? ?? []).take(6).join(', ')}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontFamily: 'monospace', fontSize: 11, color: palette.textSecondary),
                          ),
                          trailing: Container(
                            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                            decoration: BoxDecoration(
                              color: scoreColor.withValues(alpha: 0.14),
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: scoreColor.withValues(alpha: 0.45)),
                            ),
                            child: Text(
                              '${score.toStringAsFixed(2)} (${l['action']})',
                              style: TextStyle(
                                fontSize: 11,
                                fontFamily: 'monospace',
                                fontWeight: FontWeight.w700,
                                color: scoreColor,
                              ),
                            ),
                          ),
                        );
                      }),

                    // 4. Permanent Aliases (when present)
                    if (regularAliases.isNotEmpty) ...[
                      const SizedBox(height: 14),
                      Text(
                        'Permanent Aliases (${regularAliases.length})',
                        style: TextStyle(fontWeight: FontWeight.bold, color: palette.textPrimary),
                      ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        children: regularAliases
                            .take(25)
                            .map((a) {
                              final addr = (a['address'] ?? '').toString().trim();
                              final canSend = widget.onComposeAsAlias != null &&
                                  addr.contains('@') &&
                                  !addr.startsWith('@') &&
                                  a['active'] != false &&
                                  a['active'] != 0 &&
                                  a['sender_allowed'] != false &&
                                  a['sender_allowed'] != 0;
                              if (canSend) {
                                return ActionChip(
                                  avatar: Icon(Icons.send_rounded, size: 14, color: palette.accent),
                                  tooltip: 'Compose as $addr',
                                  label: Text(
                                    '$addr -> ${a['goto']}',
                                    style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5),
                                  ),
                                  onPressed: () => widget.onComposeAsAlias!(
                                    addr,
                                    List<Map<String, dynamic>>.from(_aliases),
                                  ),
                                );
                              }
                              return Chip(
                                label: Text(
                                  '$addr -> ${a['goto']}',
                                  style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5),
                                ),
                              );
                            })
                            .toList(),
                      ),
                    ],
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildLiveDiagCard(Map<String, dynamic> d, MailMasterPalette palette) {
    final imap = (d['imap_probe'] as Map<String, dynamic>?) ?? {};
    final smtp = (d['smtp_probe'] as Map<String, dynamic>?) ?? {};
    final sieve = (d['sieve_probe'] as Map<String, dynamic>?) ?? {};
    final tlsVer = ((imap['tls'] as Map<String, dynamic>?)?['protocol_version'] ?? 'N/A').toString();
    final cert = (d['leaf_cert_sha256'] ?? '').toString();

    return Card(
      color: palette.surfaceElevated,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Live Transport & TLS Verification',
              style: TextStyle(fontWeight: FontWeight.bold, fontSize: 14.5, color: palette.textPrimary),
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 10,
              runSpacing: 8,
              children: [
                _diagBadge('HTTPS 443', d['https_ok'] == true),
                _diagBadge('IMAPS 993 ($tlsVer)', imap['ok'] == true),
                _diagBadge('SMTPS 465 (IPv6-safe EHLO)', smtp['ok'] == true),
                _diagBadge('ManageSieve 4190', sieve['reachable'] == true),
              ],
            ),
            if (smtp['banner'] != null) ...[
              const SizedBox(height: 10),
              Text(
                'SMTP Banner: ${smtp['banner']}',
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12, color: MailMasterTheme.safeGreen),
              ),
            ],
            if (cert.isNotEmpty) ...[
              const SizedBox(height: 6),
              SelectableText(
                'Server TLS Leaf Cert SHA-256: $cert',
                style: TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: palette.textSecondary),
              ),
            ],
            if (sieve['reachable'] != true && sieve['note'] != null) ...[
              const SizedBox(height: 6),
              Text(
                sieve['note'].toString(),
                style: const TextStyle(fontSize: 12, color: MailMasterTheme.warnAmber),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _diagBadge(String label, bool ok) {
    final c = ok ? MailMasterTheme.safeGreen : MailMasterTheme.warnAmber;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: c.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: c.withValues(alpha: 0.5)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(ok ? Icons.check_circle : Icons.shield_outlined, size: 15, color: c),
          const SizedBox(width: 6),
          Text(label, style: TextStyle(color: c, fontWeight: FontWeight.bold, fontSize: 12)),
        ],
      ),
    );
  }
}
