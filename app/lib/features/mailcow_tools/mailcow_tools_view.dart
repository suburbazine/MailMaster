import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;
import '../mail/spam_reporting_dialogs.dart';

/// Dedicated Mailcow Operations & Security Dashboard:
/// - Live Server Diagnostics (TLS 1.3 / IMAPS / SMTPS / ManageSieve) — zero pre-populated hostnames
/// - Quarantine Center (list, release, delete)
/// - Rspamd History (scores & symbols)
/// - Alias & Burner (`spamalias`) Creator
class MailcowToolsView extends StatefulWidget {
  final rust_api.AccountDto? account;

  const MailcowToolsView({super.key, required this.account});

  @override
  State<MailcowToolsView> createState() => _MailcowToolsViewState();
}

class _MailcowToolsViewState extends State<MailcowToolsView> {
  final _probeHostCtrl = TextEditingController();
  Map<String, dynamic>? _liveDiag;
  List<Map<String, dynamic>> _quarantine = [];
  List<Map<String, dynamic>> _rspamdLogs = [];
  List<Map<String, dynamic>> _aliases = [];
  bool _loadingDiag = false;
  bool _loadingApi = false;
  String? _apiStatus;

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
    try {
      final qRaw = await rust_api.mailcowListQuarantineJson(accountId: acc.id);
      final rRaw = await rust_api.mailcowRspamdHistoryJson(accountId: acc.id, count: 25);
      final aRaw = await rust_api.mailcowListAliasesJson(accountId: acc.id);
      if (!mounted) return;
      setState(() {
        _quarantine = (jsonDecode(qRaw) as List<dynamic>).cast<Map<String, dynamic>>();
        _rspamdLogs = (jsonDecode(rRaw) as List<dynamic>).cast<Map<String, dynamic>>();
        _aliases = (jsonDecode(aRaw) as List<dynamic>).cast<Map<String, dynamic>>();
        _loadingApi = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _apiStatus = e.toString();
        _loadingApi = false;
      });
    }
  }

  Future<void> _createBurnerAlias() async {
    final acc = widget.account;
    if (acc == null || !acc.email.contains('@')) return;
    final domain = acc.email.split('@').last;
    try {
      final res = await rust_api.mailcowCreateTempAlias(
        accountId: acc.id,
        domain: domain,
        validityHours: 24,
      );
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Mailcow burner alias response: $res')),
      );
      await _refreshMailcowApi();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed creating temp alias: $e')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final acc = widget.account;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.dns_rounded, color: MailMasterTheme.accentCyan, size: 26),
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
                    const Text(
                      'Live TLS 1.3 diagnostics, Rspamd Quarantine, symbol history & burner aliases',
                      style: TextStyle(color: Colors.white60, fontSize: 13),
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
          const SizedBox(height: 16),

          if (_liveDiag != null) _buildLiveDiagCard(_liveDiag!),

          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      const Icon(Icons.admin_panel_settings_outlined, color: MailMasterTheme.accentCyan),
                      const SizedBox(width: 8),
                      const Expanded(
                        child: Text(
                          'Mailcow REST API Controls (Quarantine, Rspamd & Burners)',
                          style: TextStyle(fontWeight: FontWeight.bold, fontSize: 15),
                        ),
                      ),
                      if (acc != null && acc.hasMailcowApiKey) ...[
                        OutlinedButton.icon(
                          onPressed: _createBurnerAlias,
                          icon: const Icon(Icons.timer_outlined, size: 16),
                          label: const Text('New 24h Burner Alias'),
                        ),
                        const SizedBox(width: 8),
                        FilledButton.tonalIcon(
                          onPressed: _loadingApi ? null : _refreshMailcowApi,
                          icon: const Icon(Icons.refresh, size: 16),
                          label: const Text('Fetch Live Mailcow Data'),
                        ),
                      ],
                    ],
                  ),
                  const SizedBox(height: 10),
                  if (acc == null || !acc.hasMailcowApiKey)
                    const Text(
                      'Add an optional scoped Mailcow API key in Account Setup to inspect Rspamd Quarantine, '
                      'view live Rspamd history logs, and mint disposable 24-hour spamalias addresses directly from MailMaster.',
                      style: TextStyle(color: Colors.white70, fontSize: 13),
                    ),
                  if (_apiStatus != null) ...[
                    const SizedBox(height: 8),
                    Text(_apiStatus!, style: const TextStyle(color: MailMasterTheme.warnAmber)),
                  ],
                  if (_quarantine.isNotEmpty) ...[
                    const SizedBox(height: 14),
                    Text('Quarantined Messages (${_quarantine.length})',
                        style: const TextStyle(fontWeight: FontWeight.bold)),
                    const SizedBox(height: 6),
                    ..._quarantine.take(15).map(
                      (q) => ListTile(
                        dense: true,
                        title: Text((q['subject'] ?? '').toString()),
                        subtitle: Text(
                          '${q['sender']} -> ${q['recipient']} • Score: ${q['score']}',
                          style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5),
                        ),
                        trailing: Row(
                          mainAxisSize: MainAxisSize.min,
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
                  ],
                  if (_rspamdLogs.isNotEmpty) ...[
                    const SizedBox(height: 14),
                    Text('Recent Rspamd Evaluations (${_rspamdLogs.length})',
                        style: const TextStyle(fontWeight: FontWeight.bold)),
                    const SizedBox(height: 6),
                    ..._rspamdLogs.take(10).map(
                      (l) => ListTile(
                        dense: true,
                        title: Text((l['subject'] ?? '(No Subject)').toString()),
                        subtitle: Text(
                          '${l['sender_smtp']} • ${(l['symbols'] as List<dynamic>? ?? []).join(', ')}',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontFamily: 'monospace', fontSize: 11),
                        ),
                        trailing: Chip(
                          visualDensity: VisualDensity.compact,
                          label: Text('${l['score']} (${l['action']})',
                              style: const TextStyle(fontSize: 11, fontFamily: 'monospace')),
                        ),
                      ),
                    ),
                  ],
                  if (_aliases.isNotEmpty) ...[
                    const SizedBox(height: 14),
                    Text('Configured Aliases (${_aliases.length})',
                        style: const TextStyle(fontWeight: FontWeight.bold)),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: _aliases
                          .take(25)
                          .map((a) => Chip(
                                label: Text('${a['address']} -> ${a['goto']}',
                                    style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5)),
                              ))
                          .toList(),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildLiveDiagCard(Map<String, dynamic> d) {
    final imap = (d['imap_probe'] as Map<String, dynamic>?) ?? {};
    final smtp = (d['smtp_probe'] as Map<String, dynamic>?) ?? {};
    final sieve = (d['sieve_probe'] as Map<String, dynamic>?) ?? {};
    final tlsVer = ((imap['tls'] as Map<String, dynamic>?)?['protocol_version'] ?? 'N/A').toString();
    final cert = (d['leaf_cert_sha256'] ?? '').toString();

    return Card(
      color: MailMasterTheme.surfaceElevated,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('Live Transport & TLS Verification',
                style: TextStyle(fontWeight: FontWeight.bold, fontSize: 14.5)),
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
              Text('SMTP Banner: ${smtp['banner']}',
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12, color: MailMasterTheme.safeGreen)),
            ],
            if (cert.isNotEmpty) ...[
              const SizedBox(height: 6),
              SelectableText('Server TLS Leaf Cert SHA-256: $cert',
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: Colors.white70)),
            ],
            if (sieve['reachable'] != true && sieve['note'] != null) ...[
              const SizedBox(height: 6),
              Text(sieve['note'].toString(),
                  style: const TextStyle(fontSize: 12, color: MailMasterTheme.warnAmber)),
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
