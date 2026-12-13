import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;

/// Result selected by the user in [ReportSpamActionDialog].
class ReportSpamChoice {
  final String blockMode; // 'none' | 'sender' | 'domain' | 'domain_server_wide'
  final bool sendExternalReports;

  const ReportSpamChoice({
    required this.blockMode,
    required this.sendExternalReports,
  });
}

/// Fast, compact confirmation & options sheet when reporting one or more messages as spam.
///
/// Offers:
/// - Provider training (`[Gmail]/Spam` on Gmail, `Junk` -> Rspamd `learn_spam` on Mailcow)
/// - Optional one-click Block Sender / Block Domain / Mailcow Server-Wide Domain Block
/// - Optional dispatch to opt-in SpamCop, RFC 5965 ARF, and AbuseIPDB channels
class ReportSpamActionDialog extends StatefulWidget {
  final rust_api.AccountDto account;
  final int messageCount;

  const ReportSpamActionDialog({
    super.key,
    required this.account,
    required this.messageCount,
  });

  static Future<ReportSpamChoice?> show(
    BuildContext context, {
    required rust_api.AccountDto account,
    required int messageCount,
  }) {
    return showDialog<ReportSpamChoice>(
      context: context,
      builder: (_) => ReportSpamActionDialog(
        account: account,
        messageCount: messageCount,
      ),
    );
  }

  @override
  State<ReportSpamActionDialog> createState() => _ReportSpamActionDialogState();
}

class _ReportSpamActionDialogState extends State<ReportSpamActionDialog> {
  String _blockMode = 'none';
  rust_api.SpamReportConfigDto? _cfg;
  bool _sendExternal = false;

  @override
  void initState() {
    super.initState();
    _loadCfg();
  }

  Future<void> _loadCfg() async {
    try {
      final cfg = await rust_api.getSpamReportConfig();
      if (!mounted) return;
      final hasAny = cfg.spamcopEnabled || cfg.arfEnabled || cfg.abuseipdbEnabled;
      setState(() {
        _cfg = cfg;
        _sendExternal = hasAny && cfg.autoReportOnSpam;
      });
    } catch (_) {}
  }

  bool get _isGmail =>
      widget.account.accountKind == 'oauth_google' ||
      widget.account.imapHost.toLowerCase().contains('gmail.com');

  @override
  Widget build(BuildContext context) {
    final cfg = _cfg;
    final externalChannels = <String>[
      if (cfg?.spamcopEnabled == true) 'SpamCop',
      if (cfg?.arfEnabled == true) 'RFC 5965 ARF',
      if (cfg?.abuseipdbEnabled == true && cfg?.hasAbuseipdbApiKey == true) 'AbuseIPDB',
    ];

    return AlertDialog(
      backgroundColor: MailMasterTheme.surfaceDark,
      title: Row(
        children: [
          const Icon(Icons.report_gmailerrorred_rounded, color: MailMasterTheme.warnAmber),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              'Report ${widget.messageCount} Message${widget.messageCount == 1 ? '' : 's'} as Spam',
              style: const TextStyle(fontSize: 16.5, fontWeight: FontWeight.bold),
            ),
          ),
        ],
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 440),
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                _isGmail
                    ? 'Moves to [Gmail]/Spam so Gmail trains its spam classifier automatically.'
                    : 'Moves to Junk so Mailcow IMAPSieve / Rspamd trains learn_spam automatically.',
                style: const TextStyle(fontSize: 12.5, color: Colors.white70),
              ),
              if (widget.messageCount > 50) ...[
                const SizedBox(height: 6),
                Text(
                  'Large selection (${widget.messageCount} messages): moved in paced batches of 50 so server spam training stays fast and avoids rate limits.',
                  style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.accentCyan),
                ),
              ],
              const SizedBox(height: 12),
              const Text(
                'Blocking Action',
                style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: Colors.white60),
              ),
              const SizedBox(height: 6),
              _optionTile(
                value: 'none',
                title: 'Report Spam only',
                subtitle: 'Move to Spam/Junk and train provider filter',
              ),
              _optionTile(
                value: 'sender',
                title: 'Report Spam & Block Sender',
                subtitle: (widget.account.hasMailcowApiKey ||
                        (widget.account.accountKind == 'mailcow' &&
                            widget.account.authMethod == 'oauth2' &&
                            widget.account.hasOauthTokens))
                    ? 'Adds sender to Mailcow Rspamd blacklist + local spam rule'
                    : 'Creates an automatic spam rule for this sender address',
              ),
              _optionTile(
                value: 'domain',
                title: 'Report Spam & Block Entire Domain',
                subtitle: (widget.account.hasMailcowApiKey ||
                        (widget.account.accountKind == 'mailcow' &&
                            widget.account.authMethod == 'oauth2' &&
                            widget.account.hasOauthTokens))
                    ? 'Adds *@domain to your Mailcow mailbox blacklist + local rule'
                    : 'Creates an automatic spam rule for the entire sender domain',
              ),
              if (widget.account.hasMailcowApiKey)
                _optionTile(
                  value: 'domain_server_wide',
                  title: 'Block Domain Server-Wide (Mailcow)',
                  subtitle: 'Adds *@domain to domain-level Rspamd blacklist for all mailboxes',
                ),
              const Divider(height: 20, color: MailMasterTheme.borderDark),
              if (externalChannels.isNotEmpty)
                SwitchListTile(
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  title: Text(
                    'Also submit to ${externalChannels.join(', ')}',
                    style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                  ),
                  subtitle: Text(
                    widget.messageCount > 10
                        ? 'Submits intact raw .eml / originating IP for the newest 10 of ${widget.messageCount} messages (all ${widget.messageCount} move to Spam/Junk)'
                        : 'Sends intact raw .eml / originating public IP via your opt-in feedback settings',
                    style: const TextStyle(fontSize: 11.5, color: Colors.white54),
                  ),
                  value: _sendExternal,
                  onChanged: (v) => setState(() => _sendExternal = v),
                )
              else
                const Text(
                  'External feedback (SpamCop / RFC 5965 ARF / AbuseIPDB) is currently off.',
                  style: TextStyle(fontSize: 11.5, color: Colors.white54),
                ),
              Align(
                alignment: Alignment.centerLeft,
                child: TextButton.icon(
                  onPressed: () async {
                    await SpamReportingSettingsDialog.show(context);
                    await _loadCfg();
                  },
                  icon: const Icon(Icons.tune_rounded, size: 16),
                  label: const Text('Configure SpamCop / ARF / AbuseIPDB…', style: TextStyle(fontSize: 12)),
                ),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        FilledButton.icon(
          style: FilledButton.styleFrom(
            backgroundColor: MailMasterTheme.warnAmber,
            foregroundColor: Colors.black,
          ),
          onPressed: () => Navigator.pop(
            context,
            ReportSpamChoice(
              blockMode: _blockMode,
              sendExternalReports: _sendExternal,
            ),
          ),
          icon: const Icon(Icons.report_gmailerrorred_rounded, size: 16),
          label: const Text('Report Spam'),
        ),
      ],
    );
  }

  Widget _optionTile({
    required String value,
    required String title,
    required String subtitle,
  }) {
    final selected = _blockMode == value;
    return InkWell(
      borderRadius: BorderRadius.circular(8),
      onTap: () => setState(() => _blockMode = value),
      child: Container(
        margin: const EdgeInsets.only(bottom: 6),
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        decoration: BoxDecoration(
          color: selected ? MailMasterTheme.accentCyan.withValues(alpha: 0.14) : MailMasterTheme.surfaceElevated,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(
            color: selected ? MailMasterTheme.accentCyan : MailMasterTheme.borderDark,
          ),
        ),
        child: Row(
          children: [
            Icon(
              selected ? Icons.radio_button_checked_rounded : Icons.radio_button_off_rounded,
              size: 18,
              color: selected ? MailMasterTheme.accentCyan : Colors.white38,
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                  Text(subtitle, style: const TextStyle(fontSize: 11.5, color: Colors.white60)),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Opt-in configuration dialog for external spam feedback channels (SpamCop, RFC 5965 ARF, AbuseIPDB).
/// Strictly blank by default; API keys are sealed in Rust SQLCipher and never returned to Flutter.
class SpamReportingSettingsDialog extends StatefulWidget {
  const SpamReportingSettingsDialog({super.key});

  static Future<void> show(BuildContext context) {
    return showDialog<void>(
      context: context,
      builder: (_) => const SpamReportingSettingsDialog(),
    );
  }

  @override
  State<SpamReportingSettingsDialog> createState() => _SpamReportingSettingsDialogState();
}

class _SpamReportingSettingsDialogState extends State<SpamReportingSettingsDialog> {
  final _spamcopEmailCtrl = TextEditingController();
  final _arfEmailCtrl = TextEditingController();
  final _abuseKeyCtrl = TextEditingController();

  bool _loading = true;
  bool _saving = false;
  bool _spamcopEnabled = false;
  bool _arfEnabled = false;
  bool _arfRedact = true;
  bool _abuseEnabled = false;
  bool _hasAbuseKey = false;
  bool _clearAbuseKey = false;
  bool _autoSubmit = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _spamcopEmailCtrl.dispose();
    _arfEmailCtrl.dispose();
    _abuseKeyCtrl.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final cfg = await rust_api.getSpamReportConfig();
      if (!mounted) return;
      setState(() {
        _spamcopEnabled = cfg.spamcopEnabled;
        _spamcopEmailCtrl.text = cfg.spamcopSubmitEmail;
        _arfEnabled = cfg.arfEnabled;
        _arfEmailCtrl.text = cfg.arfRecipientEmail;
        _arfRedact = cfg.arfRedactRecipient;
        _abuseEnabled = cfg.abuseipdbEnabled;
        _hasAbuseKey = cfg.hasAbuseipdbApiKey;
        _autoSubmit = cfg.autoReportOnSpam;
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

  Future<void> _save() async {
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final dto = rust_api.SpamReportConfigDto(
        spamcopEnabled: _spamcopEnabled,
        spamcopSubmitEmail: _spamcopEmailCtrl.text.trim(),
        arfEnabled: _arfEnabled,
        arfRecipientEmail: _arfEmailCtrl.text.trim(),
        arfRedactRecipient: _arfRedact,
        abuseipdbEnabled: _abuseEnabled,
        hasAbuseipdbApiKey: _hasAbuseKey,
        autoReportOnSpam: _autoSubmit,
      );
      final keyText = _abuseKeyCtrl.text.trim();
      await rust_api.saveSpamReportConfig(
        config: dto,
        abuseipdbApiKey: keyText.isEmpty ? null : keyText,
        clearAbuseipdbKey: _clearAbuseKey,
      );
      if (!mounted) return;
      Navigator.pop(context);
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Saved encrypted spam feedback settings')),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _saving = false;
        _error = e.toString();
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      backgroundColor: MailMasterTheme.surfaceDark,
      title: const Row(
        children: [
          Icon(Icons.shield_outlined, color: MailMasterTheme.accentCyan),
          SizedBox(width: 8),
          Expanded(
            child: Text('Spam Feedback & Abuse Reporting', style: TextStyle(fontSize: 16.5)),
          ),
        ],
      ),
      content: _loading
          ? const SizedBox(height: 100, child: Center(child: CircularProgressIndicator()))
          : ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: SingleChildScrollView(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Text(
                      'All external reporting is strictly opt-in. Gmail ([Gmail]/Spam) and Mailcow (Junk → Rspamd learn_spam) always train automatically via IMAP without sending external reports.',
                      style: TextStyle(fontSize: 12, color: Colors.white60),
                    ),
                    const SizedBox(height: 12),

                    // SpamCop
                    SwitchListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: const Text('SpamCop Automated Submission', style: TextStyle(fontWeight: FontWeight.w600)),
                      subtitle: const Text(
                        'Attaches intact raw .eml (message/rfc822) so SpamCop traces the real originating ISP and feeds bl.spamcop.net',
                        style: TextStyle(fontSize: 11.5, color: Colors.white54),
                      ),
                      value: _spamcopEnabled,
                      onChanged: (v) => setState(() => _spamcopEnabled = v),
                    ),
                    if (_spamcopEnabled) ...[
                      const SizedBox(height: 6),
                      TextField(
                        controller: _spamcopEmailCtrl,
                        keyboardType: TextInputType.emailAddress,
                        decoration: const InputDecoration(
                          labelText: 'Personal SpamCop Submit Address',
                          hintText: 'submit.<your-id>@spam.spamcop.net',
                          isDense: true,
                        ),
                      ),
                    ],
                    const Divider(height: 20, color: MailMasterTheme.borderDark),

                    // RFC 5965 ARF
                    SwitchListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: const Text('RFC 5965 ARF Abuse Feedback', style: TextStyle(fontWeight: FontWeight.w600)),
                      subtitle: const Text(
                        'Sends structured multipart/report (feedback-report) with Source-IP & Authentication-Results',
                        style: TextStyle(fontSize: 11.5, color: Colors.white54),
                      ),
                      value: _arfEnabled,
                      onChanged: (v) => setState(() => _arfEnabled = v),
                    ),
                    if (_arfEnabled) ...[
                      const SizedBox(height: 6),
                      TextField(
                        controller: _arfEmailCtrl,
                        keyboardType: TextInputType.emailAddress,
                        decoration: const InputDecoration(
                          labelText: 'ARF Abuse Desk Recipient',
                          hintText: 'abuse@example.net',
                          isDense: true,
                        ),
                      ),
                      const SizedBox(height: 4),
                      SwitchListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        title: const Text('Redact my recipient headers in ARF sample', style: TextStyle(fontSize: 12.5)),
                        value: _arfRedact,
                        onChanged: (v) => setState(() => _arfRedact = v),
                      ),
                    ],
                    const Divider(height: 20, color: MailMasterTheme.borderDark),

                    // AbuseIPDB
                    SwitchListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: const Text('AbuseIPDB Public IP Reporting', style: TextStyle(fontWeight: FontWeight.w600)),
                      subtitle: const Text(
                        'Reports verified public originating spammer IPs (never private/LAN IPs, zero email content)',
                        style: TextStyle(fontSize: 11.5, color: Colors.white54),
                      ),
                      value: _abuseEnabled,
                      onChanged: (v) => setState(() => _abuseEnabled = v),
                    ),
                    if (_abuseEnabled) ...[
                      const SizedBox(height: 6),
                      Row(
                        children: [
                          Expanded(
                            child: TextField(
                              controller: _abuseKeyCtrl,
                              obscureText: true,
                              decoration: InputDecoration(
                                labelText: _hasAbuseKey && !_clearAbuseKey
                                    ? 'AbuseIPDB API Key (Sealed — leave blank to keep)'
                                    : 'AbuseIPDB API v2 Key',
                                isDense: true,
                              ),
                            ),
                          ),
                          if (_hasAbuseKey && !_clearAbuseKey) ...[
                            const SizedBox(width: 8),
                            TextButton(
                              onPressed: () => setState(() => _clearAbuseKey = true),
                              style: TextButton.styleFrom(foregroundColor: MailMasterTheme.criticalRed),
                              child: const Text('Clear'),
                            ),
                          ],
                        ],
                      ),
                    ],
                    const Divider(height: 20, color: MailMasterTheme.borderDark),

                    SwitchListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: const Text('Pre-select external reporting on Report Spam', style: TextStyle(fontSize: 13)),
                      value: _autoSubmit,
                      onChanged: (v) => setState(() => _autoSubmit = v),
                    ),
                    if (_error != null) ...[
                      const SizedBox(height: 8),
                      Text(_error!, style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 12)),
                    ],
                  ],
                ),
              ),
            ),
      actions: [
        TextButton(onPressed: _saving ? null : () => Navigator.pop(context), child: const Text('Cancel')),
        FilledButton.icon(
          onPressed: (_loading || _saving) ? null : _save,
          icon: _saving
              ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
              : const Icon(Icons.lock_outline_rounded, size: 16),
          label: Text(_saving ? 'Saving…' : 'Save Encrypted'),
        ),
      ],
    );
  }
}
