import 'dart:convert';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;

/// Mandatory security interstitial dialog shown before ANY link inside an email can open.
class LinkInterstitialDialog extends StatefulWidget {
  final String visibleText;
  final String rawHref;

  const LinkInterstitialDialog({
    super.key,
    required this.visibleText,
    required this.rawHref,
  });

  static Future<void> inspectAndShow(
    BuildContext context, {
    required String visibleText,
    required String rawHref,
  }) async {
    await showDialog<void>(
      context: context,
      builder: (_) => LinkInterstitialDialog(
        visibleText: visibleText,
        rawHref: rawHref,
      ),
    );
  }

  @override
  State<LinkInterstitialDialog> createState() => _LinkInterstitialDialogState();
}

class _LinkInterstitialDialogState extends State<LinkInterstitialDialog> {
  Map<String, dynamic>? _report;

  @override
  void initState() {
    super.initState();
    _inspect();
  }

  Future<void> _inspect() async {
    final raw = await rust_api.inspectLinkJson(
      visibleText: widget.visibleText,
      rawHref: widget.rawHref,
    );
    if (!mounted) return;
    setState(() {
      _report = jsonDecode(raw) as Map<String, dynamic>;
    });
  }

  @override
  Widget build(BuildContext context) {
    final rep = _report;
    if (rep == null) {
      return const AlertDialog(
        content: SizedBox(
          height: 80,
          child: Center(child: CircularProgressIndicator()),
        ),
      );
    }

    final severity = (rep['severity'] ?? 'low').toString();
    final blocked = rep['blocked'] == true;
    final cleanUrl = (rep['unwrapped_clean_url'] ?? '').toString();
    final host = (rep['display_host'] ?? '').toString();
    final unicodeHost = (rep['unicode_host'] ?? '').toString();
    final warnings = (rep['warnings'] as List<dynamic>? ?? []).map((e) => e.toString()).toList();
    final trackers = (rep['stripped_trackers'] as List<dynamic>? ?? []).map((e) => e.toString()).toList();
    final color = MailMasterTheme.threatColor(blocked ? 'critical' : severity);

    return AlertDialog(
      backgroundColor: MailMasterTheme.surfaceDark,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: color.withValues(alpha: 0.7), width: 1.5),
      ),
      title: Row(
        children: [
          Icon(MailMasterTheme.threatIcon(blocked ? 'critical' : severity), color: color),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              blocked ? 'Dangerous Link Blocked' : 'Link Security Inspection',
              style: TextStyle(color: color, fontWeight: FontWeight.bold, fontSize: 17),
            ),
          ),
        ],
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 520),
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text('Destination Host', style: Theme.of(context).textTheme.labelMedium),
              const SizedBox(height: 4),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: MailMasterTheme.surfaceElevated,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: MailMasterTheme.borderDark),
                ),
                child: SelectableText(
                  unicodeHost.isNotEmpty && unicodeHost != host ? '$host  ($unicodeHost)' : host,
                  style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.bold),
                ),
              ),
              if (cleanUrl.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text('Cleaned / Unwrapped URL', style: Theme.of(context).textTheme.labelMedium),
                const SizedBox(height: 4),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: MailMasterTheme.bgDark,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: MailMasterTheme.borderDark),
                  ),
                  child: SelectableText(
                    cleanUrl,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                  ),
                ),
              ],
              if (trackers.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text(
                  'Stripped tracking parameters: ${trackers.join(', ')}',
                  style: const TextStyle(color: MailMasterTheme.safeGreen, fontSize: 12),
                ),
              ],
              if (warnings.isNotEmpty) ...[
                const SizedBox(height: 12),
                ...warnings.map(
                  (w) => Container(
                    margin: const EdgeInsets.only(bottom: 6),
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: color.withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: color.withValues(alpha: 0.5)),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Icon(Icons.warning_rounded, size: 18, color: color),
                        const SizedBox(width: 8),
                        Expanded(child: Text(w, style: const TextStyle(fontSize: 13))),
                      ],
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        if (!blocked && cleanUrl.isNotEmpty) ...[
          OutlinedButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: cleanUrl));
              if (context.mounted) {
                ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('Cleaned URL copied to clipboard')),
                );
              }
            },
            icon: const Icon(Icons.copy, size: 16),
            label: const Text('Copy Clean URL'),
          ),
          FilledButton.icon(
            style: FilledButton.styleFrom(
              backgroundColor: severity == 'critical' || severity == 'high'
                  ? MailMasterTheme.criticalRed
                  : MailMasterTheme.accentCyan,
            ),
            onPressed: () async {
              final uri = Uri.tryParse(cleanUrl);
              if (uri != null) {
                await launchUrl(uri, mode: LaunchMode.externalApplication);
              }
              if (context.mounted) Navigator.of(context).pop();
            },
            icon: const Icon(Icons.open_in_new, size: 16),
            label: Text(
              severity == 'critical' || severity == 'high'
                  ? 'Open Anyway (Risk)'
                  : 'Open in Browser',
            ),
          ),
        ],
      ],
    );
  }
}
