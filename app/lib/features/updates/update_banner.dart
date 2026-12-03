import 'package:material_ui/material_ui.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/theme.dart';

/// Compact, non-intrusive GitHub Release update notification banner shown at the top
/// of MailMaster whenever a newer official signed release is published on GitHub.
class UpdateAvailableBanner extends StatelessWidget {
  final String currentVersion;
  final String latestTag;
  final String releaseName;
  final String releaseUrl;
  final String? downloadUrl;
  final String? downloadFilename;
  final String summaryMarkdown;
  final VoidCallback onDismiss;
  final Future<void> Function(String url)? onLaunchUrl;

  const UpdateAvailableBanner({
    super.key,
    required this.currentVersion,
    required this.latestTag,
    required this.releaseName,
    required this.releaseUrl,
    this.downloadUrl,
    this.downloadFilename,
    required this.summaryMarkdown,
    required this.onDismiss,
    this.onLaunchUrl,
  });

  Future<void> _openUrl(BuildContext context, String url) async {
    if (onLaunchUrl != null) {
      await onLaunchUrl!(url);
      return;
    }
    final uri = Uri.tryParse(url);
    if (uri == null || uri.scheme != 'https') return;
    if (!await launchUrl(uri, mode: LaunchMode.externalApplication) && context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Could not open $url')),
      );
    }
  }

  void _showReleaseNotesDialog(BuildContext context) {
    final palette = MailMasterTheme.paletteOf(context);
    showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Row(
          children: [
            Icon(Icons.system_update_alt_rounded, color: palette.accent),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                '$releaseName Available',
                style: const TextStyle(fontSize: 17, fontWeight: FontWeight.bold),
              ),
            ),
          ],
        ),
        content: SizedBox(
          width: 540,
          child: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  'Installed: v$currentVersion  ->  Latest: $latestTag',
                  style: TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    color: palette.textSecondary,
                  ),
                ),
                const SizedBox(height: 12),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: palette.surfaceElevated,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: palette.border),
                  ),
                  child: SelectableText(
                    summaryMarkdown.trim().isEmpty
                        ? 'A new signed MailMaster release is available on GitHub.'
                        : summaryMarkdown.trim(),
                    style: TextStyle(fontSize: 12.5, height: 1.45, color: palette.textPrimary),
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  'Official signed builds and SHA256SUMS.txt are hosted strictly on github.com/suburbazine/MailMaster.',
                  style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                ),
              ],
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Close'),
          ),
          OutlinedButton.icon(
            onPressed: () {
              Navigator.of(ctx).pop();
              _openUrl(context, releaseUrl);
            },
            icon: const Icon(Icons.open_in_new_rounded, size: 16),
            label: const Text('View on GitHub'),
          ),
          if (downloadUrl != null && downloadUrl!.isNotEmpty)
            FilledButton.icon(
              onPressed: () {
                Navigator.of(ctx).pop();
                _openUrl(context, downloadUrl!);
              },
              icon: const Icon(Icons.download_rounded, size: 16),
              label: Text(
                downloadFilename != null && downloadFilename!.isNotEmpty
                    ? 'Download ${downloadFilename!.split('-').last}'
                    : 'Download Installer',
              ),
            ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final palette = MailMasterTheme.paletteOf(context);
    return Container(
      key: const Key('app_update_banner'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 7),
      decoration: BoxDecoration(
        color: palette.accent.withValues(alpha: 0.14),
        border: Border(bottom: BorderSide(color: palette.accent.withValues(alpha: 0.4))),
      ),
      child: Wrap(
        spacing: 10,
        runSpacing: 6,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Icon(Icons.new_releases_rounded, size: 17, color: palette.accent),
          Text(
            'Update available: $releaseName (installed v$currentVersion)',
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w700,
              color: palette.textPrimary,
            ),
          ),
          TextButton(
            key: const Key('app_update_notes_btn'),
            style: TextButton.styleFrom(
              visualDensity: VisualDensity.compact,
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
            ),
            onPressed: () => _showReleaseNotesDialog(context),
            child: const Text("What's New", style: TextStyle(fontSize: 12)),
          ),
          FilledButton.tonalIcon(
            key: const Key('app_update_download_btn'),
            style: FilledButton.styleFrom(
              visualDensity: VisualDensity.compact,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
            ),
            onPressed: () => _openUrl(
              context,
              (downloadUrl != null && downloadUrl!.isNotEmpty) ? downloadUrl! : releaseUrl,
            ),
            icon: const Icon(Icons.download_rounded, size: 15),
            label: Text(
              (downloadUrl != null && downloadUrl!.isNotEmpty) ? 'Download $latestTag' : 'View on GitHub',
              style: const TextStyle(fontSize: 12),
            ),
          ),
          IconButton(
            key: const Key('app_update_dismiss_btn'),
            tooltip: 'Dismiss notification for $latestTag',
            visualDensity: VisualDensity.compact,
            iconSize: 17,
            onPressed: onDismiss,
            icon: Icon(Icons.close_rounded, color: palette.textSecondary),
          ),
        ],
      ),
    );
  }
}
