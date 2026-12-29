import 'package:material_ui/material_ui.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/theme.dart';
import '../../core/ui_preferences.dart';
import '../../src/rust/api.dart' as rust_api;
import 'account_vault_sync_card.dart';

/// Live Appearance, Typography, and Layout Settings pane persisted in encrypted SQLCipher.
class SettingsView extends StatelessWidget {
  const SettingsView({
    super.key,
    this.accounts,
    this.activeAccountId,
    this.onAddAccount,
    this.onEditAccount,
    this.onDeleteAccount,
    this.accountVaultSyncStatus,
    this.onAccountsSyncedFromVault,
    this.onAccountVaultStatusUpdated,
    this.syncWindowDays,
    this.onChangeSyncWindow,
    this.livePushStatusText,
    this.livePushConnected = false,
    this.onSyncAllNow,
    this.onOpenSpamSettings,
    this.currentVersion,
    this.updateInfo,
    this.checkingUpdate = false,
    this.updateError,
    this.onCheckForUpdates,
    this.persistChanges = true,
  });

  final List<rust_api.AccountDto>? accounts;
  final String? activeAccountId;
  final VoidCallback? onAddAccount;
  final ValueChanged<rust_api.AccountDto>? onEditAccount;
  final ValueChanged<rust_api.AccountDto>? onDeleteAccount;
  final rust_api.AccountVaultSyncStatusDto? accountVaultSyncStatus;
  final Future<void> Function()? onAccountsSyncedFromVault;
  final ValueChanged<rust_api.AccountVaultSyncStatusDto>? onAccountVaultStatusUpdated;
  final int? syncWindowDays;
  final ValueChanged<int>? onChangeSyncWindow;
  final String? livePushStatusText;
  final bool livePushConnected;
  final VoidCallback? onSyncAllNow;
  final VoidCallback? onOpenSpamSettings;
  final String? currentVersion;
  final rust_api.AppUpdateInfoDto? updateInfo;
  final bool checkingUpdate;
  final String? updateError;
  final VoidCallback? onCheckForUpdates;
  final bool persistChanges;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: UiPreferencesController.instance,
      builder: (context, _) {
        final controller = UiPreferencesController.instance;
        final prefs = controller.value;
        final palette = MailMasterTheme.paletteOf(context);

        void apply(UiPreferences next) => controller.update(next, persist: persistChanges);

        return Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 960),
            child: ListView(
              padding: const EdgeInsets.all(20),
              children: [
                Row(
                  children: [
                    Icon(Icons.tune_rounded, color: palette.accent, size: 24),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'Appearance & Layout Settings',
                            style: TextStyle(
                              fontSize: 20,
                              fontWeight: FontWeight.w700,
                              color: palette.textPrimary,
                            ),
                          ),
                          Text(
                            'Changes apply immediately and are encrypted inside your SQLCipher vault.',
                            style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                          ),
                        ],
                      ),
                    ),
                    OutlinedButton.icon(
                      onPressed: () => controller.resetToDefaults(persist: persistChanges),
                      icon: const Icon(Icons.restart_alt_rounded, size: 17),
                      label: const Text('Reset Defaults'),
                    ),
                  ],
                ),
                const SizedBox(height: 16),

                if (accounts != null) ...[
                  _buildSectionCard(
                    palette: palette,
                    icon: Icons.manage_accounts_outlined,
                    title: 'Connected Email Accounts',
                    subtitle: 'Edit display names, IMAP/SMTP hosts, passwords, or remove accounts from this device.',
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        if (accounts!.isEmpty)
                          Text(
                            'No email accounts connected yet.',
                            style: TextStyle(fontSize: 13, color: palette.textSecondary),
                          )
                        else
                          ...accounts!.map((acc) {
                            final isActive = acc.id == activeAccountId;
                            final hasCustomName = acc.displayName.trim().isNotEmpty &&
                                acc.displayName.trim().toLowerCase() != acc.email.trim().toLowerCase();
                            return Container(
                              margin: const EdgeInsets.only(bottom: 8),
                              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                              decoration: BoxDecoration(
                                color: palette.surfaceElevated,
                                borderRadius: BorderRadius.circular(10),
                                border: Border.all(
                                  color: isActive ? palette.accent.withValues(alpha: 0.65) : palette.border,
                                ),
                              ),
                              child: Row(
                                children: [
                                  Icon(
                                    acc.accountKind == 'mailcow'
                                        ? Icons.verified_user_outlined
                                        : Icons.mail_outline_rounded,
                                    size: 20,
                                    color: palette.accent,
                                  ),
                                  const SizedBox(width: 12),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text(
                                          hasCustomName ? '${acc.displayName} <${acc.email}>' : acc.email,
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            fontSize: 13.5,
                                            fontWeight: FontWeight.w600,
                                            color: palette.textPrimary,
                                          ),
                                        ),
                                        const SizedBox(height: 2),
                                        Text(
                                          'IMAP ${acc.imapHost}:${acc.imapPort} • SMTP ${acc.smtpHost}:${acc.smtpPort} • ${acc.authMethod == 'oauth2' ? 'OAuth2' : 'Password'}',
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                                        ),
                                      ],
                                    ),
                                  ),
                                  if (onEditAccount != null)
                                    IconButton(
                                      tooltip: 'Edit Account',
                                      visualDensity: VisualDensity.compact,
                                      onPressed: () => onEditAccount!(acc),
                                      icon: Icon(Icons.edit_outlined, size: 18, color: palette.textSecondary),
                                    ),
                                  if (onDeleteAccount != null)
                                    IconButton(
                                      tooltip: 'Remove Account',
                                      visualDensity: VisualDensity.compact,
                                      onPressed: () => onDeleteAccount!(acc),
                                      icon: const Icon(
                                        Icons.delete_outline_rounded,
                                        size: 18,
                                        color: MailMasterTheme.criticalRed,
                                      ),
                                    ),
                                ],
                              ),
                            );
                          }),
                        if (onAddAccount != null) ...[
                          const SizedBox(height: 4),
                          Align(
                            alignment: Alignment.centerLeft,
                            child: OutlinedButton.icon(
                              onPressed: onAddAccount,
                              icon: const Icon(Icons.add_rounded, size: 17),
                              label: const Text('Add Email Account'),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),
                  AccountVaultSyncCard(
                    initialStatus: accountVaultSyncStatus,
                    onAccountsChanged: onAccountsSyncedFromVault,
                    onStatusUpdated: onAccountVaultStatusUpdated,
                  ),
                  const SizedBox(height: 16),
                ],

                // Live Preview Card
                _buildLivePreviewCard(context, prefs, palette),
                const SizedBox(height: 16),

                // Section 1: Theme & Accent
                _buildSectionCard(
                  palette: palette,
                  icon: Icons.palette_outlined,
                  title: 'Theme & Accent Color',
                  subtitle: 'Choose a surface palette and primary highlight color.',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Wrap(
                        spacing: 10,
                        runSpacing: 10,
                        children: MailThemePreset.values.map((preset) {
                          final previewPal = MailMasterTheme.paletteFor(preset, prefs.accentPreset);
                          final selected = prefs.themePreset == preset;
                          return InkWell(
                            borderRadius: BorderRadius.circular(10),
                            onTap: () => apply(prefs.copyWith(themePreset: preset)),
                            child: Container(
                              width: 200,
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: previewPal.surface,
                                borderRadius: BorderRadius.circular(10),
                                border: Border.all(
                                  color: selected ? palette.accent : previewPal.border,
                                  width: selected ? 2 : 1,
                                ),
                              ),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Row(
                                    children: [
                                      Container(
                                        width: 16,
                                        height: 16,
                                        decoration: BoxDecoration(
                                          color: previewPal.bg,
                                          border: Border.all(color: previewPal.border),
                                          borderRadius: BorderRadius.circular(4),
                                        ),
                                      ),
                                      const SizedBox(width: 4),
                                      Container(
                                        width: 16,
                                        height: 16,
                                        decoration: BoxDecoration(
                                          color: previewPal.accent,
                                          borderRadius: BorderRadius.circular(4),
                                        ),
                                      ),
                                      const Spacer(),
                                      if (selected)
                                        Icon(Icons.check_circle_rounded, size: 17, color: palette.accent),
                                    ],
                                  ),
                                  const SizedBox(height: 8),
                                  Text(
                                    preset.label,
                                    style: TextStyle(
                                      fontWeight: FontWeight.w700,
                                      fontSize: 13.5,
                                      color: previewPal.textPrimary,
                                    ),
                                  ),
                                  const SizedBox(height: 2),
                                  Text(
                                    preset.description,
                                    style: TextStyle(fontSize: 11.5, color: previewPal.textSecondary),
                                  ),
                                ],
                              ),
                            ),
                          );
                        }).toList(),
                      ),
                      const SizedBox(height: 16),
                      Text(
                        'Accent Color',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: palette.textSecondary,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 10,
                        runSpacing: 8,
                        children: MailAccentPreset.values.map((accent) {
                          final selected = prefs.accentPreset == accent;
                          final brightness = prefs.themePreset == MailThemePreset.daylight
                              ? Brightness.light
                              : Brightness.dark;
                          final swatch = accent.colorForBrightness(brightness);
                          return ChoiceChip(
                            selected: selected,
                            onSelected: (_) => apply(prefs.copyWith(accentPreset: accent)),
                            avatar: Container(
                              width: 14,
                              height: 14,
                              decoration: BoxDecoration(
                                color: swatch,
                                shape: BoxShape.circle,
                              ),
                            ),
                            label: Text(accent.label),
                          );
                        }).toList(),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),

                // Section 2: Typography
                _buildSectionCard(
                  palette: palette,
                  icon: Icons.text_fields_rounded,
                  title: 'Typography & Font Sizes',
                  subtitle: 'Tune subject line scale in the inbox list, message reader header, and email body.',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        children: [
                          ActionChip(
                            label: const Text('Compact Desktop (14 / 18 / 13.5)'),
                            onPressed: () => apply(prefs.copyWith(
                              listSubjectSize: 14.0,
                              readerSubjectSize: 18.0,
                              bodyFontSize: 13.5,
                              density: MessageListDensity.compact,
                            )),
                          ),
                          ActionChip(
                            label: const Text('Balanced Desktop (15.5 / 20 / 14.5)'),
                            onPressed: () => apply(prefs.copyWith(
                              listSubjectSize: 15.5,
                              readerSubjectSize: 20.0,
                              bodyFontSize: 14.5,
                              density: MessageListDensity.comfortable,
                            )),
                          ),
                          ActionChip(
                            label: const Text('Large / Touch (19 / 24 / 16)'),
                            onPressed: () => apply(prefs.copyWith(
                              listSubjectSize: 19.0,
                              readerSubjectSize: 24.0,
                              bodyFontSize: 16.0,
                              density: MessageListDensity.spacious,
                            )),
                          ),
                        ],
                      ),
                      const SizedBox(height: 14),
                      _buildSliderRow(
                        palette: palette,
                        label: 'Message List Subject Size',
                        valueLabel: '${prefs.listSubjectSize.toStringAsFixed(1)} px',
                        value: prefs.listSubjectSize,
                        min: 12.0,
                        max: 28.0,
                        divisions: 32,
                        onChanged: (v) => apply(prefs.copyWith(listSubjectSize: v)),
                      ),
                      _buildSliderRow(
                        palette: palette,
                        label: 'Reader Header Subject Size',
                        valueLabel: '${prefs.readerSubjectSize.toStringAsFixed(1)} px',
                        value: prefs.readerSubjectSize,
                        min: 15.0,
                        max: 34.0,
                        divisions: 38,
                        onChanged: (v) => apply(prefs.copyWith(readerSubjectSize: v)),
                      ),
                      _buildSliderRow(
                        palette: palette,
                        label: 'Email Body Text Size',
                        valueLabel: '${prefs.bodyFontSize.toStringAsFixed(1)} px',
                        value: prefs.bodyFontSize,
                        min: 12.0,
                        max: 22.0,
                        divisions: 20,
                        onChanged: (v) => apply(prefs.copyWith(bodyFontSize: v)),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),

                // Section 3: Message List & Density
                _buildSectionCard(
                  palette: palette,
                  icon: Icons.view_agenda_outlined,
                  title: 'Message List & Density',
                  subtitle: 'Choose flat, threaded, or sender-grouped views, row spacing, snippet lines, and badges.',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Message Grouping',
                        style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600, color: palette.textSecondary),
                      ),
                      const SizedBox(height: 8),
                      SegmentedButton<MessageListViewMode>(
                        segments: const [
                          ButtonSegment(
                            value: MessageListViewMode.flat,
                            icon: Icon(Icons.view_agenda_outlined, size: 15),
                            label: Text('Messages'),
                          ),
                          ButtonSegment(
                            value: MessageListViewMode.threaded,
                            icon: Icon(Icons.forum_outlined, size: 15),
                            label: Text('Threads'),
                          ),
                          ButtonSegment(
                            value: MessageListViewMode.senderGrouped,
                            icon: Icon(Icons.people_outline_rounded, size: 15),
                            label: Text('By Sender'),
                          ),
                        ],
                        selected: {prefs.viewMode},
                        onSelectionChanged: (s) => apply(prefs.copyWith(viewMode: s.first)),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        prefs.viewMode.description,
                        style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                      ),
                      const SizedBox(height: 16),
                      Text(
                        'Row Density',
                        style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600, color: palette.textSecondary),
                      ),
                      const SizedBox(height: 8),
                      SegmentedButton<MessageListDensity>(
                        segments: MessageListDensity.values
                            .map((d) => ButtonSegment(value: d, label: Text(d.label)))
                            .toList(),
                        selected: {prefs.density},
                        onSelectionChanged: (s) => apply(prefs.copyWith(density: s.first)),
                      ),
                      const SizedBox(height: 16),
                      Wrap(
                        spacing: 24,
                        runSpacing: 12,
                        children: [
                          Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                'Subject Max Lines',
                                style: TextStyle(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w600,
                                  color: palette.textSecondary,
                                ),
                              ),
                              const SizedBox(height: 6),
                              SegmentedButton<int>(
                                segments: const [
                                  ButtonSegment(value: 1, label: Text('1')),
                                  ButtonSegment(value: 2, label: Text('2')),
                                  ButtonSegment(value: 3, label: Text('3')),
                                ],
                                selected: {prefs.listSubjectMaxLines},
                                onSelectionChanged: (s) => apply(prefs.copyWith(listSubjectMaxLines: s.first)),
                              ),
                            ],
                          ),
                          Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                'Preview Snippet Lines',
                                style: TextStyle(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w600,
                                  color: palette.textSecondary,
                                ),
                              ),
                              const SizedBox(height: 6),
                              SegmentedButton<int>(
                                segments: const [
                                  ButtonSegment(value: 0, label: Text('Hide')),
                                  ButtonSegment(value: 1, label: Text('1')),
                                  ButtonSegment(value: 2, label: Text('2')),
                                  ButtonSegment(value: 3, label: Text('3')),
                                ],
                                selected: {prefs.listSnippetLines},
                                onSelectionChanged: (s) => apply(prefs.copyWith(listSnippetLines: s.first)),
                              ),
                            ],
                          ),
                        ],
                      ),
                      const SizedBox(height: 12),
                      SwitchListTile(
                        contentPadding: EdgeInsets.zero,
                        title: const Text('Show Threat & Rspamd Badges in Message List'),
                        subtitle: const Text(
                          'Turn off for a cleaner inbox list while keeping the shield icon and full Security Info inside each email.',
                        ),
                        value: prefs.showListBadges,
                        onChanged: (v) => apply(prefs.copyWith(showListBadges: v)),
                      ),
                      SwitchListTile(
                        contentPadding: EdgeInsets.zero,
                        title: const Text('Show Crypto / Engine Badge in Top Bar'),
                        subtitle: const Text('Displays the SQLCipher 4 + rustls TLS version pill in the desktop header.'),
                        value: prefs.showHeaderSecurityBadge,
                        onChanged: (v) => apply(prefs.copyWith(showHeaderSecurityBadge: v)),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),

                // Section 4: Desktop Workspace Layout
                _buildSectionCard(
                  palette: palette,
                  icon: Icons.dashboard_customize_outlined,
                  title: 'Desktop Workspace Layout',
                  subtitle: 'Adjust the reading pane split and column widths on wide screens.',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Reading Pane Position',
                        style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600, color: palette.textSecondary),
                      ),
                      const SizedBox(height: 8),
                      SegmentedButton<ReadingPanePosition>(
                        segments: const [
                          ButtonSegment(
                            value: ReadingPanePosition.right,
                            icon: Icon(Icons.view_sidebar_outlined, size: 16),
                            label: Text('Right Split'),
                          ),
                          ButtonSegment(
                            value: ReadingPanePosition.bottom,
                            icon: Icon(Icons.horizontal_split_outlined, size: 16),
                            label: Text('Bottom Split'),
                          ),
                          ButtonSegment(
                            value: ReadingPanePosition.hidden,
                            icon: Icon(Icons.view_stream_outlined, size: 16),
                            label: Text('Full-Width List'),
                          ),
                        ],
                        selected: {prefs.readingPanePosition},
                        onSelectionChanged: (s) => apply(prefs.copyWith(readingPanePosition: s.first)),
                      ),
                      const SizedBox(height: 14),
                      _buildSliderRow(
                        palette: palette,
                        label: 'Left Sidebar Width',
                        valueLabel: '${prefs.sidebarWidth.round()} px',
                        value: prefs.sidebarWidth,
                        min: 190.0,
                        max: 320.0,
                        divisions: 26,
                        onChanged: (v) => apply(prefs.copyWith(sidebarWidth: v)),
                      ),
                      if (prefs.readingPanePosition == ReadingPanePosition.right)
                        _buildSliderRow(
                          palette: palette,
                          label: 'Message List Pane Width (Right Split)',
                          valueLabel: '${prefs.listPaneWidth.round()} px',
                          value: prefs.listPaneWidth,
                          min: 300.0,
                          max: 560.0,
                          divisions: 26,
                          onChanged: (v) => apply(prefs.copyWith(listPaneWidth: v)),
                        ),
                    ],
                  ),
                ),

                // Section 5: Live Push, Auto-Refresh & Sync Controls
                const SizedBox(height: 16),
                _buildSectionCard(
                  palette: palette,
                  icon: Icons.sync_rounded,
                  title: 'Live Push & Mailbox Refresh',
                  subtitle:
                      'Receive instant server-pushed updates (RFC 2177 IMAP IDLE) and control how often MailMaster refreshes all accounts.',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      SwitchListTile(
                        contentPadding: EdgeInsets.zero,
                        title: Row(
                          children: [
                            const Flexible(
                              child: Text('Live Push Updates (IMAP IDLE)'),
                            ),
                            if (livePushStatusText != null && livePushStatusText!.isNotEmpty) ...[
                              const SizedBox(width: 8),
                              Container(
                                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                                decoration: BoxDecoration(
                                  color: (livePushConnected
                                          ? MailMasterTheme.safeGreen
                                          : palette.textMuted)
                                      .withValues(alpha: 0.14),
                                  borderRadius: BorderRadius.circular(999),
                                  border: Border.all(
                                    color: (livePushConnected
                                            ? MailMasterTheme.safeGreen
                                            : palette.border)
                                        .withValues(alpha: 0.55),
                                  ),
                                ),
                                child: Text(
                                  livePushStatusText!,
                                  style: TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w700,
                                    color: livePushConnected
                                        ? MailMasterTheme.safeGreen
                                        : palette.textSecondary,
                                  ),
                                ),
                              ),
                            ],
                          ],
                        ),
                        subtitle: const Text(
                          'Keeps an encrypted IDLE connection open per account so every client updates within seconds when the server receives mail.',
                        ),
                        value: prefs.livePushEnabled,
                        onChanged: (v) => apply(prefs.copyWith(livePushEnabled: v)),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        'Auto-Refresh Interval',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: palette.textSecondary,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: SyncRefreshInterval.values.map((interval) {
                          final selected = prefs.refreshInterval == interval;
                          return ChoiceChip(
                            selected: selected,
                            onSelected: (_) => apply(prefs.copyWith(refreshInterval: interval)),
                            label: Text(interval.label),
                          );
                        }).toList(),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        prefs.livePushEnabled && prefs.refreshInterval != SyncRefreshInterval.manual
                            ? '${prefs.refreshInterval.description} — runs as a periodic safety net alongside Live Push.'
                            : prefs.refreshInterval.description,
                        style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                      ),
                      if (onChangeSyncWindow != null || onOpenSpamSettings != null || onSyncAllNow != null) ...[
                        const SizedBox(height: 14),
                        Divider(height: 1, color: palette.border),
                        const SizedBox(height: 12),
                        Wrap(
                          spacing: 12,
                          runSpacing: 10,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            if (onChangeSyncWindow != null && syncWindowDays != null)
                              Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Text(
                                    'IMAP History Window:',
                                    style: TextStyle(fontSize: 13, color: palette.textSecondary),
                                  ),
                                  const SizedBox(width: 8),
                                  DropdownButton<int>(
                                    value: const [30, 90, 180, 365, 0].contains(syncWindowDays)
                                        ? syncWindowDays
                                        : 90,
                                    items: const [
                                      DropdownMenuItem(value: 30, child: Text('Last 30 Days')),
                                      DropdownMenuItem(value: 90, child: Text('Last 3 Months')),
                                      DropdownMenuItem(value: 180, child: Text('Last 6 Months')),
                                      DropdownMenuItem(value: 365, child: Text('Last 1 Year')),
                                      DropdownMenuItem(value: 0, child: Text('Entire Mailbox')),
                                    ],
                                    onChanged: (v) {
                                      if (v != null) onChangeSyncWindow!(v);
                                    },
                                  ),
                                ],
                              ),
                            if (onSyncAllNow != null)
                              FilledButton.tonalIcon(
                                onPressed: onSyncAllNow,
                                icon: const Icon(Icons.sync_rounded, size: 16),
                                label: const Text('Sync All Accounts Now'),
                              ),
                            if (onOpenSpamSettings != null)
                              OutlinedButton.icon(
                                onPressed: onOpenSpamSettings,
                                icon: const Icon(Icons.report_gmailerrorred_outlined, size: 17),
                                label: const Text('Configure Spam Feedback (SpamCop / ARF / AbuseIPDB)'),
                              ),
                          ],
                        ),
                      ],
                    ],
                  ),
                ),

                // Section 6: Application Updates (GitHub Releases)
                if (onCheckForUpdates != null || currentVersion != null || updateInfo != null) ...[
                  const SizedBox(height: 16),
                  _buildSectionCard(
                    palette: palette,
                    icon: Icons.system_update_alt_rounded,
                    title: 'Application Updates (GitHub Releases)',
                    subtitle: 'Checks github.com/suburbazine/MailMaster over TLS 1.3 with zero telemetry.',
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Wrap(
                          spacing: 10,
                          runSpacing: 8,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                              decoration: BoxDecoration(
                                color: palette.surfaceElevated,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: palette.border),
                              ),
                              child: Text(
                                'Installed: v${currentVersion ?? updateInfo?.currentVersion ?? '...'}',
                                style: TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 12,
                                  color: palette.textPrimary,
                                ),
                              ),
                            ),
                            if (updateInfo != null)
                              Container(
                                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                                decoration: BoxDecoration(
                                  color: (updateInfo!.updateAvailable
                                          ? palette.accent
                                          : MailMasterTheme.safeGreen)
                                      .withValues(alpha: 0.14),
                                  borderRadius: BorderRadius.circular(8),
                                  border: Border.all(
                                    color: (updateInfo!.updateAvailable
                                            ? palette.accent
                                            : MailMasterTheme.safeGreen)
                                        .withValues(alpha: 0.45),
                                  ),
                                ),
                                child: Text(
                                  updateInfo!.updateAvailable
                                      ? 'New release available: ${updateInfo!.latestTag}'
                                      : 'Up to date (${updateInfo!.latestTag})',
                                  style: TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                    color: updateInfo!.updateAvailable
                                        ? palette.accent
                                        : MailMasterTheme.safeGreen,
                                  ),
                                ),
                              ),
                            if (onCheckForUpdates != null)
                              FilledButton.tonalIcon(
                                onPressed: checkingUpdate ? null : onCheckForUpdates,
                                icon: checkingUpdate
                                    ? const SizedBox(
                                        width: 14,
                                        height: 14,
                                        child: CircularProgressIndicator(strokeWidth: 2),
                                      )
                                    : const Icon(Icons.refresh_rounded, size: 16),
                                label: Text(checkingUpdate ? 'Checking…' : 'Check for Updates'),
                              ),
                            if (updateInfo?.updateAvailable == true)
                              FilledButton.icon(
                                onPressed: () {
                                  final url = (updateInfo!.downloadUrl ?? '').isNotEmpty
                                      ? updateInfo!.downloadUrl!
                                      : updateInfo!.releaseUrl;
                                  final uri = Uri.tryParse(url);
                                  if (uri != null && uri.scheme == 'https') {
                                    launchUrl(uri, mode: LaunchMode.externalApplication);
                                  }
                                },
                                icon: const Icon(Icons.download_rounded, size: 16),
                                label: Text('Download ${updateInfo!.latestTag}'),
                              ),
                            OutlinedButton.icon(
                              onPressed: () {
                                final url = updateInfo?.releaseUrl ??
                                    'https://github.com/suburbazine/MailMaster/releases';
                                final uri = Uri.tryParse(url);
                                if (uri != null && uri.scheme == 'https') {
                                  launchUrl(uri, mode: LaunchMode.externalApplication);
                                }
                              },
                              icon: const Icon(Icons.open_in_new_rounded, size: 16),
                              label: const Text('GitHub Releases'),
                            ),
                          ],
                        ),
                        if (updateError != null && updateError!.isNotEmpty) ...[
                          const SizedBox(height: 8),
                          Text(
                            updateError!,
                            style: const TextStyle(fontSize: 12, color: MailMasterTheme.warnAmber),
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        );
      },
    );
  }

  Widget _buildLivePreviewCard(
    BuildContext context,
    UiPreferences prefs,
    MailMasterPalette palette,
  ) {
    final density = prefs.density;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.visibility_outlined, size: 16, color: palette.accent),
                const SizedBox(width: 6),
                Text(
                  'LIVE PREVIEW',
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 0.6,
                    color: palette.textMuted,
                  ),
                ),
                const Spacer(),
                Text(
                  '${prefs.themePreset.label} • ${prefs.density.label} • ${prefs.readingPanePosition.label}',
                  style: TextStyle(fontSize: 11, color: palette.textMuted),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Container(
              decoration: BoxDecoration(
                color: palette.bg,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: palette.border),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  // Sample inbox row
                  Container(
                    color: palette.accent.withValues(alpha: 0.12),
                    padding: EdgeInsets.symmetric(
                      horizontal: density.horizontalPadding,
                      vertical: density.verticalPadding,
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Container(
                              padding: const EdgeInsets.all(3),
                              decoration: BoxDecoration(
                                color: MailMasterTheme.safeGreen.withValues(alpha: 0.18),
                                shape: BoxShape.circle,
                              ),
                              child: const Icon(
                                Icons.verified_user_rounded,
                                size: 13,
                                color: MailMasterTheme.safeGreen,
                              ),
                            ),
                            const SizedBox(width: 7),
                            Expanded(
                              child: Text(
                                'Security Team <ops@example.com>',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 12,
                                  color: palette.accent,
                                ),
                              ),
                            ),
                            Text(
                              'Today • 09:42',
                              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                            ),
                          ],
                        ),
                        SizedBox(height: density.itemSpacing),
                        Text(
                          'Quarterly Security Review & Server Certificate Renewal Confirmation',
                          maxLines: prefs.listSubjectMaxLines,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: prefs.listSubjectSize,
                            height: 1.22,
                            fontWeight: FontWeight.w700,
                            color: palette.textPrimary,
                          ),
                        ),
                        if (prefs.listSnippetLines > 0) ...[
                          SizedBox(height: density.itemSpacing * 0.8),
                          Text(
                            'All TLS 1.3 certificates renewed cleanly with zero downtime and verified DKIM/DMARC alignment across primary mail relays.',
                            maxLines: prefs.listSnippetLines,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                          ),
                        ],
                        if (prefs.showListBadges) ...[
                          SizedBox(height: density.itemSpacing),
                          Wrap(
                            spacing: 6,
                            children: [
                              _previewTag('SAFE', MailMasterTheme.safeGreen),
                              _previewTag('UNREAD', palette.accent),
                              _previewTag('RSPAMD -1.4', MailMasterTheme.safeGreen),
                            ],
                          ),
                        ],
                      ],
                    ),
                  ),
                  Divider(height: 1, color: palette.border),
                  // Sample reader header + body snippet
                  Padding(
                    padding: const EdgeInsets.all(14),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Reader Subject Heading Preview',
                          style: TextStyle(
                            fontSize: prefs.readerSubjectSize,
                            fontWeight: FontWeight.w800,
                            height: 1.18,
                            color: palette.textPrimary,
                          ),
                        ),
                        const SizedBox(height: 6),
                        Text(
                          'This sample paragraph reflects your Email Body Text Size (${prefs.bodyFontSize.toStringAsFixed(1)} px) in both Safe AST and Plain Text views.',
                          style: TextStyle(
                            fontSize: prefs.bodyFontSize,
                            height: 1.5,
                            color: palette.textSecondary,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _previewTag(String label, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.16),
        borderRadius: BorderRadius.circular(5),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Text(
        label,
        style: TextStyle(
          fontSize: 10,
          fontWeight: FontWeight.w700,
          fontFamily: 'monospace',
          color: color,
        ),
      ),
    );
  }

  Widget _buildSectionCard({
    required MailMasterPalette palette,
    required IconData icon,
    required String title,
    required String subtitle,
    required Widget child,
  }) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(icon, size: 19, color: palette.accent),
                const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        title,
                        style: TextStyle(
                          fontSize: 15.5,
                          fontWeight: FontWeight.w700,
                          color: palette.textPrimary,
                        ),
                      ),
                      Text(
                        subtitle,
                        style: TextStyle(fontSize: 12, color: palette.textSecondary),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 14),
            child,
          ],
        ),
      ),
    );
  }

  Widget _buildSliderRow({
    required MailMasterPalette palette,
    required String label,
    required String valueLabel,
    required double value,
    required double min,
    required double max,
    required int divisions,
    required ValueChanged<double> onChanged,
  }) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  label,
                  style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: palette.textPrimary),
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                decoration: BoxDecoration(
                  color: palette.surfaceElevated,
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: palette.border),
                ),
                child: Text(
                  valueLabel,
                  style: TextStyle(
                    fontSize: 11.5,
                    fontFamily: 'monospace',
                    color: palette.accent,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          ),
          Slider(
            value: value.clamp(min, max),
            min: min,
            max: max,
            divisions: divisions,
            onChanged: onChanged,
          ),
        ],
      ),
    );
  }
}
