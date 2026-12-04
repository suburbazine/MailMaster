import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;

/// Actions returned from right-click / quick-menu popups on messages, threads, and sender groups.
enum MailContextAction {
  toggleSelect,
  selectAllFromSender,
  markRead,
  markUnread,
  star,
  unstar,
  moveToFolder,
  createRule,
  reportSpam,
  markNotSpam,
  markNotSpamAllowlist,
  deleteTarget,
  deleteAllFromSender,
}

/// Actions returned from right-clicking a folder in the left sidebar.
enum FolderContextAction {
  syncNow,
  selectAllInFolder,
  markAllRead,
  runRules,
}

/// Actions returned from right-clicking or opening the menu on a connected account in the sidebar.
enum AccountContextAction {
  syncNow,
  editAccount,
  deleteAccount,
}

/// Wraps a mail list item (message, thread, or sender group) with desktop hover state
/// and native right-click (`onSecondaryTapUp`) context menu handling.
class HoverSelectableSurface extends StatefulWidget {
  const HoverSelectableSurface({
    super.key,
    required this.onSecondaryTap,
    required this.builder,
  });

  final void Function(Offset globalPosition) onSecondaryTap;
  final Widget Function(BuildContext context, bool hovered) builder;

  @override
  State<HoverSelectableSurface> createState() => _HoverSelectableSurfaceState();
}

class _HoverSelectableSurfaceState extends State<HoverSelectableSurface> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    return MouseRegion(
      onEnter: (_) {
        if (!_hovered) setState(() => _hovered = true);
      },
      onExit: (_) {
        if (_hovered) setState(() => _hovered = false);
      },
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onSecondaryTapUp: (details) => widget.onSecondaryTap(details.globalPosition),
        child: widget.builder(context, _hovered),
      ),
    );
  }
}

/// Display a rich, themed right-click context menu at [globalPosition] for a message,
/// conversation thread, sender group block, or active multi-selection.
Future<MailContextAction?> showMailContextMenu({
  required BuildContext context,
  required Offset globalPosition,
  required MailMasterPalette palette,
  required String headerTitle,
  required String targetNoun,
  required int targetCount,
  required bool allTargetSelected,
  required bool hasUnread,
  required bool hasRead,
  required bool allStarred,
  required bool isInSpamFolder,
  required bool hasFolders,
  String? senderDisplay,
  String? senderAddress,
  int sameSenderCount = 0,
}) {
  final overlay = Overlay.of(context).context.findRenderObject() as RenderBox?;
  final overlaySize = overlay?.size ?? MediaQuery.of(context).size;
  final position = RelativeRect.fromRect(
    Rect.fromLTWH(globalPosition.dx, globalPosition.dy, 1, 1),
    Offset.zero & overlaySize,
  );

  final countSuffix = targetCount > 1 ? ' ($targetCount)' : '';
  final showExtraSenderBlockActions =
      senderAddress != null && senderAddress.trim().isNotEmpty && sameSenderCount > targetCount;
  final shortSender = (senderDisplay != null && senderDisplay.trim().isNotEmpty)
      ? senderDisplay.trim()
      : (senderAddress ?? '');

  PopupMenuItem<MailContextAction> item({
    required MailContextAction value,
    required IconData icon,
    required String label,
    Color? color,
  }) {
    final fg = color ?? palette.textPrimary;
    return PopupMenuItem<MailContextAction>(
      value: value,
      height: 36,
      child: Row(
        children: [
          Icon(icon, size: 17, color: color ?? palette.textSecondary),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(fontSize: 13, color: fg, fontWeight: color != null ? FontWeight.w600 : FontWeight.w500),
            ),
          ),
        ],
      ),
    );
  }

  final entries = <PopupMenuEntry<MailContextAction>>[
    PopupMenuItem<MailContextAction>(
      enabled: false,
      height: 30,
      child: Text(
        headerTitle,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(
          fontSize: 11.5,
          fontWeight: FontWeight.w700,
          color: palette.accent,
          letterSpacing: 0.2,
        ),
      ),
    ),
    const PopupMenuDivider(height: 6),
    item(
      value: MailContextAction.toggleSelect,
      icon: allTargetSelected ? Icons.deselect_rounded : Icons.check_box_outlined,
      label: allTargetSelected ? 'Deselect $targetNoun$countSuffix' : 'Select $targetNoun$countSuffix',
    ),
    if (showExtraSenderBlockActions)
      item(
        value: MailContextAction.selectAllFromSender,
        icon: Icons.people_outline_rounded,
        label: 'Select all $sameSenderCount from $shortSender',
      ),
    const PopupMenuDivider(height: 6),
    if (hasUnread)
      item(
        value: MailContextAction.markRead,
        icon: Icons.mark_email_read_outlined,
        label: targetCount > 1 ? 'Mark all $targetCount Read' : 'Mark Read',
      ),
    if (hasRead)
      item(
        value: MailContextAction.markUnread,
        icon: Icons.mark_email_unread_outlined,
        label: targetCount > 1 ? 'Mark all $targetCount Unread' : 'Mark Unread',
      ),
    item(
      value: allStarred ? MailContextAction.unstar : MailContextAction.star,
      icon: allStarred ? Icons.star_border_rounded : Icons.star_rounded,
      label: allStarred
          ? (targetCount > 1 ? 'Unstar all $targetCount' : 'Remove Star')
          : (targetCount > 1 ? 'Star all $targetCount' : 'Star'),
      color: allStarred ? null : MailMasterTheme.warnAmber,
    ),
    if (hasFolders)
      item(
        value: MailContextAction.moveToFolder,
        icon: Icons.drive_file_move_outline,
        label: 'Move $targetNoun$countSuffix to Folder…',
      ),
    if (senderAddress != null && senderAddress.trim().isNotEmpty)
      item(
        value: MailContextAction.createRule,
        icon: Icons.rule_folder_outlined,
        label: 'Create Rule for Sender…',
      ),
    const PopupMenuDivider(height: 6),
    if (isInSpamFolder) ...[
      item(
        value: MailContextAction.markNotSpam,
        icon: Icons.verified_user_outlined,
        label: 'Not Spam — Move to Inbox$countSuffix',
        color: MailMasterTheme.safeGreen,
      ),
      item(
        value: MailContextAction.markNotSpamAllowlist,
        icon: Icons.how_to_reg_rounded,
        label: 'Not Spam & Allowlist Sender',
        color: MailMasterTheme.safeGreen,
      ),
    ] else
      item(
        value: MailContextAction.reportSpam,
        icon: Icons.report_gmailerrorred_rounded,
        label: 'Report Spam$countSuffix…',
        color: MailMasterTheme.warnAmber,
      ),
    const PopupMenuDivider(height: 6),
    item(
      value: MailContextAction.deleteTarget,
      icon: Icons.delete_outline_rounded,
      label: targetCount > 1 ? 'Delete $targetNoun ($targetCount)' : 'Delete',
      color: MailMasterTheme.criticalRed,
    ),
    if (showExtraSenderBlockActions)
      item(
        value: MailContextAction.deleteAllFromSender,
        icon: Icons.delete_sweep_outlined,
        label: 'Delete all $sameSenderCount from $shortSender',
        color: MailMasterTheme.criticalRed,
      ),
  ];

  return showMenu<MailContextAction>(
    context: context,
    position: position,
    color: palette.surfaceElevated,
    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(10),
      side: BorderSide(color: palette.border),
    ),
    constraints: const BoxConstraints(minWidth: 230, maxWidth: 330),
    items: entries,
  );
}

/// Display a clean right-click context menu on a sidebar folder row.
Future<FolderContextAction?> showFolderContextMenu({
  required BuildContext context,
  required Offset globalPosition,
  required MailMasterPalette palette,
  required String folderDisplayName,
}) {
  final overlay = Overlay.of(context).context.findRenderObject() as RenderBox?;
  final overlaySize = overlay?.size ?? MediaQuery.of(context).size;
  final position = RelativeRect.fromRect(
    Rect.fromLTWH(globalPosition.dx, globalPosition.dy, 1, 1),
    Offset.zero & overlaySize,
  );

  PopupMenuItem<FolderContextAction> item(
    FolderContextAction value,
    IconData icon,
    String label,
  ) {
    return PopupMenuItem<FolderContextAction>(
      value: value,
      height: 36,
      child: Row(
        children: [
          Icon(icon, size: 17, color: palette.textSecondary),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(fontSize: 13, color: palette.textPrimary),
            ),
          ),
        ],
      ),
    );
  }

  return showMenu<FolderContextAction>(
    context: context,
    position: position,
    color: palette.surfaceElevated,
    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(10),
      side: BorderSide(color: palette.border),
    ),
    constraints: const BoxConstraints(minWidth: 210, maxWidth: 280),
    items: [
      PopupMenuItem<FolderContextAction>(
        enabled: false,
        height: 28,
        child: Text(
          folderDisplayName,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w700, color: palette.accent),
        ),
      ),
      const PopupMenuDivider(height: 6),
      item(FolderContextAction.syncNow, Icons.sync_rounded, 'Sync Folder Now'),
      item(FolderContextAction.selectAllInFolder, Icons.select_all_rounded, 'Select All Messages'),
      item(FolderContextAction.markAllRead, Icons.done_all_rounded, 'Mark All Read'),
      item(FolderContextAction.runRules, Icons.auto_fix_high_rounded, 'Run Mail Rules'),
    ],
  );
}

/// Display a clean right-click context menu on a sidebar account row.
Future<AccountContextAction?> showAccountContextMenu({
  required BuildContext context,
  required Offset globalPosition,
  required MailMasterPalette palette,
  required String accountLabel,
}) {
  final overlay = Overlay.of(context).context.findRenderObject() as RenderBox?;
  final overlaySize = overlay?.size ?? MediaQuery.of(context).size;
  final position = RelativeRect.fromRect(
    Rect.fromLTWH(globalPosition.dx, globalPosition.dy, 1, 1),
    Offset.zero & overlaySize,
  );

  PopupMenuItem<AccountContextAction> item(
    AccountContextAction value,
    IconData icon,
    String label, {
    Color? color,
  }) {
    final fg = color ?? palette.textPrimary;
    return PopupMenuItem<AccountContextAction>(
      value: value,
      height: 36,
      child: Row(
        children: [
          Icon(icon, size: 17, color: color ?? palette.textSecondary),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 13,
                color: fg,
                fontWeight: color != null ? FontWeight.w600 : FontWeight.w500,
              ),
            ),
          ),
        ],
      ),
    );
  }

  return showMenu<AccountContextAction>(
    context: context,
    position: position,
    color: palette.surfaceElevated,
    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(10),
      side: BorderSide(color: palette.border),
    ),
    constraints: const BoxConstraints(minWidth: 220, maxWidth: 300),
    items: [
      PopupMenuItem<AccountContextAction>(
        enabled: false,
        height: 28,
        child: Text(
          accountLabel,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w700, color: palette.accent),
        ),
      ),
      const PopupMenuDivider(height: 6),
      item(AccountContextAction.syncNow, Icons.sync_rounded, 'Sync Account Now'),
      item(AccountContextAction.editAccount, Icons.edit_outlined, 'Edit Account Settings…'),
      const PopupMenuDivider(height: 6),
      item(
        AccountContextAction.deleteAccount,
        Icons.delete_outline_rounded,
        'Remove Account…',
        color: MailMasterTheme.criticalRed,
      ),
    ],
  );
}

/// Confirmation guardrail before removing a connected account and shredding its local cache.
Future<bool> confirmDeleteAccountDialog(
  BuildContext context, {
  required String accountLabel,
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Row(
        children: [
          Icon(Icons.person_remove_rounded, color: MailMasterTheme.criticalRed, size: 22),
          SizedBox(width: 8),
          Expanded(child: Text('Remove Account?')),
        ],
      ),
      content: Text(
        'This will remove $accountLabel from MailMaster and shred its local encrypted cache, credentials, and mail rules on this device.\n\nYour emails on the mail server will NOT be deleted.',
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton.icon(
          style: FilledButton.styleFrom(
            backgroundColor: MailMasterTheme.criticalRed,
            foregroundColor: Colors.white,
          ),
          onPressed: () => Navigator.of(ctx).pop(true),
          icon: const Icon(Icons.delete_outline_rounded, size: 17),
          label: const Text('Remove Account'),
        ),
      ],
    ),
  );
  return confirmed == true;
}

/// Confirmation guardrail before deleting a multi-message block (sender group, thread, or selection).
Future<bool> confirmBulkDeleteDialog(
  BuildContext context, {
  required int count,
  required String description,
}) async {
  if (count <= 1) return true;
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Row(
        children: [
          const Icon(Icons.delete_sweep_rounded, color: MailMasterTheme.criticalRed, size: 22),
          const SizedBox(width: 8),
          Expanded(child: Text('Delete $count Messages?')),
        ],
      ),
      content: Text(
        'This will delete $description ($count messages) on the server and remove them from your local encrypted vault.',
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton.icon(
          style: FilledButton.styleFrom(
            backgroundColor: MailMasterTheme.criticalRed,
            foregroundColor: Colors.white,
          ),
          onPressed: () => Navigator.of(ctx).pop(true),
          icon: const Icon(Icons.delete_outline_rounded, size: 17),
          label: Text('Delete $count'),
        ),
      ],
    ),
  );
  return confirmed == true;
}

/// Clean folder chooser dialog triggered by "Move to Folder…" in a right-click menu.
Future<String?> showMoveToFolderDialog(
  BuildContext context, {
  required List<rust_api.FolderDto> folders,
  required String activeFolderImapName,
  required int messageCount,
  required IconData Function(String role) iconForRole,
}) {
  final targets = folders
      .where((f) => f.imapName != activeFolderImapName)
      .toList();
  return showDialog<String>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(
        messageCount > 1 ? 'Move $messageCount Messages to…' : 'Move Message to…',
      ),
      content: SizedBox(
        width: 320,
        child: targets.isEmpty
            ? const Padding(
                padding: EdgeInsets.symmetric(vertical: 12),
                child: Text('No other folders available on this account.'),
              )
            : ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 340),
                child: ListView.separated(
                  shrinkWrap: true,
                  itemCount: targets.length,
                  separatorBuilder: (_, _) => const Divider(height: 1),
                  itemBuilder: (_, idx) {
                    final f = targets[idx];
                    return ListTile(
                      dense: true,
                      leading: Icon(iconForRole(f.role), size: 18),
                      title: Text(f.displayName),
                      subtitle: f.imapName != f.displayName
                          ? Text(f.imapName, style: const TextStyle(fontSize: 11))
                          : null,
                      onTap: () => Navigator.of(ctx).pop(f.imapName),
                    );
                  },
                ),
              ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(),
          child: const Text('Cancel'),
        ),
      ],
    ),
  );
}
