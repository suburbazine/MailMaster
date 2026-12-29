import 'dart:io';

import 'package:flutter/services.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;

typedef LoadAccountVaultStatusCallback = Future<rust_api.AccountVaultSyncStatusDto> Function({
  String? hubAccountId,
  required bool checkRemote,
});

typedef SetupOrUnlockVaultCallback = Future<rust_api.AccountVaultSyncResultDto> Function({
  required String hubAccountId,
  required String passphrase,
  required String deviceName,
});

typedef SyncVaultNowCallback = Future<rust_api.AccountVaultSyncResultDto> Function({
  String? hubAccountId,
  required String deviceName,
});

typedef RotateVaultPassphraseCallback = Future<rust_api.AccountVaultSyncResultDto> Function({
  required String hubAccountId,
  required String newPassphrase,
  required String deviceName,
});

typedef DeleteRemoteVaultCallback = Future<bool> Function({
  required String hubAccountId,
});

String defaultMailMasterDeviceLabel() {
  if (Platform.isWindows) return 'Windows Desktop';
  if (Platform.isAndroid) return 'Android Device';
  if (Platform.isMacOS) return 'macOS Desktop';
  if (Platform.isLinux) return 'Linux Desktop';
  return 'MailMaster Device';
}

/// Interactive passphrase prompt shared by SettingsView and HomeShell's new-device discovery banner.
Future<String?> showAccountVaultPassphraseDialog(
  BuildContext context, {
  required String title,
  required String description,
  required String confirmButtonLabel,
  required bool requireConfirmation,
  bool allowGenerateStrong = false,
  Future<String> Function()? generatePassphraseOverride,
}) {
  return showDialog<String>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _AccountVaultPassphraseDialog(
      title: title,
      description: description,
      confirmButtonLabel: confirmButtonLabel,
      requireConfirmation: requireConfirmation,
      allowGenerateStrong: allowGenerateStrong,
      generatePassphraseOverride: generatePassphraseOverride,
    ),
  );
}

class _AccountVaultPassphraseDialog extends StatefulWidget {
  const _AccountVaultPassphraseDialog({
    required this.title,
    required this.description,
    required this.confirmButtonLabel,
    required this.requireConfirmation,
    required this.allowGenerateStrong,
    this.generatePassphraseOverride,
  });

  final String title;
  final String description;
  final String confirmButtonLabel;
  final bool requireConfirmation;
  final bool allowGenerateStrong;
  final Future<String> Function()? generatePassphraseOverride;

  @override
  State<_AccountVaultPassphraseDialog> createState() => _AccountVaultPassphraseDialogState();
}

class _AccountVaultPassphraseDialogState extends State<_AccountVaultPassphraseDialog> {
  final _passCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  bool _obscure = true;
  bool _generated = false;
  String? _error;

  @override
  void dispose() {
    _passCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      backgroundColor: MailMasterTheme.surfaceDark,
      title: Row(
        children: [
          const Icon(Icons.enhanced_encryption_rounded, color: MailMasterTheme.accentCyan, size: 22),
          const SizedBox(width: 8),
          Expanded(child: Text(widget.title, style: const TextStyle(fontSize: 17))),
        ],
      ),
      content: SizedBox(
        width: 460,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(widget.description, style: const TextStyle(fontSize: 13, color: Colors.white70)),
              const SizedBox(height: 12),
              TextField(
                key: const Key('vault_sync_passphrase_field'),
                controller: _passCtrl,
                obscureText: _obscure,
                autofocus: true,
                decoration: InputDecoration(
                  labelText: 'Sync Passphrase (min 10 chars)',
                  isDense: true,
                  suffixIcon: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      if (_generated && _passCtrl.text.isNotEmpty)
                        IconButton(
                          tooltip: 'Copy Passphrase',
                          icon: const Icon(Icons.copy_rounded, size: 17),
                          onPressed: () {
                            Clipboard.setData(ClipboardData(text: _passCtrl.text));
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                content: Text('Copied Sync Passphrase — store it safely in a password manager.'),
                              ),
                            );
                          },
                        ),
                      IconButton(
                        tooltip: _obscure ? 'Show Passphrase' : 'Hide Passphrase',
                        icon: Icon(_obscure ? Icons.visibility_outlined : Icons.visibility_off_outlined, size: 18),
                        onPressed: () => setState(() => _obscure = !_obscure),
                      ),
                    ],
                  ),
                ),
              ),
              if (widget.requireConfirmation) ...[
                const SizedBox(height: 10),
                TextField(
                  key: const Key('vault_sync_passphrase_confirm_field'),
                  controller: _confirmCtrl,
                  obscureText: _obscure,
                  decoration: const InputDecoration(
                    labelText: 'Confirm Sync Passphrase',
                    isDense: true,
                  ),
                ),
              ],
              if (widget.allowGenerateStrong) ...[
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    OutlinedButton.icon(
                      key: const Key('vault_sync_generate_passphrase_button'),
                      onPressed: () async {
                        final genFn = widget.generatePassphraseOverride ?? rust_api.generateStrongSyncPassphrase;
                        final phrase = await genFn();
                        if (!mounted) return;
                        setState(() {
                          _passCtrl.text = phrase;
                          if (widget.requireConfirmation) {
                            _confirmCtrl.text = phrase;
                          }
                          _obscure = false;
                          _generated = true;
                          _error = null;
                        });
                      },
                      icon: const Icon(Icons.key_rounded, size: 16),
                      label: const Text('Generate 120-bit Recovery Passphrase'),
                    ),
                  ],
                ),
              ],
              if (_generated) ...[
                const SizedBox(height: 8),
                const Text(
                  'Save this passphrase somewhere safe! Because encryption is zero-knowledge, your server cannot recover it if lost.',
                  style: TextStyle(fontSize: 11.5, color: MailMasterTheme.warnAmber),
                ),
              ],
              if (_error != null) ...[
                const SizedBox(height: 10),
                Text(_error!, style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 12.5)),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('vault_sync_dialog_submit_button'),
          onPressed: () {
            final p = _passCtrl.text.trim();
            if (p.length < 10) {
              setState(() => _error = 'Sync Passphrase must be at least 10 characters long.');
              return;
            }
            if (widget.requireConfirmation && p != _confirmCtrl.text.trim()) {
              setState(() => _error = 'Passphrases do not match.');
              return;
            }
            Navigator.pop(context, p);
          },
          child: Text(widget.confirmButtonLabel),
        ),
      ],
    );
  }
}

/// Zero-Knowledge End-to-End Encrypted (E2EE) Cross-Device Account Vault Sync card.
///
/// Encrypts all external IMAP/SMTP/Gmail/OAuth2 account profiles client-side with
/// Argon2id + XChaCha20-Poly1305 and syncs opaque ciphertext through the user's primary
/// Mailcow OAuth2 account so every signed-in MailMaster device stays in sync automatically.
class AccountVaultSyncCard extends StatefulWidget {
  const AccountVaultSyncCard({
    super.key,
    this.initialStatus,
    this.onAccountsChanged,
    this.onStatusUpdated,
    this.loadStatusOverride,
    this.setupOrUnlockOverride,
    this.syncNowOverride,
    this.lockLocallyOverride,
    this.rotatePassphraseOverride,
    this.deleteRemoteOverride,
    this.generatePassphraseOverride,
  });

  final rust_api.AccountVaultSyncStatusDto? initialStatus;
  final Future<void> Function()? onAccountsChanged;
  final ValueChanged<rust_api.AccountVaultSyncStatusDto>? onStatusUpdated;
  final LoadAccountVaultStatusCallback? loadStatusOverride;
  final SetupOrUnlockVaultCallback? setupOrUnlockOverride;
  final SyncVaultNowCallback? syncNowOverride;
  final Future<bool> Function()? lockLocallyOverride;
  final RotateVaultPassphraseCallback? rotatePassphraseOverride;
  final DeleteRemoteVaultCallback? deleteRemoteOverride;
  final Future<String> Function()? generatePassphraseOverride;

  @override
  State<AccountVaultSyncCard> createState() => _AccountVaultSyncCardState();
}

class _AccountVaultSyncCardState extends State<AccountVaultSyncCard> {
  rust_api.AccountVaultSyncStatusDto? _status;
  bool _loading = true;
  bool _busy = false;
  String? _bannerMessage;
  bool _bannerIsError = false;

  @override
  void initState() {
    super.initState();
    _status = widget.initialStatus;
    _loading = widget.initialStatus == null;
    _refreshStatus(checkRemote: true);
  }

  Future<void> _refreshStatus({required bool checkRemote}) async {
    try {
      final loader = widget.loadStatusOverride ?? rust_api.getAccountVaultSyncStatus;
      final st = await loader(checkRemote: checkRemote);
      if (!mounted) return;
      setState(() {
        _status = st;
        _loading = false;
      });
      widget.onStatusUpdated?.call(st);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _bannerMessage = 'Could not load Account Sync status: $e';
        _bannerIsError = true;
      });
    }
  }

  Future<void> _handleEnableOrUnlock() async {
    final st = _status;
    final hubId = st?.hubAccountId;
    if (st == null || hubId == null || _busy) return;

    final unlockingExisting = st.remoteExists == true;
    final hostLabel = st.hubHost ?? 'your Mailcow server';
    final pass = await showAccountVaultPassphraseDialog(
      context,
      title: unlockingExisting
          ? 'Unlock Encrypted Sync Vault'
          : 'Enable Zero-Knowledge Account Sync',
      description: unlockingExisting
          ? 'Enter your Sync Passphrase to decrypt and import your saved IMAP/Gmail accounts from $hostLabel into this device.'
          : 'Choose a Sync Passphrase to encrypt your other IMAP/OAuth2 accounts locally (Argon2id + XChaCha20-Poly1305) before uploading opaque ciphertext to $hostLabel. The server can never read your passwords or tokens.',
      confirmButtonLabel: unlockingExisting ? 'Unlock & Import' : 'Encrypt & Enable Sync',
      requireConfirmation: !unlockingExisting,
      allowGenerateStrong: !unlockingExisting,
      generatePassphraseOverride: widget.generatePassphraseOverride,
    );
    if (pass == null || !mounted) return;

    setState(() {
      _busy = true;
      _bannerMessage = null;
      _bannerIsError = false;
    });
    try {
      final fn = widget.setupOrUnlockOverride ?? rust_api.setupOrUnlockAccountVaultSync;
      final res = await fn(
        hubAccountId: hubId,
        passphrase: pass,
        deviceName: defaultMailMasterDeviceLabel(),
      );
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = res.summary;
        _bannerIsError = false;
      });
      await _refreshStatus(checkRemote: true);
      if (res.importedCount > 0 || res.updatedCount > 0 || res.removedCount > 0) {
        await widget.onAccountsChanged?.call();
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = e.toString();
        _bannerIsError = true;
      });
    }
  }

  Future<void> _handleSyncNow() async {
    final hubId = _status?.hubAccountId;
    if (hubId == null || _busy) return;
    setState(() {
      _busy = true;
      _bannerMessage = null;
      _bannerIsError = false;
    });
    try {
      final fn = widget.syncNowOverride ?? rust_api.syncAccountVaultNow;
      final res = await fn(
        hubAccountId: hubId,
        deviceName: defaultMailMasterDeviceLabel(),
      );
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = res.summary;
        _bannerIsError = false;
      });
      await _refreshStatus(checkRemote: true);
      if (res.importedCount > 0 || res.updatedCount > 0 || res.removedCount > 0) {
        await widget.onAccountsChanged?.call();
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = e.toString();
        _bannerIsError = true;
      });
    }
  }

  Future<void> _handleRotatePassphrase() async {
    final st = _status;
    final hubId = st?.hubAccountId;
    if (st == null || hubId == null || _busy) return;
    final newPass = await showAccountVaultPassphraseDialog(
      context,
      title: 'Rotate Sync Passphrase',
      description:
          'Creates a fresh 32-byte salt and re-encrypts your synced account vault atomically on ${st.hubHost ?? 'your server'}. Other devices will prompt for the new passphrase.',
      confirmButtonLabel: 'Rotate & Re-Encrypt',
      requireConfirmation: true,
      allowGenerateStrong: true,
      generatePassphraseOverride: widget.generatePassphraseOverride,
    );
    if (newPass == null || !mounted) return;

    setState(() {
      _busy = true;
      _bannerMessage = null;
      _bannerIsError = false;
    });
    try {
      final fn = widget.rotatePassphraseOverride ?? rust_api.rotateAccountVaultPassphrase;
      final res = await fn(
        hubAccountId: hubId,
        newPassphrase: newPass,
        deviceName: defaultMailMasterDeviceLabel(),
      );
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = res.summary;
        _bannerIsError = false;
      });
      await _refreshStatus(checkRemote: true);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = e.toString();
        _bannerIsError = true;
      });
    }
  }

  Future<void> _handleLockLocally() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _bannerMessage = null;
      _bannerIsError = false;
    });
    try {
      final fn = widget.lockLocallyOverride ?? rust_api.lockAccountVaultSyncLocally;
      await fn();
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = 'Cleared local Sync key on this device (existing accounts & server vault untouched).';
        _bannerIsError = false;
      });
      await _refreshStatus(checkRemote: true);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = e.toString();
        _bannerIsError = true;
      });
    }
  }

  Future<void> _handleDeleteRemoteVault() async {
    final st = _status;
    final hubId = st?.hubAccountId;
    if (st == null || hubId == null || _busy) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: MailMasterTheme.surfaceDark,
        title: const Text('Delete Encrypted Server Sync Vault?'),
        content: Text(
          'This permanently deletes the encrypted sync blob stored on ${st.hubHost ?? 'your server'} and disables sync on this device.\n\nEmail accounts already saved locally on your devices are NOT deleted.',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: MailMasterTheme.criticalRed),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Delete Server Vault'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;

    setState(() {
      _busy = true;
      _bannerMessage = null;
      _bannerIsError = false;
    });
    try {
      final fn = widget.deleteRemoteOverride ?? rust_api.deleteRemoteAccountVault;
      await fn(hubAccountId: hubId);
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = 'Deleted encrypted sync vault from server.';
        _bannerIsError = false;
      });
      await _refreshStatus(checkRemote: true);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _bannerMessage = e.toString();
        _bannerIsError = true;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final palette = MailMasterTheme.paletteOf(context);
    final st = _status;

    return Container(
      key: const Key('account_vault_sync_card'),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: palette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: (st?.enabledLocally == true)
              ? MailMasterTheme.safeGreen.withValues(alpha: 0.5)
              : (st?.remoteExists == true)
                  ? palette.accent.withValues(alpha: 0.6)
                  : palette.border,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                Icons.enhanced_encryption_rounded,
                size: 19,
                color: st?.enabledLocally == true ? MailMasterTheme.safeGreen : palette.accent,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Cross-Device Encrypted Account Sync',
                      style: TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w700,
                        color: palette.textPrimary,
                      ),
                    ),
                    Text(
                      'Relay external IMAP, SMTP & Gmail OAuth2 logins across all your signed-in devices with zero-knowledge E2EE.',
                      style: TextStyle(fontSize: 12, color: palette.textSecondary),
                    ),
                  ],
                ),
              ),
              if (_busy)
                const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                ),
            ],
          ),
          const SizedBox(height: 12),
          if (_loading)
            Text(
              'Checking encrypted sync vault status…',
              style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
            )
          else if (st == null || !st.hubAvailable)
            Text(
              st?.statusNote ??
                  'Sign in to your Xtremission / Mailcow OAuth2 account first to enable cross-device account sync.',
              style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
            )
          else if (st.enabledLocally) ...[
            Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: MailMasterTheme.safeGreen.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(6),
                    border: Border.all(color: MailMasterTheme.safeGreen.withValues(alpha: 0.45)),
                  ),
                  child: Text(
                    'Zero-Knowledge E2EE Active · Rev ${st.localRevision}',
                    style: const TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                      color: MailMasterTheme.safeGreen,
                    ),
                  ),
                ),
                Text(
                  'Hub: ${st.hubEmail ?? ''} (${st.hubHost ?? ''})',
                  style: TextStyle(fontSize: 12, fontFamily: 'monospace', color: palette.textSecondary),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              '${st.syncedAccountCount} external ${st.syncedAccountCount == 1 ? 'account' : 'accounts'} synced'
              '${st.lastSyncedAt != null && st.lastSyncedAt! > 0 ? ' · Last synced ${DateFormat('MMM d, HH:mm').format(DateTime.fromMillisecondsSinceEpoch(st.lastSyncedAt!.toInt() * 1000).toLocal())}' : ''}',
              style: TextStyle(fontSize: 12, color: palette.textMuted),
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.icon(
                  key: const Key('vault_sync_now_button'),
                  onPressed: _busy ? null : _handleSyncNow,
                  icon: const Icon(Icons.sync_rounded, size: 16),
                  label: const Text('Sync Now'),
                ),
                OutlinedButton.icon(
                  key: const Key('vault_sync_rotate_button'),
                  onPressed: _busy ? null : _handleRotatePassphrase,
                  icon: const Icon(Icons.key_rounded, size: 16),
                  label: const Text('Rotate Passphrase'),
                ),
                OutlinedButton.icon(
                  key: const Key('vault_sync_lock_button'),
                  onPressed: _busy ? null : _handleLockLocally,
                  icon: const Icon(Icons.lock_outline_rounded, size: 16),
                  label: const Text('Lock This Device'),
                ),
                TextButton.icon(
                  key: const Key('vault_sync_delete_button'),
                  style: TextButton.styleFrom(foregroundColor: MailMasterTheme.criticalRed),
                  onPressed: _busy ? null : _handleDeleteRemoteVault,
                  icon: const Icon(Icons.delete_outline_rounded, size: 16),
                  label: const Text('Delete Server Vault'),
                ),
              ],
            ),
          ] else if (st.remoteExists == true) ...[
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: palette.accent.withValues(alpha: 0.1),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: palette.accent.withValues(alpha: 0.45)),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Encrypted Sync Vault Found on ${st.hubHost ?? 'server'} (Rev ${st.remoteRevision})',
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: palette.accent,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Updated by ${st.remoteUpdatedByDevice ?? 'another device'} · Enter your Sync Passphrase to import your other email accounts onto this device automatically.',
                    style: TextStyle(fontSize: 12, color: palette.textSecondary),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      FilledButton.icon(
                        key: const Key('vault_sync_unlock_button'),
                        onPressed: _busy ? null : _handleEnableOrUnlock,
                        icon: const Icon(Icons.lock_open_rounded, size: 16),
                        label: const Text('Unlock & Import Accounts'),
                      ),
                      TextButton.icon(
                        key: const Key('vault_sync_delete_button'),
                        style: TextButton.styleFrom(foregroundColor: MailMasterTheme.criticalRed),
                        onPressed: _busy ? null : _handleDeleteRemoteVault,
                        icon: const Icon(Icons.delete_outline_rounded, size: 16),
                        label: const Text('Reset Server Vault'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ] else ...[
            Text(
              'Hub: ${st.hubEmail ?? ''} (${st.hubHost ?? ''}) · ${st.localSyncableAccountCount} external ${st.localSyncableAccountCount == 1 ? 'account' : 'accounts'} ready to encrypt & sync.\n'
              'Your passphrase never leaves this device — ${st.hubHost ?? 'your server'} stores only XChaCha20-Poly1305 ciphertext.',
              style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
            ),
            const SizedBox(height: 10),
            FilledButton.icon(
              key: const Key('vault_sync_enable_button'),
              onPressed: _busy ? null : _handleEnableOrUnlock,
              icon: const Icon(Icons.enhanced_encryption_rounded, size: 16),
              label: const Text('Enable Encrypted Account Sync'),
            ),
          ],
          if (st?.statusNote != null && st!.hubAvailable) ...[
            const SizedBox(height: 8),
            Text(
              st.statusNote!,
              style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.warnAmber),
            ),
          ],
          if (_bannerMessage != null) ...[
            const SizedBox(height: 10),
            Text(
              _bannerMessage!,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: _bannerIsError ? MailMasterTheme.criticalRed : MailMasterTheme.safeGreen,
              ),
            ),
          ],
        ],
      ),
    );
  }
}
