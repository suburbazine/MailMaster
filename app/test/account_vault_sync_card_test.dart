import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/core/theme.dart';
import 'package:mailmaster/core/ui_preferences.dart';
import 'package:mailmaster/features/settings/account_vault_sync_card.dart';
import 'package:mailmaster/src/rust/api.dart';
import 'package:material_ui/material_ui.dart';

AccountVaultSyncStatusDto _status({
  bool hubAvailable = true,
  String? hubAccountId = 'acc-hub',
  String? hubEmail = 'user@xtremission.com',
  String? hubHost = 'mail.xtremission.com',
  bool enabledLocally = false,
  bool? remoteExists = false,
  int remoteRevision = 0,
  int localRevision = 0,
  int? lastSyncedAt,
  int syncedAccountCount = 0,
  int localSyncableAccountCount = 2,
  String? remoteUpdatedByDevice,
  String? statusNote,
}) {
  return AccountVaultSyncStatusDto(
    hubAvailable: hubAvailable,
    hubAccountId: hubAccountId,
    hubEmail: hubEmail,
    hubHost: hubHost,
    enabledLocally: enabledLocally,
    remoteExists: remoteExists,
    remoteRevision: remoteRevision,
    localRevision: localRevision,
    lastSyncedAt: lastSyncedAt,
    syncedAccountCount: syncedAccountCount,
    localSyncableAccountCount: localSyncableAccountCount,
    remoteUpdatedByDevice: remoteUpdatedByDevice,
    remoteUpdatedAt: null,
    statusNote: statusNote,
  );
}

void main() {
  testWidgets(
    'AccountVaultSyncCard enables zero-knowledge sync on first device with strong generated passphrase',
    (tester) async {
      String? submittedPassphrase;
      String? submittedHubId;
      var currentStatus = _status(enabledLocally: false, remoteExists: false, localSyncableAccountCount: 2);

      await tester.binding.setSurfaceSize(const Size(900, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        MaterialApp(
          theme: MailMasterTheme.buildTheme(UiPreferences.defaults(isDesktop: true)),
          home: Scaffold(
            body: AccountVaultSyncCard(
              loadStatusOverride: ({hubAccountId, required checkRemote}) async => currentStatus,
              generatePassphraseOverride: () async => 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ',
              setupOrUnlockOverride: ({
                required hubAccountId,
                required passphrase,
                required deviceName,
              }) async {
                submittedHubId = hubAccountId;
                submittedPassphrase = passphrase;
                currentStatus = _status(
                  enabledLocally: true,
                  remoteExists: true,
                  remoteRevision: 1,
                  localRevision: 1,
                  syncedAccountCount: 2,
                  lastSyncedAt: DateTime.now().millisecondsSinceEpoch ~/ 1000,
                );
                return const AccountVaultSyncResultDto(
                  revision: 1,
                  importedCount: 0,
                  updatedCount: 0,
                  removedCount: 0,
                  pushedRemote: true,
                  totalSyncedAccounts: 2,
                  summary: 'Synced (pushed rev 1) · 2 accounts in vault',
                );
              },
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('vault_sync_enable_button')), findsOneWidget);
      await tester.tap(find.byKey(const Key('vault_sync_enable_button')));
      await tester.pumpAndSettle();

      // Generate strong passphrase -> fills both passphrase + confirm fields
      await tester.tap(find.byKey(const Key('vault_sync_generate_passphrase_button')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('vault_sync_dialog_submit_button')));
      await tester.pumpAndSettle();

      expect(submittedHubId, 'acc-hub');
      expect(submittedPassphrase, 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ');
      expect(find.textContaining('Zero-Knowledge E2EE Active'), findsOneWidget);
      expect(find.byKey(const Key('vault_sync_now_button')), findsOneWidget);
    },
  );

  testWidgets(
    'AccountVaultSyncCard detects existing remote vault on second device, unlocks, and triggers accounts reload',
    (tester) async {
      var accountsReloaded = false;
      var currentStatus = _status(
        enabledLocally: false,
        remoteExists: true,
        remoteRevision: 4,
        remoteUpdatedByDevice: 'Windows Desktop',
      );

      await tester.binding.setSurfaceSize(const Size(900, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        MaterialApp(
          theme: MailMasterTheme.buildTheme(UiPreferences.defaults(isDesktop: true)),
          home: Scaffold(
            body: AccountVaultSyncCard(
              loadStatusOverride: ({hubAccountId, required checkRemote}) async => currentStatus,
              onAccountsChanged: () async => accountsReloaded = true,
              setupOrUnlockOverride: ({
                required hubAccountId,
                required passphrase,
                required deviceName,
              }) async {
                expect(passphrase, 'my-secret-vault-passphrase');
                currentStatus = _status(
                  enabledLocally: true,
                  remoteExists: true,
                  remoteRevision: 4,
                  localRevision: 4,
                  syncedAccountCount: 3,
                );
                return const AccountVaultSyncResultDto(
                  revision: 4,
                  importedCount: 3,
                  updatedCount: 0,
                  removedCount: 0,
                  pushedRemote: false,
                  totalSyncedAccounts: 3,
                  summary: 'Synced (3 imported) · 3 accounts in vault',
                );
              },
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.textContaining('Encrypted Sync Vault Found on mail.xtremission.com'), findsOneWidget);
      await tester.tap(find.byKey(const Key('vault_sync_unlock_button')));
      await tester.pumpAndSettle();

      // Unlocking an existing vault asks only for the passphrase (no confirmation field)
      expect(find.byKey(const Key('vault_sync_passphrase_confirm_field')), findsNothing);
      await tester.enterText(
        find.byKey(const Key('vault_sync_passphrase_field')),
        'my-secret-vault-passphrase',
      );
      await tester.tap(find.byKey(const Key('vault_sync_dialog_submit_button')));
      await tester.pumpAndSettle();

      expect(accountsReloaded, isTrue);
      expect(find.textContaining('Zero-Knowledge E2EE Active · Rev 4'), findsOneWidget);
      expect(find.textContaining('3 imported'), findsOneWidget);
    },
  );

  testWidgets('AccountVaultSyncCard supports Sync Now, Lock Locally, and Delete Server Vault', (
    tester,
  ) async {
    var syncNowCalled = false;
    var lockCalled = false;
    var deleteCalled = false;
    var currentStatus = _status(
      enabledLocally: true,
      remoteExists: true,
      remoteRevision: 2,
      localRevision: 2,
      syncedAccountCount: 1,
    );

    await tester.binding.setSurfaceSize(const Size(900, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: MailMasterTheme.buildTheme(UiPreferences.defaults(isDesktop: true)),
        home: Scaffold(
          body: AccountVaultSyncCard(
            loadStatusOverride: ({hubAccountId, required checkRemote}) async => currentStatus,
            syncNowOverride: ({hubAccountId, required deviceName}) async {
              syncNowCalled = true;
              return const AccountVaultSyncResultDto(
                revision: 2,
                importedCount: 0,
                updatedCount: 0,
                removedCount: 0,
                pushedRemote: false,
                totalSyncedAccounts: 1,
                summary: 'Up to date (rev 2 · 1 synced account)',
              );
            },
            lockLocallyOverride: () async {
              lockCalled = true;
              currentStatus = _status(
                enabledLocally: false,
                remoteExists: true,
                remoteRevision: 2,
              );
              return true;
            },
            deleteRemoteOverride: ({required hubAccountId}) async {
              deleteCalled = true;
              currentStatus = _status(enabledLocally: false, remoteExists: false);
              return true;
            },
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('vault_sync_now_button')));
    await tester.pumpAndSettle();
    expect(syncNowCalled, isTrue);

    await tester.tap(find.byKey(const Key('vault_sync_lock_button')));
    await tester.pumpAndSettle();
    expect(lockCalled, isTrue);
    expect(find.byKey(const Key('vault_sync_unlock_button')), findsOneWidget);

    await tester.tap(find.byKey(const Key('vault_sync_delete_button')));
    await tester.pumpAndSettle();
    expect(find.text('Delete Encrypted Server Sync Vault?'), findsOneWidget);
    await tester.tap(find.text('Delete Server Vault'));
    await tester.pumpAndSettle();
    expect(deleteCalled, isTrue);
    expect(find.byKey(const Key('vault_sync_enable_button')), findsOneWidget);
  });
}
