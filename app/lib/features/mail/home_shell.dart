import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../core/ui_preferences.dart';
import '../../core/vault_service.dart';
import '../../src/rust/api.dart' as rust_api;
import '../accounts/account_setup_dialog.dart';
import '../calendar/calendar_view.dart';
import '../contacts/contacts_view.dart';
import '../mailcow_tools/mailcow_tools_view.dart';
import '../rules/mail_rules_view.dart';
import '../security/threat_scanner_view.dart';
import '../settings/account_vault_sync_card.dart';
import '../settings/settings_view.dart';
import '../updates/update_banner.dart';
import 'compose_dialog.dart';
import 'mail_context_menu.dart';
import 'message_grouping.dart';
import 'message_viewer.dart';
import 'reply_helpers.dart';
import 'spam_reporting_dialogs.dart';

enum _InboxFilter { all, unread, starred, attachments, highRisk }

class HomeShell extends StatefulWidget {
  const HomeShell({super.key});

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> with WidgetsBindingObserver {
  rust_api.EngineHealthDto? _health;
  List<rust_api.AccountDto> _accounts = [];
  rust_api.AccountDto? _activeAccount;
  List<rust_api.FolderDto> _folders = [];
  String _activeFolderImapName = 'INBOX';
  List<rust_api.MessageSummaryDto> _messages = [];
  List<rust_api.ComposeDraftDto> _accountDrafts = [];
  String? _selectedMessageId;

  int _navIndex = 0; // 0 = Mail, 1 = Calendar, 2 = Contacts, 3 = Rules & Organize, 4 = Mailcow Security Center, 5 = Threat Scanner, 6 = Settings
  bool _navMenuExpanded = false; // Collapsed by default into hamburger menu so Accounts & Folders stay visible
  int _syncWindowDays = 90; // Default 3 months (0 = Entire Mailbox)
  _InboxFilter _activeFilter = _InboxFilter.all;
  bool _selectionMode = false;
  bool _searchExpanded = false;
  bool _optionsTrayExpanded = false;
  final Set<String> _selectedIds = {};
  final Set<String> _expandedThreadKeys = {};
  final Set<String> _expandedSenderKeys = {};
  String? _lastSelectionAnchorId;
  bool _booting = true;
  final ValueNotifier<bool> _syncingNotifier = ValueNotifier<bool>(false);
  final ValueNotifier<String?> _syncStatusNotifier = ValueNotifier<String?>(null);
  final ValueNotifier<DateTime?> _lastSyncedAtNotifier = ValueNotifier<DateTime?>(null);
  final ValueNotifier<int> _idleStatusVersion = ValueNotifier<int>(0);
  final ValueNotifier<String?> _bulkActionStatusNotifier = ValueNotifier<String?>(null);
  bool _searchingServer = false;
  bool _includeServerSearch = true;
  String _activeSearchQuery = '';
  String? _searchStatusText;
  String? _bootError;
  rust_api.AppUpdateInfoDto? _updateInfo;
  bool _checkingUpdate = false;
  String? _updateError;
  rust_api.AccountVaultSyncStatusDto? _accountVaultStatus;
  bool _dismissedRemoteVaultPrompt = false;
  final Map<String, List<Map<String, dynamic>>> _accountAliasesById = {};

  bool get _syncing => _syncingNotifier.value;
  DateTime? get _lastSyncedAt => _lastSyncedAtNotifier.value;

  void _setSyncIndicator({
    bool? syncing,
    String? statusText,
    bool clearStatus = false,
  }) {
    if (syncing != null && _syncingNotifier.value != syncing) {
      _syncingNotifier.value = syncing;
    }
    if (clearStatus) {
      if (_syncStatusNotifier.value != null) {
        _syncStatusNotifier.value = null;
      }
    } else if (statusText != null && _syncStatusNotifier.value != statusText) {
      _syncStatusNotifier.value = statusText;
    }
  }

  int _messagesVersion = 0;
  int _cachedVisibleVersion = -1;
  _InboxFilter? _cachedVisibleFilter;
  List<rust_api.MessageSummaryDto> _cachedVisible = const [];

  int _cachedThreadsVersion = -1;
  _InboxFilter? _cachedThreadsFilter;
  List<MessageThreadGroup> _cachedThreads = const [];

  int _cachedSendersVersion = -1;
  _InboxFilter? _cachedSendersFilter;
  List<SenderThreadGroup> _cachedSenders = const [];

  List<rust_api.MessageSummaryDto> get _visibleMessages {
    if (_cachedVisibleVersion == _messagesVersion &&
        _cachedVisibleFilter == _activeFilter) {
      return _cachedVisible;
    }
    final computed = switch (_activeFilter) {
      _InboxFilter.all => _messages,
      _InboxFilter.unread => _messages.where((m) => !m.isRead).toList(),
      _InboxFilter.starred => _messages.where((m) => m.isStarred).toList(),
      _InboxFilter.attachments => _messages.where((m) => m.hasAttachments).toList(),
      _InboxFilter.highRisk => _messages
          .where((m) => m.threatLevel == 'high' || m.threatLevel == 'critical')
          .toList(),
    };
    _cachedVisibleVersion = _messagesVersion;
    _cachedVisibleFilter = _activeFilter;
    _cachedVisible = computed;
    return computed;
  }

  List<MessageThreadGroup> _getThreadGroups() {
    if (_cachedThreadsVersion == _messagesVersion &&
        _cachedThreadsFilter == _activeFilter) {
      return _cachedThreads;
    }
    final computed = buildThreadGroups(_visibleMessages);
    _cachedThreadsVersion = _messagesVersion;
    _cachedThreadsFilter = _activeFilter;
    _cachedThreads = computed;
    return computed;
  }

  List<SenderThreadGroup> _getSenderGroups() {
    if (_cachedSendersVersion == _messagesVersion &&
        _cachedSendersFilter == _activeFilter) {
      return _cachedSenders;
    }
    final computed = buildSenderGroups(_visibleMessages);
    _cachedSendersVersion = _messagesVersion;
    _cachedSendersFilter = _activeFilter;
    _cachedSenders = computed;
    return computed;
  }

  StreamSubscription<rust_api.SyncStreamEventDto>? _syncSub;
  StreamSubscription<rust_api.SyncStreamEventDto>? _searchSub;
  final Map<String, rust_api.MessageSummaryDto> _messageMap = {};
  bool _messageBufferDirty = false;
  Timer? _uiFlushTimer;
  final _searchCtrl = TextEditingController();

  // Live Push (RFC 2177 IMAP IDLE) + Controllable Auto-Refresh state
  final Map<String, StreamSubscription<rust_api.IdlePushEventDto>> _idleSubs = {};
  final Map<String, String> _idleStates = {};
  final Map<String, Timer> _idleDebounceTimers = {};
  final Set<String> _bgSyncInFlight = {};
  final Set<String> _accountsWithNewMail = {};
  Timer? _autoRefreshTimer;
  bool _resyncActivePending = false;
  bool _appliedLivePushPref = true;
  SyncRefreshInterval _appliedRefreshPref = SyncRefreshInterval.every5m;

  bool _isRealAccount(rust_api.AccountDto acc) =>
      acc.hasOauthTokens || acc.imapHost != 'mail.example.com';

  String _idleKey(String accountId, String folderName) => '$accountId::$folderName';

  bool get _activeAccountIdleConnected {
    final acc = _activeAccount;
    if (acc == null) return false;
    final activeKey = _idleKey(acc.id, _activeFolderImapName);
    final inboxKey = _idleKey(acc.id, 'INBOX');
    return _idleStates[activeKey] == 'connected' || _idleStates[inboxKey] == 'connected';
  }

  int get _connectedIdleAccountCount {
    final connectedAccounts = <String>{};
    _idleStates.forEach((key, state) {
      if (state == 'connected') {
        final sep = key.indexOf('::');
        if (sep > 0) connectedAccounts.add(key.substring(0, sep));
      }
    });
    return connectedAccounts.length;
  }

  bool get _anyIdleConnecting =>
      _idleStates.values.any((s) => s == 'connecting' || s == 'reconnecting');

  bool get _allIdleUnsupported =>
      _idleStates.isNotEmpty && _idleStates.values.every((s) => s == 'unsupported');

  String _livePushSettingsBadge(UiPreferences prefs) {
    if (!prefs.livePushEnabled) return 'Off';
    final n = _connectedIdleAccountCount;
    if (n > 0) {
      return n == 1 ? 'Live Push Active' : 'Live Push Active ($n accounts)';
    }
    if (_allIdleUnsupported) {
      return 'Server lacks IDLE (polling ${prefs.refreshInterval.shortLabel})';
    }
    if (_anyIdleConnecting) return 'Connecting…';
    return 'Idle';
  }

  void _onUiPrefsChanged() {
    final prefs = UiPreferencesController.instance.value;
    if (prefs.livePushEnabled != _appliedLivePushPref ||
        prefs.refreshInterval != _appliedRefreshPref) {
      _reconcileSyncEngine();
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _reconcileSyncEngine();
      final acc = _activeAccount;
      final stale = _lastSyncedAt == null ||
          DateTime.now().difference(_lastSyncedAt!) > const Duration(seconds: 20);
      if (acc != null && _isRealAccount(acc) && stale && !_syncing) {
        _streamSyncActiveFolder(silent: true);
      }
    } else if (state == AppLifecycleState.paused) {
      _autoRefreshTimer?.cancel();
      _autoRefreshTimer = null;
    }
  }

  void _reconcileSyncEngine() {
    if (!mounted || _booting) return;
    final prefs = UiPreferencesController.instance.value;
    _appliedLivePushPref = prefs.livePushEnabled;
    _appliedRefreshPref = prefs.refreshInterval;

    // 1. Controllable periodic auto-refresh timer
    _autoRefreshTimer?.cancel();
    _autoRefreshTimer = null;
    if (prefs.refreshInterval.seconds > 0 && _accounts.any(_isRealAccount)) {
      _autoRefreshTimer = Timer.periodic(
        Duration(seconds: prefs.refreshInterval.seconds),
        (_) => _runScheduledRefresh(),
      );
    }

    // 2. Per-account RFC 2177 IMAP IDLE live push watchers
    final desiredKeys = <String>{};
    if (prefs.livePushEnabled) {
      for (final acc in _accounts) {
        if (!_isRealAccount(acc)) continue;
        desiredKeys.add(_idleKey(acc.id, 'INBOX'));
      }
      final active = _activeAccount;
      if (active != null &&
          _isRealAccount(active) &&
          _activeFolderImapName.toUpperCase() != 'INBOX') {
        desiredKeys.add(_idleKey(active.id, _activeFolderImapName));
      }
    }

    final toRemove = _idleSubs.keys.where((k) => !desiredKeys.contains(k)).toList();
    for (final key in toRemove) {
      _idleSubs.remove(key)?.cancel();
      _idleStates.remove(key);
      _idleDebounceTimers.remove(key)?.cancel();
      final sep = key.indexOf('::');
      if (sep > 0) {
        final aid = key.substring(0, sep);
        final fname = key.substring(sep + 2);
        rust_api.stopAccountIdleWatch(accountId: aid, folderName: fname).ignore();
      }
    }

    for (final key in desiredKeys) {
      if (_idleSubs.containsKey(key)) continue;
      final sep = key.indexOf('::');
      if (sep <= 0) continue;
      final aid = key.substring(0, sep);
      final fname = key.substring(sep + 2);
      _idleStates[key] = 'connecting';
      final stream = rust_api.watchAccountIdle(accountId: aid, folderName: fname);
      _idleSubs[key] = stream.listen(
        (ev) {
          if (!mounted) return;
          switch (ev.eventKind) {
            case 'connected':
              if (_idleStates[key] != 'connected') {
                _idleStates[key] = 'connected';
                _idleStatusVersion.value++;
              }
              break;
            case 'reconnecting':
              if (_idleStates[key] != 'reconnecting') {
                _idleStates[key] = 'reconnecting';
                _idleStatusVersion.value++;
              }
              break;
            case 'unsupported':
              if (_idleStates[key] != 'unsupported') {
                _idleStates[key] = 'unsupported';
                _idleStatusVersion.value++;
              }
              break;
            case 'mailbox_changed':
              _schedulePushSync(aid, fname);
              break;
            case 'stopped':
              if (_idleStates.remove(key) != null) {
                _idleStatusVersion.value++;
              }
              break;
          }
        },
        onError: (_) {
          if (!mounted) return;
          if (_idleStates.containsKey(key) && _idleStates[key] != 'reconnecting') {
            _idleStates[key] = 'reconnecting';
            _idleStatusVersion.value++;
          }
        },
        onDone: () {
          _idleSubs.remove(key);
        },
      );
    }

    if (mounted) {
      _idleStatusVersion.value++;
    }
  }

  void _stopAllIdleWatchers({required bool notifyRust}) {
    for (final sub in _idleSubs.values) {
      sub.cancel();
    }
    _idleSubs.clear();
    _idleStates.clear();
    for (final t in _idleDebounceTimers.values) {
      t.cancel();
    }
    _idleDebounceTimers.clear();
    if (notifyRust) {
      rust_api.stopAccountIdleWatch().ignore();
    }
  }

  void _schedulePushSync(String accountId, String folderName) {
    final key = _idleKey(accountId, folderName);
    _idleDebounceTimers[key]?.cancel();
    _idleDebounceTimers[key] = Timer(const Duration(milliseconds: 450), () {
      _idleDebounceTimers.remove(key);
      if (!mounted) return;
      _handlePushMailboxChanged(accountId, folderName);
    });
  }

  Future<void> _handlePushMailboxChanged(String accountId, String folderName) async {
    final active = _activeAccount;
    if (active != null &&
        active.id == accountId &&
        folderName.toUpperCase() == _activeFolderImapName.toUpperCase()) {
      if (_syncing) {
        _resyncActivePending = true;
      } else {
        await _streamSyncActiveFolder(silent: true);
      }
      return;
    }
    await _syncBackgroundFolder(accountId, folderName, markNewMailBadge: true);
  }

  Future<void> _syncBackgroundFolder(
    String accountId,
    String folderName, {
    required bool markNewMailBadge,
  }) async {
    final key = _idleKey(accountId, folderName);
    if (_bgSyncInFlight.contains(key)) return;
    _bgSyncInFlight.add(key);
    try {
      final outcome = await rust_api.syncAccountFolder(
        accountId: accountId,
        folderName: folderName,
        limit: 25,
      );
      if (!mounted) return;
      if (_activeAccount?.id == accountId) {
        final updatedFolders = await rust_api.listAccountFolders(accountId: accountId);
        if (!mounted || _activeAccount?.id != accountId) return;
        if (!_sameFolderList(_folders, updatedFolders)) {
          setState(() => _folders = updatedFolders);
        }
      } else if (markNewMailBadge &&
          outcome.messagesSynced > 0 &&
          !_accountsWithNewMail.contains(accountId)) {
        setState(() => _accountsWithNewMail.add(accountId));
      }
    } catch (_) {
      // Quiet background sync — retry on next push or interval tick.
    } finally {
      _bgSyncInFlight.remove(key);
    }
  }

  Future<void> _runScheduledRefresh() async {
    if (!mounted || _booting) return;
    await _syncAllAccountsNow(silent: true);
  }

  Future<void> _syncAllAccountsNow({required bool silent}) async {
    final active = _activeAccount;
    if (active != null && _isRealAccount(active) && !_syncing) {
      unawaited(_streamSyncActiveFolder(silent: silent));
    }
    for (final acc in _accounts) {
      if (!_isRealAccount(acc)) continue;
      if (active != null && acc.id == active.id) {
        if (_activeFolderImapName.toUpperCase() != 'INBOX') {
          unawaited(_syncBackgroundFolder(acc.id, 'INBOX', markNewMailBadge: false));
        }
        continue;
      }
      unawaited(_syncBackgroundFolder(acc.id, 'INBOX', markNewMailBadge: false));
    }
  }

  static bool _sameFolderList(
    List<rust_api.FolderDto> a,
    List<rust_api.FolderDto> b,
  ) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      final fa = a[i];
      final fb = b[i];
      if (fa.id != fb.id ||
          fa.imapName != fb.imapName ||
          fa.displayName != fb.displayName ||
          fa.role != fb.role ||
          fa.unreadCount != fb.unreadCount ||
          fa.totalCount != fb.totalCount) {
        return false;
      }
    }
    return true;
  }

  static bool _sameMessageSummary(
    rust_api.MessageSummaryDto a,
    rust_api.MessageSummaryDto b,
  ) {
    return a.id == b.id &&
        a.subject == b.subject &&
        a.fromDisplay == b.fromDisplay &&
        a.fromAddress == b.fromAddress &&
        a.dateUnix == b.dateUnix &&
        a.snippet == b.snippet &&
        a.isRead == b.isRead &&
        a.isStarred == b.isStarred &&
        a.hasAttachments == b.hasAttachments &&
        a.threatLevel == b.threatLevel &&
        a.rspamdScore == b.rspamdScore &&
        a.e2EeStatus == b.e2EeStatus &&
        a.threadId == b.threadId;
  }

  void _resetMessageBuffer(List<rust_api.MessageSummaryDto> initial) {
    _uiFlushTimer?.cancel();
    _uiFlushTimer = null;
    _messageBufferDirty = false;
    _messageMap
      ..clear()
      ..addEntries(initial.map((m) => MapEntry(m.id, m)));
    _messages = List<rust_api.MessageSummaryDto>.from(initial);
    _messagesVersion++;
  }

  /// O(1) live merge into `_messageMap` with no-op deduplication and 350ms batched
  /// re-sorting so background mail checks and multi-thousand-message syncs never stall UI frames.
  void _mergeStreamMessage(rust_api.MessageSummaryDto msg) {
    final existing = _messageMap[msg.id];
    if (existing != null && _sameMessageSummary(existing, msg)) {
      return;
    }
    _messageMap[msg.id] = msg;
    _messageBufferDirty = true;
    if (_messages.length < 30) {
      _flushMessageBuffer();
      return;
    }
    _uiFlushTimer ??= Timer(const Duration(milliseconds: 350), _flushMessageBuffer);
  }

  void _flushMessageBuffer() {
    _uiFlushTimer?.cancel();
    _uiFlushTimer = null;
    if (!_messageBufferDirty || !mounted) return;
    _messageBufferDirty = false;
    final sorted = _messageMap.values.toList()
      ..sort((a, b) => b.dateUnix.compareTo(a.dateUnix));
    setState(() {
      _messages = sorted;
      _messagesVersion++;
      _selectedMessageId ??= sorted.isNotEmpty ? sorted.first.id : null;
    });
  }

  static const List<(int, String)> _syncWindowOptions = [
    (30, '30 Days'),
    (90, '3 Months'),
    (180, '6 Months'),
    (365, '1 Year'),
    (0, 'Entire Mailbox'),
  ];

  String _syncWindowLabel(int days) {
    for (final opt in _syncWindowOptions) {
      if (opt.$1 == days) return opt.$2;
    }
    return days == 0 ? 'Entire Mailbox' : '$days Days';
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    UiPreferencesController.instance.addListener(_onUiPrefsChanged);
    _bootstrap();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    UiPreferencesController.instance.removeListener(_onUiPrefsChanged);
    _stopAllIdleWatchers(notifyRust: true);
    _autoRefreshTimer?.cancel();
    _syncSub?.cancel();
    _searchSub?.cancel();
    _uiFlushTimer?.cancel();
    _syncingNotifier.dispose();
    _syncStatusNotifier.dispose();
    _lastSyncedAtNotifier.dispose();
    _idleStatusVersion.dispose();
    _bulkActionStatusNotifier.dispose();
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _bootstrap() async {
    setState(() {
      _booting = true;
      _bootError = null;
    });
    try {
      final health = await VaultService.initializeAndUnlock();
      await UiPreferencesController.instance.loadFromVault();
      final savedWindow = await rust_api.getSyncWindowDays();
      final accounts = await rust_api.listAccounts();
      rust_api.AccountDto? active = accounts.isNotEmpty ? accounts.first : null;
      List<rust_api.FolderDto> folders = [];
      List<rust_api.MessageSummaryDto> msgs = [];
      List<rust_api.ComposeDraftDto> drafts = [];
      if (active != null) {
        folders = await rust_api.listAccountFolders(accountId: active.id);
        msgs = await rust_api.listFolderMessages(
          folderId: '${active.id}:$_activeFolderImapName',
          limit: 50000,
        );
        try {
          drafts = await rust_api.listAccountDrafts(accountId: active.id);
        } catch (_) {}
      }
      if (!mounted) return;
      setState(() {
        _health = health;
        _syncWindowDays = savedWindow;
        _accounts = accounts;
        _activeAccount = active;
        _folders = folders;
        _accountDrafts = drafts;
        _resetMessageBuffer(msgs);
        _selectedMessageId = msgs.isNotEmpty ? msgs.first.id : null;
        _booting = false;
      });
      // Automatically stream fresh mail in background if an active real account is configured
      if (active != null && _isRealAccount(active)) {
        _streamSyncActiveFolder(silent: true);
        // Warm Outlook-style remembered contacts from Sent folder + CardDAV silently in background
        rust_api.syncAccountContacts(accountId: active.id).ignore();
        _refreshAccountAliasesIfMailcow(active);
      }
      // Start RFC 2177 IMAP IDLE live push watchers & periodic auto-refresh timer
      _reconcileSyncEngine();
      // Silently check GitHub Releases for a newer signed MailMaster build
      _checkForUpdates(silent: true);
      // Silently check / sync Zero-Knowledge E2EE Account Sync Vault across devices
      unawaited(_refreshAccountVaultStatusAndAutoSync());
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _bootError = e.toString();
        _booting = false;
      });
    }
  }

  Future<void> _checkForUpdates({required bool silent}) async {
    if (_checkingUpdate) return;
    if (!silent) {
      setState(() {
        _checkingUpdate = true;
        _updateError = null;
      });
    } else {
      _checkingUpdate = true;
    }
    try {
      final info = await rust_api.checkForAppUpdate();
      if (!mounted) return;
      setState(() {
        _updateInfo = info;
        _checkingUpdate = false;
        _updateError = null;
      });
      if (!silent && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              info.updateAvailable
                  ? 'New MailMaster release ${info.latestTag} is available on GitHub!'
                  : 'MailMaster v${info.currentVersion} is up to date.',
            ),
          ),
        );
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _checkingUpdate = false;
        if (!silent) _updateError = e.toString();
      });
    }
  }

  Future<void> _dismissUpdateBanner() async {
    final info = _updateInfo;
    if (info == null) return;
    setState(() {
      _updateInfo = rust_api.AppUpdateInfoDto(
        currentVersion: info.currentVersion,
        latestVersion: info.latestVersion,
        latestTag: info.latestTag,
        updateAvailable: info.updateAvailable,
        isDismissed: true,
        releaseName: info.releaseName,
        releaseUrl: info.releaseUrl,
        downloadUrl: info.downloadUrl,
        downloadFilename: info.downloadFilename,
        publishedAt: info.publishedAt,
        summaryMarkdown: info.summaryMarkdown,
      );
    });
    try {
      await rust_api.dismissAppUpdateTag(tag: info.latestTag);
    } catch (_) {}
  }

  Future<void> _changeSyncWindow(int days) async {
    await rust_api.setSyncWindowDays(days: days);
    if (!mounted) return;
    setState(() => _syncWindowDays = days);
    final acc = _activeAccount;
    if (acc != null && (acc.hasOauthTokens || acc.imapHost != 'mail.example.com')) {
      await _streamSyncActiveFolder();
    }
  }

  Future<void> _selectAccount(
    rust_api.AccountDto acc, {
    String folder = 'INBOX',
    bool autoSync = true,
    bool switchToMail = true,
  }) async {
    await _syncSub?.cancel();
    await _searchSub?.cancel();
    _searchCtrl.clear();
    final folders = await rust_api.listAccountFolders(accountId: acc.id);
    final msgs = await rust_api.listFolderMessages(
      folderId: '${acc.id}:$folder',
      limit: 50000,
    );
    List<rust_api.ComposeDraftDto> drafts = [];
    try {
      drafts = await rust_api.listAccountDrafts(accountId: acc.id);
    } catch (_) {}
    if (!mounted) return;
    setState(() {
      _activeAccount = acc;
      _activeFolderImapName = folder;
      _accountsWithNewMail.remove(acc.id);
      _folders = folders;
      _accountDrafts = drafts;
      _resetMessageBuffer(msgs);
      _selectedMessageId = msgs.isNotEmpty ? msgs.first.id : null;
      _searchingServer = false;
      _activeSearchQuery = '';
      _searchStatusText = null;
      if (switchToMail) {
        _navIndex = 0;
      }
    });
    _setSyncIndicator(syncing: false, clearStatus: true);
    _reconcileSyncEngine();
    if (autoSync && _isRealAccount(acc)) {
      _streamSyncActiveFolder(silent: true);
      rust_api.syncAccountContacts(accountId: acc.id).ignore();
      _refreshAccountAliasesIfMailcow(acc);
    }
  }

  bool _canUseMailcowAliases(rust_api.AccountDto acc) {
    if (acc.hasMailcowApiKey) return true;
    final hasBase = (acc.mailcowBaseUrl ?? '').trim().isNotEmpty || acc.accountKind == 'mailcow';
    return hasBase && acc.authMethod == 'oauth2' && acc.hasOauthTokens;
  }

  Future<void> _refreshAccountAliasesIfMailcow(rust_api.AccountDto acc) async {
    if (!_canUseMailcowAliases(acc)) return;
    try {
      final raw = await rust_api.mailcowListAliasesJson(accountId: acc.id);
      final parsed = (jsonDecode(raw) as List<dynamic>).cast<Map<String, dynamic>>();
      if (!mounted) return;
      _accountAliasesById[acc.id] = parsed;
    } catch (_) {}
  }

  String _extractBareAddress(String raw) => extractBareEmailAddress(raw);

  Set<String> _activeSendableAliasSet(rust_api.AccountDto? acc) {
    if (acc == null) return const {};
    final aliases = _accountAliasesById[acc.id];
    if (aliases == null || aliases.isEmpty) return const {};
    final own = acc.email.trim().toLowerCase();
    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final out = <String>{};
    for (final a in aliases) {
      final addr = (a['address'] ?? '').toString().trim().toLowerCase();
      if (addr.isEmpty || !addr.contains('@') || addr.startsWith('@') || addr == own) continue;
      if (a['active'] == false || a['active'] == 0) continue;
      if (a['sender_allowed'] == false || a['sender_allowed'] == 0) continue;
      final isTemp = a['is_temp'] == true;
      final perm = a['permanent'] == true || a['permanent'] == 1;
      final val = a['validity'];
      if (isTemp && !perm && val is num && val > 0 && val.toInt() <= nowSecs) continue;
      out.add(addr);
    }
    return out;
  }

  String? _matchingAliasForRecipients(rust_api.AccountDto? acc, Iterable<String> recipients) {
    final owned = _activeSendableAliasSet(acc);
    if (owned.isEmpty) return null;
    for (final raw in recipients) {
      final bare = _extractBareAddress(raw);
      if (owned.contains(bare)) return bare;
    }
    return null;
  }

  Future<void> _reloadAccountsAfterVaultSync() async {
    final accounts = await rust_api.listAccounts();
    if (!mounted) return;
    final currentId = _activeAccount?.id;
    final refreshedActive = currentId != null
        ? accounts.cast<rust_api.AccountDto?>().firstWhere(
              (a) => a?.id == currentId,
              orElse: () => accounts.isNotEmpty ? accounts.first : null,
            )
        : (accounts.isNotEmpty ? accounts.first : null);
    setState(() {
      _accounts = accounts;
      _activeAccount = refreshedActive;
    });
    _reconcileSyncEngine();
    for (final acc in accounts) {
      if (_isRealAccount(acc)) {
        _refreshAccountAliasesIfMailcow(acc);
      }
    }
  }

  Future<void> _refreshAccountVaultStatusAndAutoSync({bool silent = true}) async {
    try {
      final st = await rust_api.getAccountVaultSyncStatus(checkRemote: true);
      if (!mounted) return;
      setState(() => _accountVaultStatus = st);
      if (st.enabledLocally) {
        final res = await rust_api.syncAccountVaultNow(
          hubAccountId: st.hubAccountId,
          deviceName: defaultMailMasterDeviceLabel(),
        );
        if (!mounted) return;
        final updatedSt = await rust_api.getAccountVaultSyncStatus(checkRemote: false);
        if (!mounted) return;
        setState(() => _accountVaultStatus = updatedSt);
        if (res.importedCount > 0 || res.updatedCount > 0 || res.removedCount > 0) {
          await _reloadAccountsAfterVaultSync();
          if (mounted) {
            ScaffoldMessenger.of(context).showSnackBar(
              SnackBar(content: Text('Synced email accounts across devices: ${res.summary}')),
            );
          }
        }
      }
    } catch (_) {
      if (!silent && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Background account vault sync could not reach server.')),
        );
      }
    }
  }

  Future<void> _unlockRemoteAccountVaultFromBanner() async {
    final st = _accountVaultStatus;
    final hubId = st?.hubAccountId;
    if (st == null || hubId == null) return;
    final pass = await showAccountVaultPassphraseDialog(
      context,
      title: 'Unlock Synced Email Accounts',
      description:
          'Found an encrypted Account Sync Vault (Rev ${st.remoteRevision}) on ${st.hubHost ?? 'your server'}. Enter your Sync Passphrase to decrypt and import your other email accounts onto this device.',
      confirmButtonLabel: 'Unlock & Import',
      requireConfirmation: false,
      allowGenerateStrong: false,
    );
    if (pass == null || !mounted) return;
    try {
      final res = await rust_api.setupOrUnlockAccountVaultSync(
        hubAccountId: hubId,
        passphrase: pass,
        deviceName: defaultMailMasterDeviceLabel(),
      );
      if (!mounted) return;
      await _reloadAccountsAfterVaultSync();
      final updatedSt = await rust_api.getAccountVaultSyncStatus(checkRemote: true);
      if (!mounted) return;
      setState(() {
        _accountVaultStatus = updatedSt;
        _dismissedRemoteVaultPrompt = true;
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(res.summary)),
      );
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Unlock failed: $e'),
        ),
      );
    }
  }

  Future<void> _openAddAccount() async {
    final added = await showDialog<rust_api.AccountDto>(
      context: context,
      builder: (_) => const AccountSetupDialog(),
    );
    if (added == null) return;
    final accounts = await rust_api.listAccounts();
    if (!mounted) return;
    setState(() => _accounts = accounts);
    await _selectAccount(added, folder: 'INBOX', autoSync: true);
    unawaited(_refreshAccountVaultStatusAndAutoSync());
  }

  Future<void> _openEditAccount(rust_api.AccountDto account) async {
    final updated = await showDialog<rust_api.AccountDto>(
      context: context,
      builder: (_) => AccountSetupDialog(
        existingAccount: account,
        onDeleteAccount: (acc) => _confirmAndDeleteAccount(acc),
      ),
    );
    if (updated == null || !mounted) return;
    final accounts = await rust_api.listAccounts();
    if (!mounted) return;
    setState(() {
      _accounts = accounts;
      if (_activeAccount?.id == updated.id) {
        _activeAccount = updated;
      }
    });
    _reconcileSyncEngine();
    unawaited(_refreshAccountVaultStatusAndAutoSync());
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('Updated account settings for ${updated.email}')),
    );
  }

  Future<bool> _confirmAndDeleteAccount(rust_api.AccountDto account) async {
    final label = account.displayName.trim().isNotEmpty &&
            account.displayName.trim().toLowerCase() != account.email.trim().toLowerCase()
        ? '${account.displayName} <${account.email}>'
        : account.email;
    final ok = await confirmDeleteAccountDialog(context, accountLabel: label);
    if (!ok || !mounted) return false;

    final wasActive = _activeAccount?.id == account.id;
    if (wasActive) {
      await _syncSub?.cancel();
      await _searchSub?.cancel();
    }
    try {
      await rust_api.deleteAccount(accountId: account.id);
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to remove account: $e')),
        );
      }
      return false;
    }

    final remaining = await rust_api.listAccounts();
    if (!mounted) return true;
    setState(() {
      _accounts = remaining;
      _accountsWithNewMail.remove(account.id);
    });
    _reconcileSyncEngine();
    unawaited(_refreshAccountVaultStatusAndAutoSync());

    if (wasActive) {
      if (remaining.isNotEmpty) {
        await _selectAccount(remaining.first, folder: 'INBOX', autoSync: true, switchToMail: true);
      } else {
        setState(() {
          _activeAccount = null;
          _folders = [];
          _accountDrafts = [];
          _activeFolderImapName = 'INBOX';
          _resetMessageBuffer(const []);
          _selectedMessageId = null;
          _selectionMode = false;
          _selectedIds.clear();
          _expandedThreadKeys.clear();
          _expandedSenderKeys.clear();
          _searchingServer = false;
          _searchStatusText = null;
        });
        _setSyncIndicator(syncing: false, clearStatus: true);
      }
    }
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Removed ${account.email} from MailMaster (server mail untouched).')),
      );
    }
    return true;
  }

  Future<void> _handleAccountAction(
    rust_api.AccountDto account,
    AccountContextAction action, {
    required bool closeDrawer,
  }) async {
    if (closeDrawer) Navigator.of(context).pop();
    switch (action) {
      case AccountContextAction.syncNow:
        await _selectAccount(account, folder: 'INBOX', autoSync: true, switchToMail: true);
        break;
      case AccountContextAction.editAccount:
        await _openEditAccount(account);
        break;
      case AccountContextAction.deleteAccount:
        await _confirmAndDeleteAccount(account);
        break;
    }
  }

  Future<void> _handleAccountContextMenu(
    rust_api.AccountDto account, {
    required Offset globalPosition,
    required MailMasterPalette palette,
    required bool closeDrawer,
  }) async {
    final action = await showAccountContextMenu(
      context: context,
      globalPosition: globalPosition,
      palette: palette,
      accountLabel: account.email,
    );
    if (action == null || !mounted) return;
    await _handleAccountAction(account, action, closeDrawer: closeDrawer);
  }

  /// Real-time 2-pass streaming IMAP sync:
  /// Pass 1 streams headers for the configured time window (e.g. 90d) or Entire Mailbox (0)
  /// newest-first in <1s; Pass 2 streams full bodies & threat reports for uncached messages.
  Future<void> _streamSyncActiveFolder({bool silent = false}) async {
    final acc = _activeAccount;
    if (acc == null) {
      if (!silent) {
        await _openAddAccount();
      }
      return;
    }
    await _syncSub?.cancel();
    if (!mounted) return;
    _setSyncIndicator(
      syncing: true,
      statusText: silent
          ? 'Refreshing $_activeFolderImapName…'
          : 'Connecting to ${acc.imapHost}:${acc.imapPort} (${_syncWindowLabel(_syncWindowDays)})…',
    );

    final stream = rust_api.streamSyncAccountFolder(
      accountId: acc.id,
      folderName: _activeFolderImapName,
      syncWindowDays: _syncWindowDays,
      bodyLimit: 50,
    );

    _syncSub = stream.listen(
      (event) async {
        if (!mounted) return;
        switch (event.eventKind) {
          case 'status':
            _setSyncIndicator(statusText: event.statusText);
            break;
          case 'folders':
            _setSyncIndicator(statusText: event.statusText);
            final updatedFolders = await rust_api.listAccountFolders(accountId: acc.id);
            if (!mounted || _activeAccount?.id != acc.id) return;
            final activeStillExists = updatedFolders.any(
              (f) => f.imapName == _activeFolderImapName,
            );
            if (!_sameFolderList(_folders, updatedFolders)) {
              setState(() => _folders = updatedFolders);
            }
            if (!activeStillExists && updatedFolders.isNotEmpty) {
              final fallback = updatedFolders.firstWhere(
                (f) => f.imapName.toUpperCase() == 'INBOX',
                orElse: () => updatedFolders.first,
              );
              await _selectAccount(acc, folder: fallback.imapName, autoSync: true);
            }
            break;
          case 'message':
            final msg = event.message;
            // Only live-merge into the visible list if we aren't currently viewing a search query
            if (msg != null && _activeSearchQuery.isEmpty) {
              _mergeStreamMessage(msg);
            }
            break;
          case 'done':
            if (_activeSearchQuery.isEmpty && _messageBufferDirty) {
              _flushMessageBuffer();
            }
            // Refresh only lightweight folder unread/total counts when new mail arrived;
            // never re-read up to 50,000 messages across FFI on every sync completion.
            if ((event.headersSynced > 0 || event.bodiesSynced > 0) &&
                mounted &&
                _activeAccount?.id == acc.id) {
              final updatedFolders = await rust_api.listAccountFolders(accountId: acc.id);
              if (mounted &&
                  _activeAccount?.id == acc.id &&
                  !_sameFolderList(_folders, updatedFolders)) {
                setState(() => _folders = updatedFolders);
              }
            }
            _lastSyncedAtNotifier.value = DateTime.now();
            _setSyncIndicator(syncing: false, clearStatus: true);
            if (!silent && event.statusText != null && mounted) {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(content: Text(event.statusText!)),
              );
            }
            if (_resyncActivePending && mounted) {
              _resyncActivePending = false;
              unawaited(_streamSyncActiveFolder(silent: true));
            }
            break;
          case 'error':
            _setSyncIndicator(syncing: false, clearStatus: true);
            if (!silent && event.statusText != null && mounted) {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(
                  backgroundColor: MailMasterTheme.criticalRed,
                  content: Text('Sync error: ${event.statusText!}'),
                ),
              );
            }
            break;
        }
      },
      onError: (Object err) {
        if (!mounted) return;
        _setSyncIndicator(syncing: false, clearStatus: true);
        if (!silent) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              backgroundColor: MailMasterTheme.criticalRed,
              content: Text('IMAP Sync error: $err'),
            ),
          );
        }
      },
      onDone: () {
        if (!mounted) return;
        if (_syncing) {
          _setSyncIndicator(syncing: false, clearStatus: true);
        }
      },
    );
  }

  Future<void> _inspectThreatHit(rust_api.AccountThreatHitDto hit) async {
    await Navigator.of(context).push(
      MaterialPageRoute(
        builder: (detailCtx) => Scaffold(
          body: SafeArea(
            child: MessageViewer(
              messageId: hit.messageId,
              showBackButton: true,
              isInSpamFolder: hit.folderRole == 'junk',
              activeAccountEmail: _activeAccount?.email,
              ownedAliases: _activeSendableAliasSet(_activeAccount),
              folders: _folders,
              onReply: (detail) {
                Navigator.of(detailCtx).pop();
                _replyToDetail(detail);
              },
              onReplyAll: (detail) {
                Navigator.of(detailCtx).pop();
                _replyAllToDetail(detail);
              },
              onForward: (detail) {
                Navigator.of(detailCtx).pop();
                _forwardDetail(detail);
              },
              onReportSpam: (detail) async {
                await _reportSpamIds([detail.id]);
                if (detailCtx.mounted) Navigator.of(detailCtx).pop();
              },
              onNotSpam: (detail, wl) async {
                await _markNotSpamIds([detail.id], whitelistSender: wl);
                if (detailCtx.mounted) Navigator.of(detailCtx).pop();
              },
              onMoveToFolder: (detail, target) async {
                await _moveIdsToFolder([detail.id], target);
                if (detailCtx.mounted) Navigator.of(detailCtx).pop();
              },
              onDelete: (detail) async {
                await _deleteIds([detail.id]);
                if (detailCtx.mounted) Navigator.of(detailCtx).pop();
              },
              onToggleStar: (detail, star) => _setFlagsOnIds([detail.id], isStarred: star),
              onMarkUnread: (detail) async {
                await _setFlagsOnIds([detail.id], isRead: false);
                if (detailCtx.mounted) Navigator.of(detailCtx).pop();
              },
              onCreateRuleFromMessage: _openCreateRuleFromMessage,
            ),
          ),
        ),
      ),
    );
  }

  /// Hybrid instant local encrypted FTS5 search + high-speed on-the-fly IMAP server search
  /// for finding older messages outside the current sync window.
  Future<void> _runSearch(String rawQuery) async {
    final acc = _activeAccount;
    if (acc == null) return;
    await _searchSub?.cancel();
    final q = rawQuery.trim();
    if (q.isEmpty) {
      final msgs = await rust_api.listFolderMessages(
        folderId: '${acc.id}:$_activeFolderImapName',
        limit: 50000,
      );
      if (!mounted) return;
      setState(() {
        _activeSearchQuery = '';
        _searchingServer = false;
        _searchStatusText = null;
        _resetMessageBuffer(msgs);
      });
      return;
    }

    setState(() {
      _activeSearchQuery = q;
      _searchingServer = false;
      _searchStatusText = 'Searching encrypted vault…';
    });

    List<rust_api.MessageSummaryDto> localHits = [];
    try {
      localHits = await rust_api.searchEncryptedMessages(query: q, limit: 200);
    } catch (_) {}
    if (!mounted || _activeSearchQuery != q) return;

    final isLiveAccount = acc.hasOauthTokens || acc.imapHost != 'mail.example.com';
    setState(() {
      _resetMessageBuffer(localHits);
      _selectedMessageId = localHits.isNotEmpty ? localHits.first.id : null;
      _searchingServer = _includeServerSearch && isLiveAccount;
      _searchStatusText = (_includeServerSearch && isLiveAccount)
          ? 'Vault: ${localHits.length} hit(s) • Searching ${acc.imapHost} for older mail…'
          : 'Vault search: ${localHits.length} hit(s) for "$q"';
    });

    if (!_includeServerSearch || !isLiveAccount) return;

    final stream = rust_api.streamSearchAccountServer(
      accountId: acc.id,
      folderName: _activeFolderImapName,
      query: q,
      limit: 100,
    );

    _searchSub = stream.listen(
      (event) {
        if (!mounted || _activeSearchQuery != q) return;
        switch (event.eventKind) {
          case 'status':
            setState(() => _searchStatusText = event.statusText);
            break;
          case 'message':
            final msg = event.message;
            if (msg != null) {
              _mergeStreamMessage(msg);
            }
            break;
          case 'done':
            _flushMessageBuffer();
            setState(() {
              _searchingServer = false;
              _searchStatusText =
                  '${event.statusText ?? "Server search complete"} (${_messages.length} total shown)';
            });
            break;
          case 'error':
            setState(() {
              _searchingServer = false;
              _searchStatusText = 'Vault: ${localHits.length} • Server search error: ${event.statusText}';
            });
            break;
        }
      },
      onError: (Object err) {
        if (!mounted || _activeSearchQuery != q) return;
        setState(() {
          _searchingServer = false;
          _searchStatusText = 'Vault: ${localHits.length} • Server search failed: $err';
        });
      },
      onDone: () {
        if (!mounted || _activeSearchQuery != q) return;
        if (_searchingServer) {
          setState(() => _searchingServer = false);
        }
      },
    );
  }

  Future<void> _loadAccountDrafts(rust_api.AccountDto? acc) async {
    if (acc == null) {
      if (mounted && _accountDrafts.isNotEmpty) {
        setState(() => _accountDrafts = []);
      }
      return;
    }
    try {
      final drafts = await rust_api.listAccountDrafts(accountId: acc.id);
      if (!mounted || _activeAccount?.id != acc.id) return;
      setState(() => _accountDrafts = drafts);
    } catch (_) {}
  }

  Future<void> _editImapDraftDetail(rust_api.MessageDetailDto detail) async {
    try {
      final draft = await rust_api.loadImapMessageAsDraft(messageId: detail.id);
      if (!mounted) return;
      await _openCompose(initialDraft: draft);
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Could not open draft for editing: $e'),
        ),
      );
    }
  }

  Future<void> _discardSavedDraft(rust_api.ComposeDraftDto draft) async {
    try {
      await rust_api.deleteComposeDraft(draftId: draft.id, deleteFromImap: true);
      await _loadAccountDrafts(_activeAccount);
      if (_isInDraftsFolder && _activeAccount != null && _isRealAccount(_activeAccount!)) {
        unawaited(_streamSyncActiveFolder(silent: true));
      }
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Draft discarded.')),
      );
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: MailMasterTheme.criticalRed,
          content: Text('Could not discard draft: $e'),
        ),
      );
    }
  }

  Future<void> _openCompose({
    String? initialFromAddress,
    List<Map<String, dynamic>>? initialAliases,
    rust_api.ComposeDraftDto? initialDraft,
    String? initialTo,
    String? initialCc,
    String? initialSubject,
    String? initialBodyPlain,
    String? replyToMessageId,
  }) async {
    final acc = _activeAccount;
    if (acc == null) {
      await _openAddAccount();
      return;
    }
    if (initialAliases != null && initialAliases.isNotEmpty) {
      _accountAliasesById[acc.id] = List<Map<String, dynamic>>.from(initialAliases);
    }
    final cachedAliases = initialAliases ?? _accountAliasesById[acc.id];
    final isWide = MediaQuery.of(context).size.width >= 900;
    String? res;
    if (isWide) {
      res = await showDialog<String>(
        context: context,
        barrierDismissible: false,
        builder: (_) => Dialog(
          backgroundColor: MailMasterTheme.surfaceDark,
          insetPadding: const EdgeInsets.all(24),
          child: SizedBox(
            width: 960,
            height: 760,
            child: ComposeDialog(
              account: acc,
              accounts: _accounts,
              initialFromAddress: initialFromAddress,
              initialAliases: cachedAliases,
              initialDraft: initialDraft,
              initialTo: initialTo,
              initialCc: initialCc,
              initialSubject: initialSubject,
              initialBodyPlain: initialBodyPlain,
              replyToMessageId: replyToMessageId,
            ),
          ),
        ),
      );
    } else {
      res = await Navigator.of(context).push<String>(
        MaterialPageRoute(
          fullscreenDialog: true,
          builder: (_) => ComposeDialog(
            account: acc,
            accounts: _accounts,
            initialFromAddress: initialFromAddress,
            initialAliases: cachedAliases,
            initialDraft: initialDraft,
            initialTo: initialTo,
            initialCc: initialCc,
            initialSubject: initialSubject,
            initialBodyPlain: initialBodyPlain,
            replyToMessageId: replyToMessageId,
          ),
        ),
      );
    }
    await _loadAccountDrafts(_activeAccount);
    if (_isInDraftsFolder && _activeAccount != null && _isRealAccount(_activeAccount!)) {
      unawaited(_streamSyncActiveFolder(silent: true));
    }
    if (res != null && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Sent securely via TLS: $res')),
      );
    }
  }

  void _replyToDetail(rust_api.MessageDetailDto detail) {
    final targets = computeReplyToAddresses(
      fromAddress: detail.fromAddress,
      replyTo: detail.replyTo,
    );
    final target = targets.isNotEmpty ? targets.join(', ') : detail.fromAddress;
    final matchedAlias = _matchingAliasForRecipients(
      _activeAccount,
      [...detail.toAddresses, ...detail.ccAddresses],
    );
    final subj = detail.subject.toLowerCase().startsWith('re:')
        ? detail.subject
        : 'Re: ${detail.subject}';
    final quoted = detail.bodyText.split('\n').map((line) => '> $line').join('\n');
    _openCompose(
      initialFromAddress: matchedAlias,
      initialTo: target,
      initialSubject: subj,
      initialBodyPlain: '\n\n--- On reply to ${detail.fromAddress} ---\n$quoted',
      replyToMessageId: detail.id,
    );
  }

  void _replyAllToDetail(rust_api.MessageDetailDto detail) {
    final ownedAliases = _activeSendableAliasSet(_activeAccount);
    final matchedAlias = _matchingAliasForRecipients(
      _activeAccount,
      [...detail.toAddresses, ...detail.ccAddresses],
    );
    final recipients = computeReplyAllRecipients(
      fromAddress: detail.fromAddress,
      replyTo: detail.replyTo,
      toAddresses: detail.toAddresses,
      ccAddresses: detail.ccAddresses,
      activeAccountEmail: _activeAccount?.email,
      ownedAliases: ownedAliases,
    );

    final subj = detail.subject.toLowerCase().startsWith('re:')
        ? detail.subject
        : 'Re: ${detail.subject}';
    final quoted = detail.bodyText.split('\n').map((line) => '> $line').join('\n');
    _openCompose(
      initialFromAddress: matchedAlias,
      initialTo: recipients.to.join(', '),
      initialCc: recipients.cc.isNotEmpty ? recipients.cc.join(', ') : null,
      initialSubject: subj,
      initialBodyPlain: '\n\n--- On reply to ${detail.fromAddress} ---\n$quoted',
      replyToMessageId: detail.id,
    );
  }

  void _forwardDetail(rust_api.MessageDetailDto detail) {
    final subj = detail.subject.toLowerCase().startsWith('fwd:')
        ? detail.subject
        : 'Fwd: ${detail.subject}';
    _openCompose(
      initialSubject: subj,
      initialBodyPlain:
          '\n\n---------- Forwarded message ----------\nFrom: ${detail.fromAddress}\nSubject: ${detail.subject}\n\n${detail.bodyText}',
    );
  }

  Future<void> _reloadActiveFolderFromVault() async {
    final acc = _activeAccount;
    if (acc == null) return;
    final folders = await rust_api.listAccountFolders(accountId: acc.id);
    final msgs = await rust_api.listFolderMessages(
      folderId: '${acc.id}:$_activeFolderImapName',
      limit: 50000,
    );
    List<rust_api.ComposeDraftDto> drafts = _accountDrafts;
    try {
      drafts = await rust_api.listAccountDrafts(accountId: acc.id);
    } catch (_) {}
    if (!mounted) return;
    setState(() {
      _folders = folders;
      _accountDrafts = drafts;
      _resetMessageBuffer(msgs);
      _selectedIds.removeWhere((id) => !_messageMap.containsKey(id));
      if (_selectedIds.isEmpty) _selectionMode = false;
      if (_selectedMessageId != null && !_messageMap.containsKey(_selectedMessageId)) {
        _selectedMessageId = msgs.isNotEmpty ? msgs.first.id : null;
      }
    });
  }

  bool get _isInSpamFolder {
    final lower = _activeFolderImapName.toLowerCase();
    if (lower.contains('junk') || lower.contains('spam')) return true;
    return _folders.any((f) => f.imapName == _activeFolderImapName && f.role == 'junk');
  }

  bool get _isInDraftsFolder {
    final lower = _activeFolderImapName.toLowerCase();
    if (lower == 'drafts' ||
        lower.endsWith('/drafts') ||
        lower.endsWith('.drafts') ||
        lower.contains('draft')) {
      return true;
    }
    return _folders.any((f) => f.imapName == _activeFolderImapName && f.role == 'drafts');
  }

  Future<T?> _runBulkAction<T>(
    String statusLabel,
    Future<T> Function() action,
  ) async {
    final active = _bulkActionStatusNotifier.value;
    if (active != null) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Action already in progress: $active')),
        );
      }
      return null;
    }
    _bulkActionStatusNotifier.value = statusLabel;
    try {
      return await action();
    } finally {
      if (mounted) {
        _bulkActionStatusNotifier.value = null;
      }
    }
  }

  Future<void> _reportSpamIds(List<String> ids) async {
    final acc = _activeAccount;
    if (acc == null || ids.isEmpty) return;
    if (_bulkActionStatusNotifier.value != null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Please wait — ${_bulkActionStatusNotifier.value}')),
      );
      return;
    }
    final choice = await ReportSpamActionDialog.show(
      context,
      account: acc,
      messageCount: ids.length,
    );
    if (choice == null || !mounted) return;
    final label = ids.length == 1
        ? 'Reporting 1 message as spam…'
        : 'Reporting ${ids.length} messages as spam…';
    await _runBulkAction<void>(label, () async {
      try {
        final msg = await rust_api.reportMessagesAsSpamWithOptions(
          accountId: acc.id,
          messageIds: ids,
          blockMode: choice.blockMode,
          sendExternalReports: choice.sendExternalReports,
        );
        await _reloadActiveFolderFromVault();
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
      } catch (e) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Report spam failed: $e')),
        );
      }
    });
  }

  Future<void> _markNotSpamIds(List<String> ids, {bool whitelistSender = false}) async {
    final acc = _activeAccount;
    if (acc == null || ids.isEmpty) return;
    final label = ids.length == 1
        ? 'Marking 1 message as not spam…'
        : 'Marking ${ids.length} messages as not spam…';
    await _runBulkAction<void>(label, () async {
      try {
        final msg = await rust_api.markMessagesAsNotSpam(
          accountId: acc.id,
          messageIds: ids,
          whitelistSender: whitelistSender,
        );
        await _reloadActiveFolderFromVault();
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
      } catch (e) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Not spam failed: $e')),
        );
      }
    });
  }

  Future<void> _moveIdsToFolder(List<String> ids, String targetFolderImapName) async {
    final acc = _activeAccount;
    if (acc == null || ids.isEmpty) return;
    final label = ids.length == 1
        ? 'Moving 1 message to $targetFolderImapName…'
        : 'Moving ${ids.length} messages to $targetFolderImapName…';
    await _runBulkAction<void>(label, () async {
      try {
        final count = await rust_api.moveMessagesToFolder(
          accountId: acc.id,
          messageIds: ids,
          targetFolderImapName: targetFolderImapName,
        );
        await _reloadActiveFolderFromVault();
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Moved $count message(s) to $targetFolderImapName')),
        );
      } catch (e) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Move failed: $e')),
        );
      }
    });
  }

  Future<void> _deleteIds(List<String> ids) async {
    final acc = _activeAccount;
    if (acc == null || ids.isEmpty) return;
    final label = ids.length == 1
        ? 'Deleting 1 message…'
        : 'Deleting ${ids.length} messages…';
    await _runBulkAction<void>(label, () async {
      try {
        final count = await rust_api.deleteMessages(accountId: acc.id, messageIds: ids);
        await _reloadActiveFolderFromVault();
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Deleted $count message(s)')),
        );
      } catch (e) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Delete failed: $e')),
        );
      }
    });
  }

  Future<void> _setFlagsOnIds(List<String> ids, {bool? isRead, bool? isStarred}) async {
    final acc = _activeAccount;
    if (acc == null || ids.isEmpty) return;
    final label = ids.length == 1
        ? 'Updating 1 message…'
        : 'Updating ${ids.length} messages…';
    await _runBulkAction<void>(label, () async {
      try {
        await rust_api.setMessagesFlags(
          accountId: acc.id,
          messageIds: ids,
          isRead: isRead,
          isStarred: isStarred,
        );
        await _reloadActiveFolderFromVault();
      } catch (e) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Flag update failed: $e')),
        );
      }
    });
  }

  Future<void> _openCreateRuleFromMessage(rust_api.MessageDetailDto detail) =>
      _openCreateRuleForSender(detail.fromAddress);

  Future<void> _openCreateRuleForSender(String senderAddress) async {
    final acc = _activeAccount;
    if (acc == null) return;
    final res = await showDialog<MailRuleDialogResult>(
      context: context,
      builder: (_) => MailRuleEditorDialog(
        account: acc,
        folders: _folders,
        sourceFolderImapName: _activeFolderImapName,
        seedFrom: senderAddress,
        seedSubject: '',
        onFolderCreated: _reloadActiveFolderFromVault,
      ),
    );
    if (res == null) return;
    if (res.runImmediately) {
      try {
        final exec = await rust_api.runMailRuleOnFolder(
          accountId: acc.id,
          folderImapName: _activeFolderImapName,
          ruleId: res.savedRule.id,
        );
        await _reloadActiveFolderFromVault();
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(exec.summary)));
      } catch (e) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Rule run failed: $e')),
        );
      }
    } else if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Saved mail rule "${res.savedRule.name}"')),
      );
    }
  }

  Future<void> _promptCreateFolder() async {
    final acc = _activeAccount;
    if (acc == null) return;
    final ctrl = TextEditingController();
    final name = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: MailMasterTheme.surfaceDark,
        title: const Text('Create New IMAP Folder'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(labelText: 'Folder Name (e.g. Receipts, Projects)'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, ctrl.text.trim()), child: const Text('Create')),
        ],
      ),
    );
    ctrl.dispose();
    if (name == null || name.isEmpty) return;
    try {
      await rust_api.createAccountFolder(accountId: acc.id, folderName: name);
      await _reloadActiveFolderFromVault();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Created IMAP folder "$name"')),
      );
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Create folder failed: $e')),
      );
    }
  }

  Future<void> _runAllRulesOnActiveFolder() async {
    final acc = _activeAccount;
    if (acc == null) return;
    try {
      final res = await rust_api.runAllMailRulesOnFolder(
        accountId: acc.id,
        folderImapName: _activeFolderImapName,
      );
      await _reloadActiveFolderFromVault();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(res.summary)));
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Run rules failed: $e')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_booting) {
      return const Scaffold(
        body: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              CircularProgressIndicator(),
              SizedBox(height: 16),
              Text('Unlocking SQLCipher 4 Encrypted Vault...'),
            ],
          ),
        ),
      );
    }
    if (_bootError != null) {
      return Scaffold(
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.error_outline, size: 48, color: MailMasterTheme.criticalRed),
                const SizedBox(height: 12),
                Text('Vault Initialization Error', style: Theme.of(context).textTheme.titleLarge),
                const SizedBox(height: 8),
                SelectableText(_bootError!, textAlign: TextAlign.center),
                const SizedBox(height: 16),
                FilledButton(onPressed: _bootstrap, child: const Text('Retry')),
              ],
            ),
          ),
        ),
      );
    }

    final isWide = MediaQuery.of(context).size.width >= 960;
    final hasActiveFilter = _activeFilter != _InboxFilter.all || _activeSearchQuery.isNotEmpty;

    return ListenableBuilder(
      listenable: UiPreferencesController.instance,
      builder: (context, _) {
        final prefs = UiPreferencesController.instance.value;
        final palette = MailMasterTheme.paletteOf(context);

        return Scaffold(
      drawer: isWide
          ? null
          : Drawer(
              backgroundColor: palette.surface,
              child: SafeArea(child: _buildSidebarContents(closeDrawer: true, palette: palette)),
            ),
      appBar: AppBar(
        toolbarHeight: 50,
        elevation: 0,
        scrolledUnderElevation: 0,
        backgroundColor: palette.surface,
        automaticallyImplyLeading: !isWide,
        bottom: PreferredSize(
          preferredSize: const Size.fromHeight(1),
          child: Divider(height: 1, color: palette.border),
        ),
        title: Row(
          children: [
            if (isWide) ...[
              Icon(Icons.security_rounded, color: palette.accent, size: 20),
              const SizedBox(width: 8),
            ],
            Flexible(
              child: Text(
                isWide
                    ? 'MailMaster'
                    : switch (_navIndex) {
                        0 => _activeFolderImapName,
                        1 => 'Calendar',
                        2 => 'Contacts',
                        3 => 'Rules',
                        4 => 'Mailcow',
                        5 => 'Threat Scanner',
                        _ => 'Settings',
                      },
                style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 17),
                overflow: TextOverflow.ellipsis,
              ),
            ),
            if (_navIndex == 0) ...[
              const SizedBox(width: 8),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                decoration: BoxDecoration(
                  color: palette.surfaceElevated,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  '${_visibleMessages.length}',
                  style: TextStyle(fontSize: 11, fontFamily: 'monospace', color: palette.textSecondary),
                ),
              ),
            ],
            if (isWide && _health != null && prefs.showHeaderSecurityBadge) ...[
              const SizedBox(width: 12),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 3),
                decoration: BoxDecoration(
                  color: MailMasterTheme.safeGreen.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: MailMasterTheme.safeGreen.withValues(alpha: 0.4)),
                ),
                child: Text(
                  'v${_health!.engineVersion} • SQLCipher 4 • ${_health!.tlsEngine}',
                  style: const TextStyle(
                    fontSize: 11,
                    fontFamily: 'monospace',
                    color: MailMasterTheme.safeGreen,
                  ),
                ),
              ),
            ],
          ],
        ),
        actions: [
          if (_navIndex == 0)
            IconButton(
              tooltip: _searchExpanded ? 'Hide Search' : 'Search Mail',
              onPressed: () => setState(() {
                _searchExpanded = !_searchExpanded;
                if (!_searchExpanded && _activeSearchQuery.isNotEmpty) {
                  _searchCtrl.clear();
                  _runSearch('');
                }
              }),
              icon: Icon(
                _searchExpanded ? Icons.search_off_rounded : Icons.search_rounded,
                size: 21,
                color: (_searchExpanded || _activeSearchQuery.isNotEmpty) ? palette.accent : null,
              ),
            ),
          ValueListenableBuilder<int>(
            valueListenable: _idleStatusVersion,
            builder: (_, _, _) => _buildRefreshControlPill(prefs, palette),
          ),
          ListenableBuilder(
            listenable: Listenable.merge([_syncingNotifier, _lastSyncedAtNotifier]),
            builder: (_, _) {
              final syncing = _syncingNotifier.value;
              final lastSyncedAt = _lastSyncedAtNotifier.value;
              return IconButton(
                tooltip: lastSyncedAt != null
                    ? 'Sync Live IMAP (last checked ${DateFormat.jm().format(lastSyncedAt)})'
                    : 'Sync Live IMAP',
                onPressed: syncing ? null : () => _streamSyncActiveFolder(silent: false),
                icon: syncing
                    ? const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.sync_rounded, size: 21),
              );
            },
          ),
          IconButton(
            tooltip: 'Account Threat Scanner',
            onPressed: () => setState(() => _navIndex = _navIndex == 5 ? 0 : 5),
            icon: Icon(
              Icons.radar_rounded,
              size: 21,
              color: _navIndex == 5 ? palette.accent : null,
            ),
          ),
          IconButton(
            tooltip: _updateInfo?.updateAvailable == true
                ? 'Settings (Update ${_updateInfo!.latestTag} available)'
                : 'Appearance & Layout Settings',
            onPressed: () => setState(() => _navIndex = _navIndex == 6 ? 0 : 6),
            icon: Badge(
              isLabelVisible: _updateInfo?.updateAvailable == true,
              smallSize: 8,
              backgroundColor: palette.accent,
              child: Icon(
                Icons.tune_rounded,
                size: 21,
                color: _navIndex == 6 ? palette.accent : null,
              ),
            ),
          ),
          if (_navIndex == 0)
            IconButton(
              tooltip: _optionsTrayExpanded ? 'Hide Options & Filters' : 'Filters & Options',
              onPressed: () => setState(() => _optionsTrayExpanded = !_optionsTrayExpanded),
              icon: Icon(
                _optionsTrayExpanded ? Icons.expand_less_rounded : Icons.expand_more_rounded,
                size: 24,
                color: (_optionsTrayExpanded || hasActiveFilter || _selectionMode) ? palette.accent : null,
              ),
            ),
        ],
      ),
      floatingActionButton: (_navIndex == 1 || _navIndex == 2 || _navIndex == 5 || _navIndex == 6)
          ? null
          : (isWide
              ? FloatingActionButton.extended(
                  onPressed: _openCompose,
                  icon: const Icon(Icons.edit_rounded),
                  label: const Text('Compose'),
                )
              : FloatingActionButton(
                  mini: true,
                  tooltip: 'Compose',
                  onPressed: _openCompose,
                  child: const Icon(Icons.edit_rounded, size: 20),
                )),
      bottomNavigationBar: isWide
          ? null
          : NavigationBar(
              height: 58,
              selectedIndex: _navIndex.clamp(0, 4),
              onDestinationSelected: (i) => setState(() => _navIndex = i),
              destinations: const [
                NavigationDestination(icon: Icon(Icons.inbox_rounded, size: 20), label: 'Mail'),
                NavigationDestination(icon: Icon(Icons.calendar_month_rounded, size: 20), label: 'Calendar'),
                NavigationDestination(icon: Icon(Icons.contacts_rounded, size: 20), label: 'Contacts'),
                NavigationDestination(icon: Icon(Icons.rule_folder_outlined, size: 20), label: 'Rules'),
                NavigationDestination(icon: Icon(Icons.dns_rounded, size: 20), label: 'Mailcow'),
              ],
            ),
      body: Column(
        children: [
          if (_updateInfo != null && _updateInfo!.updateAvailable && !_updateInfo!.isDismissed)
            UpdateAvailableBanner(
              currentVersion: _updateInfo!.currentVersion,
              latestTag: _updateInfo!.latestTag,
              releaseName: _updateInfo!.releaseName,
              releaseUrl: _updateInfo!.releaseUrl,
              downloadUrl: _updateInfo!.downloadUrl,
              downloadFilename: _updateInfo!.downloadFilename,
              summaryMarkdown: _updateInfo!.summaryMarkdown,
              onDismiss: _dismissUpdateBanner,
            ),
          if (!_dismissedRemoteVaultPrompt &&
              _accountVaultStatus != null &&
              _accountVaultStatus!.hubAvailable &&
              !_accountVaultStatus!.enabledLocally &&
              _accountVaultStatus!.remoteExists == true)
            Container(
              key: const Key('remote_vault_unlock_banner'),
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
              decoration: BoxDecoration(
                color: palette.accent.withValues(alpha: 0.14),
                border: Border(bottom: BorderSide(color: palette.accent.withValues(alpha: 0.45))),
              ),
              child: Row(
                children: [
                  Icon(Icons.enhanced_encryption_rounded, size: 18, color: palette.accent),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Synced email accounts found on ${_accountVaultStatus!.hubHost ?? 'your server'} — unlock to import them onto this device.',
                      style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600, color: palette.textPrimary),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    style: FilledButton.styleFrom(
                      visualDensity: VisualDensity.compact,
                      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                    ),
                    onPressed: _unlockRemoteAccountVaultFromBanner,
                    child: const Text('Unlock', style: TextStyle(fontSize: 12)),
                  ),
                  IconButton(
                    tooltip: 'Dismiss',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => setState(() => _dismissedRemoteVaultPrompt = true),
                    icon: const Icon(Icons.close_rounded, size: 17),
                  ),
                ],
              ),
            ),
          Expanded(
            child: isWide ? _buildDesktopBody(prefs, palette) : _buildMobileBody(prefs, palette),
          ),
        ],
      ),
        );
      },
    );
  }

  static const List<(int, IconData, String)> _navDestinations = [
    (0, Icons.inbox_rounded, 'Protected Mail'),
    (1, Icons.calendar_month_rounded, 'Calendar (CalDAV)'),
    (2, Icons.contacts_rounded, 'Contacts & Memory List'),
    (3, Icons.rule_folder_outlined, 'Filter Rules & Organize'),
    (4, Icons.dns_rounded, 'Mailcow Security'),
    (5, Icons.radar_rounded, 'Threat Scanner'),
    (6, Icons.tune_rounded, 'Settings'),
  ];

  (int, IconData, String) get _activeNavDestination {
    for (final dest in _navDestinations) {
      if (dest.$1 == _navIndex) return dest;
    }
    return _navDestinations.first;
  }

  Widget _buildSidebarContents({required bool closeDrawer, required MailMasterPalette palette}) {
    final activeDest = _activeNavDestination;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // Compact collapsible burger navigation header so Accounts & Folders stay immediately visible.
        Material(
          color: _navMenuExpanded
              ? palette.accent.withValues(alpha: 0.12)
              : palette.surfaceElevated.withValues(alpha: 0.55),
          child: InkWell(
            key: const Key('sidebar_nav_toggle'),
            onTap: () => setState(() => _navMenuExpanded = !_navMenuExpanded),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              child: Row(
                children: [
                  Icon(
                    closeDrawer
                        ? activeDest.$2
                        : (_navMenuExpanded ? Icons.menu_open_rounded : Icons.menu_rounded),
                    size: 19,
                    color: palette.accent,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      activeDest.$3,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: palette.textPrimary,
                      ),
                    ),
                  ),
                  Icon(
                    _navMenuExpanded ? Icons.expand_less_rounded : Icons.expand_more_rounded,
                    size: 18,
                    color: palette.textMuted,
                  ),
                ],
              ),
            ),
          ),
        ),
        AnimatedCrossFade(
          duration: const Duration(milliseconds: 160),
          crossFadeState: _navMenuExpanded ? CrossFadeState.showSecond : CrossFadeState.showFirst,
          firstChild: const SizedBox.shrink(),
          secondChild: Container(
            decoration: BoxDecoration(
              color: palette.surfaceElevated.withValues(alpha: 0.4),
              border: Border(bottom: BorderSide(color: palette.border)),
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: _navDestinations.map((dest) {
                final (idx, icon, label) = dest;
                return ListTile(
                  dense: true,
                  visualDensity: VisualDensity.compact,
                  selected: _navIndex == idx,
                  leading: Icon(icon, size: 18),
                  title: Text(label, style: const TextStyle(fontSize: 13)),
                  onTap: () {
                    setState(() {
                      _navIndex = idx;
                      _navMenuExpanded = false;
                    });
                    if (closeDrawer) Navigator.of(context).pop();
                  },
                );
              }).toList(),
            ),
          ),
        ),
        const Divider(height: 1),
        // Unified scrollable Accounts + Folders section so neither ever gets clipped or squeezed off-screen.
        Expanded(
          child: ListView(
            padding: const EdgeInsets.only(top: 4, bottom: 12),
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 4, 8, 2),
                child: Row(
                  children: [
                    Text(
                      'ACCOUNTS',
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w700,
                        letterSpacing: 0.4,
                        color: palette.textMuted,
                      ),
                    ),
                    const Spacer(),
                    IconButton(
                      tooltip: 'Add Account',
                      iconSize: 17,
                      visualDensity: VisualDensity.compact,
                      onPressed: () {
                        if (closeDrawer) Navigator.of(context).pop();
                        _openAddAccount();
                      },
                      icon: Icon(Icons.add_circle_outline_rounded, color: palette.accent),
                    ),
                  ],
                ),
              ),
              if (_accounts.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                  child: OutlinedButton.icon(
                    onPressed: () {
                      if (closeDrawer) Navigator.of(context).pop();
                      _openAddAccount();
                    },
                    icon: const Icon(Icons.add, size: 17),
                    label: const Text('Add Account'),
                  ),
                )
              else
                ..._accounts.map(
                  (a) => GestureDetector(
                    behavior: HitTestBehavior.opaque,
                    onSecondaryTapUp: (details) => _handleAccountContextMenu(
                      a,
                      globalPosition: details.globalPosition,
                      palette: palette,
                      closeDrawer: closeDrawer,
                    ),
                    child: ListTile(
                      dense: true,
                      visualDensity: VisualDensity.compact,
                      contentPadding: const EdgeInsets.only(left: 14, right: 4),
                      selected: _activeAccount?.id == a.id,
                      leading: Stack(
                        clipBehavior: Clip.none,
                        children: [
                          Icon(
                            a.accountKind == 'mailcow' ? Icons.verified_user : Icons.mail_outline,
                            size: 18,
                            color: palette.accent,
                          ),
                          if (_accountsWithNewMail.contains(a.id))
                            Positioned(
                              right: -3,
                              top: -3,
                              child: Container(
                                width: 8,
                                height: 8,
                                decoration: BoxDecoration(
                                  color: palette.accent,
                                  shape: BoxShape.circle,
                                  border: Border.all(color: palette.surface, width: 1.2),
                                ),
                              ),
                            )
                          else
                            Positioned(
                              right: -2,
                              bottom: -2,
                              child: ValueListenableBuilder<int>(
                                valueListenable: _idleStatusVersion,
                                builder: (_, _, _) {
                                  if (_idleStates[_idleKey(a.id, 'INBOX')] != 'connected') {
                                    return const SizedBox.shrink();
                                  }
                                  return Container(
                                    width: 7,
                                    height: 7,
                                    decoration: BoxDecoration(
                                      color: MailMasterTheme.safeGreen,
                                      shape: BoxShape.circle,
                                      border: Border.all(color: palette.surface, width: 1.0),
                                    ),
                                  );
                                },
                              ),
                            ),
                        ],
                      ),
                      title: Text(a.email, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 13)),
                      subtitle: Text(
                        '${a.imapHost} • ${a.authMethod == 'oauth2' ? 'OAuth2' : 'IMAP'}',
                        style: const TextStyle(fontSize: 11),
                        overflow: TextOverflow.ellipsis,
                      ),
                      trailing: PopupMenuButton<AccountContextAction>(
                        tooltip: 'Account options',
                        padding: EdgeInsets.zero,
                        iconSize: 17,
                        icon: Icon(Icons.more_vert_rounded, size: 17, color: palette.textSecondary),
                        onSelected: (action) => _handleAccountAction(a, action, closeDrawer: closeDrawer),
                        itemBuilder: (_) => const [
                          PopupMenuItem(
                            value: AccountContextAction.syncNow,
                            child: Row(
                              children: [
                                Icon(Icons.sync_rounded, size: 16),
                                SizedBox(width: 8),
                                Text('Sync Account Now'),
                              ],
                            ),
                          ),
                          PopupMenuItem(
                            value: AccountContextAction.editAccount,
                            child: Row(
                              children: [
                                Icon(Icons.edit_outlined, size: 16),
                                SizedBox(width: 8),
                                Text('Edit Account Settings…'),
                              ],
                            ),
                          ),
                          PopupMenuDivider(height: 6),
                          PopupMenuItem(
                            value: AccountContextAction.deleteAccount,
                            child: Row(
                              children: [
                                Icon(Icons.delete_outline_rounded, size: 16, color: MailMasterTheme.criticalRed),
                                SizedBox(width: 8),
                                Text(
                                  'Remove Account…',
                                  style: TextStyle(color: MailMasterTheme.criticalRed, fontWeight: FontWeight.w600),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                      onTap: () async {
                        if (closeDrawer) Navigator.of(context).pop();
                        await _selectAccount(
                          a,
                          folder: 'INBOX',
                          autoSync: true,
                          switchToMail: _navIndex == 0 || _navIndex == 6,
                        );
                      },
                    ),
                  ),
                ),
              if (_folders.isNotEmpty) ...[
                const Divider(height: 12),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 2, 8, 2),
                  child: Row(
                    children: [
                      Text(
                        'FOLDERS',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w700,
                          letterSpacing: 0.4,
                          color: palette.textMuted,
                        ),
                      ),
                      const Spacer(),
                      IconButton(
                        tooltip: 'Create New IMAP Folder',
                        iconSize: 17,
                        visualDensity: VisualDensity.compact,
                        onPressed: () {
                          if (closeDrawer) Navigator.of(context).pop();
                          _promptCreateFolder();
                        },
                        icon: Icon(Icons.create_new_folder_outlined, color: palette.accent),
                      ),
                    ],
                  ),
                ),
                ..._folders.map((f) {
                  final selected = f.imapName == _activeFolderImapName && _navIndex == 0;
                  return GestureDetector(
                    behavior: HitTestBehavior.opaque,
                    onSecondaryTapUp: (details) => _handleFolderContextMenu(
                      f,
                      globalPosition: details.globalPosition,
                      palette: palette,
                      closeDrawer: closeDrawer,
                    ),
                    child: ListTile(
                      dense: true,
                      visualDensity: VisualDensity.compact,
                      selected: selected,
                      leading: Icon(_folderIcon(f.role), size: 18),
                      title: Text(f.displayName, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 13)),
                      trailing: (f.role == 'drafts' && _accountDrafts.isNotEmpty)
                          ? Container(
                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
                              decoration: BoxDecoration(
                                color: palette.accent.withValues(alpha: 0.16),
                                borderRadius: BorderRadius.circular(10),
                              ),
                              child: Text(
                                '${_accountDrafts.length}',
                                style: TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.w700,
                                  color: palette.accent,
                                ),
                              ),
                            )
                          : null,
                      onTap: () async {
                        if (closeDrawer) Navigator.of(context).pop();
                        if (_activeAccount != null) {
                          await _selectAccount(
                            _activeAccount!,
                            folder: f.imapName,
                            autoSync: true,
                            switchToMail: true,
                          );
                        }
                      },
                    ),
                  );
                }),
              ],
            ],
          ),
        ),
        if (_health != null) ...[
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            child: Text(
              'MailMaster v${_health!.engineVersion} • SQLCipher 4',
              style: TextStyle(
                fontSize: 11,
                fontFamily: 'monospace',
                color: palette.textMuted,
              ),
            ),
          ),
        ],
      ],
    );
  }

  IconData _folderIcon(String role) {
    switch (role) {
      case 'inbox':
        return Icons.inbox_rounded;
      case 'sent':
        return Icons.send_outlined;
      case 'drafts':
        return Icons.drafts_outlined;
      case 'junk':
        return Icons.report_gmailerrorred_outlined;
      case 'trash':
        return Icons.delete_outline;
      case 'archive':
        return Icons.archive_outlined;
      default:
        return Icons.folder_outlined;
    }
  }

  Widget _buildActiveViewerPane(MailMasterPalette palette) {
    return _selectedMessageId != null
        ? MessageViewer(
            messageId: _selectedMessageId!,
            isInSpamFolder: _isInSpamFolder,
            isInDraftsFolder: _isInDraftsFolder,
            activeAccountEmail: _activeAccount?.email,
            ownedAliases: _activeSendableAliasSet(_activeAccount),
            folders: _folders,
            onReply: _replyToDetail,
            onReplyAll: _replyAllToDetail,
            onForward: _forwardDetail,
            onEditDraft: _editImapDraftDetail,
            onReportSpam: (d) => _reportSpamIds([d.id]),
            onNotSpam: (d, wl) => _markNotSpamIds([d.id], whitelistSender: wl),
            onMoveToFolder: (d, folder) => _moveIdsToFolder([d.id], folder),
            onDelete: (d) => _deleteIds([d.id]),
            onToggleStar: (d, star) => _setFlagsOnIds([d.id], isStarred: star),
            onMarkUnread: (d) => _setFlagsOnIds([d.id], isRead: false),
            onCreateRuleFromMessage: _openCreateRuleFromMessage,
          )
        : _buildEmptyViewer(palette);
  }

  Widget _buildThreatScannerPane() {
    return ThreatScannerView(
      account: _activeAccount,
      folders: _folders,
      activeFolderImapName: _activeFolderImapName,
      onInspectMessage: _inspectThreatHit,
      onReportSpamIds: _reportSpamIds,
      onDeleteIds: _deleteIds,
    );
  }

  Widget _buildRefreshControlPill(UiPreferences prefs, MailMasterPalette palette) {
    final pushLive = prefs.livePushEnabled && _activeAccountIdleConnected;
    final pushConnecting = prefs.livePushEnabled && !pushLive && _anyIdleConnecting;
    final dotColor = pushLive
        ? MailMasterTheme.safeGreen
        : (pushConnecting
            ? MailMasterTheme.warnAmber
            : (prefs.refreshInterval.seconds > 0 ? palette.accent : palette.textMuted));
    final pillText = pushLive
        ? 'Live'
        : (pushConnecting
            ? 'Live…'
            : (prefs.refreshInterval.seconds > 0 ? prefs.refreshInterval.shortLabel : 'Manual'));

    return PopupMenuButton<String>(
      tooltip: prefs.livePushEnabled
          ? 'Live Push (IMAP IDLE) • Fallback: ${prefs.refreshInterval.label}'
          : 'Auto-Refresh: ${prefs.refreshInterval.label}',
      onSelected: (value) {
        final ctrl = UiPreferencesController.instance;
        if (value == 'toggle_push') {
          ctrl.update(prefs.copyWith(livePushEnabled: !prefs.livePushEnabled));
        } else if (value == 'sync_all') {
          _syncAllAccountsNow(silent: false);
        } else if (value.startsWith('interval:')) {
          final name = value.substring('interval:'.length);
          ctrl.update(prefs.copyWith(refreshInterval: SyncRefreshInterval.fromName(name)));
        }
      },
      itemBuilder: (_) => [
        PopupMenuItem<String>(
          value: 'toggle_push',
          child: Row(
            children: [
              Icon(
                prefs.livePushEnabled ? Icons.bolt_rounded : Icons.bolt_outlined,
                size: 17,
                color: prefs.livePushEnabled ? MailMasterTheme.safeGreen : palette.textMuted,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      prefs.livePushEnabled ? 'Live Push (IMAP IDLE): ON' : 'Live Push (IMAP IDLE): OFF',
                      style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                    ),
                    Text(
                      _livePushSettingsBadge(prefs),
                      style: TextStyle(fontSize: 11, color: palette.textMuted),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        const PopupMenuDivider(height: 8),
        ...SyncRefreshInterval.values.map(
          (interval) => PopupMenuItem<String>(
            value: 'interval:${interval.name}',
            child: Row(
              children: [
                Icon(
                  interval == prefs.refreshInterval
                      ? Icons.radio_button_checked
                      : Icons.radio_button_off,
                  size: 16,
                  color: interval == prefs.refreshInterval ? palette.accent : palette.textMuted,
                ),
                const SizedBox(width: 8),
                Text(interval.label, style: const TextStyle(fontSize: 13)),
              ],
            ),
          ),
        ),
        const PopupMenuDivider(height: 8),
        const PopupMenuItem<String>(
          value: 'sync_all',
          child: Row(
            children: [
              Icon(Icons.sync_rounded, size: 16),
              SizedBox(width: 8),
              Text('Sync All Accounts Now', style: TextStyle(fontSize: 13)),
            ],
          ),
        ),
      ],
      child: Container(
        margin: const EdgeInsets.symmetric(vertical: 11, horizontal: 2),
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        decoration: BoxDecoration(
          color: palette.surfaceElevated,
          borderRadius: BorderRadius.circular(999),
          border: Border.all(
            color: pushLive ? MailMasterTheme.safeGreen.withValues(alpha: 0.55) : palette.border,
          ),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Container(
              width: 7,
              height: 7,
              decoration: BoxDecoration(color: dotColor, shape: BoxShape.circle),
            ),
            const SizedBox(width: 5),
            Text(
              pillText,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: palette.textPrimary,
              ),
            ),
            Icon(Icons.arrow_drop_down_rounded, size: 15, color: palette.textSecondary),
          ],
        ),
      ),
    );
  }

  Widget _buildSettingsPane() {
    final prefs = UiPreferencesController.instance.value;
    return ValueListenableBuilder<int>(
      valueListenable: _idleStatusVersion,
      builder: (_, _, _) => SettingsView(
        accounts: _accounts,
        activeAccountId: _activeAccount?.id,
        onAddAccount: _openAddAccount,
        onEditAccount: _openEditAccount,
        onDeleteAccount: (acc) => _confirmAndDeleteAccount(acc),
        accountVaultSyncStatus: _accountVaultStatus,
        onAccountsSyncedFromVault: _reloadAccountsAfterVaultSync,
        onAccountVaultStatusUpdated: (st) {
          if (mounted) setState(() => _accountVaultStatus = st);
        },
        syncWindowDays: _syncWindowDays,
        onChangeSyncWindow: _changeSyncWindow,
        livePushStatusText: _livePushSettingsBadge(prefs),
        livePushConnected: prefs.livePushEnabled && _connectedIdleAccountCount > 0,
        onSyncAllNow: () => _syncAllAccountsNow(silent: false),
        onOpenSpamSettings: () => SpamReportingSettingsDialog.show(context),
        currentVersion: _health?.engineVersion,
        updateInfo: _updateInfo,
        checkingUpdate: _checkingUpdate,
        updateError: _updateError,
        onCheckForUpdates: () => _checkForUpdates(silent: false),
      ),
    );
  }

  Widget _buildDesktopBody(UiPreferences prefs, MailMasterPalette palette) {
    return Row(
      children: [
        Container(
          width: prefs.sidebarWidth,
          decoration: BoxDecoration(
            color: palette.surface,
            border: Border(right: BorderSide(color: palette.border)),
          ),
          child: _buildSidebarContents(closeDrawer: false, palette: palette),
        ),
        if (_navIndex == 1)
          Expanded(child: CalendarView(account: _activeAccount))
        else if (_navIndex == 2)
          Expanded(
            child: ContactsView(
              account: _activeAccount,
              onComposeTo: (recipient) => _openCompose(initialTo: recipient),
            ),
          )
        else if (_navIndex == 3)
          Expanded(
            child: MailRulesView(
              account: _activeAccount,
              folders: _folders,
              activeFolderImapName: _activeFolderImapName,
              onFoldersChanged: _reloadActiveFolderFromVault,
              onMessagesChanged: _reloadActiveFolderFromVault,
            ),
          )
        else if (_navIndex == 4)
          Expanded(
            child: MailcowToolsView(
              account: _activeAccount,
              onComposeAsAlias: (addr, aliases) => _openCompose(
                initialFromAddress: addr,
                initialAliases: aliases,
              ),
            ),
          )
        else if (_navIndex == 5)
          Expanded(child: _buildThreatScannerPane())
        else if (_navIndex == 6)
          Expanded(child: _buildSettingsPane())
        else if (prefs.readingPanePosition == ReadingPanePosition.hidden)
          Expanded(child: _buildMessageList(openDetailPage: true, prefs: prefs, palette: palette))
        else if (prefs.readingPanePosition == ReadingPanePosition.bottom)
          Expanded(
            child: Column(
              children: [
                Expanded(
                  flex: 5,
                  child: Container(
                    decoration: BoxDecoration(
                      border: Border(bottom: BorderSide(color: palette.border)),
                    ),
                    child: _buildMessageList(openDetailPage: false, prefs: prefs, palette: palette),
                  ),
                ),
                Expanded(flex: 6, child: _buildActiveViewerPane(palette)),
              ],
            ),
          )
        else ...[
          SizedBox(
            width: prefs.listPaneWidth,
            child: Container(
              decoration: BoxDecoration(
                border: Border(right: BorderSide(color: palette.border)),
              ),
              child: _buildMessageList(openDetailPage: false, prefs: prefs, palette: palette),
            ),
          ),
          Expanded(child: _buildActiveViewerPane(palette)),
        ],
      ],
    );
  }

  Widget _buildMobileBody(UiPreferences prefs, MailMasterPalette palette) {
    if (_navIndex == 1) {
      return CalendarView(account: _activeAccount);
    }
    if (_navIndex == 2) {
      return ContactsView(
        account: _activeAccount,
        onComposeTo: (recipient) => _openCompose(initialTo: recipient),
      );
    }
    if (_navIndex == 3) {
      return MailRulesView(
        account: _activeAccount,
        folders: _folders,
        activeFolderImapName: _activeFolderImapName,
        onFoldersChanged: _reloadActiveFolderFromVault,
        onMessagesChanged: _reloadActiveFolderFromVault,
      );
    }
    if (_navIndex == 4) {
      return MailcowToolsView(
        account: _activeAccount,
        onComposeAsAlias: (addr, aliases) => _openCompose(
          initialFromAddress: addr,
          initialAliases: aliases,
        ),
      );
    }
    if (_navIndex == 5) {
      return _buildThreatScannerPane();
    }
    if (_navIndex == 6) {
      return _buildSettingsPane();
    }
    return _buildMessageList(openDetailPage: true, prefs: prefs, palette: palette);
  }

  Widget _buildMessageList({
    required bool openDetailPage,
    required UiPreferences prefs,
    required MailMasterPalette palette,
  }) {
    final visible = _visibleMessages;
    final threads = prefs.viewMode == MessageListViewMode.threaded
        ? _getThreadGroups()
        : const <MessageThreadGroup>[];
    final senders = prefs.viewMode == MessageListViewMode.senderGrouped
        ? _getSenderGroups()
        : const <SenderThreadGroup>[];
    final showSearch = _searchExpanded || _activeSearchQuery.isNotEmpty;
    final showStatusLine = _searchingServer || (_searchStatusText != null && showSearch);

    return Column(
      children: [
        // Ultra-thin 2px progress bar when syncing/searching (isolated via ValueListenableBuilder!)
        ValueListenableBuilder<bool>(
          valueListenable: _syncingNotifier,
          builder: (_, syncing, _) =>
              (syncing || _searchingServer) ? const LinearProgressIndicator(minHeight: 2) : const SizedBox.shrink(),
        ),
        if (showStatusLine && _searchStatusText != null)
          Container(
            width: double.infinity,
            color: MailMasterTheme.surfaceElevated,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            child: Text(
              _searchStatusText!,
              style: const TextStyle(
                fontSize: 11,
                color: MailMasterTheme.accentCyan,
                fontFamily: 'monospace',
              ),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
          ),

        // Compact View Mode Switcher Bar (List | Threads | By Sender)
        _buildViewModeBar(
          visible: visible,
          threads: threads,
          senders: senders,
          prefs: prefs,
          palette: palette,
        ),

        // On-demand Collapsible Search Bar (hidden until user taps Search icon)
        if (showSearch)
          Container(
            padding: const EdgeInsets.fromLTRB(10, 8, 10, 8),
            decoration: const BoxDecoration(
              color: MailMasterTheme.surfaceDark,
              border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
            ),
            child: Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _searchCtrl,
                    autofocus: _activeSearchQuery.isEmpty,
                    textInputAction: TextInputAction.search,
                    onChanged: (_) => setState(() {}),
                    onSubmitted: _runSearch,
                    decoration: InputDecoration(
                      hintText: _includeServerSearch
                          ? 'Search vault + live server…'
                          : 'Search encrypted vault…',
                      prefixIcon: IconButton(
                        tooltip: 'Run Search',
                        icon: const Icon(Icons.search, size: 19),
                        onPressed: () => _runSearch(_searchCtrl.text),
                      ),
                      suffixIcon: _searchCtrl.text.isNotEmpty
                          ? IconButton(
                              icon: const Icon(Icons.clear, size: 17),
                              onPressed: () {
                                _searchCtrl.clear();
                                _runSearch('');
                              },
                            )
                          : null,
                      isDense: true,
                      contentPadding: const EdgeInsets.symmetric(vertical: 8),
                    ),
                  ),
                ),
                const SizedBox(width: 6),
                FilterChip(
                  visualDensity: VisualDensity.compact,
                  selected: _includeServerSearch,
                  onSelected: (v) {
                    setState(() => _includeServerSearch = v);
                    if (_searchCtrl.text.trim().isNotEmpty) {
                      _runSearch(_searchCtrl.text);
                    }
                  },
                  label: const Text('Server', style: TextStyle(fontSize: 11)),
                ),
              ],
            ),
          ),

        // On-demand Collapsible Flat Options & Filter Dropdown Tray (hidden by default!)
        AnimatedSize(
          duration: const Duration(milliseconds: 180),
          curve: Curves.easeOutCubic,
          child: _optionsTrayExpanded
              ? Container(
                  width: double.infinity,
                  padding: const EdgeInsets.fromLTRB(10, 8, 10, 10),
                  decoration: const BoxDecoration(
                    color: MailMasterTheme.surfaceElevated,
                    border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      // Row 1: Quick Filter Chips
                      SingleChildScrollView(
                        scrollDirection: Axis.horizontal,
                        child: Row(
                          children: [
                            _filterChip('All', _InboxFilter.all),
                            const SizedBox(width: 6),
                            _filterChip('Unread', _InboxFilter.unread),
                            const SizedBox(width: 6),
                            _filterChip('Starred', _InboxFilter.starred),
                            const SizedBox(width: 6),
                            _filterChip('Attachments', _InboxFilter.attachments),
                            const SizedBox(width: 6),
                            _filterChip('High Risk', _InboxFilter.highRisk),
                          ],
                        ),
                      ),
                      const SizedBox(height: 8),
                      // Row 2: Sync Window + Organization & Utility Tools
                      Wrap(
                        spacing: 6,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          PopupMenuButton<int>(
                            tooltip: 'Choose how far back to sync this folder',
                            onSelected: _changeSyncWindow,
                            itemBuilder: (_) => _syncWindowOptions
                                .map(
                                  (opt) => PopupMenuItem<int>(
                                    value: opt.$1,
                                    child: Row(
                                      children: [
                                        Icon(
                                          opt.$1 == _syncWindowDays
                                              ? Icons.radio_button_checked
                                              : Icons.radio_button_off,
                                          size: 16,
                                          color: opt.$1 == _syncWindowDays
                                              ? MailMasterTheme.accentCyan
                                              : Colors.white54,
                                        ),
                                        const SizedBox(width: 8),
                                        Text(opt.$2),
                                      ],
                                    ),
                                  ),
                                )
                                .toList(),
                            child: Container(
                              padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
                              decoration: BoxDecoration(
                                color: MailMasterTheme.surfaceDark,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: MailMasterTheme.borderDark),
                              ),
                              child: Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  const Icon(Icons.history_rounded, size: 14, color: MailMasterTheme.accentCyan),
                                  const SizedBox(width: 4),
                                  Text(
                                    'Window: ${_syncWindowLabel(_syncWindowDays)}',
                                    style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600),
                                  ),
                                  const Icon(Icons.arrow_drop_down, size: 15),
                                ],
                              ),
                            ),
                          ),
                          PopupMenuButton<SyncRefreshInterval>(
                            tooltip: 'Choose how often MailMaster auto-refreshes mailboxes',
                            onSelected: (interval) {
                              final cur = UiPreferencesController.instance.value;
                              UiPreferencesController.instance.update(
                                cur.copyWith(refreshInterval: interval),
                              );
                            },
                            itemBuilder: (_) {
                              final curInterval = UiPreferencesController.instance.value.refreshInterval;
                              return SyncRefreshInterval.values
                                  .map(
                                    (interval) => PopupMenuItem<SyncRefreshInterval>(
                                      value: interval,
                                      child: Row(
                                        children: [
                                          Icon(
                                            interval == curInterval
                                                ? Icons.radio_button_checked
                                                : Icons.radio_button_off,
                                            size: 16,
                                            color: interval == curInterval
                                                ? MailMasterTheme.accentCyan
                                                : Colors.white54,
                                          ),
                                          const SizedBox(width: 8),
                                          Text(interval.label),
                                        ],
                                      ),
                                    ),
                                  )
                                  .toList();
                            },
                            child: Container(
                              padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
                              decoration: BoxDecoration(
                                color: MailMasterTheme.surfaceDark,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: MailMasterTheme.borderDark),
                              ),
                              child: Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Icon(
                                    UiPreferencesController.instance.value.livePushEnabled
                                        ? Icons.bolt_rounded
                                        : Icons.schedule_rounded,
                                    size: 14,
                                    color: UiPreferencesController.instance.value.livePushEnabled
                                        ? MailMasterTheme.safeGreen
                                        : MailMasterTheme.accentCyan,
                                  ),
                                  const SizedBox(width: 4),
                                  Text(
                                    UiPreferencesController.instance.value.livePushEnabled
                                        ? 'Push + ${UiPreferencesController.instance.value.refreshInterval.shortLabel}'
                                        : 'Refresh: ${UiPreferencesController.instance.value.refreshInterval.shortLabel}',
                                    style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600),
                                  ),
                                  const Icon(Icons.arrow_drop_down, size: 15),
                                ],
                              ),
                            ),
                          ),
                          ActionChip(
                            visualDensity: VisualDensity.compact,
                            avatar: Icon(
                              _selectionMode ? Icons.close : Icons.checklist_rounded,
                              size: 15,
                              color: MailMasterTheme.accentCyan,
                            ),
                            label: Text(
                              _selectionMode ? 'Done Selecting' : 'Select Mail',
                              style: const TextStyle(fontSize: 11.5),
                            ),
                            onPressed: () => setState(() {
                              _selectionMode = !_selectionMode;
                              if (!_selectionMode) _selectedIds.clear();
                              _optionsTrayExpanded = false;
                            }),
                          ),
                          ActionChip(
                            visualDensity: VisualDensity.compact,
                            avatar: const Icon(Icons.auto_fix_high_rounded, size: 15, color: MailMasterTheme.accentCyan),
                            label: const Text('Run Rules', style: TextStyle(fontSize: 11.5)),
                            onPressed: () {
                              setState(() => _optionsTrayExpanded = false);
                              _runAllRulesOnActiveFolder();
                            },
                          ),
                          ActionChip(
                            visualDensity: VisualDensity.compact,
                            avatar: const Icon(Icons.report_gmailerrorred_rounded, size: 15, color: MailMasterTheme.warnAmber),
                            label: const Text('Spam Feedback', style: TextStyle(fontSize: 11.5)),
                            onPressed: () {
                              setState(() => _optionsTrayExpanded = false);
                              SpamReportingSettingsDialog.show(context);
                            },
                          ),
                          ActionChip(
                            visualDensity: VisualDensity.compact,
                            avatar: const Icon(Icons.person_add_alt_1_rounded, size: 15),
                            label: const Text('Add Account', style: TextStyle(fontSize: 11.5)),
                            onPressed: () {
                              setState(() => _optionsTrayExpanded = false);
                              _openAddAccount();
                            },
                          ),
                          ActionChip(
                            visualDensity: VisualDensity.compact,
                            avatar: const Icon(Icons.radar_rounded, size: 15, color: MailMasterTheme.accentCyan),
                            label: const Text('Threat Scan', style: TextStyle(fontSize: 11.5)),
                            onPressed: () {
                              setState(() {
                                _optionsTrayExpanded = false;
                                _navIndex = 5;
                              });
                            },
                          ),
                        ],
                      ),
                      ListenableBuilder(
                        listenable: Listenable.merge([_syncingNotifier, _syncStatusNotifier]),
                        builder: (_, _) {
                          final syncing = _syncingNotifier.value;
                          final statusText = _syncStatusNotifier.value;
                          if (!syncing || statusText == null) {
                            return const SizedBox.shrink();
                          }
                          return Padding(
                            padding: const EdgeInsets.only(top: 6),
                            child: Text(
                              statusText,
                              style: const TextStyle(
                                fontSize: 11,
                                color: MailMasterTheme.accentCyan,
                                fontFamily: 'monospace',
                              ),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                            ),
                          );
                        },
                      ),
                    ],
                  ),
                )
              : const SizedBox.shrink(),
        ),

        // Compact single-line indicator ONLY if a non-default filter is active while tray is collapsed
        if (!_optionsTrayExpanded && _activeFilter != _InboxFilter.all)
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            decoration: const BoxDecoration(
              color: MailMasterTheme.surfaceElevated,
              border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
            ),
            child: Row(
              children: [
                Text(
                  'Filter: ${_activeFilter.name.toUpperCase()} (${visible.length})',
                  style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.accentCyan, fontWeight: FontWeight.w600),
                ),
                const Spacer(),
                InkWell(
                  onTap: () => setState(() => _activeFilter = _InboxFilter.all),
                  child: const Text('Clear', style: TextStyle(fontSize: 11.5, color: Colors.white70)),
                ),
              ],
            ),
          ),

        // Bulk Multi-Select Organization Action Bar (only shown when actively selecting messages)
        if (_selectionMode)
          ValueListenableBuilder<String?>(
            valueListenable: _bulkActionStatusNotifier,
            builder: (_, bulkStatus, _) {
              final busy = bulkStatus != null;
              return Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                decoration: const BoxDecoration(
                  color: MailMasterTheme.surfaceElevated,
                  border: Border(bottom: BorderSide(color: MailMasterTheme.accentCyan)),
                ),
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: [
                      Text(
                        '${_selectedIds.length} sel',
                        style: const TextStyle(fontWeight: FontWeight.bold, color: MailMasterTheme.accentCyan, fontSize: 12.5),
                      ),
                      TextButton(
                        onPressed: busy
                            ? null
                            : () => setState(() {
                                  if (_selectedIds.length == visible.length) {
                                    _selectedIds.clear();
                                  } else {
                                    _selectedIds
                                      ..clear()
                                      ..addAll(visible.map((m) => m.id));
                                  }
                                }),
                        child: Text(_selectedIds.length == visible.length ? 'None' : 'All'),
                      ),
                      if (_folders.isNotEmpty)
                        PopupMenuButton<String>(
                          enabled: !busy && _selectedIds.isNotEmpty,
                          tooltip: 'Move selected to folder',
                          onSelected: (target) => _moveIdsToFolder(_selectedIds.toList(), target),
                          itemBuilder: (_) => _folders
                              .map((f) => PopupMenuItem<String>(value: f.imapName, child: Text(f.displayName)))
                              .toList(),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
                            child: Opacity(
                              opacity: (busy || _selectedIds.isEmpty) ? 0.4 : 1.0,
                              child: const Row(
                                children: [
                                  Icon(Icons.drive_file_move_outline, size: 17),
                                  SizedBox(width: 4),
                                  Text('Move', style: TextStyle(fontSize: 12.5)),
                                ],
                              ),
                            ),
                          ),
                        ),
                      IconButton(
                        tooltip: 'Mark Read',
                        visualDensity: VisualDensity.compact,
                        onPressed: (busy || _selectedIds.isEmpty)
                            ? null
                            : () => _setFlagsOnIds(_selectedIds.toList(), isRead: true),
                        icon: const Icon(Icons.mark_email_read_outlined, size: 18),
                      ),
                      IconButton(
                        tooltip: 'Mark Unread',
                        visualDensity: VisualDensity.compact,
                        onPressed: (busy || _selectedIds.isEmpty)
                            ? null
                            : () => _setFlagsOnIds(_selectedIds.toList(), isRead: false),
                        icon: const Icon(Icons.mark_email_unread_outlined, size: 18),
                      ),
                      IconButton(
                        tooltip: 'Star Selected',
                        visualDensity: VisualDensity.compact,
                        onPressed: (busy || _selectedIds.isEmpty)
                            ? null
                            : () => _setFlagsOnIds(_selectedIds.toList(), isStarred: true),
                        icon: const Icon(Icons.star_outline_rounded, size: 18, color: MailMasterTheme.warnAmber),
                      ),
                      if (_isInSpamFolder)
                        IconButton(
                          tooltip: 'Not Spam (Move to Inbox & Learn Ham)',
                          visualDensity: VisualDensity.compact,
                          onPressed: (busy || _selectedIds.isEmpty)
                              ? null
                              : () => _markNotSpamIds(_selectedIds.toList()),
                          icon: const Icon(Icons.verified_user_outlined, size: 18, color: MailMasterTheme.safeGreen),
                        )
                      else
                        IconButton(
                          tooltip: 'Report Spam',
                          visualDensity: VisualDensity.compact,
                          onPressed: (busy || _selectedIds.isEmpty)
                              ? null
                              : () => _reportSpamIds(_selectedIds.toList()),
                          icon: const Icon(Icons.report_gmailerrorred_rounded, size: 18, color: MailMasterTheme.warnAmber),
                        ),
                      IconButton(
                        tooltip: 'Delete Selected',
                        visualDensity: VisualDensity.compact,
                        onPressed: (busy || _selectedIds.isEmpty)
                            ? null
                            : () => _confirmAndDeleteIds(
                                  _selectedIds.toList(),
                                  description: '${_selectedIds.length} selected messages',
                                ),
                        icon: const Icon(Icons.delete_outline, size: 18, color: MailMasterTheme.criticalRed),
                      ),
                      IconButton(
                        tooltip: 'Close Selection',
                        visualDensity: VisualDensity.compact,
                        onPressed: busy
                            ? null
                            : () => setState(() {
                                  _selectionMode = false;
                                  _selectedIds.clear();
                                }),
                        icon: const Icon(Icons.close_rounded, size: 18),
                      ),
                    ],
                  ),
                ),
              );
            },
          ),

        // Non-blocking progress indicator while a bulk spam/move/delete/flag action runs in Rust
        ValueListenableBuilder<String?>(
          valueListenable: _bulkActionStatusNotifier,
          builder: (_, status, _) {
            if (status == null) return const SizedBox.shrink();
            return Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              decoration: const BoxDecoration(
                color: MailMasterTheme.surfaceElevated,
                border: Border(bottom: BorderSide(color: MailMasterTheme.warnAmber)),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Row(
                    children: [
                      const SizedBox(
                        width: 13,
                        height: 13,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: MailMasterTheme.warnAmber,
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          status,
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                            color: MailMasterTheme.warnAmber,
                          ),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  const LinearProgressIndicator(
                    minHeight: 2,
                    color: MailMasterTheme.warnAmber,
                    backgroundColor: MailMasterTheme.borderDark,
                  ),
                ],
              ),
            );
          },
        ),
        if (_isInDraftsFolder &&
            _accountDrafts.isNotEmpty &&
            _activeSearchQuery.isEmpty &&
            visible.isNotEmpty)
          _buildSavedDraftsSection(palette: palette, maxHeight: 220),
        Expanded(
          child: (visible.isEmpty && !(_isInDraftsFolder && _accountDrafts.isNotEmpty && _activeSearchQuery.isEmpty))
              ? ListenableBuilder(
                  listenable: Listenable.merge([_syncingNotifier, _syncStatusNotifier]),
                  builder: (_, _) {
                    final syncing = _syncingNotifier.value;
                    final statusText = _syncStatusNotifier.value;
                    return Center(
                      child: Padding(
                        padding: const EdgeInsets.all(24),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(
                              (syncing || _searchingServer)
                                  ? Icons.cloud_download_outlined
                                  : Icons.shield_moon_outlined,
                              size: 48,
                              color: (syncing || _searchingServer)
                                  ? MailMasterTheme.accentCyan
                                  : Colors.white38,
                            ),
                            const SizedBox(height: 12),
                            Text(
                              _searchingServer
                                  ? 'Searching Live IMAP Server…'
                                  : syncing
                                      ? 'Streaming Encrypted Mail…'
                                      : _activeFilter != _InboxFilter.all
                                          ? 'No Messages Match Filter'
                                          : _activeSearchQuery.isNotEmpty
                                              ? 'No Matches Found'
                                              : 'Vault Unlocked & Ready',
                              style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
                            ),
                            const SizedBox(height: 6),
                            Text(
                              _searchingServer
                                  ? (_searchStatusText ?? 'Querying older messages on the fly…')
                                  : syncing
                                      ? (statusText ?? 'Fetching headers over TLS 1.3…')
                                      : _activeFilter != _InboxFilter.all
                                          ? 'Switch back to All to view every message in $_activeFolderImapName.'
                                          : _activeSearchQuery.isNotEmpty
                                              ? 'Try another search term or enable Server Search to query older mail.'
                                              : 'Connect an email account via OAuth2 (Google / Xtremission / custom portal) or IMAP/SMTP to sync your encrypted mailbox.',
                              textAlign: TextAlign.center,
                              style: TextStyle(color: palette.textSecondary, fontSize: 13),
                            ),
                            if (_activeFilter != _InboxFilter.all) ...[
                              const SizedBox(height: 12),
                              OutlinedButton(
                                onPressed: () => setState(() => _activeFilter = _InboxFilter.all),
                                child: const Text('Clear Filter'),
                              ),
                            ] else if (!syncing && !_searchingServer && _activeSearchQuery.isEmpty) ...[
                              const SizedBox(height: 14),
                              Wrap(
                                spacing: 8,
                                runSpacing: 8,
                                alignment: WrapAlignment.center,
                                children: [
                                  FilledButton.icon(
                                    onPressed: _openAddAccount,
                                    icon: const Icon(Icons.dns_rounded, size: 17),
                                    label: const Text('Add Account'),
                                  ),
                                  if (_activeAccount != null)
                                    OutlinedButton.icon(
                                      onPressed: () => setState(() => _navIndex = 5),
                                      icon: const Icon(Icons.radar_rounded, size: 17),
                                      label: const Text('Run Threat Scan'),
                                    ),
                                ],
                              ),
                            ],
                          ],
                        ),
                      ),
                    );
                  },
                )
              : (visible.isEmpty && _isInDraftsFolder && _accountDrafts.isNotEmpty)
                  ? _buildSavedDraftsSection(palette: palette, maxHeight: null)
                  : RefreshIndicator(
                  onRefresh: _streamSyncActiveFolder,
                  child: switch (prefs.viewMode) {
                    MessageListViewMode.flat => _buildFlatMessageListView(
                        visible: visible,
                        openDetailPage: openDetailPage,
                        prefs: prefs,
                        palette: palette,
                      ),
                    MessageListViewMode.threaded => _buildThreadedListView(
                        visible: visible,
                        threads: threads,
                        openDetailPage: openDetailPage,
                        prefs: prefs,
                        palette: palette,
                      ),
                    MessageListViewMode.senderGrouped => _buildSenderGroupedListView(
                        visible: visible,
                        senderGroups: senders,
                        openDetailPage: openDetailPage,
                        prefs: prefs,
                        palette: palette,
                      ),
                  },
                ),
        ),
      ],
    );
  }

  Widget _buildSavedDraftsSection({
    required MailMasterPalette palette,
    double? maxHeight,
  }) {
    final list = ListView.separated(
      shrinkWrap: maxHeight != null,
      itemCount: _accountDrafts.length,
      separatorBuilder: (_, _) => Divider(height: 1, color: palette.border),
      itemBuilder: (ctx, idx) {
        final d = _accountDrafts[idx];
        final dt = DateTime.fromMillisecondsSinceEpoch(d.updatedAt.toInt() * 1000).toLocal();
        final timeStr = DateFormat('MMM d · HH:mm').format(dt);
        final recipientLine = d.toAddresses.isNotEmpty
            ? 'To: ${d.toAddresses.join(', ')}'
            : '(No recipients yet)';
        final snippet = d.bodyPlain.trim().replaceAll(RegExp(r'\s+'), ' ');
        final syncedImap = d.imapUid != null || (d.imapMessageId ?? '').isNotEmpty;

        return InkWell(
          key: Key('saved_draft_row_${d.id}'),
          onTap: () => _openCompose(initialDraft: d),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Padding(
                  padding: const EdgeInsets.only(top: 2),
                  child: Icon(Icons.edit_note_rounded, size: 19, color: palette.accent),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              d.subject.trim().isEmpty ? '(No Subject)' : d.subject.trim(),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w700,
                                color: palette.textPrimary,
                              ),
                            ),
                          ),
                          const SizedBox(width: 6),
                          Text(
                            timeStr,
                            style: TextStyle(fontSize: 11, color: palette.textMuted),
                          ),
                        ],
                      ),
                      const SizedBox(height: 2),
                      Text(
                        recipientLine,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          fontFamily: 'monospace',
                          color: palette.accent,
                        ),
                      ),
                      if (snippet.isNotEmpty) ...[
                        const SizedBox(height: 2),
                        Text(
                          snippet,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(fontSize: 12, color: palette.textSecondary),
                        ),
                      ],
                      const SizedBox(height: 4),
                      Wrap(
                        spacing: 6,
                        runSpacing: 4,
                        children: [
                          _miniTag(
                            syncedImap ? 'SYNCED DRAFT' : 'LOCAL DRAFT',
                            syncedImap ? MailMasterTheme.safeGreen : palette.accent,
                          ),
                          if (d.attachments.isNotEmpty)
                            _miniTag(
                              '${d.attachments.length} ${d.attachments.length == 1 ? 'ATTACHMENT' : 'ATTACHMENTS'}',
                              MailMasterTheme.warnAmber,
                            ),
                        ],
                      ),
                    ],
                  ),
                ),
                IconButton(
                  tooltip: 'Discard Draft',
                  visualDensity: VisualDensity.compact,
                  icon: const Icon(Icons.delete_outline_rounded, size: 18, color: MailMasterTheme.criticalRed),
                  onPressed: () => _discardSavedDraft(d),
                ),
              ],
            ),
          ),
        );
      },
    );

    final content = Column(
      mainAxisSize: maxHeight != null ? MainAxisSize.min : MainAxisSize.max,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
          decoration: BoxDecoration(
            color: palette.surfaceElevated,
            border: Border(bottom: BorderSide(color: palette.border)),
          ),
          child: Row(
            children: [
              Icon(Icons.lock_outline_rounded, size: 14, color: palette.accent),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  'Saved Drafts (${_accountDrafts.length}) · Tap to resume editing',
                  style: TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w700,
                    color: palette.accent,
                  ),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
        ),
        if (maxHeight != null)
          ConstrainedBox(
            constraints: BoxConstraints(maxHeight: maxHeight),
            child: list,
          )
        else
          Expanded(child: list),
      ],
    );

    return Container(
      key: const Key('saved_drafts_section'),
      decoration: BoxDecoration(
        color: palette.surface,
        border: Border(bottom: BorderSide(color: palette.border)),
      ),
      child: content,
    );
  }

  void _openMessage(rust_api.MessageSummaryDto m, {required bool openDetailPage}) {
    if (_selectionMode) {
      setState(() {
        if (_selectedIds.contains(m.id)) {
          _selectedIds.remove(m.id);
          if (_selectedIds.isEmpty) _selectionMode = false;
        } else {
          _selectedIds.add(m.id);
        }
      });
      return;
    }
    if (openDetailPage) {
      Navigator.of(context).push(
        MaterialPageRoute(
          builder: (detailCtx) => Scaffold(
            body: SafeArea(
              child: MessageViewer(
                messageId: m.id,
                showBackButton: true,
                isInSpamFolder: _isInSpamFolder,
                isInDraftsFolder: _isInDraftsFolder,
                activeAccountEmail: _activeAccount?.email,
                ownedAliases: _activeSendableAliasSet(_activeAccount),
                folders: _folders,
                onReply: (detail) {
                  Navigator.of(detailCtx).pop();
                  _replyToDetail(detail);
                },
                onReplyAll: (detail) {
                  Navigator.of(detailCtx).pop();
                  _replyAllToDetail(detail);
                },
                onForward: (detail) {
                  Navigator.of(detailCtx).pop();
                  _forwardDetail(detail);
                },
                onEditDraft: (detail) async {
                  Navigator.of(detailCtx).pop();
                  await _editImapDraftDetail(detail);
                },
                onReportSpam: (detail) async {
                  await _reportSpamIds([detail.id]);
                  if (detailCtx.mounted) Navigator.of(detailCtx).pop();
                },
                onNotSpam: (detail, wl) async {
                  await _markNotSpamIds([detail.id], whitelistSender: wl);
                  if (detailCtx.mounted) Navigator.of(detailCtx).pop();
                },
                onMoveToFolder: (detail, target) async {
                  await _moveIdsToFolder([detail.id], target);
                  if (detailCtx.mounted) Navigator.of(detailCtx).pop();
                },
                onDelete: (detail) async {
                  await _deleteIds([detail.id]);
                  if (detailCtx.mounted) Navigator.of(detailCtx).pop();
                },
                onToggleStar: (detail, star) =>
                    _setFlagsOnIds([detail.id], isStarred: star),
                onMarkUnread: (detail) async {
                  await _setFlagsOnIds([detail.id], isRead: false);
                  if (detailCtx.mounted) Navigator.of(detailCtx).pop();
                },
                onCreateRuleFromMessage: _openCreateRuleFromMessage,
              ),
            ),
          ),
        ),
      );
    } else {
      setState(() => _selectedMessageId = m.id);
    }
  }

  void _toggleSelectionForIds(Iterable<String> ids, {String? anchorId}) {
    final list = ids.toList();
    if (list.isEmpty) return;
    setState(() {
      _selectionMode = true;
      final allSelected = list.every(_selectedIds.contains);
      if (allSelected) {
        _selectedIds.removeAll(list);
        if (_selectedIds.isEmpty) _selectionMode = false;
      } else {
        _selectedIds.addAll(list);
      }
      if (anchorId != null) {
        _lastSelectionAnchorId = anchorId;
      }
    });
  }

  bool _isCtrlOrMetaPressed() {
    final keys = HardwareKeyboard.instance.logicalKeysPressed;
    return keys.contains(LogicalKeyboardKey.controlLeft) ||
        keys.contains(LogicalKeyboardKey.controlRight) ||
        keys.contains(LogicalKeyboardKey.metaLeft) ||
        keys.contains(LogicalKeyboardKey.metaRight);
  }

  bool _isShiftPressed() {
    final keys = HardwareKeyboard.instance.logicalKeysPressed;
    return keys.contains(LogicalKeyboardKey.shiftLeft) ||
        keys.contains(LogicalKeyboardKey.shiftRight);
  }

  void _selectRangeTo(String targetId, List<rust_api.MessageSummaryDto> visible) {
    final anchorId = _lastSelectionAnchorId ?? _selectedMessageId;
    if (anchorId == null) {
      _toggleSelectionForIds([targetId], anchorId: targetId);
      return;
    }
    final start = visible.indexWhere((m) => m.id == anchorId);
    final end = visible.indexWhere((m) => m.id == targetId);
    if (start == -1 || end == -1) {
      _toggleSelectionForIds([targetId], anchorId: targetId);
      return;
    }
    final lo = start < end ? start : end;
    final hi = start > end ? start : end;
    setState(() {
      _selectionMode = true;
      for (var i = lo; i <= hi; i++) {
        _selectedIds.add(visible[i].id);
      }
    });
  }

  Future<void> _confirmAndDeleteIds(
    List<String> ids, {
    required String description,
  }) async {
    if (ids.isEmpty) return;
    if (ids.length > 1) {
      final ok = await confirmBulkDeleteDialog(
        context,
        count: ids.length,
        description: description,
      );
      if (!ok || !mounted) return;
    }
    await _deleteIds(ids);
  }

  Future<void> _handleMailContextMenu({
    required Offset globalPosition,
    required MailMasterPalette palette,
    required List<rust_api.MessageSummaryDto> targetMessages,
    required List<rust_api.MessageSummaryDto> visibleMessages,
    required String headerTitle,
    required String targetNoun,
    String? senderDisplay,
    String? senderAddress,
  }) async {
    if (targetMessages.isEmpty) return;

    // If multiple messages are already selected and the user right-clicks inside the selection,
    // operate seamlessly on the active multi-selection!
    final targetIds = targetMessages.map((m) => m.id).toList();
    final useActiveSelection = _selectionMode &&
        _selectedIds.length > 1 &&
        targetIds.every(_selectedIds.contains);

    final effectiveMessages = useActiveSelection
        ? visibleMessages.where((m) => _selectedIds.contains(m.id)).toList()
        : targetMessages;
    final effectiveIds = effectiveMessages.map((m) => m.id).toList();
    final effectiveHeader = useActiveSelection
        ? '${effectiveIds.length} selected messages'
        : headerTitle;
    final effectiveNoun = useActiveSelection ? 'selected' : targetNoun;

    // Find all visible messages from the same sender so users can delete/select an entire
    // sender block from ANY view mode (Flat, Threads, or By Sender)!
    final primarySender = extractEffectiveSender(targetMessages.first);
    final resolvedSenderAddr =
        (senderAddress != null && senderAddress.trim().isNotEmpty)
            ? senderAddress.trim()
            : primarySender.address;
    final resolvedSenderDisp =
        (senderDisplay != null && senderDisplay.trim().isNotEmpty)
            ? senderDisplay.trim()
            : primarySender.display;

    final sameSenderMessages = (!useActiveSelection && primarySender.key.isNotEmpty)
        ? visibleMessages
            .where((m) => extractEffectiveSender(m).key == primarySender.key)
            .toList()
        : const <rust_api.MessageSummaryDto>[];

    final allSelected = effectiveIds.every(_selectedIds.contains);
    final hasUnread = effectiveMessages.any((m) => !m.isRead);
    final hasRead = effectiveMessages.any((m) => m.isRead);
    final allStarred = effectiveMessages.every((m) => m.isStarred);

    final action = await showMailContextMenu(
      context: context,
      globalPosition: globalPosition,
      palette: palette,
      headerTitle: effectiveHeader,
      targetNoun: effectiveNoun,
      targetCount: effectiveIds.length,
      allTargetSelected: allSelected,
      hasUnread: hasUnread,
      hasRead: hasRead,
      allStarred: allStarred,
      isInSpamFolder: _isInSpamFolder,
      hasFolders: _folders.length > 1,
      senderDisplay: resolvedSenderDisp,
      senderAddress: resolvedSenderAddr,
      sameSenderCount: sameSenderMessages.length,
    );
    if (action == null || !mounted) return;

    switch (action) {
      case MailContextAction.toggleSelect:
        _toggleSelectionForIds(effectiveIds, anchorId: effectiveIds.first);
        break;
      case MailContextAction.selectAllFromSender:
        final ids = sameSenderMessages.map((m) => m.id).toList();
        if (ids.isNotEmpty) {
          setState(() {
            _selectionMode = true;
            _selectedIds.addAll(ids);
            _lastSelectionAnchorId = ids.first;
          });
        }
        break;
      case MailContextAction.markRead:
        await _setFlagsOnIds(effectiveIds, isRead: true);
        break;
      case MailContextAction.markUnread:
        await _setFlagsOnIds(effectiveIds, isRead: false);
        break;
      case MailContextAction.star:
        await _setFlagsOnIds(effectiveIds, isStarred: true);
        break;
      case MailContextAction.unstar:
        await _setFlagsOnIds(effectiveIds, isStarred: false);
        break;
      case MailContextAction.moveToFolder:
        final dest = await showMoveToFolderDialog(
          context,
          folders: _folders,
          activeFolderImapName: _activeFolderImapName,
          messageCount: effectiveIds.length,
          iconForRole: _folderIcon,
        );
        if (dest != null && mounted) {
          await _moveIdsToFolder(effectiveIds, dest);
        }
        break;
      case MailContextAction.createRule:
        if (resolvedSenderAddr.isNotEmpty) {
          await _openCreateRuleForSender(resolvedSenderAddr);
        }
        break;
      case MailContextAction.reportSpam:
        await _reportSpamIds(effectiveIds);
        break;
      case MailContextAction.markNotSpam:
        await _markNotSpamIds(effectiveIds, whitelistSender: false);
        break;
      case MailContextAction.markNotSpamAllowlist:
        await _markNotSpamIds(effectiveIds, whitelistSender: true);
        break;
      case MailContextAction.deleteTarget:
        await _confirmAndDeleteIds(
          effectiveIds,
          description: effectiveHeader,
        );
        break;
      case MailContextAction.deleteAllFromSender:
        final ids = sameSenderMessages.map((m) => m.id).toList();
        await _confirmAndDeleteIds(
          ids,
          description: 'all messages from $resolvedSenderDisp',
        );
        break;
    }
  }

  Future<void> _handleFolderContextMenu(
    rust_api.FolderDto folder, {
    required Offset globalPosition,
    required MailMasterPalette palette,
    required bool closeDrawer,
  }) async {
    final action = await showFolderContextMenu(
      context: context,
      globalPosition: globalPosition,
      palette: palette,
      folderDisplayName: folder.displayName,
    );
    if (action == null || !mounted || _activeAccount == null) return;
    if (closeDrawer) Navigator.of(context).pop();

    // Ensure target folder is active before running folder-level operations.
    if (folder.imapName != _activeFolderImapName || _navIndex != 0) {
      await _selectAccount(
        _activeAccount!,
        folder: folder.imapName,
        autoSync: false,
        switchToMail: true,
      );
      if (!mounted) return;
    }

    switch (action) {
      case FolderContextAction.syncNow:
        await _streamSyncActiveFolder();
        break;
      case FolderContextAction.selectAllInFolder:
        final ids = _visibleMessages.map((m) => m.id).toList();
        if (ids.isNotEmpty) {
          setState(() {
            _selectionMode = true;
            _selectedIds
              ..clear()
              ..addAll(ids);
          });
        }
        break;
      case FolderContextAction.markAllRead:
        final unreadIds = _messages.where((m) => !m.isRead).map((m) => m.id).toList();
        if (unreadIds.isEmpty) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text('No unread messages in ${folder.displayName}')),
          );
        } else {
          await _setFlagsOnIds(unreadIds, isRead: true);
        }
        break;
      case FolderContextAction.runRules:
        await _runAllRulesOnActiveFolder();
        break;
    }
  }

  /// Inline tri-state checkbox selector shown when selection mode is active OR on desktop hover.
  Widget _buildInlineSelector({
    required bool visible,
    required bool allSelected,
    required bool someSelected,
    required MailMasterPalette palette,
    required VoidCallback onTap,
    required String tooltip,
    double iconSize = 19,
  }) {
    if (!visible) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.only(right: 6),
      child: Tooltip(
        message: tooltip,
        child: InkWell(
          borderRadius: BorderRadius.circular(4),
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.all(2),
            child: Icon(
              allSelected
                  ? Icons.check_box_rounded
                  : someSelected
                      ? Icons.indeterminate_check_box_rounded
                      : Icons.check_box_outline_blank_rounded,
              size: iconSize,
              color: (allSelected || someSelected) ? palette.accent : palette.textMuted,
            ),
          ),
        ),
      ),
    );
  }

  /// Compact `⋮` quick-menu trigger button so trackpad/touch users can open the exact same
  /// context menu as right-click.
  Widget _buildQuickMenuButton({
    required bool visible,
    required MailMasterPalette palette,
    required void Function(Offset globalPosition) onOpenMenu,
    double iconSize = 16,
  }) {
    if (!visible) return const SizedBox.shrink();
    return Builder(
      builder: (btnCtx) => InkWell(
        borderRadius: BorderRadius.circular(4),
        onTap: () {
          final box = btnCtx.findRenderObject() as RenderBox?;
          final pos = box != null
              ? box.localToGlobal(Offset(box.size.width, box.size.height))
              : Offset.zero;
          onOpenMenu(pos);
        },
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 2, vertical: 1),
          child: Icon(
            Icons.more_vert_rounded,
            size: iconSize,
            color: palette.textSecondary,
          ),
        ),
      ),
    );
  }

  Widget _buildViewModeBar({
    required List<rust_api.MessageSummaryDto> visible,
    required List<MessageThreadGroup> threads,
    required List<SenderThreadGroup> senders,
    required UiPreferences prefs,
    required MailMasterPalette palette,
  }) {
    final mode = prefs.viewMode;

    final anyExpanded = mode == MessageListViewMode.threaded
        ? threads.any((t) => t.isMultiMessage && _expandedThreadKeys.contains(t.threadKey))
        : mode == MessageListViewMode.senderGrouped
            ? senders.any((s) => s.isExpandable && _expandedSenderKeys.contains(s.senderKey))
            : false;

    final canExpandAny = mode == MessageListViewMode.threaded
        ? threads.any((t) => t.isMultiMessage)
        : mode == MessageListViewMode.senderGrouped
            ? senders.any((s) => s.isExpandable)
            : false;

    Widget modePill(MessageListViewMode target, IconData icon, String label) {
      final active = mode == target;
      return InkWell(
        key: Key('view_mode_${target.name}'),
        borderRadius: BorderRadius.circular(6),
        onTap: () {
          if (mode == target) return;
          UiPreferencesController.instance.update(prefs.copyWith(viewMode: target));
        },
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          decoration: BoxDecoration(
            color: active ? palette.accent.withValues(alpha: 0.18) : Colors.transparent,
            borderRadius: BorderRadius.circular(6),
            border: Border.all(
              color: active ? palette.accent.withValues(alpha: 0.55) : Colors.transparent,
            ),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(icon, size: 13.5, color: active ? palette.accent : palette.textSecondary),
              const SizedBox(width: 4),
              Text(
                label,
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: active ? FontWeight.w700 : FontWeight.w500,
                  color: active ? palette.accent : palette.textSecondary,
                ),
              ),
            ],
          ),
        ),
      );
    }

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 5),
      decoration: BoxDecoration(
        color: palette.surface,
        border: Border(bottom: BorderSide(color: palette.border)),
      ),
      child: Row(
        children: [
          Container(
            padding: const EdgeInsets.all(2),
            decoration: BoxDecoration(
              color: palette.surfaceElevated.withValues(alpha: 0.7),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: palette.border),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                modePill(MessageListViewMode.flat, Icons.view_agenda_outlined, 'List'),
                modePill(MessageListViewMode.threaded, Icons.forum_outlined, 'Threads'),
                modePill(MessageListViewMode.senderGrouped, Icons.people_outline_rounded, 'By Sender'),
              ],
            ),
          ),
          const Spacer(),
          if (mode == MessageListViewMode.threaded && visible.isNotEmpty)
            Text(
              '${threads.length} ${threads.length == 1 ? 'thread' : 'threads'}',
              style: TextStyle(fontSize: 11, fontFamily: 'monospace', color: palette.textMuted),
            )
          else if (mode == MessageListViewMode.senderGrouped && visible.isNotEmpty)
            Text(
              '${senders.length} ${senders.length == 1 ? 'sender' : 'senders'}',
              style: TextStyle(fontSize: 11, fontFamily: 'monospace', color: palette.textMuted),
            ),
          if (visible.isNotEmpty) ...[
            const SizedBox(width: 4),
            IconButton(
              key: const Key('toggle_selection_mode_button'),
              tooltip: _selectionMode ? 'Exit Selection Mode' : 'Select Messages / Senders',
              padding: const EdgeInsets.all(4),
              constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
              iconSize: 16,
              color: _selectionMode ? palette.accent : palette.textSecondary,
              icon: Icon(_selectionMode ? Icons.check_box_rounded : Icons.checklist_rounded),
              onPressed: () {
                setState(() {
                  _selectionMode = !_selectionMode;
                  if (!_selectionMode) {
                    _selectedIds.clear();
                    _lastSelectionAnchorId = null;
                  }
                });
              },
            ),
          ],
          if (canExpandAny) ...[
            const SizedBox(width: 2),
            IconButton(
              key: const Key('toggle_expand_all_groups'),
              tooltip: anyExpanded ? 'Collapse All' : 'Expand All',
              padding: const EdgeInsets.all(4),
              constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
              iconSize: 16,
              color: palette.textSecondary,
              icon: Icon(anyExpanded ? Icons.unfold_less_rounded : Icons.unfold_more_rounded),
              onPressed: () {
                setState(() {
                  if (mode == MessageListViewMode.threaded) {
                    if (anyExpanded) {
                      _expandedThreadKeys.clear();
                    } else {
                      _expandedThreadKeys.addAll(
                        threads.where((t) => t.isMultiMessage).map((t) => t.threadKey),
                      );
                    }
                  } else if (mode == MessageListViewMode.senderGrouped) {
                    if (anyExpanded) {
                      _expandedSenderKeys.clear();
                      _expandedThreadKeys.removeWhere((k) => k.contains('::'));
                    } else {
                      for (final s in senders) {
                        if (s.isExpandable) {
                          _expandedSenderKeys.add(s.senderKey);
                        }
                      }
                    }
                  }
                });
              },
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildFlatMessageListView({
    required List<rust_api.MessageSummaryDto> visible,
    required bool openDetailPage,
    required UiPreferences prefs,
    required MailMasterPalette palette,
  }) {
    return ListView.separated(
      itemCount: visible.length,
      separatorBuilder: (_, _) => const Divider(height: 1),
      itemBuilder: (context, idx) => _buildMessageRowCard(
        visible[idx],
        visibleMessages: visible,
        openDetailPage: openDetailPage,
        prefs: prefs,
        palette: palette,
      ),
    );
  }

  Widget _buildMessageRowCard(
    rust_api.MessageSummaryDto m, {
    required List<rust_api.MessageSummaryDto> visibleMessages,
    required bool openDetailPage,
    required UiPreferences prefs,
    required MailMasterPalette palette,
    bool compactNested = false,
  }) {
    final isChecked = _selectedIds.contains(m.id);
    final selected = (!_selectionMode && !openDetailPage && m.id == _selectedMessageId) ||
        (_selectionMode && isChecked);
    final color = MailMasterTheme.threatColor(m.threatLevel);
    final dt = DateTime.fromMillisecondsSinceEpoch(m.dateUnix.toInt() * 1000);
    final dateStr = DateFormat('MMM d, yyyy • HH:mm').format(dt);
    final senderLabel = m.fromDisplay.trim().isNotEmpty
        ? '${m.fromDisplay} <${m.fromAddress}>'
        : m.fromAddress;
    final senderInfo = extractEffectiveSender(m);

    void openMenu(Offset pos) {
      _handleMailContextMenu(
        globalPosition: pos,
        palette: palette,
        targetMessages: [m],
        visibleMessages: visibleMessages,
        headerTitle: 'Message from ${senderInfo.display}',
        targetNoun: 'message',
        senderDisplay: senderInfo.display,
        senderAddress: senderInfo.address,
      );
    }

    return HoverSelectableSurface(
      onSecondaryTap: openMenu,
      builder: (context, hovered) {
        final showSelector = _selectionMode || hovered || isChecked;
        return InkWell(
          onLongPress: () => _toggleSelectionForIds([m.id], anchorId: m.id),
          onTap: () {
            if (_isShiftPressed()) {
              _selectRangeTo(m.id, visibleMessages);
              return;
            }
            if (_isCtrlOrMetaPressed()) {
              _toggleSelectionForIds([m.id], anchorId: m.id);
              return;
            }
            _lastSelectionAnchorId = m.id;
            _openMessage(m, openDetailPage: openDetailPage);
          },
          child: Container(
            color: selected
                ? palette.accent.withValues(alpha: 0.14)
                : hovered
                    ? palette.surfaceElevated.withValues(alpha: 0.4)
                    : Colors.transparent,
            padding: EdgeInsets.symmetric(
              horizontal: compactNested
                  ? (prefs.density.horizontalPadding - 2).clamp(8.0, 20.0)
                  : prefs.density.horizontalPadding,
              vertical: compactNested
                  ? (prefs.density.verticalPadding * 0.8).clamp(5.0, 14.0)
                  : prefs.density.verticalPadding,
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    _buildInlineSelector(
                      visible: showSelector,
                      allSelected: isChecked,
                      someSelected: false,
                      palette: palette,
                      tooltip: isChecked ? 'Deselect message' : 'Select message',
                      iconSize: compactNested ? 17 : 19,
                      onTap: () => _toggleSelectionForIds([m.id], anchorId: m.id),
                    ),
                    Container(
                      padding: EdgeInsets.all(compactNested ? 3 : 4),
                      decoration: BoxDecoration(
                        color: color.withValues(alpha: 0.18),
                        shape: BoxShape.circle,
                      ),
                      child: Icon(
                        MailMasterTheme.threatIcon(m.threatLevel),
                        color: color,
                        size: compactNested ? 12 : 14,
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        senderLabel,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontFamily: 'monospace',
                          fontSize: compactNested ? 11.2 : 12,
                          color: palette.accent,
                        ),
                      ),
                    ),
                    const SizedBox(width: 6),
                    Text(
                      dateStr,
                      style: TextStyle(fontSize: compactNested ? 10.8 : 11.5, color: palette.textMuted),
                    ),
                    const SizedBox(width: 4),
                    InkWell(
                      onTap: () => _setFlagsOnIds([m.id], isStarred: !m.isStarred),
                      child: Icon(
                        m.isStarred ? Icons.star_rounded : Icons.star_border_rounded,
                        size: compactNested ? 16 : 18,
                        color: m.isStarred ? MailMasterTheme.warnAmber : palette.textMuted,
                      ),
                    ),
                    _buildQuickMenuButton(
                      visible: hovered || selected,
                      palette: palette,
                      onOpenMenu: openMenu,
                      iconSize: compactNested ? 15 : 16,
                    ),
                  ],
                ),
                SizedBox(height: compactNested ? prefs.density.itemSpacing * 0.7 : prefs.density.itemSpacing),
                Text(
                  m.subject.isEmpty ? '(No Subject)' : m.subject,
                  maxLines: compactNested ? 1 : prefs.listSubjectMaxLines,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: compactNested ? (prefs.listSubjectSize - 1.5).clamp(12.0, 22.0) : prefs.listSubjectSize,
                    height: 1.22,
                    letterSpacing: -0.15,
                    fontWeight: m.isRead ? FontWeight.w500 : FontWeight.w700,
                    color: m.isRead ? palette.textPrimary.withValues(alpha: 0.85) : palette.textPrimary,
                  ),
                ),
                if (prefs.listSnippetLines > 0 && m.snippet.trim().isNotEmpty) ...[
                  SizedBox(height: prefs.density.itemSpacing * 0.65),
                  Text(
                    m.snippet,
                    maxLines: compactNested ? 1 : prefs.listSnippetLines,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: compactNested ? 11.8 : 12.5, color: palette.textSecondary),
                  ),
                ],
                if (prefs.showListBadges) ...[
                  SizedBox(height: compactNested ? prefs.density.itemSpacing * 0.7 : prefs.density.itemSpacing),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: [
                      _miniTag(m.threatLevel.toUpperCase(), color),
                      if (!m.isRead) _miniTag('UNREAD', palette.accent),
                      if (m.hasAttachments) _miniTag('ATTACHMENTS', MailMasterTheme.warnAmber),
                      if (m.rspamdScore != null)
                        _miniTag(
                          'RSPAMD ${m.rspamdScore!.toStringAsFixed(1)}',
                          palette.textSecondary,
                        ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        );
      },
    );
  }

  Widget _buildThreadedListView({
    required List<rust_api.MessageSummaryDto> visible,
    required List<MessageThreadGroup> threads,
    required bool openDetailPage,
    required UiPreferences prefs,
    required MailMasterPalette palette,
  }) {
    return ListView.separated(
      itemCount: threads.length,
      separatorBuilder: (_, _) => const Divider(height: 1),
      itemBuilder: (context, idx) {
        final thread = threads[idx];
        if (!thread.isMultiMessage) {
          return _buildMessageRowCard(
            thread.latest,
            visibleMessages: visible,
            openDetailPage: openDetailPage,
            prefs: prefs,
            palette: palette,
          );
        }

        final isExpanded = _expandedThreadKeys.contains(thread.threadKey);
        final threadIds = thread.messages.map((m) => m.id).toList();
        final allSelected = threadIds.every(_selectedIds.contains);
        final someSelected = threadIds.any(_selectedIds.contains);
        final containsActive = !openDetailPage &&
            !_selectionMode &&
            thread.messages.any((m) => m.id == _selectedMessageId);
        final latest = thread.latest;
        final latestSender = extractEffectiveSender(latest);
        final color = MailMasterTheme.threatColor(thread.highestThreatLevel);
        final dt = DateTime.fromMillisecondsSinceEpoch(latest.dateUnix.toInt() * 1000);
        final dateStr = DateFormat('MMM d, yyyy • HH:mm').format(dt);
        final participantsText = thread.participantLabels.length <= 2
            ? thread.participantLabels.join(', ')
            : '${thread.participantLabels.take(2).join(', ')} +${thread.participantLabels.length - 2}';

        void toggleExpand() {
          setState(() {
            if (isExpanded) {
              _expandedThreadKeys.remove(thread.threadKey);
            } else {
              _expandedThreadKeys.add(thread.threadKey);
            }
          });
        }

        void openMenu(Offset pos) {
          _handleMailContextMenu(
            globalPosition: pos,
            palette: palette,
            targetMessages: thread.messages,
            visibleMessages: visible,
            headerTitle: 'Thread: ${thread.displaySubject} (${thread.messageCount})',
            targetNoun: 'thread',
            senderDisplay: latestSender.display,
            senderAddress: latestSender.address,
          );
        }

        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            HoverSelectableSurface(
              onSecondaryTap: openMenu,
              builder: (context, hovered) {
                final showSelector = _selectionMode || hovered || someSelected;
                return InkWell(
                  key: Key('thread_row_${thread.threadKey}'),
                  onLongPress: () => _toggleSelectionForIds(threadIds, anchorId: latest.id),
                  onTap: () {
                    if (_selectionMode || _isCtrlOrMetaPressed()) {
                      _toggleSelectionForIds(threadIds, anchorId: latest.id);
                      return;
                    }
                    toggleExpand();
                    if (!openDetailPage) {
                      setState(() => _selectedMessageId = latest.id);
                    }
                  },
                  child: Container(
                    color: (allSelected || (containsActive && !isExpanded))
                        ? palette.accent.withValues(alpha: 0.14)
                        : (isExpanded || hovered)
                            ? palette.surfaceElevated.withValues(alpha: 0.45)
                            : Colors.transparent,
                    padding: EdgeInsets.symmetric(
                      horizontal: prefs.density.horizontalPadding,
                      vertical: prefs.density.verticalPadding,
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            _buildInlineSelector(
                              visible: showSelector,
                              allSelected: allSelected,
                              someSelected: someSelected,
                              palette: palette,
                              tooltip: allSelected
                                  ? 'Deselect thread (${thread.messageCount})'
                                  : 'Select entire thread (${thread.messageCount})',
                              onTap: () => _toggleSelectionForIds(threadIds, anchorId: latest.id),
                            ),
                            Container(
                              padding: const EdgeInsets.all(4),
                              decoration: BoxDecoration(
                                color: color.withValues(alpha: 0.18),
                                shape: BoxShape.circle,
                              ),
                              child: Icon(
                                MailMasterTheme.threatIcon(thread.highestThreatLevel),
                                color: color,
                                size: 14,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                participantsText,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 12,
                                  fontWeight: FontWeight.w600,
                                  color: palette.accent,
                                ),
                              ),
                            ),
                            const SizedBox(width: 6),
                            InkWell(
                              borderRadius: BorderRadius.circular(10),
                              onTap: toggleExpand,
                              child: Container(
                                padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                                decoration: BoxDecoration(
                                  color: palette.accent.withValues(alpha: isExpanded ? 0.24 : 0.14),
                                  borderRadius: BorderRadius.circular(10),
                                  border: Border.all(color: palette.accent.withValues(alpha: 0.4)),
                                ),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    Icon(Icons.forum_outlined, size: 11.5, color: palette.accent),
                                    const SizedBox(width: 3),
                                    Text(
                                      '${thread.messageCount}',
                                      style: TextStyle(
                                        fontSize: 11,
                                        fontWeight: FontWeight.w700,
                                        color: palette.accent,
                                      ),
                                    ),
                                    Icon(
                                      isExpanded ? Icons.expand_less_rounded : Icons.expand_more_rounded,
                                      size: 14,
                                      color: palette.accent,
                                    ),
                                  ],
                                ),
                              ),
                            ),
                            const SizedBox(width: 6),
                            Text(
                              dateStr,
                              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                            ),
                            _buildQuickMenuButton(
                              visible: hovered || isExpanded || someSelected,
                              palette: palette,
                              onOpenMenu: openMenu,
                            ),
                          ],
                        ),
                        SizedBox(height: prefs.density.itemSpacing),
                        Text(
                          thread.displaySubject,
                          maxLines: prefs.listSubjectMaxLines,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: prefs.listSubjectSize,
                            height: 1.22,
                            letterSpacing: -0.15,
                            fontWeight: thread.unreadCount > 0 ? FontWeight.w700 : FontWeight.w500,
                            color: thread.unreadCount > 0
                                ? palette.textPrimary
                                : palette.textPrimary.withValues(alpha: 0.85),
                          ),
                        ),
                        if (prefs.listSnippetLines > 0 && latest.snippet.trim().isNotEmpty) ...[
                          SizedBox(height: prefs.density.itemSpacing * 0.75),
                          Text(
                            latest.snippet,
                            maxLines: prefs.listSnippetLines,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                          ),
                        ],
                        if (prefs.showListBadges) ...[
                          SizedBox(height: prefs.density.itemSpacing),
                          Wrap(
                            spacing: 6,
                            runSpacing: 4,
                            children: [
                              _miniTag(thread.highestThreatLevel.toUpperCase(), color),
                              if (thread.unreadCount > 0)
                                _miniTag('${thread.unreadCount} UNREAD', palette.accent),
                              if (thread.hasAttachments)
                                _miniTag('ATTACHMENTS', MailMasterTheme.warnAmber),
                              if (latest.rspamdScore != null)
                                _miniTag(
                                  'RSPAMD ${latest.rspamdScore!.toStringAsFixed(1)}',
                                  palette.textSecondary,
                                ),
                            ],
                          ),
                        ],
                      ],
                    ),
                  ),
                );
              },
            ),
            if (isExpanded)
              Container(
                margin: const EdgeInsets.only(left: 14),
                decoration: BoxDecoration(
                  color: palette.surfaceElevated.withValues(alpha: 0.28),
                  border: Border(
                    left: BorderSide(color: palette.accent.withValues(alpha: 0.5), width: 2.5),
                    top: BorderSide(color: palette.border.withValues(alpha: 0.6)),
                  ),
                ),
                child: Column(
                  children: [
                    for (var i = 0; i < thread.messages.length; i++) ...[
                      if (i > 0) Divider(height: 1, color: palette.border.withValues(alpha: 0.6)),
                      _buildMessageRowCard(
                        thread.messages[i],
                        visibleMessages: visible,
                        openDetailPage: openDetailPage,
                        prefs: prefs,
                        palette: palette,
                        compactNested: true,
                      ),
                    ],
                  ],
                ),
              ),
          ],
        );
      },
    );
  }

  Widget _buildSenderGroupedListView({
    required List<rust_api.MessageSummaryDto> visible,
    required List<SenderThreadGroup> senderGroups,
    required bool openDetailPage,
    required UiPreferences prefs,
    required MailMasterPalette palette,
  }) {
    return ListView.separated(
      itemCount: senderGroups.length,
      separatorBuilder: (_, _) => const Divider(height: 1),
      itemBuilder: (context, idx) {
        final group = senderGroups[idx];
        final latest = group.latestMessage;
        final isSenderExpanded = _expandedSenderKeys.contains(group.senderKey);
        final allGroupMessages = group.threads.expand((t) => t.messages).toList();
        final allGroupIds = allGroupMessages.map((m) => m.id).toList();
        final allSelected = allGroupIds.every(_selectedIds.contains);
        final someSelected = allGroupIds.any(_selectedIds.contains);
        final latestSelected = (!_selectionMode && !openDetailPage && latest.id == _selectedMessageId) ||
            (_selectionMode && allSelected);
        final color = MailMasterTheme.threatColor(group.highestThreatLevel);
        final latestColor = MailMasterTheme.threatColor(latest.threatLevel);
        final dt = DateTime.fromMillisecondsSinceEpoch(latest.dateUnix.toInt() * 1000);
        final dateStr = DateFormat('MMM d, yyyy • HH:mm').format(dt);
        final showSubAddress = group.senderAddress.isNotEmpty &&
            group.senderDisplay.toLowerCase() != group.senderAddress.toLowerCase() &&
            !group.senderDisplay.toLowerCase().contains(group.senderAddress.toLowerCase());

        void toggleSenderExpand() {
          if (!group.isExpandable) return;
          setState(() {
            if (isSenderExpanded) {
              _expandedSenderKeys.remove(group.senderKey);
            } else {
              _expandedSenderKeys.add(group.senderKey);
              // If this sender has only 1 multi-message thread, auto-expand that thread for 1-click access.
              if (group.threadCount == 1 && group.threads.first.isMultiMessage) {
                _expandedThreadKeys.add('${group.senderKey}::${group.threads.first.threadKey}');
              }
            }
          });
        }

        final countLabel = group.threadCount > 1
            ? '${group.threadCount} threads · ${group.totalMessages}'
            : '${group.totalMessages} msgs';

        void openSenderMenu(Offset pos) {
          _handleMailContextMenu(
            globalPosition: pos,
            palette: palette,
            targetMessages: allGroupMessages,
            visibleMessages: visible,
            headerTitle: group.totalMessages > 1
                ? '${group.senderDisplay} · ${group.totalMessages} messages (${group.threadCount} ${group.threadCount == 1 ? 'thread' : 'threads'})'
                : 'Message from ${group.senderDisplay}',
            targetNoun: group.totalMessages > 1 ? 'all from ${group.senderDisplay}' : 'message',
            senderDisplay: group.senderDisplay,
            senderAddress: group.senderAddress,
          );
        }

        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            // Top of Sender Group: Sender Identity Header + Latest Email from this Sender (in any thread)
            HoverSelectableSurface(
              onSecondaryTap: openSenderMenu,
              builder: (context, hovered) {
                final showSelector = _selectionMode || hovered || someSelected;
                return InkWell(
                  key: Key('sender_group_${group.senderKey}'),
                  onLongPress: () => _toggleSelectionForIds(allGroupIds, anchorId: latest.id),
                  onTap: () {
                    if (_selectionMode || _isCtrlOrMetaPressed()) {
                      _toggleSelectionForIds(allGroupIds, anchorId: latest.id);
                      return;
                    }
                    _openMessage(latest, openDetailPage: openDetailPage);
                  },
                  child: Container(
                    color: latestSelected
                        ? palette.accent.withValues(alpha: 0.14)
                        : (isSenderExpanded || hovered)
                            ? palette.surfaceElevated.withValues(alpha: 0.45)
                            : Colors.transparent,
                    padding: EdgeInsets.symmetric(
                      horizontal: prefs.density.horizontalPadding,
                      vertical: prefs.density.verticalPadding,
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        // Sender Header Strip
                        Row(
                          children: [
                            _buildInlineSelector(
                              visible: showSelector,
                              allSelected: allSelected,
                              someSelected: someSelected,
                              palette: palette,
                              tooltip: allSelected
                                  ? 'Deselect all ${group.totalMessages} from ${group.senderDisplay}'
                                  : 'Select all ${group.totalMessages} from ${group.senderDisplay}',
                              onTap: () => _toggleSelectionForIds(allGroupIds, anchorId: latest.id),
                            ),
                            Container(
                              padding: const EdgeInsets.all(4),
                              decoration: BoxDecoration(
                                color: color.withValues(alpha: 0.18),
                                shape: BoxShape.circle,
                              ),
                              child: Icon(
                                MailMasterTheme.threatIcon(group.highestThreatLevel),
                                color: color,
                                size: 14,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    group.senderDisplay,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 13,
                                      fontWeight: FontWeight.w700,
                                      color: palette.accent,
                                    ),
                                  ),
                                  if (showSubAddress)
                                    Text(
                                      group.senderAddress,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontFamily: 'monospace',
                                        fontSize: 10.5,
                                        color: palette.textMuted,
                                      ),
                                    ),
                                ],
                              ),
                            ),
                            const SizedBox(width: 6),
                            if (group.isExpandable)
                              InkWell(
                                key: Key('sender_expand_${group.senderKey}'),
                                borderRadius: BorderRadius.circular(10),
                                onTap: toggleSenderExpand,
                                child: Container(
                                  padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2.5),
                                  decoration: BoxDecoration(
                                    color: palette.accent.withValues(alpha: isSenderExpanded ? 0.24 : 0.13),
                                    borderRadius: BorderRadius.circular(10),
                                    border: Border.all(color: palette.accent.withValues(alpha: 0.42)),
                                  ),
                                  child: Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      Text(
                                        countLabel,
                                        style: TextStyle(
                                          fontSize: 10.8,
                                          fontWeight: FontWeight.w700,
                                          color: palette.accent,
                                        ),
                                      ),
                                      const SizedBox(width: 2),
                                      Icon(
                                        isSenderExpanded
                                            ? Icons.expand_less_rounded
                                            : Icons.expand_more_rounded,
                                        size: 15,
                                        color: palette.accent,
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            const SizedBox(width: 6),
                            Text(
                              dateStr,
                              style: TextStyle(fontSize: 11.2, color: palette.textMuted),
                            ),
                            const SizedBox(width: 4),
                            InkWell(
                              onTap: () => _setFlagsOnIds([latest.id], isStarred: !latest.isStarred),
                              child: Icon(
                                latest.isStarred ? Icons.star_rounded : Icons.star_border_rounded,
                                size: 17,
                                color: latest.isStarred ? MailMasterTheme.warnAmber : palette.textMuted,
                              ),
                            ),
                            _buildQuickMenuButton(
                              visible: hovered || isSenderExpanded || someSelected,
                              palette: palette,
                              onOpenMenu: openSenderMenu,
                            ),
                          ],
                        ),
                        SizedBox(height: prefs.density.itemSpacing),
                        // Latest Email from this Sender (across any thread) right on top!
                        Text(
                          latest.subject.isEmpty ? '(No Subject)' : latest.subject,
                          maxLines: prefs.listSubjectMaxLines,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: prefs.listSubjectSize,
                            height: 1.22,
                            letterSpacing: -0.15,
                            fontWeight: latest.isRead ? FontWeight.w500 : FontWeight.w700,
                            color: latest.isRead
                                ? palette.textPrimary.withValues(alpha: 0.85)
                                : palette.textPrimary,
                          ),
                        ),
                        if (prefs.listSnippetLines > 0 && latest.snippet.trim().isNotEmpty) ...[
                          SizedBox(height: prefs.density.itemSpacing * 0.7),
                          Text(
                            latest.snippet,
                            maxLines: prefs.listSnippetLines,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                          ),
                        ],
                        if (prefs.showListBadges) ...[
                          SizedBox(height: prefs.density.itemSpacing),
                          Wrap(
                            spacing: 6,
                            runSpacing: 4,
                            children: [
                              _miniTag(latest.threatLevel.toUpperCase(), latestColor),
                              if (group.unreadCount > 0)
                                _miniTag(
                                  group.unreadCount == 1 ? 'UNREAD' : '${group.unreadCount} UNREAD',
                                  palette.accent,
                                ),
                              if (group.hasAttachments)
                                _miniTag('ATTACHMENTS', MailMasterTheme.warnAmber),
                              if (latest.rspamdScore != null)
                                _miniTag(
                                  'RSPAMD ${latest.rspamdScore!.toStringAsFixed(1)}',
                                  palette.textSecondary,
                                ),
                            ],
                          ),
                        ],
                      ],
                    ),
                  ),
                );
              },
            ),

            // Nested Below: Each of this sender's threads, ordered most-recent first!
            if (isSenderExpanded)
              Container(
                margin: const EdgeInsets.only(left: 12),
                decoration: BoxDecoration(
                  color: palette.surfaceElevated.withValues(alpha: 0.28),
                  border: Border(
                    left: BorderSide(color: palette.accent.withValues(alpha: 0.55), width: 2.5),
                    top: BorderSide(color: palette.border.withValues(alpha: 0.6)),
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    for (var tIdx = 0; tIdx < group.threads.length; tIdx++) ...[
                      if (tIdx > 0) Divider(height: 1, color: palette.border.withValues(alpha: 0.6)),
                      _buildNestedSenderThread(
                        senderKey: group.senderKey,
                        senderDisplay: group.senderDisplay,
                        senderAddress: group.senderAddress,
                        thread: group.threads[tIdx],
                        visibleMessages: visible,
                        openDetailPage: openDetailPage,
                        prefs: prefs,
                        palette: palette,
                      ),
                    ],
                  ],
                ),
              ),
          ],
        );
      },
    );
  }

  Widget _buildNestedSenderThread({
    required String senderKey,
    required String senderDisplay,
    required String senderAddress,
    required MessageThreadGroup thread,
    required List<rust_api.MessageSummaryDto> visibleMessages,
    required bool openDetailPage,
    required UiPreferences prefs,
    required MailMasterPalette palette,
  }) {
    final compositeKey = '$senderKey::${thread.threadKey}';
    final isThreadExpanded = _expandedThreadKeys.contains(compositeKey);
    final latest = thread.latest;
    final threadIds = thread.messages.map((m) => m.id).toList();
    final allSelected = threadIds.every(_selectedIds.contains);
    final someSelected = threadIds.any(_selectedIds.contains);
    final isActive = !openDetailPage &&
        !_selectionMode &&
        (!thread.isMultiMessage
            ? latest.id == _selectedMessageId
            : (!isThreadExpanded && thread.messages.any((m) => m.id == _selectedMessageId)));
    final color = MailMasterTheme.threatColor(thread.highestThreatLevel);
    final dt = DateTime.fromMillisecondsSinceEpoch(latest.dateUnix.toInt() * 1000);
    final dateStr = DateFormat('MMM d • HH:mm').format(dt);

    void toggleThread() {
      setState(() {
        if (isThreadExpanded) {
          _expandedThreadKeys.remove(compositeKey);
        } else {
          _expandedThreadKeys.add(compositeKey);
        }
      });
    }

    void openThreadMenu(Offset pos) {
      _handleMailContextMenu(
        globalPosition: pos,
        palette: palette,
        targetMessages: thread.messages,
        visibleMessages: visibleMessages,
        headerTitle: thread.isMultiMessage
            ? 'Thread: ${thread.displaySubject} (${thread.messageCount})'
            : 'Message: ${thread.displaySubject}',
        targetNoun: thread.isMultiMessage ? 'thread' : 'message',
        senderDisplay: senderDisplay,
        senderAddress: senderAddress,
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        HoverSelectableSurface(
          onSecondaryTap: openThreadMenu,
          builder: (context, hovered) {
            final showSelector = _selectionMode || hovered || someSelected;
            return InkWell(
              key: Key('sender_thread_$compositeKey'),
              onLongPress: () => _toggleSelectionForIds(threadIds, anchorId: latest.id),
              onTap: () {
                if (_selectionMode || _isCtrlOrMetaPressed()) {
                  _toggleSelectionForIds(threadIds, anchorId: latest.id);
                  return;
                }
                if (!thread.isMultiMessage) {
                  _openMessage(latest, openDetailPage: openDetailPage);
                } else {
                  toggleThread();
                  if (!openDetailPage) {
                    setState(() => _selectedMessageId = latest.id);
                  }
                }
              },
              child: Container(
                color: (allSelected || isActive)
                    ? palette.accent.withValues(alpha: 0.14)
                    : hovered
                        ? palette.surfaceElevated.withValues(alpha: 0.4)
                        : Colors.transparent,
                padding: EdgeInsets.symmetric(
                  horizontal: (prefs.density.horizontalPadding - 2).clamp(8.0, 18.0),
                  vertical: (prefs.density.verticalPadding * 0.8).clamp(6.0, 13.0),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        _buildInlineSelector(
                          visible: showSelector,
                          allSelected: allSelected,
                          someSelected: someSelected,
                          palette: palette,
                          tooltip: allSelected
                              ? 'Deselect thread'
                              : 'Select thread (${thread.messageCount})',
                          iconSize: 17,
                          onTap: () => _toggleSelectionForIds(threadIds, anchorId: latest.id),
                        ),
                        Icon(
                          thread.isMultiMessage
                              ? Icons.forum_outlined
                              : Icons.subdirectory_arrow_right_rounded,
                          size: 14,
                          color: thread.unreadCount > 0 ? palette.accent : palette.textMuted,
                        ),
                        const SizedBox(width: 6),
                        Container(
                          width: 7,
                          height: 7,
                          decoration: BoxDecoration(color: color, shape: BoxShape.circle),
                        ),
                        const SizedBox(width: 7),
                        Expanded(
                          child: Text(
                            thread.displaySubject,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: (prefs.listSubjectSize - 1.5).clamp(12.0, 20.0),
                              fontWeight: thread.unreadCount > 0 ? FontWeight.w700 : FontWeight.w500,
                              color: thread.unreadCount > 0
                                  ? palette.textPrimary
                                  : palette.textPrimary.withValues(alpha: 0.88),
                            ),
                          ),
                        ),
                        if (thread.isMultiMessage) ...[
                          const SizedBox(width: 6),
                          InkWell(
                            borderRadius: BorderRadius.circular(8),
                            onTap: toggleThread,
                            child: Container(
                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1.5),
                              decoration: BoxDecoration(
                                color: palette.surfaceElevated,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: palette.border),
                              ),
                              child: Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Text(
                                    '${thread.messageCount}',
                                    style: TextStyle(
                                      fontSize: 10.5,
                                      fontWeight: FontWeight.w700,
                                      color: palette.textPrimary,
                                    ),
                                  ),
                                  Icon(
                                    isThreadExpanded
                                        ? Icons.expand_less_rounded
                                        : Icons.expand_more_rounded,
                                    size: 13,
                                    color: palette.textSecondary,
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ],
                        const SizedBox(width: 6),
                        Text(
                          dateStr,
                          style: TextStyle(fontSize: 10.8, color: palette.textMuted),
                        ),
                        _buildQuickMenuButton(
                          visible: hovered || isThreadExpanded || someSelected,
                          palette: palette,
                          onOpenMenu: openThreadMenu,
                          iconSize: 15,
                        ),
                      ],
                    ),
                    if (prefs.listSnippetLines > 0 && latest.snippet.trim().isNotEmpty) ...[
                      const SizedBox(height: 3),
                      Padding(
                        padding: const EdgeInsets.only(left: 27),
                        child: Text(
                          latest.snippet,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(fontSize: 11.8, color: palette.textSecondary),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            );
          },
        ),
        if (thread.isMultiMessage && isThreadExpanded)
          Container(
            margin: const EdgeInsets.only(left: 18),
            decoration: BoxDecoration(
              color: palette.surface.withValues(alpha: 0.45),
              border: Border(
                left: BorderSide(color: palette.border, width: 1.5),
                top: BorderSide(color: palette.border.withValues(alpha: 0.5)),
              ),
            ),
            child: Column(
              children: [
                for (var mIdx = 0; mIdx < thread.messages.length; mIdx++) ...[
                  if (mIdx > 0) Divider(height: 1, color: palette.border.withValues(alpha: 0.5)),
                  _buildMessageRowCard(
                    thread.messages[mIdx],
                    visibleMessages: visibleMessages,
                    openDetailPage: openDetailPage,
                    prefs: prefs,
                    palette: palette,
                    compactNested: true,
                  ),
                ],
              ],
            ),
          ),
      ],
    );
  }

  Widget _filterChip(String label, _InboxFilter value) {
    final selected = _activeFilter == value;
    return ChoiceChip(
      visualDensity: VisualDensity.compact,
      selected: selected,
      onSelected: (_) => setState(() => _activeFilter = value),
      label: Text(label, style: const TextStyle(fontSize: 11.5)),
    );
  }

  Widget _miniTag(String text, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(4),
      ),
      child: Text(
        text,
        style: TextStyle(color: color, fontSize: 10, fontWeight: FontWeight.bold, fontFamily: 'monospace'),
      ),
    );
  }

  Widget _buildEmptyViewer(MailMasterPalette palette) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(Icons.lock_outline_rounded, size: 54, color: palette.textMuted.withValues(alpha: 0.45)),
          const SizedBox(height: 10),
          Text('Select a message to inspect safely', style: TextStyle(color: palette.textMuted)),
        ],
      ),
    );
  }
}
