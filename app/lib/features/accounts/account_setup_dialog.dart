import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/oauth_client_config.dart';
import '../../core/theme.dart';
import '../../core/vault_service.dart';
import '../../src/rust/api.dart' as rust_api;

/// Zero-key, zero-prepopulated Account Onboarding Dialog.
///
/// - Offers 1-click browser sign-in bookmarks ("Continue with Xtremission", "Continue with Google")
///   that open the portal in the system browser, complete PKCE S256 sign-in (with MFA/Passkeys),
///   auto-configure IMAP/SMTP/DAV + profile name & email, and save straight to SQLCipher.
/// - For any other provider, all fields start completely BLANK with automatic HTTPS
///   `autoconfig` XML discovery by email domain.
/// - Normal users never see Client IDs, secrets, or OAuth URLs.
class AccountSetupDialog extends StatefulWidget {
  /// When null, opens in 100% blank Add Account mode.
  /// When provided, opens in Edit Account mode for that already-saved account
  /// (never exposing raw sealed passwords, OAuth tokens, or API keys).
  final rust_api.AccountDto? existingAccount;

  /// Optional callback invoked when the user clicks "Remove Account" inside Edit mode.
  /// Return `true` if the account was deleted so the dialog closes automatically.
  final Future<bool> Function(rust_api.AccountDto account)? onDeleteAccount;

  const AccountSetupDialog({
    super.key,
    this.existingAccount,
    this.onDeleteAccount,
  });

  @override
  State<AccountSetupDialog> createState() => _AccountSetupDialogState();
}

class _AccountSetupDialogState extends State<AccountSetupDialog> {
  // All fields start 100% blank in Add mode (zero pre-population).
  final _emailCtrl = TextEditingController();
  final _displayNameCtrl = TextEditingController();
  final _passwordCtrl = TextEditingController();
  final _usernameCtrl = TextEditingController();
  final _imapHostCtrl = TextEditingController();
  final _imapPortCtrl = TextEditingController();
  final _smtpHostCtrl = TextEditingController();
  final _smtpPortCtrl = TextEditingController();
  final _apiKeyCtrl = TextEditingController();
  final _manualCallbackCtrl = TextEditingController();

  List<Map<String, dynamic>> _bookmarks = [];
  String _accountKind = 'standard_imap';
  String? _mailcowBaseUrl;
  String? _existingPinnedCertSha256;

  bool get _isEditing => widget.existingAccount != null;

  bool _showOtherEmailForm = false;
  bool _showManualServers = false;
  bool _discovering = false;
  bool _oauthInProgress = false;
  String? _oauthStatusLabel;
  bool _testing = false;
  bool _saving = false;
  bool _deleting = false;
  bool _pinLiveCert = false;

  String? _activeMobileSessionId;
  Map<String, dynamic>? _activeOAuthBookmark;
  StreamSubscription<String>? _androidSub;
  Map<String, dynamic>? _diagResult;
  String? _error;

  @override
  void initState() {
    super.initState();
    final existing = widget.existingAccount;
    if (existing != null) {
      _emailCtrl.text = existing.email;
      _displayNameCtrl.text = existing.displayName.trim().toLowerCase() == existing.email.trim().toLowerCase()
          ? ''
          : existing.displayName;
      _usernameCtrl.text = existing.username;
      _imapHostCtrl.text = existing.imapHost;
      _imapPortCtrl.text = existing.imapPort.toString();
      _smtpHostCtrl.text = existing.smtpHost;
      _smtpPortCtrl.text = existing.smtpPort.toString();
      _accountKind = existing.accountKind;
      _mailcowBaseUrl = existing.mailcowBaseUrl;
      _existingPinnedCertSha256 = existing.pinnedSpkiSha256;
      _pinLiveCert = existing.pinnedSpkiSha256 != null && existing.pinnedSpkiSha256!.trim().isNotEmpty;
      _showOtherEmailForm = true;
      _showManualServers = true;
    }
    _loadBookmarks();
  }

  @override
  void dispose() {
    _androidSub?.cancel();
    _emailCtrl.dispose();
    _displayNameCtrl.dispose();
    _passwordCtrl.dispose();
    _usernameCtrl.dispose();
    _imapHostCtrl.dispose();
    _imapPortCtrl.dispose();
    _smtpHostCtrl.dispose();
    _smtpPortCtrl.dispose();
    _apiKeyCtrl.dispose();
    _manualCallbackCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadBookmarks() async {
    try {
      final raw = await rust_api.getServiceBookmarksJson();
      final list = (jsonDecode(raw) as List<dynamic>).cast<Map<String, dynamic>>();
      if (!mounted) return;
      setState(() => _bookmarks = list);
    } catch (_) {}
  }

  Map<String, dynamic>? _findBookmark(String id) {
    for (final b in _bookmarks) {
      if (b['id'] == id) return b;
    }
    return null;
  }

  /// True 1-click browser sign-in + automatic account configuration & save.
  Future<void> _signInWithPortalBookmark(String bookmarkId) async {
    final bm = _findBookmark(bookmarkId);
    if (bm == null) {
      setState(() => _error = 'Service bookmark "$bookmarkId" unavailable.');
      return;
    }

    String? clientId = (bm['built_in_client_id'] as String?)?.trim();
    String? clientSecret;
    String? androidRedirect;

    if (bookmarkId == 'google') {
      clientId = OAuthClientConfig.googleClientIdForCurrentPlatform() ?? clientId;
      clientSecret = OAuthClientConfig.googleClientSecretForCurrentPlatform();
      androidRedirect = OAuthClientConfig.googleAndroidRedirectUri();
      if (clientId == null || clientId.isEmpty) {
        setState(() {
          _error = 'Google 1-click sign-in needs a build-time Google OAuth Client ID '
              '(see docs/GOOGLE_OAUTH_BUILD_CONFIG.md), or use "Other Email" below with a Google App Password.';
        });
        return;
      }
    }

    if (clientId == null || clientId.isEmpty) {
      setState(() => _error = 'OAuth client is not registered for this portal.');
      return;
    }

    final authUrl = (bm['oauth_auth_url'] ?? '').toString();
    final tokenUrl = (bm['oauth_token_url'] ?? '').toString();
    final userinfoUrl = (bm['oauth_userinfo_url'] as String?);
    final scopes = (bm['oauth_scopes'] ?? '').toString();
    final saslMech = (bm['sasl_mechanism'] ?? 'xoauth2').toString();
    final prefPort = (bm['desktop_loopback_port'] as num?)?.toInt();

    setState(() {
      _oauthInProgress = true;
      _oauthStatusLabel = 'Opening ${(bm['label'] ?? bookmarkId)} in browser — sign in to auto-configure...';
      _activeOAuthBookmark = bm;
      _error = null;
    });

    try {
      if (Platform.isAndroid) {
        final start = await rust_api.oauthStartMobileFlow(
          providerId: bookmarkId,
          authUrl: authUrl,
          tokenUrl: tokenUrl,
          userinfoUrl: userinfoUrl,
          clientId: clientId,
          clientSecret: clientSecret,
          scopes: scopes,
          saslMechanism: saslMech,
          redirectUri: androidRedirect,
          loginHint: null,
        );
        if (!mounted) return;
        setState(() => _activeMobileSessionId = start.sessionId);

        await _androidSub?.cancel();
        _androidSub = VaultService.androidOAuthCallbackStream.listen((uriStr) {
          _completeMobileAndAutoSave(start.sessionId, uriStr, bm);
        });

        await launchUrl(Uri.parse(start.authorizeUrl), mode: LaunchMode.externalApplication);
      } else {
        final start = await rust_api.oauthStartDesktopFlow(
          providerId: bookmarkId,
          authUrl: authUrl,
          tokenUrl: tokenUrl,
          userinfoUrl: userinfoUrl,
          clientId: clientId,
          clientSecret: clientSecret,
          scopes: scopes,
          saslMechanism: saslMech,
          loginHint: null,
          preferredPort: prefPort,
        );
        await launchUrl(Uri.parse(start.authorizeUrl), mode: LaunchMode.externalApplication);

        final completed = await rust_api.oauthAwaitDesktopFlow(sessionId: start.sessionId);
        if (!mounted) return;
        await _autoSaveFromOAuth(completed, bm);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _oauthInProgress = false;
        _oauthStatusLabel = null;
      });
    }
  }

  Future<void> _completeMobileAndAutoSave(
    String sessionId,
    String callbackUri,
    Map<String, dynamic> bm,
  ) async {
    setState(() => _oauthStatusLabel = 'Completing sign-in and configuring encrypted vault...');
    try {
      final completed = await rust_api.oauthCompleteCallbackFlow(
        sessionId: sessionId,
        callbackUri: callbackUri.trim(),
      );
      await _androidSub?.cancel();
      if (!mounted) return;
      await _autoSaveFromOAuth(completed, bm);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _oauthInProgress = false;
        _oauthStatusLabel = null;
      });
    }
  }

  /// Auto-configures and persists the account directly into SQLCipher right after browser sign-in.
  Future<void> _autoSaveFromOAuth(
    rust_api.OAuthCompletedDto completed,
    Map<String, dynamic> bm,
  ) async {
    final email = (completed.profileEmail ?? '').trim();
    if (email.isEmpty) {
      setState(() {
        _error = 'Portal authenticated, but no email address was returned in profile.';
        _oauthInProgress = false;
      });
      return;
    }
    final displayName = (completed.profileName ?? '').trim().isNotEmpty
        ? completed.profileName!.trim()
        : email;
    final imapHost = (bm['imap_host'] ?? '').toString();
    final imapPort = (bm['imap_port'] as num?)?.toInt() ?? 993;
    final smtpHost = (bm['smtp_host'] ?? imapHost).toString();
    final smtpPort = (bm['smtp_port'] as num?)?.toInt() ?? 465;

    final acc = await rust_api.saveAccount(
      displayName: displayName,
      email: email,
      accountKind: (bm['account_kind'] ?? 'standard_imap').toString(),
      authMethod: 'oauth2',
      imapHost: imapHost,
      imapPort: imapPort,
      imapTlsMode: (bm['imap_tls_mode'] ?? 'implicit_tls').toString(),
      smtpHost: smtpHost,
      smtpPort: smtpPort,
      smtpTlsMode: (bm['smtp_tls_mode'] ?? 'implicit_tls').toString(),
      username: email,
      password: '',
      mailcowBaseUrl: bm['mailcow_base_url'] as String?,
      mailcowApiKey: null,
      pinnedSpkiSha256: null,
      pendingOauthId: completed.pendingOauthId,
    );

    if (!mounted) return;
    Navigator.of(context).pop(acc);
  }

  /// Auto-detect IMAP/SMTP settings for any email address via HTTPS Mozilla/RFC autoconfig XML.
  Future<void> _autoDetectEmailSettings() async {
    final email = _emailCtrl.text.trim();
    if (!email.contains('@')) {
      setState(() => _error = 'Enter your email address first to auto-detect servers.');
      return;
    }
    setState(() {
      _discovering = true;
      _error = null;
    });
    try {
      final raw = await rust_api.discoverEmailAutoconfigJson(email: email);
      final res = jsonDecode(raw) as Map<String, dynamic>;
      if (!mounted) return;
      if (res['found'] == true) {
        final imapHost = (res['imap_host'] ?? '').toString();
        final isMailcow = res['is_mailcow'] == true;
        setState(() {
          _imapHostCtrl.text = imapHost;
          _imapPortCtrl.text = (res['imap_port'] ?? 993).toString();
          _smtpHostCtrl.text = (res['smtp_host'] ?? imapHost).toString();
          _smtpPortCtrl.text = (res['smtp_port'] ?? 465).toString();
          if (_usernameCtrl.text.trim().isEmpty) _usernameCtrl.text = email;
          _accountKind = isMailcow ? 'mailcow' : 'standard_imap';
          _mailcowBaseUrl = isMailcow && imapHost.isNotEmpty ? 'https://$imapHost' : null;
          _showManualServers = true;
          _discovering = false;
        });
      } else {
        setState(() {
          _showManualServers = true;
          _discovering = false;
          _error = 'No public autoconfig XML found for this domain — enter IMAP/SMTP hosts below.';
        });
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _showManualServers = true;
        _discovering = false;
        _error = e.toString();
      });
    }
  }

  Future<void> _runLiveDiagnostics() async {
    final host = _imapHostCtrl.text.trim();
    if (host.isEmpty) {
      setState(() => _error = 'Enter or auto-detect an IMAP hostname first.');
      return;
    }
    setState(() {
      _testing = true;
      _error = null;
    });
    try {
      final user = _usernameCtrl.text.trim().isNotEmpty ? _usernameCtrl.text.trim() : _emailCtrl.text.trim();
      final pass = _passwordCtrl.text;
      final resJson = await rust_api.runLiveMailcowDiagnosticsJson(
        hostname: host,
        username: user.isNotEmpty && pass.isNotEmpty ? user : null,
        password: user.isNotEmpty && pass.isNotEmpty ? pass : null,
        pinnedCertSha256: null,
      );
      if (!mounted) return;
      setState(() {
        _diagResult = jsonDecode(resJson) as Map<String, dynamic>;
        _testing = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _testing = false;
      });
    }
  }

  Future<void> _saveManualAccount() async {
    final email = _emailCtrl.text.trim();
    final imapHost = _imapHostCtrl.text.trim();
    final smtpHost = _smtpHostCtrl.text.trim().isEmpty ? imapHost : _smtpHostCtrl.text.trim();
    if (email.isEmpty || imapHost.isEmpty) {
      setState(() => _error = 'Email address and IMAP server are required.');
      return;
    }

    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final livePin = _diagResult?['leaf_cert_sha256'] as String?;
      final certPin = _pinLiveCert ? (livePin ?? _existingPinnedCertSha256) : null;
      final imapPort = int.tryParse(_imapPortCtrl.text.trim()) ?? 993;
      final smtpPort = int.tryParse(_smtpPortCtrl.text.trim()) ?? 465;

      final existing = widget.existingAccount;
      if (existing != null) {
        final imapTls = imapPort == existing.imapPort
            ? existing.imapTlsMode
            : (imapPort == 993 ? 'implicit_tls' : 'starttls');
        final smtpTls = smtpPort == existing.smtpPort
            ? existing.smtpTlsMode
            : (smtpPort == 465 ? 'implicit_tls' : 'starttls');
        final updated = await rust_api.updateAccount(
          accountId: existing.id,
          displayName: _displayNameCtrl.text.trim().isEmpty ? email : _displayNameCtrl.text.trim(),
          email: email,
          imapHost: imapHost,
          imapPort: imapPort,
          imapTlsMode: imapTls,
          smtpHost: smtpHost,
          smtpPort: smtpPort,
          smtpTlsMode: smtpTls,
          username: _usernameCtrl.text.trim().isEmpty ? email : _usernameCtrl.text.trim(),
          newPassword: _passwordCtrl.text.isEmpty ? null : _passwordCtrl.text,
          mailcowBaseUrl: _mailcowBaseUrl,
          newMailcowApiKey: _apiKeyCtrl.text.trim().isEmpty ? null : _apiKeyCtrl.text.trim(),
          pinnedSpkiSha256: certPin,
        );
        if (!mounted) return;
        Navigator.of(context).pop(updated);
        return;
      }

      final acc = await rust_api.saveAccount(
        displayName: _displayNameCtrl.text.trim().isEmpty ? email : _displayNameCtrl.text.trim(),
        email: email,
        accountKind: _accountKind,
        authMethod: 'password',
        imapHost: imapHost,
        imapPort: imapPort,
        imapTlsMode: imapPort == 993 ? 'implicit_tls' : 'starttls',
        smtpHost: smtpHost,
        smtpPort: smtpPort,
        smtpTlsMode: smtpPort == 465 ? 'implicit_tls' : 'starttls',
        username: _usernameCtrl.text.trim().isEmpty ? email : _usernameCtrl.text.trim(),
        password: _passwordCtrl.text,
        mailcowBaseUrl: _mailcowBaseUrl,
        mailcowApiKey: _apiKeyCtrl.text.trim().isEmpty ? null : _apiKeyCtrl.text.trim(),
        pinnedSpkiSha256: certPin,
        pendingOauthId: null,
      );
      if (!mounted) return;
      Navigator.of(context).pop(acc);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _saving = false;
      });
    }
  }

  Future<void> _handleDeleteFromEdit() async {
    final existing = widget.existingAccount;
    final onDelete = widget.onDeleteAccount;
    if (existing == null || onDelete == null) return;
    setState(() {
      _deleting = true;
      _error = null;
    });
    try {
      final deleted = await onDelete(existing);
      if (!mounted) return;
      if (deleted) {
        Navigator.of(context).pop();
      } else {
        setState(() => _deleting = false);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _deleting = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final certSha = (_diagResult?['leaf_cert_sha256'] as String?) ?? _existingPinnedCertSha256;
    final existing = widget.existingAccount;
    final isOAuthAccount = existing?.authMethod == 'oauth2';
    final oauthBookmarkId = existing?.oauthProvider;

    return AlertDialog(
      backgroundColor: MailMasterTheme.surfaceDark,
      title: Row(
        children: [
          Icon(
            _isEditing ? Icons.manage_accounts_rounded : Icons.shield_rounded,
            color: MailMasterTheme.accentCyan,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              _isEditing ? 'Edit Account' : 'Add Email Account',
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ],
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 520),
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              if (!_isEditing) ...[
                const Text(
                  'Sign in with a portal in your browser to auto-configure everything — no manual server settings or keys required.',
                  style: TextStyle(color: Colors.white70, fontSize: 13),
                ),
                const SizedBox(height: 16),

                // 1-Click Browser Sign-In Bookmarks
                _portalButton(
                  title: 'Continue with Xtremission',
                  subtitle: 'Browser OAuth2 + MFA • Auto-configures IMAPS / SMTPS / SOGo',
                  icon: Icons.verified_user_rounded,
                  accent: MailMasterTheme.accentCyan,
                  onTap: _oauthInProgress ? null : () => _signInWithPortalBookmark('xtremission'),
                ),
                const SizedBox(height: 10),
                _portalButton(
                  title: 'Continue with Google',
                  subtitle: OAuthClientConfig.googleClientIdForCurrentPlatform() != null
                      ? 'Browser OAuth2 • Auto-configures Gmail XOAUTH2'
                      : 'Google OAuth2 (add build-time Google Client ID to enable 1-click)',
                  icon: Icons.g_mobiledata_rounded,
                  accent: const Color(0xFF818CF8),
                  onTap: _oauthInProgress ? null : () => _signInWithPortalBookmark('google'),
                ),
              ] else if (isOAuthAccount) ...[
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: MailMasterTheme.surfaceElevated,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: MailMasterTheme.accentCyan.withValues(alpha: 0.4)),
                  ),
                  child: Row(
                    children: [
                      const Icon(Icons.verified_user_outlined, size: 18, color: MailMasterTheme.accentCyan),
                      const SizedBox(width: 10),
                      const Expanded(
                        child: Text(
                          'Connected via OAuth2. Editing Display Name or server settings preserves your sealed tokens.',
                          style: TextStyle(fontSize: 12, color: Colors.white70),
                        ),
                      ),
                      if (oauthBookmarkId == 'xtremission' || oauthBookmarkId == 'google') ...[
                        const SizedBox(width: 8),
                        OutlinedButton(
                          onPressed: _oauthInProgress ? null : () => _signInWithPortalBookmark(oauthBookmarkId!),
                          child: const Text('Re-auth'),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(height: 12),
              ],

              if (_oauthInProgress) ...[
                const SizedBox(height: 14),
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: MailMasterTheme.surfaceElevated,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: MailMasterTheme.accentCyan.withValues(alpha: 0.5)),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Text(
                              _oauthStatusLabel ?? 'Waiting for browser sign-in...',
                              style: const TextStyle(fontSize: 13),
                            ),
                          ),
                        ],
                      ),
                      if (_activeMobileSessionId != null && _activeOAuthBookmark != null) ...[
                        const SizedBox(height: 10),
                        Row(
                          children: [
                            Expanded(
                              child: TextField(
                                controller: _manualCallbackCtrl,
                                decoration: const InputDecoration(
                                  labelText: 'Callback URL fallback (if browser did not return)',
                                  isDense: true,
                                ),
                              ),
                            ),
                            const SizedBox(width: 8),
                            OutlinedButton(
                              onPressed: () {
                                final sid = _activeMobileSessionId;
                                final bm = _activeOAuthBookmark;
                                if (sid != null && bm != null && _manualCallbackCtrl.text.trim().isNotEmpty) {
                                  _completeMobileAndAutoSave(sid, _manualCallbackCtrl.text.trim(), bm);
                                }
                              },
                              child: const Text('Finish'),
                            ),
                          ],
                        ),
                      ],
                    ],
                  ),
                ),
              ],

              if (!_isEditing) ...[
                const SizedBox(height: 16),
                const Row(
                  children: [
                    Expanded(child: Divider()),
                    Padding(
                      padding: EdgeInsets.symmetric(horizontal: 12),
                      child: Text('OR', style: TextStyle(fontSize: 11, color: Colors.white54)),
                    ),
                    Expanded(child: Divider()),
                  ],
                ),
                const SizedBox(height: 10),
              ],

              if (!_showOtherEmailForm)
                OutlinedButton.icon(
                  onPressed: () => setState(() => _showOtherEmailForm = true),
                  icon: const Icon(Icons.mail_outline_rounded, size: 18),
                  label: const Text('Other Email Provider (Auto-Detect / IMAP)'),
                )
              else
                _buildOtherEmailForm(certSha),

              if (_error != null) ...[
                const SizedBox(height: 12),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: MailMasterTheme.criticalRed.withValues(alpha: 0.12),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: MailMasterTheme.criticalRed.withValues(alpha: 0.5)),
                  ),
                  child: Text(_error!, style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 12.5)),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        if (_isEditing && widget.onDeleteAccount != null)
          TextButton.icon(
            key: const Key('edit_account_delete_button'),
            style: TextButton.styleFrom(foregroundColor: MailMasterTheme.criticalRed),
            onPressed: (_saving || _deleting) ? null : _handleDeleteFromEdit,
            icon: _deleting
                ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                : const Icon(Icons.delete_outline_rounded, size: 17),
            label: Text(_deleting ? 'Removing…' : 'Remove Account'),
          ),
        TextButton(
          onPressed: (_saving || _deleting) ? null : () => Navigator.of(context).pop(),
          child: Text(_isEditing ? 'Cancel' : 'Close'),
        ),
        if (_showOtherEmailForm)
          FilledButton.icon(
            key: const Key('account_save_button'),
            onPressed: (_saving || _deleting) ? null : _saveManualAccount,
            icon: Icon(_isEditing ? Icons.save_rounded : Icons.lock_rounded, size: 17),
            label: Text(
              _saving
                  ? (_isEditing ? 'Saving…' : 'Encrypting...')
                  : (_isEditing ? 'Save Changes' : 'Connect & Encrypt'),
            ),
          ),
      ],
    );
  }

  Widget _portalButton({
    required String title,
    required String subtitle,
    required IconData icon,
    required Color accent,
    required VoidCallback? onTap,
  }) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(12),
      child: Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: MailMasterTheme.surfaceElevated,
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: accent.withValues(alpha: 0.55)),
        ),
        child: Row(
          children: [
            CircleAvatar(
              backgroundColor: accent.withValues(alpha: 0.16),
              child: Icon(icon, color: accent),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 15)),
                  const SizedBox(height: 2),
                  Text(subtitle, style: const TextStyle(fontSize: 12, color: Colors.white60)),
                ],
              ),
            ),
            Icon(Icons.open_in_browser_rounded, color: accent, size: 20),
          ],
        ),
      ),
    );
  }

  Widget _buildOtherEmailForm(String? certSha) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: TextField(
                controller: _emailCtrl,
                decoration: const InputDecoration(
                  labelText: 'Email Address',
                  hintText: 'you@example.com',
                ),
                keyboardType: TextInputType.emailAddress,
              ),
            ),
            const SizedBox(width: 8),
            FilledButton.tonal(
              onPressed: _discovering ? null : _autoDetectEmailSettings,
              child: _discovering
                  ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Text('Auto-Detect'),
            ),
          ],
        ),
        if (!(_isEditing && widget.existingAccount?.authMethod == 'oauth2')) ...[
          const SizedBox(height: 10),
          TextField(
            controller: _passwordCtrl,
            obscureText: true,
            decoration: InputDecoration(
              labelText: _isEditing ? 'New Password / App Password (Optional)' : 'Password / App Password',
              hintText: _isEditing
                  ? 'Leave blank to keep existing sealed password'
                  : 'Sealed with XChaCha20-Poly1305',
            ),
          ),
        ],
        const SizedBox(height: 8),
        Row(
          children: [
            TextButton.icon(
              onPressed: () => setState(() => _showManualServers = !_showManualServers),
              icon: Icon(_showManualServers ? Icons.expand_less : Icons.expand_more, size: 18),
              label: const Text('Server Settings & TLS Pinning'),
            ),
          ],
        ),
        if (_showManualServers) ...[
          const SizedBox(height: 6),
          Row(
            children: [
              Expanded(
                child: TextField(
                  key: const Key('account_display_name_field'),
                  controller: _displayNameCtrl,
                  decoration: const InputDecoration(labelText: 'Display Name (Optional)', isDense: true),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: TextField(
                  controller: _usernameCtrl,
                  decoration: const InputDecoration(labelText: 'Username (Optional)', isDense: true),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                flex: 3,
                child: TextField(
                  controller: _imapHostCtrl,
                  decoration: const InputDecoration(labelText: 'IMAP Host', hintText: 'imap.example.com', isDense: true),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: TextField(
                  controller: _imapPortCtrl,
                  decoration: const InputDecoration(labelText: 'Port', hintText: '993', isDense: true),
                  keyboardType: TextInputType.number,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                flex: 3,
                child: TextField(
                  controller: _smtpHostCtrl,
                  decoration: const InputDecoration(labelText: 'SMTP Host', hintText: 'smtp.example.com', isDense: true),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: TextField(
                  controller: _smtpPortCtrl,
                  decoration: const InputDecoration(labelText: 'Port', hintText: '465', isDense: true),
                  keyboardType: TextInputType.number,
                ),
              ),
            ],
          ),
          if (_accountKind == 'mailcow') ...[
            const SizedBox(height: 8),
            TextField(
              controller: _apiKeyCtrl,
              obscureText: true,
              decoration: InputDecoration(
                labelText: _isEditing
                    ? 'New Mailcow API Key (Leave blank to keep existing)'
                    : 'Mailcow API Key (Optional — Admin Quarantine/Aliases)',
                isDense: true,
              ),
            ),
          ],
          const SizedBox(height: 10),
          OutlinedButton.icon(
            onPressed: _testing ? null : _runLiveDiagnostics,
            icon: _testing
                ? const SizedBox(width: 15, height: 15, child: CircularProgressIndicator(strokeWidth: 2))
                : const Icon(Icons.radar_rounded, size: 17),
            label: const Text('Probe Live TLS & Certificate'),
          ),
          if (certSha != null && certSha.length == 64)
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: _pinLiveCert,
              onChanged: (v) => setState(() => _pinLiveCert = v ?? false),
              title: const Text('Pin Server TLS Certificate (SHA-256)', style: TextStyle(fontSize: 12.5)),
              subtitle: Text(certSha, style: const TextStyle(fontFamily: 'monospace', fontSize: 10)),
            ),
        ],
      ],
    );
  }
}
