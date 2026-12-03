import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';

class _SpamPreset {
  final String id;
  final String label;
  final String subtitle;
  final bool isDefault;
  final double? low;
  final double? high;

  const _SpamPreset({
    required this.id,
    required this.label,
    required this.subtitle,
    this.isDefault = false,
    this.low,
    this.high,
  });
}

/// Interactive per-account Mailcow Rspamd spam strictness profile, quarantine
/// capture/digest preferences, and sender/domain allowlist & blocklist controls.
class RspamdProfileCard extends StatefulWidget {
  final String accountEmail;
  final Map<String, dynamic> profile;
  final List<Map<String, dynamic>> policies;
  final bool saving;
  final Future<void> Function({
    required bool useDefault,
    required double lowScore,
    required double highScore,
  }) onSaveScore;
  final Future<void> Function({String? category, String? notification}) onSaveQuarantine;
  final Future<void> Function({required bool isBlacklist, required String pattern}) onAddPolicy;
  final Future<void> Function(int prefid) onDeletePolicy;

  const RspamdProfileCard({
    super.key,
    required this.accountEmail,
    required this.profile,
    required this.policies,
    required this.saving,
    required this.onSaveScore,
    required this.onSaveQuarantine,
    required this.onAddPolicy,
    required this.onDeletePolicy,
  });

  @override
  State<RspamdProfileCard> createState() => _RspamdProfileCardState();
}

class _RspamdProfileCardState extends State<RspamdProfileCard> {
  final _policyCtrl = TextEditingController();
  late double _draftLow;
  late double _draftHigh;
  late bool _draftUseDefault;
  bool _dirty = false;

  static const double _sliderMinLow = 1.5;
  static const double _sliderMaxLow = 25.0;
  static const double _sliderMinHigh = 2.5;
  static const double _sliderMaxHigh = 30.0;

  double _numField(Map<String, dynamic> m, String key, double fallback) {
    final v = m[key];
    if (v is num && v.isFinite) return v.toDouble();
    return fallback;
  }

  void _syncDraftFromProfile() {
    final defLow = _numField(widget.profile, 'default_low_score', 8.0);
    final defHigh = _numField(widget.profile, 'default_high_score', 15.0);
    final low = _numField(widget.profile, 'low_score', defLow);
    final high = _numField(widget.profile, 'high_score', defHigh);
    _draftUseDefault = widget.profile['is_custom'] != true;
    _draftLow = low.clamp(_sliderMinLow, _sliderMaxLow);
    _draftHigh = high.clamp((_draftLow + 1.0).clamp(_sliderMinHigh, _sliderMaxHigh), _sliderMaxHigh);
    _dirty = false;
  }

  @override
  void initState() {
    super.initState();
    _syncDraftFromProfile();
  }

  @override
  void didUpdateWidget(covariant RspamdProfileCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.accountEmail != widget.accountEmail ||
        oldWidget.profile['low_score'] != widget.profile['low_score'] ||
        oldWidget.profile['high_score'] != widget.profile['high_score'] ||
        oldWidget.profile['is_custom'] != widget.profile['is_custom']) {
      _syncDraftFromProfile();
    }
  }

  @override
  void dispose() {
    _policyCtrl.dispose();
    super.dispose();
  }

  List<_SpamPreset> _presets(double defLow, double defHigh) => [
        const _SpamPreset(
          id: 'permissive',
          label: 'Permissive',
          subtitle: '10.0 / 20.0 • Fewer false positives',
          low: 10.0,
          high: 20.0,
        ),
        _SpamPreset(
          id: 'default',
          label: 'Server Default',
          subtitle: '${defLow.toStringAsFixed(1)} / ${defHigh.toStringAsFixed(1)} • Balanced',
          isDefault: true,
          low: defLow,
          high: defHigh,
        ),
        const _SpamPreset(
          id: 'strict',
          label: 'Strict',
          subtitle: '5.0 / 11.0 • Cleaner inbox',
          low: 5.0,
          high: 11.0,
        ),
        const _SpamPreset(
          id: 'maximum',
          label: 'Maximum',
          subtitle: '3.5 / 8.0 • Aggressive defense',
          low: 3.5,
          high: 8.0,
        ),
      ];

  String _activePresetId(double defLow, double defHigh) {
    if (_draftUseDefault) return 'default';
    for (final p in _presets(defLow, defHigh)) {
      if (p.isDefault) continue;
      if ((_draftLow - p.low!).abs() < 0.05 && (_draftHigh - p.high!).abs() < 0.05) {
        return p.id;
      }
    }
    return 'custom';
  }

  Future<void> _submitPolicy({required bool isBlacklist}) async {
    final raw = _policyCtrl.text.trim().toLowerCase();
    if (raw.isEmpty) return;
    await widget.onAddPolicy(isBlacklist: isBlacklist, pattern: raw);
    if (mounted) {
      _policyCtrl.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    final palette = MailMasterTheme.paletteOf(context);
    final defLow = _numField(widget.profile, 'default_low_score', 8.0);
    final defHigh = _numField(widget.profile, 'default_high_score', 15.0);
    final defGrey = _numField(widget.profile, 'default_greylist_score', (defLow - 1.0).clamp(0.0, 25.0));
    final greylist = _draftUseDefault ? defGrey : (_draftLow - 1.0).clamp(0.0, 25.0);

    final canEditScore = widget.profile['can_edit_spam_score'] != false;
    final canEditPolicy = widget.profile['can_edit_policy'] != false;
    final canEditQCat = widget.profile['can_edit_quarantine_category'] != false;
    final canEditQNotif = widget.profile['can_edit_quarantine_notification'] != false;

    final qCategory = (widget.profile['quarantine_category'] ?? 'reject').toString();
    final qNotif = (widget.profile['quarantine_notification'] ?? 'never').toString();

    final presets = _presets(defLow, defHigh);
    final activePreset = _activePresetId(defLow, defHigh);
    final allowList = widget.policies.where((p) => p['is_blacklist'] != true).toList();
    final blockList = widget.policies.where((p) => p['is_blacklist'] == true).toList();

    final barMax = (_draftHigh + 5.0).clamp(20.0, 35.0);
    final greenFlex = (_draftLow / barMax * 100).round().clamp(5, 85);
    final amberFlex = ((_draftHigh - _draftLow) / barMax * 100).round().clamp(5, 85);
    final redFlex = (100 - greenFlex - amberFlex).clamp(5, 85);

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Icon(Icons.tune_rounded, color: palette.accent),
                Text(
                  'Per-Account Rspamd Spam Profile',
                  style: TextStyle(
                    fontWeight: FontWeight.bold,
                    fontSize: 15.5,
                    color: palette.textPrimary,
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: palette.surfaceElevated,
                    borderRadius: BorderRadius.circular(6),
                    border: Border.all(color: palette.border),
                  ),
                  child: Text(
                    widget.accountEmail,
                    style: TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 11.5,
                      color: palette.textSecondary,
                    ),
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: (_draftUseDefault ? MailMasterTheme.safeGreen : palette.accent)
                        .withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(6),
                    border: Border.all(
                      color: (_draftUseDefault ? MailMasterTheme.safeGreen : palette.accent)
                          .withValues(alpha: 0.45),
                    ),
                  ),
                  child: Text(
                    _draftUseDefault ? 'Server Default' : 'Custom Thresholds',
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                      color: _draftUseDefault ? MailMasterTheme.safeGreen : palette.accent,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              'Tune how aggressively Rspamd filters mail for ${widget.accountEmail} and all of its aliases without affecting other users on the server.',
              style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
            ),
            const SizedBox(height: 12),

            // 1. Strictness Presets
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: presets.map((p) {
                final selected = activePreset == p.id;
                return ChoiceChip(
                  key: Key('rspamd_preset_${p.id}'),
                  selected: selected,
                  label: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        p.label,
                        style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 12.5),
                      ),
                      Text(
                        p.subtitle,
                        style: TextStyle(fontSize: 10.5, color: palette.textSecondary),
                      ),
                    ],
                  ),
                  onSelected: (!canEditScore || widget.saving)
                      ? null
                      : (_) {
                          setState(() {
                            _draftUseDefault = p.isDefault;
                            _draftLow = (p.low ?? defLow).clamp(_sliderMinLow, _sliderMaxLow);
                            _draftHigh = (p.high ?? defHigh)
                                .clamp((_draftLow + 1.0).clamp(_sliderMinHigh, _sliderMaxHigh), _sliderMaxHigh);
                            _dirty = true;
                          });
                        },
                );
              }).toList(),
            ),
            const SizedBox(height: 14),

            // 2. 3-Zone Visual Score Bar
            ClipRRect(
              borderRadius: BorderRadius.circular(6),
              child: SizedBox(
                height: 14,
                child: Row(
                  children: [
                    Expanded(flex: greenFlex, child: Container(color: MailMasterTheme.safeGreen)),
                    Expanded(flex: amberFlex, child: Container(color: MailMasterTheme.warnAmber)),
                    Expanded(flex: redFlex, child: Container(color: MailMasterTheme.criticalRed)),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 14,
              runSpacing: 6,
              children: [
                _zoneLegend(
                  MailMasterTheme.safeGreen,
                  'Clean Inbox: < ${_draftLow.toStringAsFixed(1)}',
                ),
                _zoneLegend(
                  MailMasterTheme.warnAmber,
                  'Mark Spam / Junk: ${_draftLow.toStringAsFixed(1)} – ${_draftHigh.toStringAsFixed(1)}',
                ),
                _zoneLegend(
                  MailMasterTheme.criticalRed,
                  'Reject / Quarantine: >= ${_draftHigh.toStringAsFixed(1)}',
                ),
                _zoneLegend(
                  palette.textMuted,
                  'Greylist: >= ${greylist.toStringAsFixed(1)}',
                ),
              ],
            ),
            const SizedBox(height: 12),

            // 3. Fine-Tune Sliders
            Row(
              children: [
                SizedBox(
                  width: 195,
                  child: Text(
                    'Spam / Junk Threshold: ${_draftLow.toStringAsFixed(1)}',
                    style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600, color: palette.textPrimary),
                  ),
                ),
                Expanded(
                  child: Slider(
                    key: const Key('rspamd_low_slider'),
                    value: _draftLow,
                    min: _sliderMinLow,
                    max: _sliderMaxLow,
                    divisions: ((_sliderMaxLow - _sliderMinLow) * 2).round(),
                    label: _draftLow.toStringAsFixed(1),
                    onChanged: (!canEditScore || widget.saving)
                        ? null
                        : (v) {
                            final snapped = (v * 2).round() / 2.0;
                            setState(() {
                              _draftUseDefault = false;
                              _draftLow = snapped;
                              if (_draftHigh < snapped + 1.0) {
                                _draftHigh = (snapped + 1.0).clamp(_sliderMinHigh, _sliderMaxHigh);
                              }
                              _dirty = true;
                            });
                          },
                  ),
                ),
              ],
            ),
            Row(
              children: [
                SizedBox(
                  width: 195,
                  child: Text(
                    'Reject / Quarantine: ${_draftHigh.toStringAsFixed(1)}',
                    style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600, color: palette.textPrimary),
                  ),
                ),
                Expanded(
                  child: Slider(
                    key: const Key('rspamd_high_slider'),
                    value: _draftHigh,
                    min: _sliderMinHigh,
                    max: _sliderMaxHigh,
                    divisions: ((_sliderMaxHigh - _sliderMinHigh) * 2).round(),
                    label: _draftHigh.toStringAsFixed(1),
                    onChanged: (!canEditScore || widget.saving)
                        ? null
                        : (v) {
                            final snapped = (v * 2).round() / 2.0;
                            setState(() {
                              _draftUseDefault = false;
                              _draftHigh = snapped;
                              if (_draftLow > snapped - 1.0) {
                                _draftLow = (snapped - 1.0).clamp(_sliderMinLow, _sliderMaxLow);
                              }
                              _dirty = true;
                            });
                          },
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                FilledButton.icon(
                  key: const Key('rspamd_save_profile_btn'),
                  onPressed: (!canEditScore || widget.saving || !_dirty)
                      ? null
                      : () async {
                          await widget.onSaveScore(
                            useDefault: _draftUseDefault,
                            lowScore: _draftLow,
                            highScore: _draftHigh,
                          );
                          if (mounted) setState(() => _dirty = false);
                        },
                  icon: widget.saving
                      ? const SizedBox(
                          width: 14,
                          height: 14,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.save_rounded, size: 16),
                  label: Text(_draftUseDefault ? 'Apply Server Default' : 'Save Spam Profile'),
                ),
                OutlinedButton.icon(
                  key: const Key('rspamd_reset_default_btn'),
                  onPressed: (!canEditScore || widget.saving)
                      ? null
                      : () async {
                          setState(() {
                            _draftUseDefault = true;
                            _draftLow = defLow.clamp(_sliderMinLow, _sliderMaxLow);
                            _draftHigh = defHigh.clamp(_sliderMinHigh, _sliderMaxHigh);
                            _dirty = false;
                          });
                          await widget.onSaveScore(
                            useDefault: true,
                            lowScore: defLow,
                            highScore: defHigh,
                          );
                        },
                  icon: const Icon(Icons.restart_alt_rounded, size: 16),
                  label: const Text('Reset to Server Default'),
                ),
                if (!canEditScore)
                  Text(
                    'Disabled by server mailbox ACL',
                    style: TextStyle(fontSize: 12, color: palette.textMuted),
                  ),
              ],
            ),

            const Divider(height: 24),

            // 4. Quarantine Capture & Digest Settings
            Wrap(
              spacing: 24,
              runSpacing: 12,
              children: [
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Quarantine Capture Mode',
                      style: TextStyle(fontWeight: FontWeight.bold, fontSize: 13, color: palette.textPrimary),
                    ),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        for (final opt in const [
                          ('reject', 'Rejected Only'),
                          ('add_header', 'Flagged Spam'),
                          ('all', 'All Spam + Rejected'),
                        ])
                          ChoiceChip(
                            key: Key('quarantine_cat_${opt.$1}'),
                            label: Text(opt.$2, style: const TextStyle(fontSize: 12)),
                            selected: qCategory == opt.$1,
                            onSelected: (!canEditQCat || widget.saving)
                                ? null
                                : (_) => widget.onSaveQuarantine(category: opt.$1),
                          ),
                      ],
                    ),
                  ],
                ),
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Quarantine Digest Email',
                      style: TextStyle(fontWeight: FontWeight.bold, fontSize: 13, color: palette.textPrimary),
                    ),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        for (final opt in const [
                          ('never', 'Never'),
                          ('hourly', 'Hourly'),
                          ('daily', 'Daily'),
                          ('weekly', 'Weekly'),
                        ])
                          ChoiceChip(
                            key: Key('quarantine_notif_${opt.$1}'),
                            label: Text(opt.$2, style: const TextStyle(fontSize: 12)),
                            selected: qNotif == opt.$1,
                            onSelected: (!canEditQNotif || widget.saving)
                                ? null
                                : (_) => widget.onSaveQuarantine(notification: opt.$1),
                          ),
                      ],
                    ),
                  ],
                ),
              ],
            ),

            const Divider(height: 24),

            // 5. Per-Account Sender / Domain Allowlist & Blocklist
            Text(
              'Per-Account Allowlist & Blocklist',
              style: TextStyle(fontWeight: FontWeight.bold, fontSize: 13.5, color: palette.textPrimary),
            ),
            const SizedBox(height: 4),
            Text(
              'Add an exact email (friend@domain.com) or domain wildcard (*@domain.com). Allow adds -999 score; Block adds +999 score.',
              style: TextStyle(fontSize: 12, color: palette.textSecondary),
            ),
            const SizedBox(height: 8),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('rspamd_policy_input'),
                    controller: _policyCtrl,
                    enabled: canEditPolicy && !widget.saving,
                    decoration: const InputDecoration(
                      isDense: true,
                      labelText: 'Sender or Domain Pattern',
                      hintText: '*@example.com or sender@example.com',
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton.tonalIcon(
                  key: const Key('rspamd_policy_allow_btn'),
                  onPressed: (!canEditPolicy || widget.saving)
                      ? null
                      : () => _submitPolicy(isBlacklist: false),
                  icon: const Icon(Icons.check_circle_outline, size: 16, color: MailMasterTheme.safeGreen),
                  label: const Text('Allow'),
                ),
                const SizedBox(width: 6),
                FilledButton.tonalIcon(
                  key: const Key('rspamd_policy_block_btn'),
                  onPressed: (!canEditPolicy || widget.saving)
                      ? null
                      : () => _submitPolicy(isBlacklist: true),
                  icon: const Icon(Icons.block_rounded, size: 16, color: MailMasterTheme.criticalRed),
                  label: const Text('Block'),
                ),
              ],
            ),
            const SizedBox(height: 10),
            if (allowList.isEmpty && blockList.isEmpty)
              Text(
                'No custom allowlist or blocklist rules configured for this mailbox yet.',
                style: TextStyle(fontSize: 12, color: palette.textMuted),
              )
            else ...[
              if (allowList.isNotEmpty) ...[
                Text(
                  'Allowed (${allowList.length})',
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: MailMasterTheme.safeGreen,
                  ),
                ),
                const SizedBox(height: 4),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: allowList.map((e) => _policyChip(e, isBlacklist: false, palette: palette)).toList(),
                ),
                const SizedBox(height: 8),
              ],
              if (blockList.isNotEmpty) ...[
                Text(
                  'Blocked (${blockList.length})',
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: MailMasterTheme.criticalRed,
                  ),
                ),
                const SizedBox(height: 4),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: blockList.map((e) => _policyChip(e, isBlacklist: true, palette: palette)).toList(),
                ),
              ],
            ],
          ],
        ),
      ),
    );
  }

  Widget _policyChip(
    Map<String, dynamic> entry, {
    required bool isBlacklist,
    required MailMasterPalette palette,
  }) {
    final val = (entry['value'] ?? '').toString();
    final prefid = (entry['prefid'] as num?)?.toInt() ?? 0;
    final inherited = entry['is_domain_inherited'] == true;
    final color = isBlacklist ? MailMasterTheme.criticalRed : MailMasterTheme.safeGreen;
    return InputChip(
      label: Text(
        inherited ? '$val (domain)' : val,
        style: TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: palette.textPrimary),
      ),
      avatar: Icon(
        isBlacklist ? Icons.block_rounded : Icons.check_circle_outline,
        size: 15,
        color: color,
      ),
      backgroundColor: color.withValues(alpha: 0.1),
      side: BorderSide(color: color.withValues(alpha: 0.35)),
      onDeleted: (inherited || widget.saving || prefid <= 0)
          ? null
          : () => widget.onDeletePolicy(prefid),
      deleteButtonTooltipMessage: 'Remove rule',
    );
  }

  Widget _zoneLegend(Color color, String label) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 9,
          height: 9,
          decoration: BoxDecoration(color: color, borderRadius: BorderRadius.circular(2)),
        ),
        const SizedBox(width: 5),
        Text(label, style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5)),
      ],
    );
  }
}
