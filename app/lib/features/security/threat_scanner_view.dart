import 'dart:async';

import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;

/// Full-Account Security Threat Scanner.
///
/// Replaces the static demo Threat Lab with a real live scanner capable of auditing
/// every message across all folders on the active account (Smart Hybrid header +
/// automatic deep body/link/attachment inspection of flagged hits, or Deep Full-Body).
class ThreatScannerView extends StatefulWidget {
  const ThreatScannerView({
    super.key,
    required this.account,
    required this.folders,
    required this.activeFolderImapName,
    required this.onInspectMessage,
    required this.onReportSpamIds,
    required this.onDeleteIds,
  });

  final rust_api.AccountDto? account;
  final List<rust_api.FolderDto> folders;
  final String activeFolderImapName;
  final Future<void> Function(rust_api.AccountThreatHitDto hit) onInspectMessage;
  final Future<void> Function(List<String> messageIds) onReportSpamIds;
  final Future<void> Function(List<String> messageIds) onDeleteIds;

  @override
  State<ThreatScannerView> createState() => _ThreatScannerViewState();
}

class _ThreatScannerViewState extends State<ThreatScannerView> {
  StreamSubscription<rust_api.ThreatScanEventDto>? _scanSub;

  bool _loadingCached = false;
  bool _scanning = false;
  bool _busyAction = false;

  // Scan configuration
  bool _scanAllFolders = true;
  bool _includeJunkAndTrash = false;
  int _windowDays = 0; // 0 = Every Message (All Time)
  bool _deepBodyScan = false; // false = Smart Hybrid (all headers + auto deep on flagged)

  // Live progress metrics
  String? _statusText;
  String? _currentFolder;
  int _foldersDone = 0;
  int _foldersTotal = 0;
  int _scannedCount = 0;
  int _totalDiscovered = 0;
  int _criticalCount = 0;
  int _highCount = 0;
  int _mediumCount = 0;
  int _safeLowCount = 0;

  // Results & selection
  String _severityFilter = 'all'; // 'all' | 'critical' | 'high' | 'medium'
  final Map<String, rust_api.AccountThreatHitDto> _hitsById = {};
  final Set<String> _selectedIds = {};

  @override
  void initState() {
    super.initState();
    _loadCachedThreats();
  }

  @override
  void didUpdateWidget(covariant ThreatScannerView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.account?.id != widget.account?.id) {
      _stopScan();
      _hitsById.clear();
      _selectedIds.clear();
      _loadCachedThreats();
    }
  }

  @override
  void dispose() {
    _scanSub?.cancel();
    super.dispose();
  }

  Future<void> _loadCachedThreats() async {
    final acc = widget.account;
    if (acc == null) return;
    setState(() => _loadingCached = true);
    try {
      final cached = await rust_api.listAccountThreats(
        accountId: acc.id,
        includeJunkAndTrash: _includeJunkAndTrash,
        limit: 500,
      );
      if (!mounted) return;
      setState(() {
        _hitsById
          ..clear()
          ..addEntries(cached.map((h) => MapEntry(h.messageId, h)));
        _selectedIds.removeWhere((id) => !_hitsById.containsKey(id));
        _recomputeCountsFromHits();
        _loadingCached = false;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() => _loadingCached = false);
    }
  }

  void _recomputeCountsFromHits() {
    if (_scanning) return;
    int crit = 0, high = 0, med = 0;
    for (final h in _hitsById.values) {
      switch (h.threatLevel.toLowerCase()) {
        case 'critical':
          crit++;
          break;
        case 'high':
          high++;
          break;
        case 'medium':
          med++;
          break;
      }
    }
    _criticalCount = crit;
    _highCount = high;
    _mediumCount = med;
  }

  Future<void> _startScan() async {
    final acc = widget.account;
    if (acc == null) return;
    await _scanSub?.cancel();

    setState(() {
      _scanning = true;
      _statusText = 'Initializing full-account threat scan…';
      _currentFolder = null;
      _foldersDone = 0;
      _foldersTotal = 0;
      _scannedCount = 0;
      _totalDiscovered = 0;
      _criticalCount = 0;
      _highCount = 0;
      _mediumCount = 0;
      _safeLowCount = 0;
      _hitsById.clear();
      _selectedIds.clear();
    });

    final stream = rust_api.streamScanAccountThreats(
      accountId: acc.id,
      singleFolder: _scanAllFolders ? null : widget.activeFolderImapName,
      includeJunkAndTrash: _includeJunkAndTrash,
      windowDays: _windowDays,
      deepBodyScan: _deepBodyScan,
    );

    _scanSub = stream.listen(
      (ev) {
        if (!mounted) return;
        setState(() {
          if (ev.statusText != null) _statusText = ev.statusText;
          if (ev.currentFolder != null) _currentFolder = ev.currentFolder;
          _foldersDone = ev.foldersDone;
          _foldersTotal = ev.foldersTotal;
          _scannedCount = ev.scannedCount;
          _totalDiscovered = ev.totalDiscovered;
          _criticalCount = ev.criticalCount;
          _highCount = ev.highCount;
          _mediumCount = ev.mediumCount;
          _safeLowCount = ev.safeLowCount;

          if (ev.hit != null) {
            final hit = ev.hit!;
            if (hit.threatLevel == 'critical' ||
                hit.threatLevel == 'high' ||
                hit.threatLevel == 'medium') {
              _hitsById[hit.messageId] = hit;
            } else {
              _hitsById.remove(hit.messageId);
              _selectedIds.remove(hit.messageId);
            }
          }
          if (ev.eventKind == 'done' || ev.eventKind == 'error') {
            _scanning = false;
          }
        });
        if (ev.eventKind == 'error' && ev.statusText != null && mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              backgroundColor: MailMasterTheme.criticalRed,
              content: Text('Threat scan error: ${ev.statusText!}'),
            ),
          );
        }
      },
      onError: (Object err) {
        if (!mounted) return;
        setState(() {
          _scanning = false;
          _statusText = 'Scan stopped: $err';
        });
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            backgroundColor: MailMasterTheme.criticalRed,
            content: Text('Threat scan failed: $err'),
          ),
        );
      },
      onDone: () {
        if (!mounted) return;
        if (_scanning) {
          setState(() => _scanning = false);
        }
      },
    );
  }

  Future<void> _stopScan() async {
    await _scanSub?.cancel();
    _scanSub = null;
    if (!mounted) return;
    setState(() {
      if (_scanning) {
        _scanning = false;
        _statusText = 'Scan stopped after $_scannedCount message(s).';
      }
    });
  }

  List<rust_api.AccountThreatHitDto> get _sortedVisibleHits {
    final list = _hitsById.values.where((h) {
      if (_severityFilter == 'all') return true;
      return h.threatLevel.toLowerCase() == _severityFilter;
    }).toList();
    int rank(String lvl) {
      switch (lvl.toLowerCase()) {
        case 'critical':
          return 0;
        case 'high':
          return 1;
        case 'medium':
          return 2;
        default:
          return 3;
      }
    }

    list.sort((a, b) {
      final r = rank(a.threatLevel).compareTo(rank(b.threatLevel));
      if (r != 0) return r;
      return b.dateUnix.compareTo(a.dateUnix);
    });
    return list;
  }

  Future<void> _handleSpam(List<String> ids) async {
    if (ids.isEmpty || _busyAction) return;
    setState(() => _busyAction = true);
    try {
      await widget.onReportSpamIds(ids);
      if (!mounted) return;
      setState(() {
        if (!_includeJunkAndTrash) {
          for (final id in ids) {
            _hitsById.remove(id);
            _selectedIds.remove(id);
          }
          _recomputeCountsFromHits();
        } else {
          _selectedIds.removeAll(ids);
        }
      });
    } finally {
      if (mounted) setState(() => _busyAction = false);
    }
  }

  Future<void> _handleDelete(List<String> ids) async {
    if (ids.isEmpty || _busyAction) return;
    setState(() => _busyAction = true);
    try {
      await widget.onDeleteIds(ids);
      if (!mounted) return;
      setState(() {
        for (final id in ids) {
          _hitsById.remove(id);
          _selectedIds.remove(id);
        }
        _recomputeCountsFromHits();
      });
    } finally {
      if (mounted) setState(() => _busyAction = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final palette = MailMasterTheme.paletteOf(context);
    final acc = widget.account;

    if (acc == null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.radar_rounded, size: 52, color: palette.textMuted),
              const SizedBox(height: 12),
              Text(
                'Connect an account to run a full-account Threat Scan',
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600, color: palette.textPrimary),
              ),
            ],
          ),
        ),
      );
    }

    final visible = _sortedVisibleHits;
    final progressValue = (_scanning && _totalDiscovered > 0)
        ? (_scannedCount / _totalDiscovered).clamp(0.0, 1.0)
        : null;

    return Align(
      alignment: Alignment.topCenter,
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 1080),
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(18, 16, 18, 10),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(Icons.radar_rounded, color: palette.accent, size: 24),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Account Threat Scanner',
                              style: TextStyle(
                                fontSize: 19,
                                fontWeight: FontWeight.w700,
                                color: palette.textPrimary,
                              ),
                            ),
                            Text(
                              'Audit every message on ${acc.email} for phishing, spoofing, homographs, deceptive links, and hostile attachments.',
                              style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 10),
                      if (_scanning)
                        FilledButton.icon(
                          style: FilledButton.styleFrom(backgroundColor: MailMasterTheme.criticalRed),
                          onPressed: _stopScan,
                          icon: const Icon(Icons.stop_rounded, size: 18),
                          label: const Text('Stop Scan'),
                        )
                      else
                        FilledButton.icon(
                          onPressed: _startScan,
                          icon: const Icon(Icons.security_rounded, size: 18),
                          label: Text(_scanAllFolders ? 'Scan Entire Account' : 'Scan ${widget.activeFolderImapName}'),
                        ),
                    ],
                  ),
                  const SizedBox(height: 12),

                  // Scan Configuration Controls
                  Card(
                    margin: EdgeInsets.zero,
                    child: Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                      child: Wrap(
                        spacing: 14,
                        runSpacing: 10,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          SegmentedButton<bool>(
                            style: const ButtonStyle(visualDensity: VisualDensity.compact),
                            segments: [
                              const ButtonSegment(value: true, label: Text('All Folders')),
                              ButtonSegment(
                                value: false,
                                label: Text(widget.activeFolderImapName),
                              ),
                            ],
                            selected: {_scanAllFolders},
                            onSelectionChanged: _scanning
                                ? null
                                : (s) => setState(() => _scanAllFolders = s.first),
                          ),
                          DropdownButton<int>(
                            isDense: true,
                            value: _windowDays,
                            items: const [
                              DropdownMenuItem(value: 0, child: Text('Every Message (All Time)')),
                              DropdownMenuItem(value: 365, child: Text('Last 1 Year')),
                              DropdownMenuItem(value: 90, child: Text('Last 90 Days')),
                              DropdownMenuItem(value: 30, child: Text('Last 30 Days')),
                            ],
                            onChanged: _scanning
                                ? null
                                : (v) {
                                    if (v != null) setState(() => _windowDays = v);
                                  },
                          ),
                          SegmentedButton<bool>(
                            style: const ButtonStyle(visualDensity: VisualDensity.compact),
                            segments: const [
                              ButtonSegment(value: false, label: Text('Smart Hybrid')),
                              ButtonSegment(value: true, label: Text('Deep Full-Body')),
                            ],
                            selected: {_deepBodyScan},
                            onSelectionChanged: _scanning
                                ? null
                                : (s) => setState(() => _deepBodyScan = s.first),
                          ),
                          Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Switch(
                                value: _includeJunkAndTrash,
                                onChanged: _scanning
                                    ? null
                                    : (v) {
                                        setState(() => _includeJunkAndTrash = v);
                                        _loadCachedThreats();
                                      },
                              ),
                              Text(
                                'Include Junk & Trash',
                                style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),

                  // Progress & Live Severity KPIs
                  if (_scanning || _statusText != null) ...[
                    if (_scanning) LinearProgressIndicator(value: progressValue, minHeight: 3),
                    const SizedBox(height: 6),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            _statusText ?? '',
                            style: TextStyle(
                              fontSize: 12,
                              fontFamily: 'monospace',
                              color: palette.textSecondary,
                            ),
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                        if (_currentFolder != null && _foldersTotal > 0)
                          Text(
                            'Folder $_foldersDone/$_foldersTotal • $_scannedCount/${_totalDiscovered > 0 ? _totalDiscovered : _scannedCount}',
                            style: TextStyle(fontSize: 11.5, fontFamily: 'monospace', color: palette.accent),
                          ),
                      ],
                    ),
                    const SizedBox(height: 8),
                  ],

                  // Severity Filter & Bulk Action Row
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      _severityFilterChip(
                        'All Threats (${_hitsById.length})',
                        'all',
                        palette.accent,
                      ),
                      _severityFilterChip(
                        'Critical ($_criticalCount)',
                        'critical',
                        MailMasterTheme.criticalRed,
                      ),
                      _severityFilterChip(
                        'High ($_highCount)',
                        'high',
                        MailMasterTheme.highOrange,
                      ),
                      _severityFilterChip(
                        'Medium ($_mediumCount)',
                        'medium',
                        MailMasterTheme.warnAmber,
                      ),
                      if (_scannedCount > 0)
                        Chip(
                          visualDensity: VisualDensity.compact,
                          label: Text(
                            'Clean/Low: $_safeLowCount',
                            style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.safeGreen),
                          ),
                        ),
                      if (visible.isNotEmpty) ...[
                        const SizedBox(width: 8),
                        ActionChip(
                          visualDensity: VisualDensity.compact,
                          avatar: Icon(
                            _selectedIds.length == visible.length
                                ? Icons.deselect_outlined
                                : Icons.select_all_rounded,
                            size: 15,
                          ),
                          label: Text(
                            _selectedIds.length == visible.length ? 'Clear Selection' : 'Select All',
                            style: const TextStyle(fontSize: 11.5),
                          ),
                          onPressed: () {
                            setState(() {
                              if (_selectedIds.length == visible.length) {
                                _selectedIds.clear();
                              } else {
                                _selectedIds
                                  ..clear()
                                  ..addAll(visible.map((e) => e.messageId));
                              }
                            });
                          },
                        ),
                      ],
                      if (_selectedIds.isNotEmpty) ...[
                        FilledButton.tonalIcon(
                          style: FilledButton.styleFrom(visualDensity: VisualDensity.compact),
                          onPressed: _busyAction ? null : () => _handleSpam(_selectedIds.toList()),
                          icon: const Icon(Icons.report_gmailerrorred_rounded, size: 15),
                          label: Text('Spam (${_selectedIds.length})'),
                        ),
                        OutlinedButton.icon(
                          style: OutlinedButton.styleFrom(
                            visualDensity: VisualDensity.compact,
                            foregroundColor: MailMasterTheme.criticalRed,
                          ),
                          onPressed: _busyAction ? null : () => _handleDelete(_selectedIds.toList()),
                          icon: const Icon(Icons.delete_outline, size: 15),
                          label: Text('Delete (${_selectedIds.length})'),
                        ),
                      ],
                    ],
                  ),
                ],
              ),
            ),
            Divider(height: 1, color: palette.border),

            // Threat Results List
            Expanded(
              child: _loadingCached
                  ? const Center(child: CircularProgressIndicator())
                  : visible.isEmpty
                      ? Center(
                          child: Padding(
                            padding: const EdgeInsets.all(24),
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Icon(
                                  Icons.verified_user_rounded,
                                  size: 52,
                                  color: MailMasterTheme.safeGreen.withValues(alpha: 0.8),
                                ),
                                const SizedBox(height: 10),
                                Text(
                                  _scanning
                                      ? 'Scanning account messages… no threats matched this filter yet.'
                                      : 'No flagged threats found in this view.',
                                  style: TextStyle(
                                    fontSize: 15,
                                    fontWeight: FontWeight.w600,
                                    color: palette.textPrimary,
                                  ),
                                ),
                                const SizedBox(height: 6),
                                Text(
                                  'Click "Scan Entire Account" above to audit every message across your folders.',
                                  style: TextStyle(fontSize: 12.5, color: palette.textSecondary),
                                ),
                              ],
                            ),
                          ),
                        )
                      : ListView.separated(
                          padding: const EdgeInsets.all(16),
                          itemCount: visible.length,
                          separatorBuilder: (_, _) => const SizedBox(height: 10),
                          itemBuilder: (context, idx) => _buildHitCard(visible[idx], palette),
                        ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _severityFilterChip(String label, String key, Color color) {
    final selected = _severityFilter == key;
    return ChoiceChip(
      visualDensity: VisualDensity.compact,
      selected: selected,
      onSelected: (_) => setState(() => _severityFilter = key),
      label: Text(
        label,
        style: TextStyle(
          fontSize: 11.5,
          fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
          color: selected ? color : null,
        ),
      ),
    );
  }

  Widget _buildHitCard(rust_api.AccountThreatHitDto hit, MailMasterPalette palette) {
    final color = MailMasterTheme.threatColor(hit.threatLevel);
    final selected = _selectedIds.contains(hit.messageId);
    final dt = DateTime.fromMillisecondsSinceEpoch(hit.dateUnix.toInt() * 1000);
    final dateStr = hit.dateUnix > 0 ? DateFormat('MMM d, yyyy • HH:mm').format(dt) : 'Unknown date';
    final sender = hit.fromDisplay.trim().isNotEmpty &&
            hit.fromDisplay.toLowerCase() != hit.fromAddress.toLowerCase()
        ? '${hit.fromDisplay} <${hit.fromAddress}>'
        : hit.fromAddress;

    return Card(
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(
          color: selected ? palette.accent : color.withValues(alpha: 0.45),
          width: selected ? 1.8 : 1,
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Checkbox(
                  visualDensity: VisualDensity.compact,
                  value: selected,
                  onChanged: (v) {
                    setState(() {
                      if (v == true) {
                        _selectedIds.add(hit.messageId);
                      } else {
                        _selectedIds.remove(hit.messageId);
                      }
                    });
                  },
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                  decoration: BoxDecoration(
                    color: color.withValues(alpha: 0.16),
                    borderRadius: BorderRadius.circular(5),
                    border: Border.all(color: color.withValues(alpha: 0.5)),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(MailMasterTheme.threatIcon(hit.threatLevel), size: 13, color: color),
                      const SizedBox(width: 4),
                      Text(
                        hit.threatLevel.toUpperCase(),
                        style: TextStyle(
                          fontSize: 10.5,
                          fontWeight: FontWeight.w800,
                          fontFamily: 'monospace',
                          color: color,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                  decoration: BoxDecoration(
                    color: palette.surfaceElevated,
                    borderRadius: BorderRadius.circular(5),
                    border: Border.all(color: palette.border),
                  ),
                  child: Text(
                    hit.folderDisplayName,
                    style: TextStyle(fontSize: 11, fontFamily: 'monospace', color: palette.textSecondary),
                  ),
                ),
                if (hit.isDeepScanned) ...[
                  const SizedBox(width: 6),
                  Text(
                    'Deep',
                    style: TextStyle(fontSize: 10.5, color: palette.accent, fontWeight: FontWeight.w600),
                  ),
                ],
                if (hit.rspamdScore != null) ...[
                  const SizedBox(width: 8),
                  Text(
                    'Rspamd ${hit.rspamdScore!.toStringAsFixed(1)}',
                    style: TextStyle(fontSize: 11, fontFamily: 'monospace', color: palette.textMuted),
                  ),
                ],
                const Spacer(),
                Text(dateStr, style: TextStyle(fontSize: 11.5, color: palette.textMuted)),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              hit.subject.isEmpty ? '(No Subject)' : hit.subject,
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w700,
                color: palette.textPrimary,
              ),
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
            ),
            const SizedBox(height: 2),
            Text(
              sender,
              style: TextStyle(fontSize: 12, fontFamily: 'monospace', color: palette.accent),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
            if (hit.findingTitles.isNotEmpty) ...[
              const SizedBox(height: 8),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: hit.findingTitles
                    .map(
                      (title) => Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                        decoration: BoxDecoration(
                          color: color.withValues(alpha: 0.1),
                          borderRadius: BorderRadius.circular(6),
                        ),
                        child: Text(
                          title,
                          style: TextStyle(fontSize: 11.5, color: palette.textPrimary),
                        ),
                      ),
                    )
                    .toList(),
              ),
            ],
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                FilledButton.tonalIcon(
                  style: FilledButton.styleFrom(visualDensity: VisualDensity.compact),
                  onPressed: () => widget.onInspectMessage(hit),
                  icon: const Icon(Icons.visibility_outlined, size: 15),
                  label: const Text('Inspect'),
                ),
                OutlinedButton.icon(
                  style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                  onPressed: _busyAction ? null : () => _handleSpam([hit.messageId]),
                  icon: const Icon(
                    Icons.report_gmailerrorred_rounded,
                    size: 15,
                    color: MailMasterTheme.warnAmber,
                  ),
                  label: const Text('Report Spam'),
                ),
                OutlinedButton.icon(
                  style: OutlinedButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    foregroundColor: MailMasterTheme.criticalRed,
                  ),
                  onPressed: _busyAction ? null : () => _handleDelete([hit.messageId]),
                  icon: const Icon(Icons.delete_outline, size: 15),
                  label: const Text('Delete'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
