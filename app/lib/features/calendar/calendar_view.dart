import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/theme.dart';
import '../../src/rust/api.dart' as rust_api;
import '../mail/link_interstitial_dialog.dart';

/// Encrypted Zero-WebView Calendar Manager backed by SQLCipher 4 + CalDAV (OAuth2 Bearer / Basic).
///
/// Security invariants:
/// - All calendar data stored encrypted in SQLCipher 4 (never dumped to shared OS calendar providers).
/// - All meeting URLs (Zoom/Teams/Meet/etc.) route through `LinkInterstitialDialog`.
/// - Bounded RRULE expansion handled in Rust (`core-protocols`).
class CalendarView extends StatefulWidget {
  final rust_api.AccountDto? account;

  const CalendarView({super.key, required this.account});

  @override
  State<CalendarView> createState() => _CalendarViewState();
}

class _CalendarViewState extends State<CalendarView> {
  DateTime _focusedMonth = DateTime(DateTime.now().year, DateTime.now().month, 1);
  DateTime _selectedDay = DateTime(DateTime.now().year, DateTime.now().month, DateTime.now().day);
  List<rust_api.CalendarDto> _calendars = [];
  List<rust_api.CalendarEventDto> _events = [];
  bool _agendaOnly = false;
  bool _trayExpanded = false;
  bool _loading = false;
  bool _syncing = false;
  String? _statusText;
  String? _error;

  @override
  void initState() {
    super.initState();
    _loadMonthEvents();
  }

  @override
  void didUpdateWidget(covariant CalendarView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.account?.id != widget.account?.id) {
      _statusText = null;
      _error = null;
      _loadMonthEvents();
    }
  }

  Future<void> _loadMonthEvents() async {
    final acc = widget.account;
    if (acc == null) {
      setState(() {
        _calendars = [];
        _events = [];
        _loading = false;
      });
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final cals = await rust_api.listAccountCalendars(accountId: acc.id);
      final winStart = DateTime(_focusedMonth.year, _focusedMonth.month, 1)
          .subtract(const Duration(days: 7));
      final winEnd = DateTime(_focusedMonth.year, _focusedMonth.month + 2, 1);
      final evts = await rust_api.listCalendarEvents(
        accountId: acc.id,
        windowStartUnix: winStart.millisecondsSinceEpoch ~/ 1000,
        windowEndUnix: winEnd.millisecondsSinceEpoch ~/ 1000,
      );
      if (!mounted) return;
      setState(() {
        _calendars = cals;
        _events = evts;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  Future<void> _syncNow() async {
    final acc = widget.account;
    if (acc == null || _syncing) return;
    setState(() {
      _syncing = true;
      _error = null;
      _statusText = 'Syncing CalDAV calendars via OAuth2…';
    });
    try {
      final res = await rust_api.syncAccountCalendars(accountId: acc.id);
      if (!mounted) return;
      setState(() {
        _syncing = false;
        _statusText = res.note;
      });
      await _loadMonthEvents();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _syncing = false;
        _error = e.toString();
        _statusText = null;
      });
    }
  }

  List<rust_api.CalendarEventDto> _eventsForDay(DateTime day) {
    final dayStart = DateTime(day.year, day.month, day.day).millisecondsSinceEpoch ~/ 1000;
    final dayEnd = dayStart + 86400;
    return _events.where((e) => e.endUnix > dayStart && e.startUnix < dayEnd).toList();
  }

  Future<void> _deleteEvent(rust_api.CalendarEventDto ev) async {
    final acc = widget.account;
    if (acc == null) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: MailMasterTheme.surfaceDark,
        title: const Text('Delete Event?'),
        content: Text('Delete "${ev.summary}" from your encrypted vault and CalDAV server?'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: MailMasterTheme.criticalRed),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await rust_api.deleteCalendarEvent(accountId: acc.id, eventId: ev.id);
      await _loadMonthEvents();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(backgroundColor: MailMasterTheme.criticalRed, content: Text('Delete failed: $e')),
      );
    }
  }

  Future<void> _showEventDetails(rust_api.CalendarEventDto ev) async {
    final start = DateTime.fromMillisecondsSinceEpoch(ev.startUnix * 1000).toLocal();
    final end = DateTime.fromMillisecondsSinceEpoch(ev.endUnix * 1000).toLocal();
    final timeStr = ev.allDay
        ? '${DateFormat.yMMMEd().format(start)} (All Day)'
        : '${DateFormat.yMMMEd().format(start)}  ${DateFormat.jm().format(start)} – ${DateFormat.jm().format(end)}';

    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: MailMasterTheme.surfaceDark,
        title: Row(
          children: [
            const Icon(Icons.event_rounded, color: MailMasterTheme.accentCyan, size: 20),
            const SizedBox(width: 8),
            Expanded(child: Text(ev.summary, style: const TextStyle(fontSize: 17))),
          ],
        ),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 460),
          child: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(timeStr, style: const TextStyle(color: MailMasterTheme.accentCyan, fontWeight: FontWeight.w600)),
                const SizedBox(height: 6),
                Text(
                  'Calendar: ${ev.calendarName}${ev.rrule != null ? ' · Repeats (${ev.rrule})' : ''}',
                  style: const TextStyle(fontSize: 12, color: Colors.white60),
                ),
                if (ev.location.isNotEmpty) ...[
                  const SizedBox(height: 10),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Icon(Icons.location_on_outlined, size: 16, color: Colors.white54),
                      const SizedBox(width: 6),
                      Expanded(child: SelectableText(ev.location, style: const TextStyle(fontSize: 13))),
                    ],
                  ),
                ],
                if (ev.organizer != null && ev.organizer!.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  Text('Organizer: ${ev.organizer}', style: const TextStyle(fontSize: 12, color: Colors.white60)),
                ],
                if (ev.description.isNotEmpty) ...[
                  const SizedBox(height: 12),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: MailMasterTheme.surfaceElevated,
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: SelectableText(ev.description, style: const TextStyle(fontSize: 13, height: 1.45)),
                  ),
                ],
                if (ev.meetingUrls.isNotEmpty) ...[
                  const SizedBox(height: 12),
                  const Text(
                    'Protected Links (Inspected before opening):',
                    style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600, color: Colors.white70),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: ev.meetingUrls
                        .map(
                          (u) => ActionChip(
                            avatar: const Icon(Icons.shield_outlined, size: 15, color: MailMasterTheme.accentCyan),
                            label: Text(
                              Uri.tryParse(u)?.host ?? u,
                              style: const TextStyle(fontSize: 12),
                            ),
                            onPressed: () => LinkInterstitialDialog.inspectAndShow(
                              context,
                              visibleText: u,
                              rawHref: u,
                            ),
                          ),
                        )
                        .toList(),
                  ),
                ],
              ],
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () {
              Navigator.pop(ctx);
              _deleteEvent(ev);
            },
            style: TextButton.styleFrom(foregroundColor: MailMasterTheme.criticalRed),
            child: const Text('Delete'),
          ),
          TextButton(
            onPressed: () {
              Navigator.pop(ctx);
              _openEventEditor(existing: ev);
            },
            child: const Text('Edit'),
          ),
          FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
        ],
      ),
    );
  }

  Future<void> _openEventEditor({rust_api.CalendarEventDto? existing}) async {
    final acc = widget.account;
    if (acc == null) return;

    final initStart = existing != null
        ? DateTime.fromMillisecondsSinceEpoch(existing.startUnix * 1000).toLocal()
        : DateTime(_selectedDay.year, _selectedDay.month, _selectedDay.day, 9, 0);
    final initEnd = existing != null
        ? DateTime.fromMillisecondsSinceEpoch(existing.endUnix * 1000).toLocal()
        : initStart.add(const Duration(hours: 1));

    final summaryCtrl = TextEditingController(text: existing?.summary ?? '');
    final locationCtrl = TextEditingController(text: existing?.location ?? '');
    final descCtrl = TextEditingController(text: existing?.description ?? '');

    DateTime startDt = initStart;
    DateTime endDt = initEnd;
    bool allDay = existing?.allDay ?? false;
    String rrule = existing?.rrule ?? '';
    final writableCals = _calendars.where((c) => !c.isReadOnly).toList();
    String selectedCalHref = existing?.calendarHref ??
        (writableCals.isNotEmpty ? writableCals.first.href : 'local');
    bool saving = false;
    String? dlgErr;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlg) => AlertDialog(
          backgroundColor: MailMasterTheme.surfaceDark,
          title: Text(existing == null ? 'New Calendar Event' : 'Edit Event'),
          content: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  TextField(
                    controller: summaryCtrl,
                    decoration: const InputDecoration(labelText: 'Event Title', isDense: true),
                  ),
                  const SizedBox(height: 10),
                  SwitchListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: const Text('All-day event', style: TextStyle(fontSize: 13)),
                    value: allDay,
                    onChanged: (v) => setDlg(() => allDay = v),
                  ),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton.icon(
                          onPressed: () async {
                            final d = await showDatePicker(
                              context: ctx,
                              initialDate: startDt,
                              firstDate: DateTime(2000),
                              lastDate: DateTime(2100),
                            );
                            if (d != null) {
                              setDlg(() {
                                final delta = endDt.difference(startDt);
                                startDt = DateTime(d.year, d.month, d.day, startDt.hour, startDt.minute);
                                endDt = startDt.add(delta.isNegative ? const Duration(hours: 1) : delta);
                              });
                            }
                          },
                          icon: const Icon(Icons.calendar_today_rounded, size: 15),
                          label: Text(DateFormat.yMMMd().format(startDt), style: const TextStyle(fontSize: 12)),
                        ),
                      ),
                      if (!allDay) ...[
                        const SizedBox(width: 8),
                        OutlinedButton.icon(
                          onPressed: () async {
                            final t = await showTimePicker(
                              context: ctx,
                              initialTime: TimeOfDay.fromDateTime(startDt),
                            );
                            if (t != null) {
                              setDlg(() {
                                startDt = DateTime(startDt.year, startDt.month, startDt.day, t.hour, t.minute);
                                if (!endDt.isAfter(startDt)) {
                                  endDt = startDt.add(const Duration(hours: 1));
                                }
                              });
                            }
                          },
                          icon: const Icon(Icons.access_time_rounded, size: 15),
                          label: Text(DateFormat.jm().format(startDt), style: const TextStyle(fontSize: 12)),
                        ),
                      ],
                    ],
                  ),
                  if (!allDay) ...[
                    const SizedBox(height: 8),
                    Row(
                      children: [
                        const Text('Ends: ', style: TextStyle(fontSize: 12.5, color: Colors.white60)),
                        const SizedBox(width: 6),
                        OutlinedButton(
                          onPressed: () async {
                            final t = await showTimePicker(
                              context: ctx,
                              initialTime: TimeOfDay.fromDateTime(endDt),
                            );
                            if (t != null) {
                              setDlg(() {
                                endDt = DateTime(startDt.year, startDt.month, startDt.day, t.hour, t.minute);
                                if (!endDt.isAfter(startDt)) {
                                  endDt = startDt.add(const Duration(minutes: 30));
                                }
                              });
                            }
                          },
                          child: Text(DateFormat.jm().format(endDt), style: const TextStyle(fontSize: 12)),
                        ),
                      ],
                    ),
                  ],
                  const SizedBox(height: 10),
                  TextField(
                    controller: locationCtrl,
                    decoration: const InputDecoration(labelText: 'Location or Meeting URL', isDense: true),
                  ),
                  const SizedBox(height: 10),
                  DropdownButtonFormField<String>(
                    initialValue: const ['', 'FREQ=DAILY', 'FREQ=WEEKLY', 'FREQ=MONTHLY', 'FREQ=YEARLY']
                            .contains(rrule)
                        ? rrule
                        : '',
                    decoration: const InputDecoration(labelText: 'Recurrence', isDense: true),
                    items: const [
                      DropdownMenuItem(value: '', child: Text('Does not repeat')),
                      DropdownMenuItem(value: 'FREQ=DAILY', child: Text('Daily')),
                      DropdownMenuItem(value: 'FREQ=WEEKLY', child: Text('Weekly')),
                      DropdownMenuItem(value: 'FREQ=MONTHLY', child: Text('Monthly')),
                      DropdownMenuItem(value: 'FREQ=YEARLY', child: Text('Yearly')),
                    ],
                    onChanged: (v) => setDlg(() => rrule = v ?? ''),
                  ),
                  if (writableCals.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    DropdownButtonFormField<String>(
                      initialValue: writableCals.any((c) => c.href == selectedCalHref)
                          ? selectedCalHref
                          : writableCals.first.href,
                      decoration: const InputDecoration(labelText: 'Calendar', isDense: true),
                      items: writableCals
                          .map((c) => DropdownMenuItem(value: c.href, child: Text(c.displayName)))
                          .toList(),
                      onChanged: (v) {
                        if (v != null) setDlg(() => selectedCalHref = v);
                      },
                    ),
                  ],
                  const SizedBox(height: 10),
                  TextField(
                    controller: descCtrl,
                    maxLines: 3,
                    decoration: const InputDecoration(labelText: 'Description / Notes', isDense: true),
                  ),
                  if (dlgErr != null) ...[
                    const SizedBox(height: 8),
                    Text(dlgErr!, style: const TextStyle(color: MailMasterTheme.criticalRed, fontSize: 12)),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            TextButton(onPressed: saving ? null : () => Navigator.pop(ctx), child: const Text('Cancel')),
            FilledButton.icon(
              onPressed: saving
                  ? null
                  : () async {
                      if (summaryCtrl.text.trim().isEmpty) {
                        setDlg(() => dlgErr = 'Please enter an event title.');
                        return;
                      }
                      setDlg(() {
                        saving = true;
                        dlgErr = null;
                      });
                      try {
                        final effStart = allDay
                            ? DateTime.utc(startDt.year, startDt.month, startDt.day)
                            : startDt.toUtc();
                        final effEnd = allDay
                            ? effStart.add(const Duration(days: 1))
                            : endDt.toUtc();
                        final dto = rust_api.CalendarEventDto(
                          id: existing?.id ?? '',
                          accountId: acc.id,
                          calendarHref: selectedCalHref,
                          calendarName: existing?.calendarName ?? 'Personal',
                          eventUid: existing?.eventUid ?? '',
                          summary: summaryCtrl.text.trim(),
                          description: descCtrl.text.trim(),
                          location: locationCtrl.text.trim(),
                          startUnix: effStart.millisecondsSinceEpoch ~/ 1000,
                          endUnix: effEnd.millisecondsSinceEpoch ~/ 1000,
                          allDay: allDay,
                          organizer: existing?.organizer,
                          attendeesJson: existing?.attendeesJson ?? '[]',
                          rrule: rrule.isEmpty ? null : rrule,
                          status: existing?.status ?? 'CONFIRMED',
                          meetingUrls: const [],
                          isSynced: existing?.isSynced ?? false,
                        );
                        await rust_api.saveCalendarEvent(accountId: acc.id, event: dto);
                        if (ctx.mounted) Navigator.pop(ctx);
                        await _loadMonthEvents();
                      } catch (e) {
                        setDlg(() {
                          saving = false;
                          dlgErr = e.toString();
                        });
                      }
                    },
              icon: saving
                  ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.save_rounded, size: 16),
              label: Text(saving ? 'Saving…' : 'Save & Sync'),
            ),
          ],
        ),
      ),
    );

    summaryCtrl.dispose();
    locationCtrl.dispose();
    descCtrl.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final acc = widget.account;
    if (acc == null) {
      return const Center(
        child: Text('Add or select an account to manage encrypted Calendars.', style: TextStyle(color: Colors.white60)),
      );
    }

    final dayEvents = _agendaOnly ? _events : _eventsForDay(_selectedDay);

    return Column(
      children: [
        // Compact Flat 48dp Single-Row Top Bar
        Container(
          height: 48,
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 10),
          decoration: const BoxDecoration(
            color: MailMasterTheme.surfaceDark,
            border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
          ),
          child: Row(
            children: [
              const Icon(Icons.calendar_month_rounded, size: 18, color: MailMasterTheme.accentCyan),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  DateFormat.yMMMM().format(_focusedMonth),
                  style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 15),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              const Spacer(),
              IconButton(
                tooltip: 'Previous Month',
                visualDensity: VisualDensity.compact,
                onPressed: () {
                  setState(() {
                    _focusedMonth = DateTime(_focusedMonth.year, _focusedMonth.month - 1, 1);
                  });
                  _loadMonthEvents();
                },
                icon: const Icon(Icons.chevron_left_rounded, size: 20),
              ),
              IconButton(
                tooltip: 'Next Month',
                visualDensity: VisualDensity.compact,
                onPressed: () {
                  setState(() {
                    _focusedMonth = DateTime(_focusedMonth.year, _focusedMonth.month + 1, 1);
                  });
                  _loadMonthEvents();
                },
                icon: const Icon(Icons.chevron_right_rounded, size: 20),
              ),
              IconButton(
                tooltip: 'Sync CalDAV (OAuth2)',
                visualDensity: VisualDensity.compact,
                onPressed: _syncing ? null : _syncNow,
                icon: _syncing
                    ? const SizedBox(width: 15, height: 15, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.sync_rounded, size: 19),
              ),
              FilledButton.icon(
                onPressed: () => _openEventEditor(),
                icon: const Icon(Icons.add_rounded, size: 15),
                label: const Text('Event', style: TextStyle(fontSize: 12)),
                style: FilledButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                ),
              ),
              IconButton(
                tooltip: _trayExpanded ? 'Hide Options' : 'View & Calendar Options',
                visualDensity: VisualDensity.compact,
                onPressed: () => setState(() => _trayExpanded = !_trayExpanded),
                icon: Icon(
                  _trayExpanded ? Icons.expand_less_rounded : Icons.expand_more_rounded,
                  size: 22,
                  color: _trayExpanded ? MailMasterTheme.accentCyan : null,
                ),
              ),
            ],
          ),
        ),

        if (_trayExpanded)
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: const BoxDecoration(
              color: MailMasterTheme.surfaceElevated,
              border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
            ),
            child: Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                OutlinedButton(
                  onPressed: () {
                    final now = DateTime.now();
                    setState(() {
                      _focusedMonth = DateTime(now.year, now.month, 1);
                      _selectedDay = DateTime(now.year, now.month, now.day);
                    });
                    _loadMonthEvents();
                  },
                  style: OutlinedButton.styleFrom(visualDensity: VisualDensity.compact),
                  child: const Text('Today', style: TextStyle(fontSize: 12)),
                ),
                ChoiceChip(
                  label: const Text('Month Grid', style: TextStyle(fontSize: 12)),
                  selected: !_agendaOnly,
                  visualDensity: VisualDensity.compact,
                  onSelected: (_) => setState(() => _agendaOnly = false),
                ),
                ChoiceChip(
                  label: const Text('Agenda List', style: TextStyle(fontSize: 12)),
                  selected: _agendaOnly,
                  visualDensity: VisualDensity.compact,
                  onSelected: (_) => setState(() => _agendaOnly = true),
                ),
                if (_calendars.isNotEmpty)
                  Text(
                    'Calendars: ${_calendars.map((c) => c.displayName).join(', ')}',
                    style: const TextStyle(fontSize: 11.5, color: Colors.white60),
                  ),
              ],
            ),
          ),

        if (_statusText != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 6, 12, 2),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(_statusText!, style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.safeGreen)),
            ),
          ),
        if (_error != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 6, 12, 2),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(_error!, style: const TextStyle(fontSize: 11.5, color: MailMasterTheme.criticalRed)),
            ),
          ),

        // Month Grid (when not in Agenda-only mode)
        if (!_agendaOnly) _buildMonthGrid(),

        // Selected Day Header
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
          color: MailMasterTheme.surfaceDark,
          child: Text(
            _agendaOnly
                ? 'Upcoming Events (${dayEvents.length})'
                : '${DateFormat.yMMMMEEEEd().format(_selectedDay)} (${dayEvents.length})',
            style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700, color: Colors.white70),
          ),
        ),

        // Events List
        Expanded(
          child: _loading
              ? const Center(child: CircularProgressIndicator())
              : dayEvents.isEmpty
                  ? Center(
                      child: Text(
                        _agendaOnly
                            ? 'No events in this period — tap Sync or + Event.'
                            : 'No events scheduled for ${DateFormat.MMMd().format(_selectedDay)}.',
                        style: const TextStyle(color: Colors.white54, fontSize: 13),
                      ),
                    )
                  : ListView.separated(
                      padding: const EdgeInsets.fromLTRB(12, 8, 12, 20),
                      itemCount: dayEvents.length,
                      separatorBuilder: (_, _) => const SizedBox(height: 6),
                      itemBuilder: (ctx, idx) => _buildEventTile(dayEvents[idx]),
                    ),
        ),
      ],
    );
  }

  Widget _buildMonthGrid() {
    final firstOfMonth = DateTime(_focusedMonth.year, _focusedMonth.month, 1);
    final startOffset = firstOfMonth.weekday % 7; // Sunday = 0
    final gridStart = firstOfMonth.subtract(Duration(days: startOffset));
    final today = DateTime.now();

    return Container(
      padding: const EdgeInsets.fromLTRB(8, 6, 8, 8),
      decoration: const BoxDecoration(
        border: Border(bottom: BorderSide(color: MailMasterTheme.borderDark)),
      ),
      child: Column(
        children: [
          Row(
            children: const ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']
                .map(
                  (d) => Expanded(
                    child: Center(
                      child: Text(d, style: const TextStyle(fontSize: 11, color: Colors.white54)),
                    ),
                  ),
                )
                .toList(),
          ),
          const SizedBox(height: 4),
          GridView.builder(
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
              crossAxisCount: 7,
              childAspectRatio: 1.55,
            ),
            itemCount: 42,
            itemBuilder: (ctx, i) {
              final day = gridStart.add(Duration(days: i));
              final inMonth = day.month == _focusedMonth.month;
              final isSelected =
                  day.year == _selectedDay.year && day.month == _selectedDay.month && day.day == _selectedDay.day;
              final isToday = day.year == today.year && day.month == today.month && day.day == today.day;
              final count = _eventsForDay(day).length;

              return InkWell(
                borderRadius: BorderRadius.circular(8),
                onTap: () => setState(() => _selectedDay = day),
                child: Container(
                  margin: const EdgeInsets.all(1.5),
                  decoration: BoxDecoration(
                    color: isSelected
                        ? MailMasterTheme.accentCyan.withValues(alpha: 0.22)
                        : (isToday ? MailMasterTheme.surfaceElevated : null),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(
                      color: isSelected
                          ? MailMasterTheme.accentCyan
                          : (isToday ? Colors.white30 : Colors.transparent),
                    ),
                  ),
                  child: Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      Text(
                        '${day.day}',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: (isSelected || isToday) ? FontWeight.bold : FontWeight.normal,
                          color: inMonth ? Colors.white : Colors.white24,
                        ),
                      ),
                      if (count > 0)
                        Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: List.generate(
                            count.clamp(1, 3),
                            (_) => Container(
                              width: 4,
                              height: 4,
                              margin: const EdgeInsets.symmetric(horizontal: 1, vertical: 1),
                              decoration: const BoxDecoration(
                                color: MailMasterTheme.accentCyan,
                                shape: BoxShape.circle,
                              ),
                            ),
                          ),
                        ),
                    ],
                  ),
                ),
              );
            },
          ),
        ],
      ),
    );
  }

  Widget _buildEventTile(rust_api.CalendarEventDto ev) {
    final start = DateTime.fromMillisecondsSinceEpoch(ev.startUnix * 1000).toLocal();
    final end = DateTime.fromMillisecondsSinceEpoch(ev.endUnix * 1000).toLocal();
    final timeLabel = ev.allDay
        ? 'All Day'
        : '${DateFormat.jm().format(start)} – ${DateFormat.jm().format(end)}';

    return Card(
      margin: EdgeInsets.zero,
      child: ListTile(
        dense: true,
        onTap: () => _showEventDetails(ev),
        leading: Container(
          width: 4,
          height: 36,
          decoration: BoxDecoration(
            color: MailMasterTheme.accentCyan,
            borderRadius: BorderRadius.circular(3),
          ),
        ),
        title: Text(ev.summary, style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14)),
        subtitle: Text(
          [
            if (_agendaOnly) DateFormat.MMMEd().format(start),
            timeLabel,
            if (ev.location.isNotEmpty) ev.location,
            if (ev.rrule != null) 'Repeats',
          ].join(' · '),
          maxLines: 2,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(fontSize: 12, color: Colors.white60),
        ),
        trailing: ev.isSynced
            ? const Tooltip(
                message: 'Synced via CalDAV',
                child: Icon(Icons.cloud_done_outlined, size: 16, color: MailMasterTheme.safeGreen),
              )
            : null,
      ),
    );
  }
}
