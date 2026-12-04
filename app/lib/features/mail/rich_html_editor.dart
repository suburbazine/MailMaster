import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

/// Block-level formatting for each paragraph/line in [RichHtmlEditorController].
enum RichBlockType {
  paragraph,
  h1,
  h2,
  h3,
  bulletList,
  orderedList,
  blockquote,
  codeBlock,
  divider,
}

enum RichTextAlign { left, center, right }

/// Immutable character-level formatting attributes.
@immutable
class RichCharStyle {
  final bool bold;
  final bool italic;
  final bool underline;
  final bool strikethrough;
  final bool code;
  final double? fontSize;
  final String? fontFamily;
  final Color? color;
  final Color? backgroundColor;
  final String? linkUrl;

  const RichCharStyle({
    this.bold = false,
    this.italic = false,
    this.underline = false,
    this.strikethrough = false,
    this.code = false,
    this.fontSize,
    this.fontFamily,
    this.color,
    this.backgroundColor,
    this.linkUrl,
  });

  static const RichCharStyle normal = RichCharStyle();

  RichCharStyle copyWith({
    bool? bold,
    bool? italic,
    bool? underline,
    bool? strikethrough,
    bool? code,
    double? fontSize,
    bool clearFontSize = false,
    String? fontFamily,
    bool clearFontFamily = false,
    Color? color,
    bool clearColor = false,
    Color? backgroundColor,
    bool clearBackgroundColor = false,
    String? linkUrl,
    bool clearLinkUrl = false,
  }) {
    return RichCharStyle(
      bold: bold ?? this.bold,
      italic: italic ?? this.italic,
      underline: underline ?? this.underline,
      strikethrough: strikethrough ?? this.strikethrough,
      code: code ?? this.code,
      fontSize: clearFontSize ? null : (fontSize ?? this.fontSize),
      fontFamily: clearFontFamily ? null : (fontFamily ?? this.fontFamily),
      color: clearColor ? null : (color ?? this.color),
      backgroundColor: clearBackgroundColor ? null : (backgroundColor ?? this.backgroundColor),
      linkUrl: clearLinkUrl ? null : (linkUrl ?? this.linkUrl),
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is RichCharStyle &&
        other.bold == bold &&
        other.italic == italic &&
        other.underline == underline &&
        other.strikethrough == strikethrough &&
        other.code == code &&
        other.fontSize == fontSize &&
        other.fontFamily == fontFamily &&
        other.color == color &&
        other.backgroundColor == backgroundColor &&
        other.linkUrl == linkUrl;
  }

  @override
  int get hashCode => Object.hash(
        bold,
        italic,
        underline,
        strikethrough,
        code,
        fontSize,
        fontFamily,
        color,
        backgroundColor,
        linkUrl,
      );
}

@immutable
class RichLineStyle {
  final RichBlockType blockType;
  final RichTextAlign align;

  const RichLineStyle({
    this.blockType = RichBlockType.paragraph,
    this.align = RichTextAlign.left,
  });

  static const RichLineStyle normal = RichLineStyle();

  RichLineStyle copyWith({
    RichBlockType? blockType,
    RichTextAlign? align,
  }) {
    return RichLineStyle(
      blockType: blockType ?? this.blockType,
      align: align ?? this.align,
    );
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is RichLineStyle && other.blockType == blockType && other.align == align);

  @override
  int get hashCode => Object.hash(blockType, align);
}

class _EditorSnapshot {
  final TextEditingValue value;
  final List<RichCharStyle> styles;
  final List<RichLineStyle> lines;
  final Map<String, String> htmlEmbeds;

  _EditorSnapshot({
    required this.value,
    required this.styles,
    required this.lines,
    required this.htmlEmbeds,
  });
}

/// Zero-WebView native Flutter WYSIWYG Rich-Text & HTML Editor controller.
///
/// Maintains a strict 1:1 invariant between UTF-16 `text` indices and `_styles`
/// so cursor positioning, IME input, and touch selection handles stay 100% exact
/// on both Windows desktop and Android.
class RichHtmlEditorController extends TextEditingController {
  List<RichCharStyle> _styles = [];
  List<RichLineStyle> _lines = [RichLineStyle.normal];
  final Map<String, String> _htmlEmbeds = {};
  int _embedCounter = 0;

  RichCharStyle _activeStyle = RichCharStyle.normal;
  String _lastText = '';
  bool _internalUpdate = false;

  final List<_EditorSnapshot> _undoStack = [];
  final List<_EditorSnapshot> _redoStack = [];
  static const int _maxHistory = 60;

  RichHtmlEditorController({String initialText = ''}) : super(text: initialText) {
    _lastText = initialText;
    _styles = List<RichCharStyle>.filled(initialText.length, RichCharStyle.normal, growable: true);
    _lines = List<RichLineStyle>.filled(
      '\n'.allMatches(initialText).length + 1,
      RichLineStyle.normal,
      growable: true,
    );
  }

  RichCharStyle get activeStyle => _activeStyle;

  RichLineStyle get activeLineStyle {
    final idx = _lineIndexAtOffset(_safeCursorOffset());
    if (idx >= 0 && idx < _lines.length) return _lines[idx];
    return RichLineStyle.normal;
  }

  bool get canUndo => _undoStack.isNotEmpty;
  bool get canRedo => _redoStack.isNotEmpty;

  int _safeCursorOffset() {
    final base = selection.isValid ? selection.baseOffset : text.length;
    return base.clamp(0, text.length);
  }

  int _lineIndexAtOffset(int offset) {
    final clamped = offset.clamp(0, text.length);
    var line = 0;
    for (var i = 0; i < clamped; i++) {
      if (text.codeUnitAt(i) == 10) line++;
    }
    return line;
  }

  (int, int) _lineRangeForIndex(int lineIdx) {
    var currentLine = 0;
    var start = 0;
    for (var i = 0; i < text.length; i++) {
      if (currentLine == lineIdx) {
        start = i;
        break;
      }
      if (text.codeUnitAt(i) == 10) {
        currentLine++;
        if (currentLine == lineIdx) {
          start = i + 1;
          break;
        }
      }
    }
    if (currentLine < lineIdx) {
      start = text.length;
    }
    var end = text.indexOf('\n', start);
    if (end < 0) end = text.length;
    return (start, end);
  }

  void _pushUndoSnapshot() {
    _undoStack.add(
      _EditorSnapshot(
        value: value,
        styles: List<RichCharStyle>.from(_styles),
        lines: List<RichLineStyle>.from(_lines),
        htmlEmbeds: Map<String, String>.from(_htmlEmbeds),
      ),
    );
    if (_undoStack.length > _maxHistory) {
      _undoStack.removeAt(0);
    }
    _redoStack.clear();
  }

  void undo() {
    if (_undoStack.isEmpty) return;
    _redoStack.add(
      _EditorSnapshot(
        value: value,
        styles: List<RichCharStyle>.from(_styles),
        lines: List<RichLineStyle>.from(_lines),
        htmlEmbeds: Map<String, String>.from(_htmlEmbeds),
      ),
    );
    final snap = _undoStack.removeLast();
    _restoreSnapshot(snap);
  }

  void redo() {
    if (_redoStack.isEmpty) return;
    _undoStack.add(
      _EditorSnapshot(
        value: value,
        styles: List<RichCharStyle>.from(_styles),
        lines: List<RichLineStyle>.from(_lines),
        htmlEmbeds: Map<String, String>.from(_htmlEmbeds),
      ),
    );
    final snap = _redoStack.removeLast();
    _restoreSnapshot(snap);
  }

  void _restoreSnapshot(_EditorSnapshot snap) {
    _internalUpdate = true;
    _styles = List<RichCharStyle>.from(snap.styles);
    _lines = List<RichLineStyle>.from(snap.lines);
    _htmlEmbeds
      ..clear()
      ..addAll(snap.htmlEmbeds);
    _lastText = snap.value.text;
    super.value = snap.value;
    _syncActiveStyleFromCursor();
    _internalUpdate = false;
    notifyListeners();
  }

  @override
  set value(TextEditingValue newValue) {
    if (_internalUpdate) {
      super.value = newValue;
      return;
    }

    final oldText = _lastText;
    final newText = newValue.text;

    if (oldText != newText) {
      _pushUndoSnapshot();
      _applyTextDiff(oldText, newText);
      _lastText = newText;

      // Auto-continue bullet or numbered lists when the user presses Enter
      final autoListValue = _maybeContinueListOnNewline(oldText, newValue);
      if (autoListValue != null) {
        _internalUpdate = true;
        super.value = autoListValue;
        _internalUpdate = false;
        _syncActiveStyleFromCursor();
        notifyListeners();
        return;
      }
    }

    super.value = newValue;
    if (oldText == newText) {
      _syncActiveStyleFromCursor();
    }
  }

  TextEditingValue? _maybeContinueListOnNewline(String oldText, TextEditingValue newValue) {
    final newText = newValue.text;
    if (newText.length != oldText.length + 1) return null;
    if (!newValue.selection.isCollapsed) return null;
    final pos = newValue.selection.baseOffset;
    if (pos <= 0 || pos > newText.length || newText.codeUnitAt(pos - 1) != 10) return null;

    final newLineIdx = _lineIndexAtOffset(pos);
    final prevLineIdx = newLineIdx - 1;
    if (prevLineIdx < 0 || prevLineIdx >= _lines.length || newLineIdx >= _lines.length) {
      return null;
    }
    final prevBlock = _lines[prevLineIdx].blockType;
    if (prevBlock != RichBlockType.bulletList && prevBlock != RichBlockType.orderedList) {
      return null;
    }

    final (prevStart, prevEnd) = _lineRangeForIndex(prevLineIdx);
    final prevLineText = newText.substring(prevStart, prevEnd);

    // If the previous list item was empty ("• " or "1. "), exit the list cleanly
    if (prevBlock == RichBlockType.bulletList && prevLineText.trim() == '•') {
      _lines[newLineIdx] = _lines[newLineIdx].copyWith(blockType: RichBlockType.paragraph);
      _lines[prevLineIdx] = _lines[prevLineIdx].copyWith(blockType: RichBlockType.paragraph);
      return null;
    }
    if (prevBlock == RichBlockType.orderedList && RegExp(r'^\d+\.\s*$').hasMatch(prevLineText)) {
      _lines[newLineIdx] = _lines[newLineIdx].copyWith(blockType: RichBlockType.paragraph);
      _lines[prevLineIdx] = _lines[prevLineIdx].copyWith(blockType: RichBlockType.paragraph);
      return null;
    }

    String prefix;
    if (prevBlock == RichBlockType.bulletList) {
      prefix = '• ';
    } else {
      final match = RegExp(r'^(\d+)\.').firstMatch(prevLineText);
      final nextNum = (int.tryParse(match?.group(1) ?? '1') ?? 1) + 1;
      prefix = '$nextNum. ';
    }

    final inserted = newText.substring(0, pos) + prefix + newText.substring(pos);
    _styles.insertAll(pos, List<RichCharStyle>.filled(prefix.length, _activeStyle));
    _lastText = inserted;
    return TextEditingValue(
      text: inserted,
      selection: TextSelection.collapsed(offset: pos + prefix.length),
    );
  }

  void _applyTextDiff(String oldText, String newText) {
    final oldLen = oldText.length;
    final newLen = newText.length;
    var prefix = 0;
    final minLen = math.min(oldLen, newLen);
    while (prefix < minLen && oldText.codeUnitAt(prefix) == newText.codeUnitAt(prefix)) {
      prefix++;
    }
    var suffix = 0;
    while (suffix < (minLen - prefix) &&
        oldText.codeUnitAt(oldLen - 1 - suffix) == newText.codeUnitAt(newLen - 1 - suffix)) {
      suffix++;
    }

    final oldChangeEnd = oldLen - suffix;
    final insertedLen = newLen - prefix - suffix;

    // Update character styles 1:1
    final insertStyle = _activeStyle;
    _styles.replaceRange(
      prefix.clamp(0, _styles.length),
      oldChangeEnd.clamp(0, _styles.length),
      List<RichCharStyle>.filled(insertedLen, insertStyle),
    );
    _enforceStyleLengthInvariant(newLen);

    // Update per-line block styles based on newlines removed/added in the changed region
    var lineAtPrefix = 0;
    for (var i = 0; i < prefix; i++) {
      if (oldText.codeUnitAt(i) == 10) lineAtPrefix++;
    }
    var removedNewlines = 0;
    for (var i = prefix; i < oldChangeEnd; i++) {
      if (oldText.codeUnitAt(i) == 10) removedNewlines++;
    }
    var addedNewlines = 0;
    for (var i = prefix; i < prefix + insertedLen; i++) {
      if (newText.codeUnitAt(i) == 10) addedNewlines++;
    }

    if (removedNewlines > 0) {
      final removeStart = (lineAtPrefix + 1).clamp(0, _lines.length);
      final removeEnd = (removeStart + removedNewlines).clamp(removeStart, _lines.length);
      if (removeEnd > removeStart) {
        _lines.removeRange(removeStart, removeEnd);
      }
    }
    if (addedNewlines > 0) {
      final parentStyle = (lineAtPrefix < _lines.length) ? _lines[lineAtPrefix] : RichLineStyle.normal;
      // Headings drop back to normal paragraph on Enter; lists/quotes/code continue
      final nextLineStyle = switch (parentStyle.blockType) {
        RichBlockType.h1 || RichBlockType.h2 || RichBlockType.h3 || RichBlockType.divider =>
          RichLineStyle(blockType: RichBlockType.paragraph, align: parentStyle.align),
        _ => parentStyle,
      };
      final insertPos = (lineAtPrefix + 1).clamp(0, _lines.length);
      _lines.insertAll(insertPos, List<RichLineStyle>.filled(addedNewlines, nextLineStyle));
    }
    _enforceLineCountInvariant(newText);
  }

  void _enforceStyleLengthInvariant(int expectedLen) {
    if (_styles.length > expectedLen) {
      _styles.length = expectedLen;
    } else if (_styles.length < expectedLen) {
      _styles.addAll(List<RichCharStyle>.filled(expectedLen - _styles.length, _activeStyle));
    }
  }

  void _enforceLineCountInvariant(String currentText) {
    final expectedLines = '\n'.allMatches(currentText).length + 1;
    if (_lines.length > expectedLines) {
      _lines.length = expectedLines;
    } else if (_lines.length < expectedLines) {
      _lines.addAll(List<RichLineStyle>.filled(expectedLines - _lines.length, RichLineStyle.normal));
    }
  }

  void _syncActiveStyleFromCursor() {
    if (!selection.isValid || _styles.isEmpty) return;
    final pos = selection.baseOffset.clamp(0, _styles.length);
    if (pos > 0) {
      _activeStyle = _styles[pos - 1];
    } else if (_styles.isNotEmpty) {
      _activeStyle = _styles.first;
    }
  }

  void _applyInlineTransform(RichCharStyle Function(RichCharStyle) transform) {
    _pushUndoSnapshot();
    _activeStyle = transform(_activeStyle);
    if (selection.isValid && !selection.isCollapsed) {
      final start = selection.start.clamp(0, _styles.length);
      final end = selection.end.clamp(0, _styles.length);
      for (var i = start; i < end; i++) {
        _styles[i] = transform(_styles[i]);
      }
    }
    notifyListeners();
  }

  void toggleBold() {
    final target = !_activeStyle.bold;
    _applyInlineTransform((s) => s.copyWith(bold: target));
  }

  void toggleItalic() {
    final target = !_activeStyle.italic;
    _applyInlineTransform((s) => s.copyWith(italic: target));
  }

  void toggleUnderline() {
    final target = !_activeStyle.underline;
    _applyInlineTransform((s) => s.copyWith(underline: target));
  }

  void toggleStrikethrough() {
    final target = !_activeStyle.strikethrough;
    _applyInlineTransform((s) => s.copyWith(strikethrough: target));
  }

  void toggleCode() {
    final target = !_activeStyle.code;
    _applyInlineTransform((s) => s.copyWith(code: target));
  }

  void setFontSize(double? size) {
    _applyInlineTransform((s) => size == null ? s.copyWith(clearFontSize: true) : s.copyWith(fontSize: size));
  }

  void setFontFamily(String? family) {
    _applyInlineTransform(
      (s) => family == null ? s.copyWith(clearFontFamily: true) : s.copyWith(fontFamily: family),
    );
  }

  void setTextColor(Color? color) {
    _applyInlineTransform((s) => color == null ? s.copyWith(clearColor: true) : s.copyWith(color: color));
  }

  void setHighlightColor(Color? color) {
    _applyInlineTransform(
      (s) => color == null
          ? s.copyWith(clearBackgroundColor: true)
          : s.copyWith(backgroundColor: color),
    );
  }

  void applyLink(String url, {String? linkText}) {
    final trimmedUrl = url.trim();
    if (trimmedUrl.isEmpty) return;
    _pushUndoSnapshot();

    if (selection.isValid && !selection.isCollapsed) {
      final start = selection.start.clamp(0, _styles.length);
      final end = selection.end.clamp(0, _styles.length);
      for (var i = start; i < end; i++) {
        _styles[i] = _styles[i].copyWith(linkUrl: trimmedUrl, underline: true);
      }
      _activeStyle = _activeStyle.copyWith(clearLinkUrl: true);
      notifyListeners();
      return;
    }

    final display = (linkText != null && linkText.trim().isNotEmpty) ? linkText.trim() : trimmedUrl;
    final pos = _safeCursorOffset();
    final updated = text.substring(0, pos) + display + text.substring(pos);
    final linkStyle = _activeStyle.copyWith(linkUrl: trimmedUrl, underline: true);
    _styles.insertAll(pos, List<RichCharStyle>.filled(display.length, linkStyle));
    _lastText = updated;
    _enforceLineCountInvariant(updated);
    _internalUpdate = true;
    super.value = TextEditingValue(
      text: updated,
      selection: TextSelection.collapsed(offset: pos + display.length),
    );
    _internalUpdate = false;
    notifyListeners();
  }

  void setBlockType(RichBlockType type) {
    _pushUndoSnapshot();
    final startOffset = selection.isValid ? selection.start.clamp(0, text.length) : _safeCursorOffset();
    final endOffset = selection.isValid ? selection.end.clamp(0, text.length) : startOffset;
    final startLine = _lineIndexAtOffset(startOffset);
    final endLine = _lineIndexAtOffset(endOffset);

    // Handle bullet / ordered list prefix toggling cleanly
    var currentText = text;
    var cursorDelta = 0;
    var orderNum = 1;

    for (var l = startLine; l <= endLine && l < _lines.length; l++) {
      final prevType = _lines[l].blockType;
      final effectiveType = (prevType == type && type != RichBlockType.paragraph)
          ? RichBlockType.paragraph
          : type;
      _lines[l] = _lines[l].copyWith(blockType: effectiveType);

      if (effectiveType == RichBlockType.bulletList ||
          effectiveType == RichBlockType.orderedList ||
          prevType == RichBlockType.bulletList ||
          prevType == RichBlockType.orderedList) {
        final (lineStart, lineEnd) = _lineRangeOnText(currentText, l);
        final lineContent = currentText.substring(lineStart, lineEnd);

        // Strip any existing list prefix
        var strippedPrefixLen = 0;
        if (lineContent.startsWith('• ')) {
          strippedPrefixLen = 2;
        } else {
          final m = RegExp(r'^\d+\.\s').firstMatch(lineContent);
          if (m != null) strippedPrefixLen = m.group(0)!.length;
        }

        if (strippedPrefixLen > 0) {
          currentText = currentText.substring(0, lineStart) +
              currentText.substring(lineStart + strippedPrefixLen);
          _styles.removeRange(lineStart, (lineStart + strippedPrefixLen).clamp(lineStart, _styles.length));
          cursorDelta -= strippedPrefixLen;
        }

        String addPrefix = '';
        if (effectiveType == RichBlockType.bulletList) {
          addPrefix = '• ';
        } else if (effectiveType == RichBlockType.orderedList) {
          addPrefix = '${orderNum++}. ';
        }

        if (addPrefix.isNotEmpty) {
          currentText = currentText.substring(0, lineStart) + addPrefix + currentText.substring(lineStart);
          _styles.insertAll(lineStart, List<RichCharStyle>.filled(addPrefix.length, _activeStyle));
          cursorDelta += addPrefix.length;
        }
      }
    }

    if (currentText != text) {
      _lastText = currentText;
      _enforceStyleLengthInvariant(currentText.length);
      _enforceLineCountInvariant(currentText);
      final newPos = (endOffset + cursorDelta).clamp(0, currentText.length);
      _internalUpdate = true;
      super.value = TextEditingValue(
        text: currentText,
        selection: TextSelection.collapsed(offset: newPos),
      );
      _internalUpdate = false;
    }
    notifyListeners();
  }

  void setTextAlign(RichTextAlign align) {
    _pushUndoSnapshot();
    final startOffset = selection.isValid ? selection.start.clamp(0, text.length) : _safeCursorOffset();
    final endOffset = selection.isValid ? selection.end.clamp(0, text.length) : startOffset;
    final startLine = _lineIndexAtOffset(startOffset);
    final endLine = _lineIndexAtOffset(endOffset);
    for (var l = startLine; l <= endLine && l < _lines.length; l++) {
      _lines[l] = _lines[l].copyWith(align: align);
    }
    notifyListeners();
  }

  void insertHorizontalRule() {
    _pushUndoSnapshot();
    final pos = _safeCursorOffset();
    final prefix = (pos > 0 && text.codeUnitAt(pos - 1) != 10) ? '\n' : '';
    const rule = '──────────';
    const suffix = '\n';
    final insert = '$prefix$rule$suffix';
    final updated = text.substring(0, pos) + insert + text.substring(pos);
    _applyTextDiff(text, updated);
    _lastText = updated;
    final ruleLineIdx = _lineIndexAtOffset(pos + prefix.length);
    if (ruleLineIdx < _lines.length) {
      _lines[ruleLineIdx] = const RichLineStyle(blockType: RichBlockType.divider);
    }
    if (ruleLineIdx + 1 < _lines.length) {
      _lines[ruleLineIdx + 1] = RichLineStyle.normal;
    }
    _internalUpdate = true;
    super.value = TextEditingValue(
      text: updated,
      selection: TextSelection.collapsed(offset: pos + insert.length),
    );
    _internalUpdate = false;
    notifyListeners();
  }

  /// Insert a structured HTML table (represented cleanly as a single token line in WYSIWYG
  /// and exported verbatim as a styled `<table>` in HTML mode and SMTP delivery).
  void insertHtmlTable({required int rows, required int cols, bool withHeader = true}) {
    _pushUndoSnapshot();
    _embedCounter++;
    final token = '[Table ${rows}x$cols #$_embedCounter]';
    final buf = StringBuffer(
      '<table cellpadding="8" cellspacing="0" style="border-collapse: collapse; width: 100%; border: 1px solid #cbd5e1; margin: 10px 0;">',
    );
    for (var r = 0; r < rows; r++) {
      buf.write('<tr>');
      for (var c = 0; c < cols; c++) {
        if (withHeader && r == 0) {
          buf.write(
            '<th style="border: 1px solid #cbd5e1; background-color: #f1f5f9; text-align: left; padding: 8px;">Header ${c + 1}</th>',
          );
        } else {
          buf.write(
            '<td style="border: 1px solid #cbd5e1; padding: 8px;">Cell ${r + 1},${c + 1}</td>',
          );
        }
      }
      buf.write('</tr>');
    }
    buf.write('</table>');
    _htmlEmbeds[token] = buf.toString();

    final pos = _safeCursorOffset();
    final prefix = (pos > 0 && text.codeUnitAt(pos - 1) != 10) ? '\n' : '';
    final insert = '$prefix$token\n';
    final updated = text.substring(0, pos) + insert + text.substring(pos);
    _applyTextDiff(text, updated);
    _lastText = updated;
    _internalUpdate = true;
    super.value = TextEditingValue(
      text: updated,
      selection: TextSelection.collapsed(offset: pos + insert.length),
    );
    _internalUpdate = false;
    notifyListeners();
  }

  void clearFormatting() {
    _pushUndoSnapshot();
    _activeStyle = RichCharStyle.normal;
    if (selection.isValid && !selection.isCollapsed) {
      final start = selection.start.clamp(0, _styles.length);
      final end = selection.end.clamp(0, _styles.length);
      for (var i = start; i < end; i++) {
        _styles[i] = RichCharStyle.normal;
      }
    }
    final startLine = _lineIndexAtOffset(selection.isValid ? selection.start : _safeCursorOffset());
    final endLine = _lineIndexAtOffset(selection.isValid ? selection.end : _safeCursorOffset());
    for (var l = startLine; l <= endLine && l < _lines.length; l++) {
      _lines[l] = RichLineStyle.normal;
    }
    notifyListeners();
  }

  (int, int) _lineRangeOnText(String s, int lineIdx) {
    var currentLine = 0;
    var start = 0;
    for (var i = 0; i < s.length; i++) {
      if (currentLine == lineIdx) {
        start = i;
        break;
      }
      if (s.codeUnitAt(i) == 10) {
        currentLine++;
        if (currentLine == lineIdx) {
          start = i + 1;
          break;
        }
      }
    }
    if (currentLine < lineIdx) start = s.length;
    var end = s.indexOf('\n', start);
    if (end < 0) end = s.length;
    return (start, end);
  }

  @override
  TextSpan buildTextSpan({
    required BuildContext context,
    TextStyle? style,
    required bool withComposing,
  }) {
    final baseStyle = style ?? const TextStyle(fontSize: 15, height: 1.5, color: Colors.white);
    if (text.isEmpty) {
      return TextSpan(style: baseStyle, text: '');
    }

    _enforceStyleLengthInvariant(text.length);
    _enforceLineCountInvariant(text);

    final children = <InlineSpan>[];
    var lineIdx = 0;
    var i = 0;

    while (i < text.length) {
      final lineStyle = (lineIdx < _lines.length) ? _lines[lineIdx] : RichLineStyle.normal;
      final nextNl = text.indexOf('\n', i);
      final lineEnd = nextNl < 0 ? text.length : nextNl;

      // Coalesce contiguous runs with identical RichCharStyle within this line
      var runStart = i;
      while (runStart < lineEnd) {
        final charStyle = _styles[runStart];
        var runEnd = runStart + 1;
        while (runEnd < lineEnd && _styles[runEnd] == charStyle) {
          runEnd++;
        }
        final segment = text.substring(runStart, runEnd);
        children.add(
          TextSpan(
            text: segment,
            style: _resolveSpanStyle(baseStyle, lineStyle, charStyle, segment),
          ),
        );
        runStart = runEnd;
      }

      if (nextNl >= 0) {
        // Keep the newline character itself 1:1 in the TextSpan tree!
        children.add(TextSpan(text: '\n', style: _resolveLineBaseStyle(baseStyle, lineStyle)));
        i = nextNl + 1;
        lineIdx++;
      } else {
        break;
      }
    }

    return TextSpan(style: baseStyle, children: children);
  }

  TextStyle _resolveLineBaseStyle(TextStyle base, RichLineStyle line) {
    switch (line.blockType) {
      case RichBlockType.h1:
        return base.copyWith(fontSize: 28, fontWeight: FontWeight.w800, height: 1.25);
      case RichBlockType.h2:
        return base.copyWith(fontSize: 22, fontWeight: FontWeight.w700, height: 1.3);
      case RichBlockType.h3:
        return base.copyWith(fontSize: 18, fontWeight: FontWeight.w700, height: 1.35);
      case RichBlockType.blockquote:
        return base.copyWith(
          fontStyle: FontStyle.italic,
          color: Colors.white70,
          backgroundColor: const Color(0x2222D3EE),
        );
      case RichBlockType.codeBlock:
        return base.copyWith(
          fontFamily: 'monospace',
          fontSize: 13.5,
          color: const Color(0xFF93C5FD),
          backgroundColor: const Color(0xFF0F172A),
        );
      case RichBlockType.divider:
        return base.copyWith(color: Colors.white38, letterSpacing: 2);
      default:
        return base;
    }
  }

  TextStyle _resolveSpanStyle(
    TextStyle base,
    RichLineStyle line,
    RichCharStyle ch,
    String segment,
  ) {
    if (_htmlEmbeds.containsKey(segment.trim())) {
      return base.copyWith(
        fontFamily: 'monospace',
        fontWeight: FontWeight.bold,
        color: const Color(0xFF22D3EE),
        backgroundColor: const Color(0x2622D3EE),
      );
    }

    var ts = _resolveLineBaseStyle(base, line);
    final decorations = <TextDecoration>[];
    if (ch.underline || ch.linkUrl != null) decorations.add(TextDecoration.underline);
    if (ch.strikethrough) decorations.add(TextDecoration.lineThrough);

    ts = ts.copyWith(
      fontWeight: ch.bold ? FontWeight.bold : ts.fontWeight,
      fontStyle: ch.italic ? FontStyle.italic : ts.fontStyle,
      decoration: decorations.isEmpty ? null : TextDecoration.combine(decorations),
      decorationColor: ch.linkUrl != null ? const Color(0xFF22D3EE) : (ch.color ?? ts.color),
      fontSize: ch.fontSize ?? ts.fontSize,
      fontFamily: ch.code ? 'monospace' : (ch.fontFamily ?? ts.fontFamily),
      color: ch.linkUrl != null ? const Color(0xFF22D3EE) : (ch.color ?? ts.color),
      backgroundColor: ch.code
          ? const Color(0xFF1E293B)
          : (ch.backgroundColor ?? ts.backgroundColor),
    );
    return ts;
  }

  /// Export the current rich document as clean, standards-compliant HTML for email delivery.
  String toHtml() {
    _enforceStyleLengthInvariant(text.length);
    _enforceLineCountInvariant(text);

    final out = StringBuffer();
    final rawLines = text.split('\n');
    var lineStartOffset = 0;

    var inUl = false;
    var inOl = false;
    var inCodeBlock = false;
    var inQuote = false;

    void closeContainers({
      bool keepUl = false,
      bool keepOl = false,
      bool keepCode = false,
      bool keepQuote = false,
    }) {
      if (inUl && !keepUl) {
        out.writeln('</ul>');
        inUl = false;
      }
      if (inOl && !keepOl) {
        out.writeln('</ol>');
        inOl = false;
      }
      if (inCodeBlock && !keepCode) {
        out.writeln('</code></pre>');
        inCodeBlock = false;
      }
      if (inQuote && !keepQuote) {
        out.writeln('</blockquote>');
        inQuote = false;
      }
    }

    for (var l = 0; l < rawLines.length; l++) {
      final lineText = rawLines[l];
      final lineEndOffset = lineStartOffset + lineText.length;
      final lineStyle = (l < _lines.length) ? _lines[l] : RichLineStyle.normal;
      final trimmed = lineText.trim();

      if (_htmlEmbeds.containsKey(trimmed)) {
        closeContainers();
        out.writeln(_htmlEmbeds[trimmed]);
        lineStartOffset = lineEndOffset + 1;
        continue;
      }

      final alignCss = switch (lineStyle.align) {
        RichTextAlign.center => ' style="text-align: center;"',
        RichTextAlign.right => ' style="text-align: right;"',
        RichTextAlign.left => '',
      };

      switch (lineStyle.blockType) {
        case RichBlockType.divider:
          closeContainers();
          out.writeln('<hr style="border: none; border-top: 1px solid #cbd5e1; margin: 14px 0;"/>');
          break;
        case RichBlockType.h1:
          closeContainers();
          out.writeln('<h1$alignCss>${_renderInlineHtml(lineStartOffset, lineEndOffset)}</h1>');
          break;
        case RichBlockType.h2:
          closeContainers();
          out.writeln('<h2$alignCss>${_renderInlineHtml(lineStartOffset, lineEndOffset)}</h2>');
          break;
        case RichBlockType.h3:
          closeContainers();
          out.writeln('<h3$alignCss>${_renderInlineHtml(lineStartOffset, lineEndOffset)}</h3>');
          break;
        case RichBlockType.bulletList:
          closeContainers(keepUl: true);
          if (!inUl) {
            out.writeln('<ul>');
            inUl = true;
          }
          final skip = lineText.startsWith('• ') ? 2 : 0;
          out.writeln('  <li>${_renderInlineHtml(lineStartOffset + skip, lineEndOffset)}</li>');
          break;
        case RichBlockType.orderedList:
          closeContainers(keepOl: true);
          if (!inOl) {
            out.writeln('<ol>');
            inOl = true;
          }
          final m = RegExp(r'^\d+\.\s').firstMatch(lineText);
          final skip = m?.group(0)?.length ?? 0;
          out.writeln('  <li>${_renderInlineHtml(lineStartOffset + skip, lineEndOffset)}</li>');
          break;
        case RichBlockType.blockquote:
          closeContainers(keepQuote: true);
          if (!inQuote) {
            out.writeln(
              '<blockquote style="border-left: 3px solid #06b6d4; padding-left: 12px; margin: 10px 0; color: #475569;">',
            );
            inQuote = true;
          }
          final inner = _renderInlineHtml(lineStartOffset, lineEndOffset);
          out.writeln('  <p$alignCss>${inner.isEmpty ? '&nbsp;' : inner}</p>');
          break;
        case RichBlockType.codeBlock:
          closeContainers(keepCode: true);
          if (!inCodeBlock) {
            out.write(
              '<pre style="background-color: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; font-family: monospace;"><code>',
            );
            inCodeBlock = true;
          } else {
            out.write('\n');
          }
          out.write(_escapeHtml(lineText));
          break;
        case RichBlockType.paragraph:
          closeContainers();
          if (lineText.isEmpty) {
            out.writeln('<p><br/></p>');
          } else {
            out.writeln('<p$alignCss>${_renderInlineHtml(lineStartOffset, lineEndOffset)}</p>');
          }
          break;
      }

      lineStartOffset = lineEndOffset + 1;
    }

    closeContainers();
    return out.toString().trim();
  }

  /// Returns `true` if any rich styling, headings, lists, blockquotes, links, or embedded HTML
  /// tables/dividers are present. When `false`, MailMaster can send a pure `text/plain` RFC 5322
  /// message instead of unnecessary HTML markup (improving spam-filter deliverability).
  bool get hasRichFormatting {
    if (_htmlEmbeds.isNotEmpty) return true;
    if (_styles.any((s) => s != RichCharStyle.normal)) return true;
    if (_lines.any((l) => l != RichLineStyle.normal)) return true;
    return false;
  }

  /// Export a clean plain-text companion for RFC 2046 `multipart/alternative`.
  String toPlainText() {
    var result = text;
    for (final entry in _htmlEmbeds.entries) {
      // Convert embedded HTML table cleanly into readable plain-text grid rows
      final rows = RegExp(r'<tr[^>]*>(.*?)</tr>', dotAll: true)
          .allMatches(entry.value)
          .map((m) {
            final cells = RegExp(r'<t[hd][^>]*>(.*?)</t[hd]>', dotAll: true)
                .allMatches(m.group(1) ?? '')
                .map((c) => _stripHtmlTags(c.group(1) ?? '').trim())
                .join(' | ');
            return '| $cells |';
          })
          .join('\n');
      result = result.replaceAll(entry.key, rows.isNotEmpty ? rows : entry.key);
    }
    return result;
  }

  String _renderInlineHtml(int start, int end) {
    if (start >= end) return '';
    final buf = StringBuffer();
    var pos = start;
    while (pos < end) {
      final st = _styles[pos];
      var next = pos + 1;
      while (next < end && _styles[next] == st) {
        next++;
      }
      var chunk = _escapeHtml(text.substring(pos, next));

      final cssParts = <String>[];
      if (st.color != null) cssParts.add('color: ${_colorToHex(st.color!)}');
      if (st.backgroundColor != null) {
        cssParts.add('background-color: ${_colorToHex(st.backgroundColor!)}');
      }
      if (st.fontSize != null) cssParts.add('font-size: ${st.fontSize!.round()}px');
      if (st.fontFamily != null) {
        final fam = switch (st.fontFamily) {
          'serif' => 'Georgia, Cambria, serif',
          'monospace' => 'Consolas, Menlo, monospace',
          _ => 'Arial, Helvetica, sans-serif',
        };
        cssParts.add('font-family: $fam');
      }

      if (st.code) {
        chunk =
            '<code style="background-color: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-family: monospace;">$chunk</code>';
      }
      if (st.bold) chunk = '<strong>$chunk</strong>';
      if (st.italic) chunk = '<em>$chunk</em>';
      if (st.underline) chunk = '<u>$chunk</u>';
      if (st.strikethrough) chunk = '<s>$chunk</s>';
      if (cssParts.isNotEmpty) {
        chunk = '<span style="${cssParts.join('; ')}">$chunk</span>';
      }
      if (st.linkUrl != null && st.linkUrl!.isNotEmpty) {
        chunk = '<a href="${_escapeAttr(st.linkUrl!)}" style="color: #0284c7;">$chunk</a>';
      }

      buf.write(chunk);
      pos = next;
    }
    return buf.toString();
  }

  /// Load HTML (e.g. edited in the HTML Source tab) back into the Rich Editor cleanly.
  void loadHtml(String html) {
    _pushUndoSnapshot();
    _htmlEmbeds.clear();
    _embedCounter = 0;

    final plainBuf = StringBuffer();
    final styles = <RichCharStyle>[];
    final lines = <RichLineStyle>[];

    // Extract any <table> blocks into tracked embeds so round-tripping preserves tables!
    var working = html.replaceAll('\r\n', '\n');
    working = working.replaceAllMapped(
      RegExp(r'<table\b[^>]*>.*?</table>', caseSensitive: false, dotAll: true),
      (m) {
        _embedCounter++;
        final token = '[Table #$_embedCounter]';
        _htmlEmbeds[token] = m.group(0)!;
        return '<p>$token</p>';
      },
    );

    // Normalize line breaks and split into top-level HTML blocks
    working = working
        .replaceAll(RegExp(r'<br\s*/?>', caseSensitive: false), '\n')
        .replaceAll(RegExp(r'<hr\b[^>]*/?>', caseSensitive: false), '<hr/>');

    final blockPattern = RegExp(
      r'<(h1|h2|h3|p|li|blockquote|pre|div|hr)([^>]*)>(.*?)</\1>|<hr/>',
      caseSensitive: false,
      dotAll: true,
    );
    final matches = blockPattern.allMatches(working).toList();

    if (matches.isEmpty) {
      final clean = _unescapeHtml(_stripHtmlTags(working));
      _replaceAllInternal(
        clean,
        List<RichCharStyle>.filled(clean.length, RichCharStyle.normal, growable: true),
        List<RichLineStyle>.filled('\n'.allMatches(clean).length + 1, RichLineStyle.normal, growable: true),
      );
      return;
    }

    var orderedIndex = 1;
    for (final m in matches) {
      final rawMatch = m.group(0) ?? '';
      if (rawMatch.toLowerCase().startsWith('<hr')) {
        if (plainBuf.isNotEmpty) {
          plainBuf.write('\n');
          styles.add(RichCharStyle.normal);
        }
        const rule = '──────────';
        plainBuf.write(rule);
        styles.addAll(List<RichCharStyle>.filled(rule.length, RichCharStyle.normal));
        lines.add(const RichLineStyle(blockType: RichBlockType.divider));
        continue;
      }

      final tag = (m.group(1) ?? 'p').toLowerCase();
      final attrs = m.group(2) ?? '';
      final inner = m.group(3) ?? '';

      var align = RichTextAlign.left;
      if (attrs.contains('text-align: center') || attrs.contains('text-align:center')) {
        align = RichTextAlign.center;
      } else if (attrs.contains('text-align: right') || attrs.contains('text-align:right')) {
        align = RichTextAlign.right;
      }

      final blockType = switch (tag) {
        'h1' => RichBlockType.h1,
        'h2' => RichBlockType.h2,
        'h3' => RichBlockType.h3,
        'blockquote' => RichBlockType.blockquote,
        'pre' => RichBlockType.codeBlock,
        'li' => _isInsideOrderedList(working, m.start)
            ? RichBlockType.orderedList
            : RichBlockType.bulletList,
        _ => RichBlockType.paragraph,
      };
      if (blockType != RichBlockType.orderedList) orderedIndex = 1;

      if (plainBuf.isNotEmpty) {
        plainBuf.write('\n');
        styles.add(RichCharStyle.normal);
      }

      var prefix = '';
      if (blockType == RichBlockType.bulletList) {
        prefix = '• ';
      } else if (blockType == RichBlockType.orderedList) {
        prefix = '${orderedIndex++}. ';
      }
      if (prefix.isNotEmpty) {
        plainBuf.write(prefix);
        styles.addAll(List<RichCharStyle>.filled(prefix.length, RichCharStyle.normal));
      }

      final parsedRuns = _parseInlineHtml(inner);
      for (final (segText, segStyle) in parsedRuns) {
        final subLines = segText.split('\n');
        for (var s = 0; s < subLines.length; s++) {
          if (s > 0) {
            plainBuf.write('\n');
            styles.add(RichCharStyle.normal);
            lines.add(RichLineStyle(blockType: blockType, align: align));
          }
          plainBuf.write(subLines[s]);
          styles.addAll(List<RichCharStyle>.filled(subLines[s].length, segStyle));
        }
      }
      lines.add(RichLineStyle(blockType: blockType, align: align));
    }

    final finalText = plainBuf.toString();
    _replaceAllInternal(
      finalText,
      styles,
      lines.isEmpty ? [RichLineStyle.normal] : lines,
    );
  }

  bool _isInsideOrderedList(String fullHtml, int offset) {
    final before = fullHtml.substring(0, offset).toLowerCase();
    final lastOl = before.lastIndexOf('<ol');
    final lastUl = before.lastIndexOf('<ul');
    return lastOl > lastUl && lastOl >= 0;
  }

  List<(String, RichCharStyle)> _parseInlineHtml(String fragment) {
    final runs = <(String, RichCharStyle)>[];
    final stack = <RichCharStyle>[RichCharStyle.normal];
    final tokenRe = RegExp(r'(<[^>]+>)|([^<]+)', dotAll: true);

    for (final m in tokenRe.allMatches(fragment)) {
      final tagToken = m.group(1);
      final textToken = m.group(2);
      if (textToken != null) {
        final decoded = _unescapeHtml(textToken);
        if (decoded.isNotEmpty) {
          runs.add((decoded, stack.last));
        }
      } else if (tagToken != null) {
        final lower = tagToken.toLowerCase();
        if (lower.startsWith('</')) {
          if (stack.length > 1) stack.removeLast();
        } else if (lower.endsWith('/>')) {
          continue;
        } else {
          var next = stack.last;
          if (lower.startsWith('<strong') || lower.startsWith('<b ') || lower == '<b>') {
            next = next.copyWith(bold: true);
          } else if (lower.startsWith('<em') || lower.startsWith('<i ') || lower == '<i>') {
            next = next.copyWith(italic: true);
          } else if (lower.startsWith('<u ') || lower == '<u>') {
            next = next.copyWith(underline: true);
          } else if (lower.startsWith('<s ') || lower == '<s>' || lower.startsWith('<del')) {
            next = next.copyWith(strikethrough: true);
          } else if (lower.startsWith('<code')) {
            next = next.copyWith(code: true);
          } else if (lower.startsWith('<a')) {
            final href = RegExp(r'''href\s*=\s*["']([^"']+)["']''', caseSensitive: false)
                .firstMatch(tagToken)
                ?.group(1);
            if (href != null) {
              next = next.copyWith(linkUrl: href, underline: true);
            }
          }
          // Parse inline CSS on <span> or any formatting tag
          final styleAttr = RegExp(r'''style\s*=\s*["']([^"']+)["']''', caseSensitive: false)
              .firstMatch(tagToken)
              ?.group(1);
          if (styleAttr != null) {
            final colorHex = RegExp(r'(?:^|;)\s*color\s*:\s*(#[0-9a-fA-F]{6})')
                .firstMatch(styleAttr)
                ?.group(1);
            if (colorHex != null) next = next.copyWith(color: _hexToColor(colorHex));

            final bgHex = RegExp(r'background-color\s*:\s*(#[0-9a-fA-F]{6})')
                .firstMatch(styleAttr)
                ?.group(1);
            if (bgHex != null) next = next.copyWith(backgroundColor: _hexToColor(bgHex));

            final fs = RegExp(r'font-size\s*:\s*(\d+)px').firstMatch(styleAttr)?.group(1);
            if (fs != null) next = next.copyWith(fontSize: double.tryParse(fs));

            if (styleAttr.contains('Georgia') || styleAttr.contains('serif')) {
              if (!styleAttr.contains('sans-serif')) {
                next = next.copyWith(fontFamily: 'serif');
              }
            } else if (styleAttr.contains('monospace')) {
              next = next.copyWith(fontFamily: 'monospace');
            }
          }
          stack.add(next);
        }
      }
    }
    return runs;
  }

  void _replaceAllInternal(
    String newText,
    List<RichCharStyle> newStyles,
    List<RichLineStyle> newLines,
  ) {
    _styles = newStyles;
    _lines = newLines;
    _lastText = newText;
    _enforceStyleLengthInvariant(newText.length);
    _enforceLineCountInvariant(newText);
    _internalUpdate = true;
    super.value = TextEditingValue(
      text: newText,
      selection: TextSelection.collapsed(offset: newText.length),
    );
    _internalUpdate = false;
    notifyListeners();
  }

  static String _escapeHtml(String s) => s
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;');

  static String _escapeAttr(String s) => _escapeHtml(s).replaceAll("'", '&#39;');

  static String _unescapeHtml(String s) => s
      .replaceAll('&nbsp;', ' ')
      .replaceAll('&quot;', '"')
      .replaceAll('&#39;', "'")
      .replaceAll('&gt;', '>')
      .replaceAll('&lt;', '<')
      .replaceAll('&amp;', '&');

  static String _stripHtmlTags(String s) =>
      _unescapeHtml(s.replaceAll(RegExp(r'<[^>]+>'), ''));

  static String _colorToHex(Color c) {
    final r = (c.r * 255).round().toRadixString(16).padLeft(2, '0');
    final g = (c.g * 255).round().toRadixString(16).padLeft(2, '0');
    final b = (c.b * 255).round().toRadixString(16).padLeft(2, '0');
    return '#$r$g$b';
  }

  static Color? _hexToColor(String hex) {
    final clean = hex.replaceFirst('#', '');
    if (clean.length != 6) return null;
    final val = int.tryParse(clean, radix: 16);
    if (val == null) return null;
    return Color(0xFF000000 | val);
  }
}
