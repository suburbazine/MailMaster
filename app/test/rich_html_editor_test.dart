import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/features/mail/rich_html_editor.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  test('RichHtmlEditorController formats inline runs, headings, lists, links, and tables to HTML', () {
    final ctrl = RichHtmlEditorController(initialText: 'Hello World\nItem one');

    // Make "Hello" bold + cyan
    ctrl.selection = const TextSelection(baseOffset: 0, extentOffset: 5);
    ctrl.toggleBold();
    ctrl.setTextColor(const Color(0xFF22D3EE));

    // Make first line H1
    ctrl.selection = const TextSelection.collapsed(offset: 2);
    ctrl.setBlockType(RichBlockType.h1);

    // Make second line a bulleted list item
    ctrl.selection = const TextSelection.collapsed(offset: 14);
    ctrl.setBlockType(RichBlockType.bulletList);

    // Insert link at end
    ctrl.selection = TextSelection.collapsed(offset: ctrl.text.length);
    ctrl.applyLink('https://xtremission.com', linkText: ' Xtremission');

    // Insert 2x2 table
    ctrl.insertHtmlTable(rows: 2, cols: 2);

    final html = ctrl.toHtml();
    expect(html, contains('<h1>'));
    expect(html, contains('<strong>Hello</strong>'));
    expect(html, contains('color: #22d3ee'));
    expect(html, contains('<ul>'));
    expect(html, contains('<li>Item one'));
    expect(html, contains('href="https://xtremission.com"'));
    expect(html, contains('<table'));
    expect(html, contains('Header 1'));

    final plain = ctrl.toPlainText();
    expect(plain, contains('Hello World'));
    expect(plain, contains('| Header 1 | Header 2 |'));
  });

  test('RichHtmlEditorController supports undo/redo and HTML round-trip loading', () {
    final ctrl = RichHtmlEditorController();
    ctrl.loadHtml('<h2>Title</h2><p>Normal <strong>Bold</strong> and <em>Italic</em></p>');

    expect(ctrl.text, contains('Title'));
    expect(ctrl.text, contains('Normal Bold and Italic'));

    final exported = ctrl.toHtml();
    expect(exported, contains('<h2>Title</h2>'));
    expect(exported, contains('<strong>Bold</strong>'));
    expect(exported, contains('<em>Italic</em>'));

    expect(ctrl.canUndo, isTrue);
    ctrl.undo();
    expect(ctrl.text, isEmpty);
    expect(ctrl.canRedo, isTrue);
    ctrl.redo();
    expect(ctrl.text, contains('Title'));
  });
}
