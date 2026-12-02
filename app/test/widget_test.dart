import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mailmaster/core/theme.dart';

void main() {
  test('MailMaster theme threat color mapping', () {
    expect(MailMasterTheme.threatColor('safe'), MailMasterTheme.safeGreen);
    expect(MailMasterTheme.threatColor('critical'), MailMasterTheme.criticalRed);
    expect(MailMasterTheme.threatIcon('critical'), Icons.gpp_bad_rounded);
  });
}
