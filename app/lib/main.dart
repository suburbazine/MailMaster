import 'package:material_ui/material_ui.dart';

import 'core/theme.dart';
import 'core/ui_preferences.dart';
import 'features/mail/home_shell.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const MailMasterApp());
}

class MailMasterApp extends StatelessWidget {
  const MailMasterApp({super.key});

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: UiPreferencesController.instance,
      builder: (context, _) {
        final prefs = UiPreferencesController.instance.value;
        return MaterialApp(
          title: 'MailMaster',
          debugShowCheckedModeBanner: false,
          theme: MailMasterTheme.buildTheme(prefs),
          home: const HomeShell(),
        );
      },
    );
  }
}
