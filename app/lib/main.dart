import 'package:material_ui/material_ui.dart';

import 'core/theme.dart';
import 'features/mail/home_shell.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const MailMasterApp());
}

class MailMasterApp extends StatelessWidget {
  const MailMasterApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'MailMaster',
      debugShowCheckedModeBanner: false,
      theme: MailMasterTheme.darkTheme(),
      home: const HomeShell(),
    );
  }
}
