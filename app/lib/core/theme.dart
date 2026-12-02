import 'package:material_ui/material_ui.dart';

class MailMasterTheme {
  static const Color bgDark = Color(0xFF0D1117);
  static const Color surfaceDark = Color(0xFF161B22);
  static const Color surfaceElevated = Color(0xFF1F2630);
  static const Color borderDark = Color(0xFF2D3542);
  static const Color accentCyan = Color(0xFF38BDF8);
  static const Color safeGreen = Color(0xFF22C55E);
  static const Color lowBlue = Color(0xFF60A5FA);
  static const Color warnAmber = Color(0xFFF59E0B);
  static const Color highOrange = Color(0xFFF97316);
  static const Color criticalRed = Color(0xFFEF4444);

  static ThemeData darkTheme() {
    final scheme = ColorScheme.dark(
      primary: accentCyan,
      secondary: const Color(0xFF818CF8),
      surface: surfaceDark,
      error: criticalRed,
      onPrimary: const Color(0xFF06131F),
      onSurface: const Color(0xFFE6EDF3),
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: scheme,
      scaffoldBackgroundColor: bgDark,
      cardTheme: CardThemeData(
        color: surfaceDark,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: const BorderSide(color: borderDark),
        ),
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: surfaceDark,
        foregroundColor: Color(0xFFE6EDF3),
        elevation: 0,
        surfaceTintColor: Colors.transparent,
      ),
      dividerTheme: const DividerThemeData(color: borderDark, thickness: 1),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: surfaceElevated,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: borderDark),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: borderDark),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: accentCyan, width: 1.5),
        ),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: surfaceElevated,
        side: const BorderSide(color: borderDark),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
    );
  }

  static Color threatColor(String level) {
    switch (level.toLowerCase()) {
      case 'safe':
        return safeGreen;
      case 'low':
        return lowBlue;
      case 'medium':
        return warnAmber;
      case 'high':
        return highOrange;
      case 'critical':
      case 'blocked':
        return criticalRed;
      default:
        return lowBlue;
    }
  }

  static IconData threatIcon(String level) {
    switch (level.toLowerCase()) {
      case 'safe':
        return Icons.verified_user_rounded;
      case 'low':
        return Icons.shield_outlined;
      case 'medium':
        return Icons.warning_amber_rounded;
      case 'high':
        return Icons.gpp_maybe_rounded;
      case 'critical':
      case 'blocked':
        return Icons.gpp_bad_rounded;
      default:
        return Icons.shield_outlined;
    }
  }
}
