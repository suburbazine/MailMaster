import 'package:material_ui/material_ui.dart';

import 'ui_preferences.dart';

/// Semantic theme palette extension so every MailMaster surface, border, and text tone adapts
/// cleanly across dark (Midnight Slate, OLED Black, Nordic Dusk) and light (Daylight Clean) modes.
@immutable
class MailMasterPalette extends ThemeExtension<MailMasterPalette> {
  const MailMasterPalette({
    required this.bg,
    required this.surface,
    required this.surfaceElevated,
    required this.border,
    required this.accent,
    required this.textPrimary,
    required this.textSecondary,
    required this.textMuted,
  });

  final Color bg;
  final Color surface;
  final Color surfaceElevated;
  final Color border;
  final Color accent;
  final Color textPrimary;
  final Color textSecondary;
  final Color textMuted;

  @override
  MailMasterPalette copyWith({
    Color? bg,
    Color? surface,
    Color? surfaceElevated,
    Color? border,
    Color? accent,
    Color? textPrimary,
    Color? textSecondary,
    Color? textMuted,
  }) {
    return MailMasterPalette(
      bg: bg ?? this.bg,
      surface: surface ?? this.surface,
      surfaceElevated: surfaceElevated ?? this.surfaceElevated,
      border: border ?? this.border,
      accent: accent ?? this.accent,
      textPrimary: textPrimary ?? this.textPrimary,
      textSecondary: textSecondary ?? this.textSecondary,
      textMuted: textMuted ?? this.textMuted,
    );
  }

  @override
  MailMasterPalette lerp(ThemeExtension<MailMasterPalette>? other, double t) {
    if (other is! MailMasterPalette) return this;
    return MailMasterPalette(
      bg: Color.lerp(bg, other.bg, t)!,
      surface: Color.lerp(surface, other.surface, t)!,
      surfaceElevated: Color.lerp(surfaceElevated, other.surfaceElevated, t)!,
      border: Color.lerp(border, other.border, t)!,
      accent: Color.lerp(accent, other.accent, t)!,
      textPrimary: Color.lerp(textPrimary, other.textPrimary, t)!,
      textSecondary: Color.lerp(textSecondary, other.textSecondary, t)!,
      textMuted: Color.lerp(textMuted, other.textMuted, t)!,
    );
  }
}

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

  static MailMasterPalette paletteFor(
    MailThemePreset preset,
    MailAccentPreset accentPreset,
  ) {
    final brightness =
        preset == MailThemePreset.daylight ? Brightness.light : Brightness.dark;
    final accent = accentPreset.colorForBrightness(brightness);
    switch (preset) {
      case MailThemePreset.midnight:
        return MailMasterPalette(
          bg: bgDark,
          surface: surfaceDark,
          surfaceElevated: surfaceElevated,
          border: borderDark,
          accent: accent,
          textPrimary: const Color(0xFFE6EDF3),
          textSecondary: const Color(0xFF9BA7B4),
          textMuted: const Color(0xFF6E7A89),
        );
      case MailThemePreset.oled:
        return MailMasterPalette(
          bg: const Color(0xFF000000),
          surface: const Color(0xFF0A0D12),
          surfaceElevated: const Color(0xFF141923),
          border: const Color(0xFF232A36),
          accent: accent,
          textPrimary: const Color(0xFFF3F6FA),
          textSecondary: const Color(0xFFA0ACBA),
          textMuted: const Color(0xFF6D7887),
        );
      case MailThemePreset.nord:
        return MailMasterPalette(
          bg: const Color(0xFF1E2430),
          surface: const Color(0xFF262E3D),
          surfaceElevated: const Color(0xFF313B4E),
          border: const Color(0xFF3D4960),
          accent: accent,
          textPrimary: const Color(0xFFECEFF4),
          textSecondary: const Color(0xFFB8C2D4),
          textMuted: const Color(0xFF8894AA),
        );
      case MailThemePreset.daylight:
        return MailMasterPalette(
          bg: const Color(0xFFF3F6FA),
          surface: const Color(0xFFFFFFFF),
          surfaceElevated: const Color(0xFFEAF0F7),
          border: const Color(0xFFD5DFEC),
          accent: accent,
          textPrimary: const Color(0xFF0F172A),
          textSecondary: const Color(0xFF475569),
          textMuted: const Color(0xFF64748B),
        );
    }
  }

  static MailMasterPalette paletteOf(BuildContext context) {
    return Theme.of(context).extension<MailMasterPalette>() ??
        paletteFor(MailThemePreset.midnight, MailAccentPreset.cyan);
  }

  static ThemeData darkTheme() => buildTheme(UiPreferences.defaults(isDesktop: true));

  static ThemeData buildTheme(UiPreferences prefs) {
    final isLight = prefs.themePreset == MailThemePreset.daylight;
    final palette = paletteFor(prefs.themePreset, prefs.accentPreset);
    final scheme = isLight
        ? ColorScheme.light(
            primary: palette.accent,
            secondary: const Color(0xFF4F46E5),
            surface: palette.surface,
            error: criticalRed,
            onPrimary: Colors.white,
            onSurface: palette.textPrimary,
          )
        : ColorScheme.dark(
            primary: palette.accent,
            secondary: const Color(0xFF818CF8),
            surface: palette.surface,
            error: criticalRed,
            onPrimary: const Color(0xFF06131F),
            onSurface: palette.textPrimary,
          );

    return ThemeData(
      useMaterial3: true,
      brightness: isLight ? Brightness.light : Brightness.dark,
      colorScheme: scheme,
      scaffoldBackgroundColor: palette.bg,
      extensions: [palette],
      cardTheme: CardThemeData(
        color: palette.surface,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(color: palette.border),
        ),
      ),
      appBarTheme: AppBarTheme(
        backgroundColor: palette.surface,
        foregroundColor: palette.textPrimary,
        elevation: 0,
        surfaceTintColor: Colors.transparent,
      ),
      dividerTheme: DividerThemeData(color: palette.border, thickness: 1),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: palette.surfaceElevated,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: palette.border),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: palette.border),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: palette.accent, width: 1.5),
        ),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: palette.surfaceElevated,
        side: BorderSide(color: palette.border),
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
