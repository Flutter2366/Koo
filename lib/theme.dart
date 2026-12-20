import 'package:material_ui/material_ui.dart';

import 'ui/theme_settings.dart';

/// Material 3 Expressive 主题。
///
/// 色板：ColorScheme.fromSeed，方案/色相由 ThemeSettings 提供
/// （设置页可自选四档预设 + 色相滑杆，纯内存会话生效）。
/// 字节解剖条使用高辨识度双主题色板（亮/暗两套）。
class KooThemes {
  KooThemes._();

  /// 兼容引用（默认种子紫，hue≈274）
  static Color get seed => ThemeSettings.instance.seedColor;

  static ThemeData light() => _build(Brightness.light);
  static ThemeData dark() => _build(Brightness.dark);

  static ThemeData _build(Brightness brightness) {
    final scheme = ThemeSettings.instance.scheme(brightness);
    final isDark = brightness == Brightness.dark;
    return ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      // 正文字体：微软雅黑（Latin 与中文同字族渲染，粗细一致）；
      // 等宽 Consolas 仅在数据/十六进制组件内显式指定。
      fontFamily: 'Microsoft YaHei UI',
      fontFamilyFallback: const ['Microsoft YaHei', 'Segoe UI', 'Roboto'],
      scaffoldBackgroundColor:
          isDark ? scheme.surface : scheme.surfaceContainerLowest,
      cardTheme: CardThemeData(
        elevation: 0,
        color: isDark
            ? scheme.surfaceContainerLow
            : scheme.surfaceContainerLowest,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: BorderSide(
              color: scheme.outlineVariant.withValues(alpha: 0.6)),
        ),
        margin: EdgeInsets.zero,
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          shape: const StadiumBorder(),
          padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 14),
        ),
      ),
      chipTheme: ChipThemeData(
        shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10)),
      ),
      dividerTheme: DividerThemeData(
          color: scheme.outlineVariant.withValues(alpha: 0.5)),
    );
  }

  // ---- 字节解剖双主题色板（亮/暗各一套，高辨识度） ----
  // Nonce (12B)
  static const nonceLight = Color(0xFF7C4DFF);
  static const nonceDark = Color(0xFFB39DDB);
  // Ciphertext
  static const ctLight = Color(0xFF00897B);
  static const ctDark = Color(0xFF80CBC4);
  // Tag (16B)
  static const tagLight = Color(0xFFF59E0B);
  static const tagDark = Color(0xFFFFD54F);
  // SealedBox epk (32B)
  static const epkLight = Color(0xFF5B57C2);
  static const epkDark = Color(0xFF9FA8DA);
  // JWT 三段
  static const jwtHeaderLight = Color(0xFFD81B60);
  static const jwtHeaderDark = Color(0xFFF06292);
  static const jwtPayloadLight = Color(0xFF1E88E5);
  static const jwtPayloadDark = Color(0xFF64B5F6);
  static const jwtSigLight = Color(0xFF43A047);
  static const jwtSigDark = Color(0xFF81C784);

  static Color nonce(bool dark) => dark ? nonceDark : nonceLight;
  static Color ct(bool dark) => dark ? ctDark : ctLight;
  static Color tag(bool dark) => dark ? tagDark : tagLight;
  static Color epk(bool dark) => dark ? epkDark : epkLight;
}
