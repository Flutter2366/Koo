import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../core/l10n.dart';

/// M3E 配色方案自选（参考 Android 17 主题取色器交互）。
///
/// 预设四档（对应 DynamicSchemeVariant）+ 色相滑杆 0-360，
/// 亮/暗两套 ColorScheme 实时生成。
///
/// 持久化：**应用内存储**（优先 exe 同目录 theme.json，便携包随目录走；
/// 不可写时回退 %LOCALAPPDATA%\koo\theme.json）。
/// 仅保存外观偏好（方案+色相），不含任何密钥/载荷/令牌——
/// 零落盘原则针对敏感数据，外观偏好明确例外并如实标注。
class ThemePreset {
  const ThemePreset(this.label, this.variant, this.note);
  final String label;
  final DynamicSchemeVariant variant;
  final String note;
}

/// 预设四档（标签三语化：getter 每次按当前语言取值）
List<ThemePreset> get kooThemePresets => <ThemePreset>[
      ThemePreset(L10n.t('中性', '中性', 'Neutral'),
          DynamicSchemeVariant.neutral, L10n.t('低饱和 · 极简冷静',
              '低飽和 · 極簡冷靜', 'Low chroma · minimal')),
      ThemePreset(L10n.t('柔和', '柔和', 'Soft'),
          DynamicSchemeVariant.tonalSpot, L10n.t('标准 M3 色调',
              '標準 M3 色調', 'Standard M3 tonal')),
      ThemePreset(L10n.t('明亮', '明亮', 'Bright'),
          DynamicSchemeVariant.vibrant, L10n.t('高饱和 · 鲜活',
              '高飽和 · 鮮活', 'High chroma · vivid')),
      ThemePreset(L10n.t('大胆', '大膽', 'Bold'),
          DynamicSchemeVariant.expressive, L10n.t('M3 Expressive 表达性',
              'M3 Expressive 表達性', 'M3 Expressive')),
    ];

class ThemeSettings extends ChangeNotifier {
  ThemeSettings._();

  static final ThemeSettings instance = ThemeSettings._();

  /// 默认大胆（M3 Expressive）· 种子紫（hue≈274）
  DynamicSchemeVariant variant = DynamicSchemeVariant.expressive;
  double hue = 274;

  bool loaded = false;

  Color get seedColor =>
      HSLColor.fromAHSL(1.0, hue, 0.62, 0.52).toColor();

  ColorScheme scheme(Brightness brightness) => ColorScheme.fromSeed(
        seedColor: seedColor,
        brightness: brightness,
        dynamicSchemeVariant: variant,
        contrastLevel: 0.0,
      );

  void apply({DynamicSchemeVariant? newVariant, double? newHue}) {
    variant = newVariant ?? variant;
    hue = newHue ?? hue;
    notifyListeners();
    _save();
  }

  /// 界面语言（auto/zhHans/zhTw/en），持久化于 theme.json
  String get languagePref => L10n.prefName;

  void setLanguage(String name) {
    L10n.prefByName = name;
    notifyListeners();
    _save();
  }

  // ---- 应用内存储（theme.json） ----

  File? _file;

  File? get _target {
    if (_file != null) return _file;
    try {
      // 便携优先：exe 同目录
      final exeDir =
          File(Platform.resolvedExecutable).parent.path;
      final portable = File('$exeDir\\theme.json');
      final probe = File('$exeDir\\.koo_write_probe');
      probe.writeAsStringSync('x');
      probe.deleteSync();
      return _file = portable;
    } catch (_) {
      // 回退：用户本地应用数据目录
      final base = Platform.environment['LOCALAPPDATA'];
      if (base == null) return null;
      try {
        final dir = Directory('$base\\koo');
        dir.createSync(recursive: true);
        return _file = File('${dir.path}\\theme.json');
      } catch (_) {
        return null;
      }
    }
  }

  /// 启动时载入（main 里 await 一次）。
  Future<void> load() async {
    loaded = true;
    try {
      final f = _target;
      if (f == null || !f.existsSync()) return;
      final j = jsonDecode(f.readAsStringSync()) as Map<String, dynamic>;
      final name = j['variant'] as String?;
      final v = DynamicSchemeVariant.values
          .where((e) => e.name == name)
          .firstOrNull;
      if (v != null) variant = v;
      final h = (j['hue'] as num?)?.toDouble();
      if (h != null) hue = h.clamp(0, 360);
      final lang = j['language'] as String?;
      if (lang != null) L10n.prefByName = lang;
    } catch (_) {
      // 坏文件忽略，保持默认
    }
  }

  Future<void> _save() async {
    try {
      final f = _target;
      if (f == null) return;
      await f.writeAsString(jsonEncode(<String, dynamic>{
        'variant': variant.name,
        'hue': hue,
        'language': L10n.prefName,
      }), flush: true);
    } catch (_) {
      // 写失败静默（不影响运行）
    }
  }
}
