import 'dart:io';

/// 轻量三语支持：简体中文 / 繁體中文 / English，默认跟随系统自动检测。
/// 用法：t('客户端', '客戶端', 'Client')——三种文案就地书写，
/// 按当前语言取值；语言切换由 ThemeSettings.notifyListeners 触发全局重建。
enum AppLanguage { auto, zhHans, zhTw, en }

class L10n {
  L10n._();

  /// 用户偏好（'auto' = 跟随系统），持久化于 theme.json
  static String pref = 'auto';

  static AppLanguage get effective {
    switch (pref) {
      case 'zhHans':
        return AppLanguage.zhHans;
      case 'zhTw':
        return AppLanguage.zhTw;
      case 'en':
        return AppLanguage.en;
      default:
        break;
    }
    // 自动检测系统 locale（如 zh_CN / zh_TW / en_US）
    final loc = Platform.localeName.toLowerCase().replaceAll('_', '-');
    if (loc.startsWith('zh-tw') ||
        loc.startsWith('zh-hk') ||
        loc.startsWith('zh-mo') ||
        loc.contains('hant')) {
      return AppLanguage.zhTw;
    }
    if (loc.startsWith('zh')) {
      return AppLanguage.zhHans;
    }
    return AppLanguage.en;
  }

  /// 三语取值
  static String t(String zhHans, String zhTw, String en) {
    switch (effective) {
      case AppLanguage.zhTw:
        return zhTw;
      case AppLanguage.en:
        return en;
      case AppLanguage.auto:
      case AppLanguage.zhHans:
        return zhHans;
    }
  }

  /// theme.json 里的语言字段 → AppLanguage
  static set prefByName(String name) {
    pref = const {'zhHans', 'zhTw', 'en', 'auto'}.contains(name)
        ? name
        : 'auto';
  }

  static String get prefName => pref;
}

/// 全局便捷取值（UI 文件 import l10n 后直接写 t('简', '繁', 'EN')）
String t(String zhHans, String zhTw, String en) =>
    L10n.t(zhHans, zhTw, en);
