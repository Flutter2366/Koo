import 'package:material_ui/material_ui.dart';
import 'package:package_info_plus/package_info_plus.dart';

import 'core/protocol_config.dart';
import 'core/runtime_mode.dart';
import 'theme.dart';
import 'ui/app_shell.dart';
import 'ui/server_home.dart';
import 'ui/theme_settings.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // 载入应用内存储的主题偏好（theme.json）
  await ThemeSettings.instance.load();
  // v2.5.1：协议版本单一来源 = pubspec（构建期注入 exe，运行期读取）。
  // user-agent / x-koo-version 与应用版本严格同源，绝不漂移；
  // 纯 Dart CLI（tool/koo_server.dart）走 kKooClientVersion 回退常量。
  final pkg = await PackageInfo.fromPlatform();
  final config = KooProtocolConfig.withAppVersion(
    pkg.version,
    build: pkg.buildNumber.isEmpty ? '1' : pkg.buildNumber,
  );
  runApp(KooApp(config: config));
}

/// 同一个 exe 双模式（运行时读命令行参数，无需二次构建）：
///   koo.exe            → 客户端工作台（六视图 + 设置）
///   koo.exe --server   → 模拟服务端 GUI（收请求/验签/拦截日志）
/// 主题纯跟随 Windows 系统深浅色；配色方案用户自选（应用内存储）。
class KooApp extends StatelessWidget {
  // 构造器携带运行时注入的应用版本 config（package_info_plus），无法 const
  // ignore: prefer_const_constructors_in_immutables
  KooApp({super.key, required this.config});

  final KooProtocolConfig config;

  @override
  Widget build(BuildContext context) {
    final serverMode = isServerMode;
    return AnimatedBuilder(
      animation: ThemeSettings.instance,
      builder: (context, _) => MaterialApp(
        title: serverMode ? 'Koo · 模拟服务端' : 'Koo · 信封算法工作台',
        theme: KooThemes.light(),
        darkTheme: KooThemes.dark(),
        themeMode: ThemeMode.system,
        home: serverMode ? ServerHome(config: config) : AppShell(config: config),
        debugShowCheckedModeBanner: false,
      ),
    );
  }
}
