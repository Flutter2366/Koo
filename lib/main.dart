import 'package:material_ui/material_ui.dart';

import 'core/runtime_mode.dart';
import 'theme.dart';
import 'ui/app_shell.dart';
import 'ui/server_home.dart';
import 'ui/theme_settings.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // 载入应用内存储的主题偏好（theme.json）
  await ThemeSettings.instance.load();
  runApp(const KooApp());
}

/// 同一个 exe 双模式（运行时读命令行参数，无需二次构建）：
///   koo.exe            → 客户端工作台（六视图 + 设置）
///   koo.exe --server   → 模拟服务端 GUI（收请求/验签/拦截日志）
/// 主题纯跟随 Windows 系统深浅色；配色方案用户自选（应用内存储）。
class KooApp extends StatelessWidget {
  const KooApp({super.key});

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
        home: serverMode ? const ServerHome() : const AppShell(),
        debugShowCheckedModeBanner: false,
      ),
    );
  }
}
