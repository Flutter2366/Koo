import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../core/l10n.dart';
import '../core/runtime_mode.dart';
import 'anatomy_view.dart';
import 'anatomy_widgets.dart' show RoleBadge;
import 'attack_lab_view.dart';
import 'flow_view.dart';
import 'log_view.dart';
import 'memory_view.dart';
import 'server_view.dart';
import 'settings_view.dart';
import 'workbench_controller.dart';

/// 工作台外壳：左侧 NavigationRail 五视图 + 顶栏服务端地址/状态/一键全链路。
class AppShell extends StatefulWidget {
  const AppShell({super.key});

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  late final WorkbenchController _controller = WorkbenchController();
  late final TextEditingController _endpointCtrl = TextEditingController(
    text: '127.0.0.1:5577',
  );
  int _index = 0;

  List<(IconData, String)> get _destinations => <(IconData, String)>[
        (Icons.route, t('流程链路', '流程鏈路', 'Flow')),
        (Icons.grid_view_outlined,
            t('字节解剖', '位元組解剖', 'Byte Anatomy')),
        (Icons.dns_outlined, t('服务端视角', '伺服器視角', 'Server View')),
        (Icons.science_outlined,
            t('红蓝对抗台', '紅藍對抗台', 'Attack Lab')),
        (Icons.memory_outlined, t('内存演示', '記憶體演示', 'Memory')),
        (Icons.terminal, t('运行日志', '執行日誌', 'Logs')),
        (Icons.settings_outlined, t('设置', '設定', 'Settings')),
      ];

  @override
  void initState() {
    super.initState();
    // 服务端 GUI「启动客户端」会带 --connect host:port 拉起本进程
    final connect = connectArg;
    if (connect != null) {
      _endpointCtrl.text = connect;
      _controller.setEndpoint(connect);
    }
    // F5 = 一键全链路。全局硬件级监听：不依赖焦点树，
    // 点击页面任何元素/输入框后热键依然可用。
    HardwareKeyboard.instance.addHandler(_onKey);
    // 真正一键：启动即探活，离线（仅本机回环）则自动拉起服务端窗口
    () async {
      await _controller.pingServer();
      if (!_controller.serverOk) {
        await _controller.ensureServerAvailable();
      }
    }();
  }

  bool _onKey(KeyEvent event) {
    if (event is KeyDownEvent &&
        event.logicalKey == LogicalKeyboardKey.f5 &&
        !_controller.running) {
      _run();
      return true;
    }
    return false;
  }

  @override
  void dispose() {
    HardwareKeyboard.instance.removeHandler(_onKey);
    _endpointCtrl.dispose();
    _controller.shutdownSpawnedServer();
    _controller.dispose();
    super.dispose();
  }

  Future<void> _run() async {
    final err = await _controller.runLoop();
    if (err != null && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(t(
              '全链路失败：服务端不可达（自动拉起也未成功，'
              '请检查地址或手动运行 koo.exe --server）',
              '全鏈路失敗：伺服器不可達（自動拉起也未成功，'
                  '請檢查位址或手動執行 koo.exe --server）',
              'Loop failed: server unreachable (auto-start also failed; '
                  'check the address or run koo.exe --server manually)')),
          backgroundColor: Theme.of(context).colorScheme.error,
          duration: const Duration(seconds: 4),
        ),
      );
    }
  }

  @override
  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            RoleBadge(
              label: t('客户端', '客戶端', 'Client'),
              icon: Icons.desktop_windows,
            ),
            const SizedBox(width: 12),
            Text(
              t('koo · 信封算法工作台', 'koo · 信封演算法工作臺',
                  'koo · Envelope Algorithm Workbench'),
            ),
          ],
        ),
        actions: [
          SizedBox(
            width: 190,
            child: TextField(
              controller: _endpointCtrl,
              onChanged: _controller.setEndpoint,
              onSubmitted: (_) => _controller.pingServer(),
              textAlignVertical: TextAlignVertical.center,
              style: const TextStyle(fontFamily: 'Consolas', fontSize: 12.5),
              decoration: InputDecoration(
                isDense: true,
                labelText: t('服务端地址', '伺服器位址', 'Server address'),
                border: const OutlineInputBorder(),
                contentPadding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                suffixIcon: IconButton(
                  tooltip: t('探活', '探活', 'Ping'),
                  onPressed: () => _controller.pingServer(),
                  icon: const Icon(Icons.wifi_find, size: 18),
                ),
              ),
            ),
          ),
          const SizedBox(width: 8),
          AnimatedBuilder(
            animation: _controller,
            builder: (context, _) {
              final ok = _controller.serverOk;
              return Tooltip(
                message: ok
                    ? '${t('服务端在线', '伺服器線上', 'Server online')} · ${_controller.origin}'
                    : t('服务端离线 · 将在运行时自动拉起',
                        '伺服器離線 · 執行時自動拉起',
                        'Server offline · will auto-start on run'),
                child: InkWell(
                  onTap: () => _controller.pingServer(),
                  borderRadius: BorderRadius.circular(999),
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 6,
                    ),
                    decoration: BoxDecoration(
                      color: ok ? cs.primaryContainer : cs.errorContainer,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Row(
                      children: [
                        Icon(
                          ok ? Icons.check_circle : Icons.error_outline,
                          size: 14,
                          color: ok
                              ? cs.onPrimaryContainer
                              : cs.onErrorContainer,
                        ),
                        const SizedBox(width: 6),
                        Text(
                          ok
                              ? t('在线', '線上', 'Online')
                              : t('离线', '離線', 'Offline'),
                          style: TextStyle(
                            fontSize: 12,
                            color: ok
                                ? cs.onPrimaryContainer
                                : cs.onErrorContainer,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              );
            },
          ),
          const SizedBox(width: 8),
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: FilledButton.icon(
              onPressed: _controller.running ? null : _run,
              icon: _controller.running
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.play_arrow, size: 18),
              label: Text(t('一键全链路', '一鍵全鏈路', 'Run full loop')),
            ),
          ),
        ],
      ),
      body: AnimatedBuilder(
        animation: _controller,
        builder: (context, _) => Row(
          children: [
            NavigationRail(
              selectedIndex: _index,
              onDestinationSelected: (i) => setState(() => _index = i),
              labelType: NavigationRailLabelType.all,
              minWidth: 88,
              destinations: [
                for (final d in _destinations)
                  NavigationRailDestination(
                    icon: Icon(d.$1, size: 22),
                    selectedIcon: Icon(d.$1, size: 22),
                    label: Text(
                      d.$2,
                      style: const TextStyle(fontSize: 11.5),
                    ),
                  ),
              ],
            ),
            VerticalDivider(
              width: 1,
              thickness: 1,
              color: cs.outlineVariant.withValues(alpha: 0.6),
            ),
            Expanded(
              child: IndexedStack(
                index: _index,
                children: [
                  FlowView(controller: _controller),
                  AnatomyView(controller: _controller),
                  ServerView(controller: _controller),
                  AttackLabView(controller: _controller),
                  MemoryView(controller: _controller),
                  LogView(controller: _controller),
                  SettingsView(config: _controller.config),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
