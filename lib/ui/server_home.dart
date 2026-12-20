import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import '../core/l10n.dart';
import '../core/protocol_config.dart';

import '../core/runtime_mode.dart';
import '../server/mock_server.dart';
import 'anatomy_widgets.dart' show KvRow, RoleBadge;
import 'theme_picker.dart';

/// 服务端模式 GUI（koo.exe --server）。
///
/// 只做真实服务器该做的事：接收请求 → 真实验证 → 展示客户端发来的
/// 数据与判定结果；不承担任何客户端侧的算法演示。
class ServerHome extends StatefulWidget {
  // 构造器携带运行时注入的协议版本 config，无法 const
  // ignore: prefer_const_constructors_in_immutables
  ServerHome({super.key, required this.config});

  final KooProtocolConfig config;

  @override
  State<ServerHome> createState() => _ServerHomeState();
}

class _ServerHomeState extends State<ServerHome> {
  late final MockServer _server = MockServer(config: widget.config);
  late int _port = 0;
  bool _started = false;
  String? _bindError;
  int _tick = 0;

  @override
  void initState() {
    super.initState();
    _server.onLog = (_) => _bump();
    _server.onRequestRecord = (_) => _bump();
    _bind();
  }

  Future<void> _bind() async {
    // 首选命令行 --port（客户端自拉起时指定），否则 5577
    var preferred = 5577;
    var explicitPort = false;
    final args = parseProcessArgs();
    for (var i = 0; i < args.length; i++) {
      if (args[i] == '--port' && i + 1 < args.length) {
        final v = int.tryParse(args[i + 1]);
        if (v != null) {
          preferred = v;
          explicitPort = true;
        }
      }
    }
    try {
      _port = await _server.start(port: preferred);
    } catch (_) {
      // 显式 --port 是客户端自拉起的契约：换端口会让客户端探活打到
      // 别的进程上；此时必须报错而不是静默换随机端口
      if (explicitPort) {
        _bindError = '指定端口 $preferred 被占用，无法启动（客户端将探活失败）';
      } else {
        try {
          _port = await _server.start();
        } catch (e) {
          _bindError = e.toString();
        }
      }
    }
    if (mounted) {
      setState(() => _started = true);
    }
  }

  void _bump() {
    if (mounted) setState(() => _tick++);
  }

  Future<void> _launchClient() async {
    // 同一个 exe 不带参数 = 客户端工作台；--connect 自动填服务端地址
    try {
      final exe = Platform.resolvedExecutable;
      await Process.start(exe, <String>['--connect', '127.0.0.1:$_port'],
          mode: ProcessStartMode.detached);
      _server.onLog?.call(t('已启动客户端窗口（--connect 127.0.0.1:$_port）', '已啟動客戶端視窗（--connect 127.0.0.1:$_port）', 'Client window launched (--connect 127.0.0.1:$_port)'));
      _bump();
    } catch (e) {
      _server.onLog?.call(t('启动客户端失败：', '啟動客戶端失敗：', 'Failed to launch client: ') + e.toString());
      _bump();
    }
  }

  void _copyBindLine() {
    Clipboard.setData(ClipboardData(text: 'http://127.0.0.1:$_port'));
  }

  @override
  void dispose() {
    _server.stop();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        title: const Row(
          children: [
            RoleBadge(label: '服务端', icon: Icons.dns),
            SizedBox(width: 12),
            Text('Koo · 模拟服务端（独立进程）'),
          ],
        ),
        actions: [
          IconButton(
            tooltip: '外观 · M3E 配色方案',
            onPressed: () => showDialog(
              context: context,
              builder: (context) => AlertDialog(
                title: const Text('外观 · M3E 配色方案'),
                content: const SizedBox(
                    width: 420, child: ThemePicker(compact: true)),
                actions: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(),
                    child: const Text('完成'),
                  ),
                ],
              ),
            ),
            icon: const Icon(Icons.settings_outlined),
          ),
          FilledButton.icon(
            onPressed: _started ? _launchClient : null,
            icon: const Icon(Icons.launch, size: 18),
            label: Text(t('启动客户端', '啟動客戶端', 'Launch client')),
          ),
          const SizedBox(width: 8),
          FilledButton.tonal(
            onPressed: _started
                ? () {
                    _server.resetSessions();
                    _bump();
                  }
                : null,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.restart_alt, size: 18),
                const SizedBox(width: 6),
                Text(t('重置会话池', '重置會話池', 'Reset session pool')),
              ],
            ),
          ),
          const SizedBox(width: 12),
        ],
      ),
      body: LayoutBuilder(builder: (context, bc) {
        final recordsTitle = Text(t('客户端发来的数据（最近 30 条，实时）', '客戶端發來的資料（最近 30 條，實時）', 'Data received from clients (last 30, live)'),
            style: Theme.of(context)
                .textTheme
                .titleSmall
                ?.copyWith(fontWeight: FontWeight.bold));
        Widget recordsBody;
        if (!_started) {
          recordsBody = const Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: CircularProgressIndicator()),
          );
        } else if (_server.records.isEmpty) {
          recordsBody = Card(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Column(
                children: [
                  Icon(Icons.inbox_outlined, size: 40, color: cs.primary),
                  const SizedBox(height: 8),
                  Text(t('等待客户端请求…', '等待客戶端請求…', 'Waiting for client requests…')),
                  Text(t('点上方「启动客户端」自动拉起客户端窗口', '點上方「啟動客戶端」自動拉起客戶端視窗', 'Click Launch-client above to open a client window'),
                      style: TextStyle(
                          fontSize: 12, color: cs.onSurfaceVariant)),
                ],
              ),
            ),
          );
        } else {
          recordsBody = Column(
            children: [
              for (final r in _server.records.reversed)
                _requestCard(context, r),
            ],
          );
        }
        final wide = bc.maxWidth >= 1100;
        if (!wide) {
          return ListView(
            padding: const EdgeInsets.all(14),
            children: [
              _statusCard(context),
              const SizedBox(height: 12),
              recordsTitle,
              const SizedBox(height: 8),
              recordsBody,
            ],
          );
        }
        // 宽屏双栏：左状态 / 右实时请求流
        return ListView(
          padding: const EdgeInsets.all(14),
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(flex: 4, child: _statusCard(context)),
                const SizedBox(width: 14),
                Expanded(
                  flex: 7,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      recordsTitle,
                      const SizedBox(height: 8),
                      recordsBody,
                    ],
                  ),
                ),
              ],
            ),
          ],
        );
      }),
    );
  }

  Widget _statusCard(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              Icon(Icons.dns, size: 18, color: cs.primary),
              const SizedBox(width: 8),
              Text(t('服务状态', '服務狀態', 'Server status'),
                  style: Theme.of(context)
                      .textTheme
                      .titleSmall
                      ?.copyWith(fontWeight: FontWeight.bold)),
              const Spacer(),
              Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                decoration: BoxDecoration(
                  color: _started
                      ? cs.primaryContainer
                      : cs.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Row(children: [
                  Icon(_started ? Icons.check_circle : Icons.hourglass_empty,
                      size: 14,
                      color: _started
                          ? cs.onPrimaryContainer
                          : cs.onSurfaceVariant),
                  const SizedBox(width: 6),
                  Text(_started ? t('在线', '線上', 'Online') : t('启动中', '啟動中', 'Starting'),
                      style: TextStyle(
                          fontSize: 12,
                          color: _started
                              ? cs.onPrimaryContainer
                              : cs.onSurfaceVariant)),
                ]),
              ),
              const SizedBox(width: 8),
              IconButton(
                tooltip: t('复制地址', '複製位址', 'Copy address'),
                onPressed: _copyBindLine,
                icon: const Icon(Icons.copy, size: 16),
              ),
            ]),
            const SizedBox(height: 10),
            KvRow(
                k: t('监听', '監聽', 'Listening'),
                v: _started
                    ? (_bindError == null
                        ? 'http://127.0.0.1:$_port'
                        : '${t('绑定失败', '綁定失敗', 'bind failed')}: $_bindError')
                    : '…'),
            KvRow(
                k: t('职责', '職責', 'Role'),
                v: t('验签信封：DPoP 判定链 · SealedBox 封载荷 · Rayid 下发真 uuid', '驗簽信封：DPoP 判定鏈 · SealedBox 封載荷 · Rayid 下發真 uuid', 'Envelope verification: DPoP chain · SealedBox payload · Rayid real-uuid delivery')),
            KvRow(
                k: t('活跃会话', '活躍會話', 'Active sessions'),
                v: '${_server.sessionCount} · jti ${_server.seenJtiCount}'),
            KvRow(
                k: t('routing.key 轮换', 'routing.key 輪換', 'routing.key rotations'),
                v: '${_server.profileDeliveries}'),
          ],
        ),
      ),
    );
  }

  Widget _requestCard(BuildContext context, RequestRecord r) {
    final cs = Theme.of(context).colorScheme;
    final ok = r.status == 200;
    final denied = r.status == 401 || r.status == 426;
    final jwt = r.headers['dpop'] ?? r.headers['dpop'.toUpperCase()] ?? '';
    final auth = r.headers['authorization'] ?? '';
    final failed = r.verify.where((s) => !s.ok).toList();
    return Card(
      margin: const EdgeInsets.only(bottom: 10),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              Container(
                padding: const EdgeInsets.symmetric(
                    horizontal: 8, vertical: 2),
                decoration: BoxDecoration(
                  color: ok
                      ? cs.primaryContainer
                      : denied
                          ? cs.errorContainer
                          : cs.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Text(
                  '${r.method} ${r.status}',
                  style: TextStyle(
                    fontFamily: 'Consolas',
                    fontSize: 11.5,
                    fontWeight: FontWeight.bold,
                    color: ok
                        ? cs.onPrimaryContainer
                        : denied
                            ? cs.onErrorContainer
                            : cs.onSurfaceVariant,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(r.path,
                    style: const TextStyle(
                        fontFamily: 'Consolas', fontSize: 12),
                    overflow: TextOverflow.ellipsis),
              ),
              Text('${r.durationUs} µs · ${r.time.toIso8601String().substring(11, 23)}',
                  style: TextStyle(
                      fontFamily: 'Consolas',
                      fontSize: 11,
                      color: cs.onSurfaceVariant)),
            ]),
            const SizedBox(height: 8),
            KvRow(
                k: 'authorization',
                v: auth.isEmpty
                    ? '（缺失 —— 疑似仅盗用 Token）'
                    : auth),
            KvRow(k: 'dpop (JWT)', v: jwt.isEmpty ? t('（缺失）', '（缺失）', '(missing)') : jwt),
            if (r.body.isNotEmpty)
              KvRow(
                  k: 'body',
                  v: utf8.decode(r.body, allowMalformed: true)),
            const SizedBox(height: 8),
            // 判定链：真实验证结果，能收就收、该拒就拒
            Wrap(
              spacing: 6,
              runSpacing: 4,
              children: [
                for (final s in r.verify)
                  Tooltip(
                    message: s.detail,
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                          horizontal: 8, vertical: 3),
                      decoration: BoxDecoration(
                        color: s.ok
                            ? cs.primaryContainer.withValues(alpha: 0.7)
                            : cs.errorContainer,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            s.ok ? Icons.check : Icons.close,
                            size: 12,
                            color: s.ok
                                ? cs.onPrimaryContainer
                                : cs.onErrorContainer,
                          ),
                          const SizedBox(width: 4),
                          Text(s.name,
                              style: TextStyle(
                                  fontSize: 11,
                                  color: s.ok
                                      ? cs.onPrimaryContainer
                                      : cs.onErrorContainer)),
                        ],
                      ),
                    ),
                  ),
              ],
            ),
            if (failed.isNotEmpty) ...[
              const SizedBox(height: 8),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: cs.errorContainer,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  '⛔ ${t('拦截', '攔截', 'BLOCKED')} · ${failed.map((s) => '${s.name}：${s.detail}').join('；')} · HTTP ${r.status}',
                  style: TextStyle(
                      fontFamily: 'Consolas',
                      fontSize: 11.5,
                      color: cs.onErrorContainer),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
