import 'dart:async';
import 'dart:io';

import 'package:koo/core/protocol_config.dart';
import 'package:koo/server/mock_server.dart';

/// koo 回环模拟服务端（独立进程，与 Flutter 客户端分离）。
///
/// 用法：`dart run tool/koo_server.dart --port 5577`
/// 纯 Dart 实现，无 Flutter 依赖；先起它，再跑客户端
/// （flutter run -d windows），客户端地址栏填 `127.0.0.1:<port>`。
Future<void> main(List<String> args) async {
  var port = 5577;
  for (var i = 0; i < args.length; i++) {
    if (args[i] == '--port' && i + 1 < args.length) {
      port = int.tryParse(args[i + 1]) ?? port;
    }
  }

  final server = MockServer(config: const KooProtocolConfig());
  server.onLog = (message) {
    final ts = DateTime.now().toIso8601String().substring(11, 23);
    stdout.writeln('[$ts] $message');
  };
  final bound = await server.start(port: port);
  stdout.writeln('============================================');
  stdout.writeln(' koo 回环模拟服务端');
  stdout.writeln(' 监听: http://127.0.0.1:$bound');
  stdout.writeln(' 客户端地址栏填: 127.0.0.1:$bound');
  stdout.writeln(' 路由: /register · /profile(GET/POST) · /health');
  stdout.writeln(' Ctrl+C 停止（会话池全内存，退出即清零）');
  stdout.writeln('============================================');

  bool stopping = false;
  ProcessSignal.sigint.watch().listen((_) async {
    if (stopping) return;
    stopping = true;
    stdout.writeln('\n正在关闭（清零内存会话池）…');
    await server.stop();
    exit(0);
  });

  // 保持进程存活
  await Completer<void>().future;
}
