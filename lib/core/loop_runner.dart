import 'dart:isolate';

import 'koo_client.dart';
import 'protocol_config.dart';

/// 后台 Isolate 执行全链路——重密码学运算挪出 UI 线程，零阻塞。
///
/// v0.4：直接传 [KooDeviceIdentity]。原生句柄身份下 d/sk 从不进 Dart 堆
/// （CNG/keybox C 句柄是进程全局整数，跨 Isolate 复制传递即可）；
/// 纯 Dart 回退身份的字节材料随对象图深拷贝进 worker。
/// 注意：identity 的生命周期归创建方（controller），worker 不 dispose。
Future<LoopReport> runFullLoopInBackground({
  required KooProtocolConfig config,
  required String origin,
  required KooDeviceIdentity identity,
  String? templateOutPath,
}) {
  return Isolate.run(() {
    final client = KooClient(config: config, origin: origin);
    return client.runFullLoop(identity: identity, templateOutPath: templateOutPath);
  });
}
