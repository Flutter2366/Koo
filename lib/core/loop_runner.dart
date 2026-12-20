import 'dart:isolate';
import 'dart:typed_data';

import 'es256.dart';
import 'koo_client.dart';
import 'protocol_config.dart';

/// 后台 Isolate 执行全链路 —— ECDSA 签名/验签、X25519、SealedBox
/// 全是纯 Dart 大数运算，放主 Isolate 会掉帧（UI 卡顿）；
/// 这里把整条链路（含 HTTP）挪进后台 Isolate，UI 线程零阻塞。
Future<LoopReport> runFullLoopInBackground({
  required KooProtocolConfig config,
  required String origin,
  required Uint8List dBytes,
  required Uint8List qxBytes,
  required Uint8List qyBytes,
  required Uint8List boxSk,
  String? templateOutPath,
}) {
  return Isolate.run(() {
    final identity = KooDeviceIdentity.fromParts(
      es256FromBytes(d: dBytes, qx: qxBytes, qy: qyBytes),
      boxSk,
    );
    final client = KooClient(config: config, origin: origin);
    return client.runFullLoop(identity: identity, templateOutPath: templateOutPath);
  });
}
