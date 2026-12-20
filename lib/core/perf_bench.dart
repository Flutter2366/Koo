import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'crypto_core_ffi.dart';
import 'es256.dart';
import 'rand.dart';
import 'x25519.dart';

/// 原生 vs Dart 性能对比基准（教学演示用，非严格基准测试）。
///
/// 每个原语各跑固定次数（先 3 次预热），Stopwatch 计时后折算 µs/次。
/// 在 Isolate.run 里执行以保持 UI 零阻塞；原生与 Dart 两条路径跑相同输入。
class PerfRow {
  PerfRow({
    required this.label,
    required this.nativeUsPerOp,
    required this.dartUsPerOp,
    required this.nativeAvailable,
  });

  final String label;

  /// 原生路径 µs/次；原生不可用时为 null。
  final double? nativeUsPerOp;
  final double dartUsPerOp;

  final bool nativeAvailable;

  /// 加速比 = Dart 耗时 / 原生耗时（原生不可用时 null）。
  double? get speedup {
    final n = nativeUsPerOp;
    if (n == null || n <= 0) return null;
    return dartUsPerOp / n;
  }
}

double _bench(void Function() op, int n) {
  for (var i = 0; i < 3; i++) {
    op(); // 预热
  }
  final sw = Stopwatch()..start();
  for (var i = 0; i < n; i++) {
    op();
  }
  sw.stop();
  return sw.elapsedMicroseconds / n;
}

/// 执行全部对比项。耗时约 2-3 秒（Isolate 内调用）。
List<PerfRow> runPerfBench() {
  final native = CryptoCore.available;
  final rows = <PerfRow>[];

  // 1) X25519 标量乘
  final sk = randomBytes(32);
  final pk = randomBytes(32);
  const xN = 300;
  final dartX = _bench(() => x25519(sk, pk), xN);
  final nativeX = native ? _bench(() => CryptoCore.x25519(sk, pk), xN) : null;
  rows.add(PerfRow(
    label: 'X25519 标量乘',
    nativeUsPerOp: nativeX,
    dartUsPerOp: dartX,
    nativeAvailable: native,
  ));

  // 2) AES-256-GCM 加密 16KB
  final key = randomBytes(32);
  final nonce = randomBytes(12);
  final aad = randomBytes(19);
  final pt = randomBytes(16384);
  Uint8List dartGcm() {
    final cipher = GCMBlockCipher(AESEngine())
      ..init(true, AEADParameters(KeyParameter(key), 128, nonce, aad));
    return cipher.process(pt); // ct||tag
  }

  const gN = 200;
  final dartG = _bench(dartGcm, gN);
  final nativeG = native
      ? _bench(
          () => CryptoCore.aesGcmEncrypt(
              key32: key, nonce: nonce, aad: aad, plaintext: pt),
          gN)
      : null;
  rows.add(PerfRow(
    label: 'AES-256-GCM 加密 16KB',
    nativeUsPerOp: nativeG,
    dartUsPerOp: dartG,
    nativeAvailable: native,
  ));

  // 3) ES256 签名（DPoP 同款消息形态）
  final kpDart = es256Generate();
  final msg = utf8.encode('koo perf es256 probe');
  const eN = 200;
  final dartE = _bench(() => es256Sign(kpDart, msg), eN);
  double? nativeE;
  if (native) {
    final kpNative = es256GenerateNative();
    try {
      nativeE = _bench(() => CryptoCore.es256Sign(kpNative.handle, msg), eN);
    } finally {
      kpNative.dispose();
    }
  }
  rows.add(PerfRow(
    label: 'ES256 签名（DPoP）',
    nativeUsPerOp: nativeE,
    dartUsPerOp: dartE,
    nativeAvailable: native,
  ));

  // 4) SHA-256 1MB
  final big = randomBytes(1 << 20);
  const sN = 30;
  final dartS = _bench(() => SHA256Digest().process(big), sN);
  final nativeS = native
      ? _bench(() {
          final out = Uint8List(32);
          CryptoCore.sha256(big, out);
        }, sN)
      : null;
  rows.add(PerfRow(
    label: 'SHA-256 1MB',
    nativeUsPerOp: nativeS,
    dartUsPerOp: dartS,
    nativeAvailable: native,
  ));

  return rows;
}
