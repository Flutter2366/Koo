import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'b64url.dart';
import 'rand.dart';

/// Rayid 响应头编解码。
///
/// 布局 1:1：86 字符 b64url = 64 字节 =
/// nonce(12B) + ct(36B，ASCII uuid 明文) + tag(16B)；
/// AES-256-GCM，key = payload 尾部 routing.key 的原始 32 字节（无 KDF），
/// AAD = 协议标签。payload 与 rayid 必须同响应配对。
class RayidError implements Exception {
  RayidError(this.message);
  final String message;
  @override
  String toString() => 'RayidError: $message';
}

class RayidCodec {
  RayidCodec(this.aad);

  final Uint8List aad;

  static const int nonceLen = 12;
  static const int ctLen = 36;
  static const int tagLen = 16;
  static const int totalLen = nonceLen + ctLen + tagLen; // 64

  /// 服务端构造 rayid 头。
  String seal({
    required Uint8List key32,
    required String plaintext,
    Uint8List? nonce,
  }) {
    final n = nonce ?? randomBytes(nonceLen);
    final cipher = GCMBlockCipher(AESEngine())
      ..init(true, AEADParameters(KeyParameter(key32), 128, n, aad));
    final combined = cipher.process(utf8.encode(plaintext));
    final out = Uint8List(nonceLen + combined.length);
    out.setRange(0, nonceLen, n);
    out.setRange(nonceLen, out.length, combined);
    return b64uEncode(out);
  }

  /// 客户端解开 rayid 头（tag 校验失败抛 RayidError）。
  String open({required String rayidB64, required Uint8List key32}) {
    final raw = b64uDecode(rayidB64);
    if (raw.length != totalLen) {
      throw RayidError('rayid 长度必须为 $totalLen 字节，实际 ${raw.length}');
    }
    final nonce = Uint8List.sublistView(raw, 0, nonceLen);
    final body = Uint8List.sublistView(raw, nonceLen);
    final cipher = GCMBlockCipher(AESEngine())
      ..init(false, AEADParameters(KeyParameter(key32), 128, nonce, aad));
    Uint8List pt;
    try {
      pt = cipher.process(body);
    } on InvalidCipherTextException {
      throw RayidError('GCM tag 校验失败（key/nonce/aad/密文不匹配或错批）');
    }
    return utf8.decode(pt);
  }
}
