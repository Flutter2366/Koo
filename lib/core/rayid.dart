import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'b64url.dart';
import 'crypto_core_ffi.dart';
import 'rand.dart';

/// Rayid 响应头编解码。
///
/// 布局 1:1：86 字符 b64url = 64 字节 =
/// nonce(12B) + ct(36B，ASCII uuid 明文) + tag(16B)；
/// AES-256-GCM，key = payload 尾部 routing.key 的原始 32 字节（无 KDF），
/// AAD = 协议标签（UTF-8）。payload 与 rayid 必须同响应配对。
///
/// 原生优先：GCM 走 crypto_core（CNG BCrypt），不可用时回退 pointycastle；
/// 两条路径对同一 (key, nonce, aad) 产出逐字节一致（见 native_core_test 对拍）。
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
    final pt = utf8.encode(plaintext);
    Uint8List ct;
    Uint8List tag;
    if (CryptoCore.available) {
      final r = CryptoCore.aesGcmEncrypt(
          key32: key32, nonce: n, aad: aad, plaintext: pt);
      ct = r.$1;
      tag = r.$2;
    } else {
      final cipher = GCMBlockCipher(AESEngine())
        ..init(true, AEADParameters(KeyParameter(key32), 128, n, aad));
      final combined = cipher.process(pt); // pointycastle 返回 ct||tag
      ct = Uint8List.sublistView(combined, 0, pt.length);
      tag = Uint8List.sublistView(combined, pt.length);
    }
    final out = Uint8List(nonceLen + ct.length + tagLen);
    out.setRange(0, nonceLen, n);
    out.setRange(nonceLen, nonceLen + ct.length, ct);
    out.setRange(out.length - tagLen, out.length, tag);
    return b64uEncode(out);
  }

  /// 客户端解开 rayid 头（tag 校验失败抛 RayidError）。
  String open({required String rayidB64, required Uint8List key32}) {
    final raw = b64uDecode(rayidB64);
    if (raw.length != totalLen) {
      throw RayidError('rayid 长度必须为 $totalLen 字节，实际 ${raw.length}');
    }
    final nonce = Uint8List.sublistView(raw, 0, nonceLen);
    final body = Uint8List.sublistView(raw, nonceLen); // ct + tag
    final ct = Uint8List.sublistView(body, 0, body.length - tagLen);
    final tag =
        Uint8List.sublistView(body, body.length - tagLen, body.length);
    Uint8List pt;
    if (CryptoCore.available) {
      final r = CryptoCore.aesGcmDecrypt(
          key32: key32,
          nonce: nonce,
          aad: aad,
          ciphertext: ct,
          tag16: tag);
      if (r == null) {
        throw RayidError('GCM tag 校验失败（key/nonce/aad/密文不匹配或错批）');
      }
      pt = r;
    } else {
      final cipher = GCMBlockCipher(AESEngine())
        ..init(false, AEADParameters(KeyParameter(key32), 128, nonce, aad));
      try {
        pt = cipher.process(body);
      } on InvalidCipherTextException {
        throw RayidError('GCM tag 校验失败（key/nonce/aad/密文不匹配或错批）');
      }
    }
    return utf8.decode(pt);
  }
}
