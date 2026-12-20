import 'dart:typed_data';

import 'crypto_core_ffi.dart';
import 'salsa.dart';
import 'poly1305.dart';
import 'wipe.dart';

/// XSalsa20-Poly1305 secretbox（对齐 libsodium crypto_secretbox：
/// 输出布局 = tag(16) || ciphertext，poly key = keystream 前 32B）。
///
/// 原生优先：整个密封/解封在 crypto_core 内完成（子密钥/流/poly key
/// 全部 C 内产生并擦除，不出 C），不可用时回退纯 Dart；两条路径由
/// native_core_test 对拍保证逐字节一致。
class SecretBoxError implements Exception {
  SecretBoxError(this.message);
  final String message;
  @override
  String toString() => 'SecretBoxError: $message';
}

Uint8List secretboxSeal(Uint8List msg, Uint8List nonce24, Uint8List key32) {
  if (CryptoCore.available) {
    return CryptoCore.secretboxSeal(msg: msg, nonce24: nonce24, key32: key32);
  }
  return _dartSeal(msg, nonce24, key32);
}

Uint8List secretboxOpen(Uint8List boxed, Uint8List nonce24, Uint8List key32) {
  if (CryptoCore.available) {
    final msg = CryptoCore.secretboxOpen(
        boxed: boxed, nonce24: nonce24, key32: key32);
    if (msg == null) throw SecretBoxError('mac verification failed');
    return msg;
  }
  return _dartOpen(boxed, nonce24, key32);
}

Uint8List _dartSeal(Uint8List msg, Uint8List nonce24, Uint8List key32) {
  final sub = hsalsa20(
      key32, Uint8List.sublistView(nonce24, 0, 16));
  final ks = salsa20Keystream(
      sub, Uint8List.sublistView(nonce24, 16, 24), 32 + msg.length);
  final cipher = Uint8List(msg.length);
  for (var i = 0; i < msg.length; i++) {
    cipher[i] = msg[i] ^ ks[32 + i];
  }
  final tag = poly1305(Uint8List.sublistView(ks, 0, 32), cipher);
  final out = Uint8List(16 + msg.length);
  out.setRange(0, 16, tag);
  out.setRange(16, out.length, cipher);
  wipe(ks);
  return out;
}

Uint8List _dartOpen(Uint8List boxed, Uint8List nonce24, Uint8List key32) {
  if (boxed.length < 16) {
    throw SecretBoxError('boxed too short');
  }
  final tag = Uint8List.sublistView(boxed, 0, 16);
  final cipher = Uint8List.sublistView(boxed, 16);
  final sub = hsalsa20(
      key32, Uint8List.sublistView(nonce24, 0, 16));
  final ks = salsa20Keystream(
      sub, Uint8List.sublistView(nonce24, 16, 24), 32 + cipher.length);
  final expected = poly1305(Uint8List.sublistView(ks, 0, 32), cipher);
  if (!constantTimeEquals(expected, Uint8List.fromList(tag))) {
    wipe(ks);
    throw SecretBoxError('mac verification failed');
  }
  final msg = Uint8List(cipher.length);
  for (var i = 0; i < cipher.length; i++) {
    msg[i] = cipher[i] ^ ks[32 + i];
  }
  wipe(ks);
  return msg;
}
