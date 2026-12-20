import 'dart:typed_data';

import 'salsa.dart';
import 'poly1305.dart';
import 'wipe.dart';

/// XSalsa20-Poly1305 secretbox（对齐 libsodium crypto_secretbox：
/// 输出布局 = tag(16) || ciphertext，poly key = keystream 前 32B）。
class SecretBoxError implements Exception {
  SecretBoxError(this.message);
  final String message;
  @override
  String toString() => 'SecretBoxError: $message';
}

Uint8List secretboxSeal(Uint8List msg, Uint8List nonce24, Uint8List key32) {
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

Uint8List secretboxOpen(Uint8List boxed, Uint8List nonce24, Uint8List key32) {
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
