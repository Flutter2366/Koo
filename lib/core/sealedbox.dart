import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:pointycastle/export.dart';

import 'crypto_core_ffi.dart';
import 'rand.dart';
import 'salsa.dart';
import 'secretbox.dart';
import 'wipe.dart';
import 'x25519.dart';

/// libsodium crypto_box_seal / seal_open 等价实现。
///
/// 线格式：epk(32) || tag(16) || ciphertext；密文总长 = 明文 + 48。
/// 共享密钥 = HSalsa20(X25519(sk, epk), 0^16)；
/// nonce = BLAKE2b-24(epk || recipient_pk)。
///
/// 原生优先（v0.3）：整个密封/解封走 crypto_core 全合成——esk 由 CNG 在 C 内
/// 生成，X25519/HSalsa20/BLAKE2b/secretbox 全部在 C 内完成，
/// esk/shared/boxkey/nonce 中间量不出 C；不可用时回退纯 Dart。
Uint8List _blake2b24Native(Uint8List data) => CryptoCore.blake2b(data, 24);

Uint8List _blake2b24Dart(Uint8List data) {
  final digest = Blake2bDigest(digestSize: 24);
  final out = Uint8List(24);
  digest.update(data, 0, data.length);
  digest.doFinal(out, 0);
  return out;
}

Uint8List _blake2b24(Uint8List data) =>
    CryptoCore.available ? _blake2b24Native(data) : _blake2b24Dart(data);

Uint8List _x25519Native(Uint8List sk, Uint8List point) =>
    CryptoCore.x25519(sk, point);

SecretBoxError _zeroSharedError() =>
    SecretBoxError('all-zero shared secret (low-order peer key)');

Uint8List _boxKey(Uint8List shared) {
  final zeros = Uint8List(16);
  return hsalsa20(shared, zeros);
}

/// 全零共享密钥 = 对端公钥为低阶点（RFC 7748 §6 / libsodium crypto_scalarmult
/// 均拒绝）。此时 key 公开可推，必须拒绝而不是封出一个"可伪造"的信封。
void _rejectZeroShared(Uint8List shared) {
  if (CryptoCore.available && CryptoCore.sharedIsZero(shared)) {
    throw _zeroSharedError();
  }
  for (final b in shared) {
    if (b != 0) return;
  }
  throw _zeroSharedError();
}

Uint8List sealedBoxSeal(Uint8List msg, Uint8List recipientPk) {
  if (CryptoCore.available) {
    try {
      return CryptoCore.sealedboxSeal(msg: msg, recipientPk32: recipientPk);
    } on NativeZeroSharedError {
      throw _zeroSharedError();
    }
  }
  return _dartSeal(msg, recipientPk);
}

Uint8List _dartSeal(Uint8List msg, Uint8List recipientPk) {
  final esk = randomBytes(32);
  final epk =
      CryptoCore.available ? CryptoCore.x25519Base(esk) : x25519ScalarMultBase(esk);
  final shared =
      CryptoCore.available ? _x25519Native(esk, recipientPk) : x25519(esk, recipientPk);
  wipe(esk);
  _rejectZeroShared(shared);
  final key = _boxKey(shared);
  wipe(shared);
  final nonceInput = Uint8List(64);
  nonceInput.setRange(0, 32, epk);
  nonceInput.setRange(32, 64, recipientPk);
  final nonce = _blake2b24(nonceInput);
  wipe(nonceInput);
  final boxed = secretboxSeal(msg, nonce, key);
  final out = Uint8List(32 + boxed.length);
  out.setRange(0, 32, epk);
  out.setRange(32, out.length, boxed);
  return out;
}

Uint8List sealedBoxOpen(Uint8List sealed, Uint8List sk, Uint8List pk) {
  // crypto_box_SEALBYTES = 32(epk) + 16(tag)；空明文合法，总长恰为 48
  if (sealed.length < 48) {
    throw SecretBoxError('sealed box too short');
  }
  if (CryptoCore.available) {
    final out = calloc<Uint8>(sealed.length - 48);
    try {
      final rc = CryptoCore.sealedboxOpenRaw(
          sealed: sealed, sk32: sk, pk32: pk, out: out);
      if (rc == -2) throw _zeroSharedError();
      if (rc != 0) throw SecretBoxError('mac verification failed');
      return Uint8List.fromList(out.asTypedList(sealed.length - 48));
    } finally {
      calloc.free(out);
    }
  }
  return _dartOpen(sealed, sk, pk);
}

/// v0.4：句柄解封——sk 从 keybox（C 缓冲）读取，永不进 Dart 堆。
/// MAC 失败抛 [SecretBoxError]；低阶点同样拒绝。
Uint8List sealedBoxOpenWithHandle(Uint8List sealed, int keyboxHandle) {
  if (sealed.length < 48) {
    throw SecretBoxError('sealed box too short');
  }
  try {
    final pt = CryptoCore.sealedboxOpenWithHandle(
        sealed: sealed, keyboxHandle: keyboxHandle);
    if (pt == null) throw SecretBoxError('mac verification failed');
    return pt;
  } on NativeZeroSharedError {
    throw _zeroSharedError();
  }
}

Uint8List _dartOpen(Uint8List sealed, Uint8List sk, Uint8List pk) {
  final epk = Uint8List.sublistView(sealed, 0, 32);
  final shared =
      CryptoCore.available ? _x25519Native(sk, epk) : x25519(sk, epk);
  _rejectZeroShared(shared);
  final key = _boxKey(shared);
  wipe(shared);
  final nonceInput = Uint8List(64);
  nonceInput.setRange(0, 32, epk);
  nonceInput.setRange(32, 64, pk);
  final nonce = _blake2b24(nonceInput);
  wipe(nonceInput);
  return secretboxOpen(Uint8List.sublistView(sealed, 32), nonce, key);
}
