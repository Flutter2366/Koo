import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

/// 原生组合函数返回 -2：共享密钥全零（对端公钥为低阶点）。
/// 调用方（sealedbox.dart）负责映射为协议层的 SecretBoxError。
class NativeZeroSharedError implements Exception {
  NativeZeroSharedError(this.message);
  final String message;
  @override
  String toString() => 'NativeZeroSharedError: $message';
}

/// crypto_core（C 原生层）FFI 绑定 v0.3。
///
/// 加载策略（双路径）：
/// 1. `DynamicLibrary.process()` —— release 主路径：符号连同 monocypher
///    一起编译进 Koo.exe（见 windows/runner/CMakeLists.txt）；
/// 2. `DynamicLibrary.open('crypto_core.dll')` —— flutter test 场景：
///    tester 进程不含 exe 内嵌符号，退回加载 build.ps1 的构建产物。
///
/// 能力：安全分配（VirtualLock 锁页）/物理擦除/CNG 随机/SHA-256 +
/// monocypher X25519·BLAKE2b·Poly1305·低阶点判定 + CNG AES-GCM +
/// XSalsa20-Poly1305 secretbox 与 crypto_box_seal 全合成 +
/// ES256 CNG 句柄（d 导入后不可导出）。
class CryptoCore {
  CryptoCore._();

  static bool? _available;
  static DynamicLibrary? _lib;

  static const _symbols = <String>[
    'koo_wipe',
    'koo_secure_alloc',
    'koo_secure_free',
    'koo_random',
    'koo_sha256',
    'koo_x25519',
    'koo_x25519_base',
    'koo_blake2b',
    'koo_shared_is_zero',
    'koo_aes_gcm_encrypt',
    'koo_aes_gcm_decrypt',
    'koo_secretbox_seal',
    'koo_secretbox_open',
    'koo_sealedbox_seal',
    'koo_sealedbox_open',
    'koo_es256_import',
    'koo_es256_pub',
    'koo_es256_sign',
    'koo_es256_free',
    'koo_es256_generate',
    'koo_es256_verify',
    'koo_keybox_keygen',
    'koo_keybox_import',
    'koo_keybox_sk',
    'koo_keybox_free',
    'koo_sealedbox_open_h',
  ];

  /// 探测全部符号：缺一个就整体判不可用，
  /// 避免首次调用其它符号时才抛 LookupException。
  static void _probe(DynamicLibrary lib) {
    for (final name in _symbols) {
      lib.lookup(name);
    }
  }

  static bool get available {
    if (_available != null) return _available!;
    DynamicLibrary? lib;
    // 1) exe 内嵌（release 主路径）
    try {
      final p = DynamicLibrary.process();
      _probe(p);
      lib = p;
    } catch (_) {
      lib = null;
    }
    // 2) 测试场景回退：build.ps1 的 DLL 产物
    if (lib == null) {
      for (final path in const <String>[
        'crypto_core.dll',
        'windows/crypto_core/build/Release/crypto_core.dll',
      ]) {
        try {
          final d = DynamicLibrary.open(path);
          _probe(d);
          lib = d;
          break;
        } catch (_) {}
      }
    }
    _lib = lib;
    _available = lib != null;
    return _available!;
  }

  static DynamicLibrary get _l {
    final lib = _lib;
    if (lib == null) throw StateError('crypto_core unavailable');
    return lib;
  }

  // 全部绑定走解析后的 _l（exe 内嵌与 DLL 两条路径统一）。
  // late final：首次访问时才查找，未 available 就调用会抛 StateError。
  static final _wipeFn = _l.lookupFunction<
      Void Function(Pointer<Uint8>, IntPtr),
      void Function(Pointer<Uint8>, int)>('koo_wipe');
  static final _allocFn = _l.lookupFunction<
      Pointer<Void> Function(Uint64), Pointer<Void> Function(int)>(
      'koo_secure_alloc');
  static final _freeFn = _l.lookupFunction<
      Void Function(Pointer<Void>, Uint64),
      void Function(Pointer<Void>, int)>('koo_secure_free');
  static final _randomFn = _l.lookupFunction<
      Int64 Function(Pointer<Void>, Uint64),
      int Function(Pointer<Void>, int)>('koo_random');
  static final _sha256Fn = _l.lookupFunction<
      Int64 Function(Pointer<Uint8>, Uint64, Pointer<Uint8>),
      int Function(Pointer<Uint8>, int, Pointer<Uint8>)>('koo_sha256');
  static final _x25519Fn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>),
      int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>)>(
      'koo_x25519');
  static final _x25519BaseFn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>, Pointer<Uint8>),
      int Function(Pointer<Uint8>, Pointer<Uint8>)>('koo_x25519_base');
  static final _blake2bFn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>, Uint64, Pointer<Uint8>, Uint64),
      int Function(Pointer<Uint8>, int, Pointer<Uint8>, int)>('koo_blake2b');
  static final _isZeroFn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>), int Function(Pointer<Uint8>)>(
      'koo_shared_is_zero');
  static final _gcmEncFn = _l.lookupFunction<
      Int64 Function(Pointer<Uint8>, Uint64, Pointer<Uint8>, Uint64,
          Pointer<Uint8>, Uint64, Pointer<Uint8>, Uint64, Pointer<Uint8>,
          Pointer<Uint8>),
      int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>,
          int, Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>)>(
      'koo_aes_gcm_encrypt');
  static final _gcmDecFn = _l.lookupFunction<
      Int64 Function(Pointer<Uint8>, Uint64, Pointer<Uint8>, Uint64,
          Pointer<Uint8>, Uint64, Pointer<Uint8>, Uint64, Pointer<Uint8>,
          Pointer<Uint8>),
      int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>,
          int, Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>)>(
      'koo_aes_gcm_decrypt');

  // ---- v0.3：secretbox / sealedbox 组合 / ES256 句柄 ----

  static final _sbSealFn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Uint64, Pointer<Uint8>,
          Pointer<Uint8>),
      int Function(Pointer<Uint8>, Pointer<Uint8>, int, Pointer<Uint8>,
          Pointer<Uint8>)>('koo_secretbox_seal');
  static final _sbOpenFn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Uint64, Pointer<Uint8>,
          Pointer<Uint8>),
      int Function(Pointer<Uint8>, Pointer<Uint8>, int, Pointer<Uint8>,
          Pointer<Uint8>)>('koo_secretbox_open');
  static final _sbxSealFn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>, Uint64, Pointer<Uint8>, Pointer<Uint8>,
          Uint64),
      int Function(Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>,
          int)>('koo_sealedbox_seal');
  static final _sbxOpenFn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>, Uint64, Pointer<Uint8>, Pointer<Uint8>,
          Pointer<Uint8>, Uint64),
      int Function(Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>,
          Pointer<Uint8>, int)>('koo_sealedbox_open');
  static final _esImportFn = _l.lookupFunction<
      Int64 Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>,
          Pointer<Uint64>),
      int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>,
          Pointer<Uint64>)>('koo_es256_import');
  static final _esPubFn = _l.lookupFunction<
      Int64 Function(Uint64, Pointer<Uint8>),
      int Function(int, Pointer<Uint8>)>('koo_es256_pub');
  static final _esSignFn = _l.lookupFunction<
      Int64 Function(Uint64, Pointer<Uint8>, Uint64, Pointer<Uint8>),
      int Function(int, Pointer<Uint8>, int, Pointer<Uint8>)>(
      'koo_es256_sign');
  static final _esFreeFn = _l.lookupFunction<Void Function(Uint64),
      void Function(int)>('koo_es256_free');
  static final _esGenFn = _l.lookupFunction<
      Int64 Function(Pointer<Uint64>, Pointer<Uint8>),
      int Function(Pointer<Uint64>, Pointer<Uint8>)>('koo_es256_generate');
  static final _esVerifyFn = _l.lookupFunction<
      Int64 Function(Pointer<Uint8>, Pointer<Uint8>, Uint64, Pointer<Uint8>),
      int Function(Pointer<Uint8>, Pointer<Uint8>, int,
          Pointer<Uint8>)>('koo_es256_verify');
  static final _kbKeygenFn = _l.lookupFunction<
      Int64 Function(Pointer<Uint64>, Pointer<Uint8>),
      int Function(Pointer<Uint64>, Pointer<Uint8>)>('koo_keybox_keygen');
  static final _kbImportFn = _l.lookupFunction<
      Int64 Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint64>),
      int Function(Pointer<Uint8>, Pointer<Uint8>,
          Pointer<Uint64>)>('koo_keybox_import');
  static final _kbSkFn = _l.lookupFunction<
      Int64 Function(Uint64, Pointer<Uint8>),
      int Function(int, Pointer<Uint8>)>('koo_keybox_sk');
  static final _kbFreeFn = _l.lookupFunction<Void Function(Uint64),
      void Function(int)>('koo_keybox_free');
  static final _sbxOpenHFn = _l.lookupFunction<
      Int32 Function(Pointer<Uint8>, Uint64, Uint64, Pointer<Uint8>, Uint64),
      int Function(Pointer<Uint8>, int, int, Pointer<Uint8>,
          int)>('koo_sealedbox_open_h');

  /// 原生安全分配 len 字节（VirtualLock 锁页，内存演示用，pair with secureFree）。
  static Pointer<Void> secureAlloc(int len) => _allocFn(len);

  /// 释放前 C 层物理覆写 + VirtualUnlock。
  static void secureFree(Pointer<Void> p, int len) => _freeFn(p, len);

  /// 原生缓冲区覆写清零。
  static void wipe(Pointer<Uint8> p, int len) => _wipeFn(p, len);

  /// CNG 随机数填充。
  static bool random(Pointer<Void> buf, int len) => _randomFn(buf, len) == 0;

  /// CNG SHA-256。
  static bool sha256(Uint8List input, Uint8List out32) {
    final p = calloc<Uint8>(input.length);
    final o = calloc<Uint8>(32);
    try {
      p.asTypedList(input.length).setAll(0, input);
      final r = _sha256Fn(p, input.length, o);
      if (r != 0) return false;
      out32.setAll(0, o.asTypedList(32));
      return true;
    } finally {
      calloc.free(p);
      calloc.free(o);
    }
  }

  /// monocypher X25519 标量乘（恒定时间，RFC 7748）。
  /// 返回 Dart 副本；原生缓冲区用后即擦。
  static Uint8List x25519(Uint8List scalar32, Uint8List point32) {
    if (scalar32.length != 32 || point32.length != 32) {
      throw ArgumentError('x25519 需要两个 32 字节参数');
    }
    final s = calloc<Uint8>(32);
    final p = calloc<Uint8>(32);
    final o = calloc<Uint8>(32);
    try {
      s.asTypedList(32).setAll(0, scalar32);
      p.asTypedList(32).setAll(0, point32);
      final r = _x25519Fn(o, s, p);
      if (r != 0) throw StateError('koo_x25519 failed: $r');
      return Uint8List.fromList(o.asTypedList(32));
    } finally {
      _wipeFn(s, 32);
      _wipeFn(p, 32);
      _wipeFn(o, 32);
      calloc.free(s);
      calloc.free(p);
      calloc.free(o);
    }
  }

  /// monocypher 标量基点乘：pk = sk * 9。
  static Uint8List x25519Base(Uint8List scalar32) {
    if (scalar32.length != 32) throw ArgumentError('标量必须 32 字节');
    final s = calloc<Uint8>(32);
    final o = calloc<Uint8>(32);
    try {
      s.asTypedList(32).setAll(0, scalar32);
      final r = _x25519BaseFn(o, s);
      if (r != 0) throw StateError('koo_x25519_base failed: $r');
      return Uint8List.fromList(o.asTypedList(32));
    } finally {
      _wipeFn(s, 32);
      _wipeFn(o, 32);
      calloc.free(s);
      calloc.free(o);
    }
  }

  /// monocypher BLAKE2b（可变输出 1..64B；sealed-box nonce 用 24B）。
  static Uint8List blake2b(Uint8List input, int outLen) {
    if (outLen < 1 || outLen > 64) throw ArgumentError('输出长度 1..64');
    final i = calloc<Uint8>(input.length);
    final o = calloc<Uint8>(outLen);
    try {
      if (input.isNotEmpty) i.asTypedList(input.length).setAll(0, input);
      final r = _blake2bFn(o, outLen, i, input.length);
      if (r != 0) throw StateError('koo_blake2b failed: $r');
      return Uint8List.fromList(o.asTypedList(outLen));
    } finally {
      if (input.isNotEmpty) _wipeFn(i, input.length);
      _wipeFn(o, outLen);
      calloc.free(i);
      calloc.free(o);
    }
  }

  /// 全零共享密钥判定（低阶点防护）：true = 全零。
  static bool sharedIsZero(Uint8List shared32) {
    if (shared32.length != 32) throw ArgumentError('共享密钥必须 32 字节');
    final s = calloc<Uint8>(32);
    try {
      s.asTypedList(32).setAll(0, shared32);
      return _isZeroFn(s) == 1;
    } finally {
      _wipeFn(s, 32);
      calloc.free(s);
    }
  }

  /// CNG AES-GCM 加密。返回 (ciphertext, tag16)。
  static (Uint8List, Uint8List) aesGcmEncrypt({
    required Uint8List key32,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List plaintext,
  }) {
    if (key32.isEmpty) throw ArgumentError('key 不能为空');
    final k = calloc<Uint8>(key32.length);
    final n = calloc<Uint8>(nonce.length);
    final a = aad.isEmpty ? nullptr : calloc<Uint8>(aad.length);
    final d = plaintext.isEmpty ? nullptr : calloc<Uint8>(plaintext.length);
    final o = plaintext.isEmpty ? nullptr : calloc<Uint8>(plaintext.length);
    final t = calloc<Uint8>(16);
    try {
      k.asTypedList(key32.length).setAll(0, key32);
      n.asTypedList(nonce.length).setAll(0, nonce);
      if (aad.isNotEmpty) a.asTypedList(aad.length).setAll(0, aad);
      if (plaintext.isNotEmpty) {
        d.asTypedList(plaintext.length).setAll(0, plaintext);
      }
      final r = _gcmEncFn(k, key32.length, n, nonce.length, a, aad.length, d,
          plaintext.length, o, t);
      if (r != 0) throw StateError('koo_aes_gcm_encrypt failed: $r');
      final ct = Uint8List(plaintext.length);
      if (plaintext.isNotEmpty) ct.setAll(0, o.asTypedList(plaintext.length));
      final tag = Uint8List.fromList(t.asTypedList(16));
      return (ct, tag);
    } finally {
      _wipeFn(k, key32.length);
      _wipeFn(n, nonce.length);
      if (aad.isNotEmpty) _wipeFn(a, aad.length);
      if (plaintext.isNotEmpty) {
        _wipeFn(d, plaintext.length);
        _wipeFn(o, plaintext.length);
      }
      _wipeFn(t, 16);
      calloc.free(k);
      calloc.free(n);
      if (aad.isNotEmpty) calloc.free(a);
      if (plaintext.isNotEmpty) {
        calloc.free(d);
        calloc.free(o);
      }
      calloc.free(t);
    }
  }

  /// CNG AES-GCM 解密（tag 校验失败返回 null）。
  static Uint8List? aesGcmDecrypt({
    required Uint8List key32,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List ciphertext,
    required Uint8List tag16,
  }) {
    if (tag16.length != 16) throw ArgumentError('tag 必须 16 字节');
    if (key32.isEmpty) throw ArgumentError('key 不能为空');
    final k = calloc<Uint8>(key32.length);
    final n = calloc<Uint8>(nonce.length);
    final a = aad.isEmpty ? nullptr : calloc<Uint8>(aad.length);
    final d = ciphertext.isEmpty ? nullptr : calloc<Uint8>(ciphertext.length);
    final o = ciphertext.isEmpty ? nullptr : calloc<Uint8>(ciphertext.length);
    final t = calloc<Uint8>(16);
    try {
      k.asTypedList(key32.length).setAll(0, key32);
      n.asTypedList(nonce.length).setAll(0, nonce);
      if (aad.isNotEmpty) a.asTypedList(aad.length).setAll(0, aad);
      if (ciphertext.isNotEmpty) {
        d.asTypedList(ciphertext.length).setAll(0, ciphertext);
      }
      t.asTypedList(16).setAll(0, tag16);
      final r = _gcmDecFn(k, key32.length, n, nonce.length, a, aad.length, d,
          ciphertext.length, o, t);
      if (r != 0) return null; // GCM tag 校验失败
      final pt = Uint8List(ciphertext.length);
      if (ciphertext.isNotEmpty) {
        pt.setAll(0, o.asTypedList(ciphertext.length));
      }
      return pt;
    } finally {
      _wipeFn(k, key32.length);
      _wipeFn(n, nonce.length);
      if (aad.isNotEmpty) _wipeFn(a, aad.length);
      if (ciphertext.isNotEmpty) {
        _wipeFn(d, ciphertext.length);
        _wipeFn(o, ciphertext.length);
      }
      _wipeFn(t, 16);
      calloc.free(k);
      calloc.free(n);
      if (aad.isNotEmpty) calloc.free(a);
      if (ciphertext.isNotEmpty) {
        calloc.free(d);
        calloc.free(o);
      }
      calloc.free(t);
    }
  }

  // ---- v0.3 包装 ----

  /// XSalsa20-Poly1305 secretbox 密封（tag 前置，libsodium 兼容）。
  /// 中间量（子密钥/流/(poly key)）全部 C 内产生并擦除。
  static Uint8List secretboxSeal({
    required Uint8List msg,
    required Uint8List nonce24,
    required Uint8List key32,
  }) {
    if (nonce24.length != 24 || key32.length != 32) {
      throw ArgumentError('nonce 必须 24B、key 必须 32B');
    }
    final m = msg.isEmpty ? nullptr : calloc<Uint8>(msg.length);
    final n = calloc<Uint8>(24);
    final k = calloc<Uint8>(32);
    final out = calloc<Uint8>(16 + msg.length);
    try {
      if (msg.isNotEmpty) m.asTypedList(msg.length).setAll(0, msg);
      n.asTypedList(24).setAll(0, nonce24);
      k.asTypedList(32).setAll(0, key32);
      final rc = _sbSealFn(out, m, msg.length, n, k);
      if (rc != 0) throw StateError('koo_secretbox_seal failed: $rc');
      return Uint8List.fromList(out.asTypedList(16 + msg.length));
    } finally {
      if (msg.isNotEmpty) _wipeFn(m, msg.length);
      _wipeFn(n, 24);
      _wipeFn(k, 32);
      _wipeFn(out, 16 + msg.length);
      if (msg.isNotEmpty) calloc.free(m);
      calloc.free(n);
      calloc.free(k);
      calloc.free(out);
    }
  }

  /// secretbox 解封（tag 前置）；MAC 校验失败返回 null。
  static Uint8List? secretboxOpen({
    required Uint8List boxed,
    required Uint8List nonce24,
    required Uint8List key32,
  }) {
    if (nonce24.length != 24 || key32.length != 32) {
      throw ArgumentError('nonce 必须 24B、key 必须 32B');
    }
    if (boxed.length < 16) return null;
    final b = calloc<Uint8>(boxed.length);
    final n = calloc<Uint8>(24);
    final k = calloc<Uint8>(32);
    final out = calloc<Uint8>(boxed.length - 16);
    try {
      b.asTypedList(boxed.length).setAll(0, boxed);
      n.asTypedList(24).setAll(0, nonce24);
      k.asTypedList(32).setAll(0, key32);
      final rc = _sbOpenFn(out, b, boxed.length, n, k);
      if (rc != 0) return null;
      return Uint8List.fromList(out.asTypedList(boxed.length - 16));
    } finally {
      _wipeFn(b, boxed.length);
      _wipeFn(n, 24);
      _wipeFn(k, 32);
      _wipeFn(out, boxed.length - 16);
      calloc.free(b);
      calloc.free(n);
      calloc.free(k);
      calloc.free(out);
    }
  }

  /// crypto_box_seal 全合成密封（esk/shared/key/nonce 全在 C 内产生并擦除）。
  /// 返回 epk(32) || tag(16) || ct，总长 = msg.length + 48。
  static Uint8List sealedboxSeal({
    required Uint8List msg,
    required Uint8List recipientPk32,
  }) {
    if (recipientPk32.length != 32) throw ArgumentError('公钥必须 32B');
    final m = msg.isEmpty ? nullptr : calloc<Uint8>(msg.length);
    final pk = calloc<Uint8>(32);
    final out = calloc<Uint8>(msg.length + 48);
    try {
      if (msg.isNotEmpty) m.asTypedList(msg.length).setAll(0, msg);
      pk.asTypedList(32).setAll(0, recipientPk32);
      final rc = _sbxSealFn(m, msg.length, pk, out, msg.length + 48);
      if (rc == -2) {
        throw NativeZeroSharedError('all-zero shared secret (low-order peer key)');
      }
      if (rc != 0) throw StateError('koo_sealedbox_seal failed: $rc');
      return Uint8List.fromList(out.asTypedList(msg.length + 48));
    } finally {
      if (msg.isNotEmpty) _wipeFn(m, msg.length);
      _wipeFn(pk, 32);
      _wipeFn(out, msg.length + 48);
      if (msg.isNotEmpty) calloc.free(m);
      calloc.free(pk);
      calloc.free(out);
    }
  }

  /// crypto_box_seal_open 全合成解封。
  /// 返回码通过 [sealedboxOpenRaw]：0 成功 / -2 低阶点 / -3 MAC 失败。
  static int sealedboxOpenRaw({
    required Uint8List sealed,
    required Uint8List sk32,
    required Uint8List pk32,
    required Pointer<Uint8> out,
  }) {
    if (sealed.length < 48) return -3;
    if (sk32.length != 32 || pk32.length != 32) {
      throw ArgumentError('密钥必须 32B');
    }
    final s = calloc<Uint8>(sealed.length);
    final sk = calloc<Uint8>(32);
    final pk = calloc<Uint8>(32);
    try {
      s.asTypedList(sealed.length).setAll(0, sealed);
      sk.asTypedList(32).setAll(0, sk32);
      pk.asTypedList(32).setAll(0, pk32);
      return _sbxOpenFn(
          s, sealed.length, sk, pk, out, sealed.length - 48);
    } finally {
      _wipeFn(s, sealed.length);
      _wipeFn(sk, 32);
      _wipeFn(pk, 32);
      calloc.free(s);
      calloc.free(sk);
      calloc.free(pk);
    }
  }

  /// ES256 私钥导入 CNG 句柄（d/qx/qy = 32B 大端）。
  /// 句柄必须用 [es256Free] 释放；d 导入后不再提供导出接口。
  static int es256Import({
    required Uint8List d32,
    required Uint8List qx32,
    required Uint8List qy32,
  }) {
    if (d32.length != 32 || qx32.length != 32 || qy32.length != 32) {
      throw ArgumentError('d/qx/qy 必须 32B');
    }
    final d = calloc<Uint8>(32);
    final x = calloc<Uint8>(32);
    final y = calloc<Uint8>(32);
    final h = calloc<Uint64>();
    try {
      d.asTypedList(32).setAll(0, d32);
      x.asTypedList(32).setAll(0, qx32);
      y.asTypedList(32).setAll(0, qy32);
      final r = _esImportFn(d, x, y, h);
      if (r != 0) throw StateError('koo_es256_import failed: $r');
      return h.value;
    } finally {
      _wipeFn(d, 32);
      _wipeFn(x, 32);
      _wipeFn(y, 32);
      calloc.free(d);
      calloc.free(x);
      calloc.free(y);
      calloc.free(h);
    }
  }

  /// 导出公钥 xy64 = x(32B BE) || y(32B BE)（JWK 用，公钥无保密性）。
  static Uint8List es256Pub(int handle) {
    final o = calloc<Uint8>(64);
    try {
      final r = _esPubFn(handle, o);
      if (r != 0) throw StateError('koo_es256_pub failed: $r');
      return Uint8List.fromList(o.asTypedList(64));
    } finally {
      calloc.free(o);
    }
  }

  /// CNG 签名：SHA-256(msg) → ECDSA → raw r||s 64B。
  static Uint8List es256Sign(int handle, List<int> msg) {
    final m = msg.isEmpty ? nullptr : calloc<Uint8>(msg.length);
    final o = calloc<Uint8>(64);
    try {
      if (msg.isNotEmpty) m.asTypedList(msg.length).setAll(0, msg);
      final r = _esSignFn(handle, m, msg.length, o);
      if (r != 0) throw StateError('koo_es256_sign failed: $r');
      return Uint8List.fromList(o.asTypedList(64));
    } finally {
      if (msg.isNotEmpty) _wipeFn(m, msg.length);
      _wipeFn(o, 64);
      if (msg.isNotEmpty) calloc.free(m);
      calloc.free(o);
    }
  }

  /// 释放 CNG 句柄（句柄不可跨 Isolate；在创建它的 isolate 里释放）。
  static void es256Free(int handle) {
    if (handle == 0) return;
    _esFreeFn(handle);
  }

  // ---- v0.4：ES256 生成/验签 + keybox 句柄箱 ----

  /// CNG 生成 P-256 密钥对：d 从不诞生于任何堆。返回 (句柄, x||y 64B)。
  static (int, Uint8List) es256Generate() {
    final h = calloc<Uint64>();
    final xy = calloc<Uint8>(64);
    try {
      final r = _esGenFn(h, xy);
      if (r != 0) throw StateError('koo_es256_generate failed: $r');
      return (h.value, Uint8List.fromList(xy.asTypedList(64)));
    } finally {
      calloc.free(h);
      calloc.free(xy);
    }
  }

  /// CNG 验签：xy64 = x||y（32B BE），sig64 = raw r||s。true = 通过。
  static bool es256Verify({
    required Uint8List xy64,
    required List<int> msg,
    required Uint8List sig64,
  }) {
    if (xy64.length != 64 || sig64.length != 64) {
      throw ArgumentError('xy/sig 必须 64B');
    }
    final m = msg.isEmpty ? nullptr : calloc<Uint8>(msg.length);
    final x = calloc<Uint8>(64);
    final s = calloc<Uint8>(64);
    try {
      if (msg.isNotEmpty) m.asTypedList(msg.length).setAll(0, msg);
      x.asTypedList(64).setAll(0, xy64);
      s.asTypedList(64).setAll(0, sig64);
      final r = _esVerifyFn(x, m, msg.length, s);
      if (r < 0) throw StateError('koo_es256_verify failed: $r');
      return r == 1;
    } finally {
      if (msg.isNotEmpty) _wipeFn(m, msg.length);
      _wipeFn(x, 64);
      _wipeFn(s, 64);
      if (msg.isNotEmpty) calloc.free(m);
      calloc.free(x);
      calloc.free(s);
    }
  }

  /// keybox 生成：sk 由 CNG 在 C 内随机产生，永不进 Dart 堆。
  /// 返回 (句柄, boxPk 32B)。
  static (int, Uint8List) keyboxKeygen() {
    final h = calloc<Uint64>();
    final pk = calloc<Uint8>(32);
    try {
      final r = _kbKeygenFn(h, pk);
      if (r != 0) throw StateError('koo_keybox_keygen failed: $r');
      return (h.value, Uint8List.fromList(pk.asTypedList(32)));
    } finally {
      calloc.free(h);
      calloc.free(pk);
    }
  }

  /// keybox 导入（回退/测试路径）：调用方随后应擦除自己的 sk 副本。
  /// 返回 (句柄, boxPk 32B)。
  static (int, Uint8List) keyboxImport(Uint8List sk32) {
    if (sk32.length != 32) throw ArgumentError('sk 必须 32B');
    final k = calloc<Uint8>(32);
    final pk = calloc<Uint8>(32);
    final h = calloc<Uint64>();
    try {
      k.asTypedList(32).setAll(0, sk32);
      final r = _kbImportFn(k, pk, h);
      if (r != 0) throw StateError('koo_keybox_import failed: $r');
      return (h.value, Uint8List.fromList(pk.asTypedList(32)));
    } finally {
      _wipeFn(k, 32);
      _wipeFn(pk, 32);
      calloc.free(k);
      calloc.free(pk);
      calloc.free(h);
    }
  }

  /// 一次性导出 sk（vault 信封演示逃生口；正式链路不应调用）。
  static Uint8List keyboxSk(int handle) {
    final o = calloc<Uint8>(32);
    try {
      final r = _kbSkFn(handle, o);
      if (r != 0) throw StateError('koo_keybox_sk failed: $r');
      return Uint8List.fromList(o.asTypedList(32));
    } finally {
      _wipeFn(o, 32);
      calloc.free(o);
    }
  }

  /// 释放 keybox（C 内物理擦除 sk/pk 后 free）。
  static void keyboxFree(int handle) {
    if (handle == 0) return;
    _kbFreeFn(handle);
  }

  /// 句柄解封 SealedBox：sk 从 keybox 读取，永不进 Dart 堆。
  /// MAC 校验失败返回 null；低阶点抛 [NativeZeroSharedError]。
  static Uint8List? sealedboxOpenWithHandle({
    required Uint8List sealed,
    required int keyboxHandle,
  }) {
    if (sealed.length < 48) return null;
    final s = calloc<Uint8>(sealed.length);
    final out = calloc<Uint8>(sealed.length - 48);
    try {
      s.asTypedList(sealed.length).setAll(0, sealed);
      final rc = _sbxOpenHFn(
          s, sealed.length, keyboxHandle, out, sealed.length - 48);
      if (rc == -2) {
        throw NativeZeroSharedError(
            'all-zero shared secret (low-order peer key)');
      }
      if (rc != 0) return null;
      return Uint8List.fromList(out.asTypedList(sealed.length - 48));
    } finally {
      _wipeFn(s, sealed.length);
      _wipeFn(out, sealed.length - 48);
      calloc.free(s);
      calloc.free(out);
    }
  }
}
