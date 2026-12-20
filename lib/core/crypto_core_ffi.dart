import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

/// crypto_core（C 原生层）FFI 绑定 v0.2。
///
/// 加载策略（双路径）：
/// 1. `DynamicLibrary.process()` —— release 主路径：符号连同 monocypher
///    一起编译进 Koo.exe（见 windows/runner/CMakeLists.txt）；
/// 2. `DynamicLibrary.open('crypto_core.dll')` —— flutter test 场景：
///    tester 进程不含 exe 内嵌符号，退回加载 build.ps1 的构建产物。
///
/// 能力：安全分配（VirtualLock 锁页）/物理擦除/CNG 随机/SHA-256 +
/// monocypher X25519·BLAKE2b·低阶点判定 + CNG AES-GCM。
/// 路线图（v0.3+）：XSalsa20-Poly1305 secretbox 全原生、ES256 迁 CNG。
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
}
