import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

/// crypto_core（C 原生层）FFI 绑定 v0.1。
/// 符号编译进 Koo.exe（无独立 DLL），从当前进程查找。
/// 当前能力：安全分配/物理擦除/CNG 随机/SHA-256。
/// 路线图：X25519 / SealedBox / AES-GCM 原语迁入原生层。
class CryptoCore {
  CryptoCore._();

  static bool? _available;

  static bool get available {
    if (_available != null) return _available!;
    try {
      final lib = DynamicLibrary.process();
      // 探测全部用到的符号：缺一个就整体判不可用，
      // 避免首次调用其它符号时才抛 LookupException
      for (final name in <String>[
        'koo_wipe',
        'koo_secure_alloc',
        'koo_secure_free',
        'koo_random',
        'koo_sha256',
      ]) {
        lib.lookup(name);
      }
      _available = true;
    } catch (_) {
      _available = false;
    }
    return _available!;
  }

  static final _wipe = DynamicLibrary.process().lookupFunction<
      Void Function(Pointer<Uint8>, IntPtr),
      void Function(Pointer<Uint8>, int)>('koo_wipe');
  static final _alloc = DynamicLibrary.process().lookupFunction<
      Pointer<Void> Function(Uint64), Pointer<Void> Function(int)>(
      'koo_secure_alloc');
  static final _free = DynamicLibrary.process().lookupFunction<
      Void Function(Pointer<Void>, Uint64),
      void Function(Pointer<Void>, int)>('koo_secure_free');
  static final _random = DynamicLibrary.process().lookupFunction<
      Int64 Function(Pointer<Void>, Uint64),
      int Function(Pointer<Void>, int)>('koo_random');
  static final _sha256 = DynamicLibrary.process().lookupFunction<
      Int64 Function(Pointer<Uint8>, Uint64, Pointer<Uint8>),
      int Function(Pointer<Uint8>, int, Pointer<Uint8>)>('koo_sha256');

  /// 原生安全分配 len 字节（内存演示用，pair with secureFree）。
  static Pointer<Void> secureAlloc(int len) => _alloc(len);

  /// 释放前 C 层物理覆写。
  static void secureFree(Pointer<Void> p, int len) => _free(p, len);

  /// 原生缓冲区覆写清零。
  static void wipe(Pointer<Uint8> p, int len) => _wipe(p, len);

  /// CNG 随机数填充。
  static bool random(Pointer<Void> buf, int len) => _random(buf, len) == 0;

  /// CNG SHA-256。
  static bool sha256(Uint8List input, Uint8List out32) {
    final p = calloc<Uint8>(input.length);
    final o = calloc<Uint8>(32);
    try {
      p.asTypedList(input.length).setAll(0, input);
      final r = _sha256(p, input.length, o);
      if (r != 0) return false;
      out32.setAll(0, o.asTypedList(32));
      return true;
    } finally {
      calloc.free(p);
      calloc.free(o);
    }
  }
}
