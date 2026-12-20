import 'dart:typed_data';

/// 零落盘原则的内存侧约定：敏感缓冲区用完立即覆写清零。
///
/// 边界（诚实声明）：Dart 是托管堆语言，GC 复制的旧副本无法主动回收，
/// 本层保证的是「约定不落盘 + 用后即清」；物理级零残留
/// （C 指针 + SecureZeroMemory / crypto_wipe）属于后续 C 核心升级路线。
void wipe(Uint8List buf) {
  buf.fillRange(0, buf.length, 0);
}

void wipeAll(Iterable<Uint8List> bufs) {
  for (final b in bufs) {
    wipe(b);
  }
}

/// 常量时间比较（MAC 校验用，避免时序侧信道）。
bool constantTimeEquals(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}
