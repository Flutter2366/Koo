import 'dart:typed_data';

/// X25519（RFC 7748，BigInt Montgomery ladder 实现）。
///
/// 与 libsodium crypto_scalarmult 逐字节兼容（clamp 与 RFC 一致）。
/// 非常量时间（BigInt 大数运算）；PoC 以正确性为先。
final BigInt _p = (BigInt.one << 255) - BigInt.from(19);
const int _a24 = 121665;
final BigInt _uMask = (BigInt.one << 255) - BigInt.one;

BigInt _decodeLittleEndian(List<int> b) {
  var v = BigInt.zero;
  for (var i = b.length - 1; i >= 0; i--) {
    v = (v << 8) | BigInt.from(b[i]);
  }
  return v;
}

Uint8List _encodeLittleEndian(BigInt v) {
  final out = Uint8List(32);
  var x = v;
  for (var i = 0; i < 32; i++) {
    out[i] = (x & BigInt.from(0xff)).toInt();
    x = x >> 8;
  }
  return out;
}

Uint8List _clampScalar(List<int> scalar) {
  final k = Uint8List.fromList(scalar);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return k;
}

/// RFC 7748 X25519 标量乘：输出 32B。
Uint8List x25519(List<int> scalar, List<int> uBytes) {
  final kBytes = _clampScalar(scalar);
  final k = _decodeLittleEndian(kBytes);
  final x1 = _decodeLittleEndian(uBytes.sublist(0, 32)) & _uMask;

  var x2 = BigInt.one, z2 = BigInt.zero;
  var x3 = x1, z3 = BigInt.one;
  var swap = 0;
  for (var t = 254; t >= 0; t--) {
    final kt = ((k >> t) & BigInt.one).toInt();
    swap ^= kt;
    if (swap == 1) {
      final tx = x2;
      x2 = x3;
      x3 = tx;
      final tz = z2;
      z2 = z3;
      z3 = tz;
    }
    swap = kt;

    final a = (x2 + z2) % _p;
    final aa = (a * a) % _p;
    final b = (x2 - z2 + _p) % _p;
    final bb = (b * b) % _p;
    final e = (aa - bb + _p) % _p;
    final c = (x3 + z3) % _p;
    final d = (x3 - z3 + _p) % _p;
    final da = (d * a) % _p;
    final cb = (c * b) % _p;
    final daPcb = (da + cb) % _p;
    final daMcb = (da - cb + _p) % _p;
    x3 = (daPcb * daPcb) % _p;
    z3 = (x1 * ((daMcb * daMcb) % _p)) % _p;
    x2 = (aa * bb) % _p;
    final a24e = (BigInt.from(_a24) * e) % _p;
    z2 = (e * ((aa + a24e) % _p)) % _p;
  }
  if (swap == 1) {
    final tx = x2;
    x2 = x3;
    x3 = tx;
    final tz = z2;
    z2 = z3;
    z3 = tz;
  }
  final result = (x2 * z2.modPow(_p - BigInt.two, _p)) % _p;
  return _encodeLittleEndian(result);
}

/// crypto_scalarmult_base：sk × 基点 9（公钥派生）。
Uint8List x25519ScalarMultBase(List<int> scalar) {
  final base = Uint8List(32);
  base[0] = 9;
  return x25519(scalar, base);
}
