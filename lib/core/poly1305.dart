import 'dart:typed_data';

/// Poly1305 one-time MAC（BigInt 实现；RFC 8439 §2.5 构造）。
/// PoC 目标是正确性，非常量时间；生产建议查表/ limb 实现。
final BigInt _clampR = BigInt.parse(
    '0ffffffc0ffffffc0ffffffc0fffffff',
    radix: 16);
final BigInt _p = (BigInt.one << 130) - BigInt.from(5);
final BigInt _mask128 = (BigInt.one << 128) - BigInt.one;

BigInt _le(List<int> b) {
  var v = BigInt.zero;
  for (var i = b.length - 1; i >= 0; i--) {
    v = (v << 8) | BigInt.from(b[i]);
  }
  return v;
}

Uint8List poly1305(Uint8List key, Uint8List msg) {
  final r = _le(key.sublist(0, 16)) & _clampR;
  final s = _le(key.sublist(16, 32));
  var acc = BigInt.zero;
  var off = 0;
  while (off < msg.length) {
    final remaining = msg.length - off;
    final take = remaining < 16 ? remaining : 16;
    final n =
        _le(msg.sublist(off, off + take)) | (BigInt.one << (8 * take));
    acc = ((acc + n) * r) % _p;
    off += take;
  }
  acc = (acc + s) & _mask128;
  final out = Uint8List(16);
  for (var i = 0; i < 16; i++) {
    out[i] = ((acc >> (8 * i)) & BigInt.from(0xff)).toInt();
  }
  return out;
}
