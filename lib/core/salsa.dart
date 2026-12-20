import 'dart:typed_data';

/// Salsa20 / HSalsa20 核心（对齐 libsodium crypto_core_hsalsa20 /
/// crypto_stream_salsa20，X25519 + XSalsa20-Poly1305 SealedBox 的基石）。
const int _mask = 0xFFFFFFFF;

int _rotl(int x, int n) => ((x << n) | (x >>> (32 - n))) & _mask;

int _ld32(Uint8List b, int o) =>
    b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24);

void _st32(Uint8List b, int o, int v) {
  b[o] = v & 0xff;
  b[o + 1] = (v >>> 8) & 0xff;
  b[o + 2] = (v >>> 16) & 0xff;
  b[o + 3] = (v >>> 24) & 0xff;
}

const int _c0 = 0x61707865;
const int _c1 = 0x3320646e;
const int _c2 = 0x79622d32;
const int _c3 = 0x6b206574;

List<int> _salsa20Rounds(List<int> x) {
  final z = List<int>.from(x);
  for (var round = 0; round < 10; round++) {
    // column round
    z[4] ^= _rotl((z[0] + z[12]) & _mask, 7);
    z[8] ^= _rotl((z[4] + z[0]) & _mask, 9);
    z[12] ^= _rotl((z[8] + z[4]) & _mask, 13);
    z[0] ^= _rotl((z[12] + z[8]) & _mask, 18);
    z[9] ^= _rotl((z[5] + z[1]) & _mask, 7);
    z[13] ^= _rotl((z[9] + z[5]) & _mask, 9);
    z[1] ^= _rotl((z[13] + z[9]) & _mask, 13);
    z[5] ^= _rotl((z[1] + z[13]) & _mask, 18);
    z[14] ^= _rotl((z[10] + z[6]) & _mask, 7);
    z[2] ^= _rotl((z[14] + z[10]) & _mask, 9);
    z[6] ^= _rotl((z[2] + z[14]) & _mask, 13);
    z[10] ^= _rotl((z[6] + z[2]) & _mask, 18);
    z[3] ^= _rotl((z[15] + z[11]) & _mask, 7);
    z[7] ^= _rotl((z[3] + z[15]) & _mask, 9);
    z[11] ^= _rotl((z[7] + z[3]) & _mask, 13);
    z[15] ^= _rotl((z[11] + z[7]) & _mask, 18);
    // row round
    z[1] ^= _rotl((z[0] + z[3]) & _mask, 7);
    z[2] ^= _rotl((z[1] + z[0]) & _mask, 9);
    z[3] ^= _rotl((z[2] + z[1]) & _mask, 13);
    z[0] ^= _rotl((z[3] + z[2]) & _mask, 18);
    z[6] ^= _rotl((z[5] + z[4]) & _mask, 7);
    z[7] ^= _rotl((z[6] + z[5]) & _mask, 9);
    z[4] ^= _rotl((z[7] + z[6]) & _mask, 13);
    z[5] ^= _rotl((z[4] + z[7]) & _mask, 18);
    z[11] ^= _rotl((z[10] + z[9]) & _mask, 7);
    z[8] ^= _rotl((z[11] + z[10]) & _mask, 9);
    z[9] ^= _rotl((z[8] + z[11]) & _mask, 13);
    z[10] ^= _rotl((z[9] + z[8]) & _mask, 18);
    z[12] ^= _rotl((z[15] + z[14]) & _mask, 7);
    z[13] ^= _rotl((z[12] + z[15]) & _mask, 9);
    z[14] ^= _rotl((z[13] + z[12]) & _mask, 13);
    z[15] ^= _rotl((z[14] + z[13]) & _mask, 18);
  }
  return z;
}

/// HSalsa20(key32, in16) -> 32B。
/// 注意：与 Salsa20 加密核心不同，HSalsa20 输出 z 词直接选取
/// （词序 0,5,10,15,6,7,8,9），**不做** feedforward（已对齐 libsodium
/// crypto_core_hsalsa20，经 crypto_box_beforenm 固定向量验证）。
Uint8List hsalsa20(Uint8List key, Uint8List input) {
  final k = List<int>.generate(8, (i) => _ld32(key, i * 4));
  final n = List<int>.generate(4, (i) => _ld32(input, i * 4));
  final x = List<int>.filled(16, 0);
  x[0] = _c0;
  x[1] = k[0];
  x[2] = k[1];
  x[3] = k[2];
  x[4] = k[3];
  x[5] = _c1;
  x[6] = n[0];
  x[7] = n[1];
  x[8] = n[2];
  x[9] = n[3];
  x[10] = _c2;
  x[11] = k[4];
  x[12] = k[5];
  x[13] = k[6];
  x[14] = k[7];
  x[15] = _c3;
  final z = _salsa20Rounds(x);
  final out = Uint8List(32);
  final sel = [0, 5, 10, 15, 6, 7, 8, 9];
  for (var i = 0; i < 8; i++) {
    _st32(out, i * 4, z[sel[i]] & _mask);
  }
  return out;
}

/// Salsa20 keystream（RFC 8439 风格：nonce8 || counter64le 作为核心输入）。
Uint8List salsa20Keystream(Uint8List key, Uint8List nonce8, int length) {
  final k = List<int>.generate(8, (i) => _ld32(key, i * 4));
  final n0 = _ld32(nonce8, 0);
  final n1 = _ld32(nonce8, 4);
  final out = Uint8List(length);
  var done = 0;
  var counter = BigInt.zero;
  final ctrMax = BigInt.one << 64;
  while (done < length) {
    final ctrLo = (counter & _mask64).toInt();
    final ctrHi = ((counter >> 32) & _mask64).toInt();
    final x = <int>[
      _c0, k[0], k[1], k[2], k[3],
      _c1, n0, n1, ctrLo, ctrHi,
      _c2, k[4], k[5], k[6], k[7],
      _c3,
    ];
    final z = _salsa20Rounds(x);
    final block = Uint8List(64);
    for (var i = 0; i < 16; i++) {
      _st32(block, i * 4, (z[i] + x[i]) & _mask);
    }
    final remaining = length - done;
    final take = remaining < 64 ? remaining : 64;
    out.setRange(done, done + take, block);
    done += take;
    counter = (counter + BigInt.one) % ctrMax;
  }
  return out;
}

final BigInt _mask64 = (BigInt.one << 64) - BigInt.one;
