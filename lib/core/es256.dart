import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'b64url.dart';

/// ES256 = ECDSA P-256 + SHA-256，签名输出为 raw r||s 64 字节（非 DER）。
final ECDomainParameters _domain = ECDomainParameters('prime256v1');

class Es256KeyPair {
  Es256KeyPair._(this.d, this.q);

  final BigInt d;
  final ECPoint q;

  ECPrivateKey get privateKey => ECPrivateKey(d, _domain);
  ECPublicKey get publicKey => ECPublicKey(q, _domain);

  static Es256KeyPair fromParts(BigInt d, ECPoint q) =>
      Es256KeyPair._(d, q);

  /// JWK 公钥（成员顺序与参考实现一致：crv, kty, x, y）。
  Map<String, String> jwk() => {
        'crv': 'P-256',
        'kty': 'EC',
        'x': b64uEncode(fixed32(q.x!.toBigInteger()!)),
        'y': b64uEncode(fixed32(q.y!.toBigInteger()!)),
      };

  /// 身份材料（可跨 Isolate 传递）。
  Uint8List get dBytes => fixed32(d);
  Uint8List get qxBytes => fixed32(q.x!.toBigInteger()!);
  Uint8List get qyBytes => fixed32(q.y!.toBigInteger()!);
}

SecureRandom newSecureRandom({List<int>? seed}) {
  final s = seed ??
      List<int>.generate(32, (_) => Random.secure().nextInt(256));
  return FortunaRandom()
    ..seed(KeyParameter(Uint8List.fromList(s)));
}

Es256KeyPair es256Generate() {
  final gen = ECKeyGenerator()
    ..init(ParametersWithRandom(
        ECKeyGeneratorParameters(_domain), newSecureRandom()));
  final pair = gen.generateKeyPair();
  return Es256KeyPair._(pair.privateKey.d!, pair.publicKey.Q!);
}

/// secp256r1 素数 p 与曲线参数 b（y² = x³ - 3x + b mod p）。
final BigInt _p256p = BigInt.parse(
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
    radix: 16);
final BigInt _p256b = BigInt.parse(
    '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
    radix: 16);

/// 校验 (x, y) 是否满足 P-256 曲线方程。
/// pointycastle 的 createPoint 不做该检查，恶意 JWK 可塞入不在曲线上的
/// 坐标（教育台的「字段级体检」必须真校验而不是照单全收）。
bool es256PointOnCurve(BigInt x, BigInt y) {
  final lhs = (y * y) % _p256p;
  final rhs =
      (x * x * x - BigInt.from(3) * x + _p256b) % _p256p;
  return lhs == rhs;
}

/// 从原始字节重建密钥对（供后台 Isolate 传递身份材料用）。
Es256KeyPair es256FromBytes({
  required Uint8List d,
  required Uint8List qx,
  required Uint8List qy,
}) {
  final bx = bigIntFromBytes(qx);
  final by = bigIntFromBytes(qy);
  if (!es256PointOnCurve(bx, by)) {
    throw ArgumentError('公钥坐标不在 P-256 曲线上');
  }
  final point = _domain.curve.createPoint(bx, by);
  return Es256KeyPair._(bigIntFromBytes(d), point);
}

ECPublicKey es256PubFromJwk(Map<String, dynamic> jwk) {
  final x = BigInt.parse(
      b64uDecode(jwk['x'] as String)
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join(),
      radix: 16);
  final y = BigInt.parse(
      b64uDecode(jwk['y'] as String)
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join(),
      radix: 16);
  if (!es256PointOnCurve(x, y)) {
    throw FormatException('jwk 坐标不在 P-256 曲线上');
  }
  return ECPublicKey(_domain.curve.createPoint(x, y), _domain);
}

Uint8List es256Sign(Es256KeyPair kp, List<int> msg) {
  final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64));
  signer.init(
      true,
      ParametersWithRandom(
          PrivateKeyParameter<ECPrivateKey>(kp.privateKey),
          newSecureRandom()));
  final sig = signer.generateSignature(Uint8List.fromList(msg))
      as ECSignature;
  final out = Uint8List(64);
  final r = fixed32(sig.r);
  final s = fixed32(sig.s);
  out.setRange(0, 32, r);
  out.setRange(32, 64, s);
  return out;
}

bool es256Verify(ECPublicKey pub, List<int> msg, List<int> rawSig64) {
  if (rawSig64.length != 64) return false;
  BigInt part(List<int> b) => BigInt.parse(
      b.map((e) => e.toRadixString(16).padLeft(2, '0')).join(),
      radix: 16);
  final r = part(rawSig64.sublist(0, 32));
  final s = part(rawSig64.sublist(32, 64));
  final signer = ECDSASigner(SHA256Digest());
  signer.init(false, PublicKeyParameter<ECPublicKey>(pub));
  try {
    return signer.verifySignature(
        Uint8List.fromList(msg), ECSignature(r, s));
  } on ArgumentError {
    return false;
  }
}

Uint8List fixed32(BigInt v) {
  final bytes = <int>[];
  var x = v;
  while (x > BigInt.zero) {
    bytes.insert(0, (x & BigInt.from(0xff)).toInt());
    x = x >> 8;
  }
  final out = Uint8List(32);
  final start = bytes.length > 32 ? bytes.length - 32 : 0;
  final take = bytes.length > 32 ? 32 : bytes.length;
  out.setRange(32 - take, 32, bytes.sublist(start));
  return out;
}

BigInt bigIntFromBytes(List<int> bytes) => BigInt.parse(
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
    radix: 16);
