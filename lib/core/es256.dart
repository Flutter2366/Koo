import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'b64url.dart';
import 'crypto_core_ffi.dart';

/// ES256 = ECDSA P-256 + SHA-256，签名输出为 raw r||s 64 字节（非 DER）。
///
/// v0.3 原生路径：[es256ToNative] 把私钥导入 CNG 句柄（d 不可导出），
/// [es256Sign] 走 CNG SHA-256 + ECDSA；句柄不可跨 Isolate，
/// 须在创建它的 isolate 用 [Es256KeyPair.dispose] 释放。
/// 纯 Dart 路径（pointycastle）保留为回退与跨 Isolate 传递载体。
final ECDomainParameters _domain = ECDomainParameters('prime256v1');

class Es256KeyPair {
  Es256KeyPair._(this.d, this.q, {int nativeHandle = 0})
      : _handle = nativeHandle;

  Es256KeyPair._native(int handle, ECPoint q)
      : this._(BigInt.zero, q, nativeHandle: handle);

  final BigInt d;
  final ECPoint q;

  /// 非 0 = CNG 句柄（此时 d 恒为零、不可导出）；0 = 纯 Dart。
  final int _handle;

  /// CNG 句柄值（原生对专用；perf 基准等场景读取）。
  int get handle => _handle;

  bool get isNative => _handle != 0;

  ECPrivateKey get privateKey => ECPrivateKey(d, _domain);
  ECPublicKey get publicKey => ECPublicKey(q, _domain);

  static Es256KeyPair fromParts(BigInt d, ECPoint q) =>
      Es256KeyPair._(d, q);

  /// 释放原生句柄（纯 Dart 对是 no-op）。句柄不可跨 Isolate。
  void dispose() {
    if (_handle != 0) CryptoCore.es256Free(_handle);
  }

  /// JWK 公钥（成员顺序与参考实现一致：crv, kty, x, y）。
  Map<String, String> jwk() => {
        'crv': 'P-256',
        'kty': 'EC',
        'x': b64uEncode(fixed32(q.x!.toBigInteger()!)),
        'y': b64uEncode(fixed32(q.y!.toBigInteger()!)),
      };

  /// 身份材料（可跨 Isolate 传递；原生句柄对上 d 恒为零，无意义）。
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
  // 防混淆：crv/kty 必须钉死——伪造 crv（如 P-384 标签的 P-256 点）会绕过
  // 算法白名单语义（v2.5 攻击卡 ⑥ 的教学点）
  if (jwk['crv'] != 'P-256' || jwk['kty'] != 'EC') {
    throw FormatException('jwk crv/kty 必须为 P-256/EC');
  }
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

/// 把私钥导入 CNG 句柄，返回原生句柄对（原对不变，调用方应停止使用其 d）。
/// 原生不可用或已是原生对时原样返回。签名/DPoP 循环结束必须 [Es256KeyPair.dispose]。
Es256KeyPair es256ToNative(Es256KeyPair kp) {
  if (!CryptoCore.available || kp.isNative) return kp;
  final handle = CryptoCore.es256Import(
      d32: kp.dBytes, qx32: kp.qxBytes, qy32: kp.qyBytes);
  return Es256KeyPair._native(handle, kp.q);
}

/// v0.4：CNG 直接生成密钥对——d 从不诞生于任何堆。
/// 返回原生句柄对（q 由导出公钥重建）。须 [Es256KeyPair.dispose]。
Es256KeyPair es256GenerateNative() {
  final (handle, xy) = CryptoCore.es256Generate();
  final q = _domain.curve.createPoint(
      bigIntFromBytes(xy.sublist(0, 32)), bigIntFromBytes(xy.sublist(32, 64)));
  return Es256KeyPair._native(handle, q);
}

/// v0.4：从既有 CNG 句柄重建句柄对（句柄跨 Isolate 传递后组装用）。
Es256KeyPair es256FromNativeHandle(
    int handle, Uint8List qx32, Uint8List qy32) {
  final q = _domain.curve.createPoint(
      bigIntFromBytes(qx32), bigIntFromBytes(qy32));
  return Es256KeyPair._native(handle, q);
}

Uint8List es256Sign(Es256KeyPair kp, List<int> msg) {
  if (kp.isNative) return CryptoCore.es256Sign(kp._handle, msg);
  return _dartSign(kp, msg);
}

/// 验签：原生可用时默认走 CNG（公钥导入 + BCryptVerifySignature），
/// [useNative]=false 强制 pointycastle（对拍测试用）。
bool es256Verify(ECPublicKey pub, List<int> msg, List<int> rawSig64,
    {bool useNative = true}) {
  if (rawSig64.length != 64) return false;
  if (useNative && CryptoCore.available) {
    return CryptoCore.es256Verify(
      xy64: Uint8List.fromList(
          [...fixed32(pub.Q!.x!.toBigInteger()!), ...fixed32(pub.Q!.y!.toBigInteger()!)]),
      msg: msg,
      sig64: Uint8List.fromList(rawSig64),
    );
  }
  return _dartVerify(pub, msg, rawSig64);
}

bool _dartVerify(ECPublicKey pub, List<int> msg, List<int> rawSig64) {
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

Uint8List _dartSign(Es256KeyPair kp, List<int> msg) {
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
