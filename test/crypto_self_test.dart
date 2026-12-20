import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:koo/core/b64url.dart';
import 'package:koo/core/es256.dart';
import 'package:koo/core/poly1305.dart';
import 'package:koo/core/rayid.dart';
import 'package:koo/core/rand.dart';
import 'package:koo/core/salsa.dart';
import 'package:koo/core/sealedbox.dart';
import 'package:koo/core/secretbox.dart';
import 'package:koo/core/wipe.dart';
import 'package:koo/core/x25519.dart';

import 'crypto_vectors.dart';

void main() {
  group('b64url', () {
    test('已知向量 + 往返 + 容忍 padding', () {
      expect(b64uEncode(utf8.encode('Hello')), 'SGVsbG8');
      expect(utf8.decode(b64uDecode('SGVsbG8')), 'Hello');
      expect(utf8.decode(b64uDecode('SGVsbG8=')), 'Hello');
      final raw = randomBytes(64);
      expect(b64uDecode(b64uEncode(raw)), raw);
    });
  });

  group('X25519（对齐 libsodium）', () {
    test('scalarmult 固定向量', () {
      expect(x25519(hexBytes(scalarAHex), hexBytes(pointUHex)),
          hexBytes(scalarMultOutHex));
    });
    test('scalarmult_base 固定向量', () {
      expect(x25519ScalarMultBase(hexBytes(scalarB2Hex)),
          hexBytes(scalarMultBaseOutHex));
    });
  });

  group('HSalsa20', () {
    test('crypto_box_beforenm 等价性', () {
      final sk = hexBytes(beforenmSkHex);
      final pk = hexBytes(beforenmPkHex);
      final key = hsalsa20(x25519(sk, pk), Uint8List(16));
      expect(key, hexBytes(beforenmOutHex));
    });
  });

  group('secretbox（XSalsa20-Poly1305）', () {
    test('可解 libsodium 输出', () {
      final msg = secretboxOpen(hexBytes(secretboxBoxedHex),
          hexBytes(secretboxNonceHex), hexBytes(secretboxKeyHex));
      expect(msg, hexBytes(secretboxMsgHex));
    });
    test('密封输出与 libsodium 逐字节一致', () {
      final boxed = secretboxSeal(hexBytes(secretboxMsgHex),
          hexBytes(secretboxNonceHex), hexBytes(secretboxKeyHex));
      expect(boxed, hexBytes(secretboxBoxedHex));
    });
    test('篡改密文必失败', () {
      final boxed = hexBytes(secretboxBoxedHex);
      boxed[30] ^= 0x01;
      expect(
          () => secretboxOpen(boxed, hexBytes(secretboxNonceHex),
              hexBytes(secretboxKeyHex)),
          throwsA(isA<SecretBoxError>()));
    });
  });

  group('Poly1305', () {
    test('固定向量（实现已用 libsodium secretbox 标签交叉验证）', () {
      expect(
          poly1305(hexBytes(polyKeyHex), hexBytes(polyMsgHex)),
          hexBytes(polyTagHex));
    });
  });

  group('SealedBox（crypto_box_seal 兼容）', () {
    test('可解 libsodium 密封盒', () {
      final sk = hexBytes(beforenmSkHex);
      final pk = x25519ScalarMultBase(sk);
      final msg = sealedBoxOpen(hexBytes(sealedBoxCtHex), sk, pk);
      expect(msg, hexBytes(sealedBoxMsgHex));
    });
    test('密封/解封往返（长度=明文+48）', () {
      final sk = randomBytes(32);
      final pk = x25519ScalarMultBase(sk);
      final msg = randomBytes(100);
      final sealed = sealedBoxSeal(msg, pk);
      expect(sealed.length, 148);
      expect(sealedBoxOpen(sealed, sk, pk), msg);
    });
  });

  group('Rayid AES-256-GCM', () {
    final plaintext = 'a1b2c3d4-1111-2222-3333-444455556666';
    test('与 pycryptodome 输出逐字节一致', () {
      final codec = RayidCodec(utf8.encode(gcmAad));
      final nonce = hexBytes(gcmNonceHex);
      final raw = Uint8List(64)
        ..setRange(0, 12, nonce)
        ..setRange(12, 48, hexBytes(gcmCtHex))
        ..setRange(48, 64, hexBytes(gcmTagHex));
      final rayidB64 = b64uEncode(raw);
      expect(
        codec.seal(
            key32: hexBytes(gcmKeyHex), plaintext: plaintext, nonce: nonce),
        rayidB64,
      );
      expect(
        codec.open(rayidB64: rayidB64, key32: hexBytes(gcmKeyHex)),
        plaintext,
      );
    });
    test('翻转 tag 1 比特必失败', () {
      final codec = RayidCodec(utf8.encode(gcmAad));
      final raw = Uint8List(64)
        ..setRange(0, 12, hexBytes(gcmNonceHex))
        ..setRange(12, 48, hexBytes(gcmCtHex))
        ..setRange(48, 64, hexBytes(gcmTagHex));
      raw[63] ^= 0x01;
      expect(
          () => codec.open(
              rayidB64: b64uEncode(raw), key32: hexBytes(gcmKeyHex)),
          throwsA(isA<RayidError>()));
    });
    test('错批 key 必失败（payload 与 rayid 必须同响应）', () {
      final codec = RayidCodec(utf8.encode(gcmAad));
      final wrongKey = randomBytes(32);
      final raw = Uint8List(64)
        ..setRange(0, 12, hexBytes(gcmNonceHex))
        ..setRange(12, 48, hexBytes(gcmCtHex))
        ..setRange(48, 64, hexBytes(gcmTagHex));
      expect(
          () => codec.open(
              rayidB64: b64uEncode(raw), key32: wrongKey),
          throwsA(isA<RayidError>()));
    });
  });

  group('ES256（P-256 raw r||s）', () {
    test('验证 pycryptodome 生成的签名', () {
      final pub = es256PubFromJwk(<String, dynamic>{
        'crv': 'P-256',
        'kty': 'EC',
        'x': b64uEncode(hexBytes(es256PubXHex)),
        'y': b64uEncode(hexBytes(es256PubYHex)),
      });
      expect(es256Verify(pub, utf8.encode(es256Msg), hexBytes(es256SigHex)),
          isTrue);
    });
    test('篡改签名拒绝', () {
      final pub = es256PubFromJwk(<String, dynamic>{
        'crv': 'P-256',
        'kty': 'EC',
        'x': b64uEncode(hexBytes(es256PubXHex)),
        'y': b64uEncode(hexBytes(es256PubYHex)),
      });
      final sig = hexBytes(es256SigHex);
      sig[10] ^= 0x01;
      expect(es256Verify(pub, utf8.encode(es256Msg), sig), isFalse);
    });
    test('自签自验往返', () {
      final kp = es256Generate();
      final sig = es256Sign(kp, utf8.encode(es256Msg));
      expect(sig.length, 64);
      expect(es256Verify(kp.publicKey, utf8.encode(es256Msg), sig),
          isTrue);
      expect(es256Verify(kp.publicKey, utf8.encode('other'), sig),
          isFalse);
    });
    test('jwk 往返（公钥重建）', () {
      final kp = es256Generate();
      final pub2 = es256PubFromJwk(kp.jwk());
      final sig = es256Sign(kp, utf8.encode('x'));
      expect(es256Verify(pub2, utf8.encode('x'), sig), isTrue);
    });
  });

  group('零落盘助手', () {
    test('wipe 覆写清零', () {
      final buf = Uint8List.fromList([1, 2, 3, 4]);
      wipe(buf);
      expect(buf.every((b) => b == 0), isTrue);
    });
    test('constantTimeEquals', () {
      expect(constantTimeEquals(Uint8List.fromList([1, 2, 3]),
          Uint8List.fromList([1, 2, 3])), isTrue);
      expect(constantTimeEquals(Uint8List.fromList([1, 2, 3]),
          Uint8List.fromList([1, 2, 4])), isFalse);
    });
  });
}
