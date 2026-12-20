import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:koo/core/b64url.dart';
import 'package:koo/core/crypto_core_ffi.dart';
import 'package:koo/core/es256.dart';
import 'package:koo/core/koo_client.dart';
import 'package:koo/core/rayid.dart';
import 'package:koo/core/rand.dart';
import 'package:koo/core/sealedbox.dart';
import 'package:koo/core/x25519.dart';
import 'package:pointycastle/export.dart';

import 'crypto_vectors.dart';

/// crypto_core v0.2 原生层对拍测试。
///
/// native 不可用（未构建 DLL 且非 exe 内嵌）时整体 skip，不阻塞 CI；
/// CI 在 flutter test 前先跑 windows/crypto_core/build.ps1，对拍真实执行。
///
/// 外部锚点：
/// - X25519：RFC 7748 §6.1 固定向量 + 与仓库 Dart 实现随机对拍
///   （Dart 实现已与 libsodium 向量逐字节对齐，见 crypto_vectors.dart）；
/// - AES-GCM：与 pycryptodome 生成的固定向量（gcm*Hex）+ pointycastle 随机对拍
///   （该向量经 crypto_self_test 断言过与 pycryptodome 逐字节一致）；
/// - BLAKE2b：与 pointycastle 随机对拍（其经 sealedbox 与 libsodium 兼容性间接验证）。
void main() {
  final native = CryptoCore.available;
  final skipReason = native ? null : 'crypto_core 原生层不可用（未构建 DLL）';

  Uint8List rnd(int n) => randomBytes(n);

  group('native X25519（monocypher）', () {
    test('RFC 7748 §6.1 固定向量', () {
      final aliceSk =
          hexBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
      final alicePk =
          hexBytes('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
      final bobSk =
          hexBytes('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
      final bobPk =
          hexBytes('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
      final shared =
          hexBytes('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
      expect(CryptoCore.x25519Base(bobSk), bobPk);
      expect(CryptoCore.x25519Base(aliceSk), alicePk);
      expect(CryptoCore.x25519(aliceSk, bobPk), shared);
      expect(CryptoCore.x25519(bobSk, alicePk), shared);
    }, skip: skipReason);

    test('随机输入与 Dart 实现对拍（native == Dart BigInt）', () {
      for (var i = 0; i < 8; i++) {
        final sk = rnd(32);
        final pk = rnd(32);
        expect(CryptoCore.x25519(sk, pk), x25519(sk, pk), reason: 'iter $i');
        expect(CryptoCore.x25519Base(sk), x25519ScalarMultBase(sk),
            reason: 'base iter $i');
      }
    }, skip: skipReason);
  });

  group('native BLAKE2b（monocypher）', () {
    test('与 pointycastle 对拍（含 sealed-box nonce 24B 输出）', () {
      for (final outLen in <int>[24, 32, 64]) {
        for (final inLen in <int>[0, 1, 64, 100]) {
          final input = rnd(inLen);
          final digest = Blake2bDigest(digestSize: outLen);
          final expected = Uint8List(outLen);
          if (input.isNotEmpty) digest.update(input, 0, input.length);
          digest.doFinal(expected, 0);
          expect(CryptoCore.blake2b(input, outLen), expected,
              reason: 'outLen=$outLen inLen=$inLen');
        }
      }
    }, skip: skipReason);
  });

  group('native AES-256-GCM（CNG BCrypt）', () {
    test('pycryptodome 固定向量（crypto_vectors.dart）逐字节一致', () {
      final (ct, tag) = CryptoCore.aesGcmEncrypt(
        key32: hexBytes(gcmKeyHex),
        nonce: hexBytes(gcmNonceHex),
        aad: Uint8List.fromList(utf8.encode(gcmAad)),
        plaintext: Uint8List.fromList(utf8.encode('a1b2c3d4-1111-2222-3333-444455556666')),
      );
      expect(ct, hexBytes(gcmCtHex));
      expect(tag, hexBytes(gcmTagHex));
      final pt = CryptoCore.aesGcmDecrypt(
        key32: hexBytes(gcmKeyHex),
        nonce: hexBytes(gcmNonceHex),
        aad: Uint8List.fromList(utf8.encode(gcmAad)),
        ciphertext: hexBytes(gcmCtHex),
        tag16: hexBytes(gcmTagHex),
      );
      expect(pt, Uint8List.fromList(utf8.encode('a1b2c3d4-1111-2222-3333-444455556666')));
    }, skip: skipReason);

    test('随机对拍 pointycastle + 往返 + 空 AAD/空明文边界', () {
      final ptCases = <Uint8List>[
        rnd(36),
        rnd(1),
        Uint8List(0),
        rnd(148),
      ];
      for (final pt in ptCases) {
        final key = rnd(32);
        final nonce = rnd(12);
        final aad = rnd(19);
        final cipher = GCMBlockCipher(AESEngine())
          ..init(true, AEADParameters(KeyParameter(key), 128, nonce, aad));
        final combined = cipher.process(pt); // ct||tag
        final (ct, tag) = CryptoCore.aesGcmEncrypt(
            key32: key, nonce: nonce, aad: aad, plaintext: pt);
        expect(ct, combined.sublist(0, pt.length), reason: 'ct len ${pt.length}');
        expect(tag, combined.sublist(pt.length), reason: 'tag len ${pt.length}');
        final decrypted = CryptoCore.aesGcmDecrypt(
            key32: key, nonce: nonce, aad: aad, ciphertext: ct, tag16: tag);
        expect(decrypted, pt);
      }
      // 空 AAD 边界
      final key = rnd(32);
      final nonce = rnd(12);
      final (ct, tag) = CryptoCore.aesGcmEncrypt(
          key32: key, nonce: nonce, aad: Uint8List(0), plaintext: rnd(10));
      expect(
        CryptoCore.aesGcmDecrypt(
            key32: key, nonce: nonce, aad: Uint8List(0), ciphertext: ct, tag16: tag),
        isNotNull,
      );
    }, skip: skipReason);

    test('翻转 tag 1 比特 → 解密返回 null', () {
      final key = rnd(32);
      final nonce = rnd(12);
      final aad = rnd(10);
      final (ct, tag) = CryptoCore.aesGcmEncrypt(
          key32: key, nonce: nonce, aad: aad, plaintext: rnd(36));
      final badTag = Uint8List.fromList(tag);
      badTag[15] ^= 0x01;
      expect(
        CryptoCore.aesGcmDecrypt(
            key32: key, nonce: nonce, aad: aad, ciphertext: ct, tag16: badTag),
        isNull,
      );
      // 正确 tag 仍可通过
      expect(
        CryptoCore.aesGcmDecrypt(
            key32: key, nonce: nonce, aad: aad, ciphertext: ct, tag16: tag),
        isNotNull,
      );
    }, skip: skipReason);
  });

  group('native 低阶点判定 + Rayid 原生路径', () {
    test('sharedIsZero 判全零与非零', () {
      expect(CryptoCore.sharedIsZero(Uint8List(32)), isTrue);
      final nz = Uint8List(32);
      nz[31] = 1;
      expect(CryptoCore.sharedIsZero(nz), isFalse);
    }, skip: skipReason);

    test('RayidCodec 走原生 GCM 与 pycryptodome 向量一致', () {
      final codec = RayidCodec(Uint8List.fromList(utf8.encode(gcmAad)));
      final nonce = hexBytes(gcmNonceHex);
      final raw = Uint8List(64)
        ..setRange(0, 12, nonce)
        ..setRange(12, 48, hexBytes(gcmCtHex))
        ..setRange(48, 64, hexBytes(gcmTagHex));
      final rayidB64 = b64uEncode(raw);
      const pt = 'a1b2c3d4-1111-2222-3333-444455556666';
      expect(
        codec.seal(key32: hexBytes(gcmKeyHex), plaintext: pt, nonce: nonce),
        rayidB64,
      );
      expect(codec.open(rayidB64: rayidB64, key32: hexBytes(gcmKeyHex)), pt);
    }, skip: skipReason);
  });

  group('native 锁页内存', () {
    test('secureAlloc/secureFree 往返（锁页 best-effort）', () {
      final p = CryptoCore.secureAlloc(32);
      expect(p, isNot(equals(nullptr)));
      final buf = p.cast<Uint8>().asTypedList(32);
      expect(CryptoCore.random(p.cast<Void>(), 32), isTrue);
      expect(buf.any((b) => b != 0), isTrue);
      CryptoCore.secureFree(p, 32);
    }, skip: skipReason);
  });

  group('native secretbox（XSalsa20-Poly1305 全合成）', () {
    test('libsodium 固定向量逐字节一致（tag 前置布局）', () {
      final boxed = CryptoCore.secretboxSeal(
          msg: hexBytes(secretboxMsgHex),
          nonce24: hexBytes(secretboxNonceHex),
          key32: hexBytes(secretboxKeyHex));
      expect(boxed, hexBytes(secretboxBoxedHex));
      final msg = CryptoCore.secretboxOpen(
          boxed: hexBytes(secretboxBoxedHex),
          nonce24: hexBytes(secretboxNonceHex),
          key32: hexBytes(secretboxKeyHex));
      expect(msg, hexBytes(secretboxMsgHex));
    }, skip: skipReason);

    test('随机往返（含空明文）+ 错 key/篡改必败', () {
      for (final len in <int>[0, 1, 36, 100, 148]) {
        final msg = rnd(len);
        final n = rnd(24);
        final k = rnd(32);
        final boxed = CryptoCore.secretboxSeal(msg: msg, nonce24: n, key32: k);
        expect(boxed.length, len + 16, reason: 'len $len');
        expect(CryptoCore.secretboxOpen(boxed: boxed, nonce24: n, key32: k),
            msg,
            reason: 'len $len');
      }
      final n = rnd(24);
      final k = rnd(32);
      final boxed = CryptoCore.secretboxSeal(
          msg: rnd(36), nonce24: n, key32: k);
      expect(CryptoCore.secretboxOpen(boxed: boxed, nonce24: n, key32: rnd(32)),
          isNull,
          reason: 'wrong key must fail');
      boxed[20] ^= 0x01;
      expect(CryptoCore.secretboxOpen(boxed: boxed, nonce24: n, key32: k),
          isNull,
          reason: 'tampered ct must fail');
    }, skip: skipReason);
  });

  group('native sealedbox（crypto_box_seal 全合成）', () {
    test('可解 libsodium 密封盒向量 + 长度语义', () {
      final sk = hexBytes(beforenmSkHex);
      final pk = CryptoCore.x25519Base(sk);
      final sealed = hexBytes(sealedBoxCtHex);
      final out = calloc<Uint8>(sealed.length - 48);
      try {
        final rc = CryptoCore.sealedboxOpenRaw(
            sealed: sealed, sk32: sk, pk32: pk, out: out);
        expect(rc, 0);
        expect(out.asTypedList(sealed.length - 48), hexBytes(sealedBoxMsgHex));
      } finally {
        calloc.free(out);
      }
    }, skip: skipReason);

    test('native 往返（esk 在 C 内随机）+ 低阶对端公钥拒绝', () {
      final sk = rnd(32);
      final pk = CryptoCore.x25519Base(sk);
      final msg = rnd(100);
      final sealed = CryptoCore.sealedboxSeal(msg: msg, recipientPk32: pk);
      expect(sealed.length, 148);
      final out = calloc<Uint8>(sealed.length - 48);
      try {
        final rc = CryptoCore.sealedboxOpenRaw(
            sealed: sealed, sk32: sk, pk32: pk, out: out);
        expect(rc, 0);
        expect(out.asTypedList(msg.length), msg);
      } finally {
        calloc.free(out);
      }
      // 全零公钥 = 低阶点 → rc -2 → NativeZeroSharedError
      expect(
        () => CryptoCore.sealedboxSeal(
            msg: Uint8List(10), recipientPk32: Uint8List(32)),
        throwsA(isA<NativeZeroSharedError>()),
      );
    }, skip: skipReason);
  });

  group('native ES256（CNG 句柄）', () {
    test('导出公钥与 Dart 密钥对一致 + 签名可被 pointycastle 验证', () {
      final kp = es256Generate();
      final h = CryptoCore.es256Import(
          d32: kp.dBytes, qx32: kp.qxBytes, qy32: kp.qyBytes);
      addTearDown(() => CryptoCore.es256Free(h));
      final xy = CryptoCore.es256Pub(h);
      expect(xy.sublist(0, 32), kp.qxBytes);
      expect(xy.sublist(32, 64), kp.qyBytes);

      final msg = utf8.encode('koo dpop native probe');
      final sig = CryptoCore.es256Sign(h, msg);
      expect(sig.length, 64);
      expect(es256Verify(kp.publicKey, msg, sig), isTrue);
      final bad = Uint8List.fromList(sig);
      bad[10] ^= 0x01;
      expect(es256Verify(kp.publicKey, msg, bad), isFalse);
      // 换消息必败
      expect(es256Verify(kp.publicKey, utf8.encode('other'), sig), isFalse);
      // 空消息边界（sha256(b'')）
      final sig0 = CryptoCore.es256Sign(h, <int>[]);
      expect(sig0.length, 64);
      expect(es256Verify(kp.publicKey, <int>[], sig0), isTrue);
    }, skip: skipReason);
  });

  group('native ES256 生成/验签（v0.4）', () {
    test('CNG 生成 → 公钥在曲线 + 签名双路验签 + 篡改拒绝', () {
      final (h, xy) = CryptoCore.es256Generate();
      addTearDown(() => CryptoCore.es256Free(h));
      final x = bigIntFromBytes(xy.sublist(0, 32));
      final y = bigIntFromBytes(xy.sublist(32, 64));
      expect(es256PointOnCurve(x, y), isTrue);
      final pub = es256PubFromJwk(<String, dynamic>{
        'crv': 'P-256',
        'kty': 'EC',
        'x': b64uEncode(xy.sublist(0, 32)),
        'y': b64uEncode(xy.sublist(32, 64)),
      });
      final msg = utf8.encode('koo v0.4 native generate');
      final sig = CryptoCore.es256Sign(h, msg);
      expect(sig.length, 64);
      // CNG 自验 + pointycastle 交叉验签
      expect(CryptoCore.es256Verify(xy64: xy, msg: msg, sig64: sig), isTrue);
      expect(es256Verify(pub, msg, sig, useNative: false), isTrue);
      final bad = Uint8List.fromList(sig);
      bad[5] ^= 0x01;
      expect(CryptoCore.es256Verify(xy64: xy, msg: msg, sig64: bad), isFalse);
    }, skip: skipReason);

    test('pointycastle 签名 → CNG 验签（交叉）', () {
      final kp = es256Generate();
      final msg = utf8.encode('koo v0.4 cross verify');
      final sig = es256Sign(kp, msg);
      final xy = Uint8List.fromList([...kp.qxBytes, ...kp.qyBytes]);
      expect(CryptoCore.es256Verify(xy64: xy, msg: msg, sig64: sig), isTrue);
      expect(es256Verify(kp.publicKey, msg, sig), isTrue);
      expect(es256Verify(kp.publicKey, msg, sig, useNative: false), isTrue);
    }, skip: skipReason);
  });

  group('native keybox（v0.4）', () {
    test('keygen → 句柄解封往返 + 篡改必败', () {
      final (kb, pk) = CryptoCore.keyboxKeygen();
      addTearDown(() => CryptoCore.keyboxFree(kb));
      final msg = rnd(100);
      final sealed = CryptoCore.sealedboxSeal(msg: msg, recipientPk32: pk);
      final pt = CryptoCore.sealedboxOpenWithHandle(
          sealed: sealed, keyboxHandle: kb);
      expect(pt, isNotNull);
      expect(pt!.length, 100);
      sealed[40] ^= 0x01;
      expect(
        CryptoCore.sealedboxOpenWithHandle(sealed: sealed, keyboxHandle: kb),
        isNull,
      );
    }, skip: skipReason);

    test('import/export sk 往返 + pk 推导一致 + 与 sealedbox 互解', () {
      final sk = rnd(32);
      final (kb, pk) = CryptoCore.keyboxImport(sk);
      addTearDown(() => CryptoCore.keyboxFree(kb));
      expect(CryptoCore.keyboxSk(kb), sk);
      expect(pk, x25519ScalarMultBase(sk));
      final msg = rnd(50);
      final sealed = sealedBoxSeal(msg, pk);
      expect(
        CryptoCore.sealedboxOpenWithHandle(sealed: sealed, keyboxHandle: kb),
        msg,
      );
    }, skip: skipReason);
  });

  group('v0.4 原生身份', () {
    test('generateBest：原生下 boxSk 为空哨兵 + 句柄解封闭环 + jwk 可用', () {
      final id = KooDeviceIdentity.generateBest();
      addTearDown(id.dispose);
      if (CryptoCore.available) {
        expect(id.nativeKeys, isTrue);
        expect(id.boxSk, isEmpty);
        expect(id.sigKeyPair.isNative, isTrue);
        expect(id.sigKeyPair.jwk()['crv'], 'P-256');
        expect(id.boxPk, hasLength(32));
        final sealed = sealedBoxSeal(utf8.encode('v04 identity'), id.boxPk);
        expect(
          utf8.decode(sealedBoxOpenWithHandle(sealed, id.keyboxHandle)),
          'v04 identity',
        );
      } else {
        expect(id.nativeKeys, isFalse);
        expect(id.boxSk, hasLength(32));
      }
    }, skip: skipReason);
  });
}
