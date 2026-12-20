import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:koo/core/b64url.dart';
import 'package:koo/core/es256.dart';
import 'package:koo/core/koo_client.dart';
import 'package:koo/core/memory_scanner.dart';
import 'package:koo/core/perf_bench.dart';
import 'package:koo/core/protocol_config.dart';
import 'package:koo/core/rand.dart';
import 'package:koo/core/sealedbox.dart';
import 'package:koo/core/secretbox.dart' show SecretBoxError;
import 'package:koo/core/x25519.dart';
import 'package:koo/server/mock_server.dart';

/// 针对 2.0.x 审查发现缺陷的回归测试：
/// ① SealedBox 空载荷（48B）互验 ② 低阶点共享密钥拒绝
/// ③ jti 先查后记竞态（并发重放必须只成功一个）
/// ④ 恶意 register body → 400（而不是 500 + 内部异常泄漏）
/// ⑤ 判定链每请求独立 ⑥ 内存扫描 cancel() 握手 ⑦ AAD UTF-8 编码
void main() {
  group('sealedbox 边界', () {
    test('空明文：sealed 恰为 48B 且可解（libsodium 互验语义）', () {
      final id = KooDeviceIdentity.generate();
      final sealed = sealedBoxSeal(Uint8List(0), id.boxPk);
      expect(sealed.length, 48);
      expect(sealedBoxOpen(sealed, id.boxSk, id.boxPk), Uint8List(0));
    });

    test('低阶点 epk → 全零共享密钥必须被拒绝', () {
      final id = KooDeviceIdentity.generate();
      final forged = Uint8List(48); // epk 全零 = 低阶点 → 共享密钥全零
      expect(() => sealedBoxOpen(forged, id.boxSk, id.boxPk),
          throwsA(isA<SecretBoxError>()));
    });
  });

  group('mock server 加固', () {
    late MockServer server;
    const config = KooProtocolConfig();

    setUp(() async {
      server = MockServer(config: config);
      await server.start();
    });

    tearDown(() async {
      await server.stop();
    });

    KooClient newClient() => KooClient(
        config: config, origin: 'http://127.0.0.1:${server.port}');

    test('并发重放同一 jti：只允许成功一个（check-then-act 竞态封堵）', () async {
      final identity = KooDeviceIdentity.generate();
      final report = await newClient().runFullLoop(identity: identity);
      expect(report.responseStatus, 200);

      // 全新 jti 的同一身份，同一请求并发打 4 份：先到者必须把 jti 烧掉
      final htu = config.routeUrl('http://127.0.0.1:${server.port}', 'profile');
      final jwt = identity
          .dpopSigner(config)
          .sign(htm: 'GET', htu: htu, accessToken: report.token);
      final results = await Future.wait(List.generate(
          4, (_) => newClient().sendProfile(token: report.token, jwt: jwt)));
      final okCount = results.where((r) => r.status == 200).length;
      final replayCount = results
          .where((r) => r.status == 401 && r.body.contains('replay_detected'))
          .length;
      expect(okCount, 1, reason: '同一 jti 并发 4 连发只能成功 1 个');
      expect(replayCount, 3, reason: '其余必须被 jti 缓存拦截');
    });

    test('恶意 register body → 400 bad_request（不再 500 泄漏内部异常）', () async {
      final http = HttpClient();
      final cases = <String, String>{
        'not json': '{oops',
        'json but not map': '[1,2,3]',
        'map missing keys': '{"a":1}',
      };
      for (final entry in cases.entries) {
        final req = await http.postUrl(Uri.parse(
            'http://127.0.0.1:${server.port}${config.routeUrl('', 'register')}'));
        req.headers.set('content-type', 'application/json');
        req.add(utf8.encode(entry.value));
        final res = await req.close();
        final body = await utf8.decoder.bind(res).join();
        expect(res.statusCode, 400, reason: entry.key);
        expect(body.contains('bad_request'), isTrue, reason: entry.key);
        expect(body.contains('internal'), isFalse, reason: entry.key);
      }
      http.close();
    });

    test('v2.5 注册伪造 crv（P-384 标签的 P-256 密钥）→ 400（防算法混淆）', () async {
      final kp = es256Generate();
      final jwk = <String, dynamic>{...kp.jwk(), 'crv': 'P-384'};
      final res = await newClient().sendRegister(<String, Object>{
        'jwk': jwk,
        'box': b64uEncode(x25519ScalarMultBase(randomBytes(32))),
      });
      expect(res.status, 400);
      expect(res.body.contains('bad_request'), isTrue);
      // 服务端会话池不应增长
      final health = await newClient().health();
      expect((health['sessions'] as num).toInt(), 0);
    });

    test('v2.5 低阶点 box 公钥注册 → 400（会话不被毒化）', () async {
      final kp = es256Generate();
      final res = await newClient().sendRegister(<String, Object>{
        'jwk': kp.jwk(),
        'box': b64uEncode(Uint8List(32)), // 全零 = 低阶点
      });
      expect(res.status, 400);
      expect(res.body.contains('bad_request'), isTrue);
      final health = await newClient().health();
      expect((health['sessions'] as num).toInt(), 0);
    });

    test('v2.5 性能基准冒烟：4 行结果、µs 均为正、可用性与 CryptoCore 一致', () {
      final rows = runPerfBench();
      expect(rows, hasLength(4));
      for (final row in rows) {
        expect(row.dartUsPerOp, greaterThan(0), reason: row.label);
        if (row.nativeAvailable) {
          expect(row.nativeUsPerOp, isNotNull, reason: row.label);
          expect(row.nativeUsPerOp!, greaterThan(0), reason: row.label);
        } else {
          expect(row.nativeUsPerOp, isNull, reason: row.label);
        }
      }
    });

    test('判定链每请求独立：401 请求的失败链保留为「最近一次完成请求」快照', () async {
      await newClient().runFullLoop();
      // 无 DPoP 证明的盗用请求（401，判定链含失败步）
      final res = await newClient().sendBearerOnly(token: 'stolen-token');
      expect(res.status, 401);
      expect(server.lastVerifySteps, isNotEmpty);
      expect(server.lastVerifySteps.where((s) => !s.ok), isNotEmpty,
          reason: '快照应是这次 401 请求自己的链');
      expect(server.lastVerifySteps.last.ok, isFalse);
    });
  });

  group('协议版本单一来源（v2.5.1）', () {
    test('默认 config：user-agent 与 x-koo-version 同源于 kKooClientVersion', () {
      final cfg = const KooProtocolConfig();
      expect(cfg.userAgent, contains(cfg.versionValue));
      expect(cfg.userAgent, endsWith('(${cfg.buildValue})'));
      expect(cfg.versionValue, kKooClientVersion);
    });
    test('withAppVersion：运行时注入版本与 build 严格生效', () {
      final cfg = KooProtocolConfig.withAppVersion('9.9.9', build: '7');
      expect(cfg.userAgent, 'Koo-Demo-Client/9.9.9(7)');
      expect(cfg.versionValue, '9.9.9');
      expect(cfg.buildValue, '7');
      // 其余协议常量不受影响
      expect(cfg.profileFormat, '3');
      expect(cfg.aadLabel, 'koo/profile/3/rayid');
    });
  });

  group('内存扫描', () {
    test('cancel() 经 worker 取消口生效（握手修复）', () async {
      // 多模式放大单字节扫描成本，确保取消前的扫描持续 >1s，
      // 让 600ms 时的 cancel() 必然落在扫描中途
      final session = startMemoryScan(
        patterns: {
          for (var i = 0; i < 16; i++)
            'pat$i': <int>[0xAB, i, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        },
        budgetMs: 60 * 1000,
        maxScanBytes: 8 << 30,
      );
      // 给 worker 一点时间把取消口发回来
      await Future<void>.delayed(const Duration(milliseconds: 600));
      session.cancel();
      final result = await session.result.timeout(const Duration(seconds: 30));
      expect(result.cancelled, isTrue,
          reason: 'cancel() 之后扫描应立即终止并标记 cancelled');
      expect(result.elapsedMs, lessThan(60 * 1000));
    });
  });

  group('协议配置', () {
    test('aadBytes 走 UTF-8（非 ASCII 标签不再被 UTF-16 截断）', () {
      const cfg = KooProtocolConfig(aadLabel: 'koo/配置/3');
      expect(cfg.aadBytes, utf8.encode('koo/配置/3'),
          reason: '逐字节等于 UTF-8 编码（旧实现是 UTF-16 低 8 位截断）');
    });
  });
}
