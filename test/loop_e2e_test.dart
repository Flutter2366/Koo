import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:koo/core/b64url.dart';
import 'package:koo/core/crypto_core_ffi.dart';
import 'package:koo/core/es256.dart' show fixed32;
import 'package:koo/core/koo_client.dart';
import 'package:koo/core/protocol_config.dart';
import 'package:koo/core/rayid.dart';
import 'package:koo/core/vault.dart';
import 'package:koo/server/mock_server.dart';

void main() {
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

  test('完整闭环：注册 → DPoP → fetch → SealedBox → Rayid → uuid', () async {
    final report = await newClient().runFullLoop();
    expect(report.responseStatus, 200);
    expect(report.uuid, hasLength(36));
    expect(report.uuid, server.lastSessionUuid,
        reason: '客户端解出的 uuid 必须等于服务端会话 uuid');
    expect(report.substitutionCount, 26,
        reason: '载荷模板内嵌 26 处占位 uuid（镜像真实样本）');
    expect(report.jwt.payloadMap['htm'], 'GET');
    expect(report.steps, hasLength(6));
    for (final s in report.steps) {
      expect(s.ok, isTrue, reason: '${s.name} 应成功');
    }
    // 载荷结构镜像真实样本
    expect(report.payloadJson.containsKey('mihomo_yaml'), isTrue);
    final nodeAccess =
        report.payloadJson['node_access'] as Map<String, dynamic>;
    expect(nodeAccess['managed_proxy_count'], 26);
    expect(nodeAccess.containsKey('routing'), isFalse);
    // 服务端判定链全通过（进程内 + 响应头回传双通道一致）
    expect(server.lastVerifySteps.where((s) => !s.ok), isEmpty);
    expect(server.profileDeliveries, 1);
    expect(report.verifySteps, isNotEmpty);
    expect(report.verifySteps.where((s) => !s.ok), isEmpty);
    expect(report.verifySteps.length,
        greaterThanOrEqualTo(server.lastVerifySteps.length - 1),
        reason: 'x-koo-trace 头应回传判定链');
  });

  test('v0.4 原生身份全链路：keybox 句柄解封 + CNG 签名（无原生自动回退）', () async {
    final identity = KooDeviceIdentity.generateBest();
    addTearDown(identity.dispose);
    final report = await newClient().runFullLoop(identity: identity);
    expect(report.responseStatus, 200);
    expect(report.uuid, server.lastSessionUuid);
    if (CryptoCore.available) {
      expect(identity.nativeKeys, isTrue);
      expect(identity.boxSk, isEmpty,
          reason: '原生句柄模式下 sk 从不进 Dart 堆');
      expect(report.verifySteps.where((s) => !s.ok), isEmpty);
    } else {
      expect(identity.nativeKeys, isFalse);
    }
  });

  test('v2.5 alg 混淆（alg:none + 空签名）→ 401 device_proof_invalid', () async {
    final identity = KooDeviceIdentity.generate();
    final report = await newClient().runFullLoop(identity: identity);
    final header = jsonEncode(<String, dynamic>{
      'typ': 'dpop+jwt',
      'alg': 'none',
      'jwk': report.jwt.headerMap['jwk'],
    });
    final forged = '${b64uEncode(utf8.encode(header))}.${report.jwt.p}.';
    final res = await newClient()
        .sendProfile(token: report.token, jwt: forged);
    expect(res.status, 401);
    expect(res.body.contains('device_proof_invalid'), isTrue);
  });

  test('v2.5 iat 时钟漂移（-31s 出窗）→ 401 device_proof_invalid', () async {
    final identity = KooDeviceIdentity.generate();
    final report = await newClient().runFullLoop(identity: identity);
    final skewed = DateTime.now().millisecondsSinceEpoch ~/ 1000 - 31;
    final jwt = identity.dpopSigner(config).sign(
          htm: 'GET',
          htu: config.routeUrl('http://127.0.0.1:${server.port}', 'profile'),
          accessToken: report.token,
          iatOverride: skewed,
        );
    final res = await newClient()
        .sendProfile(token: report.token, jwt: jwt);
    expect(res.status, 401);
    expect(res.body.contains('iat'), isTrue);
  });

  test('health 探活：无凭证可访问并返回会话池指标', () async {
    await newClient().runFullLoop();
    final health = await newClient().health();
    expect(health['ok'], true);
    expect((health['sessions'] as num).toInt(), greaterThanOrEqualTo(1));
    expect((health['deliveries'] as num).toInt(), greaterThanOrEqualTo(1));
    expect(health.containsKey('jti_seen'), isTrue);
  });

  test('每次响应 routing.key 轮换（同会话两次拉取）', () async {
    final identity = KooDeviceIdentity.generate();
    final client = newClient();
    final r1 = await client.runFullLoop(identity: identity);
    final r2 = await client.runFullLoop(identity: identity);
    expect(r1.routingKey, isNot(r2.routingKey));
    expect(r1.rayid.raw, isNot(r2.rayid.raw));
    expect(server.profileDeliveries, 2);
  });

  test('红蓝①重放：同 jti 重发 → 401 replay_detected', () async {
    final report = await newClient().runFullLoop();
    final jwt = '${report.jwt.h}.${report.jwt.p}.${report.jwt.sig}';
    final res = await newClient().sendProfile(token: report.token, jwt: jwt);
    expect(res.status, 401);
    final body = jsonDecode(res.body) as Map<String, dynamic>;
    expect(body['error'], 'replay_detected');
    final failed =
        server.lastVerifySteps.where((s) => !s.ok).toList();
    expect(failed, hasLength(1));
    expect(failed.first.name, contains('jti'));
  });

  test('红蓝①重放（过期 iat 场景）：新签名 + 复用 jti → 仍被 jti 拦截', () async {
    final client = newClient();
    final identity = KooDeviceIdentity.generate();
    final report = await client.runFullLoop(identity: identity);
    final origJti = report.jwt.payloadMap['jti'] as String;
    // 模拟时间流逝：把新 JWT 的 iat 拨回 60s 前（签名仍合法）
    final pastJwt = identity.dpopSigner(config).sign(
        htm: 'GET',
        htu: config.routeUrl(client.origin, 'profile'),
        accessToken: report.token,
        jtiOverride: origJti,
        iatOverride:
            DateTime.now().millisecondsSinceEpoch ~/ 1000 - 60);
    final res1 =
        await client.sendProfile(token: report.token, jwt: pastJwt);
    // iat 超窗先拦（合理协议行为）
    expect(res1.status, 401);
    // 再用新鲜 iat + 复用 jti → 必须命中 jti 缓存
    final freshJwt = identity.dpopSigner(config).sign(
        htm: 'GET',
        htu: config.routeUrl(client.origin, 'profile'),
        accessToken: report.token,
        jtiOverride: origJti);
    final res2 =
        await client.sendProfile(token: report.token, jwt: freshJwt);
    expect(res2.status, 401);
    final body = jsonDecode(res2.body) as Map<String, dynamic>;
    expect(body['error'], 'replay_detected');
  });

  test('红蓝②b篡改：POST body 与 bht 不符 → 401 bht 不符', () async {
    final client = newClient();
    final id = KooDeviceIdentity.generate();
    final reg = await client.sendRegister(<String, Object>{
      'jwk': id.sigKeyPair.jwk(),
      'box': b64uEncode(id.boxPk),
    });
    final token =
        (jsonDecode(reg.body) as Map<String, dynamic>)['access_token']
            as String;
    final body = utf8.encode('{"demo":"tamper-probe"}');
    final jwt = id.dpopSigner(config).sign(
        htm: 'POST',
        htu: config.routeUrl(client.origin, 'profile'),
        body: body,
        accessToken: token);
    final tampered = Uint8List.fromList(body);
    tampered[7] ^= 0x01;
    final res = await client.postProfile(
        token: token, jwt: jwt, body: tampered);
    expect(res.status, 401);
    final failed =
        server.lastVerifySteps.where((s) => !s.ok).toList();
    expect(failed.first.name, contains('bht'));
  });

  test('红蓝③盗用：仅带 token 无 DPoP 证明 → 401 拒收', () async {
    final client = newClient();
    final id = KooDeviceIdentity.generate();
    final reg = await client.sendRegister(<String, Object>{
      'jwk': id.sigKeyPair.jwk(),
      'box': b64uEncode(id.boxPk),
    });
    final token =
        (jsonDecode(reg.body) as Map<String, dynamic>)['access_token']
            as String;
    final res = await client.sendBearerOnly(token: token);
    expect(res.status, 401);
    final body = jsonDecode(res.body) as Map<String, dynamic>;
    expect(body['error'], 'device_proof_invalid');
  });

  test('缺失 format 头 → 426 client_update_required', () async {
    final client = newClient();
    final id = KooDeviceIdentity.generate();
    final reg = await client.sendRegister(<String, Object>{
      'jwk': id.sigKeyPair.jwk(),
      'box': b64uEncode(id.boxPk),
    });
    final token =
        (jsonDecode(reg.body) as Map<String, dynamic>)['access_token']
            as String;
    final jwt = id.dpopSigner(config).sign(
        htm: 'GET',
        htu: config.routeUrl(client.origin, 'profile'),
        accessToken: token);
    final res = await client.sendProfile(
        token: token, jwt: jwt, withFormatHeader: false);
    expect(res.status, 426);
    final body = jsonDecode(res.body) as Map<String, dynamic>;
    expect(body['error'], 'client_update_required');
  });

  test('换私钥签名（jkt 不符）→ 401 session_invalid', () async {
    final client = newClient();
    final id = KooDeviceIdentity.generate();
    final reg = await client.sendRegister(<String, Object>{
      'jwk': id.sigKeyPair.jwk(),
      'box': b64uEncode(id.boxPk),
    });
    final token =
        (jsonDecode(reg.body) as Map<String, dynamic>)['access_token']
            as String;
    final thief = KooDeviceIdentity.generate();
    final jwt = thief.dpopSigner(config).sign(
        htm: 'GET',
        htu: config.routeUrl(client.origin, 'profile'),
        accessToken: token);
    final res = await client.sendProfile(token: token, jwt: jwt);
    expect(res.status, 401);
    final body = jsonDecode(res.body) as Map<String, dynamic>;
    expect(body['error'], 'session_invalid');
  });

  test('篡改 rayid tag → GCM 失败；错批 key → MAC 失败', () async {
    final r1 = await newClient().runFullLoop();
    final codec = RayidCodec(config.aadBytes);

    final tampered = Uint8List.fromList(r1.rayidBytes);
    tampered[60] ^= 0x01;
    expect(
      () => codec.open(
          rayidB64: b64uEncode(tampered),
          key32: b64uDecode(r1.routingKey)),
      throwsA(isA<RayidError>()),
    );

    final r2 = await newClient().runFullLoop();
    expect(
      () => codec.open(
          rayidB64: r2.rayid.raw, key32: b64uDecode(r1.routingKey)),
      throwsA(isA<RayidError>()),
    );
    expect(
      () => codec.open(
          rayidB64: r1.rayid.raw, key32: b64uDecode(r2.routingKey)),
      throwsA(isA<RayidError>()),
    );
  });

  test('真 uuid 绝不出现在载荷明文（动静分离）', () async {
    final report = await newClient().runFullLoop();
    final payloadJson = jsonEncode(report.payloadJson);
    expect(payloadJson.contains(report.uuid), isFalse);
  });

  test('Vault（模拟 Keystore）：密封/解封往返 + 改名 AAD 绑定失败', () async {
    final id = KooDeviceIdentity.generate();
    final ks = SimKeystore();
    final fileName = 'device_ab12cd34';
    final plain = buildDeviceFilePlain(
        fixed32(id.sigKeyPair.d), id.boxSk);
    final blob = ks.sealFile(fileName, plain);
    expect(blob.length, greaterThan(12 + 16));
    expect(ks.openFile(fileName, blob), plain);
    expect(() => ks.openFile('device_renamed', blob),
        throwsA(isA<StateError>()));
    ks.destroy();
    expect(() => ks.openFile(fileName, blob), throwsA(isA<StateError>()));
  });

  test('无任何凭证 → 401', () async {
    final http = HttpClient();
    final req = await http.openUrl('GET',
        Uri.parse(config.routeUrl('http://127.0.0.1:${server.port}', 'profile')));
    final res = await req.close();
    expect(res.statusCode, 401);
    await res.drain<void>();
    http.close();
  });
}
