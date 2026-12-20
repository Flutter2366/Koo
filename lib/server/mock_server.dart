import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import '../core/b64url.dart';
import '../core/dpop.dart' show sha256B64u;
import '../core/es256.dart';
import '../core/protocol_config.dart';
import '../core/rayid.dart';
import '../core/l10n.dart';
import '../core/rand.dart';
import '../core/sealedbox.dart';
import '../core/verify_step.dart';
import 'payload_template.dart';

export '../core/verify_step.dart'
    show VerifyStep; // 兼容旧引用（UI 从 server 包导入）

/// 一次请求的完整记录（服务端 GUI 实时展示，全部仅内存）。
class RequestRecord {
  RequestRecord({
    required this.time,
    required this.method,
    required this.path,
    required this.headers,
    required this.body,
    required this.status,
    required this.verify,
    required this.durationUs,
  });
  final DateTime time;
  final String method;
  final String path;
  final Map<String, String> headers;
  final Uint8List body;
  final int status;
  final List<VerifyStep> verify;
  final int durationUs;
}

/// 模拟会话（全部仅存内存）。
class MockServerSession {
  MockServerSession({
    required this.sigPub,
    required this.boxPk,
    required this.token,
    required this.accountId,
    required this.deviceId,
    required this.uuid,
    required this.expiresAt,
  });

  final ECPublicKey sigPub;
  final Uint8List boxPk;
  final String token;
  final String accountId;
  final String deviceId;
  final String uuid;
  final int expiresAt;
  bool expired(int now) => now >= expiresAt;
}

/// 本地回环模拟服务端：1:1 复刻目标协议的服务端行为
/// （零信任验签 + 载荷/凭证分离下发），全部状态仅存内存。
class MockServer {
  MockServer({this.config = const KooProtocolConfig()});

  final KooProtocolConfig config;
  final Map<String, MockServerSession> sessions =
      <String, MockServerSession>{};
  final Set<String> _seenJti = <String>{};
  final List<String> _jtiQueue = <String>[];
  static const int _jtiCap = 4096;

  /// 供测试/UI 交叉断言：最近一次下发的会话 uuid。
  String? lastSessionUuid;

  /// 最近一次请求的验签判定链（GET/POST profile、register 均记录）。
  final List<VerifyStep> lastVerifySteps = <VerifyStep>[];

  /// routing.key 轮换次数（= 成功下发的 profile 响应数）。
  int profileDeliveries = 0;

  /// 可选日志回调（独立进程 CLI 用它打印到控制台）。
  void Function(String message)? onLog;

  /// 每个请求结束后的记录回调（服务端 GUI 实时流）。
  void Function(RequestRecord record)? onRequestRecord;

  /// 最近 30 条请求记录（服务端 GUI「客户端发来的数据」面板）。
  final List<RequestRecord> records = <RequestRecord>[];

  int get sessionCount => sessions.length;
  int get seenJtiCount => _seenJti.length;

  late final DateTime _startedAt = DateTime.now();
  RayidCodec? _codec;
  HttpServer? _server;
  int? _port;

  // 请求级捕获（_onRequest 入口重置）
  Uint8List _reqBody = Uint8List(0);
  final Stopwatch _reqSw = Stopwatch();

  int get port => _port ?? 0;
  bool get isRunning => _server != null;

  /// 清空会话池与 jti 缓存（服务端 GUI 重置按钮）。
  void resetSessions() {
    sessions.clear();
    _seenJti.clear();
    _jtiQueue.clear();
    onLog?.call('会话池已重置（会话/jti 缓存清零）');
  }

  /// 绑定端口；`port` 为 null 时绑定随机端口（测试用）。
  Future<int> start({int? port}) async {
    _codec ??= RayidCodec(config.aadBytes);
    _server = await HttpServer.bind(InternetAddress.loopbackIPv4, port ?? 0);
    _port = _server!.port;
    _server!.listen(_onRequest, onError: (Object _) {});
    return _port!;
  }

  Future<void> stop() async {
    await _server?.close(force: true);
    _server = null;
    _port = null;
    sessions.clear();
    _seenJti.clear();
    _jtiQueue.clear();
  }

  void _step(String name, bool ok, [String detail = '']) {
    lastVerifySteps.add(VerifyStep(name, ok, detail));
  }

  void _rememberJti(String jti) {
    _seenJti.add(jti);
    _jtiQueue.add(jti);
    while (_jtiQueue.length > _jtiCap) {
      _seenJti.remove(_jtiQueue.removeAt(0));
    }
  }

  Future<void> _onRequest(HttpRequest req) async {
    _reqBody = Uint8List(0);
    _reqSw
      ..reset()
      ..start();
    try {
      final path = req.uri.path;
      if (path == config.routeUrl('', 'health') && req.method == 'GET') {
        _handleHealth(req);
      } else if (path == config.routeUrl('', 'register') &&
          req.method == 'POST') {
        await _handleRegister(req);
      } else if (path == config.routeUrl('', 'profile') &&
          (req.method == 'GET' || req.method == 'POST')) {
        await _handleProfile(req);
      } else {
        _json(req, 404, {'error': 'not_found'});
      }
    } catch (e) {
      _json(req, 500, {'error': 'internal', 'detail': e.toString()});
    }
  }

  void _handleHealth(HttpRequest req) {
    lastVerifySteps.clear();
    _json(req, 200, {
      'ok': true,
      'service': 'Koo-mock-server',
      'uptime_s': DateTime.now().difference(_startedAt).inSeconds,
      'sessions': sessionCount,
      'jti_seen': seenJtiCount,
      'deliveries': profileDeliveries,
    });
  }

  Future<void> _handleRegister(HttpRequest req) async {
    lastVerifySteps.clear();
    final bodyStr = await utf8.decoder.bind(req).join();
    _reqBody = Uint8List.fromList(utf8.encode(bodyStr));
    final body = jsonDecode(bodyStr) as Map<String, dynamic>;
    final jwk = body['jwk'] as Map<String, dynamic>?;
    final boxB64 = body['box'] as String?;
    if (jwk == null || boxB64 == null) {
      _step(t('注册载荷', '註冊載荷', 'register payload'), false, '缺少 jwk/box');
      _json(req, 400, {'error': 'bad_request', 'detail': '缺少 jwk/box'});
      return;
    }
    final Uint8List boxPk;
    try {
      boxPk = b64uDecode(boxB64);
    } catch (_) {
      _step(t('box 公钥解码', 'box 公鑰解碼', 'box pubkey decode'), false, '非法 b64url');
      _json(req, 400, {'error': 'bad_request', 'detail': 'box 非法 b64url'});
      return;
    }
    if (boxPk.length != 32) {
      _step(t('box 公钥解码', 'box 公鑰解碼', 'box pubkey decode'), false, '${boxPk.length}B ≠ 32B');
      _json(req, 400, {'error': 'bad_request', 'detail': 'box 必须 32B'});
      return;
    }
    _step(t('box 公钥解码', 'box 公鑰解碼', 'box pubkey decode'), true, 'X25519 32B');
    final ECPublicKey sigPub;
    try {
      sigPub = es256PubFromJwk(jwk);
    } catch (_) {
      _step(t('JWK 解析', 'JWK 解析', 'JWK parse'), false, 'P-256 公钥非法');
      _json(req, 400, {'error': 'bad_request', 'detail': 'jwk 非法'});
      return;
    }
    _step(t('JWK 解析', 'JWK 解析', 'JWK parse'), true, 'P-256 公钥（jkt 绑定用）');

    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final token = b64uEncode(randomBytes(32));
    final accountId =
        (100000 + Random.secure().nextInt(900000)).toString();
    final deviceId = (1000 + Random.secure().nextInt(9000)).toString();
    final session = MockServerSession(
      sigPub: sigPub,
      boxPk: boxPk,
      token: token,
      accountId: accountId,
      deviceId: deviceId,
      uuid: randomUuidV4(),
      expiresAt: now + config.accessTtlSeconds,
    );
    sessions[token] = session;
    _step(t('绑定 jkt · 签发 token', '綁定 jkt · 簽發 token', 'jkt binding · token issued'), true,
        'account $accountId / device $deviceId · token 绑定公钥指纹');
    lastSessionUuid = session.uuid;

    _json(req, 200, {
      'token_type': 'DPoP',
      'access_token': token,
      'refresh_token': b64uEncode(randomBytes(32)),
      'access_expires_at': session.expiresAt,
      'refresh_expires_at': now + 30 * 86400,
      'account_id': accountId,
      'device_id': deviceId,
    });
  }

  Future<void> _handleProfile(HttpRequest req) async {
    lastVerifySteps.clear();
    final sw = Stopwatch()..start();
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;

    // 1. DPoP 授权头
    final auth = req.headers.value('authorization');
    if (auth == null || !auth.startsWith('DPoP ')) {
      _step(t('DPoP 授权头', 'DPoP 授權頭', 'DPoP authorization header'), false, '缺少 authorization: DPoP <token>');
      _json(req, 401,
          {'error': 'unauthorized', 'detail': '缺少 DPoP 授权'});
      return;
    }
    final token = auth.substring(5).trim();
    _step(t('DPoP 授权头', 'DPoP 授權頭', 'DPoP authorization header'), true, 'authorization: DPoP <token>');
    final session = sessions[token];
    if (session == null || session.expired(now)) {
      _step(t('会话有效性', '會話有效性', 'session validity'), false, 'token 不在会话池或已过期');
      _json(req, 401, {'error': 'session_invalid'});
      return;
    }
    _step(t('会话有效性', '會話有效性', 'session validity'), true, 'account ${session.accountId}');

    // 2. DPoP 证明 JWT —— 仅凭证被盗用（无动态私钥）时才会在这里断
    final dpopJwt = req.headers.value('dpop');
    if (dpopJwt == null) {
      _step(t('DPoP 证明（防盗用）', 'DPoP 證明（防盜用）', 'DPoP proof (anti-theft)'), false, '缺少 dpop 头：仅持 token 无法自证持钥');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': '缺少 dpop 头'});
      return;
    }
    final parts = dpopJwt.split('.');
    if (parts.length != 3) {
      _step(t('JWT 结构', 'JWT 結構', 'JWT structure'), false, '段数 ${parts.length} ≠ 3');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'JWT 结构非法'});
      return;
    }
    final Map<String, dynamic> header;
    final Map<String, dynamic> claims;
    try {
      header = jsonDecode(utf8.decode(b64uDecode(parts[0])))
          as Map<String, dynamic>;
      claims = jsonDecode(utf8.decode(b64uDecode(parts[1])))
          as Map<String, dynamic>;
    } catch (_) {
      _step(t('JWT 解码', 'JWT 解碼', 'JWT decode'), false, 'b64url/JSON 非法');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'JWT 解码失败'});
      return;
    }
    if (header['typ'] != 'dpop+jwt' || header['alg'] != 'ES256') {
      _step(t('typ/alg 校验', 'typ/alg 校驗', 'typ/alg check'), false, 'typ=${header['typ']} alg=${header['alg']}');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'typ/alg 不符'});
      return;
    }
    final jwk = header['jwk'] as Map<String, dynamic>?;
    if (jwk == null) {
      _step(t('jwk 存在性', 'jwk 存在性', 'jwk presence'), false, 'header 缺少 jwk');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': '缺少 jwk'});
      return;
    }
    final ECPublicKey claimedPub;
    try {
      claimedPub = es256PubFromJwk(jwk);
    } catch (_) {
      _step(t('jwk 解析', 'jwk 解析', 'jwk parse'), false, '公钥非法');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'jwk 非法'});
      return;
    }
    // jkt 绑定：签发 token 的设备公钥必须与证明 JWT 的 jwk 一致
    if (claimedPub.Q!.toString() != session.sigPub.Q!.toString()) {
      _step(t('jkt 绑定校验', 'jkt 綁定校驗', 'jkt binding check'), false, '证明 JWT 公钥 ≠ 注册公钥');
      _json(req, 401,
          {'error': 'session_invalid', 'detail': 'jkt 绑定不匹配'});
      return;
    }
    _step(t('jkt 绑定校验', 'jkt 綁定校驗', 'jkt binding check'), true, '公钥指纹与签发时一致');
    final sigOk = es256Verify(claimedPub,
        '${parts[0]}.${parts[1]}'.codeUnits, b64uDecode(parts[2]));
    if (!sigOk) {
      _step(t('ES256 验签', 'ES256 驗簽', 'ES256 verify'), false, '签名与 payload 不匹配（可能被篡改）');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'ES256 验签失败'});
      return;
    }
    _step(t('ES256 验签', 'ES256 驗簽', 'ES256 verify'), true,
        'raw r||s 64B · ${sw.elapsedMicroseconds}µs');

    // 3. claim 校验：htm / htu / iat / jti / bht / ath
    if (claims['htm'] != req.method) {
      _step('htm 校验', false, 'claim ${claims['htm']} ≠ ${req.method}');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'htm 不符'});
      return;
    }
    final host = req.headers.value('host') ?? '127.0.0.1:$port';
    final expectedHtu = 'http://$host${req.uri.path}';
    if (claims['htu'] != expectedHtu) {
      _step('htu 校验', false, 'claim 与请求路径不符');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'htu 不符'});
      return;
    }
    _step(t('htm/htu 校验', 'htm/htu 校驗', 'htm/htu check'), true, '${req.method} ${req.uri.path}');
    final iat = (claims['iat'] as num?)?.toInt();
    if (iat == null || (now - iat).abs() > config.iatWindowSeconds) {
      _step(t('iat 时间窗', 'iat 時間窗', 'iat time window'), false, 'iat 偏差超过 ±${config.iatWindowSeconds}s');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'iat 超出时间窗'});
      return;
    }
    _step(t('iat 时间窗', 'iat 時間窗', 'iat time window'), true, '偏差 ${(now - iat).abs()}s ≤ ±${config.iatWindowSeconds}s');
    final jti = claims['jti'] as String?;
    if (jti == null) {
      _step(t('jti 存在性', 'jti 存在性', 'jti presence'), false, '缺少 jti');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': '缺少 jti'});
      return;
    }
    if (_seenJti.contains(jti)) {
      _step(t('jti 一次性防重放', 'jti 一次性防重放', 'jti one-time anti-replay'), false, '命中缓存（重放攻击被拦截）');
      _json(req, 401,
          {'error': 'replay_detected', 'detail': 'jti 重放'});
      return;
    }
    final bodyBytes = <int>[];
    await for (final chunk in req) {
      bodyBytes.addAll(chunk);
    }
    _reqBody = Uint8List.fromList(bodyBytes);
    final bhtClaim = claims['bht'];
    if (bhtClaim != sha256B64u(bodyBytes)) {
      _step(t('bht Body 哈希', 'bht Body 雜湊', 'bht body hash'), false,
          'claim bht ≠ sha256(实际 body ${bodyBytes.length}B)（可能被篡改）');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'bht 不符'});
      return;
    }
    _step(t('bht Body 哈希', 'bht Body 雜湊', 'bht body hash'), true, 'sha256(${bodyBytes.length}B body) 一致');
    if (claims['ath'] != sha256B64u(utf8.encode(token))) {
      _step(t('ath Token 哈希', 'ath Token 雜湊', 'ath token hash'), false, 'claim ath ≠ sha256(token)');
      _json(req, 401,
          {'error': 'device_proof_invalid', 'detail': 'ath 不符'});
      return;
    }
    _step(t('ath Token 哈希', 'ath Token 雜湊', 'ath token hash'), true, 'sha256(token) 一致');
    _rememberJti(jti);
    _step(t('jti 一次性防重放', 'jti 一次性防重放', 'jti one-time anti-replay'), true, '已入缓存（重发即拦截）');

    // 4. 格式头（缺失 → 426 client_update_required）
    final format = req.headers.value('x-koo-profile-format');
    if (format != config.profileFormat) {
      _step(t('profile 格式头', 'profile 格式頭', 'profile format header'), false, 'x-koo-profile-format=${format ?? '缺失'}');
      _json(req, 426,
          {'error': 'client_update_required', 'detail': '需要 profile-format 3'});
      return;
    }
    _step(t('profile 格式头', 'profile 格式頭', 'profile format header'), true, 'format=${config.profileFormat}');

    // 5. 动静分离下发：SealedBox 载荷（真实结构镜像，静态模板 uuid）+
    //    Rayid 头（动态真 uuid，routing.key 每响应轮换）
    final bundle = buildPayloadTemplate(config.templateUuid);
    final routingKey = randomBytes(32);
    final payload = <String, dynamic>{
      'account_id': session.accountId,
      'device_id': session.deviceId,
      'offline_until': now + 86400,
      'mihomo_yaml': bundle.mihomoYaml,
      'node_access': <String, dynamic>{
        'managed_proxy_count': bundle.proxyCount,
        'servers': bundle.servers,
        'passwords': <String, String>{},
        'blocked_hosts': <String>[
          'ads-blocked.example.net',
          'tracker-blocked.example.net',
        ],
        'honeypot_public_hosts': <String>['sink.mirror.example.net'],
        'honeypot_public_paths': <String>[],
      },
      'routing': <String, dynamic>{'key': b64uEncode(routingKey)},
    };
    final payloadBytes = utf8.encode(jsonEncode(payload));
    final sealed = sealedBoxSeal(payloadBytes, session.boxPk);
    final rayid = _codec!.seal(key32: routingKey, plaintext: session.uuid);
    profileDeliveries++;
    lastSessionUuid = session.uuid;
    _step(t('生成动态 routing.key', '生成動態 routing.key', 'generate dynamic routing.key'), true,
        '第 $profileDeliveries 次轮换 · 32B AES 密钥');
    _step(t('SealedBox 封装载荷', 'SealedBox 封裝載荷', 'SealedBox seal payload'), true,
        'X25519+XSalsa20-Poly1305 · ${payloadBytes.length}B → ${sealed.length}B');
    _step(t('Rayid GCM 封装真 uuid', 'Rayid GCM 封裝真 uuid', 'Rayid GCM seal real uuid'), true,
        'AES-256-GCM · nonce12+ct36+tag16 · ${sw.elapsedMicroseconds}µs');

    req.response.headers
      ..set('rayid', rayid)
      ..set('profile-update-interval', '24');
    _json(req, 200, {'format': 3, 'payload': b64uEncode(sealed)});
  }

  void _json(HttpRequest req, int status, Object obj) {
    final body = utf8.encode(jsonEncode(obj));
    if (lastVerifySteps.isNotEmpty) {
      // 判定链随响应头跨进程回传（客户端据此渲染服务端视角）
      req.response.headers
          .set(kTraceHeader, encodeVerifyTrace(lastVerifySteps));
    }
    req.response.headers.contentType =
        ContentType('application', 'json', charset: 'utf-8');
    req.response.statusCode = status;
    req.response.add(body);
    req.response.close();

    // 服务端 GUI 实时请求流（最近 30 条，全内存）
    final headers = <String, String>{};
    req.headers.forEach((n, v) => headers[n] = v.join(', '));
    final record = RequestRecord(
      time: DateTime.now(),
      method: req.method,
      path: req.uri.path,
      headers: headers,
      body: _reqBody,
      status: status,
      verify: List<VerifyStep>.of(lastVerifySteps),
      durationUs: _reqSw.elapsedMicroseconds,
    );
    records.add(record);
    while (records.length > 30) {
      records.removeAt(0);
    }
    onRequestRecord?.call(record);

    final error = obj is Map ? obj['error'] : null;
    onLog?.call(
        '${req.method} ${req.uri.path} → $status ${error ?? ''}'
        '${lastVerifySteps.isEmpty ? '' : ' · ${lastVerifySteps.where((s) => s.ok).length}/${lastVerifySteps.length} 判定通过'}');
  }
}
