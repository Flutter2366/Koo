import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'b64url.dart';
import 'crypto_core_ffi.dart';
import 'dpop.dart';
import 'es256.dart';
import 'l10n.dart';
import 'protocol_config.dart';
import 'rayid.dart';
import 'rand.dart';
import 'sealedbox.dart';
import 'verify_step.dart';
import 'wipe.dart';
import 'x25519.dart';

/// 设备身份：P-256 DPoP 签名密钥 + X25519 信封解密密钥。
/// （真实协议中由服务端预置进 vault；本 PoC 本地生成、仅存内存。）
///
/// v0.4 原生优先：[generateBest] 在 CNG/keybox 下生成句柄身份——
/// DPoP d 与 box sk 从不进 Dart 堆（boxSk 为空哨兵），密钥生命周期
/// 由 [dispose] 统一释放。
class KooDeviceIdentity {
  KooDeviceIdentity._(this.sigKeyPair, this.boxSk, this.boxPk,
      {this.keyboxHandle = 0});

  final Es256KeyPair sigKeyPair;

  /// 原生句柄模式下为空哨兵（长度 0）——sk 只存在于 C 缓冲。
  final Uint8List boxSk;
  final Uint8List boxPk;

  /// 非 0 = box sk 在 keybox（C 缓冲）；0 = 纯 Dart sk（回退/测试）。
  final int keyboxHandle;

  bool get nativeKeys => keyboxHandle != 0;

  /// 纯 Dart 生成（回退/测试；vault 信封演示也用它拿可读的演示密钥）。
  static KooDeviceIdentity generate() {
    final sig = es256Generate();
    final sk = randomBytes(32);
    final pk = x25519ScalarMultBase(sk);
    return KooDeviceIdentity._(sig, sk, pk);
  }

  /// v0.4 原生优先：CNG 生成 ES256（d 从不诞生）+ keybox 生成（sk 永不进
  /// Dart 堆）。原生不可用时回退纯 Dart。
  static KooDeviceIdentity generateBest() {
    if (!CryptoCore.available) return generate();
    final sig = es256GenerateNative();
    final (kbHandle, boxPk) = CryptoCore.keyboxKeygen();
    return KooDeviceIdentity._(sig, Uint8List(0), boxPk,
        keyboxHandle: kbHandle);
  }

  /// 从原始身份材料重建（纯 Dart；跨 Isolate 传递用）。
  static KooDeviceIdentity fromParts(
      Es256KeyPair sigKeyPair, Uint8List boxSk) {
    return KooDeviceIdentity._(
        sigKeyPair, boxSk, x25519ScalarMultBase(boxSk));
  }

  /// 从 CNG/keybox 句柄重建（句柄为进程全局整数，可跨 Isolate 持有；
  /// 生命周期归创建方所有）。
  static KooDeviceIdentity fromHandles({
    required int sigHandle,
    required Uint8List qx32,
    required Uint8List qy32,
    required int keyboxHandle,
    required Uint8List boxPk,
  }) {
    return KooDeviceIdentity._(
        es256FromNativeHandle(sigHandle, qx32, qy32),
        Uint8List(0),
        boxPk,
        keyboxHandle: keyboxHandle);
  }

  /// 释放全部密钥材料（原生句柄 + 纯 Dart sk 缓冲）。
  void dispose() {
    sigKeyPair.dispose();
    if (keyboxHandle != 0) CryptoCore.keyboxFree(keyboxHandle);
    wipe(boxSk);
  }

  DpopSigner dpopSigner(KooProtocolConfig config) =>
      DpopSigner(config, sigKeyPair);
}

class StepTrace {
  StepTrace(this.name, this.durationUs, {this.ok = true, this.note = ''});
  final String name;
  final int durationUs;
  final bool ok;
  final String note;
}

class JwtAnatomy {
  JwtAnatomy(this.h, this.p, this.sig, this.headerMap, this.payloadMap);
  final String h;
  final String p;
  final String sig;
  final Map<String, dynamic> headerMap;
  final Map<String, dynamic> payloadMap;
}

class SealedAnatomy {
  SealedAnatomy(this.total, this.epk, this.tag, this.ct);
  final int total;
  final int epk;
  final int tag;
  final int ct;
}

class RayidAnatomy {
  RayidAnatomy(this.raw, this.nonce, this.ct, this.tag);
  final String raw;
  final int nonce;
  final int ct;
  final int tag;
}

class LoopReport {
  LoopReport({
    required this.steps,
    required this.jwt,
    required this.requestHeaders,
    required this.responseStatus,
    required this.responseHeaders,
    required this.sealed,
    required this.sealedBytes,
    required this.payloadPlainLen,
    required this.payloadJson,
    required this.routingKey,
    required this.rayid,
    required this.rayidBytes,
    required this.verifySteps,
    required this.uuid,
    required this.accountId,
    required this.deviceId,
    required this.token,
    required this.yamlSubstituted,
    required this.substitutionCount,
    required this.totalUs,
  });

  final List<StepTrace> steps;
  final JwtAnatomy jwt;
  final Map<String, String> requestHeaders;
  final int responseStatus;
  final Map<String, String> responseHeaders;
  final SealedAnatomy sealed;
  final Uint8List sealedBytes;
  final int payloadPlainLen;
  final Map<String, dynamic> payloadJson;
  final String routingKey;
  final RayidAnatomy rayid;
  final Uint8List rayidBytes;

  /// 服务端判定链（随 x-koo-trace 响应头跨进程回传）。
  final List<VerifyStep> verifySteps;

  final String uuid;
  final String accountId;
  final String deviceId;
  final String token;
  final String yamlSubstituted;
  final int substitutionCount;
  final int totalUs;
}

typedef RawResponse = ({
  int status,
  Map<String, String> headers,
  String body,
  List<VerifyStep> verify,
});

/// 全链路编排客户端：注册 → DPoP 签名 → profile.fetch →
/// SealedBox 解 payload → routing.key → Rayid GCM 解 uuid → 模板替换。
class KooClient {
  KooClient({required this.config, required this.origin});

  final KooProtocolConfig config;

  /// 独立服务端进程地址，如 http://127.0.0.1:5577
  final String origin;

  final HttpClient _http = HttpClient()
    ..connectionTimeout = const Duration(seconds: 3);

  /// 单请求超时上限（连接超时另见 connectionTimeout）。
  static const Duration kooHttpTimeout = Duration(seconds: 10);

  /// 释放底层 socket（临时客户端用完即关）。
  void close() => _http.close(force: true);

  Map<String, String> baseHeaders() => {
        'x-koo-platform': config.platformValue,
        'user-agent': config.userAgent,
        'accept-encoding': 'identity',
        'accept': 'application/json',
        'x-koo-client-key': config.clientKey,
        'x-koo-version': config.versionValue,
        'x-koo-channel': config.channelValue,
        'x-koo-build': config.buildValue,
        'x-koo-arch': config.archValue,
      };

  Future<RawResponse> _send(
      {required String method,
      required String url,
      required Map<String, String> headers,
      List<int>? body}) async {
    final req = await _http.openUrl(method, Uri.parse(url));
    headers.forEach(req.headers.set);
    if (body != null) {
      req.add(body);
    }
    // 请求/响应全程限时：服务端挂起时客户端不再永久卡死
    final res = await req.close().timeout(kooHttpTimeout);
    final bodyStr =
        await utf8.decoder.bind(res).join().timeout(kooHttpTimeout);
    final resHeaders = <String, String>{};
    res.headers
        .forEach((name, values) => resHeaders[name] = values.join(', '));
    final trace = res.headers.value(kTraceHeader);
    return (
      status: res.statusCode,
      headers: resHeaders,
      body: bodyStr,
      verify: trace == null
          ? const <VerifyStep>[]
          : decodeVerifyTrace(trace),
    );
  }

  /// 服务端存活/指标（无需 DPoP）。
  Future<Map<String, dynamic>> health() async {
    final res = await _send(
        method: 'GET',
        url: config.routeUrl(origin, 'health'),
        headers: baseHeaders());
    if (res.status != 200) {
      throw Exception('health HTTP ${res.status}');
    }
    return jsonDecode(res.body) as Map<String, dynamic>;
  }

  Future<RawResponse> sendRegister(Map<String, Object> body) => _send(
        method: 'POST',
        url: config.routeUrl(origin, 'register'),
        headers: {...baseHeaders(), 'content-type': 'application/json'},
        body: utf8.encode(jsonEncode(body)),
      );

  Future<RawResponse> sendProfile({
    required String token,
    required String jwt,
    bool withFormatHeader = true,
  }) {
    final headers = {
      ...baseHeaders(),
      'authorization': 'DPoP $token',
      'dpop': jwt,
      if (withFormatHeader) 'x-koo-profile-format': config.profileFormat,
    };
    return _send(
        method: 'GET', url: config.routeUrl(origin, 'profile'), headers: headers);
  }

  /// POST 带体请求（供篡改实验演示 bht 校验）。
  Future<RawResponse> postProfile({
    required String token,
    required String jwt,
    required List<int> body,
    bool withFormatHeader = true,
  }) {
    final headers = {
      ...baseHeaders(),
      'authorization': 'DPoP $token',
      'dpop': jwt,
      'content-type': 'application/json',
      if (withFormatHeader) 'x-koo-profile-format': config.profileFormat,
    };
    return _send(
        method: 'POST',
        url: config.routeUrl(origin, 'profile'),
        headers: headers,
        body: body);
  }

  /// 仅盗用 Token（剥离 DPoP 证明，模拟凭据窃取）。
  Future<RawResponse> sendBearerOnly({required String token}) {
    final headers = {
      ...baseHeaders(),
      'authorization': 'DPoP $token',
      'x-koo-profile-format': config.profileFormat,
    };
    return _send(
        method: 'GET',
        url: config.routeUrl(origin, 'profile'),
        headers: headers);
  }

  Future<LoopReport> runFullLoop({
    KooDeviceIdentity? identity,
    String? templateOutPath,
  }) async {
    final sw = Stopwatch()..start();
    final traces = <StepTrace>[];
    final ownsIdentity = identity == null;
    // v0.4：未注入身份时原生优先自建（d/sk 从不进 Dart 堆），
    // 并在本方法 finally 里对其释放；注入身份的生命周期归调用方
    final id = identity ?? KooDeviceIdentity.generateBest();
    // v0.3：DPoP 私钥导入 CNG 句柄签名（原生身份已是句柄，identical 直通；
    // 纯 Dart 身份在 loop 内临时导入并释放）
    final sigPair = es256ToNative(id.sigKeyPair);
    final nativeSig = !identical(sigPair, id.sigKeyPair);
    final signer = DpopSigner(config, sigPair);
    try {
    // 1. 注册：绑定 JWK + box 公钥
    var t0 = sw.elapsedMicroseconds;
    final regRes = await sendRegister(<String, Object>{
      'jwk': sigPair.jwk(),
      'box': b64uEncode(id.boxPk),
    });
    if (regRes.status != 200) {
      throw Exception(
          '${t('register 失败', 'register 失敗', 'register failed')} HTTP ${regRes.status}: ${regRes.body}');
    }
    traces.add(StepTrace('register',
        sw.elapsedMicroseconds - t0,
        note: t('公钥绑定 + token 签发', '公鑰綁定 + token 簽發',
            'pubkey binding + token issuance')));
    final reg = jsonDecode(regRes.body) as Map<String, dynamic>;
    final token = reg['access_token'] as String;
    final accountId = reg['account_id'] as String;
    final deviceId = reg['device_id'] as String;

    // 2. DPoP 签名（bht = sha256(空 body)，ath = sha256(token)）
    t0 = sw.elapsedMicroseconds;
    final jwt = signer.sign(htm: 'GET', htu: config.routeUrl(origin, 'profile'),
        accessToken: token);
    final jwtParts = jwt.split('.');
    final jwtAnatomy = JwtAnatomy(
      jwtParts[0],
      jwtParts[1],
      jwtParts[2],
        jsonDecode(utf8.decode(b64uDecode(jwtParts[0]))) as Map<String, dynamic>,
      jsonDecode(utf8.decode(b64uDecode(jwtParts[1]))) as Map<String, dynamic>,
    );
    traces.add(StepTrace(t('DPoP 签名', 'DPoP 簽名', 'DPoP sign'),
        sw.elapsedMicroseconds - t0,
        note: id.nativeKeys ? 'ES256 raw r||s · CNG 句柄' : 'ES256 raw r||s'));

    // 3. profile.fetch
    t0 = sw.elapsedMicroseconds;
    final res = await sendProfile(token: token, jwt: jwt);
    traces.add(StepTrace('profile.fetch',
        sw.elapsedMicroseconds - t0,
        ok: res.status == 200,
        note: 'HTTP ${res.status}'));
    if (res.status != 200) {
      throw Exception(
          '${t('profile.fetch 失败', 'profile.fetch 失敗', 'profile.fetch failed')} HTTP ${res.status}: ${res.body}');
    }
    final rayidB64 =
        res.headers['rayid'] ?? res.headers['Rayid'] ?? '';
    if (rayidB64.isEmpty) {
      throw Exception(t('响应缺少 rayid 头', '回應缺少 rayid 頭', 'response missing rayid header'));
    }

    // 4. SealedBox 解 payload
    t0 = sw.elapsedMicroseconds;
    final body = jsonDecode(res.body) as Map<String, dynamic>;
    final sealed = b64uDecode(body['payload'] as String);
    final sealedAnatomy = SealedAnatomy(
        sealed.length, 32, 16, sealed.length - 48);
    final payloadBytes = id.keyboxHandle != 0
        ? sealedBoxOpenWithHandle(sealed, id.keyboxHandle)
        : sealedBoxOpen(sealed, id.boxSk, id.boxPk);
    final payloadJson =
        jsonDecode(utf8.decode(payloadBytes)) as Map<String, dynamic>;
    wipe(payloadBytes);
    traces.add(StepTrace(t('SealedBox 解封', 'SealedBox 解封', 'SealedBox open'),
        sw.elapsedMicroseconds - t0,
        note: 'X25519 + XSalsa20-Poly1305'));

    // 5. 提取 routing.key（payload JSON 尾部）
    final routing = payloadJson['routing'] as Map<String, dynamic>;
    final routingKeyB64 = routing['key'] as String;
    final routingKey = b64uDecode(routingKeyB64);

    // 6. Rayid GCM 解 uuid
    t0 = sw.elapsedMicroseconds;
    final codec = RayidCodec(config.aadBytes);
    final uuid = codec.open(rayidB64: rayidB64, key32: routingKey);
    traces.add(StepTrace(t('Rayid GCM 解密', 'Rayid GCM 解密', 'Rayid GCM decrypt'),
        sw.elapsedMicroseconds - t0,
        note: 'AES-256-GCM + AAD'));
    final rayidAnatomy = RayidAnatomy(rayidB64, 12, 36, 16);

    // 7. 模板 uuid → 真 uuid 替换演示（仅内存，不落盘）
    t0 = sw.elapsedMicroseconds;
    final yaml = payloadJson['mihomo_yaml'] as String? ?? '';
    final count =
        templateUuidOccurrences(yaml, config.templateUuid);
    final yamlSubstituted =
        count > 0 ? yaml.replaceAll(config.templateUuid, uuid) : yaml;
    traces.add(StepTrace(t('模板 uuid 替换', '模板 uuid 替換', 'Template uuid substitution'),
        sw.elapsedMicroseconds - t0,
        note: '$count'));

    // ⑩ 磁盘模板假配置（真实应用同款语义）：磁盘允许存在【只含占位 uuid】的
    //    模板文件；真 uuid 是信封内的动态值，绝不落盘。写入后立即回读校验。
    if (templateOutPath != null) {
      final tf = File(templateOutPath);
      tf.parent.createSync(recursive: true);
      tf.writeAsStringSync(yaml);
      final leaked = tf.readAsStringSync().contains(uuid);
      traces.add(StepTrace(
          t('磁盘模板假配置', '磁碟模板假配置', 'Disk template (fake config)'),
          sw.elapsedMicroseconds - t0,
          ok: !leaked,
          note: leaked
              ? t('检查失败：真 uuid 出现在磁盘！（不应发生）',
                  '檢查失敗：真 uuid 出現在磁碟！（不應發生）',
                  'CHECK FAILED: real uuid leaked to disk!')
              : t('已写入模板（0 处真 uuid）· 磁盘只有占位符',
                  '已寫入模板（0 處真 uuid）· 磁碟只有佔位符',
                  'template written; 0 real uuid on disk')));
    }

    return LoopReport(
      steps: traces,
      jwt: jwtAnatomy,
      requestHeaders: {
        ...baseHeaders(),
        'authorization': 'DPoP <token>',
        'dpop': '<jwt>',
        'x-koo-profile-format': config.profileFormat,
      },
      responseStatus: res.status,
      responseHeaders: {
        'rayid': rayidB64,
        if (res.headers.containsKey('profile-update-interval'))
          'profile-update-interval':
              res.headers['profile-update-interval'] ?? '',
        if (res.headers.containsKey('content-type'))
          'content-type': res.headers['content-type'] ?? '',
      },
      sealed: sealedAnatomy,
      sealedBytes: sealed,
      payloadPlainLen: utf8.encode(jsonEncode(payloadJson)).length,
      payloadJson: payloadJson,
      routingKey: routingKeyB64,
      rayid: rayidAnatomy,
      rayidBytes: b64uDecode(rayidB64),
      verifySteps: res.verify,
      uuid: uuid,
      accountId: accountId,
      deviceId: deviceId,
      token: token,
      yamlSubstituted: yamlSubstituted,
      substitutionCount: count,
      totalUs: sw.elapsedMicroseconds,
    );
    } finally {
      if (nativeSig) sigPair.dispose();
      if (ownsIdentity) id.dispose();
    }
  }

  static int templateUuidOccurrences(String yaml, String template) {
    if (template.isEmpty) return 0;
    var count = 0;
    var idx = yaml.indexOf(template);
    while (idx != -1) {
      count++;
      idx = yaml.indexOf(template, idx + template.length);
    }
    return count;
  }
}
