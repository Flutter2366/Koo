import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';

import '../core/b64url.dart';
import '../core/child_guard.dart';
import '../core/es256.dart';
import '../core/koo_client.dart';
import '../core/l10n.dart';
import '../core/loop_runner.dart';
import '../core/protocol_config.dart';
import '../core/rayid.dart';
import '../core/rand.dart';
import '../core/verify_step.dart';
import '../core/vault.dart';
import '../core/x25519.dart';

class LogEntry {
  LogEntry(this.time, this.level, this.message);
  final DateTime time;
  final String level; // ok | err | srv | lab
  final String message;
  String get ts =>
      '${time.hour.toString().padLeft(2, '0')}:'
      '${time.minute.toString().padLeft(2, '0')}:'
      '${time.second.toString().padLeft(2, '0')}.'
      '${time.millisecond.toString().padLeft(3, '0')}';
}

/// 红蓝对抗实验结果。
class AttackResult {
  AttackResult({
    required this.title,
    required this.defended,
    required this.verdict,
    this.httpStatus,
    this.serverDetail,
  });

  /// 防御是否成功（攻击被拦截）。
  final bool defended;
  final String title;
  final String verdict;
  final int? httpStatus;
  final String? serverDetail;
}

/// 手动解封试验台结果。
class ManualOpenResult {
  ManualOpenResult(this.ok, this.message);
  final bool ok;
  final String message;
}

/// Vault（模拟 Keystore）信封演示产物。
class VaultDemo {
  VaultDemo({
    required this.fileName,
    required this.plainText,
    required this.blob,
    required this.reopenOk,
    required this.wrongNameFailed,
    this.error,
  });
  final String fileName;
  final String plainText;
  final List<int> blob;
  final bool reopenOk;
  final bool wrongNameFailed;
  final String? error;

  int get nonceLen => 12;
  int get tagLen => 16;
  int get ctLen => blob.length - nonceLen - tagLen;
}

/// 工作台共享状态。
///
/// 服务端是**独立进程**（dart run tool/koo_server.dart），
/// 这里只持有其地址与健康指标；客户端加密全链路在后台 Isolate 执行。
class WorkbenchController extends ChangeNotifier {
  WorkbenchController({this.config = const KooProtocolConfig()});

  final KooProtocolConfig config;

  // ---- 服务端地址（仅内存，零落盘） ----
  String host = '127.0.0.1';
  int port = 5577;
  bool serverOk = false;
  Map<String, dynamic>? health;
  String? connectionError;

  KooDeviceIdentity? identity;
  SimKeystore? keystore;

  LoopReport? lastReport;
  LoopReport? prevReport;
  final List<LoopReport> history = <LoopReport>[];
  List<VerifyStep> verifySnapshot = <VerifyStep>[];
  bool running = false;

  final List<LogEntry> logs = <LogEntry>[];

  String get origin => 'http://$host:$port';
  int get deliveries => (health?['deliveries'] as num?)?.toInt() ?? 0;
  int get sessionCount => (health?['sessions'] as num?)?.toInt() ?? 0;
  int get seenJtiCount => (health?['jti_seen'] as num?)?.toInt() ?? 0;
  String? get sessionUuid => lastReport?.uuid;

  /// 最近的判定链：优先当前报告，攻击实验后为该次请求的判定。
  List<VerifyStep> get currentVerify => verifySnapshot.isNotEmpty
      ? verifySnapshot
      : (lastReport?.verifySteps ?? const <VerifyStep>[]);

  /// 客户端退出时，若服务端是本进程自动拉起的且仍存活，尝试关闭其窗口进程。
  void shutdownSpawnedServer() {
    final p = _spawnedServer;
    if (p != null) {
      try {
        Process.killPid(p.pid);
      } catch (_) {}
    }
  }

  void log(String level, String message) {
    logs.add(LogEntry(DateTime.now(), level, message));
    if (logs.length > 500) {
      logs.removeRange(0, logs.length - 500);
    }
  }

  /// 地址栏文本 → host:port（非法输入忽略）。
  void setEndpoint(String text) {
    final t = text.trim();
    final m = RegExp(r'^\[?([\w.\-]+)\]?:(\d+)$').firstMatch(t);
    if (m == null) return;
    host = m.group(1)!;
    port = int.parse(m.group(2)!);
    serverOk = false;
    health = null;
    log('srv', '服务端地址更新 → $origin');
    notifyListeners();
  }

  KooClient _client() => KooClient(config: config, origin: origin);

  Process? _spawnedServer;

  /// 运行前保障：探活，失败且目标是本机回环时自动拉起服务端进程。
  Future<void> ensureServerAvailable() async {
    await pingServer();
    if (serverOk) return;
    if (host != '127.0.0.1' && host != 'localhost') {
      log(
        'err',
        t(
          '服务端不可达 $origin（远程地址不会自动拉起，请确认对端服务端已启动）',
          '伺服器不可達 $origin（遠端位址不會自動拉起，請確認對端伺服器已啟動）',
          'server unreachable at $origin (remote addresses are not auto-started)',
        ),
      );
      notifyListeners();
      return;
    }
    await startServer();
  }

  /// 启动服务端窗口（koo.exe --server --port N），轮询 health 直到就绪。
  /// 供控制条 [启动服务端] 按钮与运行前保障共用。
  Future<void> startServer() async {
    // 已有拉起中的服务端：避免双击 [启动服务端] 重复 spawn 出多个窗口
    if (_spawnedServer != null) {
      await pingServer();
      if (serverOk) return;
    }
    KooClient? poll;
    try {
      final exe = Platform.resolvedExecutable;
      _spawnedServer = await Process.start(exe, <String>[
        '--server',
        '--port',
        '$port',
      ], mode: ProcessStartMode.detached);
      // 内核级守护：客户端退出（含点 X/崩溃）时由 Job Object 收割服务端
      bindChildToClientLifetime(_spawnedServer!.pid);
      log(
        'srv',
        t(
          '正在启动服务端窗口（--server --port $port）…',
          '正在啟動伺服器視窗（--server --port $port）…',
          'starting local server window (--server --port $port)…',
        ),
      );
      poll = _client();
      for (var i = 0; i < 24; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 300));
        try {
          health = await poll.health();
          serverOk = true;
          connectionError = null;
          log(
            'srv',
            t('服务端已就绪 $origin', '伺服器已就緒 $origin', 'server ready at $origin'),
          );
          notifyListeners();
          return;
        } catch (_) {}
      }
      log('err', t('服务端未在预期时间内就绪', '伺服器未在預期時間內就緒', 'server not ready in time'));
    } catch (e) {
      log('err', t('启动服务端失败：$e', '啟動伺服器失敗：$e', 'start server failed: $e'));
    } finally {
      poll?.close();
    }
    notifyListeners();
  }

  /// 探活并刷新健康指标。
  Future<void> pingServer() async {
    final client = _client();
    try {
      health = await client.health();
      serverOk = true;
      connectionError = null;
      log(
        'srv',
        '服务端在线 $origin · 会话 ${health!['sessions']} · jti 缓存 ${health!['jti_seen']} · 轮换 ${health!['deliveries']} 次 · 已运行 ${health!['uptime_s']}s',
      );
    } catch (e) {
      serverOk = false;
      connectionError = e.toString();
      log(
        'err',
        t(
          '服务端不可达 $origin（先运行 dart run tool/koo_server.dart）',
          '伺服器不可達 $origin（先執行 dart run tool/koo_server.dart）',
          'server unreachable at $origin (run dart run tool/koo_server.dart first)',
        ),
      );
    } finally {
      client.close();
    }
    notifyListeners();
  }

  /// 一键全链路（后台 Isolate 执行，UI 零卡顿）。返回错误文案。
  Future<String?> runLoop() async {
    if (running) return null;
    running = true;
    notifyListeners();
    try {
      await ensureServerAvailable();
      // v0.4 原生优先：CNG/keybox 可用时 d/sk 从不进 Dart 堆；身份与句柄
      // 生命周期归 controller（复用多次 loop，进程退出统一回收）
      identity ??= KooDeviceIdentity.generateBest();
      keystore ??= SimKeystore();
      final templatePath =
          '${File(Platform.resolvedExecutable).parent.path}/config_template.yaml';
      final report = await runFullLoopInBackground(
        config: config,
        origin: origin,
        identity: identity!,
        templateOutPath: templatePath,
      );
      prevReport = lastReport;
      lastReport = report;
      history.add(report);
      verifySnapshot = report.verifySteps;
      // 顺手刷新健康指标（失败不影响主流程）
      final hc = _client();
      try {
        health = await hc.health();
        serverOk = true;
      } catch (_) {
        hc.close();
      }
      log(
        'ok',
        t(
          '全链路成功 · uuid ${report.uuid} · 密封 ${report.sealed.total}B · 后台 Isolate 总耗时 ${report.totalUs}µs',
          '全鏈路成功 · uuid ${report.uuid} · 密封 ${report.sealed.total}B · 後台 Isolate 總耗時 ${report.totalUs}µs',
          'loop OK · uuid ${report.uuid} · sealed ${report.sealed.total}B · total ${report.totalUs}µs',
        ),
      );
      return null;
    } catch (e) {
      serverOk = false;
      connectionError = e.toString();
      log(
        'err',
        t(
          '全链路失败：$e（确认独立服务端已启动并地址正确）',
          '全鏈路失敗：$e（確認獨立伺服器已啟動並位址正確）',
          'loop failed: $e (make sure the standalone server is up)',
        ),
      );
      return e.toString();
    } finally {
      running = false;
      notifyListeners();
    }
  }

  void _captureVerify(List<VerifyStep> steps) {
    verifySnapshot = steps;
  }

  /// 红蓝对抗 ①：重放攻击（新签名 + 复用原 jti）。
  Future<AttackResult> replayAttack() async {
    final r = lastReport!;
    final origJti = r.jwt.payloadMap['jti'] as String;
    final jwt = identity!
        .dpopSigner(config)
        .sign(
          htm: 'GET',
          htu: config.routeUrl(origin, 'profile'),
          accessToken: r.token,
          jtiOverride: origJti,
        );
    final res = await _client().sendProfile(token: r.token, jwt: jwt);
    _captureVerify(res.verify);
    final defended = res.status == 401 && res.body.contains('replay_detected');
    log(
      'lab',
      '重放攻击（复用 jti）→ HTTP ${res.status} · ${defended ? '被 jti 缓存拦截' : '异常'}',
    );
    notifyListeners();
    return AttackResult(
      title: '重放攻击（Replay）',
      defended: defended,
      verdict: defended
          ? t(
              '签名全新合法，但 jti 已用过 —— 服务端命中一次性缓存，直接拦截',
              '簽名全新合法，但 jti 已用過 —— 伺服器命中一次性快取，直接攔截',
              'fresh valid signature, but the jti was already used — one-time cache blocked it',
            )
          : t(
              '意外结果（应被拦截）',
              '意外結果（應被攔截）',
              'unexpected (should have been blocked)',
            ),
      httpStatus: res.status,
      serverDetail: _lastServerStep('jti'),
    );
  }

  /// 红蓝对抗 ②a：篡改 Rayid tag 1 比特（本地 GCM 校验）。
  AttackResult tamperRayidTag() {
    final r = lastReport!;
    final raw = List<int>.from(r.rayidBytes);
    raw[raw.length - 1] ^= 0x01;
    final codec = RayidCodec(config.aadBytes);
    try {
      final uuid = codec.open(
        rayidB64: b64uEncode(raw),
        key32: b64uDecode(r.routingKey),
      );
      log('lab', '篡改 Rayid tag → 意外解出 $uuid（不应发生）');
      return AttackResult(
        title: '篡改 Rayid tag 1 比特',
        defended: false,
        verdict: t(
          'GCM 未拒绝？！（不应发生）',
          'GCM 未拒絕？！（不應發生）',
          'GCM did not reject?! (unexpected)',
        ),
      );
    } on RayidError catch (e) {
      log('lab', '篡改 Rayid tag 1 比特 → GCM tag 校验失败，零明文输出');
      return AttackResult(
        title: '篡改 Rayid tag 1 比特',
        defended: true,
        verdict: t(
          'GCM 认证标签不通过，拒绝输出明文',
          'GCM 認證標籤不通過，拒絕輸出明文',
          'GCM tag verification failed — no plaintext output',
        ),
        serverDetail: e.toString(),
      );
    }
  }

  /// 红蓝对抗 ②b：篡改 body 1 字节（bht 绑定校验）。
  Future<AttackResult> tamperBodyAttack() async {
    final r = lastReport!;
    final body = utf8.encode('{"demo":"tamper-probe"}');
    final jwt = identity!
        .dpopSigner(config)
        .sign(
          htm: 'POST',
          htu: config.routeUrl(origin, 'profile'),
          body: body,
          accessToken: r.token,
        );
    final tampered = List<int>.from(body);
    tampered[7] ^= 0x01;
    final res = await _client().postProfile(
      token: r.token,
      jwt: jwt,
      body: tampered,
    );
    _captureVerify(res.verify);
    final defended =
        res.status == 401 && res.body.contains('device_proof_invalid');
    log(
      'lab',
      '篡改 body 1 字节 → HTTP ${res.status} · ${defended ? 'bht 不匹配拒绝' : '异常'}',
    );
    notifyListeners();
    return AttackResult(
      title: '篡改 Body 1 字节（bht）',
      defended: defended,
      verdict: defended
          ? t(
              'bht = sha256(body) 不匹配，验签链拒绝',
              'bht = sha256(body) 不匹配，驗簽鏈拒絕',
              'bht = sha256(body) mismatch — chain rejected it',
            )
          : t('意外结果', '意外結果', 'unexpected'),
      httpStatus: res.status,
      serverDetail: _lastServerStep('bht'),
    );
  }

  /// 红蓝对抗 ③：仅盗用 Token（剥离 DPoP 私钥证明）。
  Future<AttackResult> bearerTheftAttack() async {
    final res = await _client().sendBearerOnly(token: lastReport!.token);
    _captureVerify(res.verify);
    final defended =
        res.status == 401 && res.body.contains('device_proof_invalid');
    log(
      'lab',
      '仅盗用 Token（无 DPoP 证明）→ HTTP ${res.status} · ${defended ? '拒收' : '异常'}',
    );
    notifyListeners();
    return AttackResult(
      title: '仅盗用 Token（Bearer Theft）',
      defended: defended,
      verdict: defended
          ? t(
              '缺少动态私钥签名（dpop 证明），服务端直接拒收',
              '缺少動態私鑰簽名（dpop 證明），伺服器直接拒收',
              'missing dynamic signature (dpop proof) — server rejected',
            )
          : t('意外结果', '意外結果', 'unexpected'),
      httpStatus: res.status,
      serverDetail: _lastServerStep('DPoP 证明'),
    );
  }

  /// 红蓝对抗 ⑤：alg 混淆——alg:none + 空签名的伪造令牌。
  Future<AttackResult> algNoneAttack() async {
    final r = lastReport!;
    final header = jsonEncode(<String, dynamic>{
      'typ': 'dpop+jwt',
      'alg': 'none',
      'jwk': r.jwt.headerMap['jwk'],
    });
    final forged =
        '${b64uEncode(utf8.encode(header))}.${r.jwt.p}.';
    final res = await _client().sendProfile(token: r.token, jwt: forged);
    _captureVerify(res.verify);
    final defended =
        res.status == 401 && res.body.contains('device_proof_invalid');
    log(
      'lab',
      'alg 混淆（alg:none + 空签名）→ HTTP ${res.status} · ${defended ? 'typ/alg 白名单拦截' : '异常'}',
    );
    notifyListeners();
    return AttackResult(
      title: t('alg 混淆（alg:none）', 'alg 混淆（alg:none）', 'alg confusion (alg:none)'),
      defended: defended,
      verdict: defended
          ? t(
              'typ/alg 白名单（仅 ES256）拦截了无签名令牌——算法降级无法绕过验签',
              'typ/alg 白名單（僅 ES256）攔截了無簽名令牌——演算法降級無法繞過驗簽',
              'typ/alg whitelist (ES256 only) blocked the unsigned token — downgrade cannot bypass verification',
            )
          : t('意外结果（应被拦截）', '意外結果（應被攔截）', 'unexpected (should have been blocked)'),
      httpStatus: res.status,
      serverDetail: _lastServerStep('typ/alg'),
    );
  }

  /// 红蓝对抗 ⑥：注册伪造 crv——合法 P-256 密钥贴 P-384 标签。
  Future<AttackResult> forgedCrvRegisterAttack() async {
    final kp = es256Generate();
    final jwk = <String, dynamic>{...kp.jwk(), 'crv': 'P-384'};
    final box = b64uEncode(x25519ScalarMultBase(randomBytes(32)));
    final res = await _client()
        .sendRegister(<String, Object>{'jwk': jwk, 'box': box});
    final defended = res.status == 400 && res.body.contains('bad_request');
    log(
      'lab',
      '注册伪造 crv（P-384 标签）→ HTTP ${res.status} · ${defended ? 'crv/kty 白名单拦截' : '异常'}',
    );
    notifyListeners();
    return AttackResult(
      title: t('注册伪造 crv（P-384 标签）', '註冊偽造 crv（P-384 標籤）',
          'register with forged crv (P-384 label)'),
      defended: defended,
      verdict: defended
          ? t(
              'crv/kty 钉死为 P-256/EC——贴错曲线标签的密钥直接拒绝（防算法混淆）',
              'crv/kty 釘死為 P-256/EC——貼錯曲線標籤的密鑰直接拒絕（防演算法混淆）',
              'crv/kty pinned to P-256/EC — mislabeled curve keys are rejected outright (anti-confusion)',
            )
          : t('意外结果（应被拦截）', '意外結果（應被攔截）', 'unexpected (should have been blocked)'),
      httpStatus: res.status,
    );
  }

  /// 红蓝对抗 ⑦：iat 时钟漂移——签名合法但时间戳出窗 ±30s。
  Future<AttackResult> iatSkewAttack() async {
    final r = lastReport!;
    final skew = DateTime.now().millisecondsSinceEpoch ~/ 1000 - 31;
    final jwt = identity!.dpopSigner(config).sign(
          htm: 'GET',
          htu: config.routeUrl(origin, 'profile'),
          accessToken: r.token,
          iatOverride: skew,
        );
    final res = await _client().sendProfile(token: r.token, jwt: jwt);
    _captureVerify(res.verify);
    final defended =
        res.status == 401 && res.body.contains('device_proof_invalid');
    log(
      'lab',
      'iat 时钟漂移（-31s 出窗）→ HTTP ${res.status} · ${defended ? 'iat 时间窗拦截' : '异常'}',
    );
    notifyListeners();
    return AttackResult(
      title: t('iat 时钟漂移（-31s）', 'iat 時鐘漂移（-31s）', 'iat clock skew (-31s)'),
      defended: defended,
      verdict: defended
          ? t(
              '签名完全合法，但 iat 偏差 31s 超出 ±30s 窗口——重放窗口被时间绑定收紧',
              '簽名完全合法，但 iat 偏差 31s 超出 ±30s 窗口——重放窗口被時間綁定收緊',
              'signature perfectly valid, but iat is 31s outside the ±30s window — the replay window is time-bound',
            )
          : t('意外结果（应被拦截）', '意外結果（應被攔截）', 'unexpected (should have been blocked)'),
      httpStatus: res.status,
      serverDetail: _lastServerStep('iat'),
    );
  }

  /// 红蓝对抗 ⑧：低阶点注册毒化——全零 box 公钥。
  Future<AttackResult> lowOrderRegisterAttack() async {
    final kp = es256Generate();
    final res = await _client().sendRegister(<String, Object>{
      'jwk': kp.jwk(),
      'box': b64uEncode(Uint8List(32)),
    });
    final defended = res.status == 400 && res.body.contains('bad_request');
    log(
      'lab',
      '低阶点注册（全零 box 公钥）→ HTTP ${res.status} · ${defended ? '注册时拒绝（会话不被毒化）' : '异常'}',
    );
    notifyListeners();
    return AttackResult(
      title: t('低阶点注册毒化', '低階點註冊毒化', 'low-order-point registration poisoning'),
      defended: defended,
      verdict: defended
          ? t(
              '全零 box 公钥会在 SealedBox 封装时炸出全零共享密钥——注册时直接拒绝，会话不被毒化',
              '全零 box 公鑰會在 SealedBox 封裝時炸出全零共享密鑰——註冊時直接拒絕，會話不被毒化',
              'an all-zero box key would explode into an all-zero shared secret at SealedBox time — rejected at registration, session never poisoned',
            )
          : t('意外结果（应被拦截）', '意外結果（應被攔截）', 'unexpected (should have been blocked)'),
      httpStatus: res.status,
    );
  }

  String? _lastServerStep(String contains) {
    for (final s in verifySnapshot.reversed) {
      if (s.name.contains(contains)) {
        return '${s.name} · ${s.ok ? '通过' : '拒绝'}${s.detail.isEmpty ? '' : ' · ${s.detail}'}';
      }
    }
    return null;
  }

  /// 手动解封试验台。
  ManualOpenResult manualOpen(String rayidText, String keyText) {
    try {
      final codec = RayidCodec(config.aadBytes);
      final uuid = codec.open(
        rayidB64: rayidText.trim(),
        key32: b64uDecode(keyText.trim()),
      );
      log(
        'lab',
        t(
          '手动解封成功 · uuid $uuid',
          '手動解封成功 · uuid $uuid',
          'manual unseal OK · uuid $uuid',
        ),
      );
      notifyListeners();
      return ManualOpenResult(true, uuid);
    } catch (e) {
      log('lab', '手动解封失败：${e.toString()}');
      notifyListeners();
      return ManualOpenResult(false, e.toString());
    }
  }

  /// Vault（模拟 Keystore）信封演示：密封 → 解封 → 改名失败。
  VaultDemo vaultDemo() {
    keystore ??= SimKeystore();
    final id = identity;
    if (id == null) {
      return VaultDemo(
        fileName: '-',
        plainText: '',
        blob: const <int>[],
        reopenOk: false,
        wrongNameFailed: false,
        error: '请先执行一次全链路（需要设备身份）',
      );
    }
    final fileName = 'device_${randomHex(8)}';
    // vault 信封演示需要可读的演示密钥材料：固定用纯 Dart 演示身份
    // （原生句柄身份的 d/sk 不可读——这正是 v0.4 的意义），与全链路身份无关
    final demoIdentity = id.nativeKeys ? KooDeviceIdentity.generate() : id;
    final plain = buildDeviceFilePlain(
        fixed32(demoIdentity.sigKeyPair.d), demoIdentity.boxSk);
    final blob = keystore!.sealFile(fileName, plain);
    var reopenOk = false;
    var wrongNameFailed = false;
    String? error;
    try {
      final back = keystore!.openFile(fileName, blob);
      reopenOk = back.toString() == plain.toString();
      try {
        keystore!.openFile('device_renamed_wrong', blob);
      } catch (_) {
        wrongNameFailed = true; // 改名 → AAD 不匹配 → 必须失败
      }
    } catch (e) {
      error = e.toString();
    }
    log(
      'lab',
      'Vault 演示 · $fileName · ${blob.length}B（nonce12+ct+tag16）· AAD=文件名 · 重开 $reopenOk / 改名失败 $wrongNameFailed',
    );
    notifyListeners();
    return VaultDemo(
      fileName: fileName,
      plainText: utf8.decode(plain),
      blob: blob,
      reopenOk: reopenOk,
      wrongNameFailed: wrongNameFailed,
      error: error,
    );
  }

  void clearLogs() {
    logs.clear();
    notifyListeners();
  }

  /// 会话级耗时统计：按步骤名聚合 次数/平均/最大（真实测量）。
  List<({String name, int count, int avgUs, int maxUs})> stepStats() {
    final acc = <String, List<int>>{};
    for (final r in history) {
      for (final s in r.steps) {
        (acc[s.name] ??= <int>[]).add(s.durationUs);
      }
    }
    return [
      for (final e in acc.entries)
        (
          name: e.key,
          count: e.value.length,
          avgUs: e.value.reduce((a, b) => a + b) ~/ e.value.length,
          maxUs: e.value.reduce((a, b) => a > b ? a : b),
        ),
    ];
  }
}
