import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:koo/core/b64url.dart';
import 'package:koo/core/rayid.dart';
import 'package:koo/core/sealedbox.dart';
import 'package:koo/core/x25519.dart';

/// 开发期黄金验收（不进 CI、不依赖仓库内数据）。
///
/// 用 fnf自研1.1.0 工作区的真实抓包样本锁定算法正确性：
///   box 私钥 + profile_payload.b64 → 尾部 routing.key == routing_key_now.txt
///   routing.key + rayid_latest.txt（真实 AAD）→ 必须解出真 uuid（GCM 校验通过即证明）
///   错批配对（rayid_prev.txt）必须 MAC 失败。
///
/// 真实值（私钥/uuid/AAD 标签）全部在运行时从外部工作区读取，
/// 本文件与整个仓库不包含任何真实常量。
/// 用法：dart run tool/golden_check.dart [工作区路径]
///       默认 ../fnf自研1.1.0（相对仓库），或环境变量 KOO_GOLDEN_DIR。
Future<void> main(List<String> args) async {
  final dir = args.isNotEmpty
      ? args.first
      : Platform.environment['KOO_GOLDEN_DIR'] ?? '../fnf自研1.1.0';
  final root = Directory(dir);
  if (!root.existsSync()) {
    stdout.writeln('[跳过] 未找到外部工作区目录: ${root.path}');
    stdout.writeln('（仓库内自测请跑 flutter test；黄金验证仅本机开发期使用）');
    return;
  }

  var failures = 0;
  void check(bool ok, String label, [String detail = '']) {
    final mark = ok ? '[PASS]' : '[FAIL]';
    stdout.writeln('$mark $label${detail.isEmpty ? '' : '  · $detail'}');
    if (!ok) failures++;
  }

  final credsDir = Directory('${root.path}/3-数据/当前凭证');
  final apiDir = Directory('${credsDir.path}/api-输出');
  String read(File f) => f.readAsStringSync().trim();

  final keysFile = File('${credsDir.path}/device-keys.json');
  final payloadFile = File('${apiDir.path}/profile_payload.b64');
  final rayidFile = File('${apiDir.path}/rayid_latest.txt');
  final keyFile = File('${apiDir.path}/routing_key_now.txt');
  final rayidPrevFile = File('${apiDir.path}/rayid_prev.txt');
  final yamlFile = File('${credsDir.path}/fnf-flclash.yaml');
  final docFile = File('${root.path}/2-文档/09-uuid来源调查-终局.md');

  for (final f in [keysFile, payloadFile, rayidFile, keyFile]) {
    if (!f.existsSync()) {
      stderr.writeln('[中止] 缺少样本文件: ${f.path}');
      exit(2);
    }
  }

  // 1. 读取设备 box 私钥
  final keys = jsonDecode(keysFile.readAsStringSync())
      as Map<String, dynamic>;
  final boxSk = b64uDecode(keys['box'] as String);
  check(boxSk.length == 32, 'box 私钥 32B', '${boxSk.length}B');

  // 2. 从文档提取真实 AAD 标签（不硬编码进仓库）
  String aadLabel;
  if (docFile.existsSync()) {
    final doc = docFile.readAsStringSync();
    final m = RegExp(r'[A-Za-z0-9_-]+/profile/3/rayid').firstMatch(doc);
    aadLabel = m?.group(0) ?? '';
  } else {
    aadLabel = '';
  }
  check(aadLabel.isNotEmpty, '从文档提取 AAD 标签',
      aadLabel.isEmpty ? '未找到' : '${aadLabel.length} 字节');
  if (aadLabel.isEmpty) {
    stderr.writeln('[中止] 无法确定 AAD 标签');
    exit(2);
  }

  // 3. SealedBox 解 payload（X25519 + XSalsa20-Poly1305）
  final payloadB64 = read(payloadFile).replaceAll(RegExp(r'\s'), '');
  final sealed = b64uDecode(payloadB64);
  stdout.writeln('payload 密文 ${sealed.length}B');
  Uint8List plain;
  try {
    plain = sealedBoxOpen(sealed, boxSk, x25519ScalarMultBase(boxSk));
    check(true, 'SealedBox 解封成功', '明文 ${plain.length}B');
  } catch (e) {
    check(false, 'SealedBox 解封失败', e.toString());
    exit(1);
  }

  // 4. 尾部 routing.key 与缓存样本比对
  final text = utf8.decode(plain);
  final m = RegExp(r'"routing"\s*:\s*\{\s*"key"\s*:\s*"([A-Za-z0-9_-]{43})"')
      .firstMatch(text);
  final routingKey = m?.group(1) ?? '';
  final expectedKey = read(keyFile);
  check(routingKey.isNotEmpty, '提取尾部 routing.key');
  check(routingKey == expectedKey, 'routing.key == routing_key_now.txt',
      routingKey == expectedKey ? '一致' : '$routingKey ≠ $expectedKey');

  // 5. Rayid GCM 解 uuid（tag 校验通过即密码学证明）
  final rayid = read(rayidFile);
  final codec = RayidCodec(utf8.encode(aadLabel));
  String? uuid;
  try {
    uuid = codec.open(rayidB64: rayid, key32: b64uDecode(routingKey));
    check(true, 'Rayid GCM 解密（tag 验证通过）', uuid);
  } catch (e) {
    check(false, 'Rayid GCM 解密失败', e.toString());
    exit(1);
  }

  // 6. 交叉验证：uuid 必须出现在历史生成的 fnf-flclash.yaml 中
  if (yamlFile.existsSync()) {
    final yaml = yamlFile.readAsStringSync();
    final occurrences =
        RegExp(RegExp.escape(uuid)).allMatches(yaml).length;
    check(occurrences > 0, 'uuid 出现于 fnf-flclash.yaml', '$occurrences 处');
  }

  // 7. 负向量：错批 rayid（rayid_prev.txt 无配对 key 时期）必须失败
  if (rayidPrevFile.existsSync()) {
    final prev = read(rayidPrevFile);
    try {
      final wrong = codec.open(rayidB64: prev, key32: b64uDecode(routingKey));
      check(false, '负向量：错批 rayid 应 MAC 失败', '竟然解出了 $wrong');
    } on RayidError {
      check(true, '负向量：错批 rayid 正确失败');
    }
  }

  stdout.writeln(failures == 0
      ? '\n== 黄金验收 PASS：算法链与真实数据逐字节兼容 =='
      : '\n== 黄金验收 FAIL：$failures 项未过 ==');
  exit(failures == 0 ? 0 : 1);
}
