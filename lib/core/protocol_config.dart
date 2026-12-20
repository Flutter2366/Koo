import 'dart:convert';
import 'dart:typed_data';

/// 协议常量集中配置 —— 全脱敏入口。
///
/// 脱敏原则：仓库内默认值全部为合成值（虚构路由 ID / 合成 client key /
/// 合成 AAD 标签 / 合成占位 uuid），协议【结构】与真实客户端 1:1
/// （claim 集、字节布局、JSON 字段名、头部清单保持一致），身份类值
/// （account/device/uuid/token）运行时随机生成，绝不写入仓库。
/// 真实值仅可在本地开发环境通过构造参数注入（见 tool/golden_check.dart）。
class KooProtocolConfig {
  const KooProtocolConfig({
    this.apiPrefix = '/api/koo/v1',
    this.routes = const {
      'register': 'register',
      'summary': 'summary',
      'profile': 'profile',
      'devices': 'devices',
      'health': 'health',
      'refresh': 'refresh', // 仅占位：本 PoC 不实现 refresh 调用
    },
    this.clientKey =
        '9c2ad7f1e04b3d5a8c6f01e2b4d7a9c3f5e8b1d4a7c0e3f6b9d2c5e8a1b4d7f0',
    this.userAgent = 'Koo-Demo-Client/1.3.0(1)',
    this.platformValue = 'windows',
    this.versionValue = '0.1.0',
    this.channelValue = 'stable',
    this.buildValue = '1',
    this.archValue = 'x64',
    this.profileFormat = '3',
    this.aadLabel = 'koo/profile/3/rayid',
    this.templateUuid = 'b3c9d1a2-4e5f-6789-abcd-ef0123456789',
    this.iatWindowSeconds = 30,
    this.accessTtlSeconds = 1800,
  });

  final String apiPrefix;
  final Map<String, String> routes;
  final String clientKey;
  final String userAgent;
  final String platformValue;
  final String versionValue;
  final String channelValue;
  final String buildValue;
  final String archValue;

  /// profile 请求必须携带的格式头取值（缺失 → 426）
  final String profileFormat;

  /// GCM AAD 标签（默认合成值；黄金验证时注入外部工作区读出的真值）
  final String aadLabel;

  /// 模板占位 uuid：下发的 YAML 模板里只有它，真 uuid 仅经 Rayid 下发
  final String templateUuid;

  final int iatWindowSeconds;
  final int accessTtlSeconds;


  /// AAD 字节一律走 UTF-8（codeUnits 是 UTF-16，非 ASCII 标签会被静默截断）
  Uint8List get aadBytes => Uint8List.fromList(utf8.encode(aadLabel));

  String routeUrl(String baseOrigin, String route) =>
      '$baseOrigin$apiPrefix/${routes[route]}';
}
