import 'dart:convert';

import 'b64url.dart';

/// 单条服务端验签判定（跨进程：经 x-koo-trace 响应头传递）。
class VerifyStep {
  VerifyStep(this.name, this.ok, [this.detail = '']);
  final String name;
  final bool ok;
  final String detail;

  Map<String, dynamic> toJson() =>
      <String, dynamic>{'name': name, 'ok': ok, 'detail': detail};

  factory VerifyStep.fromJson(Map<String, dynamic> j) => VerifyStep(
      j['name'] as String, j['ok'] as bool,
      (j['detail'] ?? '') as String);
}

/// 判定链传递头。
const String kTraceHeader = 'x-koo-trace';

String encodeVerifyTrace(List<VerifyStep> steps) => b64uEncode(utf8
    .encode(jsonEncode(<Map<String, dynamic>>[
  for (final s in steps) s.toJson(),
])));

List<VerifyStep> decodeVerifyTrace(String headerValue) {
  try {
    final list =
        jsonDecode(utf8.decode(b64uDecode(headerValue))) as List;
    return <VerifyStep>[
      for (final e in list)
        VerifyStep.fromJson(e as Map<String, dynamic>),
    ];
  } catch (_) {
    return const <VerifyStep>[];
  }
}
