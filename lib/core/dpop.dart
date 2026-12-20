import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'b64url.dart';
import 'es256.dart';
import 'protocol_config.dart';
import 'rand.dart';

/// DPoP (RFC 9449) 请求签名 JWT。
///
/// 结构 1:1：header {typ:dpop+jwt, alg:ES256, jwk}；claims
/// htm / htu(完整 URL) / iat / jti(24B 随机 b64u) / bht(sha256 body) /
/// ath(sha256 access_token)；签名 = ES256 raw r||s 64B。
String sha256B64u(List<int> data) {
  final digest = SHA256Digest();
  return b64uEncode(digest.process(Uint8List.fromList(data)));
}

class DpopSigner {
  DpopSigner(this.config, this.keyPair);

  final KooProtocolConfig config;
  final Es256KeyPair keyPair;

  String sign({
    required String htm,
    required String htu,
    List<int> body = const [],
    String? accessToken,
    int? iatOverride,
    String? jtiOverride,
  }) {
    final iat = iatOverride ??
        DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final claims = <String, dynamic>{
      'htm': htm,
      'htu': htu,
      'iat': iat,
      'jti': jtiOverride ?? b64uEncode(randomBytes(24)),
      'bht': sha256B64u(body),
    };
    if (accessToken != null) {
      claims['ath'] = sha256B64u(utf8.encode(accessToken));
    }
    final headerJson = jsonEncode(<String, dynamic>{
      'typ': 'dpop+jwt',
      'alg': 'ES256',
      'jwk': keyPair.jwk(),
    });
    final payloadJson = jsonEncode(claims);
    final h = b64uEncode(utf8.encode(headerJson));
    final p = b64uEncode(utf8.encode(payloadJson));
    final sig = es256Sign(keyPair, '$h.$p'.codeUnits);
    return '$h.$p.${b64uEncode(sig)}';
  }
}
