import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:koo/core/b64url.dart';
import 'package:koo/core/dpop.dart';
import 'package:koo/core/es256.dart';
import 'package:koo/core/protocol_config.dart';

void main() {
  final config = const KooProtocolConfig();

  Es256KeyPair newSigner() => es256Generate();

  test('JWT 结构与 claim 顺序 1:1', () {
    final kp = newSigner();
    final jwt = DpopSigner(config, kp).sign(
      htm: 'GET',
      htu: 'http://127.0.0.1:1234${config.apiPrefix}/${config.routes['profile']}',
      accessToken: 'tok123',
      iatOverride: 1700000000,
    );
    final parts = jwt.split('.');
    expect(parts.length, 3);

    final header =
        jsonDecode(utf8.decode(b64uDecode(parts[0]))) as Map<String, dynamic>;
    expect(header.keys.toList(), <String>['typ', 'alg', 'jwk']);
    expect(header['typ'], 'dpop+jwt');
    expect(header['alg'], 'ES256');
    final jwk = header['jwk'] as Map<String, dynamic>;
    expect(jwk.keys.toList(), <String>['crv', 'kty', 'x', 'y']);
    expect(jwk['crv'], 'P-256');

    final claims =
        jsonDecode(utf8.decode(b64uDecode(parts[1]))) as Map<String, dynamic>;
    expect(claims.keys.toList(),
        <String>['htm', 'htu', 'iat', 'jti', 'bht', 'ath']);
    expect(claims['htm'], 'GET');
    expect(claims['iat'], 1700000000);
    expect(claims['jti'] as String, hasLength(32));
    expect(claims['bht'], sha256B64u(const <int>[]));
    expect(claims['ath'], sha256B64u(utf8.encode('tok123')));
    expect(b64uDecode(parts[2]), hasLength(64));
  });

  test('无 token 时不含 ath（bootstrap 类端点语义）', () {
    final kp = newSigner();
    final jwt = DpopSigner(config, kp)
        .sign(htm: 'POST', htu: 'http://127.0.0.1:1234/x', iatOverride: 1);
    final claims = jsonDecode(utf8.decode(b64uDecode(jwt.split('.')[1])))
        as Map<String, dynamic>;
    expect(claims.containsKey('ath'), isFalse);
  });

  test('bht 覆盖请求 body', () {
    final kp = newSigner();
    final body = utf8.encode('{"a":1}');
    final jwt = DpopSigner(config, kp).sign(
        htm: 'POST',
        htu: 'http://127.0.0.1:1234/x',
        body: body,
        iatOverride: 1);
    final claims = jsonDecode(utf8.decode(b64uDecode(jwt.split('.')[1])))
        as Map<String, dynamic>;
    expect(claims['bht'], sha256B64u(body));
  });

  test('验签通过 / 篡改 payload 拒绝 / 换钥拒绝', () {
    final kp = newSigner();
    final jwt = DpopSigner(config, kp)
        .sign(htm: 'GET', htu: 'http://x/y', accessToken: 't', iatOverride: 5);
    final parts = jwt.split('.');
    final pub = es256PubFromJwk(kp.jwk());
    final signingInput = '${parts[0]}.${parts[1]}'.codeUnits;
    final sig = b64uDecode(parts[2]);
    expect(es256Verify(pub, signingInput, sig), isTrue);

    // 篡改 payload（改 htm）
    final claims =
        jsonDecode(utf8.decode(b64uDecode(parts[1]))) as Map<String, dynamic>;
    claims['htm'] = 'DELETE';
    final p2 = b64uEncode(utf8.encode(jsonEncode(claims)));
    expect(es256Verify(pub, '${parts[0]}.$p2'.codeUnits, sig), isFalse);

    // 用另一把私钥验（jkt 绑定语义）
    final other = newSigner();
    expect(es256Verify(other.publicKey, signingInput, sig), isFalse);
  });
}
