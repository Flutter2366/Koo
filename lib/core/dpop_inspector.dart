import 'dart:convert';

import 'package:pointycastle/export.dart';

import 'b64url.dart';
import 'es256.dart';

/// 自由 DPoP 试验台：对任意粘贴的 DPoP JWT 做字段级校验报告。
class DpopCheck {
  DpopCheck(this.name, this.ok, [this.detail = '']);
  final String name;
  final bool ok;
  final String detail;
}

class DpopInspection {
  DpopInspection(this.checks, this.header, this.claims, this.signatureOk);
  final List<DpopCheck> checks;
  final Map<String, dynamic> header;
  final Map<String, dynamic> claims;
  final bool signatureOk;

  bool get allOk => checks.every((c) => c.ok) && signatureOk;
}

DpopInspection inspectDpopJwt(String jwt, {int iatTolerance = 30}) {
  final checks = <DpopCheck>[];
  Map<String, dynamic> header = {};
  Map<String, dynamic> claims = {};
  var signatureOk = false;

  final parts = jwt.trim().split('.');
  checks.add(
    DpopCheck('structure', parts.length == 3, 'segments = ${parts.length}'),
  );
  if (parts.length == 3) {
    try {
      header =
          jsonDecode(utf8.decode(b64uDecode(parts[0]))) as Map<String, dynamic>;
      claims =
          jsonDecode(utf8.decode(b64uDecode(parts[1]))) as Map<String, dynamic>;
      checks.add(DpopCheck('decode', true, 'header/payload JSON OK'));
      checks.add(
        DpopCheck('typ', header['typ'] == 'dpop+jwt', 'typ = ${header['typ']}'),
      );
      checks.add(
        DpopCheck('alg', header['alg'] == 'ES256', 'alg = ${header['alg']}'),
      );
      final jwk = header['jwk'] as Map<String, dynamic>?;
      checks.add(DpopCheck('jwk', jwk != null, jwk?.keys.join(', ') ?? ''));
      // 单独捕获解析失败（含不在曲线上的坐标），让后续检查继续
      ECPublicKey? pub;
      try {
        pub = jwk == null ? null : es256PubFromJwk(jwk);
      } catch (_) {}
      checks.add(DpopCheck('jwk curve', pub != null,
          pub != null ? 'P-256 point on curve' : '坐标无法解析/不在曲线上'));
      final sig = b64uDecode(parts[2]);
      checks.add(
        DpopCheck('sig length', sig.length == 64, '${sig.length}B (raw r||s)'),
      );
      signatureOk =
          pub != null &&
          es256Verify(pub, '${parts[0]}.${parts[1]}'.codeUnits, sig);
      checks.add(
        DpopCheck(
          'ES256 verify',
          signatureOk,
          signatureOk ? 'signature valid' : 'signature INVALID',
        ),
      );

      final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final iat = (claims['iat'] as num?)?.toInt();
      final skew = iat == null ? -1 : (now - iat).abs();
      checks.add(
        DpopCheck(
          'iat',
          iat != null && skew <= iatTolerance,
          iat == null
              ? 'missing'
              : 'iat = $iat · skew ${skew}s (±$iatTolerance)',
        ),
      );
      final jti = claims['jti'] as String?;
      var jtiOk = false;
      try {
        jtiOk = jti != null && b64uDecode(jti).length == 24;
      } catch (_) {}
      checks.add(
        DpopCheck('jti (24B random)', jtiOk, 'len = ${jti?.length ?? 0} chars'),
      );
      for (final k in ['bht', 'ath']) {
        final v = claims[k] as String?;
        var ok = false;
        try {
          ok = v != null && b64uDecode(v).length == 32;
        } catch (_) {}
        checks.add(
          DpopCheck('$k (sha256, 32B)', ok, 'len = ${v?.length ?? 0} chars'),
        );
      }
    } catch (e) {
      checks.add(DpopCheck('decode', false, e.toString()));
    }
  }
  return DpopInspection(checks, header, claims, signatureOk);
}
