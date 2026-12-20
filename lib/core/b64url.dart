import 'dart:convert';
import 'dart:typed_data';

/// base64url 无 padding 编解码（与 JWT / DPoP / libsodium 工具链惯例对齐）。
String b64uEncode(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

Uint8List b64uDecode(String source) {
  final clean = source.trim().replaceAll(RegExp(r'\s'), '');
  final padded = clean + '=' * ((4 - clean.length % 4) % 4);
  return Uint8List.fromList(base64Url.decode(padded));
}
