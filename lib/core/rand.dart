import 'dart:math';
import 'dart:typed_data';

final Random _secure = Random.secure();

Uint8List randomBytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _secure.nextInt(256)));

String randomUuidV4() {
  final b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  String hex(int i) => b[i].toRadixString(16).padLeft(2, '0');
  return '${hex(0)}${hex(1)}${hex(2)}${hex(3)}-${hex(4)}${hex(5)}-'
      '${hex(6)}${hex(7)}-${hex(8)}${hex(9)}-${hex(10)}${hex(11)}${hex(12)}'
      '${hex(13)}${hex(14)}${hex(15)}';
}

String randomHex(int nBytes) =>
    randomBytes(nBytes).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
