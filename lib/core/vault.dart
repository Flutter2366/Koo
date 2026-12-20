import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'b64url.dart';
import 'rand.dart';
import 'wipe.dart';

/// 模拟 Keystore 语义的本地保险箱（教学演示）。
///
/// 真实链路中：DPoP 私钥与 X25519 解封私钥以 JSON 形式存放在
/// `<vault>/device_<hash>`，文件体 = AES-256-GCM(nonce12+ct+tag)，
/// 密钥由硬件背书（Android Keystore alias）保管、不导出；
/// **AAD = 文件名字符串**——把文件改个名字都会解密失败。
/// 本类在 Windows PoC 里模拟这套语义：密钥仅存内存、不可导出，
/// 用于演示「密钥如何被信封保护 + AAD 上下文绑定」。
class SimKeystore {
  SimKeystore() : _key = randomBytes(32);

  final Uint8List _key;
  bool _wiped = false;

  static const int nonceLen = 12;

  /// 密封一个"文件"：布局 nonce(12) || ct || tag(16)，AAD = 文件名。
  Uint8List sealFile(String fileName, List<int> plain) {
    _assertAlive();
    final nonce = randomBytes(nonceLen);
    final cipher = GCMBlockCipher(AESEngine())
      ..init(true, AEADParameters(KeyParameter(_key), 128, nonce,
          Uint8List.fromList(utf8.encode(fileName))));
    final combined = cipher.process(Uint8List.fromList(plain));
    final out = Uint8List(nonceLen + combined.length);
    out.setRange(0, nonceLen, nonce);
    out.setRange(nonceLen, out.length, combined);
    return out;
  }

  /// 解封：文件名参与 AAD 校验——名字不对 = 解密失败。
  Uint8List openFile(String fileName, Uint8List blob) {
    _assertAlive();
    if (blob.length < nonceLen + 16) {
      throw StateError('vault blob 过短');
    }
    final nonce = Uint8List.sublistView(blob, 0, nonceLen);
    final cipher = GCMBlockCipher(AESEngine())
      ..init(false, AEADParameters(KeyParameter(_key), 128, nonce,
          Uint8List.fromList(utf8.encode(fileName))));
    try {
      return cipher.process(Uint8List.sublistView(blob, nonceLen));
    } on InvalidCipherTextException {
      throw StateError('vault 解封失败（密钥/AAD/密文不匹配）');
    }
  }

  /// 模拟退出清理：keystore 销毁，之后一切解封失败。
  void destroy() {
    if (!_wiped) {
      wipe(_key);
      _wiped = true;
    }
  }

  void _assertAlive() {
    if (_wiped) throw StateError('keystore 已销毁');
  }
}

/// 一份"设备密钥文件"的教学形态：{"sig":"…43b64u…","box":"…43b64u…"}。
Uint8List buildDeviceFilePlain(Uint8List sigSk32, Uint8List boxSk32) {
  final obj = <String, String>{
    'sig': b64uEncode(sigSk32),
    'box': b64uEncode(boxSk32),
  };
  return utf8.encode(jsonEncode(obj));
}
