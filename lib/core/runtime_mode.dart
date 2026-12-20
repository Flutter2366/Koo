import 'dart:ffi';

import 'package:ffi/ffi.dart';

/// 同一个 exe 的双模式：`koo.exe --server` = 模拟服务端 GUI，
/// `koo.exe`（或 `--connect host:port`）= 客户端工作台。
/// 通过 kernel32 GetCommandLineW / shell32 CommandLineToArgvW 运行时
/// 读取，无需二次构建。
typedef _GetCommandLineWN = Pointer<Utf16> Function();
typedef _GetCommandLineWD = Pointer<Utf16> Function();
typedef _CommandLineToArgvWN = Pointer<Pointer<Utf16>> Function(
    Pointer<Utf16>, Pointer<Int32>);
typedef _CommandLineToArgvWD = Pointer<Pointer<Utf16>> Function(
    Pointer<Utf16>, Pointer<Int32>);
typedef _LocalFreeN = Void Function(Pointer<Pointer<Utf16>>);
typedef _LocalFreeD = void Function(Pointer<Pointer<Utf16>>);

final DynamicLibrary _kernel32 = DynamicLibrary.open('kernel32.dll');
final DynamicLibrary _shell32 = DynamicLibrary.open('shell32.dll');

final _getCommandLineW = _kernel32
    .lookupFunction<_GetCommandLineWN, _GetCommandLineWD>('GetCommandLineW');
final _commandLineToArgvW = _shell32
    .lookupFunction<_CommandLineToArgvWN, _CommandLineToArgvWD>(
        'CommandLineToArgvW');
final _localFree =
    _kernel32.lookupFunction<_LocalFreeN, _LocalFreeD>('LocalFree');

/// 解析当前进程命令行参数（不含 exe 路径本身）。
List<String> parseProcessArgs() {
  try {
    final cmd = _getCommandLineW();
    if (cmd == nullptr) return const <String>[];
    final argc = calloc<Int32>();
    final argv = _commandLineToArgvW(cmd, argc);
    if (argv == nullptr) {
      calloc.free(argc);
      return const <String>[];
    }
    final n = argc.value;
    final args = <String>[
      for (var i = 1; i < n; i++) argv[i].toDartString(),
    ];
    _localFree(argv);
    calloc.free(argc);
    return args;
  } catch (_) {
    return const <String>[];
  }
}

/// 是否以服务端模式启动（--server）。
bool get isServerMode => parseProcessArgs().contains('--server');

/// 读取 --connect host:port（客户端用，缺省 null）。
String? get connectArg {
  final args = parseProcessArgs();
  for (var i = 0; i < args.length; i++) {
    if (args[i] == '--connect' && i + 1 < args.length) {
      return args[i + 1];
    }
    if (args[i].startsWith('--connect=')) {
      return args[i].substring('--connect='.length);
    }
  }
  return null;
}

/// 掩码助手：服务端 GUI 展示敏感头时使用。
String maskValue(String v, {int lead = 6, int tail = 4}) {
  if (v.length <= lead + tail) return '•' * v.length;
  return '${v.substring(0, lead)}${'•' * (v.length - lead - tail)}'
      '${v.substring(v.length - tail)}';
}
