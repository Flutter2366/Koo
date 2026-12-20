import 'dart:async';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart' show calloc;

/// 进程内存残留自检仪（自证清白演示）。
///
/// 用 VirtualQueryEx + ReadProcessMemory 扫描**自己进程**的
/// COMMIT+PRIVATE 可读写区，搜索明文特征（uuid / box 私钥 / token / routing.key）。
/// 教学要点：纯 Dart 实现下托管堆（GC）无法保证旧副本清零，
/// 扫描结果如实呈现命中；物理级零残留属于 C 核心升级路线。
final DynamicLibrary _kernel32 = DynamicLibrary.open('kernel32.dll');

typedef _VirtualQueryExN = IntPtr Function(
    IntPtr, IntPtr, Pointer<_MBI>, IntPtr);
typedef _VirtualQueryExD = int Function(
    int, int, Pointer<_MBI>, int);
typedef _ReadProcessMemoryN = IntPtr Function(IntPtr, IntPtr,
    Pointer<Uint8>, IntPtr, Pointer<IntPtr>);
typedef _ReadProcessMemoryD = int Function(
    int, int, Pointer<Uint8>, int, Pointer<IntPtr>);

final _virtualQueryEx = _kernel32
    .lookupFunction<_VirtualQueryExN, _VirtualQueryExD>('VirtualQueryEx');
final _readProcessMemory = _kernel32
    .lookupFunction<_ReadProcessMemoryN, _ReadProcessMemoryD>(
        'ReadProcessMemory');

/// MEMORY_BASIC_INFORMATION（x64，48 字节）
final class _MBI extends Struct {
  @IntPtr()
  external int baseAddress;
  @IntPtr()
  external int allocationBase;
  @Uint32()
  external int allocationProtect;
  @IntPtr()
  external int regionSize;
  @Uint32()
  external int state;
  @Uint32()
  external int protect;
  @Uint32()
  external int type;
}

const int _memCommit = 0x1000;
const int _memPrivate = 0x20000;
const int _pageReadwrite = 0x04;
const int _pageExecuteReadwrite = 0x40;
const int _currentProcess = -1; // 伪句柄

class MemoryHit {
  MemoryHit(this.label, this.address, this.context);
  final String label;
  final int address;
  final Uint8List context;
}

class MemoryScanResult {
  MemoryScanResult({
    required this.hits,
    required this.scannedBytes,
    required this.regions,
    required this.skippedRegions,
    required this.elapsedMs,
    required this.labels,
    this.cancelled = false,
  });
  final List<MemoryHit> hits;
  final int scannedBytes;
  final int regions;
  final int skippedRegions;
  final int elapsedMs;
  final List<String> labels;

  /// true = 用户取消提前终止（预算耗尽/扫完为 false）
  final bool cancelled;
}

/// 后台 Isolate 扫描自身进程内存。
Future<MemoryScanResult> scanProcessMemory({
  required Map<String, List<int>> patterns,
  int maxScanBytes = 768 << 20, // 预算上限，超出即停（演示足够）
  int maxRegionBytes = 64 << 20, // 单区域超限则跳过计数
  int budgetMs = 4000,
}) {
  return Isolate.run(() => _scan(patterns, maxScanBytes, maxRegionBytes, budgetMs));
}

MemoryScanResult _scan(Map<String, List<int>> patterns, int maxScanBytes,
    int maxRegionBytes, int budgetMs) {
  final sw = Stopwatch()..start();
  final hits = <MemoryHit>[];
  final pats = <String, Uint8List>{
    for (final e in patterns.entries)
      if (e.value.isNotEmpty) e.key: Uint8List.fromList(e.value),
  };
  var addr = 0x10000;
  var scanned = 0;
  var regions = 0;
  var skipped = 0;
  const mbiSize = 48;

  final mbi = calloc<_MBI>();
  final readPtr = calloc<IntPtr>();
  try {
    while (addr < 0x7FFFFFFEFFFF && scanned < maxScanBytes) {
      final r = _virtualQueryEx(
          _currentProcess, addr, mbi, mbiSize);
      if (r == 0) break;
      final m = mbi.ref;
      final size = m.regionSize;
      if (size <= 0) break;
      final commit = m.state == _memCommit;
      final priv = m.type == _memPrivate;
      final readable = m.protect == _pageReadwrite ||
          m.protect == _pageExecuteReadwrite;
      final base = m.baseAddress;
      if (commit && priv && readable && size <= maxRegionBytes) {
        final buf = calloc<Uint8>(size);
        try {
          if (_readProcessMemory(_currentProcess, base, buf, size,
                  readPtr) !=
              0) {
            final read = readPtr.value;
            if (read > 0) {
              regions++;
              scanned += read;
              final data = Uint8List.fromList(
                  buf.asTypedList(read));
              for (final e in pats.entries) {
                _findPattern(hits, e.key, e.value, data, base);
              }
            }
          } else {
            skipped++;
          }
        } finally {
          calloc.free(buf);
        }
      } else if (commit && priv && readable) {
        skipped++;
      }
      addr = base + size;
      if (sw.elapsedMilliseconds > budgetMs) break;
    }
  } finally {
    calloc.free(mbi);
    calloc.free(readPtr);
  }
  return MemoryScanResult(
    hits: hits,
    scannedBytes: scanned,
    regions: regions,
    skippedRegions: skipped,
    elapsedMs: sw.elapsedMilliseconds,
    labels: pats.keys.toList(),
  );
}

void _findPattern(List<MemoryHit> hits, String label, Uint8List pat,
    Uint8List data, int base) {
  if (pat.isEmpty || data.length < pat.length) return;
  const maxHitsPerPattern = 16;
  var found = 0;
  final first = pat[0];
  final stop = data.length - pat.length;
  for (var i = 0; i <= stop && found < maxHitsPerPattern; i++) {
    if (data[i] != first) continue;
    var match = true;
    for (var j = 1; j < pat.length; j++) {
      if (data[i + j] != pat[j]) {
        match = false;
        break;
      }
    }
    if (!match) continue;
    final ctxStart = i > 24 ? i - 24 : 0;
    final ctxEnd =
        (i + pat.length + 24) > data.length ? data.length : i + pat.length + 24;
    hits.add(MemoryHit(label, base + i,
        Uint8List.fromList(data.sublist(ctxStart, ctxEnd))));
    found++;
    i += pat.length - 1;
  }
}

/// 可取消、带进度的扫描会话。
class MemoryScanSession {
  MemoryScanSession(this.result, this.cancel);
  final Future<MemoryScanResult> result;
  final void Function() cancel;
}

class _ScanRequest {
  _ScanRequest(this.progress, this.cancel, this.patterns,
      this.maxScanBytes, this.maxRegionBytes, this.budgetMs);
  final SendPort progress;
  final SendPort cancel;
  final Map<String, Uint8List> patterns;
  final int maxScanBytes;
  final int maxRegionBytes;
  final int budgetMs;
}

/// 启动可取消扫描：onProgress(fraction, scannedBytes)，cancel() 提前终止
/// 并返回已扫描部分的结果（cancelled = true）。
MemoryScanSession startMemoryScan({
  required Map<String, List<int>> patterns,
  int maxScanBytes = 768 << 20,
  int maxRegionBytes = 64 << 20,
  int budgetMs = 4000,
  void Function(double fraction, int scannedBytes)? onProgress,
}) {
  final toMain = ReceivePort();
  final toIso = ReceivePort();
  final completer = Completer<MemoryScanResult>();
  // worker 会把自己的取消口 SendPort 发到 toIso；先握手再可取消
  SendPort? isoCancel;

  toIso.listen((msg) {
    if (msg is SendPort) isoCancel = msg;
  });
  toMain.listen((msg) {
    if (msg is MemoryScanResult) {
      toIso.close();
      toMain.close();
      if (!completer.isCompleted) completer.complete(msg);
    } else if (msg is List && msg.length == 2) {
      onProgress?.call((msg[0] as num).toDouble(), msg[1] as int);
    } else if (msg is _ScanError) {
      // worker 内部异常：向上传播，避免 UI 永远停在「扫描中」
      toIso.close();
      toMain.close();
      if (!completer.isCompleted) completer.completeError(msg.error);
    }
  });

  unawaited(Isolate.spawn(
      _scanEntry,
      _ScanRequest(
          toMain.sendPort,
          toIso.sendPort,
          {
            for (final e in patterns.entries)
              if (e.value.isNotEmpty) e.key: Uint8List.fromList(e.value),
          },
          maxScanBytes,
          maxRegionBytes,
          budgetMs)).then<void>((_) {}, onError: (Object _) {
    if (!completer.isCompleted) {
      completer.completeError(const _ScanError('扫描 isolate 启动失败'));
    }
  }));

  return MemoryScanSession(
    completer.future,
    // 握手完成前取消 = no-op（扫描尚未真正开始）
    () => isoCancel?.send(null),
  );
}

/// worker → main 的异常封装（SendPort 传对象需可跨 isolate）。
class _ScanError implements Exception {
  const _ScanError(this.error);
  final Object error;

  @override
  String toString() => 'scan error: $error';
}

Future<MemoryScanResult> _scanEntry(_ScanRequest req) async {
  final sw = Stopwatch()..start();
  var cancelled = false;
  final cancelRp = ReceivePort();
  req.cancel.send(cancelRp.sendPort);
  cancelRp.listen((_) => cancelled = true);
  final hits = <MemoryHit>[];
  final pats = <String, Uint8List>{
    for (final e in req.patterns.entries)
      if (e.value.isNotEmpty) e.key: e.value,
  };
  var addr = 0x10000;
  var scanned = 0;
  var regions = 0;
  var skipped = 0;
  const mbiSize = 48;

  final mbi = calloc<_MBI>();
  final readPtr = calloc<IntPtr>();
  try {
    while (addr < 0x7FFFFFFEFFFF && scanned < req.maxScanBytes) {
      if (cancelled) break;
      final r = _virtualQueryEx(-1, addr, mbi, mbiSize);
      if (r == 0) break;
      final m = mbi.ref;
      final size = m.regionSize;
      if (size <= 0) break;
      final commit = m.state == _memCommit;
      final priv = m.type == _memPrivate;
      final readable = m.protect == _pageReadwrite ||
          m.protect == _pageExecuteReadwrite;
      final base = m.baseAddress;
      if (commit && priv && readable && size <= req.maxRegionBytes) {
        final buf = calloc<Uint8>(size);
        try {
          if (_readProcessMemory(-1, base, buf, size, readPtr) != 0) {
            final read = readPtr.value;
            if (read > 0) {
              regions++;
              scanned += read;
              final data = Uint8List.fromList(buf.asTypedList(read));
              for (final e in pats.entries) {
                _findPattern(hits, e.key, e.value, data, base);
              }
            }
          } else {
            skipped++;
          }
        } finally {
          calloc.free(buf);
        }
        // 泵一下事件循环，让取消消息有机会被处理
        await Future<void>.delayed(Duration.zero);
      } else if (commit && priv && readable) {
        skipped++;
      }
      addr = base + size;
      if (sw.elapsedMilliseconds > req.budgetMs) break;
    }
    req.progress.send(<dynamic>[scanned / req.maxScanBytes, scanned]);
    req.progress.send(MemoryScanResult(
      hits: hits,
      scannedBytes: scanned,
      regions: regions,
      skippedRegions: skipped,
      elapsedMs: sw.elapsedMilliseconds,
      labels: pats.keys.toList(),
      cancelled: cancelled,
    ));
  } on Object catch (e) {
    // 异常必须上报主 isolate，否则 completer 永不完成
    req.progress.send(_ScanError(e));
  } finally {
    // 关掉取消口，isolate 才能真正退出（否则每个扫描泄漏一个活 isolate）
    cancelRp.close();
    calloc.free(mbi);
    calloc.free(readPtr);
  }
  return MemoryScanResult(
      hits: [], scannedBytes: 0, regions: 0, skippedRegions: 0,
      elapsedMs: 0, labels: const []);
}
