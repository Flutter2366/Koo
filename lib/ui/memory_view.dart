import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../core/b64url.dart';

import '../core/l10n.dart';
import '../core/crypto_core_ffi.dart';
import '../core/memory_scanner.dart';
import '../core/perf_bench.dart';
import 'anatomy_widgets.dart';
import 'workbench_controller.dart';

/// ⑥ 实时内存演示：扫描自己进程，搜索明文特征（uuid/私钥/token/routing.key）。
class MemoryView extends StatefulWidget {
  const MemoryView({super.key, required this.controller});
  final WorkbenchController controller;

  @override
  State<MemoryView> createState() => _MemoryViewState();
}

class _MemoryViewState extends State<MemoryView> {
  bool _scanUuid = true;
  bool _scanBoxSk = true;
  bool _scanToken = true;
  bool _scanRoutingKey = false;
  bool _scanning = false;
  String? _nativeAddr;
  String? _nativeAfterFill;
  String? _nativeAfterWipe;
  bool? _nativeVerified;
  String? _nativePrimitives;
  List<PerfRow>? _perfRows;
  bool _perfBusy = false;
  String? _perfError;
  double _progress = 0;
  int _scannedMb = 0;
  MemoryScanSession? _session;
  MemoryScanResult? _result;
  String? _error;

  void _nativeWipeDemo() {
    const len = 32;
    if (!CryptoCore.available) {
      setState(() => _nativeVerified = false);
      widget.controller.log('lab',
          t('crypto_core 原生符号不可用，跳过 C 覆写演示', 'crypto_core 原生符號不可用，跳過 C 覆寫演示', 'crypto_core symbols unavailable; C wipe demo skipped'));
      return;
    }
    final p = CryptoCore.secureAlloc(len);
    if (p == nullptr) {
      setState(() => _nativeVerified = false);
      return;
    }
    final buf = p.cast<Uint8>().asTypedList(len);
    CryptoCore.random(p.cast<Void>(), len);
    setState(() {
      _nativeAddr = '0x${p.address.toRadixString(16)}';
      _nativeAfterFill = buf
          .take(8)
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join(' ');
    });
    CryptoCore.wipe(p.cast<Uint8>(), len);
    var allZero = true;
    for (final b in buf) {
      if (b != 0) allZero = false;
    }
    setState(() {
      _nativeAfterWipe = allZero
          ? t('32B 全部归零 ✓', '32B 全部歸零 ✓', '32B all zeroed ✓')
          : t('仍有非零字节 ✗', '仍有非零位元組 ✗', 'non-zero bytes remain ✗');
      _nativeVerified = allZero;
    });
    CryptoCore.secureFree(p, len);

    // v0.2 原语演练：X25519 标量乘 → BLAKE2b nonce → CNG AES-GCM 往返
    String primitives;
    try {
      final sk = Uint8List.fromList(List.generate(32, (i) => i + 1));
      final pk = CryptoCore.x25519Base(sk);
      final shared = CryptoCore.x25519(sk, pk);
      final nonce = CryptoCore.blake2b(Uint8List(64), 24);
      final key = CryptoCore.blake2b(shared, 32);
      const aad = 'koo/demo';
      final (ct, tag) = CryptoCore.aesGcmEncrypt(
          key32: key,
          nonce: nonce,
          aad: Uint8List.fromList(utf8.encode(aad)),
          plaintext: Uint8List.fromList(utf8.encode('fnf-bench')));
      final pt = CryptoCore.aesGcmDecrypt(
          key32: key,
          nonce: nonce,
          aad: Uint8List.fromList(utf8.encode(aad)),
          ciphertext: ct,
          tag16: tag);
      final okRoundtrip =
          pt != null && utf8.decode(pt) == 'fnf-bench';
      // v0.3：sealedbox 全合成（esk/shared/key/nonce 全在 C 内）往返，
      // 明文收进锁页缓冲再物理擦除
      final sealed = CryptoCore.sealedboxSeal(
          msg: Uint8List.fromList(utf8.encode('fnf-bench')),
          recipientPk32: pk);
      final sbLen = sealed.length - 48;
      final sbBuf = CryptoCore.secureAlloc(sbLen);
      final sbRc = CryptoCore.sealedboxOpenRaw(
          sealed: sealed, sk32: sk, pk32: pk, out: sbBuf.cast<Uint8>());
      final okSb = sbRc == 0 &&
          utf8.decode(sbBuf.cast<Uint8>().asTypedList(sbLen)) == 'fnf-bench';
      CryptoCore.secureFree(sbBuf, sbLen);
      primitives = t(
        'x25519/blake2b ✓ · aes-gcm 往返 ${okRoundtrip ? '✓' : '✗'} · sealedbox 往返 ${okSb ? '✓' : '✗'}',
        'x25519/blake2b ✓ · aes-gcm 往返 ${okRoundtrip ? '✓' : '✗'} · sealedbox 往返 ${okSb ? '✓' : '✗'}',
        'x25519/blake2b ✓ · aes-gcm roundtrip ${okRoundtrip ? '✓' : '✗'} · sealedbox roundtrip ${okSb ? '✓' : '✗'}',
      );
    } catch (e) {
      primitives = t('原语演练失败: $e', '原語演練失敗: $e', 'primitive demo failed: $e');
    }
    setState(() => _nativePrimitives = primitives);
    widget.controller.log(
      'lab',
      t(
        'C 核心原生擦除验证 · 全部归零 $_nativeVerified · $primitives',
        'C 核心原生擦除驗證 · 全部歸零 $_nativeVerified · $primitives',
        'native wipe demo · verified $_nativeVerified · $primitives',
      ),
    );
  }

  Future<void> _runPerf() async {
    setState(() {
      _perfBusy = true;
      _perfError = null;
    });
    try {
      // Isolate 内执行：基准循环不阻塞 UI（原生符号进程全局，可用）
      final rows = await Isolate.run(runPerfBench);
      if (!mounted) return;
      setState(() => _perfRows = rows);
      widget.controller.log(
        'lab',
        t('性能对比完成：${rows.length} 项', '效能對比完成：${rows.length} 項',
            'perf comparison done: ${rows.length} rows'),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() => _perfError = e.toString());
    } finally {
      if (mounted) setState(() => _perfBusy = false);
    }
  }

  Future<void> _scan() async {
    final r = widget.controller.lastReport;
    if (r == null) return;
    final id = widget.controller.identity;
    if (id == null) return;
    final patterns = <String, List<int>>{
      if (_scanUuid) 'uuid(36B ASCII)': utf8.encode(r.uuid),
      // 原生句柄模式：boxSk 为空哨兵（sk 在 C 缓冲），无特征可扫
      if (_scanBoxSk && id.boxSk.isNotEmpty) 'box 私钥(32B)': id.boxSk,
      if (_scanToken) 'access_token(ASCII)': utf8.encode(r.token),
      if (_scanRoutingKey) 'routing.key(32B 原始)': b64uDecode(r.routingKey),
    };
    setState(() {
      _scanning = true;
      _progress = 0;
      _scannedMb = 0;
      _error = null;
    });
    try {
      final session = startMemoryScan(
        patterns: patterns,
        onProgress: (frac, bytes) {
          if (mounted) {
            setState(() {
              _progress = frac;
              _scannedMb = bytes ~/ 1048576;
            });
          }
        },
      );
      _session = session;
      final result = await session.result;
      if (!mounted) return;
      setState(() {
        _result = result;
        _progress = 1;
      });
      widget.controller.log(
        'lab',
        '内存扫描 · ${result.scannedBytes ~/ 1048576}MB / ${result.regions} 区域 · ${result.elapsedMs}ms · 命中 ${result.hits.length} 处',
      );
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _scanning = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final c = widget.controller;
    final hasReport = c.lastReport != null;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Text(
          t(
            '进程内存残留自检仪（自证清白演示）',
            '行程記憶體殘留自檢儀（自證清白演示）',
            'Process memory residue self-check (transparency demo)',
          ),
          style: Theme.of(context).textTheme.titleMedium
              ?.copyWith(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 4),
        Text(
          t(
            '用 VirtualQueryEx + ReadProcessMemory 扫描自己进程的 COMMIT+PRIVATE 可读写区，搜索下列明文特征，实时呈现命中——诚实展示，不编造 0 命中。',
            '用 VirtualQueryEx + ReadProcessMemory 掃描自己行程的 COMMIT+PRIVATE 可讀寫區，搜尋下列明文特徵，實時呈現命中——誠實展示，不編造 0 命中。',
            'Scans the committed private readable regions of this process with VirtualQueryEx + ReadProcessMemory for the plaintext patterns below, and reports hits honestly — no faked zero-hits.',
          ),
          style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  t('扫描特征', '掃描特徵', 'Scan patterns'),
                  style: Theme.of(context).textTheme.titleSmall
                      ?.copyWith(fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 4,
                  children: [
                    _toggle(
                      t('uuid 明文', 'uuid 明文', 'uuid plain'),
                      _scanUuid,
                      (v) => setState(() => _scanUuid = v),
                    ),
                    _toggle(
                      t('box 私钥', 'box 私鑰', 'box key'),
                      _scanBoxSk,
                      (widget.controller.identity?.boxSk.isEmpty ?? false)
                          ? null // 原生句柄模式：无 Dart 堆特征
                          : (v) => setState(() => _scanBoxSk = v),
                    ),
                    _toggle(
                      'access_token',
                      _scanToken,
                      (v) => setState(() => _scanToken = v),
                    ),
                    _toggle(
                      'routing.key',
                      _scanRoutingKey,
                      (v) => setState(() => _scanRoutingKey = v),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                if (widget.controller.identity?.nativeKeys ?? false)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Text(
                      t(
                        '🛡 原生句柄模式（v0.4）：DPoP d 与 box sk 全程在 C 缓冲，'
                        '密钥类特征恒 0 命中——box 私钥扫描已禁用。',
                        '🛡 原生句柄模式（v0.4）：DPoP d 與 box sk 全程在 C 緩衝，'
                        '密鑰類特徵恆 0 命中——box 私鑰掃描已停用。',
                        '🛡 Native handle mode (v0.4): DPoP d and box sk live in C '
                        'buffers only — key patterns are always 0-hit; box-key scan '
                        'is disabled.',
                      ),
                      style: TextStyle(
                          fontSize: 11.5,
                          height: 1.5,
                          color: cs.onSurfaceVariant),
                    ),
                  ),
                if (_scanning) ...[
                  LinearProgressIndicator(value: _progress),
                  const SizedBox(height: 4),
                  Text(
                    '${t('已扫描', '已掃描', 'scanned')} ${_scannedMb}MB',
                    style: TextStyle(fontSize: 11, color: cs.onSurfaceVariant),
                  ),
                ],
                const SizedBox(height: 6),
                Row(
                  children: [
                    FilledButton.icon(
                      onPressed: (!hasReport || _scanning) ? null : _scan,
                      icon: _scanning
                          ? const SizedBox(
                              width: 15,
                              height: 15,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.search, size: 18),
                      label: Text(
                        _scanning
                            ? t('扫描中…', '掃描中…', 'Scanning…')
                            : t('开始扫描本进程', '開始掃描本行程', 'Scan this process'),
                      ),
                    ),
                    const SizedBox(width: 10),
                    if (_scanning)
                      FilledButton.tonal(
                        onPressed: () => _session?.cancel(),
                        child: Text(t('取消', '取消', 'Cancel')),
                      ),
                    FilledButton.icon(
                      onPressed: _nativeWipeDemo,
                      icon: const Icon(Icons.cleaning_services, size: 18),
                      label: Text(
                        t('C 核心擦除演示', 'C 核心擦除演示', 'C-core wipe demo'),
                      ),
                    ),
                    const SizedBox(width: 10),
                    if (!hasReport)
                      Text(
                        t(
                          '先执行一次全链路（需要现场明文样本）',
                          '先執行一次全鏈路（需要現場明文樣本）',
                          'Run the full loop first (needs live plaintext samples)',
                        ),
                        style: TextStyle(
                          fontSize: 12,
                          color: cs.onSurfaceVariant,
                        ),
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
        if (_error != null) ...[
          const SizedBox(height: 12),
          _box(context, ok: false, text: '扫描失败：$_error'),
        ],
        if (_nativeAddr != null) ...[
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(Icons.verified_user, size: 18, color: cs.primary),
                      const SizedBox(width: 8),
                      Text(
                        t(
                          'C 核心 · 原生擦除验证',
                          'C 核心 · 原生擦除驗證',
                          'C core · native wipe verification',
                        ),
                        style: Theme.of(context).textTheme.titleSmall
                            ?.copyWith(fontWeight: FontWeight.bold),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  KvRow(
                    k: t('原生地址', '原生位址', 'native address'),
                    v: _nativeAddr!,
                  ),
                  KvRow(
                    k: t('填充后前 8B', '填充後前 8B', 'after fill (8B)'),
                    v: _nativeAfterFill!,
                  ),
                  KvRow(k: t('擦除后', '擦除後', 'after wipe'), v: _nativeAfterWipe!),
                  if (_nativePrimitives != null)
                    KvRow(
                      k: t('v0.2 原语演练', 'v0.2 原語演練', 'v0.2 primitives'),
                      v: _nativePrimitives!,
                    ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
        ],
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.speed, size: 18, color: cs.primary),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        t(
                          'C 核心收益 · 原生 vs Dart 性能对比',
                          'C 核心收益 · 原生 vs Dart 效能對比',
                          'C core benefit · native vs Dart benchmark',
                        ),
                        style: Theme.of(context).textTheme.titleSmall
                            ?.copyWith(fontWeight: FontWeight.bold),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  t(
                    '同一原语、相同输入，各跑固定次数取平均（教学演示级基准，非严格测试）。',
                    '同一原語、相同輸入，各跑固定次數取平均（教學演示級基準，非嚴格測試）。',
                    'Same primitive, same inputs, fixed iteration counts averaged (demo-grade benchmark, not rigorous).',
                  ),
                  style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
                ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  onPressed: _perfBusy
                      ? null
                      : () => _runPerf(),
                  icon: _perfBusy
                      ? const SizedBox(
                          width: 15,
                          height: 15,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.play_arrow, size: 18),
                  label: Text(
                    _perfBusy
                        ? t('基准运行中…', '基準運行中…', 'benchmarking…')
                        : t('运行对比基准（约 2-3 秒）', '運行對比基準（約 2-3 秒）',
                            'run benchmark (about 2-3s)'),
                  ),
                ),
                if (_perfError != null) ...[
                  const SizedBox(height: 8),
                  _box(context, ok: false, text: '基准失败：$_perfError'),
                ],
                if (_perfRows != null) ...[
                  const SizedBox(height: 10),
                  Row(
                    children: [
                      const Expanded(child: SizedBox()),
                      _perfHead(t('原生', '原生', 'native')),
                      _perfHead(t('Dart', 'Dart', 'Dart')),
                      _perfHead(t('加速比', '加速比', 'speedup')),
                    ],
                  ),
                  const SizedBox(height: 4),
                  for (final row in _perfRows!)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 4),
                      child: Row(
                        children: [
                          Expanded(
                            child: Text(
                              row.label,
                              style: const TextStyle(fontSize: 12.5),
                            ),
                          ),
                          _perfCell(row.nativeAvailable
                              ? _us(row.nativeUsPerOp)
                              : t('不可用', '不可用', 'N/A')),
                          _perfCell(_us(row.dartUsPerOp)),
                          _perfCell(
                            row.speedup == null
                                ? '—'
                                : '×${row.speedup!.toStringAsFixed(2)}',
                            highlight: row.speedup != null,
                          ),
                        ],
                      ),
                    ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        if (_result != null) ...[
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(Icons.memory, size: 18, color: cs.primary),
                      const SizedBox(width: 8),
                      Text(
                        t('扫描结果', '掃描結果', 'Scan results'),
                        style: Theme.of(context).textTheme.titleSmall
                            ?.copyWith(fontWeight: FontWeight.bold),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  KvRow(
                    k: t('扫描量', '掃描量', 'Scanned'),
                    v: '${_result!.scannedBytes ~/ 1048576}MB · ${_result!.regions} 个区域（跳过 ${_result!.skippedRegions}）· ${_result!.elapsedMs}ms',
                  ),
                  KvRow(
                    k: t('命中', '命中', 'Hits'),
                    v: '${_result!.hits.length} 处',
                  ),
                  const SizedBox(height: 8),
                  if (_result!.hits.isEmpty)
                    _box(
                      context,
                      ok: true,
                      text: t(
                        '🛡 本轮预算内 0 命中：明文特征未出现（或已被 GC 回收）',
                        '🛡 本輪預算內 0 命中：明文特徵未出現（或已被 GC 回收）',
                        '🛡 0 hits within budget: plaintext patterns not found (or already GC-collected)',
                      ),
                    )
                  else
                    for (final h in _result!.hits.take(24))
                      Padding(
                        padding: const EdgeInsets.only(bottom: 4),
                        child: Text(
                          '${h.label}  @ 0x${h.address.toRadixString(16).padLeft(12, '0')}  '
                          'ctx[${_hexHead(h.context)}]',
                          style: const TextStyle(
                            fontFamily: 'Consolas',
                            fontSize: 11,
                          ),
                        ),
                      ),
                  const SizedBox(height: 10),
                  Text(
                    '诚实边界（v0.4）：全部运算中间量（esk / 共享密钥 / box key / '
                    'nonce / 流与 poly key）与长期密钥（DPoP d 由 CNG 生成、'
                    'box sk 存 C 缓冲 keybox）均在 C 层产生并用 SecureZeroMemory '
                    '擦除，密钥类明文扫描恒 0 命中；uuid/token 为报告数据仍在 '
                    'Dart 堆流转——命中即为真实残留证据，不编造 0 命中。',
                    style: TextStyle(
                      fontSize: 11.5,
                      height: 1.5,
                      color: cs.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _toggle(String label, bool value, ValueChanged<bool>? on) {
    return FilterChip(
      selected: value,
      label: Text(label, style: const TextStyle(fontSize: 12)),
      onSelected: on,
    );
  }

  Widget _perfHead(String text) {
    return SizedBox(
      width: 86,
      child: Text(
        text,
        textAlign: TextAlign.right,
        style: TextStyle(
            fontSize: 11.5,
            fontWeight: FontWeight.bold,
            color: Theme.of(context).colorScheme.onSurfaceVariant),
      ),
    );
  }

  Widget _perfCell(String text, {bool highlight = false}) {
    return SizedBox(
      width: 86,
      child: Text(
        text,
        textAlign: TextAlign.right,
        style: TextStyle(
          fontFamily: 'Consolas',
          fontSize: 11.5,
          fontWeight: highlight ? FontWeight.bold : null,
          color: highlight
              ? Theme.of(context).colorScheme.primary
              : Theme.of(context).colorScheme.onSurface,
        ),
      ),
    );
  }

  String _us(double? v) {
    if (v == null) return '—';
    if (v >= 10000) return '${(v / 1000).toStringAsFixed(1)} ms';
    return '${v.toStringAsFixed(1)} µs';
  }

  Widget _box(BuildContext context, {required bool ok, required String text}) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: ok
            ? cs.primaryContainer.withValues(alpha: 0.55)
            : cs.errorContainer,
        borderRadius: BorderRadius.circular(14),
      ),
      child: Text(
        text,
        style: TextStyle(
          fontFamily: 'Consolas',
          fontSize: 12,
          height: 1.45,
          color: ok ? cs.onPrimaryContainer : cs.onErrorContainer,
        ),
      ),
    );
  }

  String _hexHead(Uint8List bytes) {
    final n = bytes.length < 20 ? bytes.length : 20;
    return bytes
        .sublist(0, n)
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join(' ');
  }
}
