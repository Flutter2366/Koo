import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../core/koo_client.dart' show LoopReport;
import '../core/l10n.dart';
import '../server/mock_server.dart';
import 'anatomy_widgets.dart' show KvRow;
import 'workbench_controller.dart';

class FlowView extends StatefulWidget {
  const FlowView({super.key, required this.controller});
  final WorkbenchController controller;

  @override
  State<FlowView> createState() => _FlowViewState();
}

enum _Side { client, server, wire }

class _FlowNode {
  _FlowNode(this.side, this.title, this.detail, this.us, {this.verify});
  final _Side side;
  final String title;
  final String detail;
  final int? us;
  final List<VerifyStep>? verify;
}

class _FlowViewState extends State<FlowView> {
  int _visible = 0;
  bool _animating = false;
  LoopReport? _builtFrom;
  bool _showVerify = false;

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Timer? _timer;

  List<_FlowNode> _nodes(WorkbenchController c) {
    final r = c.lastReport;
    if (r == null) return const <_FlowNode>[];
    final okCount = r.verifySteps.where((s) => s.ok).length;
    final t = L10n.t;
    return <_FlowNode>[
      _FlowNode(
        _Side.wire,
        '① ${t('注册 · POST /register', '註冊 · POST /register', 'Register · POST /register')}',
        t(
          'jwk（P-256 公钥）+ box 公钥（X25519）→ 服务端绑定 jkt · account ${r.accountId} / device ${r.deviceId}',
          'jwk（P-256 公鑰）+ box 公鑰（X25519）→ 伺服器綁定 jkt · account ${r.accountId} / device ${r.deviceId}',
          'jwk (P-256 pubkey) + box pubkey (X25519) → server binds jkt · account ${r.accountId} / device ${r.deviceId}',
        ),
        null,
      ),
      _FlowNode(
        _Side.client,
        '② ${t('DPoP 签名（ES256 raw r||s）', 'DPoP 簽名（ES256 raw r||s）', 'DPoP sign (ES256 raw r||s)')}',
        t(
          'claims：htm · htu · iat · jti(24B 随机) · bht · ath —— 后台 Isolate 执行，不卡 UI',
          'claims：htm · htu · iat · jti(24B 隨機) · bht · ath —— 後台 Isolate 執行，不卡 UI',
          'claims: htm · htu · iat · jti(24B random) · bht · ath — runs in a background Isolate, UI never blocks',
        ),
        r.steps[1].durationUs,
      ),
      _FlowNode(
        _Side.wire,
        '③ GET /profile',
        'Authorization: DPoP <token> ＋ dpop: <JWT> ＋ x-koo-profile-format: 3',
        r.steps[2].durationUs,
      ),
      _FlowNode(
        _Side.server,
        '④ ${t('零信任验签链', '零信任驗簽鏈', 'Zero-trust verification chain')}',
        t(
          'ES256 验签 · jkt 绑定 · htm/htu · iat±30s · jti 防重放 · bht · ath · format —— $okCount 项通过',
          'ES256 驗簽 · jkt 綁定 · htm/htu · iat±30s · jti 防重放 · bht · ath · format —— $okCount 項通過',
          'ES256 verify · jkt binding · htm/htu · iat±30s · jti replay · bht · ath · format — $okCount passed',
        ),
        null,
        verify: r.verifySteps,
      ),
      _FlowNode(
        _Side.server,
        '⑤ ${t('动静分离下发', '動靜分離下發', 'Split delivery')}',
        t(
          'routing.key 第 ${c.deliveries} 次轮换（32B AES）· SealedBox ${r.sealed.total}B · Rayid 86 字符（nonce12+ct36+tag16）',
          'routing.key 第 ${c.deliveries} 次輪換（32B AES）· SealedBox ${r.sealed.total}B · Rayid 86 字符（nonce12+ct36+tag16）',
          'routing.key rotation #${c.deliveries} (32B AES) · SealedBox ${r.sealed.total}B · Rayid 86 chars (nonce12+ct36+tag16)',
        ),
        null,
      ),
      _FlowNode(
        _Side.wire,
        '⑥ 200 OK',
        t(
          'body {format:3, payload(密封)} · 头 rayid + x-koo-trace(判定链回传)',
          'body {format:3, payload(密封)} · 頭 rayid + x-koo-trace(判定鏈回傳)',
          'body {format:3, payload(sealed)} · headers rayid + x-koo-trace (verify chain)',
        ),
        null,
      ),
      _FlowNode(
        _Side.client,
        '⑦ ${t('SealedBox 解封', 'SealedBox 解封', 'SealedBox open')}',
        t(
          'X25519 + XSalsa20-Poly1305 · 密文 = 明文 + 48 · 明文 ${r.payloadPlainLen}B',
          'X25519 + XSalsa20-Poly1305 · 密文 = 明文 + 48 · 明文 ${r.payloadPlainLen}B',
          'X25519 + XSalsa20-Poly1305 · ct = plain + 48 · plain ${r.payloadPlainLen}B',
        ),
        r.steps[3].durationUs,
      ),
      _FlowNode(
        _Side.client,
        '⑧ routing.key → Rayid GCM',
        t(
          'AES-256-GCM（AAD 标签绑定）· 解出 36B ASCII uuid',
          'AES-256-GCM（AAD 標籤綁定）· 解出 36B ASCII uuid',
          'AES-256-GCM (AAD label binding) · yields 36B ASCII uuid',
        ),
        r.steps[4].durationUs,
      ),
      _FlowNode(
        _Side.client,
        '⑨ ${t('模板 uuid 替换', '模板 uuid 替換', 'Template uuid substitution')}',
        t(
          '${r.substitutionCount} 处占位符 → 真 uuid（全部仅内存，零落盘）',
          '${r.substitutionCount} 處佔位符 → 真 uuid（全部僅記憶體，零落盤）',
          '${r.substitutionCount} placeholders → real uuid (memory only, zero-disk)',
        ),
        r.steps[5].durationUs,
      ),
      if (r.steps.length > 6)
        _FlowNode(
          _Side.client,
          '⑩ ${t('磁盘模板假配置（真 uuid 不落盘）', '磁碟模板假配置（真 uuid 不落盤）', 'Disk template (real uuid never lands)')} ',
          t(
            '写入模板文件并回读校验：磁盘 0 处真 uuid（只含占位符）',
            '寫入模板檔案並回讀校驗：磁碟 0 處真 uuid（只含佔位符）',
            'writes the template file and re-reads it: 0 real uuid on disk',
          ),
          r.steps[6].durationUs,
        ),
    ];
  }

  Future<void> _replay() async {
    if (_animating) return;
    final nodes = _nodes(widget.controller);
    if (nodes.isEmpty) return;
    _timer?.cancel();
    setState(() {
      _animating = true;
      _visible = 0;
    });
    for (var i = 0; i < nodes.length; i++) {
      final us = nodes[i].us;
      final delay = us == null
          ? const Duration(milliseconds: 420)
          : Duration(
              milliseconds: (us / 1000).clamp(260, 900).toDouble().round(),
            );
      await Future<void>.delayed(delay);
      if (!mounted) return;
      setState(() => _visible = i + 1);
    }
    if (mounted) {
      setState(() => _animating = false);
    }
  }

  void _stepOnce() {
    final total = _nodes(widget.controller).length;
    if (_visible < total) {
      setState(() => _visible++);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final r = c.lastReport;
    final nodes = _nodes(c);
    if (_builtFrom != r) {
      _builtFrom = r;
      _visible = nodes.length; // 新报告默认全亮，可点重放
      _timer?.cancel();
      _animating = false;
    }
    final cs = Theme.of(context).colorScheme;
    final dark = Theme.of(context).brightness == Brightness.dark;
    final t = L10n.t;

    final controlsRow = Row(
      children: [
        TextButton.icon(
          onPressed: nodes.isEmpty || _animating ? null : _replay,
          icon: const Icon(Icons.play_circle_outline),
          label: Text(t('按真实耗时重放', '按真實耗時重放', 'Replay with real timings')),
        ),
        const SizedBox(width: 8),
        TextButton.icon(
          onPressed: nodes.isEmpty || _animating ? null : _stepOnce,
          icon: const Icon(Icons.redo),
          label: Text(t('单步 +', '單步 +', 'Step +')),
        ),
        const SizedBox(width: 8),
        Text(
          _animating
              ? t('重放中…', '重放中…', 'Replaying…')
              : t(
                  '已点亮 $_visible/${nodes.length}',
                  '已點亮 $_visible/${nodes.length}',
                  'Lit $_visible/${nodes.length}',
                ),
          style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
        ),
      ],
    );

    final stepsArea = nodes.isEmpty
        ? Card(
            child: Padding(
              padding: const EdgeInsets.all(28),
              child: Column(
                children: [
                  Icon(Icons.bolt, size: 44, color: cs.primary),
                  const SizedBox(height: 10),
                  Text(
                    t(
                      '点击右上角「一键全链路」执行完整协议闭环',
                      '點擊右上角「一鍵全鏈路」執行完整協議閉環',
                      'Click "Run full loop" (top-right) to execute the full protocol loop',
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Register → DPoP sign → Verify → SealedBox → Rayid GCM → uuid',
                    style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
                  ),
                ],
              ),
            ),
          )
        : Column(
            children: [
              for (var i = 0; i < nodes.length; i++)
                _nodeRow(context, nodes[i], i < _visible, dark, cs),
            ],
          );

    final clientCard = _deviceCard(
      context,
      t(
        '客户端 · Flutter Windows',
        '客戶端 · Flutter Windows',
        'Client · Flutter Windows',
      ),
      Icons.desktop_windows,
      cs.primaryContainer,
      onPrimary: cs.onPrimaryContainer,
      lines: [
        t(
          '设备身份：P-256（DPoP）+ X25519（box）',
          '設備身份：P-256（DPoP）+ X25519（box）',
          'Device identity: P-256 (DPoP) + X25519 (box)',
        ),
        t(
          '私钥仅内存 · 退出即销毁（零落盘）',
          '私鑰僅記憶體 · 退出即銷毀（零落盤）',
          'Keys memory-only · destroyed on exit (zero-disk)',
        ),
      ],
    );
    final serverCard = _deviceCard(
      context,
      t('服务端 · 独立进程', '伺服器 · 獨立進程', 'Server · separate process'),
      Icons.dns,
      cs.secondaryContainer,
      onPrimary: cs.onSecondaryContainer,
      lines: [
        '${c.origin} · ${t('离线时自动拉起', '離線時自動拉起', 'auto-started when offline')}',
        t(
          '零信任验签 · 动静分离下发',
          '零信任驗簽 · 動靜分離下發',
          'Zero-trust verify · split delivery',
        ),
      ],
    );

    return LayoutBuilder(
      builder: (context, bc) {
        final wide = bc.maxWidth >= 1100;
        if (!wide) {
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(child: clientCard),
                  const SizedBox(width: 12),
                  Expanded(child: serverCard),
                ],
              ),
              const SizedBox(height: 12),
              controlsRow,
              const SizedBox(height: 4),
              stepsArea,
            ],
          );
        }
        // 宽屏：左步骤流 + 右侧面板（设备卡/控制/本轮结果）
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  flex: 7,
                  child: Column(children: [controlsRow, stepsArea]),
                ),
                const SizedBox(width: 14),
                Expanded(
                  flex: 3,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      clientCard,
                      const SizedBox(height: 10),
                      serverCard,
                      const SizedBox(height: 14),
                      if (r != null) _summaryCard(context, c, r),
                      const SizedBox(height: 14),
                      if (c.stepStats().isNotEmpty) _statsCard(context, c),
                    ],
                  ),
                ),
              ],
            ),
          ],
        );
      },
    );
  }

  Widget _summaryCard(
    BuildContext context,
    WorkbenchController c,
    LoopReport r,
  ) {
    final t = L10n.t;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              t('本轮结果', '本輪結果', 'This run'),
              style: Theme.of(context).textTheme.titleSmall
                  ?.copyWith(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 8),
            KvRow(k: 'uuid', v: r.uuid),
            KvRow(k: t('总耗时', '總耗時', 'Total'), v: '${r.totalUs} µs'),
            KvRow(
              k: t('密封', '密封', 'Sealed'),
              v: '${r.sealed.total}B (${t('明文', '明文', 'plain')} ${r.payloadPlainLen}B)',
            ),
            KvRow(
              k: t('占位替换', '佔位替換', 'Substitution'),
              v: '${r.substitutionCount}',
            ),
            KvRow(
              k: t('判定链', '判定鏈', 'Verify chain'),
              v: '${r.verifySteps.where((s) => s.ok).length}/${r.verifySteps.length} ${t('通过', '通過', 'passed')}',
            ),
          ],
        ),
      ),
    );
  }

  Widget _deviceCard(
    BuildContext context,
    String title,
    IconData icon,
    Color bg, {
    required Color onPrimary,
    required List<String> lines,
  }) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(22),
      ),
      child: Row(
        children: [
          Icon(icon, size: 28, color: onPrimary),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: TextStyle(
                    fontWeight: FontWeight.bold,
                    color: onPrimary,
                  ),
                ),
                for (final l in lines)
                  Text(l, style: TextStyle(fontSize: 11.5, color: onPrimary)),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _nodeRow(
    BuildContext context,
    _FlowNode node,
    bool lit,
    bool dark,
    ColorScheme cs,
  ) {
    final isClient = node.side == _Side.client;
    final isServer = node.side == _Side.server;
    final bg = lit
        ? (isClient
              ? cs.primaryContainer.withValues(alpha: 0.45)
              : isServer
              ? cs.secondaryContainer.withValues(alpha: 0.45)
              : cs.surfaceContainerHighest.withValues(alpha: 0.6))
        : Theme.of(context).cardTheme.color;
    final content = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(
              isClient
                  ? Icons.desktop_windows
                  : isServer
                  ? Icons.dns
                  : Icons.swap_horiz,
              size: 16,
              color: lit ? cs.primary : cs.onSurfaceVariant,
            ),
            const SizedBox(width: 6),
            Expanded(
              child: Text(
                node.title,
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.bold,
                  color: lit
                      ? cs.onSurface
                      : cs.onSurfaceVariant.withValues(alpha: 0.6),
                ),
              ),
            ),
            if (node.us != null)
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                decoration: BoxDecoration(
                  color: cs.tertiaryContainer,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Text(
                  '${node.us} µs',
                  style: TextStyle(
                    fontFamily: 'Consolas',
                    fontSize: 11,
                    color: cs.onTertiaryContainer,
                  ),
                ),
              ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          node.detail,
          style: TextStyle(
            fontFamily: 'Consolas',
            fontSize: 11.5,
            color: lit
                ? cs.onSurfaceVariant
                : cs.onSurfaceVariant.withValues(alpha: 0.5),
          ),
        ),
        if (node.verify != null && node.verify!.isNotEmpty) ...[
          const SizedBox(height: 6),
          InkWell(
            onTap: () => setState(() => _showVerify = !_showVerify),
            borderRadius: BorderRadius.circular(8),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
              child: Text(
                _showVerify ? '▾ 验签判定明细' : '▸ 验签判定明细',
                style: TextStyle(fontSize: 11.5, color: cs.primary),
              ),
            ),
          ),
          if (_showVerify)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Wrap(
                spacing: 6,
                runSpacing: 4,
                children: [
                  for (final s in node.verify!)
                    Tooltip(
                      message: s.detail,
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 3,
                        ),
                        decoration: BoxDecoration(
                          color: s.ok
                              ? cs.primaryContainer.withValues(alpha: 0.7)
                              : cs.errorContainer,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(
                              s.ok ? Icons.check : Icons.close,
                              size: 12,
                              color: s.ok
                                  ? cs.onPrimaryContainer
                                  : cs.onErrorContainer,
                            ),
                            const SizedBox(width: 4),
                            Text(
                              s.name,
                              style: TextStyle(
                                fontSize: 11,
                                color: s.ok
                                    ? cs.onPrimaryContainer
                                    : cs.onErrorContainer,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
            ),
        ],
      ],
    );

    return AnimatedOpacity(
      duration: const Duration(milliseconds: 240),
      opacity: lit ? 1 : 0.28,
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 240),
        margin: const EdgeInsets.only(top: 8),
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(18),
          border: Border.all(
            color: lit
                ? cs.outlineVariant.withValues(alpha: 0.6)
                : Colors.transparent,
          ),
        ),
        child: content,
      ),
    );
  }

  Widget _statsCard(BuildContext context, WorkbenchController c) {
    final t = L10n.t;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              t('耗时统计（本会话）', '耗時統計（本會話）', 'Timing stats (session)'),
              style: Theme.of(context).textTheme.titleSmall
                  ?.copyWith(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 8),
            for (final st in c.stepStats())
              KvRow(
                k: st.name,
                v:
                    '${t('×${st.count}', '×${st.count}', '×${st.count}')} · '
                    '${t('均', '均', 'avg')} ${st.avgUs}µs · '
                    '${t('峰', '峰', 'max')} ${st.maxUs}µs',
              ),
          ],
        ),
      ),
    );
  }
}
