import 'package:material_ui/material_ui.dart';

import '../core/b64url.dart';
import '../core/dpop_inspector.dart';
import '../core/koo_client.dart';
import '../core/l10n.dart';
import '../core/rayid.dart';
import 'anatomy_widgets.dart';
import 'workbench_controller.dart';

/// 自由 DPoP 试验台：粘贴任意 JWT → 字段级体检报告 →
/// 可用本机身份重签（演示 jkt 绑定语义）→ 可发送到服务端看判定。
class DpopPlaygroundCard extends StatefulWidget {
  const DpopPlaygroundCard({super.key, required this.controller});
  final WorkbenchController controller;

  @override
  State<DpopPlaygroundCard> createState() => _DpopPlaygroundCardState();
}

class _DpopPlaygroundCardState extends State<DpopPlaygroundCard> {
  final _jwtCtrl = TextEditingController();
  List<DpopCheck>? _checks;
  String? _reSigned;
  String? _serverVerdict;

  @override
  void initState() {
    super.initState();
    // 粘贴/输入后立即重建，否则「体检/重签」按钮的禁用态不会刷新
    _jwtCtrl.addListener(_onTextChanged);
  }

  void _onTextChanged() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _jwtCtrl.removeListener(_onTextChanged);
    _jwtCtrl.dispose();
    super.dispose();
  }

  void _inspect() {
    final ins = inspectDpopJwt(_jwtCtrl.text);
    setState(() {
      _checks = ins.checks;
    });
  }

  void _resign() {
    final c = widget.controller;
    final id = c.identity;
    if (id == null) return;
    final ins = inspectDpopJwt(_jwtCtrl.text);
    final claims = <String, dynamic>{...ins.claims};
    final jwt = id
        .dpopSigner(c.config)
        .sign(
          htm: claims['htm'] as String? ?? 'GET',
          htu:
              claims['htu'] as String? ??
              c.config.routeUrl(c.origin, 'profile'),
          accessToken: c.lastReport?.token,
          jtiOverride: claims['jti'] as String?,
        );
    setState(() => _reSigned = jwt);
  }

  Future<void> _sendToServer() async {
    final c = widget.controller;
    final jwt = _reSigned ?? _jwtCtrl.text;
    final token = c.lastReport?.token ?? '';
    final client = KooClient(config: c.config, origin: c.origin);
    try {
      final res = await client.sendProfile(token: token, jwt: jwt);
      if (!mounted) return;
      setState(() => _serverVerdict = 'HTTP ${res.status} · ${res.body}');
    } catch (e) {
      if (!mounted) return;
      setState(() => _serverVerdict = L10n.t(
            '发送失败：服务端不可达（$e）',
            '傳送失敗：伺服器不可達（$e）',
            'send failed: server unreachable ($e)',
          ));
    } finally {
      client.close();
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final t = L10n.t;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              controller: _jwtCtrl,
              maxLines: 3,
              style: const TextStyle(fontFamily: 'Consolas', fontSize: 11),
              decoration: InputDecoration(
                labelText: t(
                  '粘贴 DPoP JWT（三段 b64url）',
                  '貼上 DPoP JWT（三段 b64url）',
                  'Paste a DPoP JWT (3 b64url segments)',
                ),
                border: const OutlineInputBorder(),
                isDense: true,
              ),
            ),
            const SizedBox(height: 10),
            Wrap(
              children: [
                FilledButton.tonal(
                  onPressed: _jwtCtrl.text.isEmpty ? null : () => _inspect(),
                  child: Text(t('字段级体检', '欄位級體檢', 'Inspect fields')),
                ),
                const SizedBox(width: 8),
                FilledButton.tonal(
                  onPressed:
                      (_jwtCtrl.text.isEmpty ||
                          widget.controller.identity == null)
                      ? null
                      : _resign,
                  child: Text(
                    t('用本机身份重签', '用本機身份重簽', 'Re-sign with local identity'),
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton(
                  onPressed: _sendToServer,
                  child: Text(t('发送到服务端', '發送到伺服器', 'Send to server')),
                ),
              ],
            ),
            if (_checks != null) ...[
              const SizedBox(height: 10),
              for (final c in _checks!)
                Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Row(
                    children: [
                      Icon(
                        c.ok ? Icons.check : Icons.close,
                        size: 14,
                        color: c.ok ? cs.primary : cs.error,
                      ),
                      const SizedBox(width: 6),
                      Text(
                        c.name,
                        style: const TextStyle(
                          fontFamily: 'Consolas',
                          fontSize: 11.5,
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          c.detail,
                          style: TextStyle(
                            fontFamily: 'Consolas',
                            fontSize: 11,
                            color: cs.onSurfaceVariant,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
            ],
            if (_reSigned != null) ...[
              const SizedBox(height: 10),
              KvRow(
                k: t('重签 JWT', '重簽 JWT', 're-signed JWT'),
                v: _reSigned!.length > 100
                    ? '${_reSigned!.substring(0, 100)}…'
                    : _reSigned!,
              ),
              const SizedBox(height: 4),
              Text(
                t(
                  '注意：重签后 jwk 变成本机身份——若原 JWT 由其他设备签发，服务端将以 jkt 绑定拒绝（预期教学行为）',
                  '注意：重簽後 jwk 變成本機身份——若原 JWT 由其他設備簽發，伺服器將以 jkt 綁定拒絕（預期教學行為）',
                  'Note: re-signing swaps the jwk to this identity — if the original was signed elsewhere, the server rejects via jkt binding (expected).',
                ),
                style: TextStyle(fontSize: 11, color: cs.onSurfaceVariant),
              ),
            ],
            if (_serverVerdict != null) ...[
              const SizedBox(height: 10),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: _serverVerdict!.contains('200')
                      ? cs.primaryContainer.withValues(alpha: 0.55)
                      : cs.errorContainer,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  _serverVerdict!,
                  style: TextStyle(
                    fontFamily: 'Consolas',
                    fontSize: 11.5,
                    color: _serverVerdict!.contains('200')
                        ? cs.onPrimaryContainer
                        : cs.onErrorContainer,
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// A/B 信封对比：错批 key 解 rayid 必失败（同响应配对则成功）。
class AbCompareCard extends StatelessWidget {
  const AbCompareCard({super.key, required this.controller});
  final WorkbenchController controller;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final t = L10n.t;
    final a = controller.lastReport;
    final b = controller.prevReport;
    if (a == null || b == null) {
      return Card(
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Text(
            t(
              '连续执行两次全链路后，这里并排对比两封信封并演示错批配对失败。',
              '連續執行兩次全鏈路後，這裡並排對比兩封信封並演示錯批配對失敗。',
              'Run the loop twice to compare two envelopes side by side.',
            ),
            style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
          ),
        ),
      );
    }
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            KvRow(k: 'A · uuid', v: a.uuid, reveal: true),
            KvRow(k: 'A · routing.key', v: a.routingKey),
            KvRow(k: 'B · uuid', v: b.uuid, reveal: true),
            KvRow(k: 'B · routing.key', v: b.routingKey),
            const SizedBox(height: 8),
            Wrap(
              children: [
                FilledButton.tonal(
                  onPressed: () {
                    final codec = RayidCodec(controller.config.aadBytes);
                    try {
                      final uuid = codec.open(
                        rayidB64: a.rayid.raw,
                        key32: b64uDecode(a.routingKey),
                      );
                      controller.log(
                        'lab',
                        '${t('正确配对', '正確配對', 'correct pairing')} · A key → A rayid · uuid $uuid',
                      );
                    } on RayidError catch (e) {
                      controller.log('lab', e.toString());
                    }
                  },
                  child: Text(t('✓ 正确配对 A/A', '✓ 正確配對 A/A', '✓ pair A/A')),
                ),
                const SizedBox(width: 8),
                FilledButton.tonal(
                  onPressed: () {
                    final codec = RayidCodec(controller.config.aadBytes);
                    try {
                      codec.open(
                        rayidB64: b.rayid.raw,
                        key32: b64uDecode(a.routingKey),
                      );
                    } on RayidError catch (e) {
                      controller.log(
                        'lab',
                        '${t('错批配对（预期失败）', '錯批配對（預期失敗）', 'wrong-batch pairing (expected fail)')} · ${e.message}',
                      );
                    }
                  },
                  child: Text(t('✗ 错批配对 A→B', '✗ 錯批配對 A→B', '✗ pair A→B')),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              t(
                '结果见运行日志：正确配对解出 uuid；错批必 MAC 失败（routing.key 每响应轮换）',
                '結果見執行日誌：正確配對解出 uuid；錯批必 MAC 失敗（routing.key 每回應輪換）',
                'See logs: correct pairing yields the uuid; wrong batch always fails MAC.',
              ),
              style: TextStyle(fontSize: 11, color: cs.onSurfaceVariant),
            ),
          ],
        ),
      ),
    );
  }
}
