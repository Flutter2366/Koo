import 'dart:convert';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../core/b64url.dart';
import '../core/koo_client.dart' show LoopReport;
import '../core/l10n.dart';
import '../theme.dart';
import 'anatomy_widgets.dart';
import 'workbench_controller.dart';

/// 全链路单步解剖看板：JWT 三段 / SealedBox / Rayid 12+36+16。
class AnatomyView extends StatefulWidget {
  const AnatomyView({super.key, required this.controller});
  final WorkbenchController controller;

  @override
  State<AnatomyView> createState() => _AnatomyViewState();
}

class _AnatomyViewState extends State<AnatomyView> {
  int? _jwtSel;
  int? _sealedSel;
  int? _rayidSel;

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final r = c.lastReport;
    final cs = Theme.of(context).colorScheme;
    if (r == null) {
      final t = L10n.t;
      return Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(Icons.grid_view, size: 44, color: cs.primary),
            const SizedBox(height: 10),
            Text(t('执行一次全链路后，这里逐字节解剖三件套',
                '執行一次全鏈路後，這裡逐位元組解剖三件套',
                'Run the full loop once, then every byte is dissected here')),
            Text('DPoP JWT · SealedBox · Rayid(12+36+16)',
                style:
                    TextStyle(fontSize: 12, color: cs.onSurfaceVariant)),
          ],
        ),
      );
    }
    final jwt = _jwtCard(context, c);
    final sealed = _sealedCard(context, c);
    final rayid = _rayidCard(context, c);
    return LayoutBuilder(builder: (context, bc) {
      final wide = bc.maxWidth >= 1100;
      if (!wide) {
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            jwt,
            const SizedBox(height: 12),
            sealed,
            const SizedBox(height: 12),
            rayid,
          ],
        );
      }
      // 宽屏双栏：左（JWT + Rayid）/ 右（SealedBox + 载荷预览）
      return ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                child: Column(children: [
                  jwt,
                  const SizedBox(height: 12),
                  rayid,
                ]),
              ),
              const SizedBox(width: 12),
              Expanded(child: sealed),
            ],
          ),
        ],
      );
    });
  }

  Widget _card(BuildContext context, Widget? header, List<Widget> children) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            ?header,
            if (header != null) const SizedBox(height: 10),
            ...children,
          ],
        ),
      ),
    );
  }

  Widget _title(BuildContext context, String text, IconData icon) {
    return Row(
      children: [
        Icon(icon, size: 18, color: Theme.of(context).colorScheme.primary),
        const SizedBox(width: 8),
        Text(text,
            style: Theme.of(context)
                .textTheme
                .titleSmall
                ?.copyWith(fontWeight: FontWeight.bold)),
      ],
    );
  }

  // ---------- ① DPoP JWT ----------
  Widget _jwtCard(BuildContext context, WorkbenchController c) {
    final r = c.lastReport!;
    final cs = Theme.of(context).colorScheme;
    final t = L10n.t;
    final claims = r.jwt.payloadMap;
    return _card(
      context,
      _title(context,
          '① ${t('DPoP 证明 JWT（RFC 9449 · ES256）', 'DPoP 證明 JWT（RFC 9449 · ES256）', 'DPoP proof JWT (RFC 9449 · ES256)')}',
          Icons.key),
      [
        JwtBar(
          h: r.jwt.h,
          p: r.jwt.p,
          sig: r.jwt.sig,
          selected: _jwtSel,
          onSelect: (i) => setState(() => _jwtSel = _jwtSel == i ? null : i),
        ),
        const SizedBox(height: 10),
        if (_jwtSel case final sel?) ...[
          _jwtSegmentDetail(context, r, sel),
          const SizedBox(height: 10),
        ],
        KvRow(k: 'htm', v: '${claims['htm']}'),
        KvRow(k: 'htu', v: '${claims['htu']}'),
        KvRow(
            k: 'iat',
            v: '${claims['iat']}  （±${c.config.iatWindowSeconds}s 时间窗）'),
        KvRow(k: 'jti（一次性）', v: '${claims['jti']}'),
        KvRow(k: 'bht = sha256(body)', v: '${claims['bht']}'),
        KvRow(k: 'ath = sha256(token)', v: '${claims['ath']}'),
        const SizedBox(height: 8),
        Row(children: [
          Text('signature（raw r||s 64B）',
              style: TextStyle(
                  fontFamily: 'Consolas',
                  fontSize: 12,
                  color: cs.onSurfaceVariant)),
          const SizedBox(width: 8),
          RevealText(actual: r.jwt.sig, maskTail: 8),
        ]),
      ],
    );
  }

  Widget _jwtSegmentDetail(BuildContext context, LoopReport r, int seg) {
    final cs = Theme.of(context).colorScheme;
    final dark = Theme.of(context).brightness == Brightness.dark;
    final parts = [r.jwt.h, r.jwt.p, r.jwt.sig];
    final names = ['header', 'payload', 'signature'];
    final lens = [
      utf8.decode(b64uDecode(parts[0])).length,
      utf8.decode(b64uDecode(parts[1])).length,
      64,
    ];
    final decoded = seg == 2
        ? '64B raw（r 32B ‖ s 32B，非 DER）'
        : const JsonEncoder.withIndent('  ')
            .convert(seg == 0 ? r.jwt.headerMap : r.jwt.payloadMap);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: cs.surfaceContainerHighest.withValues(alpha: 0.5),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(
            color: (dark
                    ? KooThemes.jwtSigDark
                    : KooThemes.jwtSigLight)
                .withValues(alpha: 0.4)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            '${names[seg]} 段 · b64url ${parts[seg].length} 字符 · 明文 $lens 字节',
            style: const TextStyle(
                fontFamily: 'Consolas',
                fontSize: 12,
                fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 6),
          SelectableText(
            decoded,
            style: TextStyle(
              fontFamily: 'Consolas',
              fontSize: 11,
              color: cs.onSurfaceVariant,
              height: 1.35,
            ),
          ),
        ],
      ),
    );
  }

  // ---------- ② SealedBox ----------
  Widget _sealedCard(BuildContext context, WorkbenchController c) {
    final r = c.lastReport!;
    final dark = Theme.of(context).brightness == Brightness.dark;
    final segments = <ByteSegment>[
      ByteSegment('epk（临时公钥）', 32, KooThemes.epkLight, KooThemes.epkDark,
          raw: Uint8List.sublistView(r.sealedBytes, 0, 32)),
      ByteSegment('tag（Poly1305）', 16, KooThemes.tagLight, KooThemes.tagDark,
          raw: Uint8List.sublistView(r.sealedBytes, 32, 48)),
      ByteSegment('ciphertext', r.sealed.ct, KooThemes.ctLight, KooThemes.ctDark,
          raw: Uint8List.sublistView(
              r.sealedBytes, 48, r.sealedBytes.length)),
    ];
    final offsets = [0, 32, 48];
    final nodeAccess =
        r.payloadJson['node_access'] as Map<String, dynamic>?;
    final servers = (nodeAccess?['servers'] as List?) ?? const [];
    return _card(
      context,
      _title(context,
          '② ${L10n.t('SealedBox 载荷（X25519 + XSalsa20-Poly1305）', 'SealedBox 載荷（X25519 + XSalsa20-Poly1305）', 'SealedBox payload (X25519 + XSalsa20-Poly1305)')}',
          Icons.enhanced_encryption),
      [
        ByteBar(
          segments: segments,
          selected: _sealedSel,
          onSelect: (i) =>
              setState(() => _sealedSel = _sealedSel == i ? null : i),
        ),
        const SizedBox(height: 10),
        if (_sealedSel != null) ...[
          SegmentDetail(
              segment: segments[_sealedSel!], offset: offsets[_sealedSel!]),
          const SizedBox(height: 10),
        ],
        KvRow(
            k: '布局',
            v: 'epk(32) ‖ tag(16) ‖ ct · 总长 ${r.sealed.total}B = 明文+48'),
        KvRow(k: '载荷明文字段', v: r.payloadJson.keys.join(' · ')),
        KvRow(k: 'managed_proxy_count', v: '${nodeAccess?['managed_proxy_count']}'),
        KvRow(
            k: 'servers[0..1]',
            v: '${servers.take(2).join(' , ')}${servers.length > 2 ? ' …（${servers.length} 个，全部 example.net 合成域）' : ''}'),
        KvRow(k: 'routing.key（尾部）', v: r.routingKey),
        const SizedBox(height: 8),
        Row(children: [
          Text('解封真 uuid',
              style: Theme.of(context).textTheme.labelLarge),
          const SizedBox(width: 8),
          RevealText(actual: r.uuid, maskLead: 8, maskTail: 8),
          const SizedBox(width: 12),
          Text('占位符替换 ${r.substitutionCount} 处',
              style: TextStyle(
                  fontSize: 12, color: Theme.of(context).colorScheme.onSurfaceVariant)),
        ]),
        const SizedBox(height: 10),
        _yamlPreview(context, r.yamlSubstituted, dark),
      ],
    );
  }

  Widget _yamlPreview(BuildContext context, String yaml, bool dark) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      width: double.infinity,
      constraints: const BoxConstraints(maxHeight: 170),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: cs.surfaceContainerHighest.withValues(alpha: 0.45),
        borderRadius: BorderRadius.circular(14),
        border:
            Border.all(color: cs.outlineVariant.withValues(alpha: 0.6)),
      ),
      child: SingleChildScrollView(
        child: SelectableText(
          yaml,
          style: TextStyle(
            fontFamily: 'Consolas',
            fontSize: 11,
            height: 1.35,
            color: cs.onSurface,
          ),
        ),
      ),
    );
  }

  // ---------- ③ Rayid ----------
  Widget _rayidCard(BuildContext context, WorkbenchController c) {
    final r = c.lastReport!;
    final segments = <ByteSegment>[
      ByteSegment('nonce', 12, KooThemes.nonceLight, KooThemes.nonceDark,
          raw: Uint8List.sublistView(r.rayidBytes, 0, 12)),
      ByteSegment('ciphertext（36B ASCII uuid）', 36, KooThemes.ctLight,
          KooThemes.ctDark,
          raw: Uint8List.sublistView(r.rayidBytes, 12, 48)),
      ByteSegment('tag（GCM）', 16, KooThemes.tagLight, KooThemes.tagDark,
          raw: Uint8List.sublistView(r.rayidBytes, 48, 64)),
    ];
    final offsets = [0, 12, 48];
    return _card(
      context,
      _title(context,
          '③ ${L10n.t('Rayid 响应头（AES-256-GCM · 动静分离的“动”）', 'Rayid 回應標頭（AES-256-GCM · 動靜分離的「動」）', 'Rayid response header (AES-256-GCM · the "dynamic" half)')}',
          Icons.route),
      [
        ByteBar(
          segments: segments,
          selected: _rayidSel,
          onSelect: (i) =>
              setState(() => _rayidSel = _rayidSel == i ? null : i),
        ),
        const SizedBox(height: 10),
        if (_rayidSel != null) ...[
          SegmentDetail(
              segment: segments[_rayidSel!], offset: offsets[_rayidSel!]),
          const SizedBox(height: 10),
        ],
        KvRow(k: 'key（routing.key 原始 32B，无 KDF）', v: r.routingKey),
        KvRow(
            k: 'AAD 标签',
            v: '${String.fromCharCodes(c.config.aadBytes)}  （上下文绑定）'),
        KvRow(k: 'rayid 原文（86 字符 b64url）', v: r.rayid.raw),
        const SizedBox(height: 8),
        Row(children: [
          Text(L10n.t('GCM 解出 uuid', 'GCM 解出 uuid', 'GCM-decrypted uuid'),
              style: Theme.of(context).textTheme.labelLarge),
          const SizedBox(width: 8),
          RevealText(actual: r.uuid, maskLead: 8, maskTail: 8),
        ]),
        const SizedBox(height: 6),
        Text(L10n.t(
            '铁律：payload 与 rayid 必须同响应配对（routing.key 每响应轮换，错批必 MAC 失败）',
            '鐵律：payload 與 rayid 必須同回應配對（routing.key 每回應輪換，錯批必 MAC 失敗）',
            'Iron rule: payload & rayid must come from the same response '
            '(routing.key rotates per response; mismatched batches always fail MAC).'),
            style: TextStyle(
                fontSize: 11.5, color: Theme.of(context).colorScheme.onSurfaceVariant)),
      ],
    );
  }
}
