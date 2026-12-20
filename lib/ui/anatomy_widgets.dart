import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../core/dpop.dart' show sha256B64u;
import '../core/l10n.dart';
import '../theme.dart';

/// 左上角身份徽章：明确当前窗口是客户端还是服务端。
class RoleBadge extends StatelessWidget {
  const RoleBadge({
    super.key,
    required this.label,
    required this.icon,
    this.background,
    this.foreground,
  });

  final String label;
  final IconData icon;
  final Color? background;
  final Color? foreground;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final bg = background ?? cs.primaryContainer;
    final fg = foreground ?? cs.onPrimaryContainer;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 14, color: fg),
          const SizedBox(width: 6),
          Text(label,
              style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.bold,
                  color: fg)),
        ],
      ),
    );
  }
}

/// 字节比例解剖条：按字节数分配宽度；可点击查看切片详情。
class ByteBar extends StatelessWidget {
  const ByteBar(
      {super.key,
      required this.segments,
      this.selected,
      this.onSelect,
      this.height = 30});
  final List<ByteSegment> segments;
  final int? selected;
  final ValueChanged<int>? onSelect;
  final double height;

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            for (var i = 0; i < segments.length; i++)
              Expanded(
                flex: segments[i].byteLen,
                child: Tooltip(
                  message:
                      '${segments[i].label} · ${segments[i].byteLen}B',
                  child: InkWell(
                    onTap:
                        onSelect == null ? null : () => onSelect!(i),
                    child: Container(
                      height: height,
                      decoration: BoxDecoration(
                        color: segments[i].colorOf(dark),
                        border: Border.all(
                          color: selected == i
                              ? Theme.of(context).colorScheme.primary
                              : Theme.of(context)
                                  .colorScheme
                                  .surface,
                          width: selected == i ? 3 : 2,
                        ),
                      ),
                      alignment: Alignment.center,
                      child: Text(
                        '${segments[i].byteLen}B',
                        style: const TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.bold,
                          color: Colors.black87,
                        ),
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
        const SizedBox(height: 6),
        Wrap(
          spacing: 12,
          runSpacing: 4,
          children: [
            for (var i = 0; i < segments.length; i++)
              InkWell(
                onTap: onSelect == null ? null : () => onSelect!(i),
                borderRadius: BorderRadius.circular(6),
                child: Padding(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Container(
                          width: 10,
                          height: 10,
                          color: segments[i].colorOf(dark)),
                      const SizedBox(width: 4),
                      Text(
                        segments[i].label +
                            (selected == i ? ' ◂' : ''),
                        style: TextStyle(
                          fontSize: 11.5,
                          fontWeight: selected == i
                              ? FontWeight.bold
                              : FontWeight.normal,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
          ],
        ),
      ],
    );
  }
}

class ByteSegment {
  ByteSegment(this.label, this.byteLen, this.colorLight, this.colorDark,
      {this.raw});
  final String label;
  final int byteLen;
  final Color colorLight;
  final Color colorDark;
  final Uint8List? raw;

  Color colorOf(bool dark) => dark ? colorDark : colorLight;
}

/// 切片详情卡：偏移区间 / 字节数 / HEX / SHA-256 摘要（NFF 式点击查看）。
class SegmentDetail extends StatelessWidget {
  const SegmentDetail({super.key, required this.segment, required this.offset});
  final ByteSegment segment;
  final int offset;

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    final raw = segment.raw;
    final hex = raw == null
        ? '—'
        : _hexPreview(raw, maxBytes: 24);
    final sha = raw == null ? '—' : sha256B64u(raw);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: segment.colorOf(dark).withValues(alpha: dark ? 0.16 : 0.10),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(
            color: segment.colorOf(dark).withValues(alpha: 0.5)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(children: [
            Container(
                width: 12, height: 12,
                color: segment.colorOf(dark)),
            const SizedBox(width: 6),
            Text(
              '${segment.label} · [$offset, ${offset + segment.byteLen}) · ${segment.byteLen}B',
              style: const TextStyle(
                  fontFamily: 'Consolas',
                  fontSize: 12.5,
                  fontWeight: FontWeight.bold),
            ),
          ]),
          const SizedBox(height: 6),
          _mono(context, 'HEX  $hex${(raw != null && raw.length > 24) ? ' …' : ''}'),
          const SizedBox(height: 4),
          _mono(context, 'SHA256(b64u ${t('前', '前', 'first')} 22)  ${sha.substring(0, 22)}…'),
        ],
      ),
    );
  }

  Widget _mono(BuildContext context, String text) {
    return Text(
      text,
      style: TextStyle(
        fontFamily: 'Consolas',
        fontSize: 11.5,
        color: Theme.of(context).colorScheme.onSurfaceVariant,
      ),
    );
  }

  static String _hexPreview(Uint8List bytes, {int maxBytes = 24}) {
    final n = bytes.length < maxBytes ? bytes.length : maxBytes;
    return bytes
        .sublist(0, n)
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
  }
}

/// 敏感值按住查看：按下瞬间显示真值，松开立即回到掩码。
class RevealText extends StatefulWidget {
  const RevealText({
    super.key,
    required this.actual,
    this.maskLead = 4,
    this.maskTail = 4,
    this.mono = true,
  });
  final String actual;
  final int maskLead;
  final int maskTail;
  final bool mono;

  String get masked {
    if (actual.length <= maskLead + maskTail) {
      return '•' * actual.length;
    }
    return '${actual.substring(0, maskLead)}'
        '${'•' * (actual.length - maskLead - maskTail)}'
        '${actual.substring(actual.length - maskTail)}';
  }

  @override
  State<RevealText> createState() => _RevealTextState();
}

class _RevealTextState extends State<RevealText> {
  bool _revealed = false;

  @override
  Widget build(BuildContext context) {
    final style = TextStyle(
      fontFamily: widget.mono ? 'Consolas' : null,
      fontSize: 12.5,
      color: _revealed
          ? Theme.of(context).colorScheme.primary
          : Theme.of(context).colorScheme.onSurfaceVariant,
    );
    return Listener(
      onPointerDown: (_) => setState(() => _revealed = true),
      onPointerUp: (_) => setState(() => _revealed = false),
      onPointerCancel: (_) => setState(() => _revealed = false),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(8),
          border: Border.all(
              color: Theme.of(context).colorScheme.outlineVariant),
        ),
        child: Text(_revealed ? widget.actual : widget.masked,
            style: style),
      ),
    );
  }
}

/// 键值行（代码风格等宽展示）。
class KvRow extends StatelessWidget {
  const KvRow(
      {super.key, required this.k, required this.v, this.reveal = false});
  final String k;
  final String v;
  final bool reveal;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 150,
            child: Text(
              k,
              style: TextStyle(
                fontFamily: 'Consolas',
                fontSize: 12,
                color: Theme.of(context).colorScheme.primary,
              ),
            ),
          ),
          Expanded(
            child: reveal
                ? RevealText(actual: v)
                : SelectableText(v,
                    style: TextStyle(
                      fontFamily: 'Consolas',
                      fontSize: 12.5,
                      color: Theme.of(context).colorScheme.onSurface,
                    )),
          ),
        ],
      ),
    );
  }
}

/// JWT 三段色块条。
class JwtBar extends StatelessWidget {
  const JwtBar(
      {super.key,
      required this.h,
      required this.p,
      required this.sig,
      this.selected,
      this.onSelect});

  final String h;
  final String p;
  final String sig;
  final int? selected;
  final ValueChanged<int>? onSelect;

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    final colors = [
      dark ? KooThemes.jwtHeaderDark : KooThemes.jwtHeaderLight,
      dark ? KooThemes.jwtPayloadDark : KooThemes.jwtPayloadLight,
      dark ? KooThemes.jwtSigDark : KooThemes.jwtSigLight,
    ];
    return Row(
      children: [
        for (var i = 0; i < 3; i++)
          Expanded(
            flex: i == 2 ? 3 : 2,
            child: InkWell(
              onTap: onSelect == null ? null : () => onSelect!(i),
              child: Container(
                height: 24,
                color: colors[i],
                alignment: Alignment.center,
                child: Text(
                  ['header', 'payload', 'signature'][i] +
                      (selected == i ? ' ◂' : ''),
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.bold,
                    color: dark ? Colors.black87 : Colors.white,
                  ),
                ),
              ),
            ),
          ),
      ],
    );
  }
}
