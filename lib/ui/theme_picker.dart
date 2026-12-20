import 'package:material_ui/material_ui.dart';

import '../core/l10n.dart';
import '../ui/theme_settings.dart';

/// M3E 配色方案取色器（参考 Android 17 主题设置交互）：
/// 四档预设圆点 + 色相彩虹滑杆 + 实时预览圆点 + 确定/取消。
/// [onConfirm] 在点「确定」时回调；「取消」恢复传入前的状态。
class ThemePicker extends StatefulWidget {
  const ThemePicker({super.key, this.onConfirm, this.compact = false});

  final VoidCallback? onConfirm;

  /// 紧凑模式（弹窗内）隐藏说明文字
  final bool compact;

  @override
  State<ThemePicker> createState() => _ThemePickerState();
}

class _ThemePickerState extends State<ThemePicker> {
  late DynamicSchemeVariant _variant = ThemeSettings.instance.variant;
  late double _hue = ThemeSettings.instance.hue;

  Color get _seedColor =>
      HSLColor.fromAHSL(1.0, _hue, 0.62, 0.52).toColor();

  void _apply() {
    ThemeSettings.instance.apply(
        newVariant: _variant, newHue: _hue);
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final preview = ColorScheme.fromSeed(
      seedColor: _seedColor,
      brightness: Theme.of(context).brightness,
      dynamicSchemeVariant: _variant,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // ---- 预设四档圆点（中性/柔和/明亮/大胆） ----
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceEvenly,
          children: [
            for (final preset in kooThemePresets)
              _presetDot(context, preset),
          ],
        ),
        const SizedBox(height: 14),
        // ---- 色相彩虹滑杆 ----
        Text(L10n.t('选择色相', '選擇色相', 'Select a color'),
            style: Theme.of(context).textTheme.labelLarge),
        const SizedBox(height: 6),
        SliderTheme(
          data: SliderTheme.of(context).copyWith(
            trackHeight: 14,
            thumbShape:
                const RoundSliderThumbShape(enabledThumbRadius: 10),
            overlayShape:
                const RoundSliderOverlayShape(overlayRadius: 18),
          ),
          child: Slider(
            value: _hue,
            min: 0,
            max: 360,
            onChanged: (v) => setState(() => _hue = v),
            onChangeEnd: (_) => _apply(),
          ),
        ),
        // 彩虹渐变条（视觉参考 Android 17 取色器）
        Container(
          height: 10,
          margin: const EdgeInsets.symmetric(horizontal: 10),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(5),
            gradient: const LinearGradient(colors: [
              Color(0xFFE53935), Color(0xFFFDD835), Color(0xFF43A047),
              Color(0xFF00ACC1), Color(0xFF3949AB), Color(0xFF8E24AA),
              Color(0xFFE53935),
            ]),
          ),
        ),
        const SizedBox(height: 14),
        // ---- 实时预览圆点 ----
        Text(L10n.t('实时预览', '實時預覽', 'Live preview'),
            style: Theme.of(context).textTheme.labelLarge),
        const SizedBox(height: 8),
        Row(
          children: [
            _previewDot(preview.primary, 'primary'),
            _previewDot(preview.secondary, 'secondary'),
            _previewDot(preview.tertiary, 'tertiary'),
            _previewDot(preview.primaryContainer, 'container'),
            _previewDot(preview.error, 'error'),
          ],
        ),
        const SizedBox(height: 14),
        // ---- 确定 / 取消 ----
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            IconButton(
              tooltip: L10n.t('取消（恢复改动前配色）',
                  '取消（恢復改動前配色）', 'Cancel (revert)'),
              onPressed: () {
                setState(() {
                  _variant = ThemeSettings.instance.variant;
                  _hue = ThemeSettings.instance.hue;
                });
              },
              style: IconButton.styleFrom(
                backgroundColor: cs.surfaceContainerHighest,
              ),
              icon: const Icon(Icons.close),
            ),
            const SizedBox(width: 10),
            IconButton(
              tooltip: L10n.t('确定（保存在应用内存储）',
                  '確定（儲存在應用內儲存）',
                  'Confirm (saved to in-app storage)'),
              onPressed: () {
                _apply();
                widget.onConfirm?.call();
                setState(() {});
              },
              style: IconButton.styleFrom(
                backgroundColor: cs.primary,
                foregroundColor: cs.onPrimary,
              ),
              icon: const Icon(Icons.check),
            ),
          ],
        ),
        if (!widget.compact) ...[
          const SizedBox(height: 10),
          Text(
              L10n.t(
                  '配色保存在应用内存储（theme.json，仅外观偏好，无敏感数据）；'
                  '零落盘原则针对密钥/载荷/令牌等敏感数据',
                  '配色儲存在應用內儲存（theme.json，僅外觀偏好，無敏感資料）；'
                      '零落盤原則針對金鑰/載荷/權杖等敏感資料',
                  'Saved to in-app storage (theme.json; appearance only, '
                      'no secrets). Zero-Disk targets keys/payloads/tokens.'),
              style: TextStyle(
                  fontSize: 11.5, color: cs.onSurfaceVariant)),
        ],
      ],
    );
  }

  Widget _presetDot(BuildContext context, ThemePreset preset) {
    final selected = preset.variant == _variant;
    final dotColor = ColorScheme.fromSeed(
      seedColor: _seedColor,
      brightness: Theme.of(context).brightness,
      dynamicSchemeVariant: preset.variant,
    ).primary;
    return InkWell(
      borderRadius: BorderRadius.circular(14),
      onTap: () {
        setState(() => _variant = preset.variant);
        _apply();
      },
      child: Padding(
        padding: const EdgeInsets.all(6),
        child: Column(
          children: [
            Container(
              width: 44,
              height: 44,
              decoration: BoxDecoration(
                color: dotColor,
                shape: BoxShape.circle,
                border: Border.all(
                  color: selected
                      ? Theme.of(context).colorScheme.primary
                      : Colors.transparent,
                  width: 3,
                ),
              ),
              child: selected
                  ? Icon(Icons.check,
                      size: 20,
                      color: Theme.of(context).colorScheme.onPrimary)
                  : null,
            ),
            const SizedBox(height: 4),
            Text(preset.label, style: const TextStyle(fontSize: 11.5)),
          ],
        ),
      ),
    );
  }

  Widget _previewDot(Color color, String label) {
    return Padding(
      padding: const EdgeInsets.only(right: 8),
      child: Column(
        children: [
          Container(
            width: 36,
            height: 36,
            decoration: BoxDecoration(
              color: color,
              shape: BoxShape.circle,
              border: Border.all(
                  color: Theme.of(context)
                      .colorScheme
                      .outlineVariant
                      .withValues(alpha: 0.6)),
            ),
          ),
          const SizedBox(height: 3),
          Text(label, style: const TextStyle(fontSize: 10)),
        ],
      ),
    );
  }
}
