import 'package:material_ui/material_ui.dart';

import '../core/l10n.dart';
import '../core/protocol_config.dart';
import '../ui/theme_settings.dart';
import 'anatomy_widgets.dart';
import 'theme_picker.dart';

/// ⑦ 设置：语言 / 外观（M3E 配色方案自选）+ 关于 + 零落盘声明。
class SettingsView extends StatelessWidget {
  const SettingsView({super.key, this.config = const KooProtocolConfig()});
  final KooProtocolConfig config;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final t = L10n.t;
    return AnimatedBuilder(
      animation: ThemeSettings.instance,
      builder: (context, _) => ListView(
        padding: const EdgeInsets.all(16),
        children: [
          // ---- 语言 ----
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(children: [
                    Icon(Icons.translate, size: 18, color: cs.primary),
                    const SizedBox(width: 8),
                    Text(
                        t('语言', '語言', 'Language'),
                        style: Theme.of(context)
                            .textTheme
                            .titleSmall
                            ?.copyWith(fontWeight: FontWeight.bold)),
                  ]),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final opt in <(String, String)>[
                        ('auto', t('自动（跟随系统）', '自動（跟隨系統）',
                            'Auto (follow system)')),
                        ('zhHans', '简体中文'),
                        ('zhTw', '繁體中文'),
                        ('en', 'English'),
                      ])
                        _langChip(context, opt.$1, opt.$2),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Text(
                      t('默认自动检测系统语言；选择保存在应用内 theme.json',
                          '預設自動偵測系統語言；選擇儲存於應用內 theme.json',
                          'Defaults to system language; the choice is '
                          'stored in the in-app theme.json'),
                      style: TextStyle(
                          fontSize: 11.5, color: cs.onSurfaceVariant)),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          // ---- 外观 ----
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(children: [
                    Icon(Icons.palette_outlined,
                        size: 18, color: cs.primary),
                    const SizedBox(width: 8),
                    Text(
                        t('外观 · M3 Expressive 配色方案',
                            '外觀 · M3 Expressive 配色方案',
                            'Appearance · M3 Expressive color scheme'),
                        style: Theme.of(context)
                            .textTheme
                            .titleSmall
                            ?.copyWith(fontWeight: FontWeight.bold)),
                  ]),
                  const SizedBox(height: 12),
                  const ThemePicker(),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          // ---- 关于 ----
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(children: [
                    Icon(Icons.info_outline, size: 18, color: cs.primary),
                    const SizedBox(width: 8),
                    Text(t('关于', '關於', 'About'),
                        style: Theme.of(context)
                            .textTheme
                            .titleSmall
                            ?.copyWith(fontWeight: FontWeight.bold)),
                  ]),
                  const SizedBox(height: 10),
                  KvRow(
                      k: t('版本', '版本', 'Version'),
                      v: '1.0.0 (2026-12-20)'),
                  KvRow(
                      k: t('许可', '許可', 'License'), v: 'GPL-3.0'),
                  KvRow(
                      k: t('算法验收', '演算法驗收', 'Golden check'),
                      v: t('真实样本黄金验收 PASS · 36 项测试全绿',
                          '真實樣本黃金驗收 PASS · 36 項測試全綠',
                          'Golden PASS on real samples · 36/36 tests')),
                  KvRow(
                      k: t('主题存储', '主題儲存', 'Theme storage'),
                      v: t('应用内 theme.json（仅外观与语言，无敏感数据）',
                          '應用內 theme.json（僅外觀與語言，無敏感資料）',
                          'in-app theme.json (appearance only, no secrets)')),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          // ---- 零落盘声明 ----
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(children: [
                    Icon(Icons.shield_outlined,
                        size: 18, color: cs.primary),
                    const SizedBox(width: 8),
                    Text(
                        t('零落盘声明', '零落盤聲明', 'Zero-Disk statement'),
                        style: Theme.of(context)
                            .textTheme
                            .titleSmall
                            ?.copyWith(fontWeight: FontWeight.bold)),
                  ]),
                  const SizedBox(height: 10),
                  Text(
                    t(
                        '密钥 / 令牌 / uuid / 载荷等**敏感数据全程仅存内存**，'
                        '用后覆写清零，绝不写入磁盘——这是本项目的核心原则。\n\n'
                        '唯一的持久化是外观与语言偏好（theme.json，'
                        '无任何敏感信息），如需彻底零文件可手动删除该文件，'
                        '应用会回退默认配色。',
                        '金鑰 / 權杖 / uuid / 載荷等**敏感資料全程僅存記憶體**，'
                        '用後覆寫清零，絕不寫入磁碟——這是本專案的核心原則。\n\n'
                        '唯一的持久化是外觀與語言偏好（theme.json，'
                        '無任何敏感資訊），如需徹底零檔案可手動刪除該檔案，'
                        '應用會回退預設配色。',
                        'Keys / tokens / uuids / payloads are **memory-only** '
                        'and wiped after use — never written to disk. This is '
                        'the core principle of the project.\n\n'
                        'The only persistence is the appearance & language '
                        'preference (theme.json, contains no secrets). '
                        'Delete that file for a fully zero-file state; '
                        'defaults are restored.'),
                    style: TextStyle(
                        fontSize: 12.5,
                        height: 1.55,
                        color: cs.onSurfaceVariant),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _langChip(BuildContext context, String name, String label) {
    final selected = ThemeSettings.instance.languagePref == name;
    final cs = Theme.of(context).colorScheme;
    return FilterChip(
      selected: selected,
      label: Text(label, style: const TextStyle(fontSize: 12.5)),
      onSelected: (_) {
        ThemeSettings.instance.setLanguage(name);
      },
      checkmarkColor: cs.onPrimaryContainer,
    );
  }
}
