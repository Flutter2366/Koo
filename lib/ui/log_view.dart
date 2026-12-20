import 'package:material_ui/material_ui.dart';

import '../core/l10n.dart';

import 'workbench_controller.dart';

/// 运行日志：毫秒时间戳 · 级别 · 等宽消息（全内存，不落盘）。
class LogView extends StatelessWidget {
  const LogView({super.key, required this.controller});
  final WorkbenchController controller;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final logs = controller.logs.reversed.toList();
    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
          child: Row(children: [
            Icon(Icons.terminal, size: 18, color: cs.primary),
            const SizedBox(width: 8),
            Text(
              '${t('运行日志（', '執行日誌（', 'Logs (')}${logs.length}'
              '${t(' 条 · 仅内存）', ' 條 ·僅記憶體）', ' entries · memory only)')}',
              style: Theme.of(context)
                  .textTheme
                  .titleSmall
                  ?.copyWith(fontWeight: FontWeight.bold),
            ),
            const Spacer(),
            TextButton.icon(
              onPressed: () => controller.clearLogs(),
              icon: const Icon(Icons.delete_outline, size: 16),
              label: Text(t('清空', '清空', 'Clear')),
            ),
          ]),
        ),
        Expanded(
          child: logs.isEmpty
              ? Center(
                  child: Text(t('暂无日志', '暫無日誌', 'No logs yet'),
                      style: TextStyle(color: cs.onSurfaceVariant)))
              : ListView.builder(
                  padding: const EdgeInsets.symmetric(horizontal: 16),
                  itemCount: logs.length,
                  itemBuilder: (context, i) {
                    final e = logs[i];
                    final color = switch (e.level) {
                      'ok' => cs.primary,
                      'err' => cs.error,
                      'srv' => cs.secondary,
                      'lab' => cs.tertiary,
                      _ => cs.onSurfaceVariant,
                    };
                    return Container(
                      margin: const EdgeInsets.only(bottom: 4),
                      padding: const EdgeInsets.symmetric(
                          horizontal: 10, vertical: 6),
                      decoration: BoxDecoration(
                        color: cs.surfaceContainerHighest
                            .withValues(alpha: 0.4),
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(e.ts,
                              style: TextStyle(
                                  fontFamily: 'Consolas',
                                  fontSize: 11,
                                  color: color)),
                          const SizedBox(width: 10),
                          Container(
                            padding: const EdgeInsets.symmetric(
                                horizontal: 6, vertical: 1),
                            decoration: BoxDecoration(
                              color: color.withValues(alpha: 0.15),
                              borderRadius:
                                  BorderRadius.circular(999),
                            ),
                            child: Text(e.level,
                                style: TextStyle(
                                    fontSize: 10, color: color)),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: SelectableText(e.message,
                                style: const TextStyle(
                                    fontFamily: 'Consolas',
                                    fontSize: 11.5,
                                    height: 1.4)),
                          ),
                        ],
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }
}
