import 'package:material_ui/material_ui.dart';
import '../core/l10n.dart';

import '../server/mock_server.dart';
import 'anatomy_widgets.dart';
import 'workbench_controller.dart';

/// 服务端视角：会话池 / 零信任验签判定链 / 动静分离下发。
class ServerView extends StatelessWidget {
  const ServerView({super.key, required this.controller});
  final WorkbenchController controller;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final steps = controller.currentVerify;

    final statusCard = Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              Icon(Icons.dns, size: 18, color: cs.primary),
              const SizedBox(width: 8),
              Text(t('独立服务端进程 · 内存会话池', '獨立伺服器行程 · 記憶體會話池', 'Standalone server · in-memory session pool'),
                  style: Theme.of(context)
                      .textTheme
                      .titleSmall
                      ?.copyWith(fontWeight: FontWeight.bold)),
              const Spacer(),
              TextButton.icon(
                onPressed: () => controller.pingServer(),
                icon: const Icon(Icons.wifi_find, size: 16),
                label: Text(t('刷新指标', '重新整理指標', 'Refresh metrics')),
              ),
            ]),
            const SizedBox(height: 8),
            KvRow(k: t('地址', '位址', 'Address'),
                v: '${controller.origin}（独立进程 · dart run tool/koo_server.dart）'),
            KvRow(k: t('运行状态', '執行狀態', 'Status'),
                v: controller.serverOk ? t('在线（health 探活正常）', '線上（health 探活正常）', 'online (health OK)') : t('离线/未探活', '離線/未探活', 'offline / not probed')),
            KvRow(k: t('活跃会话', '活躍會話', 'Active sessions'), v: '${controller.sessionCount}'),
            KvRow(k: t('jti 缓存（防重放）', 'jti 快取（防重放）', 'jti cache (anti-replay)'), v: '${controller.seenJtiCount}'),
            KvRow(
                k: t('routing.key 轮换次数', 'routing.key 輪換次數', 'routing.key rotations'),
                v: '${controller.deliveries}'),
            KvRow(
                k: t('本次解出 uuid（动态真值）', '本次解出 uuid（動態真值）', 'Latest unsealed uuid (live value)'),
                v: controller.sessionUuid ?? '—',
                reveal: true),
          ],
        ),
      ),
    );

    final verifyCard = Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              Icon(Icons.verified_user, size: 18, color: cs.primary),
              const SizedBox(width: 8),
              Text(t('零信任验签判定链（最近一次请求）', '零信任驗簽判定鏈（最近一次請求）', 'Zero-trust verification chain (last request)'),
                  style: Theme.of(context)
                      .textTheme
                      .titleSmall
                      ?.copyWith(fontWeight: FontWeight.bold)),
            ]),
            const SizedBox(height: 10),
            if (steps.isEmpty)
              Text(t('执行一次全链路或任一攻击实验后，这里逐条展示服务端判定。', '執行一次全鏈路或任一攻擊實驗後，這裡逐條展示伺服器判定。', 'Run the loop or any attack experiment to see per-step server verdicts here.'),
                  style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant))
            else
              for (var i = 0; i < steps.length; i++)
                _stepTile(context, steps[i], i),
          ],
        ),
      ),
    );

    final splitCard = Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              Icon(Icons.call_split, size: 18, color: cs.primary),
              const SizedBox(width: 8),
              Text(t('动静分离下发', '動靜分離下發', 'Split delivery'),
                  style: Theme.of(context)
                      .textTheme
                      .titleSmall
                      ?.copyWith(fontWeight: FontWeight.bold)),
            ]),
            const SizedBox(height: 10),
            KvRow(k: t('Response Body（静）', 'Response Body（靜）', 'Response body (static)'),
                v: 'SealedBox(客户端 X25519 公钥) 封装的模板载荷 —— 内嵌 26 处占位 uuid，不含任何动态真值'),
            KvRow(k: t('Response Header（动）', 'Response Header（動）', 'Response header (dynamic)'),
                v: 'Rayid = AES-256-GCM(真 uuid)，key = 本响应新生成的 routing.key（每次轮换）'),
            KvRow(k: t('安全语义', '安全語義', 'Security semantics'),
                v: '拿到载荷密文 ≠ 拿到真 uuid；必须同时持有 box 私钥 + 同响应 routing.key 才能还原'),
          ],
        ),
      ),
    );

    return LayoutBuilder(builder: (context, bc) {
      final wide = bc.maxWidth >= 1100;
      if (!wide) {
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            statusCard,
            const SizedBox(height: 12),
            verifyCard,
            const SizedBox(height: 12),
            splitCard,
          ],
        );
      }
      // 宽屏双栏：左（状态 + 动静分离）/ 右（判定链）
      return ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                flex: 5,
                child: Column(children: [
                  statusCard,
                  const SizedBox(height: 12),
                  splitCard,
                ]),
              ),
              const SizedBox(width: 12),
              Expanded(
                flex: 6,
                child: verifyCard,
              ),
            ],
          ),
        ],
      );
    });
  }

  Widget _stepTile(BuildContext context, VerifyStep s, int i) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: s.ok
            ? cs.primaryContainer.withValues(alpha: 0.35)
            : cs.errorContainer.withValues(alpha: 0.7),
        borderRadius: BorderRadius.circular(14),
      ),
      child: Row(
        children: [
          Icon(
            s.ok ? Icons.check_circle : Icons.gpp_bad,
            size: 18,
            color: s.ok ? cs.primary : cs.error,
          ),
          const SizedBox(width: 10),
          Text('${i + 1}. ${s.name}',
              style: const TextStyle(
                  fontSize: 12.5, fontWeight: FontWeight.bold)),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              s.detail,
              style: TextStyle(
                fontFamily: 'Consolas',
                fontSize: 11.5,
                color: cs.onSurfaceVariant,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
