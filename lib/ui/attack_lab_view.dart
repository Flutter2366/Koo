import 'package:material_ui/material_ui.dart';

import '../core/l10n.dart';
import 'dpop_ab_cards.dart';
import 'anatomy_widgets.dart';
import 'workbench_controller.dart';

/// 红蓝对抗一键模拟台 + 手动解封试验台 + Vault（模拟 Keystore）演示。
class AttackLabView extends StatefulWidget {
  const AttackLabView({super.key, required this.controller});
  final WorkbenchController controller;

  @override
  State<AttackLabView> createState() => _AttackLabViewState();
}

class _AttackLabViewState extends State<AttackLabView> {
  AttackResult? _replayRes;
  AttackResult? _tamperTagRes;
  AttackResult? _tamperBodyRes;
  AttackResult? _theftRes;
  AttackResult? _algNoneRes;
  AttackResult? _crvRes;
  AttackResult? _iatRes;
  AttackResult? _lowOrderRes;
  ManualOpenResult? _manualRes;
  VaultDemo? _vaultRes;

  final _rayidCtrl = TextEditingController();
  final _keyCtrl = TextEditingController();

  @override
  void dispose() {
    _rayidCtrl.dispose();
    _keyCtrl.dispose();
    super.dispose();
  }

  bool get _needReport => widget.controller.lastReport == null;

  void _loadLatestSample() {
    final r = widget.controller.lastReport;
    if (r == null) return;
    setState(() {
      _rayidCtrl.text = r.rayid.raw;
      _keyCtrl.text = r.routingKey;
      _manualRes = null;
    });
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final c = widget.controller;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Text(
          L10n.t('红蓝对抗一键模拟台', '紅藍對抗一鍵模擬台', 'Red/Blue Attack Lab'),
          style: Theme.of(context).textTheme.titleMedium
              ?.copyWith(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 4),
        Text(
          L10n.t(
            '八个经典攻击场景一键复现；绿色盾牌 = 防御成功拦截，红色 = 意外。',
            '八個經典攻擊場景一鍵復現；綠色盾牌 = 防禦成功攔截，紅色 = 意外。',
            'Reproduce eight classic attacks in one click; green shield = blocked, red = unexpected.',
          ),
          style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
        ),
        const SizedBox(height: 10),
        _attackCard(
          context,
          icon: Icons.history,
          title: L10n.t(
            '① 重放攻击（Replay Attack）',
            '① 重放攻擊（Replay Attack）',
            '① Replay Attack',
          ),
          desc: L10n.t(
            '原样重发上一条完全合法的 DPoP 请求 —— 服务端应命中 jti 一次性缓存直接拦截。',
            '原樣重發上一條完全合法的 DPoP 請求 —— 伺服器應命中 jti 一次性快取直接攔截。',
            'Re-sends a perfectly valid DPoP request — the server must hit the one-time jti cache and block it.',
          ),
          result: _replayRes,
          onPressed: _needReport
              ? null
              : () async {
                  final res = await c.replayAttack();
                  setState(() => _replayRes = res);
                },
        ),
        _attackCard(
          context,
          icon: Icons.broken_image,
          title: L10n.t(
            '②a 篡改测试 · 翻转 Rayid Tag 1 比特',
            '②a 篡改測試 · 翻轉 Rayid Tag 1 位元',
            '②a Tamper · flip 1 bit of Rayid tag',
          ),
          desc: L10n.t(
            '翻转响应头 tag 的最后一个比特 —— GCM 认证必须失败，零明文输出。',
            '翻轉回應頭 tag 的最後一個位元 —— GCM 認證必須失敗，零明文輸出。',
            'Flips the last bit of the response tag — GCM auth must fail with zero plaintext output.',
          ),
          result: _tamperTagRes,
          onPressed: _needReport
              ? null
              : () {
                  setState(() => _tamperTagRes = c.tamperRayidTag());
                },
        ),
        _attackCard(
          context,
          icon: Icons.edit_note,
          title: L10n.t(
            '②b 篡改测试 · Body 1 字节（bht 绑定）',
            '②b 篡改測試 · Body 1 位元組（bht 綁定）',
            '②b Tamper · 1 byte of body (bht binding)',
          ),
          desc: L10n.t(
            'POST 携带与 bht 声明不一致的 body（改 1 字节）—— 服务端 bht 哈希校验拒绝。',
            'POST 攜帶與 bht 聲明不一致的 body（改 1 位元組）—— 伺服器 bht 雜湊校驗拒絕。',
            'POST carries a body inconsistent with its bht claim (1 byte changed) — server rejects via bht hash check.',
          ),
          result: _tamperBodyRes,
          onPressed: _needReport
              ? null
              : () async {
                  final res = await c.tamperBodyAttack();
                  setState(() => _tamperBodyRes = res);
                },
        ),
        _attackCard(
          context,
          icon: Icons.no_encryption,
          title: L10n.t(
            '③ 仅盗用 Token（Bearer Theft）',
            '③ 僅盜用 Token（Bearer Theft）',
            '③ Bearer-token theft',
          ),
          desc: L10n.t(
            '剥离 DPoP 私钥证明，只携带 access_token 请求 —— 服务端因缺少动态签名直接拒收。',
            '剝離 DPoP 私鑰證明，只攜帶 access_token 請求 —— 伺服器因缺少動態簽名直接拒收。',
            'Strips the DPoP proof and sends only the access_token — server rejects due to missing dynamic signature.',
          ),
          result: _theftRes,
          onPressed: _needReport
              ? null
              : () async {
                  final res = await c.bearerTheftAttack();
                  setState(() => _theftRes = res);
                },
        ),
        _attackCard(
          context,
          icon: Icons.trending_down,
          title: L10n.t(
            '⑤ alg 混淆（alg:none + 空签名）',
            '⑤ alg 混淆（alg:none + 空簽名）',
            '⑤ Algorithm confusion (alg:none + empty signature)',
          ),
          desc: L10n.t(
            '把合法令牌的头部改为 alg:none、签名段清空 —— typ/alg 白名单（仅 ES256）必须拦截。',
            '把合法令牌的頭部改為 alg:none、簽名段清空 —— typ/alg 白名單（僅 ES256）必須攔截。',
            'Rewrites a valid token header to alg:none and clears the signature — the typ/alg whitelist (ES256 only) must block it.',
          ),
          result: _algNoneRes,
          onPressed: _needReport
              ? null
              : () async {
                  final res = await c.algNoneAttack();
                  setState(() => _algNoneRes = res);
                },
        ),
        _attackCard(
          context,
          icon: Icons.label_important,
          title: L10n.t(
            '⑥ 注册伪造 crv（P-384 标签）',
            '⑥ 註冊偽造 crv（P-384 標籤）',
            '⑥ Register with forged crv (P-384 label)',
          ),
          desc: L10n.t(
            '拿合法 P-256 密钥贴 P-384 曲线标签注册 —— crv/kty 钉死校验必须拒绝（防算法混淆）。',
            '拿合法 P-256 密鑰貼 P-384 曲線標籤註冊 —— crv/kty 釘死校驗必須拒絕（防演算法混淆）。',
            'Registers a valid P-256 key labeled as P-384 — the pinned crv/kty check must reject it (anti-confusion).',
          ),
          result: _crvRes,
          onPressed: _needReport
              ? null
              : () async {
                  final res = await c.forgedCrvRegisterAttack();
                  setState(() => _crvRes = res);
                },
        ),
        _attackCard(
          context,
          icon: Icons.schedule,
          title: L10n.t(
            '⑦ iat 时钟漂移（-31s 出窗）',
            '⑦ iat 時鐘漂移（-31s 出窗）',
            '⑦ iat clock skew (-31s out of window)',
          ),
          desc: L10n.t(
            '签名完全合法，仅把 iat 拨回 31 秒 —— ±30s 时间窗必须拒绝，收紧重放窗口。',
            '簽名完全合法，僅把 iat 撥回 31 秒 —— ±30s 時間窗必須拒絕，收緊重放窗口。',
            'A perfectly valid signature with iat wound back 31s — the ±30s window must reject, tightening the replay window.',
          ),
          result: _iatRes,
          onPressed: _needReport
              ? null
              : () async {
                  final res = await c.iatSkewAttack();
                  setState(() => _iatRes = res);
                },
        ),
        _attackCard(
          context,
          icon: Icons.warning_amber,
          title: L10n.t(
            '⑧ 低阶点注册毒化（全零 box 公钥）',
            '⑧ 低階點註冊毒化（全零 box 公鑰）',
            '⑧ Low-order-point registration poisoning (all-zero box key)',
          ),
          desc: L10n.t(
            '用全零 box 公钥注册毒化会话 —— 服务端必须在注册时拒绝，而不是等到封装 SealedBox 时炸掉。',
            '用全零 box 公鑰註冊毒化會話 —— 伺服器必須在註冊時拒絕，而不是等到封裝 SealedBox 時炸掉。',
            'Registers an all-zero box key to poison the session — the server must reject at registration, not explode later at SealedBox time.',
          ),
          result: _lowOrderRes,
          onPressed: () async {
            // 低阶点攻击只需要注册，不依赖已完成的链路
            final res = await c.lowOrderRegisterAttack();
            setState(() => _lowOrderRes = res);
          },
        ),
        const SizedBox(height: 16),
        Text(
          L10n.t('手动解封试验台', '手動解封試驗台', 'Manual unseal playground'),
          style: Theme.of(context).textTheme.titleMedium
              ?.copyWith(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 4),
        Text(
          L10n.t(
            '把最近一封 rayid 和 routing.key 粘进来自行解封；改动任意一位，认证必失败。',
            '把最近一封 rayid 和 routing.key 貼進來自行解封；改動任意一位，認證必失敗。',
            'Paste the latest rayid and routing.key to unseal yourself; change any character and auth must fail.',
          ),
          style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
        ),
        const SizedBox(height: 10),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _rayidCtrl,
                        style: const TextStyle(
                          fontFamily: 'Consolas',
                          fontSize: 11.5,
                        ),
                        decoration: const InputDecoration(
                          labelText: 'Rayid (86-char b64url)',
                          border: OutlineInputBorder(),
                          isDense: true,
                        ),
                        maxLines: 2,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _keyCtrl,
                        style: const TextStyle(
                          fontFamily: 'Consolas',
                          fontSize: 11.5,
                        ),
                        decoration: const InputDecoration(
                          labelText: 'routing.key (43-char b64url)',
                          border: OutlineInputBorder(),
                          isDense: true,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    IconButton(
                      tooltip: L10n.t(
                        '打乱 key 一位（制造失败样本）',
                        '打亂 key 一位（製造失敗樣本）',
                        'Scramble one key char (make it fail)',
                      ),
                      onPressed: () {
                        final t = _keyCtrl.text;
                        if (t.length < 10) return;
                        final i = t.length ~/ 2;
                        final ch = t[i] == 'A' ? 'B' : 'A';
                        setState(() {
                          _keyCtrl.text =
                              t.substring(0, i) + ch + t.substring(i + 1);
                          _manualRes = null;
                        });
                      },
                      icon: const Icon(Icons.shuffle),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    FilledButton.tonal(
                      onPressed: _needReport ? _loadLatestSample : null,
                      child: Text(
                        L10n.t('载入最新样本', '載入最新樣本', 'Load latest sample'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton(
                      onPressed: () {
                        setState(() {
                          _manualRes = c.manualOpen(
                            _rayidCtrl.text,
                            _keyCtrl.text,
                          );
                        });
                      },
                      child: Text(L10n.t('尝试解封', '嘗試解封', 'Try unseal')),
                    ),
                  ],
                ),
                if (_manualRes != null) ...[
                  const SizedBox(height: 10),
                  _verdictBox(
                    context,
                    ok: _manualRes!.ok,
                    text: _manualRes!.ok
                        ? L10n.t(
                                '解封成功 · uuid = ',
                                '解封成功 · uuid = ',
                                'Unsealed · uuid = ',
                              ) +
                              _manualRes!.message
                        : _manualRes!.message,
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Text(
          L10n.t(
            'Vault · 模拟 Keystore 信封（密钥落“盘”保护语义）',
            'Vault · 模擬 Keystore 信封（金鑰落「盤」保護語義）',
            'Vault · simulated Keystore envelope (key-at-rest semantics)',
          ),
          style: Theme.of(context).textTheme.titleMedium
              ?.copyWith(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 4),
        Text(
          L10n.t(
            '真实客户端把 sig/box 私钥文件用 Keystore 密钥 AES-256-GCM 密封，AAD = 文件名（改名即失败）。这里模拟同款语义。',
            '真實客戶端把 sig/box 私鑰檔案用 Keystore 金鑰 AES-256-GCM 密封，AAD = 檔名（改名即失敗）。這裡模擬同款語義。',
            'The real client seals its sig/box key file with an AES-256-GCM Keystore key, AAD = file name (renaming breaks it). Same semantics simulated here.',
          ),
          style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
        ),
        const SizedBox(height: 10),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                FilledButton.icon(
                  onPressed: () {
                    setState(() => _vaultRes = c.vaultDemo());
                  },
                  icon: const Icon(Icons.lock),
                  label: Text(
                    L10n.t(
                      '密封设备密钥文件 → 解封 → 改名重试',
                      '密封設備金鑰檔案 → 解封 → 改名重試',
                      'Seal key file → open → rename & retry',
                    ),
                  ),
                ),
                if (_vaultRes != null) ...[
                  const SizedBox(height: 10),
                  if (_vaultRes!.error != null)
                    _verdictBox(context, ok: false, text: _vaultRes!.error!)
                  else ...[
                    KvRow(
                      k: L10n.t('文件名（= AAD）', '檔名（= AAD）', 'File name (= AAD)'),
                      v: _vaultRes!.fileName,
                    ),
                    KvRow(
                      k: L10n.t('信封布局', '信封佈局', 'Envelope layout'),
                      v: 'nonce(12) ‖ ct(${_vaultRes!.ctLen}) ‖ tag(16) · 共 ${_vaultRes!.blob.length}B',
                    ),
                    KvRow(
                      k: L10n.t('文件明文', '檔案明文', 'File plaintext'),
                      v: _vaultRes!.plainText,
                    ),
                    const SizedBox(height: 8),
                    _verdictBox(
                      context,
                      ok: _vaultRes!.reopenOk && _vaultRes!.wrongNameFailed,
                      text: _vaultRes!.reopenOk && _vaultRes!.wrongNameFailed
                          ? L10n.t(
                              '同名解封成功；改名后 AAD 不匹配 → 解封失败（上下文绑定生效）',
                              '同名解封成功；改名後 AAD 不匹配 → 解封失敗（上下文綁定生效）',
                              'Same-name open OK; renamed → AAD mismatch → open fails (context binding works)',
                            )
                          : '${L10n.t('异常：reopen=', '異常：reopen=', 'unexpected: reopen=')}${_vaultRes!.reopenOk} wrongNameFailed=${_vaultRes!.wrongNameFailed}',
                    ),
                  ],
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Text(
          L10n.t(
            '自由 DPoP 试验台（字段级体检）',
            '自由 DPoP 試驗台（欄位級體檢）',
            'Free-form DPoP playground (field-level check)',
          ),
          style: Theme.of(context).textTheme.titleMedium
              ?.copyWith(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 8),
        DpopPlaygroundCard(controller: widget.controller),
        const SizedBox(height: 16),
        Text(
          L10n.t(
            'A/B 信封对比（错批配对演示）',
            'A/B 信封對比（錯批配對演示）',
            'A/B envelope compare (wrong-batch demo)',
          ),
          style: Theme.of(context).textTheme.titleMedium
              ?.copyWith(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 8),
        AbCompareCard(controller: widget.controller),
        const SizedBox(height: 8),
      ],
    );
  }

  Widget _attackCard(
    BuildContext context, {
    required IconData icon,
    required String title,
    required String desc,
    required AttackResult? result,
    required VoidCallback? onPressed,
  }) {
    final cs = Theme.of(context).colorScheme;
    return Card(
      margin: const EdgeInsets.only(bottom: 10),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(icon, size: 18, color: cs.primary),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    title,
                    style: const TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ),
                FilledButton.tonal(
                  onPressed: onPressed,
                  child: Text(L10n.t('发射攻击', '發射攻擊', 'Attack')),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              desc,
              style: TextStyle(fontSize: 12, color: cs.onSurfaceVariant),
            ),
            if (result != null) ...[
              const SizedBox(height: 10),
              _verdictBox(
                context,
                ok: result.defended,
                text:
                    '${result.defended ? L10n.t('🛡 防御成功', '🛡 防禦成功', '🛡 Blocked') : L10n.t('⚠ 未拦截', '⚠ 未攔截', '⚠ NOT blocked')} · ${result.verdict}${result.httpStatus != null ? ' · HTTP ${result.httpStatus}' : ''}${result.serverDetail != null ? '\n${L10n.t('服务端判定：', '伺服器判定：', 'Server verdict: ')}${result.serverDetail}' : ''}',
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _verdictBox(
    BuildContext context, {
    required bool ok,
    required String text,
  }) {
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
      child: SelectableText(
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
}
