import 'dart:math';

/// 真实载荷结构镜像（内容全合成脱敏）。
///
/// 结构与 fnf自研1.1.0 逆向定案的真实 profile 载荷 1:1：
///   account_id / device_id / offline_until / mihomo_yaml(~模板) /
///   node_access{managed_proxy_count, servers, passwords, blocked_hosts,
///               honeypot_public_hosts, honeypot_public_paths} /
///   routing{key}（尾部，每次响应轮换）
///
/// 仿真要点（对齐真实样本形态）：
///   · managed_proxy_count = 26；mihomo_yaml 内嵌 26 处模板占位 uuid
///     （真实载荷中被替换为真 uuid 的正是这批占位符）
///   · 节点域名形如 `edge.ib<NN>.<region>-<can>.mirror.example.net`
///     （仿真实 edge.ibrNN.csn16-can88.* 形态，TLD 用 RFC 保留域）
///   · 端口取 24101-24211 仿真段；passwords 保持空表（与真实样本一致）
class PayloadBundle {
  PayloadBundle(this.mihomoYaml, this.proxyCount, this.servers);
  final String mihomoYaml;
  final int proxyCount;
  final List<String> servers;
}

const List<String> _regions = <String>[
  'csn16', 'ibr44', 'sea08', 'ngl46', 'hkg12', 'nrt03', 'fra02', 'lax05'
];

String _serverDomain(Random rng) {
  final region = _regions[rng.nextInt(_regions.length)];
  final ib = rng.nextInt(80);
  final can = 10 + rng.nextInt(90);
  return 'edge.ib$ib.$region-can$can.mirror.example.net';
}

int _port(Random rng) => 24101 + rng.nextInt(111); // 24101-24211

PayloadBundle buildPayloadTemplate(String templateUuid) {
  final rng = Random.secure();
  final lines = <String>[
    'port: 7890',
    'socks-port: 7891',
    'allow-lan: false',
    'mode: rule',
    'log-level: info',
    'proxies:',
  ];
  final servers = <String>[];
  final names = <String>[];

  // 26 个托管节点：ss×10 / vmess×6 / trojan×4 / vless×3 / hysteria2×3
  // （与真实载荷的 26 节点规模、混合协议形态对齐；密码/uuid 全部为模板占位）
  for (var i = 0; i < 26; i++) {
    final server = _serverDomain(rng);
    final port = _port(rng);
    final name = 'MANAGED-${(i + 1).toString().padLeft(2, '0')}';
    servers.add(server);
    names.add(name);
    switch (i % 5 == 4
        ? 'hy2'
        : i % 5 == 3
            ? 'vless'
            : i % 5 == 2
                ? 'trojan'
                : i % 5 == 1
                    ? 'vmess'
                    : 'ss') {
      case 'ss':
        final cipher =
            i.isEven ? 'aes-256-gcm' : 'chacha20-ietf-poly1305';
        lines.add("  - {name: '$name', type: ss, server: $server, "
            "port: $port, cipher: $cipher, password: '$templateUuid'}");
        break;
      case 'vmess':
        lines.add("  - {name: '$name', type: vmess, server: $server, "
            "port: $port, uuid: '$templateUuid', alterId: 0, cipher: auto, "
            'tls: true, network: ws, '
            "ws-opts: {path: '/tun', headers: {Host: $server}}}");
        break;
      case 'trojan':
        lines.add("  - {name: '$name', type: trojan, server: $server, "
            "port: $port, password: '$templateUuid', sni: $server, "
            'skip-cert-verify: false}');
        break;
      case 'vless':
        lines.add("  - {name: '$name', type: vless, server: $server, "
            "port: $port, uuid: '$templateUuid', flow: xtls-rprx-vision, "
            'tls: true, servername: $server, '
            "reality-opts: {public-key: '${_synthRealityKey(rng)}', "
            "short-id: '${_synthShortId(rng)}'}}");
        break;
      default:
        lines.add("  - {name: '$name', type: hysteria2, server: $server, "
            'ports: $port-$port, password: \'$templateUuid\', '
            "obfs: salamander, obfs-password: '${_synthShortId(rng)}', "
            'skip-cert-verify: true}');
        break;
    }
  }

  lines
    ..add('proxy-groups:')
    ..add('  - name: PROXY')
    ..add('    type: select')
    ..add('    proxies:');
  for (final n in names) {
    lines.add('      - $n');
  }
  lines
    ..add('rules:')
    ..add('  - DOMAIN-SUFFIX,example.net,PROXY')
    ..add('  - MATCH,PROXY');

  return PayloadBundle(lines.join('\n'), 26, servers);
}

String _synthRealityKey(Random rng) {
  const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-';
  return List.generate(
      43, (_) => alphabet[rng.nextInt(alphabet.length)]).join();
}

String _synthShortId(Random rng) {
  const hex = '0123456789abcdef';
  return List.generate(16, (_) => hex[rng.nextInt(16)]).join();
}
