# koo · 信封算法工作台（Flutter Windows PoC）

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
**简体中文** · [English](README_EN.md)

> 现代客户端安全架构的**开源交互式教学参考台**（Windows 桌面端）。
> 完整可视化演练 **DPoP (RFC 9449) 动态签名 + SealedBox 匿名信封 + AES-GCM 载荷剥离**
> 的攻防闭环：本地回环模拟服务端、六视图看板、红蓝对抗一键台。
> **克隆即跑、离线可用、零外部依赖、全脱敏**。
>
> License: **GPL-3.0** · 当前版本见 [CHANGELOG.md](CHANGELOG.md)

## 界面速览

| 流程链路（宽屏双栏 · 实测耗时） | 设置 · 语言 + M3E 配色自选 |
|---|---|
| ![流程链路](docs/shot-flow-light.png) | ![设置](docs/shot-settings.png) |
| **字节解剖**（可点切片 + HEX/SHA-256） | **内存演示**（自检进程明文残留） |
| ![字节解剖](docs/shot-anatomy-light.png) | ![内存演示](docs/shot-memory.png) |
| **字节解剖**（可点切片 + HEX/SHA-256） | **内存演示**（自检进程明文残留） |
| ![字节解剖](docs/shot-anatomy-light.png) | ![内存演示](docs/shot-memory.png) |
| **流程链路 · 深色模式**（跟随系统） | |
| ![深色模式](docs/shot-flow-dark.png) | |


服务端 GUI（实时请求流 + 判定链 + 拦截卡片）：![服务端](docs/shot-server.png)

## 特性一览

### 算法链（1:1 参考实现语义，纯 Dart 实现）
- **DPoP 签名**：ES256（P-256，raw r||s 64B 签名）· claims `htm/htu/iat/jti(24B)/bht/ath`
- **SealedBox 信封**：libsodium 兼容 `crypto_box_seal`（X25519 + XSalsa20-Poly1305，逐字节互验）
- **Rayid 剥离**：12B nonce + 36B ct(ASCII uuid) + 16B tag 的 AES-256-GCM，
  key = 载荷尾部 `routing.key` 原始 32B（每次响应轮换，无 KDF），AAD 标签绑定上下文
- **Vault（模拟 Keystore）**：设备密钥文件的信封保护语义（AES-256-GCM，AAD=文件名，改名即失败）
- **载荷结构镜像真实样本**：mihomo_yaml(26 节点模板占位 uuid) + node_access + routing 尾部，
  内容全合成（域名走 example.net 保留域）

### 五视图工作台（M3 Expressive 配色 · 主题纯跟随系统 · F5 一键全链路）
| 视图 | 内容 |
|---|---|
| **流程链路** | 客户端/服务端双侧节点图：注册 → DPoP 签名 → 零信任验签 → 动静分离下发 → 解封 → uuid，每节点实测 µs 耗时，支持**按真实耗时重放动画**与**单步点亮** |
| **字节解剖** | JWT 三段色条（可点看解码 JSON）、SealedBox epk/tag/ct 切片、Rayid 12+36+16 切片（可点看偏移/HEX/SHA-256 摘要），敏感值按住查看 |
| **服务端视角** | 服务端健康指标（health 探活：会话数/jti 缓存/routing.key 轮换次数）+ 最近请求的**零信任验签判定链**（经 `x-koo-trace` 响应头跨进程回传） |
| **红蓝对抗台** | 一键复现：**重放攻击**（复用 jti → 401 Replay Detected）、**篡改 Rayid tag**（GCM 拒绝零明文）、**篡改 Body 1 字节**（bht 绑定拒绝）、**仅盗用 Token**（缺 DPoP 证明拒收）+ 手动解封试验台（自己改 rayid/key 试）+ Vault 信封演示 |
| **运行日志** | 毫秒时间戳、级别染色、等宽输出（全内存，不落盘） |

### 架构与工程细节
- **服务端/客户端彻底拆分**：mock server 是独立 Dart 进程（`tool/koo_server.dart`，带毫秒级请求日志），客户端纯客户端；加密通信跨进程，判定链经响应头回传渲染
- **零卡顿**：全链路加密（ECDSA/X25519/SealedBox 均为纯 Dart 大数运算）在**后台 Isolate** 执行，UI 线程零阻塞
- **字体**：正文微软雅黑（Latin/中文同字族，粗细一致），Consolas 仅用于数据/十六进制区
- **依赖最新**：pointycastle 4.0.0 / material_ui 1.5.0 / cupertino_icons 2.0.0

### 零落盘（Zero-Disk）
密钥/令牌/uuid 只在内存流转，用后 `fillRange(0)` 覆写；不接 shared_preferences/文件/数据库；日志不打印敏感值。

## 快速开始（双 GUI：服务端 + 客户端，同一个 exe）

### 方式一：下载现成包

到 [Releases](../../releases) 下载 `koo-<版本>-win-x64.zip`，解压后：

```bat
koo.exe --server    :: 先起服务端窗口
koo.exe             :: 再开客户端工作台（或直接在服务端窗口点「启动客户端」）
```

### 方式二：源码运行

```bash
# 依赖：Flutter stable + Windows desktop（VS2022 工具链）
flutter pub get
flutter test              # 36 项测试：固定向量 + 闭环 e2e + 攻击场景 全绿
flutter build windows     # 或 flutter run -d windows（客户端模式）
```

**同一个 exe 双模式**（运行时读命令行参数，无需二次构建）：

```bash
koo.exe --server            # 模拟服务端 GUI：状态卡 + 实时请求流 + 判定链
koo.exe                     # 客户端工作台：六视图 + F5 一键全链路
```

- 服务端 GUI 里有 **[启动客户端]** 按钮：自动拉起客户端窗口并携带
  `--connect 127.0.0.1:端口`（客户端自动填好地址并探活在线）。
- 服务端只做真实服务器的事：**看客户端发来的原始数据**（authorization /
  dpop JWT / body 实时展示）、跑真实零信任判定链——能收就收、该拒就拒，
  攻击请求会以 ⛔ 拦截卡片提示；另有 [重置会话池] 按钮。
- 两者跑在局域网两台机器上也行（客户端地址栏填对端 IP）。

### 客户端六视图

①流程链路（重放动画/单步）②字节解剖（可点切片+HEX/SHA-256）③服务端视角
④红蓝对抗台（重放/篡改×2/盗用 + 手动解封试验台 + Vault 信封演示）
**⑤内存演示**（VirtualQueryEx + ReadProcessMemory 自检进程内存中
uuid/私钥/token 明文残留——真实扫描、诚实呈现命中，纯 Dart 托管堆无法保证
零副本，物理级零残留属 C 核心路线）⑥运行日志

## 测试策略

| 层级 | 内容 | 依赖 |
|---|---|---|
| `test/crypto_self_test.dart` | X25519/HSalsa20/secretbox/SealedBox/Poly1305/AES-GCM/ES256 固定向量（`tool/gen_vectors.py` 用 pynacl+pycryptodome 生成） | 无 |
| `test/dpop_test.dart` | JWT 结构、claim 顺序、验签、篡改拒绝 | 无 |
| `test/loop_e2e_test.dart` | 完整闭环 + 三类攻击 + 重放(含过期 iat 场景) + 426/jkt/错批 MAC | 无 |
| `tool/golden_check.dart` | （可选）外部真实样本黄金验收：真实 box 私钥解真实 payload → routing.key 一致 → GCM 解出真 uuid（26 处交叉验证） | 本机外部工作区 |

## 脱敏声明

仓库内**零真实数据**：协议常量（路由 ID / client key / AAD 标签 / 占位 uuid）全部合成值，
集中在 `lib/core/protocol_config.dart`（构造参数可注入）；节点域名一律 `*.mirror.example.net`；
身份值运行时随机。协议**结构**（claim 集、字节布局、JSON 字段名、头部清单）与参考实现 1:1。

## 目录结构

```
lib/
├─ main.dart / theme.dart        # 入口 + M3 Expressive 三态主题
├─ core/                          # ★ 算法层（无 IO 无 UI 依赖，纯可测）
│  ├─ protocol_config.dart        # 脱敏集中配置
│  ├─ b64url / salsa / poly1305 / x25519 / secretbox / sealedbox
│  ├─ es256 / dpop / rayid / koo_client / wipe / rand
│  ├─ vault.dart                  # 模拟 Keystore 信封（AAD=文件名）
│  ├─ runtime_mode.dart           # ★ 双模式：FFI 读 --server / --connect 参数
│  ├─ loop_runner.dart            # ★ 后台 Isolate 全链路（UI 零卡顿）
│  └─ memory_scanner.dart         # ★ 内存残留自检（VirtualQueryEx FFI）
├─ server/
│  ├─ mock_server.dart            # 回环模拟服务端（验签判定链 + 请求记录捕获）
│  └─ payload_template.dart       # 真实载荷结构镜像（全合成）
└─ ui/
   ├─ app_shell.dart              # NavigationRail 六视图外壳（客户端模式）
   ├─ server_home.dart            # ★ 服务端模式 GUI（--server）：状态/启动客户端/
   │                              #   重置会话池/实时请求流/判定链/拦截卡片
   ├─ flow_view.dart  anatomy_view.dart  server_view.dart
   ├─ attack_lab_view.dart  memory_view.dart  log_view.dart
   ├─ anatomy_widgets.dart  workbench_controller.dart
test/  tool/                      # 测试与工具（tool/koo_server.dart 为无头 CLI 备选）
```

## 路线图

- [x] 红蓝对抗一键台（重放 / 篡改×2 / 仅盗用 Token）
- [x] Vault（模拟 Keystore）信封演示
- [x] 进程内存残留自检仪（VirtualQueryEx + ReadProcessMemory，真实扫描诚实呈现）
- [x] 服务端/客户端双 GUI（同 exe 双模式，服务端可看原始请求 + 启动客户端按钮）
- [ ] crypto_core.dll C 核心（monocypher + CNG），密钥全程指针流转 + SecureZeroMemory
  （届时内存自检应恒 0 命中）
- [ ] 真实服务器只读模式（绝不触碰 refresh 路由）
- [ ] 中英双语白皮书

## 发布流程（维护者）

1. 更新 `CHANGELOG.md`（Keep a Changelog 格式）+ 需要时改 `pubspec.yaml` version
2. `flutter test` 全绿 → `flutter analyze` 0 issue
3. `flutter build windows --release`
4. 打包产物（保持仓库单一文件夹，zip 放仓库外）：
   `tar -a -cf ../koo-<版本>-win-x64.zip -C build/windows/x64/runner/Release .`
5. `git tag -a v<版本> -m "…"` → `git push origin main --tags`
6. GitHub Releases 页（或 `gh release create v<版本> ../koo-<版本>-win-x64.zip`
   ，notes 直接取 CHANGELOG 对应小节）

## License

[GPL-3.0](LICENSE)
