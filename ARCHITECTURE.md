# Koo 架构白皮书（PoC 版）

> English edition: [ARCHITECTURE_EN.md](ARCHITECTURE_EN.md)

## 1. 分层架构

```
┌─ 独立进程 A：服务端 CLI（tool/koo_server.dart，纯 Dart）─────┐
│  MockServer（lib/server/）：零信任验签判定链（13 步 trace）   │
│  SealedBox 载荷下发（真实结构镜像）· routing.key 轮换         │
│  Rayid 头 · POST/GET 双方法 · /health 探活                    │
│  HttpServer @ 127.0.0.1:5577（可跨机器）· 毫秒级请求日志      │
└──────────────────────────┬──────────────────────────────────┘
                           │ HTTP（x-koo-trace 头回传判定链）
┌─ 独立进程 B：Flutter Windows 客户端 ─────────┴───────────────┐
│  工作台 UI（lib/ui/，M3 Expressive · 主题纯跟随系统）         │
│  ① 流程链路 ② 字节解剖 ③ 服务端视角 ④ 红蓝对抗台 ⑤ 日志      │
│  共享状态 WorkbenchController（地址/健康/报告/日志/实验）      │
├─────────────────────────────────────────────────────────────┤
│  后台 Isolate：全链路编排（loop_runner.dart）                 │
│  register → DPoP 签名 → profile.fetch → 解封 → 解 Rayid      │
│  （ECDSA/X25519/SealedBox 纯 Dart 大数运算，UI 线程零阻塞）   │
├─────────────────────────────────────────────────────────────┤
│  算法层（lib/core/，无 IO 无 UI 依赖，纯可测）                │
│  ES256 / DPoP JWT / X25519 + XSalsa20-Poly / SealedBox       │
│  AES-GCM / Rayid / Vault(模拟 Keystore) / wipe 清零          │
├─────────────────────────────────────────────────────────────┤
│  C 原生层 crypto_core v0.4（编译进 exe，无独立 DLL）          │
│  VirtualAlloc+VirtualLock 锁页 · SecureZeroMemory 擦除        │
│  monocypher：X25519 / BLAKE2b / Poly1305（恒定时间）          │
│  CNG：AES-GCM / ES256 生成·签名·验签 / 随机数 / SHA-256       │
│  secretbox 全原生 + SealedBox 全合成（中间量不出 C）          │
│  keybox：box sk 存 C 缓冲；DPoP d 由 CNG 生成（从不诞生）     │
│  （原生不可用时自动回退上层 Dart 实现，对拍测试进 CI）         │
└─────────────────────────────────────────────────────────────┘
              零落盘：两侧全程内存态，用后即清
```

## 2. 协议规格（脱敏后的 1:1 结构）

### 2.1 DPoP 请求签名（RFC 9449 语义）

JWT Header（紧凑 JSON，`,`/`:` 无空格，b64url 无 padding）：

```json
{"typ":"dpop+jwt","alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":"…","y":"…"}}
```

Claims：`htm`（HTTP 方法）、`htu`（完整 URL）、`iat`（unix 秒，±30s 窗）、
`jti`（24B 随机 b64u，服务端缓存防重放）、`bht`（sha256(body)，空体=空串哈希）、
`ath`（sha256(access_token ASCII)，有授权时携带）。

签名：ECDSA P-256 + SHA-256，输出 **raw r||s 64 字节**（非 DER）。
Token 与 jwk 指纹绑定（jkt）：换私钥签名 → `session_invalid`。

### 2.2 请求头清单

9 个固定头（platform / user-agent / accept-encoding / accept / client-key /
version / channel / build / arch）+ `authorization: DPoP <token>` +
`dpop: <jwt>`；profile 请求额外 `x-koo-profile-format: 3`（缺失 → **426**）。

### 2.3 format=3 载荷（SealedBox）

libsodium `crypto_box_seal`：`epk(32) || tag(16) || ct`，密文总长 = 明文 + 48。

- 共享密钥：`HSalsa20(X25519(sk, epk), 0^16)`（HSalsa20 输出 z 词直接选取，无 feedforward）
- nonce：`BLAKE2b-24(epk ‖ recipient_pk)`
- 加密体：XSalsa20-Poly1305 secretbox（poly key = 流前 32B）

明文 JSON **镜像真实样本结构**（内容全合成）：`account_id` → `device_id` →
`offline_until` → `mihomo_yaml`（26 节点模板，内嵌 26 处占位 uuid）→
`node_access{managed_proxy_count=26, servers, passwords, blocked_hosts,
honeypot_public_hosts, honeypot_public_paths}` → `routing{key}`
（**必在尾部，每次响应轮换**）。域名形如
`edge.ib<NN>.<region>-<can>.mirror.example.net`（RFC 保留域）。

### 2.4 Rayid 响应头（动静分离）

86 字符 b64url = **64B = nonce(12) + ct(36, ASCII uuid) + tag(16)**。

- 算法：AES-256-GCM，key = `routing.key` b64url 原始 32B（**无 KDF**）
- AAD：协议标签（默认合成值 `koo/profile/3/rayid`）
- **铁律**：payload 与 rayid 必须同响应配对（错批必 MAC 失败）；
  真 uuid 只经 Rayid 下发，绝不出现在载荷明文中

## 3. 加密栈（原生优先，Dart 回退）

### 3.1 C 原生层 crypto_core v0.4（编译进 Koo.exe）

| 能力 | 实现 | 说明 |
|---|---|---|
| X25519 / BLAKE2b / Poly1305 | monocypher（公有领域，恒定时间） | 替换 Dart BigInt 非恒定时间实现 |
| AES-256-GCM | CNG BCrypt（`BCRYPT_CHAIN_MODE_GCM`） | nonce/AAD 任意长度，tag 16B |
| secretbox 全原生 | Salsa20/HSalsa20（自实现）+ monocypher Poly1305 | `crypto_secretbox` 逐字节互验（流偏移：消息前 32B 对应 block0 后半） |
| SealedBox 全合成 | CNG 随机 esk → X25519 → HSalsa20 → BLAKE2b → secretbox | esk/shared/boxkey/nonce 中间量全部 C 内产生并擦除，不出 C |
| ES256 生成 | CNG `BCryptGenerateKeyPair`（dwLength=256 比特） | **d 从不诞生于任何堆**，仅公钥可导出 |
| ES256 签名 | CNG 句柄（import 校验 d↔Q 一致性） | 实测输出 raw r‖s 64B（保留 DER 解析防御分支） |
| ES256 验签 | 公钥 blob 导入 + `BCryptVerifySignature` | 服务端对称路径，与 pointycastle 交叉验证 |
| keybox 句柄箱 | box sk 存 C 缓冲（`koo_keybox_keygen/import`） | 解封走 `koo_sealedbox_open_h`；sk 永不进 Dart 堆（`koo_keybox_sk` 为 vault 演示逃生口） |
| 随机数 / SHA-256 | CNG（`BCryptGenRandom` / BCryptHash） | 系统首选 RNG |
| 安全内存 | `VirtualAlloc` + **`VirtualLock` 锁页** + `SecureZeroMemory` + `VirtualUnlock` | 锁页 best-effort（工作集配额不足时放弃锁但保留擦除） |

加载策略（`lib/core/crypto_core_ffi.dart`）：release 主路径 `DynamicLibrary.process()`
（符号编译进 exe，见 `windows/runner/CMakeLists.txt`）；flutter test 场景退回
`DynamicLibrary.open('crypto_core.dll')`（`windows/crypto_core/build.ps1` 构建产物）。
原生不可用时 SealedBox/Rayid/secretbox/ES256 自动走 3.2 的纯 Dart 路径；
`test/native_core_test.dart` 用 RFC 7748 / libsodium / pycryptodome 向量 +
随机对拍 + pointycastle 交叉验签保证两条路径逐字节一致。

诚实边界（v0.4）：密钥类明文（DPoP d / box sk）全程 C 缓冲，内存自检恒 0 命中；
uuid/token 作为报告数据仍在 Dart 堆流转（命中即真实证据，不编造 0 命中）；
keybox 的 `koo_keybox_sk` 导出口仅用于 vault 信封演示。

### 3.2 纯 Dart 回退栈

| 原语 | 实现 | 兼容性锚点 |
|---|---|---|
| X25519 | RFC 7748 Montgomery ladder（BigInt） | pynacl `crypto_scalarmult` 固定向量 |
| HSalsa20 / Salsa20 | 自实现（20 轮 core） | `crypto_box_beforenm` 等价向量 |
| Poly1305 | BigInt（RFC 8439 §2.5） | RFC 官方向量 + secretbox 向量 |
| secretbox | XSalsa20-Poly1305（tag 前置） | `crypto_secretbox` 逐字节一致 |
| SealedBox | 上述组合（构造按 libsodium） | `crypto_box_seal` 可互解 |
| AES-256-GCM | pointycastle `GCMBlockCipher` | pycryptodome 输出一致 |
| ES256 | pointycastle ECDSA P-256 + DER↔raw | pycryptodome `DSS binary` 互验 |
| SHA-256 / BLAKE2b | pointycastle | 标准向量 |

全部向量由 `tool/gen_vectors.py`（pynacl + pycryptodome，与参考实现同源）
生成并入库 `test/crypto_vectors.dart`，CI 无外部依赖可复现。

## 4. 模拟服务端校验链

```
DPoP 授权头? ──否→ 401 unauthorized
token 在会话池且未过期? ──否→ 401 session_invalid
dpop JWT 三段可解码? ──否→ 401 device_proof_invalid
typ/alg/jwk 合法? ──否→ 401
jwk == 注册时绑定公钥（jkt）? ──否→ 401 session_invalid
ES256 验签通过? ──否→ 401 device_proof_invalid
htm/htu/iat±30s/bht/ath 全对? ──否→ 401
jti 未见过? ──重复→ 401 replay_detected（缓存 FIFO 4096）
profile-format == 3? ──否→ 426 client_update_required
→ 生成 routing.key → SealedBox 封载荷 → Rayid 头下发
```

## 5. 节点方案（合成仿真）

4 套预设：`mixed`（ss+vmess+trojan+vless+hy2+tuic）/ `ss-only` /
`direct-line`（vmess+ws、vless+reality/grpc）/ `udp-set`（hy2 端口跳跃、tuic+quic）。
域名 `edge.ib<NN>.<region>.nodes.example.net`（RFC 保留域），
端口 24000-24600 / 443 段仿真，密码与 uuid 每次服务端启动随机生成。

## 6. 升级路线（PoC → 工程级）

1. **内存自检仪**（已交付）：VirtualQueryEx + ReadProcessMemory 扫描自身进程，
   真实扫描诚实呈现命中（与零落盘原则形成闭环自证）
2. **C 核心 v0.2**（已交付）：VirtualLock 锁页安全内存 + monocypher X25519/BLAKE2b +
   CNG AES-GCM/随机/SHA-256，编译进 exe，原生↔Dart 对拍进 CI
3. **C 核心 v0.3**（已交付）：secretbox / SealedBox 全合成原生（中间量不出 C）+
   ES256 迁 CNG 句柄（d 不可导出）
4. **C 核心 v0.4**（已交付）：长期密钥句柄化——box sk 存 C 缓冲 keybox、
   DPoP d 由 CNG 直接生成（从不诞生），密钥类明文内存自检恒 0 命中；
   ES256 验签迁 CNG

（本项目定位为回环模拟服务端的教学工作台，不接真实服务器，故无「真实只读模式」项。）

已交付：红蓝对抗一键台（重放/篡改 Rayid tag/篡改 Body bht/仅盗用 Token）、
Vault 模拟 Keystore 信封（AAD=文件名绑定）、六视图 M3E 工作台。
