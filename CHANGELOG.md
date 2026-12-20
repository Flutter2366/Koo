## 2.0.1 (2026-12-20)

### 修复
- **jti 防重放竞态**：服务端"先查后记"存在 check-then-act 窗口，并发重放同一 jti 可双双通过；现在验完 jti 立即入缓存（fail-closed，后续校验失败时一并作废）
- **内存扫描取消失效**：cancel() 的取消口握手接反（消息发进了无人监听的端口），点"取消"永远无效；并补上缺失的 cancelled 结果字段、worker 退出端口清理（此前每次扫描泄漏一个存活 isolate）与异常上报（此前 worker 内异常会让 UI 永远停在扫描中）
- **自动拉起的服务端变孤儿**：detached 子进程不随客户端退出；现以 Job Object（KILL_ON_JOB_CLOSE）内核级绑定，点 X/崩溃/被 kill 均随之收割；[启动服务端] 双击不再重复 spawn
- **判定链并发串写**：mock server 每请求状态（判定链/body/耗时）改为请求局部上下文，并发请求互不污染 x-koo-trace 与请求记录
- **会话池无界增长**：过期会话随注册/访问顺手清扫
- **畸形 register body** → 400 bad_request（此前 500 并回显内部异常）；请求体加 1MB 上限（413）
- **KooClient 无超时**：连接超时 3s + 单请求 10s 上限，服务端挂起不再让 F5 永久卡死；临时客户端用完即关
- **SealedBox 互验偏差**：空载荷 48B 信封（libsodium 合法）此前被误拒（长度差一）；新增全零共享密钥（低阶点对端）拒绝（RFC 7748 §6 / libsodium 同语义）
- **AAD 编码隐患**：aadBytes 由 UTF-16 codeUnits 改为 UTF-8（默认 ASCII 标签字节不变，非 ASCII 注入标签不再静默错码）
- **DPoP 体检假阴性**：JWK 坐标现真正校验 P-256 曲线方程（此前任何可解析 x/y 都显示"在曲线上 ✓"）
- **服务端显式端口静默漂移**：客户端自拉起传 --port 被占用时不再悄悄换随机端口（客户端会探活打到别的进程），改为报错
- **runner 最小窗口尺寸未随 DPI 缩放**（860×600 物理像素 → 逻辑尺寸按 scale 缩放）

### 修复（UI）
- 运行日志标题渲染成 `[Instance of 'LogEntry'].length`（缺 `${}`）
- 红蓝对抗台卡片重复渲染两份（自由 DPoP 试验台 + A/B 信封对比各 ×2）
- DPoP 试验台粘贴 JWT 后"体检/重签"按钮不解禁（无重建监听）；发送失败无反馈
- 英文文案 "processs" 拼写

### 新增
- 回归测试 +7（SealedBox 空载荷 48B 互验 / 低阶点拒绝 / 并发 jti 竞态 / 400 畸形体 / 判定链隔离 / 扫描取消握手 / AAD UTF-8），共 43 项全绿

## 2.0.0 (2026-12-20)

### 新增
- crypto_core C 原生层 v0.1（编译进 Koo.exe）：koo_secure_alloc/free（释放前 SecureZeroMemory 物理覆写）、koo_random（CNG）、koo_sha256（CNG）、koo_wipe
- 内存演示新增「C 核心原生擦除验证」：原生层分配 32B 密钥（CNG 随机）→ Dart 只读校验 → C 层物理擦除 → 回读验证归零；原生缓冲区不进 Dart 堆
- Dart FFI 绑定层 lib/core/crypto_core_ffi.dart（进程内符号查找，无独立 DLL）
- 品牌统一：Koo（大写 K）——窗口标题/文档/zip/用户代理；exe 改名 Koo.exe

### 说明
- v0.1 只交付安全内存与哈希/擦除原语；X25519/SealedBox/AES-GCM 原语迁入原生层为 v0.2（现有固定向量与黄金验收直接复用）

## 1.3.0 (2026-12-20)

### 新增
- **自由 DPoP 试验台**：粘贴任意 DPoP JWT → 字段级体检报告（结构/typ/alg/JWK/签名验签/iat/jti/bht/ath 逐项 ✓✗）→ 可用本机身份重签（演示 jkt 绑定）→ 发送服务端看真实判定
- **A/B 信封对比**：连续两轮并排对比（uuid/routing.key 按住查看），一键正确配对与错批配对演示（错批必 MAC 失败）
- **内存演示进度条 + 取消**：扫描进度实时回报（已扫描 MB/百分比），可中途取消
- **深色模式截图**（README 界面速览：亮/暗对照，跟随系统主题）
- README 截图瘦身为亮/暗各一张
## 1.2.0 (2026-12-20)

### 新增
- **CI/CD**（GitHub Actions）：`ci.yml`（analyze+test）、`release.yml`（tag v* 自动构建发版）、`deps.yml`（每周依赖自动升级并开 PR，CI 先行验证）
- **磁盘模板假配置**：客户端自动写入模板配置文件（只含占位 uuid），写后回读校验 **0 处真 uuid**——磁盘可以有"假配置"，真 uuid 信封只在内存（真实应用同款语义）
- **耗时统计聚合**：流程视图右栏新增各步骤 次数/平均/最大（本会话真实测量）
- **日志复制**：一键复制全部运行日志到剪贴板
- **三语 UI**（简体/繁體/English，默认自动检测）+ **设置页**（语言 + M3E 配色自选：4 预设 + 色相滑杆，应用内 theme.json 持久化）+ **服务端 GUI**（实时请求流/判定链/拦截卡片/启动客户端按钮）+ **内存演示**（进程残留自检）

### 修复
- API 路径深度脱敏：`/api/cli/xdd/<opaque-id>` → `/api/koo/v1/<可读路由>`
- F5 全局热键改为 HardwareKeyboard 监听，焦点转移后依然可用
- runner CMake 加 `/utf-8`（GBK 代码页构建失败）；窗口最小尺寸 860×600
- 身份徽章（客户端/服务端）+ 窗口标题按模式区分；应用图标（信封+三色字节条+锁）

### 移除
- 依赖 cupertino_icons（未使用）
# Changelog

本项目的所有显著变更都记录在此文件中。
格式参考 Keep a Changelog；版本遵循语义化版本。

## 1.0.0 (2026-12-20)

首个公开版本：信封算法双 GUI 工作台（Flutter Windows）。

### 算法层（纯 Dart，与参考实现逐字节互验）
- DPoP (RFC 9449) 请求签名：ES256（P-256，raw r||s 64B），claims
  `htm/htu/iat/jti/bht/ath`，紧凑 JSON + b64url
- libsodium 兼容 SealedBox：X25519 + XSalsa20-Poly1305
  （HSalsa20/secretbox 自实现，经 pynacl 固定向量逐字节验证）
- Rayid 响应头编解码：AES-256-GCM（nonce12+ct36+tag16），
  key = 载荷尾部 routing.key 原始 32B，AAD 标签绑定上下文
- Vault（模拟 Keystore）：设备密钥文件信封保护语义（AAD=文件名，改名即失败）
- 算法正确性黄金验收：真实抓包样本（box 私钥 → payload → routing.key →
  GCM → 真 uuid + 26 处交叉验证 + 错批负向量）全部通过

### 双 GUI（同一个 exe，运行时读命令行参数）
- `Koo.exe --server`：模拟服务端 GUI —— 服务状态卡、[启动客户端]
  （自动携带 --connect 拉起客户端窗口）、[重置会话池]、客户端发来的
  原始数据实时流（authorization/dpop JWT/body）、零信任验签判定链
  （能收就收、该拒就拒）、⛔ 拦截卡片提示
- `Koo.exe`：客户端工作台六视图 —— ①流程链路（实测 µs + 按真实耗时
  重放动画/单步点亮）②字节解剖（可点切片 + HEX/SHA-256 摘要）③服务端
  视角（health 指标 + 判定链回传渲染）④红蓝对抗台（重放攻击/篡改 Rayid
  tag/篡改 Body bht/仅盗用 Token 一键复现 + 手动解封试验台 + Vault 信封
  演示）⑤内存演示（VirtualQueryEx + ReadProcessMemory 自检进程明文残留，
  真实扫描诚实呈现命中）⑥运行日志
- F5 = 一键全链路；全链路加密在后台 Isolate 执行（UI 零卡顿）

### 工程与原则
- **真正一键**：直接打开客户端即自动探活，发现服务端离线则自动拉起
  本机服务端窗口（`Koo.exe --server --port`）并等待就绪——单 exe 双开，
  无需手动先起服务端
- **身份可见**：窗口标题与左上角徽章区分「客户端 / 服务端」
  （Koo ▍客户端 · 信封算法工作台 / Koo ▍服务端 · 模拟后端）
- **应用图标**：信封 + 三色字节条（nonce/ct/tag）+ 锁，与字节解剖配色一致
- 零落盘（Zero-Disk）：密钥/令牌/uuid 全程内存态，用后 `fillRange(0)` 覆写，
  不接任何持久化；服务端/客户端两个进程同样全内存
- 全脱敏：仓库零真实数据（协议常量全部合成、域名走 example.net 保留域、
  身份值运行时随机），协议结构与参考实现 1:1；真实样本仅用于本地开发期
  黄金验收（tool/golden_check.dart，仓库外读取）
- 载荷结构镜像真实样本（mihomo_yaml 26 节点模板占位 uuid + node_access +
  routing 尾部）
- M3 Expressive 主题（DynamicSchemeVariant.expressive），纯跟随系统深浅色；
  正文微软雅黑，Consolas 仅用于数据区
- 测试：36 项（libsodium/pycryptodome 固定向量 + DPoP 结构 + 闭环 e2e +
  三类攻击场景），`flutter test` 无外部依赖可复现
- 依赖保持最新：pointycastle 4.0.0 · material_ui 1.5.0 · ffi
