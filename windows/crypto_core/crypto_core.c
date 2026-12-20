// crypto_core v0.3 — 原生安全内存 + 密码学原语层（编译进 Koo.exe，无独立 DLL）
//
// v0.1 交付：
//   koo_secure_alloc / koo_secure_free : VirtualAlloc + VirtualLock 锁页，
//                                        释放前 SecureZeroMemory 物理覆写 + VirtualUnlock
//   koo_wipe                           : 任意缓冲区覆写清零（防优化擦除）
//   koo_random                         : CNG 系统首选随机数
//   koo_sha256                         : CNG SHA-256
// v0.2 新增（monocypher + CNG）：
//   koo_x25519 / koo_x25519_base       : RFC 7748 X25519 标量乘（monocypher，恒定时间）
//   koo_blake2b                        : 可变输出 BLAKE2b（sealed-box nonce 用 24B）
//   koo_shared_is_zero                 : 全零共享密钥判定（低阶点防护）
//   koo_aes_gcm_encrypt/decrypt        : CNG AES-GCM（nonce/AAD 任意长度，tag 固定 16B），
//                                        与 rayid 12B nonce + 36B ct + 16B tag 自定义切片
//                                        及任意 AAD（UTF-8 标签）语义完全兼容
// v0.3 新增（secretbox 全原生 + ES256 CNG）：
//   koo_secretbox_seal/open            : XSalsa20-Poly1305（HSalsa20 子密钥 + Salsa20 流
//                                        + monocypher Poly1305），tag 前置，与 libsodium
//                                        crypto_secretbox 逐字节兼容
//   koo_sealedbox_seal/open            : crypto_box_seal 全合成（CNG 随机 esk → X25519 →
//                                        HSalsa20 → BLAKE2b-24 nonce → secretbox），
//                                        esk/shared/boxkey/nonce 全部 C 内产生并擦除，不出 C
//   koo_es256_import/pub/sign/free     : ES256 CNG 句柄——d 私钥导入 BCrypt 密钥句柄
//                                        （不可导出），签名 SHA-256 + ECDSA → raw r||s 64B
// v0.4 新增（长期密钥句柄化）：
//   koo_es256_generate                 : CNG 生成 P-256 密钥对——d 从不诞生于任何堆
//   koo_keybox_keygen/import/sk/free   : X25519 box 私钥句柄箱（sk 只存 C 缓冲）；
//                                        koo_sealedbox_open_h 以句柄解封——sk 永不进 Dart 堆
//   koo_es256_verify                   : 公钥导入 + CNG 验签（服务端对称路径）
//   约定：组合函数返回 0 = 成功；-1 参数/长度错；-2 全零共享密钥（低阶点）；
//         -3 MAC/tag 校验失败；CNG 函数返回 NTSTATUS（非 0 即失败）；句柄函数 1 = 真
#include <windows.h>
#include <bcrypt.h>
#include <stdlib.h>
#include <string.h>
#include "monocypher.h"

#define KOO_API __declspec(dllexport)

#pragma comment(lib, "bcrypt.lib")

#ifndef STATUS_INVALID_SIGNATURE
#define STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A002L)
#endif

KOO_API void koo_wipe(unsigned char *p, int len) {
  if (p == NULL || len <= 0) return;
  SecureZeroMemory(p, (SIZE_T)len);
}

static SIZE_T koo_page_size(void) {
  static SIZE_T ps = 0;
  if (ps == 0) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    ps = si.dwPageSize ? (SIZE_T)si.dwPageSize : 4096;
  }
  return ps;
}

// 按页向上取整：VirtualLock 以页为粒度，分配与释放两侧用同一 len 计算，
// 得到相同的取整结果（无长度头）。
static SIZE_T koo_round_pages(unsigned long len) {
  SIZE_T ps = koo_page_size();
  SIZE_T n = (SIZE_T)len;
  return (n + ps - 1) / ps * ps;
}

// 锁页安全分配：分配后立即 VirtualLock 钉死在物理 RAM，禁止换出 pagefile.sys。
KOO_API void *koo_secure_alloc(unsigned long len) {
  if (len == 0) return NULL;
  SIZE_T rounded = koo_round_pages(len);
  void *p = VirtualAlloc(NULL, rounded, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (p == NULL) return NULL;
  VirtualLock(p, rounded); // best-effort，失败不回滚（见头注释）
  return p;
}

// 释放前强制覆写 + 解锁（SecureZeroMemory 不被编译器优化掉）。
KOO_API void koo_secure_free(void *p, unsigned long len) {
  if (p == NULL) return;
  SIZE_T rounded = koo_round_pages(len);
  SecureZeroMemory(p, rounded);
  VirtualUnlock(p, rounded); // 未锁成功时返回失败，无害
  VirtualFree(p, 0, MEM_RELEASE);
}

KOO_API long koo_random(void *buf, unsigned long len) {
  if (buf == NULL) return -1;
  return BCryptGenRandom(NULL, (PUCHAR)buf, len,
                         BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

/* SHA-256 内部助手（koo_sha256 与 ES256 签名共用）。返回 NTSTATUS。 */
static long koo_sha256_raw(const unsigned char *in, unsigned long in_len,
                           unsigned char out[32]) {
  BCRYPT_ALG_HANDLE alg = NULL;
  BCRYPT_HASH_HANDLE hash = NULL;
  NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM,
                                            NULL, 0);
  if (st != 0) return (long)st;
  st = BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0);
  if (st != 0) {
    BCryptCloseAlgorithmProvider(alg, 0);
    return (long)st;
  }
  BCryptHashData(hash, (PUCHAR)in, in_len, 0);
  st = BCryptFinishHash(hash, out, 32, 0);
  BCryptDestroyHash(hash);
  BCryptCloseAlgorithmProvider(alg, 0);
  return (long)st;
}

KOO_API long koo_sha256(const unsigned char *in, unsigned long in_len,
                unsigned char out[32]) {
  return koo_sha256_raw(in, in_len, out);
}

// ---- v0.2：monocypher 原语（X25519 / BLAKE2b / 低阶点判定）----

/* X25519 标量乘：out32 = scalar * point（恒定时间，RFC 7748） */
KOO_API int koo_x25519(unsigned char out32[32],
                       const unsigned char scalar[32],
                       const unsigned char point[32]) {
    if (out32 == NULL || scalar == NULL || point == NULL) return -1;
    crypto_x25519(out32, scalar, point);
    return 0;
}

/* 标量基点乘：pk32 = sk * 9 */
KOO_API int koo_x25519_base(unsigned char pk32[32],
                            const unsigned char sk[32]) {
    if (pk32 == NULL || sk == NULL) return -1;
    crypto_x25519_public_key(pk32, sk);
    return 0;
}

/* BLAKE2b（可变输出长度，sealed-box nonce 用 24B） */
KOO_API int koo_blake2b(unsigned char *out, unsigned long out_len,
                        const unsigned char *in, unsigned long in_len) {
    if (out == NULL || out_len == 0 || out_len > 64) return -1;
    if (in == NULL && in_len > 0) return -1;
    crypto_blake2b(out, (size_t)out_len, in, (size_t)in_len);
    return 0;
}

/* 判断共享密钥是否全零（低阶点防护）：1 = 全零 */
KOO_API int koo_shared_is_zero(const unsigned char shared[32]) {
    if (shared == NULL) return -1;
    unsigned char acc = 0;
    for (int i = 0; i < 32; i++) acc |= shared[i];
    return acc == 0;
}

// ---- v0.2：CNG AES-GCM ----

/* nonce/AAD 任意长度，tag 固定 16B。encrypt 时 tag_out 出参；decrypt 时
   tag_in 入参（GCM tag 校验失败返回非零 NTSTATUS）。返回 0 = 成功。 */
static long koo_gcm_crypt(int encrypt,
                          const unsigned char *key, unsigned long key_len,
                          const unsigned char *nonce, unsigned long nonce_len,
                          const unsigned char *aad, unsigned long aad_len,
                          const unsigned char *in, unsigned long in_len,
                          unsigned char *out,
                          const unsigned char *tag_in,
                          unsigned char *tag_out) {
  if (key == NULL || nonce == NULL || nonce_len == 0) return -1;
  if (in_len > 0 && (in == NULL || out == NULL)) return -1;
  if (encrypt && tag_out == NULL) return -1;
  if (!encrypt && tag_in == NULL) return -1;

  BCRYPT_ALG_HANDLE alg = NULL;
  BCRYPT_KEY_HANDLE hkey = NULL;
  unsigned char tagbuf[16];
  ULONG cbResult = 0;
  NTSTATUS st;

  if (tag_in != NULL) {
    memcpy(tagbuf, tag_in, 16);
  } else {
    memset(tagbuf, 0, 16);
  }

  st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0);
  if (st != 0) return (long)st;
  st = BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                         (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                         sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
  if (st != 0) goto done;
  st = BCryptGenerateSymmetricKey(alg, &hkey, NULL, 0, (PUCHAR)key,
                                  (ULONG)key_len, 0);
  if (st != 0) goto done;

  {
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce;
    info.cbNonce = (ULONG)nonce_len;
    info.pbAuthData = (PUCHAR)aad;
    info.cbAuthData = (ULONG)aad_len;
    if (encrypt) {
      info.pbTag = tagbuf; /* 出参：CNG 回填生成 tag */
      info.cbTag = 16;
      st = BCryptEncrypt(hkey, (PUCHAR)in, (ULONG)in_len, &info, NULL, 0,
                         out, (ULONG)in_len, &cbResult, 0);
      if (st == 0 && tag_out != NULL) memcpy(tag_out, tagbuf, 16);
    } else {
      info.pbTag = tagbuf; /* 入参：待校验 tag */
      info.cbTag = 16;
      st = BCryptDecrypt(hkey, (PUCHAR)in, (ULONG)in_len, &info, NULL, 0,
                         out, (ULONG)in_len, &cbResult, 0);
    }
  }

done:
  if (hkey != NULL) {
    BCryptDestroyKey(hkey);
  }
  if (alg != NULL) {
    BCryptCloseAlgorithmProvider(alg, 0);
  }
  return (long)st;
}

KOO_API long koo_aes_gcm_encrypt(const unsigned char *key,
                                 unsigned long key_len,
                                 const unsigned char *nonce,
                                 unsigned long nonce_len,
                                 const unsigned char *aad,
                                 unsigned long aad_len,
                                 const unsigned char *in,
                                 unsigned long in_len,
                                 unsigned char *out,
                                 unsigned char tag_out[16]) {
  return koo_gcm_crypt(1, key, key_len, nonce, nonce_len, aad, aad_len,
                       in, in_len, out, NULL, tag_out);
}

KOO_API long koo_aes_gcm_decrypt(const unsigned char *key,
                                 unsigned long key_len,
                                 const unsigned char *nonce,
                                 unsigned long nonce_len,
                                 const unsigned char *aad,
                                 unsigned long aad_len,
                                 const unsigned char *in,
                                 unsigned long in_len,
                                 unsigned char *out,
                                 const unsigned char tag_in[16]) {
  return koo_gcm_crypt(0, key, key_len, nonce, nonce_len, aad, aad_len,
                       in, in_len, out, tag_in, NULL);
}

// ---- v0.3：Salsa20 / HSalsa20（对齐 libsodium，输出词直取无 feedforward）----

static uint32_t koo_rotl(uint32_t v, int c) {
  return (v << c) | (v >> (32 - c));
}
static uint32_t koo_load32_le(const unsigned char b[4]) {
  return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) |
         ((uint32_t)b[3] << 24);
}
static void koo_store32_le(unsigned char b[4], uint32_t v) {
  b[0] = (unsigned char)(v & 0xff);
  b[1] = (unsigned char)((v >> 8) & 0xff);
  b[2] = (unsigned char)((v >> 16) & 0xff);
  b[3] = (unsigned char)((v >> 24) & 0xff);
}

/* "expand 32-byte k" 常数词 */
static const uint32_t KOO_SIGMA[4] = { 0x61707865u, 0x3320646eu,
                                       0x79622d32u, 0x6b206574u };

/* Salsa20 core 轮函数：就地 20 轮（10 个双轮），无 feedforward。
   stream（wordtobyte）与 hsalsa20 共用。 */
static void koo_salsa20_rounds(uint32_t x[16]) {
  for (int i = 0; i < 10; i++) {
    x[4]  ^= koo_rotl(x[0]  + x[12], 7);
    x[8]  ^= koo_rotl(x[4]  + x[0],  9);
    x[12] ^= koo_rotl(x[8]  + x[4], 13);
    x[0]  ^= koo_rotl(x[12] + x[8], 18);
    x[9]  ^= koo_rotl(x[5]  + x[1],  7);
    x[13] ^= koo_rotl(x[9]  + x[5],  9);
    x[1]  ^= koo_rotl(x[13] + x[9], 13);
    x[5]  ^= koo_rotl(x[1]  + x[13], 18);
    x[14] ^= koo_rotl(x[10] + x[6],  7);
    x[2]  ^= koo_rotl(x[14] + x[10], 9);
    x[6]  ^= koo_rotl(x[2]  + x[14], 13);
    x[10] ^= koo_rotl(x[6]  + x[2], 18);
    x[3]  ^= koo_rotl(x[15] + x[11], 7);
    x[7]  ^= koo_rotl(x[3]  + x[15], 9);
    x[11] ^= koo_rotl(x[7]  + x[3], 13);
    x[15] ^= koo_rotl(x[11] + x[7], 18);
    x[1]  ^= koo_rotl(x[0]  + x[3],  7);
    x[2]  ^= koo_rotl(x[1]  + x[0],  9);
    x[3]  ^= koo_rotl(x[2]  + x[1], 13);
    x[0]  ^= koo_rotl(x[3]  + x[2], 18);
    x[6]  ^= koo_rotl(x[5]  + x[4],  7);
    x[7]  ^= koo_rotl(x[6]  + x[5],  9);
    x[4]  ^= koo_rotl(x[7]  + x[6], 13);
    x[5]  ^= koo_rotl(x[4]  + x[7], 18);
    x[11] ^= koo_rotl(x[10] + x[9],  7);
    x[8]  ^= koo_rotl(x[11] + x[10], 9);
    x[9]  ^= koo_rotl(x[8]  + x[11], 13);
    x[10] ^= koo_rotl(x[9]  + x[8], 18);
    x[12] ^= koo_rotl(x[15] + x[14], 7);
    x[13] ^= koo_rotl(x[12] + x[15], 9);
    x[14] ^= koo_rotl(x[13] + x[12], 13);
    x[15] ^= koo_rotl(x[14] + x[13], 18);
  }
}

/* Salsa20 core：20 轮 + feedforward（stream 用）。
   state 布局：0=s0 1..4=k0 5=s1 6..9=in 10=s2 11..14=k1 15=s3 */
static void koo_salsa20_wordtobyte(unsigned char out[64],
                                   const uint32_t state[16]) {
  uint32_t x[16];
  memcpy(x, state, sizeof(x));
  koo_salsa20_rounds(x);
  for (int i = 0; i < 16; i++) {
    koo_store32_le(out + 4 * i, x[i] + state[i]);
  }
}

/* HSalsa20：in16 装入词 6..9，20 轮后取词 0,5,10,15,6,7,8,9（无 feedforward），
   等价 libsodium crypto_box_beforenm 的子密钥派生 */
static void koo_hsalsa20(unsigned char out32[32], const unsigned char key[32],
                         const unsigned char in16[16]) {
  uint32_t s[16];
  s[0] = KOO_SIGMA[0];
  for (int i = 0; i < 4; i++) s[1 + i] = koo_load32_le(key + 4 * i);
  s[5] = KOO_SIGMA[1];
  for (int i = 0; i < 4; i++) s[6 + i] = koo_load32_le(in16 + 4 * i);
  s[10] = KOO_SIGMA[2];
  for (int i = 0; i < 4; i++) s[11 + i] = koo_load32_le(key + 16 + 4 * i);
  s[15] = KOO_SIGMA[3];
  koo_salsa20_rounds(s);
  koo_store32_le(out32 +  0, s[0]);
  koo_store32_le(out32 +  4, s[5]);
  koo_store32_le(out32 +  8, s[10]);
  koo_store32_le(out32 + 12, s[15]);
  koo_store32_le(out32 + 16, s[6]);
  koo_store32_le(out32 + 20, s[7]);
  koo_store32_le(out32 + 24, s[8]);
  koo_store32_le(out32 + 28, s[9]);
}

/* Salsa20 64B 块（给定 8B nonce + 64-bit 计数器） */
static void koo_salsa20_block(unsigned char out[64], const unsigned char sub[32],
                              const unsigned char n8[8], uint64_t ctr) {
  uint32_t s[16];
  s[0] = KOO_SIGMA[0];
  for (int i = 0; i < 4; i++) s[1 + i] = koo_load32_le(sub + 4 * i);
  s[5] = KOO_SIGMA[1];
  s[6] = koo_load32_le(n8);
  s[7] = koo_load32_le(n8 + 4);
  s[8] = (uint32_t)ctr;
  s[9] = (uint32_t)(ctr >> 32);
  s[10] = KOO_SIGMA[2];
  for (int i = 0; i < 4; i++) s[11 + i] = koo_load32_le(sub + 16 + 4 * i);
  s[15] = KOO_SIGMA[3];
  koo_salsa20_wordtobyte(out, s);
}

// ---- v0.3：XSalsa20-Poly1305 secretbox（tag 前置，对齐 crypto_secretbox）----

/* out = tag(16) || ct；等价 libsodium 对「前补 32 零字节」消息整段 XOR：
   poly key = 流 block0 前 32B；ct[0:32] 用 block0 后半，之后整块连续 */
KOO_API int koo_secretbox_seal(unsigned char *out,
                               const unsigned char *msg,
                               unsigned long msg_len,
                               const unsigned char n24[24],
                               const unsigned char key[32]) {
  if (out == NULL || n24 == NULL || key == NULL) return -1;
  if (msg_len > 0 && msg == NULL) return -1;
  unsigned char sub[32], blk[64], tag[16];
  koo_hsalsa20(sub, key, n24); /* 前 16B nonce 派生子密钥 */
  koo_salsa20_block(blk, sub, n24 + 16, 0);
  unsigned char polykey[32];
  memcpy(polykey, blk, 32); /* poly key = 流前 32B（blk 随后被复用） */
  unsigned long done = 0;
  unsigned long n = msg_len < 32 ? msg_len : 32;
  for (unsigned long i = 0; i < n; i++) {
    out[16 + i] = msg[i] ^ blk[32 + i]; /* 首 32B = block0 后半 */
  }
  done = n;
  uint64_t ctr = 1;
  while (done < msg_len) {
    koo_salsa20_block(blk, sub, n24 + 16, ctr++);
    n = msg_len - done < 64 ? msg_len - done : 64;
    for (unsigned long i = 0; i < n; i++) {
      out[16 + done + i] = msg[done + i] ^ blk[i];
    }
    done += n;
  }
  crypto_poly1305(tag, out + 16, (size_t)msg_len, polykey);
  memcpy(out, tag, 16);
  crypto_wipe(sub, 32);
  crypto_wipe(blk, 64);
  crypto_wipe(polykey, 32);
  crypto_wipe(tag, 16);
  return 0;
}

/* boxed = tag(16) || ct；MAC 常量时间比较失败返回 -3（out 已擦除） */
KOO_API int koo_secretbox_open(unsigned char *out,
                               const unsigned char *boxed,
                               unsigned long boxed_len,
                               const unsigned char n24[24],
                               const unsigned char key[32]) {
  if (out == NULL || boxed == NULL || n24 == NULL || key == NULL) return -1;
  if (boxed_len < 16) return -1;
  unsigned long ct_len = boxed_len - 16;
  unsigned char sub[32], blk[64], polykey[32], expected[16];
  koo_hsalsa20(sub, key, n24);
  koo_salsa20_block(blk, sub, n24 + 16, 0);
  memcpy(polykey, blk, 32);
  crypto_poly1305(expected, boxed + 16, (size_t)ct_len, polykey);
  if (crypto_verify16(expected, boxed) != 0) {
    crypto_wipe(sub, 32);
    crypto_wipe(blk, 64);
    crypto_wipe(polykey, 32);
    crypto_wipe(expected, 16);
    crypto_wipe(out, ct_len);
    return -3;
  }
  unsigned long done = 0;
  unsigned long n = ct_len < 32 ? ct_len : 32;
  for (unsigned long i = 0; i < n; i++) {
    out[i] = boxed[16 + i] ^ blk[32 + i];
  }
  done = n;
  uint64_t ctr = 1;
  while (done < ct_len) {
    koo_salsa20_block(blk, sub, n24 + 16, ctr++);
    n = ct_len - done < 64 ? ct_len - done : 64;
    for (unsigned long i = 0; i < n; i++) {
      out[done + i] = boxed[16 + done + i] ^ blk[i];
    }
    done += n;
  }
  crypto_wipe(sub, 32);
  crypto_wipe(blk, 64);
  crypto_wipe(polykey, 32);
  crypto_wipe(expected, 16);
  return 0;
}

// ---- v0.3：crypto_box_seal 全合成（中间量全 C 内产生并擦除）----

static int koo_boxkey(unsigned char key32[32], unsigned char nonce24[24],
                      const unsigned char shared[32],
                      const unsigned char epk[32],
                      const unsigned char pk[32]) {
  const unsigned char zeros16[16] = { 0 };
  unsigned char ninput[64];
  int rc = 0;
  koo_hsalsa20(key32, shared, zeros16);
  memcpy(ninput, epk, 32);
  memcpy(ninput + 32, pk, 32);
  crypto_blake2b(nonce24, 24, ninput, 64);
  crypto_wipe((unsigned char *)ninput, 64);
  return rc;
}

KOO_API int koo_sealedbox_seal(const unsigned char *msg,
                               unsigned long msg_len,
                               const unsigned char recipient_pk[32],
                               unsigned char *out,
                               unsigned long out_len) {
  if (msg == NULL && msg_len > 0) return -1;
  if (recipient_pk == NULL || out == NULL) return -1;
  if (out_len < msg_len + 48) return -1;
  unsigned char esk[32], epk[32], shared[32], key[32], nonce[24];
  if (BCryptGenRandom(NULL, esk, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
    return -1;
  }
  crypto_x25519_public_key(epk, esk);
  crypto_x25519(shared, esk, recipient_pk);
  crypto_wipe(esk, 32);
  if (koo_shared_is_zero(shared) == 1) {
    crypto_wipe(shared, 32);
    return -2; /* 低阶对端公钥 */
  }
  koo_boxkey(key, nonce, shared, epk, recipient_pk);
  crypto_wipe(shared, 32);
  int rc = koo_secretbox_seal(out + 32, msg, msg_len, nonce, key);
  crypto_wipe(key, 32);
  crypto_wipe(nonce, 24);
  if (rc == 0) memcpy(out, epk, 32);
  crypto_wipe(epk, 32);
  return rc;
}

KOO_API int koo_sealedbox_open(const unsigned char *sealed,
                               unsigned long sealed_len,
                               const unsigned char sk[32],
                               const unsigned char pk[32],
                               unsigned char *out,
                               unsigned long out_len) {
  if (sealed == NULL || sk == NULL || pk == NULL || out == NULL) return -1;
  if (sealed_len < 48) return -1;
  unsigned long ct_len = sealed_len - 32; /* tag(16) + ct */
  if (out_len < sealed_len - 48) return -1;
  unsigned char shared[32], key[32], nonce[24];
  crypto_x25519(shared, sk, sealed); /* epk = sealed[0:32] */
  if (koo_shared_is_zero(shared) == 1) {
    crypto_wipe(shared, 32);
    return -2;
  }
  koo_boxkey(key, nonce, shared, sealed, pk);
  crypto_wipe(shared, 32);
  int rc = koo_secretbox_open(out, sealed + 32, ct_len, nonce, key);
  crypto_wipe(key, 32);
  crypto_wipe(nonce, 24);
  return rc;
}

// ---- v0.3：ES256 CNG 句柄（d 不可导出，签名 DER → raw r||s）----

typedef struct KooEs256Ctx {
  BCRYPT_ALG_HANDLE alg;
  BCRYPT_KEY_HANDLE key;
  BCRYPT_ALG_HANDLE sha; /* 签名时复用的 SHA-256 */
} KooEs256Ctx;

/* d/qx/qy = 32B 大端；导入后 d 不再暴露导出接口 */
KOO_API long koo_es256_import(const unsigned char d[32],
                              const unsigned char qx[32],
                              const unsigned char qy[32],
                              unsigned long long *handle) {
  if (d == NULL || qx == NULL || qy == NULL || handle == NULL) return -1;
  KooEs256Ctx *ctx = (KooEs256Ctx *)malloc(sizeof(KooEs256Ctx));
  if (ctx == NULL) return -1;
  memset(ctx, 0, sizeof(*ctx));
  NTSTATUS st = BCryptOpenAlgorithmProvider(&ctx->alg,
                                            BCRYPT_ECDSA_P256_ALGORITHM,
                                            NULL, 0);
  if (st != 0) { free(ctx); return (long)st; }
  /* BCRYPT_ECDSA_BLOB = magic(4) + cbKey(4) + X + Y + D，全部大端 */
  unsigned char blob[8 + 32 * 3];
  *(uint32_t *)(blob) = BCRYPT_ECDSA_PRIVATE_P256_MAGIC;
  *(uint32_t *)(blob + 4) = 32;
  memcpy(blob + 8, qx, 32);
  memcpy(blob + 40, qy, 32);
  memcpy(blob + 72, d, 32);
  st = BCryptImportKeyPair(ctx->alg, NULL, BCRYPT_ECCPRIVATE_BLOB,
                           &ctx->key, blob, sizeof(blob), 0);
  crypto_wipe(blob, sizeof(blob));
  if (st != 0) {
    BCryptCloseAlgorithmProvider(ctx->alg, 0);
    free(ctx);
    return (long)st;
  }
  if (BCryptOpenAlgorithmProvider(&ctx->sha, BCRYPT_SHA256_ALGORITHM, NULL, 0)
      != 0) {
    BCryptDestroyKey(ctx->key);
    BCryptCloseAlgorithmProvider(ctx->alg, 0);
    free(ctx);
    return -1;
  }
  *handle = (unsigned long long)(uintptr_t)ctx;
  return 0;
}

/* 导出公钥：xy64 = x(32B 大端) || y(32B 大端)（JWK 用） */
KOO_API long koo_es256_pub(unsigned long long handle, unsigned char xy64[64]) {
  KooEs256Ctx *ctx = (KooEs256Ctx *)(uintptr_t)handle;
  if (ctx == NULL || xy64 == NULL) return -1;
  unsigned char blob[8 + 64];
  ULONG cb = sizeof(blob);
  NTSTATUS st = BCryptExportKey(ctx->key, NULL, BCRYPT_ECCPUBLIC_BLOB,
                                blob, cb, &cb, 0);
  if (st != 0) return (long)st;
  memcpy(xy64, blob + 8, 64); /* magic(4)+cbKey(4) 之后是 X||Y */
  crypto_wipe(blob, sizeof(blob));
  return 0;
}

/* 签名：SHA-256(msg) → CNG ECDSA → raw r||s 64B。
   实测 Windows CNG 的 ECDSA BCryptSignHash 直接返回 64B raw r||s；
   若遇到 DER（0x30 开头）实现则解析转换（防御分支）。
   错误码：-10 句柄无效 / -11 参数空 / -20 哈希失败 / -30 签名失败 /
   -41 输出形态无法识别 / -42..-45 DER 解析失败。
   另：CNG 导入时会校验 (d ↔ Q) 配对一致性——不一致的密钥对在 import 即被拒。 */
KOO_API long koo_es256_sign(unsigned long long handle,
                            const unsigned char *msg,
                            unsigned long msg_len,
                            unsigned char sig64[64]) {
  KooEs256Ctx *ctx = (KooEs256Ctx *)(uintptr_t)handle;
  if (ctx == NULL || ctx->key == NULL) return -10;
  if (sig64 == NULL) return -11;
  if (msg == NULL && msg_len > 0) return -11;
  unsigned char digest[32];
  long rc = koo_sha256_raw(msg, msg_len, digest);
  if (rc != 0) return -20;
  unsigned char out[80];
  ULONG out_len = sizeof(out);
  NTSTATUS st = BCryptSignHash(ctx->key, NULL, digest, 32, out, out_len,
                               &out_len, 0);
  crypto_wipe(digest, 32);
  if (st != 0) return -30;
  /* 主路径：raw r||s 64B（Windows CNG 实测行为） */
  if (out_len == 64) {
    memcpy(sig64, out, 64);
    crypto_wipe(out, sizeof(out));
    return 0;
  }
  /* 防御：DER SEQUENCE { INTEGER r, INTEGER s } → 右对齐补零到 32B */
  if (out_len >= 8 && out_len <= 72 && out[0] == 0x30) {
    if (out[2] != 0x02) return -42;
    unsigned char rl = out[3];
    if (rl < 1 || rl > 33 || 4 + (unsigned long)rl + 2 > out_len) return -43;
    const unsigned char *r = out + 4;
    if (out[4 + rl] != 0x02) return -44;
    unsigned char sl = out[5 + rl];
    if (sl < 1 || sl > 33) return -45;
    if (6 + (unsigned long)rl + (unsigned long)sl != out_len) return -41;
    const unsigned char *s = out + 6 + rl;
    memset(sig64, 0, 64);
    unsigned long rn = rl;
    while (rn > 0 && r[0] == 0) { rn--; r++; }
    unsigned long sn = sl;
    while (sn > 0 && s[0] == 0) { sn--; s++; }
    if (rn > 32 || sn > 32) return -41;
    memcpy(sig64 + 32 - rn, r, rn);
    memcpy(sig64 + 64 - sn, s, sn);
    crypto_wipe(out, sizeof(out));
    return 0;
  }
  crypto_wipe(out, sizeof(out));
  return -41;
}

KOO_API void koo_es256_free(unsigned long long handle) {
  KooEs256Ctx *ctx = (KooEs256Ctx *)(uintptr_t)handle;
  if (ctx == NULL) return;
  if (ctx->key != NULL) BCryptDestroyKey(ctx->key);
  if (ctx->sha != NULL) BCryptCloseAlgorithmProvider(ctx->sha, 0);
  if (ctx->alg != NULL) BCryptCloseAlgorithmProvider(ctx->alg, 0);
  crypto_wipe((unsigned char *)ctx, sizeof(*ctx));
  free(ctx);
}

// ---- v0.4：ES256 生成 / 验签（服务端对称路径）----

/* CNG 生成 P-256 密钥对：d 从不诞生于任何堆（CNG 内部持有）。
   xy64 = x(32B BE) || y(32B BE) 供 JWK。 */
KOO_API long koo_es256_generate(unsigned long long *handle,
                                unsigned char xy64[64]) {
  if (handle == NULL || xy64 == NULL) return -1;
  KooEs256Ctx *ctx = (KooEs256Ctx *)malloc(sizeof(KooEs256Ctx));
  if (ctx == NULL) return -1;
  memset(ctx, 0, sizeof(*ctx));
  NTSTATUS st = BCryptOpenAlgorithmProvider(&ctx->alg,
                                            BCRYPT_ECDSA_P256_ALGORITHM,
                                            NULL, 0);
  if (st != 0) { free(ctx); return (long)st; }
  /* 注意：dwLength 单位是比特，ECDSA P-256 必须传 256 */
  st = BCryptGenerateKeyPair(ctx->alg, &ctx->key, 256, 0);
  if (st == 0) st = BCryptFinalizeKeyPair(ctx->key, 0);
  if (st != 0) {
    BCryptDestroyKey(ctx->key);
    BCryptCloseAlgorithmProvider(ctx->alg, 0);
    free(ctx);
    return (long)st;
  }
  if (BCryptOpenAlgorithmProvider(&ctx->sha, BCRYPT_SHA256_ALGORITHM, NULL, 0)
      != 0) {
    BCryptDestroyKey(ctx->key);
    BCryptCloseAlgorithmProvider(ctx->alg, 0);
    free(ctx);
    return -1;
  }
  unsigned char blob[8 + 64];
  ULONG cb = sizeof(blob);
  st = BCryptExportKey(ctx->key, NULL, BCRYPT_ECCPUBLIC_BLOB, blob, cb, &cb, 0);
  if (st != 0) {
    BCryptDestroyKey(ctx->key);
    BCryptCloseAlgorithmProvider(ctx->sha, 0);
    BCryptCloseAlgorithmProvider(ctx->alg, 0);
    free(ctx);
    return (long)st;
  }
  memcpy(xy64, blob + 8, 64);
  crypto_wipe(blob, sizeof(blob));
  *handle = (unsigned long long)(uintptr_t)ctx;
  return 0;
}

/* 验签：xy64 = x||y（32B BE），sig64 = raw r||s。
   返回 1 = 验证通过，0 = 验证失败，负值 = 参数/内部错误。 */
KOO_API long koo_es256_verify(const unsigned char xy64[64],
                              const unsigned char *msg,
                              unsigned long msg_len,
                              const unsigned char sig64[64]) {
  if (xy64 == NULL || sig64 == NULL) return -1;
  if (msg == NULL && msg_len > 0) return -1;
  BCRYPT_ALG_HANDLE alg = NULL;
  BCRYPT_KEY_HANDLE key = NULL;
  BCRYPT_ALG_HANDLE sha = NULL;
  unsigned char blob[8 + 64];
  unsigned char digest[32];
  long result = 0;
  NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM,
                                            NULL, 0);
  if (st != 0) return (long)st;
  *(uint32_t *)blob = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
  *(uint32_t *)(blob + 4) = 32;
  memcpy(blob + 8, xy64, 64);
  st = BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &key, blob,
                           sizeof(blob), 0);
  crypto_wipe(blob, sizeof(blob));
  if (st != 0) { BCryptCloseAlgorithmProvider(alg, 0); return (long)st; }
  st = BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, NULL, 0);
  if (st != 0) {
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    return (long)st;
  }
  {
    BCRYPT_HASH_HANDLE hash = NULL;
    st = BCryptCreateHash(sha, &hash, NULL, 0, NULL, 0, 0);
    if (st == 0) {
      if (msg_len > 0) BCryptHashData(hash, (PUCHAR)msg, msg_len, 0);
      st = BCryptFinishHash(hash, digest, 32, 0);
      BCryptDestroyHash(hash);
    }
  }
  if (st == 0) {
    st = BCryptVerifySignature(key, NULL, digest, 32,
                               (PUCHAR)sig64, 64, 0);
    /* STATUS_INVALID_SIGNATURE = 验证不通过（不是错误） */
    result = (st == 0) ? 1 : 0;
  }
  BCryptDestroyKey(key);
  BCryptCloseAlgorithmProvider(sha, 0);
  BCryptCloseAlgorithmProvider(alg, 0);
  return (st != 0 && result == 0 && st != STATUS_INVALID_SIGNATURE)
             ? (long)st
             : result;
}

// ---- v0.4：keybox——X25519 box 私钥句柄箱（sk 永不进 Dart 堆）----

typedef struct KooKeybox {
  unsigned char sk[32];
  unsigned char pk[32];
} KooKeybox;

/* 生成：sk 由 CNG 在 C 内随机产生，Dart 只拿公钥 */
KOO_API long koo_keybox_keygen(unsigned long long *handle,
                               unsigned char pk32[32]) {
  if (handle == NULL || pk32 == NULL) return -1;
  KooKeybox *kb = (KooKeybox *)malloc(sizeof(KooKeybox));
  if (kb == NULL) return -1;
  if (BCryptGenRandom(NULL, kb->sk, 32,
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
    crypto_wipe((unsigned char *)kb, sizeof(*kb));
    free(kb);
    return -1;
  }
  crypto_x25519_public_key(kb->pk, kb->sk);
  memcpy(pk32, kb->pk, 32);
  *handle = (unsigned long long)(uintptr_t)kb;
  return 0;
}

/* 导入（回退/测试路径）：sk 复制进 C 缓冲后调用方应立即擦除自己的副本 */
KOO_API long koo_keybox_import(const unsigned char sk[32],
                               unsigned char pk32[32],
                               unsigned long long *handle) {
  if (sk == NULL || pk32 == NULL || handle == NULL) return -1;
  KooKeybox *kb = (KooKeybox *)malloc(sizeof(KooKeybox));
  if (kb == NULL) return -1;
  memcpy(kb->sk, sk, 32);
  crypto_x25519_public_key(kb->pk, kb->sk);
  memcpy(pk32, kb->pk, 32);
  *handle = (unsigned long long)(uintptr_t)kb;
  return 0;
}

/* 一次性导出 sk（vault 信封演示用逃生口；正式链路不应调用） */
KOO_API long koo_keybox_sk(unsigned long long handle, unsigned char sk32[32]) {
  KooKeybox *kb = (KooKeybox *)(uintptr_t)handle;
  if (kb == NULL || sk32 == NULL) return -1;
  memcpy(sk32, kb->sk, 32);
  return 0;
}

/* 句柄解封：等价 koo_sealedbox_open，但 sk 从句柄箱读取 */
KOO_API int koo_sealedbox_open_h(const unsigned char *sealed,
                                 unsigned long sealed_len,
                                 unsigned long long keybox,
                                 unsigned char *out,
                                 unsigned long out_len) {
  KooKeybox *kb = (KooKeybox *)(uintptr_t)keybox;
  if (kb == NULL) return -1;
  return koo_sealedbox_open(sealed, sealed_len, kb->sk, kb->pk, out, out_len);
}

KOO_API void koo_keybox_free(unsigned long long handle) {
  KooKeybox *kb = (KooKeybox *)(uintptr_t)handle;
  if (kb == NULL) return;
  crypto_wipe((unsigned char *)kb, sizeof(*kb));
  free(kb);
}
