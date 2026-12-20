// crypto_core v0.2 — 原生安全内存 + 密码学原语层（编译进 Koo.exe，无独立 DLL）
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
//
// 路线图（v0.3+）：XSalsa20-Poly1305 secretbox 全原生（密钥全程 C 指针流转）、
// ES256 迁 CNG（DER→raw r||s 转换层）。
// 锁页说明：VirtualLock 为 best-effort——进程工作集配额不足时 OS 会拒绝锁定，
// 此时保留可写内存但放弃锁页（演示场景可接受，物理擦除不受影响）。
#include <windows.h>
#include <bcrypt.h>
#include "monocypher.h"

#define KOO_API __declspec(dllexport)

#pragma comment(lib, "bcrypt.lib")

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

KOO_API long koo_sha256(const unsigned char *in, unsigned long in_len,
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
