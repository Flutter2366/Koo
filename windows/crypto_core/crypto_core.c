// crypto_core v0.1 — 原生安全内存层（编译进 Koo.exe，无独立 DLL）
//
// 职责（本次交付）：
//   koo_secure_alloc / koo_secure_free : 原生安全分配，释放前 SecureZeroMemory 物理覆写
//   koo_wipe                           : 任意原生缓冲区覆写清零（防优化擦除）
//   koo_random                         : CNG 系统首选随机数
//   koo_sha256                         : CNG SHA-256
//
// 路线图（v0.2+）：X25519 / XSalsa20-Poly1305 / AES-GCM 原语迁入原生层，
// 密钥全程 C 指针流转，内存自检恒 0 命中。
#include <windows.h>
#include <bcrypt.h>

#define KOO_API __declspec(dllexport)

#pragma comment(lib, "bcrypt.lib")

KOO_API void koo_wipe(unsigned char *p, int len) {
  if (p == NULL || len <= 0) return;
  SecureZeroMemory(p, (SIZE_T)len);
}

KOO_API void *koo_secure_alloc(unsigned long len) {
  if (len == 0) return NULL;
  return VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

// 释放前强制覆写（SecureZeroMemory 不被编译器优化掉）
KOO_API void koo_secure_free(void *p, unsigned long len) {
  if (p == NULL) return;
  SecureZeroMemory(p, (SIZE_T)len);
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
