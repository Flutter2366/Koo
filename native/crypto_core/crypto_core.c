/* koo crypto_core — Phase 1: X25519 / BLAKE2b / wipe / secure random.
   原语来自 monocypher（公有领域），随机数来自 Windows CNG。
   导出约定：所有函数返回 0 = 成功（koo_random 同）。 */
#include "monocypher.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>

#pragma comment(lib, "bcrypt.lib")

__declspec(dllexport) void koo_wipe(uint8_t *buf, size_t len) {
    crypto_wipe(buf, len);
}

__declspec(dllexport) int koo_random(uint8_t *buf, size_t len) {
    NTSTATUS st = BCryptGenRandom(NULL, buf, (ULONG)len,
                                  BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return st == 0 ? 0 : -1;
}

/* X25519 标量乘：out32 = scalar * point */
__declspec(dllexport) int koo_x25519(uint8_t out32[32],
                                     const uint8_t scalar[32],
                                     const uint8_t point[32]) {
    crypto_x25519(out32, scalar, point);
    return 0;
}

/* 标量基点乘：pk32 = sk * 9 */
__declspec(dllexport) int koo_x25519_base(uint8_t pk32[32],
                                          const uint8_t sk[32]) {
    crypto_x25519_public_key(pk32, sk);
    return 0;
}

/* BLAKE2b（可变输出长度，sealed-box nonce 用 24B） */
__declspec(dllexport) int koo_blake2b(uint8_t *out, size_t out_len,
                                      const uint8_t *in, size_t in_len) {
    crypto_blake2b(out, out_len, in, in_len);
    return 0;
}

/* 判断共享密钥是否全零（低阶点防护） */
__declspec(dllexport) int koo_shared_is_zero(const uint8_t shared[32]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; i++) acc |= shared[i];
    return acc == 0;
}
