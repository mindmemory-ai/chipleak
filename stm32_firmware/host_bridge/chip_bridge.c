/* Host-side entry for one firmware image. Compile with -DHOST_CHECK and
 * exactly one of CHIP_AES, CHIP_SM4, CHIP_RSA, CHIP_ECC, CHIP_SM2, CHIP_DILITHIUM. */

#include "power_hook.h"
#include <string.h>

#define OUT_MAX 8192
#define IN_MAX  8192

#if defined(CHIP_AES)
#include "stm32f4xx_aes.h"
#elif defined(CHIP_SM4)
#include "stm32f4xx_sm4.h"
#elif defined(CHIP_RSA)
#include "stm32f4xx_rsa.h"
#elif defined(CHIP_ECC)
#include "stm32f4xx_ecc.h"
#elif defined(CHIP_SM2)
#include "stm32f4xx_sm2.h"
#elif defined(CHIP_DILITHIUM)
#include "stm32f4xx_dilithium.h"
#else
#error "select one CHIP_* firmware"
#endif

int chip_set_key(const uint8_t* key, uint32_t len) {
#if defined(CHIP_AES)
    AES_Init();
    if (key == 0 || len < 16) {
        return 0;
    }
    AES_SetKey((uint8_t*)key);
    AES_SetPassword((uint8_t*)key, len > 31 ? 31 : len);
    return 0;
#elif defined(CHIP_SM4)
    if (SM4_Init() != HAL_OK) return 1;
    return SM4_SetPassword((uint8_t*)key, len) == HAL_OK ? 0 : 1;
#elif defined(CHIP_RSA)
    if (RSA_Init() != HAL_OK) return 1;
    return RSA_SetKey((uint8_t*)key, len) == HAL_OK ? 0 : 1;
#elif defined(CHIP_ECC)
    if (ECC_Init() != HAL_OK) return 1;
    return ECC_SetKey((uint8_t*)key, len) == HAL_OK ? 0 : 1;
#elif defined(CHIP_SM2)
    if (SM2_Init() != HAL_OK) return 1;
    return SM2_SetKey((uint8_t*)key, len) == HAL_OK ? 0 : 1;
#elif defined(CHIP_DILITHIUM)
    if (Dilithium_Init() != HAL_OK) return 1;
    return Dilithium_SetKey((uint8_t*)key, len) == HAL_OK ? 0 : 1;
#endif
}

int chip_public_key(uint8_t* out, uint32_t cap, uint32_t* n) {
    if (n) *n = 0;
#if defined(CHIP_ECC)
    if (out == 0 || cap < 64) return 1;
    if (ECC_GetPublicKey(out) != HAL_OK) return 1;
    *n = 64;
    return 0;
#elif defined(CHIP_SM2)
    if (out == 0 || cap < 64) return 1;
    if (SM2_GetPublicKey(out) != HAL_OK) return 1;
    *n = 64;
    return 0;
#else
    (void)out;
    (void)cap;
    return 0;
#endif
}

int chip_exec(uint8_t cmd, const uint8_t* in, uint32_t in_len,
              uint8_t* out, uint32_t out_cap, uint32_t* out_len) {
    uint8_t inbuf[IN_MAX];
    uint32_t olen = 0;
    int rc;

    if (out_len) *out_len = 0;
    if (in_len > IN_MAX || out == 0 || out_cap < 4096) return -1;
    if (in_len && in == 0) return -1;
    if (in_len) memcpy(inbuf, in, in_len);
    power_frame_clear();

#if defined(CHIP_AES)
    AES_ProcessCommand(cmd, inbuf, in_len, out, &olen);
    rc = olen ? (int)out[0] : -1;
#else
#if defined(CHIP_SM4)
    rc = (int)SM4_ProcessCommand(cmd, inbuf, in_len, out, &olen);
#elif defined(CHIP_RSA)
    rc = (int)RSA_ProcessCommand(cmd, inbuf, in_len, out, &olen);
#elif defined(CHIP_ECC)
    rc = (int)ECC_ProcessCommand(cmd, inbuf, in_len, out, &olen);
#elif defined(CHIP_SM2)
    rc = (int)SM2_ProcessCommand(cmd, inbuf, in_len, out, &olen);
#elif defined(CHIP_DILITHIUM)
    rc = (int)Dilithium_ProcessCommand(cmd, inbuf, in_len, out, &olen);
#endif
    if (olen > out_cap) return -1;
#endif
    if (out_len) *out_len = olen;
    return rc;
}

int chip_copy_frames(uint8_t* dst, uint32_t cap, uint32_t* n) {
    uint32_t len = 0;
    const uint8_t* src = power_frame_data(&len);
    if (n) *n = 0;
    if (len > cap) return -1;
    if (src && len && dst) memcpy(dst, src, len);
    if (n) *n = len;
    return 0;
}
