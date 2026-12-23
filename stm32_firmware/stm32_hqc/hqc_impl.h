#ifndef HQC_IMPL_H
#define HQC_IMPL_H

#include <stdint.h>

/* HQC-128 (NIST round-4): n=17669, n1=46, n2=384, omega=66, omega_e=75, omega_r=75. */
#define HQC_PUBLICKEYBYTES   2249
#define HQC_SECRETKEYBYTES   2305
#define HQC_CIPHERTEXTBYTES  4433
#define HQC_SSBYTES          64
#define HQC_SEEDBYTES        32

/* sk layout: sk_seed(40) || sigma(16) || pk(2249); pk is appended to sk per
 * the NIST API, so the public key is read back from this offset instead of
 * stored twice (saves 2249 bytes on the 64 KiB F303). */
#define HQC_PK_OFFSET        56

typedef struct {
    uint8_t sk[HQC_SECRETKEYBYTES];
    uint8_t key_loaded;
} HQC_Context;

void HQC_Impl_Init(HQC_Context *ctx);

/* 32-byte seed -> deterministic keypair (pk/sk stored in ctx). */
void HQC_LoadKey(HQC_Context *ctx, const uint8_t *seed);

/* 32-byte coins -> deterministic encapsulation into ct[4433] / ss[64]. */
void HQC_Encapsulate(const HQC_Context *ctx, const uint8_t *coins, uint8_t *ct, uint8_t *ss);

/* ct[4433] -> ss[64] (deterministic; no RNG). */
void HQC_Decapsulate(const HQC_Context *ctx, const uint8_t *ct, uint8_t *ss);

#endif /* HQC_IMPL_H */
