#include "hqc_impl.h"
#include "api.h"
#include "randombytes.h"

#include <string.h>

void HQC_Impl_Init(HQC_Context *ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void HQC_LoadKey(HQC_Context *ctx, const uint8_t *seed) {
    randombytes_seed(seed, HQC_SEEDBYTES);
    /* Write pk straight into sk's appended-pk tail (sk = seed||sigma||pk) so
     * no 2249-byte stack temp is needed (the F303 stack is only ~3.5 KiB). */
    crypto_kem_keypair(ctx->sk + HQC_PK_OFFSET, ctx->sk);
    ctx->key_loaded = 1;
}

void HQC_Encapsulate(const HQC_Context *ctx, const uint8_t *coins, uint8_t *ct, uint8_t *ss) {
    randombytes_seed(coins, HQC_SEEDBYTES);
    crypto_kem_enc(ct, ss, ctx->sk + HQC_PK_OFFSET);
}

void HQC_Decapsulate(const HQC_Context *ctx, const uint8_t *ct, uint8_t *ss) {
    crypto_kem_dec(ss, ct, ctx->sk);
}
