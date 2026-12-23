#include "sphincs_impl.h"
#include "api.h"
#include <string.h>

void SPHINCS_Impl_Init(SPHINCS_Context *ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void SPHINCS_LoadKey(SPHINCS_Context *ctx, const uint8_t *seed) {
    crypto_sign_seed_keypair(ctx->pk, ctx->sk, seed);
    ctx->key_loaded = 1;
}

void SPHINCS_Sign(const SPHINCS_Context *ctx, const uint8_t *m, size_t mlen,
                  uint8_t *sig, size_t *siglen) {
    crypto_sign_signature(sig, siglen, m, mlen, ctx->sk);
}

int SPHINCS_Verify(const SPHINCS_Context *ctx, const uint8_t *m, size_t mlen,
                   const uint8_t *sig, size_t siglen) {
    /* crypto_sign_verify returns 0 on success (NIST convention); normalize to
     * the 1-on-success convention used by the other ChipLeak verify APIs. */
    return crypto_sign_verify(sig, siglen, m, mlen, ctx->pk) == 0;
}
