#ifndef SPHINCS_IMPL_H
#define SPHINCS_IMPL_H

#include <stddef.h>
#include <stdint.h>

/* SPHINCS+-sha2-128s-simple (NIST round-3 / SLH-DSA-128s): n=16, full_height=63,
 * d=7, FORS(12,14), WOTS w=16. */
#define SPHINCS_PUBLICKEYBYTES   32
#define SPHINCS_SECRETKEYBYTES   64
#define SPHINCS_SIGBYTES         7856
#define SPHINCS_SEEDBYTES        48
#define SPHINCS_MSGBYTES         32

typedef struct {
    uint8_t pk[SPHINCS_PUBLICKEYBYTES];
    uint8_t sk[SPHINCS_SECRETKEYBYTES];
    uint8_t key_loaded;
} SPHINCS_Context;

void SPHINCS_Impl_Init(SPHINCS_Context *ctx);

/* 48-byte seed -> deterministic keypair (pk/sk stored in ctx). */
void SPHINCS_LoadKey(SPHINCS_Context *ctx, const uint8_t *seed);

/* Deterministic detached signature (optrand = 0). */
void SPHINCS_Sign(const SPHINCS_Context *ctx, const uint8_t *m, size_t mlen,
                  uint8_t *sig, size_t *siglen);

/* Returns 1 on success. */
int SPHINCS_Verify(const SPHINCS_Context *ctx, const uint8_t *m, size_t mlen,
                   const uint8_t *sig, size_t siglen);

#endif /* SPHINCS_IMPL_H */
