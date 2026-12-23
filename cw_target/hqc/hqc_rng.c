#include "fips202.h"
#include "randombytes.h"

static shake256incctx g_hqc_rng;

void randombytes_seed(const uint8_t *seed, size_t seedlen) {
    shake256_inc_init(&g_hqc_rng);
    shake256_inc_absorb(&g_hqc_rng, seed, seedlen);
    shake256_inc_finalize(&g_hqc_rng);
}

int randombytes(uint8_t *output, size_t n) {
    shake256_inc_squeeze(output, n, &g_hqc_rng);
    return 0;
}
