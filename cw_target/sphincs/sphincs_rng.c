#include "randombytes.h"

/* Deterministic 64-bit LCG. Only ever reached by the unused
 * crypto_sign_keypair (the firmware uses crypto_sign_seed_keypair). */
static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

int randombytes(uint8_t *output, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        rng_state = rng_state * 6364136223846793005ULL + 1ULL;
        output[i] = (uint8_t)(rng_state >> 56);
    }
    return 0;
}
