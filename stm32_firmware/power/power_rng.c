#include "power_internal.h"

static Pcg32 mask_rng;
static Pcg32 noise_rng;

void pcg_seed(Pcg32* rng, uint32_t seed) {
    rng->state = 0;
    rng->inc = ((uint64_t)seed << 1) | 1u;
    pcg_next(rng);
    rng->state += (uint64_t)seed + 0x9E3779B97F4A7C15ULL;
    pcg_next(rng);
}

uint32_t pcg_next(Pcg32* rng) {
    uint64_t old = rng->state;
    rng->state = old * 6364136223846793005ULL + rng->inc;
    uint32_t xorshifted = (uint32_t)(((old >> 18) ^ old) >> 27);
    uint32_t rot = (uint32_t)(old >> 59);
    return (xorshifted >> rot) | (xorshifted << ((-rot) & 31));
}

int32_t pcg_gauss_q15(Pcg32* rng) {
    uint32_t sum = 0;
    int i;
    for (i = 0; i < 12; i++) {
        sum += pcg_next(rng) >> 16;
    }
    /* 12 * U(0, 65535) centered at 12 * 32767.5 = 393210, std about 65536. */
    return ((int32_t)sum - 393210) / 2;
}

Pcg32* power_mask_rng(void) { return &mask_rng; }
Pcg32* power_noise_rng(void) { return &noise_rng; }

void power_rng_reseed(uint32_t mask_seed, uint32_t noise_seed) {
    pcg_seed(&mask_rng, mask_seed);
    pcg_seed(&noise_rng, noise_seed);
}
